// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use landstrip_protocol::jobs::{Job, JobId, NoSuchJob, State, WaitTimeout};
use std::fs::{self, File, TryLockError};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const MAX_STATE_BYTES: u64 = 1024 * 1024;

pub(crate) struct WaitSlots {
    available: AtomicUsize,
}

impl WaitSlots {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            available: AtomicUsize::new(capacity),
        }
    }

    fn acquire(&self) -> Result<WaitSlot<'_>> {
        self.available
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |slots| {
                slots.checked_sub(1)
            })
            .ok()
            .context("job wait capacity is full; retry the request")?;
        Ok(WaitSlot(self))
    }
}

struct WaitSlot<'a>(&'a WaitSlots);

impl Drop for WaitSlot<'_> {
    fn drop(&mut self) {
        self.0.available.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) struct Store(PathBuf);

impl Store {
    fn directory() -> Result<PathBuf> {
        let path = dirs::cache_dir()
            .context("missing user cache directory")?
            .join("landstrip-jobs");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&path)?;
        let metadata = path.symlink_metadata()?;
        ensure!(metadata.is_dir(), "invalid job directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o777 == 0o700,
                "job directory is not private"
            );
        }
        Ok(path)
    }

    pub(super) fn open(id: &JobId) -> Result<Self> {
        Ok(Self(Self::directory()?.join(id.as_str())))
    }

    pub(super) fn stop_path(&self) -> PathBuf {
        self.0.join("stop")
    }

    pub(super) fn publish(&self, job: &Job) -> Result<File> {
        let root = self.0.parent().context("missing job directory")?;
        Self::collect(root)?;
        fs::create_dir(&self.0).context("reserve job id")?;
        self.initialize(job)
            .map_err(|error| match fs::remove_dir_all(&self.0) {
                Ok(()) => error,
                Err(cleanup) => error.context(format!(
                    "rollback of job directory {} also failed: {cleanup}",
                    self.0.display()
                )),
            })
    }

    fn initialize(&self, job: &Job) -> Result<File> {
        let lease = File::create_new(self.0.join("lease")).context("create job lease")?;
        lease.lock().context("lock job lease")?;
        self.save(job)?;
        Ok(lease)
    }

    pub(super) fn save(&self, job: &Job) -> Result<()> {
        let mut file = NamedTempFile::new_in(&self.0)?;
        {
            let mut writer = BufWriter::new(file.as_file_mut());
            serde_json::to_writer(&mut writer, job)?;
            writer.flush()?;
        }
        ensure!(
            file.as_file().metadata()?.len() <= MAX_STATE_BYTES,
            "job state exceeds the size limit"
        );
        file.persist(self.0.join("state"))
            .map_err(io::Error::from)
            .context("persist job state")?;
        Ok(())
    }

    fn is_job_directory(entry: &fs::DirEntry) -> io::Result<bool> {
        let Ok(name) = entry.file_name().into_string() else {
            return Ok(false);
        };
        Ok(JobId::try_from(name).is_ok() && entry.file_type()?.is_dir())
    }

    fn collect(root: &Path) -> Result<()> {
        let stamp = root.join("cleanup");
        match stamp.symlink_metadata() {
            Ok(metadata)
                if metadata.modified()?.elapsed().unwrap_or_default() < Duration::from_hours(1) =>
            {
                return Ok(());
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
            _ => (),
        }
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("sweep"))?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => return Ok(()),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if let Err(error) = Self::collect_entry(&entry) {
                tracing::warn!(path = %entry.path().display(), %error, "sweep job entry");
            }
        }
        NamedTempFile::new_in(root)?.persist(stamp)?;
        Ok(())
    }

    fn collect_entry(entry: &fs::DirEntry) -> io::Result<()> {
        if !Self::is_job_directory(entry)? {
            return Ok(());
        }
        let retention = Duration::from_hours(24);
        if entry.metadata()?.modified()?.elapsed().unwrap_or_default() < retention {
            return Ok(());
        }
        let path = entry.path();
        match File::open(path.join("lease")) {
            Ok(lease) => {
                if Self::active(&lease)?
                    || path.metadata()?.modified()?.elapsed().unwrap_or_default() < retention
                {
                    return Ok(());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        fs::remove_dir_all(path)
    }

    fn lease(&self) -> Result<File> {
        ensure!(self.0.symlink_metadata()?.is_dir(), "invalid job directory");
        Ok(File::open(self.0.join("lease"))?)
    }

    fn active(lease: &File) -> io::Result<bool> {
        match lease.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    fn load(&self) -> Result<Job> {
        let active = Self::active(&self.lease()?)?;
        self.read_job(active).map(|(job, _)| job)
    }

    fn read_job(&self, active: bool) -> Result<(Job, u64)> {
        // Read one extra byte to detect oversized records, including whitespace.
        let limit = MAX_STATE_BYTES + 1;
        let mut reader = BufReader::new(File::open(self.0.join("state"))?.take(limit));
        let mut job: Job = serde_json::from_reader(&mut reader)?;
        let bytes = limit - reader.get_ref().limit();
        ensure!(bytes <= MAX_STATE_BYTES, "job state exceeds the size limit");
        ensure!(
            self.0.file_name() == Some(job.id.as_str().as_ref()),
            "inconsistent job id"
        );
        if !active && job.state == State::Running {
            job.state = State::Failed { exit_code: None };
        }
        Ok((job, bytes))
    }

    fn running(&self) -> Result<Option<(Job, u64)>> {
        if !Self::active(&self.lease()?)? {
            return Ok(None);
        }
        let record = self.read_job(true)?;
        Ok((record.0.state == State::Running).then_some(record))
    }

    pub(crate) fn list(mut budget: u64) -> Result<Vec<Job>> {
        let mut jobs = Vec::new();
        for entry in fs::read_dir(Self::directory()?)? {
            let entry = entry?;
            if !Self::is_job_directory(&entry)? {
                continue;
            }
            match Self(entry.path()).running() {
                Ok(Some((job, bytes))) => {
                    budget = budget
                        .checked_sub(bytes)
                        .context("job list exceeds the frame limit")?;
                    jobs.push(job);
                }
                Ok(None) => (),
                Err(error)
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        jobs.sort_by_key(|job| job.started_usec);
        Ok(jobs)
    }

    pub(crate) fn info(id: &JobId) -> Result<Job> {
        Self::open(id)?
            .load()
            .map_err(|error| Self::lookup_error(id, error))
    }

    fn lookup_error(id: &JobId, error: anyhow::Error) -> anyhow::Error {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            error.context(NoSuchJob(id.clone()))
        } else {
            error
        }
    }

    pub(crate) fn stop(id: &JobId) -> Result<()> {
        let store = Self::open(id)?;
        let job = store
            .load()
            .map_err(|error| Self::lookup_error(id, error))?;
        if job.state == State::Running {
            match File::create_new(store.stop_path()) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn wait(
        id: &JobId,
        timeout: Option<Duration>,
        disconnected: &dyn Fn() -> io::Result<bool>,
        slots: &WaitSlots,
    ) -> Result<Job> {
        let started = Instant::now();
        let store = Self::open(id)?;
        let lease = store
            .lease()
            .map_err(|error| Self::lookup_error(id, error))?;
        let mut slot = None;
        while Self::active(&lease)? {
            let interval = Duration::from_millis(50);
            let delay = timeout.map_or(interval, |limit| {
                limit.saturating_sub(started.elapsed()).min(interval)
            });
            if delay.is_zero() {
                return Err(WaitTimeout(id.clone()).into());
            }
            if disconnected()? {
                return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into());
            }
            if slot.is_none() {
                slot = Some(slots.acquire()?);
            }
            std::thread::sleep(delay);
        }
        drop(slot);
        store
            .read_job(false)
            .map(|(job, _)| job)
            .map_err(|error| Self::lookup_error(id, error))
    }
}
