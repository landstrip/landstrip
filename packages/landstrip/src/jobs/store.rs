// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Job, State};
use anyhow::{Context, Result, ensure};
use std::fs::{self, File, TryLockError};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;

pub(crate) struct Store(PathBuf);

impl Store {
    pub(super) fn generate_id() -> Result<String> {
        let mut bytes = [0; 16];
        crate::random::fill(&mut bytes)?;
        Ok(hex::encode(bytes))
    }

    fn valid(id: &str) -> bool {
        id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    }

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

    pub(super) fn open(id: &str) -> Result<Self> {
        ensure!(Self::valid(id), "invalid job id");
        Ok(Self(Self::directory()?.join(id)))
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
        serde_json::to_writer(&mut file, job)?;
        file.persist(self.0.join("state"))
            .map_err(io::Error::from)
            .context("persist job state")?;
        Ok(())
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
            if !Self::valid(&entry.file_name().to_string_lossy()) || !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.metadata()?.modified()?.elapsed().unwrap_or_default()
                < Duration::from_hours(24)
            {
                continue;
            }
            if let Some(lease) =
                File::open(path.join("lease"))
                    .map(Some)
                    .or_else(|error| match error.kind() {
                        io::ErrorKind::NotFound => Ok(None),
                        _ => Err(error),
                    })?
            {
                match lease.try_lock_shared() {
                    Ok(()) => (),
                    Err(TryLockError::WouldBlock) => continue,
                    Err(TryLockError::Error(error)) => return Err(error.into()),
                }
                if path.metadata()?.modified()?.elapsed().unwrap_or_default()
                    < Duration::from_hours(24)
                {
                    continue;
                }
            }
            fs::remove_dir_all(path)?;
        }
        NamedTempFile::new_in(root)?.persist(stamp)?;
        Ok(())
    }

    fn load(&self) -> Result<Job> {
        ensure!(self.0.symlink_metadata()?.is_dir(), "invalid job directory");
        let lease = File::open(self.0.join("lease"))?;
        let active = match lease.try_lock_shared() {
            Ok(()) => false,
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(error)) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        File::open(self.0.join("state"))?
            .take(1024 * 1024)
            .read_to_end(&mut bytes)?;
        let mut job: Job = serde_json::from_slice(&bytes)?;
        ensure!(
            self.0.file_name() == Some(job.id.as_ref()),
            "inconsistent job id"
        );
        if !active && job.state == State::Running {
            job.state = State::Failed { exit_code: None };
        }
        Ok(job)
    }

    pub(crate) fn list() -> Result<Vec<Job>> {
        let mut jobs = Vec::new();
        for entry in fs::read_dir(Self::directory()?)? {
            let entry = entry?;
            if !Self::valid(&entry.file_name().to_string_lossy()) || !entry.file_type()?.is_dir() {
                continue;
            }
            match Self(entry.path()).load() {
                Ok(job) if job.state == State::Running => jobs.push(job),
                Ok(_) => (),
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

    pub(crate) fn info(id: &str) -> Result<Job> {
        Self::open(id)?
            .load()
            .map_err(|error| Self::lookup_error(id, error))
    }

    fn lookup_error(id: &str, error: anyhow::Error) -> anyhow::Error {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            error.context(super::NoSuchJob(id.to_owned()))
        } else {
            error
        }
    }

    pub(crate) fn stop(id: &str) -> Result<()> {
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

    pub(crate) fn wait(id: &str) -> Result<Job> {
        let store = Self::open(id)?;
        let lease = File::open(store.0.join("lease"))
            .map_err(|error| Self::lookup_error(id, error.into()))?;
        lease.lock_shared()?;
        store.load().map_err(|error| Self::lookup_error(id, error))
    }
}
