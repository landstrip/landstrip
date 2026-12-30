// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Running sandboxes as the service finds them from outside. Only launchers
//! of the calling user in the service's own PID namespace count, so a
//! process inside a sandbox, which lives in a namespace below, cannot pose as
//! one.

use super::InstanceRecord;
use crate::placement::cgroup::{Cgroup, Usage};
use crate::process::{PidExt, ProcessStatus};
use anyhow::{Context, anyhow};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::unistd::{Pid, Uid, geteuid};
use rustix::process::{PidfdFlags, Signal, pidfd_send_signal};
use std::fs::{self, File};
use std::io;
use std::iter;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Why a lookup found no instance.
#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    /// No visible launcher has the requested instance name.
    #[error("no running instance is named {0}")]
    NoSuchInstance(String),
    /// The process is outside any Landstrip sandbox.
    #[error("the process is not in a Landstrip sandbox")]
    NotSandboxed,
    /// The descriptor does not refer to a process.
    #[error("the file descriptor does not refer to a process")]
    NotProcess,
    /// The process or its launcher has exited.
    #[error("the process has exited")]
    Exited,
    /// The lookup failed for another reason.
    #[error(transparent)]
    Failed(#[from] anyhow::Error),
}

/// One PID namespace, by the inode of its `/proc/PID/ns/pid` link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NamespaceId {
    dev: u64,
    ino: u64,
}

impl NamespaceId {
    fn of(link: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(link)?;
        Ok(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        })
    }
}

/// A process pinned by a pidfd. Its PID names no other process while the
/// pidfd is open and the process has not exited.
struct Process {
    pid: Pid,
    pidfd: OwnedFd,
}

impl Process {
    fn open(pid: Pid) -> io::Result<Self> {
        let pidfd = pid.open_pidfd(PidfdFlags::empty())?;
        Ok(Self { pid, pidfd })
    }

    /// Take a pidfd from a client.
    fn adopt(pidfd: OwnedFd) -> Result<Self, LookupError> {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
            .context("read file descriptor info")?;
        let pid = info
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse::<i32>().ok())
            .ok_or(LookupError::NotProcess)?;
        match pid {
            -1 => Err(LookupError::Exited),
            // The process is in no PID namespace at or below the service's.
            0 => Err(LookupError::NotSandboxed),
            pid => Ok(Self {
                pid: Pid::from_raw(pid),
                pidfd,
            }),
        }
    }

    fn dir(&self) -> PathBuf {
        Path::new("/proc").join(self.pid.to_string())
    }

    fn parent(&self) -> io::Result<Pid> {
        ProcessStatus::parent_of(self.pid)
    }

    fn namespace(&self) -> io::Result<NamespaceId> {
        NamespaceId::of(&self.dir().join("ns/pid"))
    }

    fn owner(&self) -> io::Result<Uid> {
        Ok(Uid::from_raw(fs::metadata(self.dir())?.uid()))
    }

    /// A pidfd polls readable once its process has exited.
    fn is_alive(&self) -> bool {
        let mut fds = [PollFd::new(self.pidfd.as_fd(), PollFlags::POLLIN)];
        poll(&mut fds, PollTimeout::ZERO).is_ok_and(|ready| ready == 0)
    }

    /// The record this process published as a launcher and its sealed size, if any.
    fn published(&self) -> Option<(InstanceRecord, u64)> {
        fs::read_dir(self.dir().join("fd"))
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| {
                fs::read_link(entry.path())
                    .is_ok_and(|target| InstanceRecord::is_published_link(target.as_os_str()))
            })
            .filter_map(|entry| File::open(entry.path()).ok())
            .find_map(|file| match InstanceRecord::read_published(file) {
                Ok((record, bytes)) if record.launcher_pid == self.pid.as_raw() => {
                    Some((record, bytes))
                }
                Ok(_) => None,
                Err(error) => {
                    tracing::debug!(
                        launcher_pid = self.pid.as_raw(), error = %format_args!("{error:#}"),
                        "read instance record"
                    );
                    None
                }
            })
    }
}

/// A sandbox whose launcher still runs, with the record it published.
pub struct Running {
    record: InstanceRecord,
    launcher: Process,
}

impl Running {
    /// Returns the record published by the launcher.
    #[must_use]
    pub const fn record(&self) -> &InstanceRecord {
        &self.record
    }

    /// Resource use, for a sandbox placed in a cgroup.
    #[must_use]
    pub fn usage(&self) -> Option<Usage> {
        self.record.placement.cgroup().map(Cgroup::usage)
    }

    /// Kill namespace init, which takes the whole sandbox with it.
    ///
    /// # Errors
    ///
    /// Returns an error when init has exited, the launcher no longer matches,
    /// or the kill signal cannot be sent.
    pub fn kill(&self) -> Result<(), LookupError> {
        let init =
            Process::open(Pid::from_raw(self.record.init_pid)).map_err(|_| LookupError::Exited)?;
        // The pidfd pins init before the check that it is still the
        // launcher's child.
        if init.parent().ok() != Some(self.launcher.pid) || !self.launcher.is_alive() {
            return Err(LookupError::Exited);
        }
        pidfd_send_signal(&init.pidfd, Signal::KILL)
            .map_err(io::Error::from)
            .with_context(|| format!("kill instance {}", self.record.id.as_str()))?;
        Ok(())
    }
}

/// The launchers visible to the service.
pub struct Registry {
    uid: Uid,
    namespace: NamespaceId,
}

impl Registry {
    /// Opens a registry scoped to the current user and PID namespace.
    ///
    /// # Errors
    ///
    /// Returns an error when the service's PID namespace cannot be inspected.
    pub fn open() -> anyhow::Result<Self> {
        Ok(Self {
            uid: geteuid(),
            namespace: NamespaceId::of(Path::new("/proc/self/ns/pid"))
                .context("inspect the service's PID namespace")?,
        })
    }

    /// Returns a trusted launcher's published record and size. If `init` is
    /// supplied, the record must name that init PID.
    fn record_of(&self, process: &Process, init: Option<Pid>) -> Option<(InstanceRecord, u64)> {
        if process.owner().ok()? != self.uid || process.namespace().ok()? != self.namespace {
            return None;
        }
        process
            .published()
            .filter(|(record, _)| init.is_none_or(|init| record.init_pid == init.as_raw()))
    }

    /// Pin only the launcher currently being examined. Listing many instances
    /// must not require a separate open pidfd for every result.
    fn scan(&self) -> anyhow::Result<impl Iterator<Item = anyhow::Result<(Running, u64)>>> {
        let entries = fs::read_dir("/proc").context("list processes")?;
        Ok(entries.filter_map(|entry| {
            let entry = match entry.context("list processes") {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error)),
            };
            let pid = Pid::from_raw(entry.file_name().to_str()?.parse().ok()?);
            // Processes can exit during the scan or belong to another user.
            let launcher = Process::open(pid).ok()?;
            let (record, bytes) = self.record_of(&launcher, None)?;
            Some(Ok((Running { record, launcher }, bytes)))
        }))
    }

    /// Running instances, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error when the process scan fails.
    pub fn list(&self) -> anyhow::Result<Vec<InstanceRecord>> {
        self.list_bounded(u64::MAX)
    }

    /// Running instances, oldest first. `budget` limits the sum of sealed
    /// record sizes in bytes, not the size of the serialized reply.
    ///
    /// # Errors
    ///
    /// Returns an error when the process scan fails or the records exceed
    /// the budget.
    pub fn list_bounded(&self, mut budget: u64) -> anyhow::Result<Vec<InstanceRecord>> {
        let mut records = Vec::new();
        for running in self.scan()? {
            let (running, bytes) = running?;
            budget = budget
                .checked_sub(bytes)
                .context("instance list exceeds the byte budget")?;
            records.push(running.record);
        }
        records.sort_unstable_by_key(|record| record.started_usec);
        Ok(records)
    }

    /// Finds the running instance named `id`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::NoSuchInstance`] when no matching launcher is
    /// visible, or an error when the instance scan fails.
    pub fn find(&self, id: &str) -> Result<Running, LookupError> {
        for running in self.scan()? {
            let (running, _) = running?;
            if running.record.id.as_str() == id {
                return Ok(running);
            }
        }
        Err(LookupError::NoSuchInstance(id.to_owned()))
    }

    /// The instance a process runs in. Its ancestors lead up to namespace
    /// init, whose parent is the launcher; a sandboxed process can neither
    /// change its parent nor leave the PID namespace.
    /// Finds the running instance containing the process pinned by `pidfd`.
    ///
    /// # Errors
    ///
    /// Returns an error when `pidfd` does not refer to a process, the process
    /// is not sandboxed, its launcher exited, or its ancestry cannot be
    /// verified.
    pub fn identify(&self, pidfd: OwnedFd) -> Result<Running, LookupError> {
        let target = Process::adopt(pidfd)?;
        if target
            .namespace()
            .is_ok_and(|namespace| namespace == self.namespace)
        {
            return Err(LookupError::NotSandboxed);
        }
        // The processes between the target and the launcher.
        let mut ancestors: Vec<Process> = Vec::new();
        let running = loop {
            let child = ancestors.last().unwrap_or(&target);
            let ppid = child.parent().map_err(|_| Self::vanished(&target))?;
            if ppid.as_raw() == 0 {
                return Err(LookupError::NotSandboxed);
            }
            let parent = Process::open(ppid).map_err(|_| Self::vanished(&target))?;
            if let Some((record, _)) = self.record_of(&parent, Some(child.pid)) {
                break Running {
                    record,
                    launcher: parent,
                };
            }
            if parent
                .namespace()
                .is_ok_and(|namespace| namespace == self.namespace)
            {
                return Err(LookupError::NotSandboxed);
            }
            ancestors.push(parent);
        };
        Self::confirm(&target, &ancestors, &running)?;
        Ok(running)
    }

    /// Check, with every process pinned, that the ancestry read one step at
    /// a time still holds, so that no PID was reused during the walk.
    fn confirm(
        target: &Process,
        ancestors: &[Process],
        running: &Running,
    ) -> Result<(), LookupError> {
        let children = iter::once(target).chain(ancestors);
        let parents = ancestors.iter().chain([&running.launcher]);
        for (child, parent) in children.zip(parents) {
            if child.parent().ok() != Some(parent.pid) {
                return Err(Self::vanished(target));
            }
        }
        let mut pinned = iter::once(target)
            .chain(ancestors)
            .chain([&running.launcher]);
        if !pinned.all(Process::is_alive) {
            return Err(Self::vanished(target));
        }
        if let Some(cgroup) = running.record.placement.cgroup() {
            let actual = Cgroup::of_process(target.pid)?;
            if !cgroup.encloses(&actual) {
                return Err(anyhow!(
                    "process {} of instance {} is in cgroup {}, outside {}",
                    target.pid,
                    running.record.id.as_str(),
                    actual.name().display(),
                    cgroup.name().display()
                )
                .into());
            }
        }
        Ok(())
    }

    /// The error for a process tree that changed during a lookup.
    fn vanished(target: &Process) -> LookupError {
        if target.is_alive() {
            anyhow!("the process tree changed during the lookup").into()
        } else {
            LookupError::Exited
        }
    }
}
