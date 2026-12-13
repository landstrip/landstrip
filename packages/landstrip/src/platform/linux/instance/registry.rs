// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Running sandboxes as the service finds them from outside. Only launchers
//! of the calling user in the service's own PID namespace count, so a
//! process inside a sandbox, which lives in a namespace below, cannot pose as
//! one.

use super::InstanceRecord;
use crate::platform::linux::placement::cgroup::{Cgroup, Usage};
use anyhow::{Context, anyhow};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::Signal;
use nix::unistd::{Pid, Uid, geteuid};
use std::fs::{self, File};
use std::io;
use std::iter;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Why a lookup found no instance.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LookupError {
    #[error("no running instance is named {0}")]
    NoSuchInstance(String),
    #[error("the process is not in a Landstrip sandbox")]
    NotSandboxed,
    #[error("the file descriptor does not refer to a process")]
    NotProcess,
    #[error("the process has exited")]
    Exited,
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
        // SAFETY: pidfd_open(2) takes a PID and flags and returns a new
        // close-on-exec descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = RawFd::try_from(fd).map_err(io::Error::other)?;
        // SAFETY: the kernel returned a new descriptor that nothing else owns.
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd) };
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
        fs::read_to_string(self.dir().join("status"))?
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .and_then(|ppid| ppid.trim().parse().ok())
            .map(Pid::from_raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "status names no parent"))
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

    fn signal(&self, signal: Signal) -> io::Result<()> {
        // SAFETY: pidfd_send_signal(2) reads no siginfo when it is null.
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                signal as libc::c_int,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The record this process published as a launcher, if any.
    fn published(&self) -> Option<InstanceRecord> {
        fs::read_dir(self.dir().join("fd"))
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| {
                fs::read_link(entry.path())
                    .is_ok_and(|target| InstanceRecord::is_published_link(target.as_os_str()))
            })
            .filter_map(|entry| File::open(entry.path()).ok())
            .find_map(|file| match InstanceRecord::read_published(file) {
                Ok(record) if record.launcher_pid == self.pid.as_raw() => Some(record),
                Ok(_) => None,
                Err(error) => {
                    log::debug!("launcher {}: {error:#}", self.pid);
                    None
                }
            })
    }
}

/// A sandbox whose launcher still runs, with the record it published.
pub(crate) struct Running {
    record: InstanceRecord,
    launcher: Process,
}

impl Running {
    pub(crate) const fn record(&self) -> &InstanceRecord {
        &self.record
    }

    fn cgroup(&self) -> anyhow::Result<Option<Cgroup>> {
        self.record.cgroup.as_deref().map(Cgroup::named).transpose()
    }

    /// Resource use, for a sandbox placed in a cgroup.
    pub(crate) fn usage(&self) -> anyhow::Result<Option<Usage>> {
        Ok(self.cgroup()?.map(|cgroup| cgroup.usage()))
    }

    /// Kill namespace init, which takes the whole sandbox with it.
    pub(crate) fn kill(&self) -> Result<(), LookupError> {
        let init =
            Process::open(Pid::from_raw(self.record.init_pid)).map_err(|_| LookupError::Exited)?;
        // The pidfd pins init before the check that it is still the
        // launcher's child.
        if init.parent().ok() != Some(self.launcher.pid) || !self.launcher.is_alive() {
            return Err(LookupError::Exited);
        }
        init.signal(Signal::SIGKILL)
            .with_context(|| format!("kill instance {}", self.record.id.as_str()))?;
        Ok(())
    }
}

/// The launchers visible to the service.
pub(crate) struct Registry {
    uid: Uid,
    namespace: NamespaceId,
}

impl Registry {
    pub(crate) fn open() -> anyhow::Result<Self> {
        Ok(Self {
            uid: geteuid(),
            namespace: NamespaceId::of(Path::new("/proc/self/ns/pid"))
                .context("inspect the service's PID namespace")?,
        })
    }

    /// The record `process` published, if it is a launcher this registry
    /// trusts and, given `init`, the parent of that namespace init.
    fn record_of(&self, process: &Process, init: Option<Pid>) -> Option<InstanceRecord> {
        if process.owner().ok()? != self.uid || process.namespace().ok()? != self.namespace {
            return None;
        }
        process
            .published()
            .filter(|record| init.is_none_or(|init| record.init_pid == init.as_raw()))
    }

    /// Running instances, oldest first.
    pub(crate) fn list(&self) -> anyhow::Result<Vec<Running>> {
        let mut running = Vec::new();
        for entry in fs::read_dir("/proc").context("list processes")? {
            let entry = entry.context("list processes")?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
                .map(Pid::from_raw)
            else {
                continue;
            };
            // Processes exit during the scan, and those of other users are
            // closed to it.
            let Ok(launcher) = Process::open(pid) else {
                continue;
            };
            if let Some(record) = self.record_of(&launcher, None) {
                running.push(Running { record, launcher });
            }
        }
        running.sort_by_key(|running| running.record.started_usec);
        Ok(running)
    }

    pub(crate) fn find(&self, id: &str) -> Result<Running, LookupError> {
        self.list()?
            .into_iter()
            .find(|running| running.record.id.as_str() == id)
            .ok_or_else(|| LookupError::NoSuchInstance(id.to_owned()))
    }

    /// The instance a process runs in. Its ancestors lead up to namespace
    /// init, whose parent is the launcher; a sandboxed process can neither
    /// change its parent nor leave the PID namespace.
    pub(crate) fn identify(&self, pidfd: OwnedFd) -> Result<Running, LookupError> {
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
            if let Some(record) = self.record_of(&parent, Some(child.pid)) {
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
        if let Some(cgroup) = running.cgroup()? {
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
