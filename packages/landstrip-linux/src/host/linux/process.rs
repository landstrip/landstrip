// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Process status and descriptor helpers.

use nix::sys::signal::{self, Signal};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use rustix::process::{PidfdFlags, pidfd_open};
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::path::Path;

/// Process-identifier operations shared by the Linux sandbox backends.
pub trait PidExt {
    /// Opens a pidfd for the process with the given `pidfd_open` flags.
    ///
    /// # Errors
    ///
    /// Returns the kernel error, such as `ESRCH` for a missing process or
    /// `EINVAL` for unsupported flags.
    fn open_pidfd(self, flags: PidfdFlags) -> io::Result<OwnedFd>;

    /// Waits until the child exits or is terminated by a signal.
    ///
    /// # Errors
    ///
    /// Returns the kernel error from `waitpid`.
    fn wait_for_init(self) -> nix::Result<WaitStatus>;

    /// Kills the child if it is still alive and reaps its exit status.
    ///
    /// # Errors
    ///
    /// Returns the kernel error from `waitpid` or `kill`.
    fn kill_and_reap(self) -> nix::Result<()>;
}

impl PidExt for Pid {
    fn open_pidfd(self, flags: PidfdFlags) -> io::Result<OwnedFd> {
        let pid = rustix::process::Pid::from_raw(self.as_raw())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
        pidfd_open(pid, flags).map_err(io::Error::from)
    }

    fn wait_for_init(self) -> nix::Result<WaitStatus> {
        loop {
            match waitpid(self, None) {
                Ok(status @ (WaitStatus::Exited(..) | WaitStatus::Signaled(..))) => {
                    return Ok(status);
                }
                Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error),
            }
        }
    }

    fn kill_and_reap(self) -> nix::Result<()> {
        // Do not signal a PID that is no longer our child.
        loop {
            match waitpid(self, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => break,
                Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..))
                | Err(nix::errno::Errno::ECHILD) => return Ok(()),
                Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error),
            }
        }
        match signal::kill(self, Signal::SIGKILL) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => self.wait_for_init().map(drop),
            Err(error) => Err(error),
        }
    }
}

/// A snapshot of `/proc/PID/status`. Linux truncates Name in bytes, so
/// decode only the individual fields that should contain ASCII.
pub struct ProcessStatus(Vec<u8>);

impl ProcessStatus {
    /// Reads and parses a `/proc/PID/status` file.
    ///
    /// # Errors
    ///
    /// Returns the error from reading `path`.
    pub fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        fs::read(path).map(Self)
    }

    /// Returns the UTF-8 value of the status field named `key`, trimmed of
    /// surrounding ASCII whitespace.
    #[must_use]
    pub fn field(&self, key: &[u8]) -> Option<&str> {
        let value = self
            .0
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(key))?;
        std::str::from_utf8(value.trim_ascii()).ok()
    }

    /// The last ID is the one visible in the task's own PID namespace.
    #[must_use]
    pub fn namespace_id(&self, key: &[u8]) -> Option<NonZeroU32> {
        self.field(key)?
            .split_ascii_whitespace()
            .next_back()?
            .parse()
            .ok()
    }

    /// Returns the parent PID reported by `/proc/PID/status`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the status file cannot be read, or
    /// `InvalidData` when the `PPid` field is missing or malformed.
    pub fn parent_of(pid: Pid) -> io::Result<Pid> {
        Self::read(format!("/proc/{pid}/status"))?
            .field(b"PPid:")
            .and_then(|value| value.parse().ok())
            .map(Pid::from_raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid PPid in status"))
    }
}
