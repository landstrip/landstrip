// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Process status and descriptor helpers.

use nix::unistd::Pid;
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::Path;

/// Opens a pidfd for `pid` with the given `pidfd_open` flags.
///
/// # Errors
///
/// Returns the kernel error, such as `ESRCH` for a missing process or `EINVAL`
/// for unsupported flags, or an error when the descriptor cannot be converted.
pub fn open_pidfd(pid: Pid, flags: libc::c_uint) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes only scalar arguments.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
