// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use nix::unistd::Pid;
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::Path;

pub(crate) fn open_pidfd(pid: Pid, flags: libc::c_uint) -> io::Result<OwnedFd> {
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
pub(super) struct ProcessStatus(Vec<u8>);

impl ProcessStatus {
    pub(super) fn read(path: impl AsRef<Path>) -> io::Result<Self> {
        fs::read(path).map(Self)
    }

    pub(super) fn field(&self, key: &[u8]) -> Option<&str> {
        let value = self
            .0
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(key))?;
        std::str::from_utf8(value.trim_ascii()).ok()
    }

    /// The last ID is the one visible in the task's own PID namespace.
    pub(super) fn namespace_id(&self, key: &[u8]) -> Option<NonZeroU32> {
        self.field(key)?
            .split_ascii_whitespace()
            .next_back()?
            .parse()
            .ok()
    }

    pub(super) fn parent_of(pid: Pid) -> io::Result<Pid> {
        Self::read(format!("/proc/{pid}/status"))?
            .field(b"PPid:")
            .and_then(|value| value.parse().ok())
            .map(Pid::from_raw)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid PPid in status"))
    }
}
