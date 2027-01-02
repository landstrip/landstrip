// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Descriptor isolation for a process that is about to start a tool.

use std::io;
use std::os::fd::RawFd;

#[cfg_attr(target_os = "linux", path = "host/linux/descriptors.rs")]
#[cfg_attr(target_os = "macos", path = "host/apple/descriptors.rs")]
mod host;

/// The descriptors a process keeps when it closes every other one.
///
/// An inherited descriptor is writable regardless of the sandbox profile.
/// All listed descriptors are borrowed and must remain open until exec.
#[derive(Clone, Copy, Debug)]
pub struct Retained<'a> {
    /// Marked close-on-exec: they survive long enough to report an `exec`
    /// that never happened, and the kernel drops them the instant the tool
    /// starts.
    pub until_exec: &'a [RawFd],
    /// Kept by the tool. They explicitly grant capabilities outside the
    /// filesystem and network policy.
    pub inherited: &'a [RawFd],
}

impl Retained<'_> {
    fn prepare(&self) -> io::Result<()> {
        if self
            .inherited
            .iter()
            .any(|fd| *fd < 3 || self.until_exec.contains(fd))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid inherited descriptor",
            ));
        }
        for &fd in self.until_exec {
            Self::set_cloexec(fd, true)?;
        }
        for &fd in self.inherited {
            Self::set_cloexec(fd, false)?;
        }
        Ok(())
    }

    fn set_cloexec(fd: RawFd, enabled: bool) -> io::Result<()> {
        // SAFETY: fcntl(2) copies scalar arguments only.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }

        let flags = if enabled {
            flags | libc::FD_CLOEXEC
        } else {
            flags & !libc::FD_CLOEXEC
        };
        // SAFETY: fcntl(2) copies scalar arguments only.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
