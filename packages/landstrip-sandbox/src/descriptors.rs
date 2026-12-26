// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Descriptor isolation for a process that is about to start a tool.

use std::io;
use std::os::fd::RawFd;

#[cfg(target_os = "macos")]
const FIRST_INHERITED_FD: RawFd = 3;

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
    /// Closes every descriptor the launcher left open, except standard
    /// streams, so that the tool cannot reach them.
    ///
    /// # Errors
    ///
    /// Returns an error if an inherited descriptor is a standard stream or
    /// also listed as close-on-exec, or if a descriptor cannot be changed.
    pub fn close_others(&self) -> io::Result<()> {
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
        #[cfg(target_os = "linux")]
        self.close_unlisted()?;
        #[cfg(target_os = "macos")]
        self.close_unlisted();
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

    #[cfg(target_os = "linux")]
    fn close_unlisted(&self) -> io::Result<()> {
        const FIRST: u32 = 3;

        let mut retained: Vec<u32> = self
            .until_exec
            .iter()
            .chain(self.inherited)
            .filter_map(|fd| u32::try_from(*fd).ok())
            .filter(|fd| *fd >= FIRST)
            .collect();
        retained.sort_unstable();
        retained.dedup();

        let mut first = Some(FIRST);
        for fd in retained {
            let Some(start) = first else {
                break;
            };
            if start < fd {
                Self::close_range(start, fd - 1)?;
            }
            first = fd.checked_add(1);
        }

        if let Some(start) = first {
            Self::close_range(start, u32::MAX)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn close_range(first: u32, last: u32) -> io::Result<()> {
        // SAFETY: close_range(2) copies scalar arguments only and closes descriptors
        // in this process.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0_u32) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[cfg(target_os = "macos")]
    fn close_unlisted(&self) {
        const FALLBACK_FD_LIMIT: RawFd = 1_048_576;
        let retained = |fd| self.until_exec.contains(&fd) || self.inherited.contains(&fd);

        // Finish enumerating before closing anything, including the directory fd.
        let fds = std::fs::read_dir("/dev/fd").and_then(|entries| {
            let mut fds = Vec::new();
            for entry in entries {
                let name = entry?.file_name();
                if let Some(fd) = name.to_str().and_then(|name| name.parse::<RawFd>().ok())
                    && fd >= FIRST_INHERITED_FD
                    && !retained(fd)
                {
                    fds.push(fd);
                }
            }
            Ok(fds)
        });
        if let Ok(fds) = fds {
            for fd in fds {
                unsafe { libc::close(fd) };
            }
            return;
        }

        for fd in FIRST_INHERITED_FD..Self::open_fd_limit(FALLBACK_FD_LIMIT) {
            if !retained(fd) {
                unsafe { libc::close(fd) };
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn open_fd_limit(fallback: RawFd) -> RawFd {
        let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        if limit < i64::from(FIRST_INHERITED_FD) {
            return fallback;
        }
        RawFd::try_from(limit).map_or(fallback, |limit| limit.min(fallback))
    }
}
