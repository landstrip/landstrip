// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::io;
use std::os::fd::RawFd;

use super::Retained;

const FIRST_INHERITED_FD: RawFd = 3;

impl Retained<'_> {
    /// Closes every descriptor the launcher left open, except standard
    /// streams, so that the tool cannot reach them.
    ///
    /// # Errors
    ///
    /// Returns an error if an inherited descriptor is a standard stream or
    /// also listed as close-on-exec, or if a descriptor cannot be changed.
    pub fn close_others(&self) -> io::Result<()> {
        const FALLBACK_FD_LIMIT: RawFd = 1_048_576;

        self.prepare()?;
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
            return Ok(());
        }

        for fd in FIRST_INHERITED_FD..Self::open_fd_limit(FALLBACK_FD_LIMIT) {
            if !retained(fd) {
                unsafe { libc::close(fd) };
            }
        }
        Ok(())
    }

    fn open_fd_limit(fallback: RawFd) -> RawFd {
        let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        if limit < i64::from(FIRST_INHERITED_FD) {
            return fallback;
        }
        RawFd::try_from(limit).map_or(fallback, |limit| limit.min(fallback))
    }
}
