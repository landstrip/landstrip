// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::io;

use super::Retained;

impl Retained<'_> {
    /// Closes every descriptor the launcher left open, except standard
    /// streams, so that the tool cannot reach them.
    ///
    /// # Errors
    ///
    /// Returns an error if an inherited descriptor is a standard stream or
    /// also listed as close-on-exec, or if a descriptor cannot be changed.
    pub fn close_others(&self) -> io::Result<()> {
        const FIRST: u32 = 3;

        self.prepare()?;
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
}
