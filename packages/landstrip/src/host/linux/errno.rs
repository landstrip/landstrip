// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::io;
use syscalls::Errno;

pub(super) trait ErrnoExt: Sized {
    fn negated(self) -> u64;
    fn from_nix(errno: nix::errno::Errno) -> Self;
    fn from_io(error: &io::Error, fallback: Self) -> Self;
    fn last_os(fallback: Self) -> Self;
    fn into_io(self) -> io::Error;
}

impl ErrnoExt for Errno {
    fn negated(self) -> u64 {
        u64::from(self.into_raw().unsigned_abs()).wrapping_neg()
    }

    fn from_nix(errno: nix::errno::Errno) -> Self {
        Self::new(errno as i32)
    }

    fn from_io(error: &io::Error, fallback: Self) -> Self {
        error
            .raw_os_error()
            .filter(|&code| code > 0)
            .map_or(fallback, Self::new)
    }

    fn last_os(fallback: Self) -> Self {
        Self::from_io(&io::Error::last_os_error(), fallback)
    }

    fn into_io(self) -> io::Error {
        io::Error::from_raw_os_error(self.into_raw())
    }
}
