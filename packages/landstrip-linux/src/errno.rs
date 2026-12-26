// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Conversions between kernel errno types used by the Linux interfaces.

use std::io;
use syscalls::Errno;

/// Conversions between `syscalls::Errno`, `nix` errno values, and `io::Error`.
pub trait ErrnoExt: Sized {
    /// Returns the errno value as a negative syscall return value.
    fn negated(self) -> u64;

    /// Converts a `nix` errno into this errno type.
    fn from_nix(errno: nix::errno::Errno) -> Self;

    /// Extracts the raw OS error from `error`, or returns `fallback` when it
    /// does not carry a positive errno.
    fn from_io(error: &io::Error, fallback: Self) -> Self;

    /// Returns the pending OS error, or `fallback` when none is available.
    fn last_os(fallback: Self) -> Self;

    /// Converts this errno into an `io::Error`.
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
