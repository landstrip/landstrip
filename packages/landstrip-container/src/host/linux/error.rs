// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Broker errors and their syscall result type.

use landstrip_linux::errno::ErrnoExt;
use std::io;
use syscalls::Errno;

/// Errors returned by container mediation operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{self:?}")]
pub enum BrokerError {
    /// The socket address family is not supported by the policy.
    AddressFamilyNotSupported,
    /// A guest address could not be read or written.
    BadAddress,
    /// The descriptor does not identify a valid target.
    BadFileDescriptor,
    /// A guest pointer or argument is invalid.
    InvalidAddress,
    /// A path or name exceeds the kernel limit.
    NameTooLong,
    /// The policy denies the requested operation.
    PolicyDenied,
    /// The kernel system call failed with the given error number.
    #[error("SystemCall {{ errno: {} }}", errno.into_raw())]
    SystemCall {
        /// The errno returned by the system call.
        errno: Errno,
    },
}

impl BrokerError {
    /// Constructs a system call error from an errno.
    #[must_use]
    pub const fn syscall(errno: Errno) -> Self {
        Self::SystemCall { errno }
    }

    pub(super) const fn errno(self) -> Errno {
        match self {
            Self::PolicyDenied => Errno::EACCES,
            Self::AddressFamilyNotSupported => Errno::EAFNOSUPPORT,
            Self::InvalidAddress => Errno::EINVAL,
            Self::BadFileDescriptor => Errno::EBADF,
            Self::BadAddress => Errno::EFAULT,
            Self::NameTooLong => Errno::ENAMETOOLONG,
            Self::SystemCall { errno } => errno,
        }
    }
}

impl From<nix::errno::Errno> for BrokerError {
    fn from(errno: nix::errno::Errno) -> Self {
        Self::syscall(Errno::from_nix(errno))
    }
}

impl From<Errno> for BrokerError {
    fn from(errno: Errno) -> Self {
        Self::syscall(errno)
    }
}

impl From<io::Error> for BrokerError {
    fn from(error: io::Error) -> Self {
        Self::syscall(Errno::from_io(&error, Errno::EIO))
    }
}

impl From<std::ffi::NulError> for BrokerError {
    fn from(_: std::ffi::NulError) -> Self {
        Self::InvalidAddress
    }
}

impl From<std::str::Utf8Error> for BrokerError {
    fn from(_: std::str::Utf8Error) -> Self {
        Self::InvalidAddress
    }
}

impl From<std::num::TryFromIntError> for BrokerError {
    fn from(_: std::num::TryFromIntError) -> Self {
        Self::InvalidAddress
    }
}

/// Result type for broker operations.
pub type SysResult<T> = std::result::Result<T, BrokerError>;
