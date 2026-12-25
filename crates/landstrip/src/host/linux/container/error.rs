// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use landstrip_linux::errno::ErrnoExt;
use std::io;
use syscalls::Errno;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{self:?}")]
pub(crate) enum BrokerError {
    AddressFamilyNotSupported,
    BadAddress,
    BadFileDescriptor,
    InvalidAddress,
    NameTooLong,
    PolicyDenied,
    #[error("SystemCall {{ errno: {} }}", errno.into_raw())]
    SystemCall {
        errno: Errno,
    },
}

impl BrokerError {
    pub(crate) const fn syscall(errno: Errno) -> Self {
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

pub(crate) type SysResult<T> = std::result::Result<T, BrokerError>;
