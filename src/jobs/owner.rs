// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(any(linux_supported, target_os = "macos"))]
#[cfg_attr(linux_supported, path = "../host/linux/owner.rs")]
#[cfg_attr(target_os = "macos", path = "../host/apple/owner.rs")]
mod host;

#[cfg(any(linux_supported, target_os = "macos"))]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use std::io;
#[cfg(any(linux_supported, target_os = "macos"))]
use std::os::fd::{AsFd, OwnedFd};

#[cfg(any(linux_supported, target_os = "macos"))]
pub(super) struct Owner(OwnedFd);

#[cfg(not(any(linux_supported, target_os = "macos")))]
pub(super) struct Owner;

impl Owner {
    pub(super) fn parent() -> io::Result<u32> {
        u32::try_from(unsafe { libc::getppid() }).map_err(io::Error::other)
    }

    #[cfg(any(linux_supported, target_os = "macos"))]
    pub(super) fn exited(&self) -> io::Result<bool> {
        let mut fds = [PollFd::new(self.0.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::ZERO) {
            Ok(count) => Ok(count != 0),
            Err(nix::errno::Errno::EINTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(not(any(linux_supported, target_os = "macos")))]
impl Owner {
    pub(super) fn open(_: u32) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn exited(&self) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
