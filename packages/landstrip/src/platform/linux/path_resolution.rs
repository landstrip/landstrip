// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use bitflags::bitflags;
use linux_raw_sys::general::{
    RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS,
    RESOLVE_NO_XDEV, open_how,
};
use nix::fcntl::OFlag;
use std::ffi::CStr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use syscalls::{Errno, Sysno};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SymlinkMode {
    Follow,
    NoFollow,
}

impl SymlinkMode {
    pub(crate) const fn from_follow(follow: bool) -> Self {
        if follow { Self::Follow } else { Self::NoFollow }
    }

    pub(crate) const fn follows(self) -> bool {
        matches!(self, Self::Follow)
    }
}

bitflags! {
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct ResolveFlags: u64 {
        const NO_XDEV = RESOLVE_NO_XDEV as u64;
        const NO_MAGICLINKS = RESOLVE_NO_MAGICLINKS as u64;
        const NO_SYMLINKS = RESOLVE_NO_SYMLINKS as u64;
        const BENEATH = RESOLVE_BENEATH as u64;
        const IN_ROOT = RESOLVE_IN_ROOT as u64;
        const CACHED = RESOLVE_CACHED as u64;
    }
}

impl ResolveFlags {
    pub(crate) const fn has_no_symlinks(self) -> bool {
        self.contains(Self::NO_SYMLINKS)
    }

    pub(super) const fn is_beneath(self) -> bool {
        self.contains(Self::BENEATH)
    }

    pub(super) const fn is_scoped(self) -> bool {
        self.intersects(Self::BENEATH.union(Self::IN_ROOT))
    }

    pub(crate) const fn is_valid(self) -> bool {
        Self::from_bits(self.bits()).is_some() && !self.contains(Self::BENEATH.union(Self::IN_ROOT))
    }
}

pub(crate) fn openat2(dir: RawFd, path: &CStr, how: &open_how) -> Result<OwnedFd, Errno> {
    // SAFETY: path is NUL-terminated and how points to the exact kernel layout.
    let fd = unsafe {
        syscalls::syscall!(
            Sysno::openat2,
            dir,
            path.as_ptr(),
            std::ptr::from_ref(how),
            size_of::<open_how>()
        )
    }?;
    // SAFETY: openat2 returned a new descriptor owned by this caller.
    Ok(unsafe { OwnedFd::from_raw_fd(RawFd::try_from(fd).map_err(|_| Errno::EMFILE)?) })
}

/// Pin a path for inspection without opening it for I/O.
pub(super) fn probe(
    dir: RawFd,
    path: &CStr,
    flags: OFlag,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    openat2(
        dir,
        path,
        &open_how {
            flags: u64::from(
                (OFlag::O_PATH | OFlag::O_CLOEXEC | flags)
                    .bits()
                    .cast_unsigned(),
            ),
            mode: 0,
            resolve: resolve.bits(),
        },
    )
}
