// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use linux_raw_sys::general::open_how;
use std::ffi::CStr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use syscalls::{Errno, Sysno};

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
