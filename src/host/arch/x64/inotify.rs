// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{FlagQuery, OsResult, ProbeError, ProbeResult, fd_flags};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) fn legacy_init() -> ProbeResult<()> {
    // SAFETY: the legacy inotify_init takes no arguments.
    let fd = unsafe { libc::syscall(libc::SYS_inotify_init) }.os_result()?;
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: the successful call returns a newly owned descriptor.
    let file = unsafe { OwnedFd::from_raw_fd(fd) };
    if fd_flags(file.as_raw_fd(), FlagQuery::Descriptor)? != 0
        || fd_flags(file.as_raw_fd(), FlagQuery::Status)? & libc::O_NONBLOCK != 0
    {
        return Err(ProbeError::broken(
            "legacy inotify_init set unexpected flags",
        ));
    }
    Ok(())
}
