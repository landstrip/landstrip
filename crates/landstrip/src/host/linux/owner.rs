// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Owner;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use std::io;

impl Owner {
    pub(in crate::jobs) fn open(pid: u32) -> io::Result<Self> {
        let pid = Pid::from_raw(i32::try_from(pid).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        Ok(Self(pidfd_open(pid, PidfdFlags::empty())?))
    }
}
