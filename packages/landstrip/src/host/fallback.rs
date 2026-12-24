// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Fallback platform implementation for unsupported platforms.
//!
//! Returns an error to communicate that the current operating system is not yet
//! supported by landstrip.

use super::{NativeLaunch, NativeSandbox, Sandbox};
use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::outcome::DoctorReport;
#[cfg(unix)]
use crate::protocol::socket::Socket;
use anyhow::Result;

impl Sandbox for NativeSandbox {
    fn probe(&self) -> Result<()> {
        Err(Error::PlatformUnsupported.into())
    }
    fn validate(&self, _policy: &AccessPolicy) -> crate::error::Result<()> {
        Err(Error::PlatformUnsupported)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Err(Error::PlatformUnsupported.into())
    }

    fn execute(
        &self,
        _policy: &AccessPolicy,
        _cwd: &std::path::Path,
        _tool: &std::ffi::OsStr,
        _args: &[std::ffi::OsString],
        #[cfg(unix)] _monitor_socket: &mut Option<Socket>,
        #[cfg(unix)] _inherited_fds: Vec<std::os::fd::OwnedFd>,
    ) -> Result<i32> {
        Err(Error::PlatformUnsupported.into())
    }
}

impl NativeLaunch<'_> {
    pub(crate) fn execute(self) -> Result<i32> {
        Err(Error::PlatformUnsupported.into())
    }
}
