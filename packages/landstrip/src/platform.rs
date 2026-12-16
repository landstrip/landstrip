// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! OS-specific sandbox implementations that enforce a lowered policy.
//!
//! The CLI selects one backend and uses the same operations on every target.

#[cfg(not(any(linux_supported, target_os = "macos", target_os = "windows")))]
mod fallback;
#[cfg(linux_supported)]
pub(crate) mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(linux_supported, target_os = "macos"))]
mod unix;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(linux_supported)]
pub(crate) use linux::{Backend as LinuxBackend, resume_if_requested};

#[cfg(not(any(linux_supported, target_os = "macos", target_os = "windows")))]
pub(crate) use fallback::NativeSandbox;
#[cfg(target_os = "macos")]
pub(crate) use macos::NativeSandbox;
#[cfg(target_os = "windows")]
pub(crate) use windows::{
    NativeSandbox, Pipe, RESTRICTED_USER_RUNNER, manage as manage_windows, run_worker, serve_pipe,
};

use crate::policy::AccessPolicy;
use crate::protocol::outcome::DoctorReport;
#[cfg(any(linux_supported, target_os = "macos"))]
use crate::protocol::outcome::SandboxPlatform;
#[cfg(unix)]
use crate::protocol::socket::Socket;
use anyhow::Result;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::RawFd;
use std::path::Path;

#[cfg(target_os = "windows")]
#[derive(Debug)]
pub(crate) enum WindowsCommand {
    Install {
        restricted_accounts: u16,
        unrestricted_accounts: u16,
        proxy_port_low: u16,
        proxy_port_high: u16,
        requesting_sid: Option<String>,
    },
    PrepareAppContainer,
    Status,
    Uninstall,
}

pub(crate) trait Sandbox: Sync {
    /// Check whether this backend accepts the lowered policy.
    fn validate(&self, policy: &AccessPolicy) -> crate::error::Result<()>;

    /// Check the policy and any host prerequisites for this backend.
    fn check(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        self.validate(policy)
    }

    fn doctor(&self) -> Result<DoctorReport>;

    /// Execute a command after validating its policy.
    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        #[cfg(unix)] monitor_socket: Option<&mut Socket>,
        #[cfg(unix)] inherited_fds: &[RawFd],
    ) -> Result<i32>;
}

#[cfg(any(linux_supported, target_os = "macos"))]
fn doctor_report(platform: SandboxPlatform, result: anyhow::Result<()>) -> DoctorReport {
    DoctorReport::new(platform, result.err().map(|error| format!("{error:#}")))
}
