// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! OS-specific sandbox implementations that enforce a lowered policy.
//!
//! The CLI uses the same sandbox operations on every target.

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
pub(crate) use linux::resume_if_requested;
#[cfg(target_os = "windows")]
pub(crate) use windows::{
    Pipe, RESTRICTED_USER_RUNNER, manage as manage_windows, run_worker, serve_pipe,
};

use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::outcome::DoctorReport;
#[cfg(any(linux_supported, target_os = "macos", windows))]
use crate::protocol::outcome::SandboxPlatform;
#[cfg(unix)]
use crate::protocol::socket::Socket;
use anyhow::Result;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::RawFd;
use std::path::Path;
use std::str::FromStr;
use strum::VariantNames;

#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    serde::Deserialize,
    serde::Serialize,
    strum::AsRefStr,
    strum::Display,
    strum::EnumString,
    VariantNames,
)]
#[strum(serialize_all = "kebab-case")]
#[serde(rename_all = "camelCase")]
pub(crate) enum Shield {
    #[cfg(target_os = "macos")]
    Seatbelt,
    #[cfg(not(any(windows, target_os = "macos")))]
    Container,
    #[cfg(linux_supported)]
    Machine,
    #[cfg(linux_supported)]
    #[strum(serialize = "container,machine")]
    #[serde(rename = "container,machine")]
    ContainerMachine,
    #[cfg(linux_supported)]
    #[strum(serialize = "machine,container")]
    #[serde(rename = "machine,container")]
    MachineContainer,
    #[cfg(windows)]
    #[strum(serialize = "appcontainer")]
    AppContainer,
    #[cfg(windows)]
    RestrictedUser,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NativeSandbox {
    pub(crate) shield: Shield,
}

impl FromStr for NativeSandbox {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let shield = value
            .parse()
            .map_err(|_| format!("expected one of: {}", Shield::VARIANTS.join(" or ")))?;
        Ok(Self { shield })
    }
}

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
    /// Check whether this shield accepts the lowered policy.
    fn validate(&self, policy: &AccessPolicy) -> crate::error::Result<()>;

    fn probe(&self) -> Result<()>;

    /// Check the policy and any host prerequisites for this shield.
    fn check(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        self.validate(policy)?;
        self.probe().map_err(|error| {
            error
                .downcast::<Error>()
                .unwrap_or_else(|cause| Error::sandbox_setup(cause.into_boxed_dyn_error()))
        })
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

#[cfg(any(linux_supported, target_os = "macos", windows))]
fn doctor_report(platform: SandboxPlatform, result: anyhow::Result<()>) -> DoctorReport {
    DoctorReport::new(platform, result.err().map(|error| format!("{error:#}")))
}
