// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows `AppContainer` and restricted-user sandbox backend for Landstrip.

#![cfg(target_os = "windows")]
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

mod acl;
mod appcontainer;
mod null_device;
mod pipe;
mod process;
mod restricted_user;
mod win32;

pub use pipe::Pipe;
pub use process::Native;

use anyhow::{Context, Result, bail};
use landstrip_sandbox::error::PolicyViolation;
use landstrip_sandbox::launch::{LaunchRequest, Sandbox};
use landstrip_sandbox::monitor::Monitor;
use landstrip_sandbox::policy::{AccessPolicy, ReadAccess};
use landstrip_sandbox::windows::Status;
use process::SpawnedProcess;
use std::path::Path;
use win32::ProcessToken;

/// Management commands for the Windows sandboxes.
#[derive(Debug)]
pub enum WindowsCommand {
    /// Installs the restricted-user sandbox accounts and helper.
    Install {
        /// Number of restricted accounts to prepare.
        restricted_accounts: u16,
        /// Number of unrestricted accounts to prepare.
        unrestricted_accounts: u16,
        /// First proxy port in the allowed range.
        proxy_port_low: u16,
        /// Last proxy port in the allowed range.
        proxy_port_high: u16,
        /// Optional requesting user security identifier.
        requesting_sid: Option<String>,
    },
    /// Prepares `AppContainer` lookup roots and the null device.
    PrepareAppContainer,
    /// Removes the restricted-user installation.
    Uninstall,
}

/// Name of the restricted-user worker executable.
pub const RESTRICTED_USER_RUNNER: &str = "landstrip-restricted-user-runner.exe";

/// Windows sandbox installation and status management.
pub struct Management;

impl Management {
    /// Applies a management command and returns the resulting status.
    ///
    /// # Errors
    ///
    /// Returns an error when elevation, profile management, installation, or
    /// status inspection fails.
    pub fn apply(command: &WindowsCommand) -> Result<Status> {
        match command {
            WindowsCommand::PrepareAppContainer => {
                if ProcessToken::is_current_elevated()? {
                    null_device::prepare()?;
                    appcontainer::LookupRoots::discover().prepare()?;
                } else {
                    SpawnedProcess::elevate("windows prepare-appcontainer")?;
                }
                appcontainer::probe_null_device()?;
            }
            WindowsCommand::Install {
                restricted_accounts,
                unrestricted_accounts,
                proxy_port_low,
                proxy_port_high,
                requesting_sid,
            } => restricted_user::install(
                *restricted_accounts,
                *unrestricted_accounts,
                *proxy_port_low,
                *proxy_port_high,
                requesting_sid.as_deref(),
            )?,
            WindowsCommand::Uninstall => restricted_user::uninstall()?,
        }
        Self::status()
    }

    /// Returns the current Windows sandbox status.
    ///
    /// # Errors
    ///
    /// Returns an error when the restricted-user or `AppContainer` status cannot
    /// be read.
    pub fn status() -> Result<Status> {
        Ok(restricted_user::status()?.unwrap_or_else(appcontainer::status))
    }
}

/// The restricted-user worker entry point.
pub struct Worker;

impl Worker {
    /// Runs the restricted-user worker for the request file.
    ///
    /// # Errors
    ///
    /// Returns an error when the request cannot be read or the worker fails.
    pub fn run(request: &Path) -> Result<i32> {
        restricted_user::run(request)
    }
}

/// The Windows `AppContainer` sandbox.
pub struct AppContainer;

impl Sandbox for AppContainer {
    fn probe(&self, _monitor: &'static dyn Monitor) -> Result<()> {
        appcontainer::probe_null_device()
    }

    fn validate(&self, policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        validate_common_policy(policy)?;
        appcontainer::validate_policy(policy)
    }

    fn execute(&self, policy: &AccessPolicy, launch: LaunchRequest<'_>) -> Result<i32> {
        validate_common_policy(policy)?;
        appcontainer::execute(policy, &launch)
    }
}

/// The Windows restricted-user sandbox.
pub struct RestrictedUser;

impl Sandbox for RestrictedUser {
    fn probe(&self, _monitor: &'static dyn Monitor) -> Result<()> {
        let report =
            restricted_user::status()?.context(restricted_user::Installation::NOT_INSTALLED)?;
        if let Some(error) = report.error() {
            bail!("{error}");
        }
        Ok(())
    }

    fn validate(&self, policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        validate_common_policy(policy)?;
        restricted_user::validate(&restricted_user::Installation::load_installed()?, policy)
    }

    fn execute(&self, policy: &AccessPolicy, launch: LaunchRequest<'_>) -> Result<i32> {
        validate_common_policy(policy)?;
        restricted_user::execute(
            &restricted_user::Installation::load_installed()?,
            policy,
            &launch,
        )
    }
}

fn validate_common_policy(policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
    if matches!(policy.read_access, ReadAccess::Unrestricted) {
        return Err(PolicyViolation::UnrestrictedRead.into());
    }
    let network = &policy.network_access;
    if !network.unix_socket_access().is_denied() {
        return Err(PolicyViolation::UnixSocketUnsupported.into());
    }
    if !network.is_unrestricted() && network.allows_local_binding() {
        return Err(PolicyViolation::LocalBindingUnsupported.into());
    }
    Ok(())
}
