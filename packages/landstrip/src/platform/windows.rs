// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows sandbox implementations.

mod acl;
mod appcontainer;
mod null_device;
mod pipe;
mod process;
mod restricted_user;
mod win32;

pub(crate) use pipe::{Pipe, serve_pipe};
pub(crate) use restricted_user::run_worker;

use super::{NativeSandbox, Sandbox, Shield, WindowsCommand, doctor_report};
use crate::error::PolicyViolation;
use crate::policy::{AccessPolicy, ReadAccess};
use crate::protocol::outcome::{DoctorReport, SandboxPlatform, WindowsStatusReport};
use anyhow::{Context, Result, bail};
use process::SpawnedProcess;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use win32::ProcessToken;

pub(crate) const RESTRICTED_USER_RUNNER: &str = "landstrip-restricted-user-runner.exe";

pub(crate) fn manage(command: &WindowsCommand) -> Result<WindowsStatusReport> {
    match command {
        WindowsCommand::Status => status(),
        WindowsCommand::PrepareAppContainer => {
            if ProcessToken::is_current_elevated()? {
                null_device::prepare()?;
                appcontainer::LookupRoots::discover().prepare()?;
            } else {
                SpawnedProcess::elevate("windows prepare-appcontainer")?;
            }
            appcontainer::probe_null_device()?;
            status()
        }
        WindowsCommand::Install {
            restricted_accounts,
            unrestricted_accounts,
            proxy_port_low,
            proxy_port_high,
            requesting_sid,
        } => {
            restricted_user::install(
                *restricted_accounts,
                *unrestricted_accounts,
                *proxy_port_low,
                *proxy_port_high,
                requesting_sid.as_deref(),
            )?;
            status()
        }
        WindowsCommand::Uninstall => {
            restricted_user::uninstall()?;
            status()
        }
    }
}

fn status() -> Result<WindowsStatusReport> {
    Ok(restricted_user::status()?.unwrap_or_else(appcontainer::status))
}

impl Sandbox for NativeSandbox {
    fn validate(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        validate_common_policy(policy)?;
        match self.shield {
            Shield::AppContainer => appcontainer::validate_policy(policy),
            Shield::RestrictedUser => {
                restricted_user::validate(&restricted_user::Installation::load_installed()?, policy)
            }
        }
    }

    fn probe(&self) -> Result<()> {
        match self.shield {
            Shield::AppContainer => appcontainer::probe_null_device(),
            Shield::RestrictedUser => {
                let report = restricted_user::status()?
                    .context(restricted_user::Installation::NOT_INSTALLED)?;
                if let Some(error) = report.error {
                    bail!(error);
                }
                Ok(())
            }
        }
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Ok(doctor_report(SandboxPlatform::Windows, self.probe()))
    }

    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
    ) -> Result<i32> {
        validate_common_policy(policy)?;
        match self.shield {
            Shield::AppContainer => appcontainer::execute(policy, cwd, tool, args),
            Shield::RestrictedUser => restricted_user::execute(
                &restricted_user::Installation::load_installed()?,
                policy,
                cwd,
                tool,
                args,
            ),
        }
    }
}

fn validate_common_policy(policy: &AccessPolicy) -> crate::error::Result<()> {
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
