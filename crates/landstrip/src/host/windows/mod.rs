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

use super::{NativeLaunch, Shield, WindowsCommand};
use crate::protocol::windows::Status;
use anyhow::{Context, Result, bail};
use landstrip_sandbox::error::PolicyViolation;
use landstrip_sandbox::policy::{AccessPolicy, ReadAccess};
use process::SpawnedProcess;
use win32::ProcessToken;

pub(crate) const RESTRICTED_USER_RUNNER: &str = "landstrip-restricted-user-runner.exe";

pub(crate) fn manage(command: &WindowsCommand) -> Result<Status> {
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
    status()
}

pub(crate) fn status() -> Result<Status> {
    Ok(restricted_user::status()?.unwrap_or_else(appcontainer::status))
}

impl Shield {
    pub(crate) fn validate(self, policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        validate_common_policy(policy)?;
        match self {
            Self::AppContainer => appcontainer::validate_policy(policy),
            Self::RestrictedUser => {
                restricted_user::validate(&restricted_user::Installation::load_installed()?, policy)
            }
        }
    }

    pub(crate) fn probe(self) -> Result<()> {
        match self {
            Self::AppContainer => appcontainer::probe_null_device(),
            Self::RestrictedUser => {
                let report = restricted_user::status()?
                    .context(restricted_user::Installation::NOT_INSTALLED)?;
                if let Some(error) = report.error() {
                    bail!("{error}");
                }
                Ok(())
            }
        }
    }

    #[expect(clippy::needless_pass_by_value, reason = "platform execution contract")]
    pub(crate) fn execute(self, policy: &AccessPolicy, launch: NativeLaunch<'_>) -> Result<i32> {
        validate_common_policy(policy)?;
        match self {
            Self::AppContainer => appcontainer::execute(policy, &launch),
            Self::RestrictedUser => restricted_user::execute(
                &restricted_user::Installation::load_installed()?,
                policy,
                &launch,
            ),
        }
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
