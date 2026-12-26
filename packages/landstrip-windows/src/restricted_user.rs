// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows restricted-user sandbox implementation.

mod access;
mod account;
mod broker;
mod lease;
mod manage;
mod state;
mod wfp;
mod worker;

use anyhow::Result;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::policy::AccessPolicy;

pub(super) use manage::{install, status, uninstall};
pub(super) use state::Installation;
pub(crate) use worker::run;

pub(super) fn execute(
    installation: &state::Installation,
    policy: &AccessPolicy,
    launch: &LaunchRequest<'_>,
) -> Result<i32> {
    installation.ensure_ready()?;
    let network_mode = installation.resolve_network_mode(policy)?;
    let store = state::StateStore::locate().map_err(Error::sandbox_setup)?;
    let lease = lease::Lease::acquire(&store, installation, network_mode)?;
    // Installation management holds every lease while it removes the WFP
    // boundary. A run that read state before removal must not use that snapshot.
    let current = state::Installation::load_from(&store).map_err(Error::sandbox_setup)?;
    if current.id != installation.id {
        return Err(Error::sandbox_setup(
            "restricted-user installation changed while acquiring an account",
        )
        .into());
    }
    current.ensure_ready()?;
    // Loopback stays closed for the account unless this run's policy names the
    // ports, and then only for as long as the run lasts.
    let permits = match network_mode {
        state::NetworkMode::Restricted => wfp::RunPermits::add(
            installation,
            &lease.account().sid,
            policy.network_access.connect_tcp_ports(),
        )
        .map_err(Error::sandbox_setup)?,
        state::NetworkMode::Unrestricted => None,
    };
    let request_id = state::Account::random_identifier::<16>().map_err(Error::sandbox_setup)?;
    let request_path = store.runs_dir().join(format!("{request_id}.json"));
    let mut grants = access::GrantPlan::new(policy, &request_path)?;
    let _request = worker::write_request(
        &store,
        &request_path,
        &lease.account().sid,
        launch.tool,
        launch.args,
        launch.cwd,
    )
    .map_err(Error::sandbox_setup)?;
    lease.write_journal(&grants).map_err(Error::sandbox_setup)?;

    let launch_result = match grants.apply(&lease.account().sid) {
        Ok(()) => {
            // Replace the crash-recovery plan with only entries that reached the
            // DACL update. Pre-update locked grants need no later revocation.
            if let Err(error) = lease.write_journal(&grants) {
                let revoke_result = grants.revoke(&lease.account().sid);
                if revoke_result.is_ok() {
                    let _ = lease.clear_journal();
                }
                return Err(Error::sandbox_setup(error).into());
            }
            broker::launch(
                lease.account(),
                &installation.runner_path,
                &request_path,
                launch.limits,
                launch.control,
            )
        }
        // A partial update still needs the entire pre-apply journal revoked.
        Err(error) => Err(error),
    };
    drop(permits);
    let revoke_result = grants.revoke(&lease.account().sid);
    let clear_result = if revoke_result.is_ok() {
        lease.clear_journal().map_err(Error::sandbox_setup)
    } else {
        Ok(())
    };
    let exit_code = launch_result?;
    revoke_result?;
    clear_result?;
    Ok(exit_code.cast_signed())
}

pub(super) fn validate(
    installation: &state::Installation,
    policy: &AccessPolicy,
) -> landstrip_sandbox::error::Result<()> {
    installation.validate_policy(policy)
}
