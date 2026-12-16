// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The cgroup a sandbox runs in, for accounting and resource limits. The PID
//! namespace confines and tears down the sandbox in every tier; a cgroup only
//! adds what the namespace cannot provide.

pub(super) mod cgroup;
mod systemd;

use super::instance::InstanceName;
use crate::error::Error;
use crate::policy::resources::ResourceLimits;
use anyhow::{Context, Result, ensure};
use cgroup::{Cgroup, Controllers};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use systemd::ServiceManager;

/// How long removing a delegated cgroup waits for stray processes to die.
const DISPOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The tier a launch would use, and the controllers it offers, as `doctor`
/// reports them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct PlacementReport {
    pub(crate) tier: Tier,
    pub(crate) controllers: Controllers,
}

impl PlacementReport {
    pub(crate) fn pid() -> Self {
        Self {
            tier: Tier::Pid,
            controllers: Controllers::default(),
        }
    }

    /// Find the best tier without creating anything.
    pub(crate) fn probe() -> Self {
        match ServiceManager::connect().and_then(|manager| manager.controllers()) {
            Ok(controllers) => {
                return Self {
                    tier: Tier::Systemd,
                    controllers,
                };
            }
            Err(error) => tracing::debug!(error = %format_args!("{error:#}"), "no systemd scope"),
        }
        let delegated = Cgroup::current().ok().and_then(|current| {
            current
                .delegation_candidates()
                .filter_map(|cgroup| cgroup.offers(None).ok())
                .max_by_key(|controllers| controllers.len())
        });
        match delegated {
            Some(controllers) => Self {
                tier: Tier::Cgroup,
                controllers,
            },
            None => Self::pid(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, strum::EnumDiscriminants)]
#[serde(tag = "tier", rename_all = "lowercase", deny_unknown_fields)]
#[strum_discriminants(name(Tier), derive(Serialize), serde(rename_all = "lowercase"))]
pub(crate) enum PlacementRecord {
    /// A transient scope that the systemd service manager owns.
    Systemd { cgroup: Cgroup },
    /// A cgroup that Landstrip creates under one delegated to it.
    Cgroup { cgroup: Cgroup },
    /// The PID namespace alone, without accounting or limits.
    Pid {},
}

impl PlacementRecord {
    pub(super) const fn cgroup(&self) -> Option<&Cgroup> {
        match self {
            Self::Systemd { cgroup } | Self::Cgroup { cgroup } => Some(cgroup),
            Self::Pid {} => None,
        }
    }
}

/// Where one sandbox runs. Dropping it removes a cgroup Landstrip created.
#[derive(Debug)]
pub(super) struct Placement(PlacementRecord);

impl Placement {
    pub(super) const fn pid() -> Self {
        Self(PlacementRecord::Pid {})
    }

    pub(super) fn record(&self) -> PlacementRecord {
        self.0.clone()
    }

    /// Move init, which must not have forked yet, into the best tier the
    /// host offers. Resource limits make a cgroup mandatory; without them, a
    /// failed tier gives way to the next.
    pub(super) fn new(
        name: &InstanceName,
        init: Pid,
        limits: Option<&ResourceLimits>,
    ) -> crate::error::Result<Self> {
        let mut failures = Vec::new();
        let wanted = limits.map_or_else(Controllers::default, ResourceLimits::controllers);

        match Self::scope(name, init, limits, wanted) {
            Ok(cgroup) => {
                tracing::debug!(cgroup = %cgroup.name().display(), "sandbox in systemd scope");
                return Ok(Self(PlacementRecord::Systemd { cgroup }));
            }
            Err(error) => failures.push(error.context("systemd scope")),
        }
        match Self::leaf(name, init, limits, wanted) {
            Ok(cgroup) => {
                tracing::debug!(cgroup = %cgroup.name().display(), "sandbox in delegated cgroup");
                return Ok(Self(PlacementRecord::Cgroup { cgroup }));
            }
            Err(error) => failures.push(error.context("delegated cgroup")),
        }
        let reasons = failures
            .iter()
            .map(|error| format!("{error:#}"))
            .collect::<Vec<_>>()
            .join("; ");
        if limits.is_some() {
            return Err(Error::resource_limits(reasons));
        }
        tracing::debug!(%reasons, "sandbox runs without a cgroup");
        Ok(Self::pid())
    }

    fn scope(
        name: &InstanceName,
        init: Pid,
        limits: Option<&ResourceLimits>,
        wanted: Controllers,
    ) -> Result<Cgroup> {
        let manager = ServiceManager::connect()?;
        ensure!(
            manager.controllers()?.contains(wanted),
            "the service manager lacks a controller the limits need"
        );
        manager.start_scope(name, init, limits)
    }

    fn leaf(
        name: &InstanceName,
        init: Pid,
        limits: Option<&ResourceLimits>,
        wanted: Controllers,
    ) -> Result<Cgroup> {
        let parent = Cgroup::current()?.delegation_point(wanted, init)?;
        let leaf = parent.child(name.as_str())?;
        // Init leaves first, so that the launcher may be the parent's only
        // process when it enables controllers there.
        let placed = leaf
            .admit(init)
            .and_then(|()| parent.enable(wanted))
            .and_then(|()| limits.map_or(Ok(()), |limits| leaf.apply(limits)));
        match placed {
            Ok(()) => Ok(leaf),
            // Only the steps for limits can fail after init has moved, and
            // limits make the failure fatal, so removing the cgroup may
            // kill init.
            Err(error) => {
                if let Err(cleanup) = leaf.dispose(DISPOSE_TIMEOUT) {
                    tracing::debug!(error = %format_args!("{cleanup:#}"), "clean up cgroup");
                }
                Err(error)
            }
        }
    }
}

impl Drop for Placement {
    fn drop(&mut self) {
        if let PlacementRecord::Cgroup { cgroup: leaf } = &self.0
            && let Err(error) = leaf
                .dispose(DISPOSE_TIMEOUT)
                .context("remove sandbox cgroup")
        {
            tracing::warn!(error = %format_args!("{error:#}"), "cgroup cleanup failed");
        }
    }
}
