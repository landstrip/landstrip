// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The cgroup a sandbox runs in, for accounting and resource limits. The PID
//! namespace confines and tears down the sandbox in every tier; a cgroup only
//! adds what the namespace cannot provide.

pub(super) mod cgroup;
mod systemd;

use super::instance::InstanceName;
use anyhow::{Context, Result};
use cgroup::{Cgroup, CgroupLimits, ControllerNames, Controllers};
use landstrip_sandbox::resources::ResourceLimits;
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use systemd::ServiceManager;

/// How long removing a delegated cgroup waits for stray processes to die.
const DISPOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The tier a launch would use, and the controllers it offers, as `doctor`
/// reports them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlacementReport {
    pub(crate) tier: Tier,
    controllers: ControllerNames,
}

impl PlacementReport {
    pub(crate) fn pid() -> Self {
        Self {
            tier: Tier::Pid,
            controllers: ControllerNames::default(),
        }
    }

    /// Find the best tier without creating anything.
    pub(crate) fn probe() -> Self {
        match ServiceManager::connect().and_then(|manager| manager.controllers()) {
            Ok(controllers) => {
                return Self {
                    tier: Tier::Systemd,
                    controllers: ControllerNames(controllers),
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
                controllers: ControllerNames(controllers),
            },
            None => Self::pid(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, strum::EnumDiscriminants)]
#[serde(tag = "tier", rename_all = "lowercase", deny_unknown_fields)]
#[strum_discriminants(
    name(Tier),
    derive(Deserialize, Serialize),
    serde(rename_all = "lowercase")
)]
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

    /// Place init before it forks. Apply each limit the host supports.
    pub(super) fn new(name: &InstanceName, init: Pid, limits: Option<&ResourceLimits>) -> Self {
        let wanted = limits.map_or_else(Controllers::default, ResourceLimits::controllers);
        let scope = ServiceManager::connect().and_then(|manager| {
            let available = manager.controllers()?;
            let supported = limits.map(|limits| limits.supported_by(available));
            manager.start_scope(name, init, supported.as_ref())
        });
        match scope {
            Ok(cgroup) => return Self(PlacementRecord::Systemd { cgroup }),
            Err(error) => tracing::debug!(%error, "no systemd scope"),
        }
        match Self::leaf(name, init, limits, wanted) {
            Ok(cgroup) => Self(PlacementRecord::Cgroup { cgroup }),
            Err(error) => {
                if limits.is_some() {
                    tracing::warn!(%error, "no cgroup for resource limits");
                }
                Self::pid()
            }
        }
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
        if let Err(error) = leaf.admit(init) {
            if let Err(cleanup) = leaf.dispose(DISPOSE_TIMEOUT) {
                tracing::debug!(%cleanup, "clean up cgroup");
            }
            return Err(error);
        }
        if let Some(limits) = limits {
            leaf.apply(&parent, limits);
        }
        Ok(leaf)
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
