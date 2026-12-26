// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The cgroup a sandbox runs in, for accounting and resource limits. The PID
//! namespace confines and tears down the sandbox in every tier; a cgroup only
//! adds what the namespace cannot provide.

pub mod cgroup;
mod systemd;

use super::instance::InstanceName;
use anyhow::{Context, Result};
use cgroup::{Cgroup, CgroupLimits};
use landstrip_sandbox::placement::{ControllerNames, Controllers, PlacementReport, Tier};
use landstrip_sandbox::resources::ResourceLimits;
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use systemd::ServiceManager;

/// How long removing a delegated cgroup waits for stray processes to die.
const DISPOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The [`Tier`] one sandbox got, with its cgroup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "tier", rename_all = "lowercase", deny_unknown_fields)]
pub enum PlacementRecord {
    /// A transient scope that the systemd service manager owns.
    Systemd {
        /// Cgroup of the transient scope.
        cgroup: Cgroup,
    },
    /// A cgroup that Landstrip creates under one delegated to it.
    Cgroup {
        /// Cgroup created for the sandbox.
        cgroup: Cgroup,
    },
    /// The PID namespace alone, without accounting or limits.
    Pid {},
}

impl PlacementRecord {
    /// Returns the cgroup used by this placement, if any.
    #[must_use]
    pub const fn cgroup(&self) -> Option<&Cgroup> {
        match self {
            Self::Systemd { cgroup } | Self::Cgroup { cgroup } => Some(cgroup),
            Self::Pid {} => None,
        }
    }
}

/// Where one sandbox runs. Dropping it removes a cgroup Landstrip created.
#[derive(Debug)]
pub struct Placement(PlacementRecord);

impl Placement {
    /// Find the best tier without creating anything.
    pub fn probe() -> PlacementReport {
        match ServiceManager::connect().and_then(|manager| manager.controllers()) {
            Ok(controllers) => {
                return PlacementReport {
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
            Some(controllers) => PlacementReport {
                tier: Tier::Cgroup,
                controllers: ControllerNames(controllers),
            },
            None => PlacementReport::pid(),
        }
    }

    /// Creates a placement using the PID namespace tier.
    #[must_use]
    pub const fn pid() -> Self {
        Self(PlacementRecord::Pid {})
    }

    /// Returns the serializable placement record.
    #[must_use]
    pub fn record(&self) -> PlacementRecord {
        self.0.clone()
    }

    /// Place init before it forks. Apply each limit the host supports.
    pub fn new(name: &InstanceName, init: Pid, limits: Option<&ResourceLimits>) -> Self {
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
