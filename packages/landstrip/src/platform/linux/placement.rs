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

/// The ways to place a sandbox, best first.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Tier {
    /// A transient scope that the systemd service manager owns.
    SystemdScope,
    /// A cgroup that Landstrip creates under one delegated to it.
    DelegatedCgroup,
    /// The PID namespace alone, without accounting or limits.
    Namespace,
}

/// The tier a launch would use, and the controllers it offers, as `doctor`
/// reports them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct PlacementReport {
    pub(crate) tier: Tier,
    pub(crate) controllers: Controllers,
}

impl PlacementReport {
    /// Find the best tier without creating anything.
    pub(crate) fn probe() -> Self {
        match ServiceManager::connect().and_then(|manager| manager.controllers()) {
            Ok(controllers) => {
                return Self {
                    tier: Tier::SystemdScope,
                    controllers,
                };
            }
            Err(error) => log::debug!("no systemd scope: {error:#}"),
        }
        let delegated = Cgroup::current().ok().and_then(|current| {
            current
                .delegation_candidates()
                .filter_map(|cgroup| cgroup.offers(None).ok())
                .max_by_key(|controllers| controllers.len())
        });
        match delegated {
            Some(controllers) => Self {
                tier: Tier::DelegatedCgroup,
                controllers,
            },
            None => Self {
                tier: Tier::Namespace,
                controllers: Controllers::default(),
            },
        }
    }
}

/// Where one sandbox runs. Dropping it removes a cgroup Landstrip created.
#[derive(Debug)]
pub(crate) enum Placement {
    Scope(Cgroup),
    Leaf(Cgroup),
    Namespace,
}

impl Placement {
    pub(crate) const fn tier(&self) -> Tier {
        match self {
            Self::Scope(_) => Tier::SystemdScope,
            Self::Leaf(_) => Tier::DelegatedCgroup,
            Self::Namespace => Tier::Namespace,
        }
    }

    pub(crate) const fn cgroup(&self) -> Option<&Cgroup> {
        match self {
            Self::Scope(cgroup) | Self::Leaf(cgroup) => Some(cgroup),
            Self::Namespace => None,
        }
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
                log::debug!("sandbox runs in {}", cgroup.name().display());
                return Ok(Self::Scope(cgroup));
            }
            Err(error) => failures.push(error.context("systemd scope")),
        }
        match Self::leaf(name, init, limits, wanted) {
            Ok(cgroup) => {
                log::debug!("sandbox runs in {}", cgroup.name().display());
                return Ok(Self::Leaf(cgroup));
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
        log::debug!("sandbox runs without a cgroup: {reasons}");
        Ok(Self::Namespace)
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
                    log::debug!("{cleanup:#}");
                }
                Err(error)
            }
        }
    }
}

impl Drop for Placement {
    fn drop(&mut self) {
        if let Self::Leaf(leaf) = self
            && let Err(error) = leaf
                .dispose(DISPOSE_TIMEOUT)
                .context("remove sandbox cgroup")
        {
            log::warn!("{error:#}");
        }
    }
}
