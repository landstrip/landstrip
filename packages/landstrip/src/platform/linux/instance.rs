// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Running sandboxes. Each launcher places its sandbox before namespace init
//! starts the tool.

use super::namespace::LaunchGate;
use super::placement::Placement;
use crate::error::Error;
use crate::policy::resources::ResourceLimits;
use anyhow::{Result, anyhow};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fmt::Write as _;

/// A name unique to one sandbox, for its scope or cgroup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InstanceName(String);

impl InstanceName {
    fn generate() -> Result<Self> {
        let mut bytes = [0_u8; 8];
        getrandom::fill(&mut bytes).map_err(|error| anyhow!("generate sandbox name: {error}"))?;
        let mut name = String::from("landstrip-");
        for byte in bytes {
            write!(name, "{byte:02x}")?;
        }
        Ok(Self(name))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn scope(&self) -> String {
        format!("{}.scope", self.0)
    }
}

/// Whether to place a sandbox in a cgroup.
#[derive(Clone, Copy)]
pub(super) enum PlacementRequest<'a> {
    /// Use the best tier; limits make a cgroup mandatory.
    Best(Option<&'a ResourceLimits>),
    /// Stay in the launcher's cgroup, for launches that take no limits and
    /// must start fast.
    Inherit,
}

/// A sandbox its launcher has placed. Dropping it removes a cgroup Landstrip
/// created.
pub(super) struct Instance {
    _placement: Placement,
}

impl Instance {
    /// Place the sandbox of namespace init, held at `gate`, then let init
    /// start the tool. A sandbox that cannot be admitted is killed instead.
    pub(super) fn admit(
        init: Pid,
        gate: LaunchGate,
        request: PlacementRequest<'_>,
    ) -> crate::error::Result<Self> {
        match Self::establish(init, request) {
            Ok(instance) => {
                gate.open();
                Ok(instance)
            }
            Err(error) => {
                if let Err(errno) = kill(init, Signal::SIGKILL) {
                    log::debug!("kill unadmitted sandbox: {errno}");
                }
                Err(error)
            }
        }
    }

    fn establish(init: Pid, request: PlacementRequest<'_>) -> crate::error::Result<Self> {
        let id = InstanceName::generate().map_err(Error::supervise)?;
        let placement = match request {
            PlacementRequest::Best(limits) => Placement::new(&id, init, limits)?,
            PlacementRequest::Inherit => Placement::Namespace,
        };
        log::debug!("sandbox is instance {}", id.as_str());
        Ok(Self {
            _placement: placement,
        })
    }
}
