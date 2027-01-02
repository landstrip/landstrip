// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Per-job cgroup v2 admission. Namespace init stays behind the launch gate
//! until the kernel reports the requested limits.

pub mod cgroup;
mod systemd;

use super::instance::InstanceName;
use super::process::PidExt;
use anyhow::{Context, Result, ensure};
use cgroup::{Cgroup, CgroupLimits};
use landstrip_sandbox::error::Error;
use landstrip_sandbox::placement::{ControllerNames, Controllers, PlacementReport, Tier};
use landstrip_sandbox::resources::ResourceLimits;
use nix::errno::Errno;
use nix::sys::wait::WaitStatus;
use nix::unistd::{ForkResult, Pid, fork, read};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;
use systemd::ServiceManager;

/// How long removing a delegated cgroup waits for stray processes to die.
const DISPOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The sandbox's resource tier and cgroup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "tier", rename_all = "lowercase", deny_unknown_fields)]
pub enum PlacementRecord {
    Systemd { cgroup: Cgroup },
    Cgroup { cgroup: Cgroup },
}

impl PlacementRecord {
    /// Returns the cgroup used by this placement.
    #[must_use]
    pub const fn cgroup(&self) -> &Cgroup {
        match self {
            Self::Systemd { cgroup } | Self::Cgroup { cgroup } => cgroup,
        }
    }
}

/// Where one sandbox runs. Dropping it removes a cgroup Landstrip created.
#[derive(Debug)]
pub struct Placement {
    record: PlacementRecord,
    controllers: Controllers,
}

impl Placement {
    /// Exercise admission with a temporary child that cannot run a payload.
    ///
    /// # Errors
    ///
    /// Returns an error if no usable cgroup v2 placement can be established.
    pub fn probe() -> Result<PlacementReport> {
        let (reader, writer) = io::pipe().context("create cgroup probe pipe")?;
        // SAFETY: the child only closes a descriptor, reads the pipe and _exits.
        match unsafe { fork() }.context("fork cgroup probe")? {
            ForkResult::Child => {
                drop(writer);
                loop {
                    match read(&reader, &mut [0]) {
                        Err(Errno::EINTR) => {}
                        Ok(0) => unsafe { libc::_exit(0) },
                        _ => unsafe { libc::_exit(1) },
                    }
                }
            }
            ForkResult::Parent { child } => {
                drop(reader);
                Self::admit(child, None, |_, placement| {
                    drop(writer);
                    let status = child.wait_for_init().context("reap cgroup probe")?;
                    ensure!(
                        status == WaitStatus::Exited(child, 0),
                        "cgroup probe failed: {status:?}"
                    );
                    Ok(PlacementReport {
                        tier: match placement.record {
                            PlacementRecord::Systemd { .. } => Tier::Systemd,
                            PlacementRecord::Cgroup { .. } => Tier::Cgroup,
                        },
                        controllers: ControllerNames(placement.controllers),
                    })
                })
            }
        }
    }

    /// Returns the serializable placement record.
    #[must_use]
    pub fn record(&self) -> PlacementRecord {
        self.record.clone()
    }

    /// Reap init before dropping the cgroup, even on a partial admission.
    pub(crate) fn admit<T>(
        init: Pid,
        limits: Option<&ResourceLimits>,
        run: impl FnOnce(InstanceName, &Self) -> Result<T>,
    ) -> Result<T> {
        let cleanup = |error: anyhow::Error| match init.kill_and_reap() {
            Ok(()) => error,
            Err(cause) => error.context(format!("clean up init {init}: {cause}")),
        };
        let setup_error = |error: anyhow::Error| {
            cleanup(Error::sandbox_setup(error.into_boxed_dyn_error()).into())
        };
        let name = InstanceName::generate().map_err(setup_error)?;
        let placement = Self::reserve(&name, init, limits).map_err(setup_error)?;
        placement.configure(init, limits).map_err(setup_error)?;
        run(name, &placement).map_err(cleanup)
    }

    fn reserve(name: &InstanceName, init: Pid, limits: Option<&ResourceLimits>) -> Result<Self> {
        let wanted = limits.map_or_else(Controllers::default, ResourceLimits::controllers);
        let manager = ServiceManager::connect().and_then(|manager| {
            let controllers = manager.controllers()?;
            ensure!(
                controllers.contains(wanted),
                "systemd lacks required controllers: {}",
                ControllerNames(wanted & !controllers)
            );
            Ok((manager, controllers))
        });
        let reason = match manager {
            Ok((manager, controllers)) => {
                // Once submitted, an asynchronous scope job can still move init
                // even if the reply times out. Never retry in another cgroup.
                let cgroup = manager.start_scope(name, init, limits)?;
                return Ok(Self {
                    record: PlacementRecord::Systemd { cgroup },
                    controllers,
                });
            }
            Err(error) => error,
        };
        tracing::debug!(error = %format_args!("{reason:#}"), "checking delegated cgroup v2 placement");
        let (parent, controllers) = Cgroup::current()
            .and_then(|current| current.delegation_point(wanted, init))
            .with_context(|| format!("no usable cgroup v2 placement (systemd: {reason:#})"))?;
        let cgroup = parent.child(name.as_str())?;
        Ok(Self {
            record: PlacementRecord::Cgroup { cgroup },
            controllers,
        })
    }

    fn configure(&self, init: Pid, limits: Option<&ResourceLimits>) -> Result<()> {
        if let PlacementRecord::Cgroup { cgroup } = &self.record {
            // Move init first so the launcher can vacate the parent before
            // enabling domain controllers.
            cgroup.admit(init)?;
            if let Some(limits) = limits {
                let parent = cgroup.parent().context("sandbox cgroup has no parent")?;
                cgroup.apply(&parent, limits)?;
            }
        }
        if let Some(limits) = limits {
            self.record.cgroup().verify(limits)?;
        }
        self.record.cgroup().verify_init(init)
    }
}

impl Drop for Placement {
    fn drop(&mut self) {
        if let PlacementRecord::Cgroup { cgroup: leaf } = &self.record
            && let Err(error) = leaf
                .dispose(DISPOSE_TIMEOUT)
                .context("remove sandbox cgroup")
        {
            tracing::warn!(error = %format_args!("{error:#}"), "cgroup cleanup failed");
        }
    }
}
