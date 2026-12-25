// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(crate) mod container;
mod dbus;
pub(crate) mod denial;
mod errno;
pub(crate) mod instance;
pub(crate) mod machine;
mod mediation;
mod mutations;
mod namespace;
mod native;
pub(crate) mod path_resolution;
pub(crate) mod placement;
mod process;
pub(crate) use process::open_pidfd;
mod remote_memory;
mod signals;
pub(crate) mod sockaddr;
mod supervision;

use self::container::Container;
use self::instance::HostRequest;
use self::machine::MachineLaunch;
use self::placement::PlacementReport;
use super::{NativeLaunch, NativeSandbox, Sandbox, Shield};
use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::outcome::DoctorReport;
use anyhow::Result;
use std::os::unix::process::CommandExt;

impl Sandbox for NativeSandbox {
    fn probe(&self) -> Result<()> {
        match self.shield {
            Shield::Container => Container::probe().map_err(Into::into),
            Shield::Machine => MachineLaunch::probe(),
            Shield::ContainerMachine => {
                Container::probe()?;
                MachineLaunch::probe()
            }
            Shield::MachineContainer => {
                MachineLaunch::probe()?;
                Container::probe().map_err(Into::into)
            }
        }
    }

    fn validate(&self, _policy: &AccessPolicy) -> crate::error::Result<()> {
        Ok(())
    }

    fn doctor(&self) -> Result<DoctorReport> {
        // Probe namespaces before the systemd client can start a runtime thread.
        let probe = self.probe();
        Ok(DoctorReport::new(
            Some(self.shield),
            PlacementReport::probe(),
            probe,
        ))
    }

    fn execute(&self, policy: &AccessPolicy, mut launch: NativeLaunch<'_>) -> Result<i32> {
        let request = HostRequest {
            shield: Some(self.shield),
            program: launch.tool,
            limits: launch.limits.as_ref(),
        };
        let inherited_fds = std::mem::take(&mut launch.inherited_fds);
        let layer = match self.shield {
            Shield::Container => {
                let NativeLaunch {
                    tool,
                    args,
                    environment,
                    ..
                } = launch;
                return Container::execute(
                    request,
                    policy,
                    launch.cwd,
                    launch.monitor.as_ref(),
                    inherited_fds,
                    move || {
                        let error = NativeLaunch::command(tool, args, environment.as_ref()).exec();
                        Err(Error::launch(tool, error).into())
                    },
                );
            }
            Shield::Machine => None,
            Shield::ContainerMachine => Some(container::Activation::BeforeVm),
            Shield::MachineContainer => Some(container::Activation::AfterVm),
        };
        request.run(
            inherited_fds,
            MachineLaunch::prepare(
                policy,
                launch.cwd,
                launch.tool,
                launch.args,
                launch.monitor.as_mut(),
                layer,
            )?,
        )
    }
}

pub(crate) fn resume_if_requested() -> Option<Result<i32>> {
    MachineLaunch::resume_if_requested()
}
