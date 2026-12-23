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
mod remote_memory;
mod signals;
pub(crate) mod sockaddr;
mod supervision;

use self::container::Container;
use self::instance::HostRequest;
use self::machine::MachineLaunch;
use self::placement::PlacementReport;
use super::{NativeSandbox, Sandbox, Shield};
use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::outcome::DoctorReport;
use crate::protocol::socket::Socket;
use anyhow::Result;
use std::ffi::{OsStr, OsString};
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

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

    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        monitor_socket: Option<&mut Socket>,
        inherited_fds: &[RawFd],
    ) -> Result<i32> {
        let request = HostRequest {
            shield: Some(self.shield),
            program: tool,
            limits: policy.resources.as_ref(),
        };
        let layer = match self.shield {
            Shield::Container => {
                return Container::execute(
                    request,
                    policy,
                    cwd,
                    monitor_socket.as_deref(),
                    inherited_fds,
                    || {
                        let error = Command::new(tool).args(args).exec();
                        Err(Error::launch(tool, error).into())
                    },
                );
            }
            Shield::Machine => None,
            Shield::ContainerMachine => Some(container::Activation::BeforeVm),
            Shield::MachineContainer => Some(container::Activation::AfterVm),
        };
        request.run(MachineLaunch::prepare(
            policy,
            cwd,
            tool,
            args,
            monitor_socket,
            inherited_fds,
            layer,
        )?)
    }
}

pub(crate) fn resume_if_requested() -> Option<Result<i32>> {
    MachineLaunch::resume_if_requested()
}
