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
use super::{NativeLaunch, Shield};
use anyhow::Result;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::policy::AccessPolicy;
use std::os::unix::process::CommandExt;

impl Shield {
    pub(crate) fn probe(self) -> Result<()> {
        match self {
            Self::Container => Container::probe().map_err(Into::into),
            Self::Machine => MachineLaunch::probe(),
            Self::ContainerMachine => {
                Container::probe()?;
                MachineLaunch::probe()
            }
            Self::MachineContainer => {
                MachineLaunch::probe()?;
                Container::probe().map_err(Into::into)
            }
        }
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "platform validation contract"
    )]
    pub(crate) fn validate(self, _policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        Ok(())
    }

    pub(crate) fn execute(
        self,
        policy: &AccessPolicy,
        mut launch: NativeLaunch<'_>,
    ) -> Result<i32> {
        let request = HostRequest {
            shield: Some(self),
            program: launch.tool,
            limits: launch.limits.as_ref(),
        };
        let inherited_fds = std::mem::take(&mut launch.inherited_fds);
        let layer = match self {
            Self::Container => {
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
            Self::Machine => None,
            Self::ContainerMachine => Some(container::Activation::BeforeVm),
            Self::MachineContainer => Some(container::Activation::AfterVm),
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
