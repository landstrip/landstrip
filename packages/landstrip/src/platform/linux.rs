// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(crate) mod container;
mod dbus;
pub(crate) mod denial;
mod errno;
pub(crate) mod instance;
pub(crate) mod machine;
mod mediation;
mod namespace;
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
use super::{Sandbox, doctor_report};
use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::outcome::{DoctorReport, SandboxPlatform};
use crate::protocol::socket::Socket;
use Backend as Shield;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, strum::EnumString)]
#[strum(serialize_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub(crate) enum Backend {
    #[default]
    Container,
    Machine,
    #[strum(serialize = "container,machine")]
    #[serde(rename = "container,machine")]
    ContainerMachine,
    #[strum(serialize = "machine,container")]
    #[serde(rename = "machine,container")]
    MachineContainer,
}

impl Backend {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Machine => "machine",
            Self::ContainerMachine => "container,machine",
            Self::MachineContainer => "machine,container",
        }
    }

    pub(crate) fn sandbox(self) -> &'static dyn Sandbox {
        match self {
            Self::Container => &NativeSandbox {
                shield: Self::Container,
            },
            Self::Machine => &NativeSandbox {
                shield: Self::Machine,
            },
            Self::ContainerMachine => &NativeSandbox {
                shield: Self::ContainerMachine,
            },
            Self::MachineContainer => &NativeSandbox {
                shield: Self::MachineContainer,
            },
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

struct NativeSandbox {
    shield: Shield,
}

impl NativeSandbox {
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
}

impl Sandbox for NativeSandbox {
    fn check(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        self.validate(policy)?;
        self.probe().map_err(|error| {
            error
                .downcast::<Error>()
                .unwrap_or_else(|cause| Error::sandbox_setup(cause.into_boxed_dyn_error()))
        })
    }

    fn validate(&self, _policy: &AccessPolicy) -> crate::error::Result<()> {
        Ok(())
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Ok(doctor_report(
            SandboxPlatform::Linux {
                backend: self.shield,
                placement: PlacementReport::probe(),
            },
            self.probe(),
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
            shield: self.shield,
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
