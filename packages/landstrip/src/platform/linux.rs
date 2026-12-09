// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(crate) mod container;
mod dbus;
mod errno;
pub(crate) mod machine;
mod namespace;
pub(crate) mod path_resolution;
mod signals;

use crate::policy::AccessPolicy;
use crate::trap_fd::TrapFd;
use anyhow::Result;
use clap::ValueEnum;
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::fd::RawFd;
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Backend {
    #[default]
    Container,
    Machine,
}

impl Backend {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Machine => "machine",
        }
    }

    pub(crate) fn doctor(self) -> Result<()> {
        match self {
            Self::Container => container::Sandbox::check_host().map_err(Into::into),
            Self::Machine => {
                machine::Sandbox::probe()?;
                namespace::probe()
            }
        }
    }

    pub(crate) fn check_host(self) -> crate::error::Result<()> {
        match self {
            Self::Container => container::Sandbox::check_host(),
            Self::Machine => {
                machine::Sandbox::probe().map_err(|error| {
                    crate::error::Error::sandbox_setup(error.into_boxed_dyn_error())
                })?;
                namespace::probe().map_err(|error| {
                    crate::error::Error::sandbox_setup(error.into_boxed_dyn_error())
                })
            }
        }
    }

    pub(crate) fn execute(
        self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        trap_fd: Option<&mut TrapFd>,
        inherited_fds: &[RawFd],
    ) -> Result<i32> {
        match self {
            Self::Container => container::Sandbox::execute(
                policy,
                cwd,
                tool,
                args,
                trap_fd.as_deref(),
                inherited_fds,
            ),
            Self::Machine => {
                machine::Sandbox::execute(policy, cwd, tool, args, trap_fd, inherited_fds)
            }
        }
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub(crate) fn resume_if_requested() -> Option<Result<i32>> {
    machine::Sandbox::resume_if_requested()
}
