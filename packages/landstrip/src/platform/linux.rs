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

use super::Sandbox;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, strum::EnumString)]
#[strum(serialize_all = "lowercase")]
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

    pub(crate) fn sandbox(self) -> &'static dyn Sandbox {
        match self {
            Self::Container => &container::Sandbox,
            Self::Machine => &machine::Sandbox,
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
