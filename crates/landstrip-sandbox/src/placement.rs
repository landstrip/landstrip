// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Where a Linux launch would run, for accounting and resource limits.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A cgroup controller that enforces one resource limit.
#[enumflags2::bitflags]
#[repr(u8)]
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, PartialEq, strum::EnumString, strum::IntoStaticStr,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum Controller {
    Cpu,
    Memory,
    Pids,
}

pub type Controllers = enumflags2::BitFlags<Controller>;

/// Controllers, as an array of distinct names on the wire.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ControllerNames(pub Controllers);

impl Serialize for ControllerNames {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(<&'static str>::from))
    }
}

impl<'de> Deserialize<'de> for ControllerNames {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let names = Vec::<Controller>::deserialize(deserializer)?;
        let controllers: Controllers = names.iter().copied().collect();
        if names.len() != controllers.len() {
            return Err(serde::de::Error::custom("duplicate controller"));
        }
        Ok(Self(controllers))
    }
}

/// How a launch confines the resources of its process tree.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// A transient scope that the systemd service manager owns.
    Systemd,
    /// A cgroup that Landstrip creates under one delegated to it.
    Cgroup,
    /// The PID namespace alone, without accounting or limits.
    Pid,
}

/// The tier a launch would use, and the controllers it offers, as `doctor`
/// reports them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementReport {
    pub tier: Tier,
    pub controllers: ControllerNames,
}

impl PlacementReport {
    /// A host without a usable cgroup.
    #[must_use]
    pub fn pid() -> Self {
        Self {
            tier: Tier::Pid,
            controllers: ControllerNames::default(),
        }
    }
}
