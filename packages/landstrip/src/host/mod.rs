// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! OS-specific sandbox implementations that enforce a lowered policy.
//!
//! The CLI uses the same sandbox operations on every target.

#[cfg(target_os = "macos")]
mod apple;
#[cfg(not(any(linux_supported, target_os = "macos", target_os = "windows")))]
mod fallback;
#[cfg(linux_supported)]
pub(crate) mod linux;
#[cfg(any(linux_supported, target_os = "macos"))]
mod posix {
    pub(super) mod fd;
}
#[cfg(target_os = "windows")]
mod windows;

#[cfg(linux_supported)]
pub(crate) use linux::resume_if_requested;
#[cfg(target_os = "windows")]
pub(crate) use windows::{
    Pipe, RESTRICTED_USER_RUNNER, manage as manage_windows, run_worker, serve_pipe,
};

use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::outcome::DoctorReport;
#[cfg(unix)]
use crate::protocol::socket::Socket;
use anyhow::Result;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::RawFd;
use std::path::Path;
use strum::VariantArray;

#[derive(
    Clone,
    Copy,
    Debug,
    Eq,
    PartialEq,
    serde::Deserialize,
    serde::Serialize,
    strum::AsRefStr,
    strum::Display,
    strum::EnumString,
    VariantArray,
)]
#[strum(serialize_all = "kebab-case")]
#[serde(rename_all = "camelCase")]
pub(crate) enum Shield {
    #[cfg(target_os = "macos")]
    Seatbelt,
    #[cfg(not(any(windows, target_os = "macos")))]
    Container,
    #[cfg(linux_supported)]
    Machine,
    #[cfg(linux_supported)]
    #[strum(serialize = "container,machine")]
    #[serde(rename = "container,machine")]
    ContainerMachine,
    #[cfg(linux_supported)]
    #[strum(serialize = "machine,container")]
    #[serde(rename = "machine,container")]
    MachineContainer,
    #[cfg(windows)]
    #[strum(serialize = "appcontainer")]
    AppContainer,
    #[cfg(windows)]
    RestrictedUser,
}

impl Shield {
    pub(crate) fn layers(&self) -> &[Self] {
        match self {
            #[cfg(linux_supported)]
            Self::ContainerMachine => &[Self::Container, Self::Machine],
            #[cfg(linux_supported)]
            Self::MachineContainer => &[Self::Machine, Self::Container],
            _ => std::slice::from_ref(self),
        }
    }

    pub(crate) fn parse_layer(value: &str) -> Result<Self, String> {
        if let Ok(shield) = value.parse::<Self>()
            && shield.layers().len() == 1
        {
            return Ok(shield);
        }
        let names = Self::VARIANTS
            .iter()
            .filter(|shield| shield.layers().len() == 1)
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join(" or ");
        Err(format!("expected one shield: {names}"))
    }

    #[cfg(any(feature = "selftest", linux_supported, target_os = "macos", windows))]
    pub(crate) fn cli_args(&self) -> impl Iterator<Item = &str> {
        self.layers()
            .iter()
            .flat_map(|shield| ["--shield", shield.as_ref()])
    }
}

/// The selected shields in activation order, as reported on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ShieldOrder(pub(crate) Option<Shield>);

impl serde::Serialize for ShieldOrder {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let layers = self.0.as_ref().map_or(&[][..], Shield::layers);
        serializer.collect_seq(layers.iter().map(AsRef::as_ref))
    }
}

#[cfg(linux_supported)]
impl<'de> serde::Deserialize<'de> for ShieldOrder {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};

        struct Order;

        impl<'de> Visitor<'de> for Order {
            type Value = Option<Shield>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("zero to two distinct Linux shields")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first = seq.next_element::<Shield>()?;
                let second = seq.next_element::<Shield>()?;
                if second.is_some() && seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(3, &self));
                }
                match (first, second) {
                    (None, None) => Ok(None),
                    (Some(shield @ (Shield::Container | Shield::Machine)), None) => {
                        Ok(Some(shield))
                    }
                    (Some(Shield::Container), Some(Shield::Machine)) => {
                        Ok(Some(Shield::ContainerMachine))
                    }
                    (Some(Shield::Machine), Some(Shield::Container)) => {
                        Ok(Some(Shield::MachineContainer))
                    }
                    _ => Err(A::Error::custom("invalid shield order")),
                }
            }
        }

        deserializer.deserialize_seq(Order).map(Self)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NativeSandbox {
    pub(crate) shield: Shield,
}

impl NativeSandbox {
    pub(crate) fn from_optional_layers(layers: &[Shield]) -> crate::error::Result<Option<Self>> {
        (!layers.is_empty())
            .then(|| Self::from_layers(layers))
            .transpose()
    }
    pub(crate) fn from_layers(layers: &[Shield]) -> crate::error::Result<Self> {
        let shield = match layers {
            [shield] if shield.layers().len() == 1 => *shield,
            #[cfg(linux_supported)]
            [Shield::Container, Shield::Machine] => Shield::ContainerMachine,
            #[cfg(linux_supported)]
            [Shield::Machine, Shield::Container] => Shield::MachineContainer,
            [] => {
                return Err(Error::Usage {
                    message: "at least one --shield is required".to_owned(),
                });
            }
            _ => {
                let expected = if cfg!(linux_supported) {
                    "one or two distinct shields"
                } else {
                    "exactly one shield"
                };
                return Err(Error::Usage {
                    message: format!("--shield expects {expected}"),
                });
            }
        };
        Ok(Self { shield })
    }
}

#[cfg_attr(
    not(any(linux_supported, target_os = "macos", windows)),
    allow(dead_code)
)]
pub(crate) struct NativeLaunch<'a> {
    pub(crate) cwd: &'a Path,
    pub(crate) tool: &'a OsStr,
    pub(crate) args: &'a [OsString],
    pub(crate) limits: Option<crate::policy::resources::ResourceLimits>,
    #[cfg(any(linux_supported, target_os = "macos"))]
    pub(crate) monitor: Option<&'a Socket>,
    #[cfg(any(linux_supported, target_os = "macos"))]
    pub(crate) inherited_fds: &'a [RawFd],
}

#[cfg(target_os = "windows")]
#[derive(Debug)]
pub(crate) enum WindowsCommand {
    Install {
        restricted_accounts: u16,
        unrestricted_accounts: u16,
        proxy_port_low: u16,
        proxy_port_high: u16,
        requesting_sid: Option<String>,
    },
    PrepareAppContainer,
    Status,
    Uninstall,
}

pub(crate) trait Sandbox: Sync {
    /// Check whether this shield accepts the lowered policy.
    fn validate(&self, policy: &AccessPolicy) -> crate::error::Result<()>;

    fn probe(&self) -> Result<()>;

    /// Check the policy and any host prerequisites for this shield.
    fn check(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        self.validate(policy)?;
        self.probe().map_err(|error| {
            error
                .downcast::<Error>()
                .unwrap_or_else(|cause| Error::sandbox_setup(cause.into_boxed_dyn_error()))
        })
    }

    fn doctor(&self) -> Result<DoctorReport>;

    /// Execute a command after validating its policy.
    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        #[cfg(unix)] monitor_socket: Option<&mut Socket>,
        #[cfg(unix)] inherited_fds: &[RawFd],
    ) -> Result<i32>;
}
