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
#[cfg(linux_supported)]
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(any(linux_supported, target_os = "macos"))]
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

    #[cfg(feature = "selftest")]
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

impl<'de> serde::Deserialize<'de> for ShieldOrder {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};

        struct Order;

        impl<'de> Visitor<'de> for Order {
            type Value = Option<Shield>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an ordered array of distinct platform shields")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let Some(first) = seq.next_element::<String>()? else {
                    return Ok(None);
                };
                let first = Shield::parse_layer(&first).map_err(A::Error::custom)?;
                let sandbox = if let Some(second) = seq.next_element::<String>()? {
                    let second = Shield::parse_layer(&second).map_err(A::Error::custom)?;
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(A::Error::invalid_length(3, &self));
                    }
                    NativeSandbox::from_layers(&[first, second])
                } else {
                    NativeSandbox::from_layers(&[first])
                };
                sandbox
                    .map(|sandbox| Some(sandbox.shield))
                    .map_err(|_| A::Error::custom("invalid shield order"))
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
        Shield::VARIANTS
            .iter()
            .copied()
            .find(|shield| shield.layers() == layers)
            .map(|shield| Self { shield })
            .ok_or_else(|| Error::Usage {
                message: if layers.is_empty() {
                    "at least one --shield is required"
                } else if cfg!(linux_supported) {
                    "--shield expects one or two distinct shields"
                } else {
                    "--shield expects exactly one shield"
                }
                .to_owned(),
            })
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
    pub(crate) monitor: &'a mut Option<Socket>,
    #[cfg(unix)]
    pub(crate) inherited_fds: Vec<OwnedFd>,
    #[cfg(linux_supported)]
    pub(crate) environment: Option<&'a BTreeMap<String, String>>,
}

#[cfg(any(linux_supported, target_os = "macos"))]
impl NativeLaunch<'_> {
    fn prepare_fds(
        &self,
        writer: &std::io::PipeWriter,
        inherited_fds: &[RawFd],
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let startup = writer.as_raw_fd();
        let excluded: &[_] = match self.monitor.as_ref() {
            Some(socket) => &[startup, socket.as_raw_fd()],
            None => &[startup],
        };
        posix::fd::close_inherited_fds(excluded, inherited_fds)
    }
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
    #[cfg(not(linux_supported))]
    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        #[cfg(unix)] monitor_socket: &mut Option<Socket>,
        #[cfg(unix)] inherited_fds: Vec<OwnedFd>,
    ) -> Result<i32>;
}
