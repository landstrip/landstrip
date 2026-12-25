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
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use apple::Native;
#[cfg(target_os = "macos")]
use apple::Seatbelt;
#[cfg(not(any(linux_supported, target_os = "macos", target_os = "windows")))]
pub(crate) use fallback::Native;
#[cfg(linux_supported)]
pub(crate) use landstrip_linux::native::Native;
#[cfg(linux_supported)]
use linux::container::{Activation, ContainerShield};
#[cfg(linux_supported)]
pub(crate) use linux::machine::MachineShield;
#[cfg(target_os = "windows")]
use windows::{AppContainer, RestrictedUser};
#[cfg(target_os = "windows")]
pub(crate) use windows::{Management, Native, Pipe, RESTRICTED_USER_RUNNER, Worker};

use landstrip_sandbox::error::{Error, Result};
use landstrip_sandbox::launch::Sandbox;
#[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
use landstrip_sandbox::shield::Shield;
use landstrip_sandbox::shield::ShieldOrder;

/// The sandboxes of this platform.
pub(crate) struct Host;

impl Host {
    /// Select the sandbox that enforces `shields`. An empty order has none.
    pub(crate) fn sandbox(shields: ShieldOrder) -> Result<&'static dyn Sandbox> {
        match shields.layers() {
            #[cfg(target_os = "macos")]
            [Shield::Seatbelt] => Ok(&Seatbelt),
            #[cfg(linux_supported)]
            [Shield::Container] => Ok(&ContainerShield),
            #[cfg(linux_supported)]
            [Shield::Machine] => Ok(&MachineShield { layer: None }),
            #[cfg(linux_supported)]
            [Shield::Container, Shield::Machine] => Ok(&MachineShield {
                layer: Some(Activation::BeforeVm),
            }),
            #[cfg(linux_supported)]
            [Shield::Machine, Shield::Container] => Ok(&MachineShield {
                layer: Some(Activation::AfterVm),
            }),
            #[cfg(target_os = "windows")]
            [Shield::AppContainer] => Ok(&AppContainer),
            #[cfg(target_os = "windows")]
            [Shield::RestrictedUser] => Ok(&RestrictedUser),
            _ => Err(Error::PlatformUnsupported),
        }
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
    Uninstall,
}
