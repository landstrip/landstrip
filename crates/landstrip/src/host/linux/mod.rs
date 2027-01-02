// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Host;
use landstrip_container::{Activation, ContainerShield};
pub(crate) use landstrip_linux::native::Native;
pub(crate) use landstrip_machine::MachineShield;
use landstrip_sandbox::error::{Error, Result};
use landstrip_sandbox::launch::Sandbox;
use landstrip_sandbox::shield::{Shield, ShieldOrder};

impl Host {
    /// Select the sandbox that enforces `shields`. An empty order has none.
    pub(crate) fn sandbox(shields: ShieldOrder) -> Result<&'static dyn Sandbox> {
        match shields.layers() {
            [Shield::Container] => Ok(&ContainerShield),
            [Shield::Machine] => Ok(&MachineShield { layer: None }),
            [Shield::Container, Shield::Machine] => Ok(&MachineShield {
                layer: Some(Activation::BeforeVm),
            }),
            [Shield::Machine, Shield::Container] => Ok(&MachineShield {
                layer: Some(Activation::AfterVm),
            }),
            _ => Err(Error::PlatformUnsupported),
        }
    }
}
