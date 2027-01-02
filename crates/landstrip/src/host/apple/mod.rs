// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Host;
pub(crate) use landstrip_apple::Native;
use landstrip_apple::Seatbelt;
use landstrip_sandbox::error::{Error, Result};
use landstrip_sandbox::launch::Sandbox;
use landstrip_sandbox::shield::{Shield, ShieldOrder};

impl Host {
    /// Select the sandbox that enforces `shields`. An empty order has none.
    pub(crate) fn sandbox(shields: ShieldOrder) -> Result<&'static dyn Sandbox> {
        match shields.layers() {
            [Shield::Seatbelt] => Ok(&Seatbelt),
            _ => Err(Error::PlatformUnsupported),
        }
    }
}
