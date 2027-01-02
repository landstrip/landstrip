// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Host;
use landstrip_sandbox::error::{Error, Result};
use landstrip_sandbox::launch::Sandbox;
use landstrip_sandbox::shield::{Shield, ShieldOrder};
use landstrip_windows::{AppContainer, RestrictedUser};
pub(crate) use landstrip_windows::{
    Management, Native, Pipe, RESTRICTED_USER_RUNNER, WindowsCommand, Worker,
};

impl Host {
    /// Select the sandbox that enforces `shields`. An empty order has none.
    pub(crate) fn sandbox(shields: ShieldOrder) -> Result<&'static dyn Sandbox> {
        match shields.layers() {
            [Shield::AppContainer] => Ok(&AppContainer),
            [Shield::RestrictedUser] => Ok(&RestrictedUser),
            _ => Err(Error::PlatformUnsupported),
        }
    }
}
