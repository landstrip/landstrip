// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Fallback platform implementation for unsupported platforms.
//!
//! Returns an error to communicate that the current operating system is not yet
//! supported by landstrip.

use anyhow::Result;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;

pub(crate) struct Native;

impl Native {
    pub(crate) fn execute(_launch: LaunchRequest<'_>) -> Result<i32> {
        Err(Error::PlatformUnsupported.into())
    }
}
