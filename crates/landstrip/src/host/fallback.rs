// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Fallback platform implementation for unsupported platforms.
//!
//! Returns an error to communicate that the current operating system is not yet
//! supported by landstrip.

use super::{NativeLaunch, Shield};
use anyhow::Result;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::policy::AccessPolicy;

impl Shield {
    #[cfg(feature = "selftest")]
    pub(crate) fn probe(self) -> Result<()> {
        match self {
            Self::Container => Err(Error::PlatformUnsupported.into()),
        }
    }

    pub(crate) fn validate(self, _policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        match self {
            Self::Container => Err(Error::PlatformUnsupported),
        }
    }

    pub(crate) fn execute(self, _policy: &AccessPolicy, _launch: NativeLaunch<'_>) -> Result<i32> {
        match self {
            Self::Container => Err(Error::PlatformUnsupported.into()),
        }
    }
}

impl NativeLaunch<'_> {
    pub(crate) fn execute(self) -> Result<i32> {
        Err(Error::PlatformUnsupported.into())
    }
}
