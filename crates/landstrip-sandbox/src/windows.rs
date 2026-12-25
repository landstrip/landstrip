// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The state of the Windows sandbox installation.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The backend that Windows runs would use, and its health.
#[derive(Debug, Deserialize, Serialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Status {
    AppContainer {
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    RestrictedUser {
        version: u32,
        complete: bool,
        restricted_accounts: usize,
        unrestricted_accounts: usize,
        proxy_port_low: u16,
        proxy_port_high: u16,
        runner: PathBuf,
        runner_healthy: bool,
        accounts_healthy: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

impl Status {
    /// Why the backend cannot run a sandbox, if it cannot.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        match self {
            Self::AppContainer { error } | Self::RestrictedUser { error, .. } => error.as_deref(),
        }
    }
}
