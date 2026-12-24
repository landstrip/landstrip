// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::client::Reply;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Deserialize, Serialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum Status {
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
    pub(crate) fn error(&self) -> Option<&str> {
        match self {
            Self::AppContainer { error } | Self::RestrictedUser { error, .. } => error.as_deref(),
        }
    }

    #[cfg(windows)]
    pub(crate) fn call(
        endpoint: Option<&super::Endpoint>,
    ) -> Result<super::outcome::CommandOutcome> {
        super::client::Client {
            max_reply: 64 * 1024,
        }
        .call(
            endpoint,
            serde_json::json!({"method": "io.github.landstrip.Windows.Status"}),
            Self::validate_reply,
        )
    }

    pub(crate) fn validate_reply(body: &[u8]) -> Result<bool> {
        let reply: Reply<Self> = serde_json::from_slice(body)?;
        let status = reply.parameters;
        if let Some(error) = status.error() {
            ensure!(!error.is_empty(), "empty Windows status error");
            return Ok(false);
        }
        if let Self::RestrictedUser {
            complete,
            accounts_healthy,
            runner_healthy,
            proxy_port_low,
            proxy_port_high,
            ..
        } = status
        {
            ensure!(
                complete && accounts_healthy && runner_healthy,
                "inconsistent restricted-user status"
            );
            ensure!(
                proxy_port_low > 0
                    && (proxy_port_low..=proxy_port_low.saturating_add(64))
                        .contains(&proxy_port_high),
                "invalid restricted-user proxy port range"
            );
        }
        Ok(true)
    }
}
