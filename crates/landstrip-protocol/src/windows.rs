// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The Windows installation status.

use crate::Endpoint;
use crate::client::{Client, Reply};
use crate::outcome::CommandOutcome;
use anyhow::{Result, ensure};
use landstrip_sandbox::windows::Status;

/// Asks for the state of the Windows installation.
pub struct StatusRequest;

impl StatusRequest {
    /// Requests the status from `endpoint`, or from a private service.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or its reply invalid.
    pub fn call(endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
        Client {
            max_reply: 64 * 1024,
        }
        .call(
            endpoint,
            serde_json::json!({"method": "io.github.landstrip.Windows.Status"}),
            Self::validate_reply,
        )
    }

    /// Checks a reply and returns whether it reports a healthy installation.
    ///
    /// # Errors
    ///
    /// Returns an error if the reply is malformed or contradicts itself.
    pub fn validate_reply(body: &[u8]) -> Result<bool> {
        let reply: Reply<Status> = serde_json::from_slice(body)?;
        let status = reply.parameters;
        if let Some(error) = status.error() {
            ensure!(!error.is_empty(), "empty Windows status error");
            return Ok(false);
        }
        if let Status::RestrictedUser {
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
