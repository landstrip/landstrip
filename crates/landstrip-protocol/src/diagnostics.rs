// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The host probe.

use crate::Endpoint;
use crate::client::{Client, Reply};
use crate::outcome::{CommandOutcome, DoctorReport};
use anyhow::Result;
use landstrip_sandbox::shield::ShieldOrder;
use serde::{Deserialize, Serialize};

/// Asks whether the host can run a stack of shields.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub shields: ShieldOrder,
}

impl Probe {
    const METHOD: &'static str = "io.github.landstrip.Diagnostics.Probe";
    /// Longest reply to a probe, including its terminator.
    pub const MAX_REPLY: u64 = 64 * 1024;
    /// Selects the process that runs the probe.
    pub const WORKER: &'static str = "--probe-worker";

    /// Sends the probe to `endpoint`, or to a private service.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or its reply invalid.
    pub fn call(&self, endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
        #[derive(Serialize)]
        struct Request<'a> {
            method: &'static str,
            parameters: &'a Probe,
        }
        let request = Request {
            method: Self::METHOD,
            parameters: self,
        };
        Client {
            max_reply: Self::MAX_REPLY,
        }
        .call(endpoint, request, |body| Ok(self.decode(body)?.ok))
    }

    /// Decodes a reply to this probe.
    ///
    /// # Errors
    ///
    /// Returns an error if `body` is no reply or answers another probe.
    pub fn decode(&self, body: &[u8]) -> Result<DoctorReport> {
        let reply: Reply<DoctorReport> = serde_json::from_slice(body)?;
        reply.parameters.validate(self.shields)?;
        Ok(reply.parameters)
    }
}
