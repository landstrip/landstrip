// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::Endpoint;
use super::client::{Client, Reply};
use super::outcome::{CommandOutcome, DoctorReport};
use crate::host::ShieldOrder;
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Probe {
    pub(crate) shields: ShieldOrder,
}

impl Probe {
    const METHOD: &'static str = "io.github.landstrip.Diagnostics.Probe";
    pub(super) const MAX_REPLY: u64 = 64 * 1024;
    pub(crate) const WORKER: &'static str = "--probe-worker";

    pub(crate) fn call(&self, endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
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

    pub(super) fn decode(&self, body: &[u8]) -> Result<DoctorReport> {
        let reply: Reply<DoctorReport> = serde_json::from_slice(body)?;
        reply.parameters.validate(self.shields)?;
        Ok(reply.parameters)
    }
}
