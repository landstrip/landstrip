// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::client::{Client, Reply};
use super::outcome::CommandOutcome;
use super::{Empty, Endpoint, MAX_REPLY_BYTES};
use crate::jobs::{Job, JobId, Start, State};
use anyhow::{Result, ensure};
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

#[derive(Debug, Serialize)]
#[serde(tag = "method", content = "parameters")]
pub(crate) enum Request {
    #[serde(rename = "io.github.landstrip.Jobs.Start")]
    Start(Box<Start>),
    #[serde(rename = "io.github.landstrip.Jobs.List")]
    List,
    #[serde(rename = "io.github.landstrip.Jobs.Get")]
    Get { id: JobId },
    #[serde(rename = "io.github.landstrip.Jobs.Stop")]
    Stop { id: JobId },
    #[serde(rename = "io.github.landstrip.Jobs.Wait")]
    Wait {
        id: JobId,
        #[serde(rename = "timeoutMs", skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JobReply {
    pub job: Job,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListReply<T> {
    pub jobs: T,
}

struct ListStatus {
    all_running: bool,
}

impl<'de> Deserialize<'de> for ListStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JobsVisitor;

        impl<'de> Visitor<'de> for JobsVisitor {
            type Value = ListStatus;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a sequence")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut jobs: A) -> Result<Self::Value, A::Error> {
                let mut all_running = true;
                // Keep parsing after terminal jobs so malformed records still take precedence.
                while let Some(job) = jobs.next_element::<Job>()? {
                    all_running &= job.state == State::Running;
                }
                Ok(ListStatus { all_running })
            }
        }

        deserializer.deserialize_seq(JobsVisitor)
    }
}

impl Request {
    pub(crate) fn call(&self, endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
        Client {
            max_reply: MAX_REPLY_BYTES,
        }
        .call(endpoint, self, |body| self.validate(body))
    }

    fn validate(&self, body: &[u8]) -> Result<bool> {
        match self {
            Self::List => {
                let reply: Reply<ListReply<ListStatus>> = serde_json::from_slice(body)?;
                ensure!(
                    reply.parameters.jobs.all_running,
                    "list returned a terminal job"
                );
            }
            Self::Stop { .. } => {
                serde_json::from_slice::<Reply<Empty>>(body)?;
            }
            Self::Start(_) | Self::Get { .. } | Self::Wait { .. } => {
                let reply: Reply<JobReply> = serde_json::from_slice(body)?;
                let job = reply.parameters.job;
                if let Self::Get { id } | Self::Wait { id, .. } = self {
                    ensure!(*id == job.id, "unexpected job id");
                }
                ensure!(
                    !matches!(self, Self::Wait { .. }) || job.state != State::Running,
                    "wait returned a running job"
                );
            }
        }
        Ok(true)
    }
}
