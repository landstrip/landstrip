// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The job interface.

use crate::Endpoint;
use crate::client::Client;
use crate::frame::{Empty, Frame, MAX_REPLY_BYTES};
use crate::outcome::CommandOutcome;
use crate::parameters::Parameters;
use anyhow::{Result, ensure};
use landstrip_sandbox::shield::ShieldOrder;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;
use std::time::Duration;

/// The name of one job.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "String")]
pub struct JobId(String);

#[derive(Debug, thiserror::Error)]
#[error("invalid job id: expected 32 lowercase hex digits")]
pub struct InvalidJobId;

impl JobId {
    /// Draws a random id.
    ///
    /// # Errors
    ///
    /// Returns an error if the system has no random source.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        Ok(Self(hex::encode(bytes)))
    }

    fn valid(id: &str) -> bool {
        id.len() == 32 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for JobId {
    type Error = InvalidJobId;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        if Self::valid(&id) {
            Ok(Self(id))
        } else {
            Err(InvalidJobId)
        }
    }
}

impl FromStr for JobId {
    type Err = InvalidJobId;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        id.to_owned().try_into()
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("no such job: {0}")]
pub struct NoSuchJob(pub JobId);

#[derive(Debug, thiserror::Error)]
#[error("timed out waiting for job {0}")]
pub struct WaitTimeout(pub JobId);

/// How far a job has come.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum State {
    Running,
    Exited {
        exit_code: i32,
    },
    Stopped {
        exit_code: i32,
    },
    TimedOut {
        exit_code: i32,
    },
    Failed {
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
}

/// The published record of a job.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: JobId,
    pub program: String,
    #[serde(flatten)]
    pub state: State,
    pub started_usec: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "camelCase", deny_unknown_fields)]
pub enum Ownership {
    Parent {},
    Detached {},
    Pid { pid: NonZeroU32 },
}

/// A job to start.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Start {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub shields: ShieldOrder,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Ownership>,
}

impl Start {
    fn validate(&self) -> Result<(), &'static str> {
        for (name, value) in [
            ("program", Some(&self.program)),
            ("policy", self.policy.as_ref()),
            ("cwd", self.cwd.as_ref()),
            ("output", self.output.as_ref()),
        ] {
            if value.is_some_and(|v| v.is_empty() || v.contains('\0')) {
                return Err(name);
            }
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err("args");
        }
        if self.policy.as_deref() == Some("-") {
            return Err("policy");
        }
        if matches!(self.owner, Some(Ownership::Parent {})) {
            return Err("owner");
        }
        Ok(())
    }
}

/// A call to the job interface.
#[derive(Debug, Serialize)]
#[serde(tag = "method", content = "parameters")]
pub enum Request {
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
pub struct JobReply {
    pub job: Job,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListReply<T> {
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
    /// Decodes a call to `method`, given with its leading dot. Returns `None`
    /// if the interface has no such method.
    ///
    /// # Errors
    ///
    /// Returns the name of the invalid parameter.
    pub fn bind<'a>(method: &str, parameters: Option<&'a Value>) -> Result<Option<Self>, &'a str> {
        let fields = Parameters::new(parameters);
        let parse_id = |value: Option<&Value>| {
            value
                .and_then(Value::as_str)
                .and_then(|id| id.parse::<JobId>().ok())
                .ok_or("id")
        };
        let only_id = || fields.only(Some("id")).and_then(parse_id);
        Ok(Some(match method {
            ".Start" => {
                let params = parameters.filter(|p| p.is_object()).ok_or("parameters")?;
                if params.get("owner").is_some_and(|owner| !owner.is_object()) {
                    return Err("owner");
                }
                let request = Start::deserialize(params).map_err(|_| "parameters")?;
                request.validate()?;
                Self::Start(Box::new(request))
            }
            ".List" => {
                fields.only(None)?;
                Self::List
            }
            ".Get" => Self::Get { id: only_id()? },
            ".Stop" => Self::Stop { id: only_id()? },
            ".Wait" => {
                let params = fields.object(&["id", "timeoutMs"], "id")?;
                let timeout_ms = params
                    .get("timeoutMs")
                    .map(|v| {
                        v.as_u64()
                            .filter(|ms| i64::try_from(*ms).is_ok())
                            .ok_or("timeoutMs")
                    })
                    .transpose()?;
                Self::Wait {
                    id: parse_id(params.get("id"))?,
                    timeout_ms,
                }
            }
            _ => return Ok(None),
        }))
    }

    /// Sends the call to `endpoint`, or to a private service.
    ///
    /// A finite endpoint wait has a reply budget of `timeoutMs` plus five
    /// seconds, starting after the request is written.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable, the reply budget
    /// expires, or the reply is invalid.
    pub fn call(&self, endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
        let reply_timeout = match self {
            Self::Wait {
                timeout_ms: Some(ms),
                ..
            } => Some(Duration::from_millis(*ms) + Duration::from_secs(5)),
            _ => None,
        };
        Client {
            max_reply: MAX_REPLY_BYTES,
        }
        .call_with_reply_timeout(endpoint, self, reply_timeout, |body| self.validate(body))
    }

    fn validate(&self, body: &[u8]) -> Result<bool> {
        match self {
            Self::List => {
                let jobs = Frame::decode_success::<ListReply<ListStatus>>(body)?.jobs;
                ensure!(jobs.all_running, "list returned a terminal job");
            }
            Self::Stop { .. } => {
                Frame::decode_success::<Empty>(body)?;
            }
            Self::Start(_) | Self::Get { .. } | Self::Wait { .. } => {
                let job = Frame::decode_success::<JobReply>(body)?.job;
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
