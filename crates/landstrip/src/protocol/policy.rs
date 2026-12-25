// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::client::{Client, Reply};
use super::failure::Diagnostic;
use super::outcome::CommandOutcome;
use super::{Empty, Endpoint, MAX_REPLY_BYTES, reply_frame};
use crate::host::ShieldOrder;
use anyhow::Result;
use landstrip_sandbox::error::{Error, PolicyViolation};
use landstrip_sandbox::policy::settings::{PolicyFormat, Source};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tool {
    pub(crate) program: PathBuf,
    pub(crate) format: PolicyFormat,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Input {
    pub(crate) sources: Vec<Source>,
    pub(crate) cwd: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tool: Option<Tool>,
}

#[derive(Serialize)]
#[serde(tag = "method", content = "parameters")]
pub(crate) enum Request {
    #[serde(rename = "io.github.landstrip.Policy.Check")]
    Check { input: Input, shields: ShieldOrder },
    #[serde(rename = "io.github.landstrip.Policy.Resolve")]
    Resolve { input: Input },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resolved<T> {
    pub(super) policy: T,
}

#[derive(Deserialize)]
struct PolicyFields {
    #[serde(rename = "writeRoots")]
    _write_roots: IgnoredAny,
    #[serde(rename = "readAccess")]
    _read_access: IgnoredAny,
    #[serde(rename = "networkAccess")]
    _network_access: IgnoredAny,
}

impl Request {
    pub(crate) fn call(&self, endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
        Client {
            max_reply: MAX_REPLY_BYTES,
        }
        .call(endpoint, self, |body| {
            match self {
                Self::Check { .. } => {
                    serde_json::from_slice::<Reply<Empty>>(body)?;
                }
                Self::Resolve { .. } => {
                    serde_json::from_slice::<Reply<Resolved<PolicyFields>>>(body)?;
                }
            }
            Ok(true)
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "error", content = "parameters")]
enum Failure<'a> {
    #[serde(rename = "io.github.landstrip.Policy.InvalidPolicy")]
    InvalidPolicy { violation: PolicyViolation },
    #[serde(rename = "io.github.landstrip.Policy.ParseFailed")]
    ParseFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        context: &'a Option<String>,
        diagnostic: Diagnostic,
    },
    #[serde(rename = "io.github.landstrip.Policy.IoFailed")]
    IoFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        context: &'a Option<String>,
        diagnostic: Diagnostic,
    },
    #[serde(rename = "io.github.landstrip.Policy.HostUnavailable")]
    HostUnavailable { diagnostic: Diagnostic },
    #[serde(rename = "io.github.landstrip.Policy.Failed")]
    Failed { diagnostic: Diagnostic },
}

pub(crate) fn write_failure(mut output: impl Write, error: &anyhow::Error) -> io::Result<()> {
    let failure = match Error::find_in(error) {
        Some(Error::Policy(violation)) => Failure::InvalidPolicy {
            violation: *violation,
        },
        Some(Error::PolicyParseFailed { context, .. }) => Failure::ParseFailed {
            context,
            diagnostic: error.into(),
        },
        Some(Error::PolicyIoFailed { context, .. }) => Failure::IoFailed {
            context,
            diagnostic: error.into(),
        },
        #[cfg(any(linux_supported, target_os = "macos", windows))]
        Some(Error::SandboxSetupFailed { .. }) => Failure::HostUnavailable {
            diagnostic: error.into(),
        },
        _ => Failure::Failed {
            diagnostic: error.into(),
        },
    };
    output.write_all(&reply_frame(failure)?)
}
