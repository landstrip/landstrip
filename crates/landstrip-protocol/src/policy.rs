// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The policy interface.

use crate::Endpoint;
use crate::client::Client;
use crate::failure::Diagnostic;
use crate::frame::{Empty, Frame, MAX_REPLY_BYTES};
use crate::outcome::CommandOutcome;
use crate::parameters::Parameters;
use anyhow::{Result, ensure};
use landstrip_sandbox::error::{Error, PolicyViolation};
use landstrip_sandbox::policy::settings::{Limits, PolicyFormat, Settings, Source};
use landstrip_sandbox::shield::ShieldOrder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The program a policy is resolved for.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub program: PathBuf,
    pub format: PolicyFormat,
}

/// Policy documents and the context that resolves them.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Input {
    pub sources: Vec<Source>,
    pub cwd: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_root: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<Tool>,
}

impl Input {
    fn valid(&self) -> bool {
        let absolute =
            |path: &Path| path.is_absolute() && !path.as_os_str().as_encoded_bytes().contains(&0);
        absolute(&self.cwd)
            && self.policy_root.as_deref().is_none_or(absolute)
            && self.tool.as_ref().is_none_or(|tool| {
                !tool.program.as_os_str().is_empty()
                    && !tool.program.as_os_str().as_encoded_bytes().contains(&0)
            })
            && self.sources.iter().all(|source| match source {
                Source::File { path, .. } => absolute(path),
                Source::Inline { .. } => true,
            })
    }

    /// Loads and merges the policy documents.
    ///
    /// # Errors
    ///
    /// Returns an error if a document is unreadable or invalid.
    pub fn load(&self) -> std::result::Result<Settings, Error> {
        let (tool, format) = self
            .tool
            .as_ref()
            .map(|tool| (Some(tool.program.as_os_str()), tool.format))
            .unwrap_or_default();
        Settings::load_sources(&self.sources, format, tool, &self.cwd)
    }
}

/// A call to the policy interface.
#[derive(Serialize)]
#[serde(tag = "method", content = "parameters")]
pub enum Request {
    #[serde(rename = "io.github.landstrip.Policy.Check")]
    Check { input: Input, shields: ShieldOrder },
    #[serde(rename = "io.github.landstrip.Policy.Resolve")]
    Resolve { input: Input },
}

/// The reply that carries a resolved policy.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resolved<T> {
    pub policy: T,
}

// Borrow just the fields this client checks; it returns the original frame.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyFields<'a> {
    #[serde(borrow)]
    write_roots: &'a RawValue,
    #[serde(borrow)]
    read_access: &'a RawValue,
    #[serde(borrow)]
    network_access: &'a RawValue,
    #[serde(default)]
    limits: ResolvedLimits,
}

// Only input documents accept memory strings. Resolve returns a byte count.
#[derive(Default, Deserialize)]
struct ResolvedLimits {
    memory: Option<i64>,
    #[serde(flatten)]
    _other: Limits,
}

impl PolicyFields<'_> {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.write_roots.get().starts_with('['),
            "writeRoots must be an array"
        );
        ensure!(
            self.read_access.get().starts_with('{'),
            "readAccess must be an object"
        );
        ensure!(
            self.network_access.get().starts_with('{'),
            "networkAccess must be an object"
        );
        ensure!(
            self.limits.memory.is_none_or(|bytes| bytes > 0),
            "limits.memory must be a positive byte count"
        );
        Ok(())
    }
}

impl Request {
    /// Decodes a call to `method`, which is `.Check` or `.Resolve`.
    ///
    /// # Errors
    ///
    /// Returns the name of the invalid parameter.
    pub fn bind<'a>(
        method: &str,
        parameters: Option<&'a Value>,
    ) -> std::result::Result<Self, &'a str> {
        let known: &[_] = match method {
            ".Check" => &["input", "shields"],
            _ => &["input"],
        };
        let params = Parameters::new(parameters).object(known, "input")?;
        let input = Input::deserialize(params.get("input").ok_or("input")?).map_err(|_| "input")?;
        if !input.valid() {
            return Err("input");
        }
        if method == ".Check" {
            let shields = ShieldOrder::deserialize(params.get("shields").ok_or("shields")?)
                .map_err(|_| "shields")?;
            Ok(Self::Check { input, shields })
        } else {
            Ok(Self::Resolve { input })
        }
    }

    /// Sends the call to `endpoint`, or to a private service.
    ///
    /// # Errors
    ///
    /// Returns an error if the service is unreachable or its reply invalid.
    pub fn call(&self, endpoint: Option<&Endpoint>) -> Result<CommandOutcome> {
        Client {
            max_reply: MAX_REPLY_BYTES,
        }
        .call(endpoint, self, |body| {
            match self {
                Self::Check { .. } => {
                    Frame::decode_success::<Empty>(body)?;
                }
                Self::Resolve { .. } => {
                    let reply = Frame::decode_success::<Resolved<PolicyFields<'_>>>(body)?;
                    reply.policy.validate()?;
                }
            }
            Ok(true)
        })
    }
}

/// Why a policy call failed.
#[derive(Serialize)]
#[serde(tag = "error", content = "parameters")]
pub enum Failure<'a> {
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

impl<'a> From<&'a anyhow::Error> for Failure<'a> {
    fn from(error: &'a anyhow::Error) -> Self {
        match Error::find_in(error) {
            Some(Error::Policy(violation)) => Self::InvalidPolicy {
                violation: *violation,
            },
            Some(Error::PolicyParseFailed { context, .. }) => Self::ParseFailed {
                context,
                diagnostic: error.into(),
            },
            Some(Error::PolicyIoFailed { context, .. }) => Self::IoFailed {
                context,
                diagnostic: error.into(),
            },
            Some(Error::SandboxSetupFailed { .. }) => Self::HostUnavailable {
                diagnostic: error.into(),
            },
            _ => Self::Failed {
                diagnostic: error.into(),
            },
        }
    }
}

impl Failure<'_> {
    /// Writes the failure as one frame.
    ///
    /// # Errors
    ///
    /// Returns an error if `output` does not accept the frame.
    pub fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        output.write_all(&Frame::encode(self)?)
    }
}
