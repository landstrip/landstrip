// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::error::{Error, PolicyViolation};
use serde::Serialize;
use std::io;
use varlink::Reply;

/// The platform's error namespace is explicit: a Windows status must never be
/// interpreted as a Unix errno with the same numeric value.
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Origin {
    Linux,
    Macos,
    Windows,
    Other,
}

#[derive(Debug, Serialize)]
pub(crate) struct SystemError {
    origin: Origin,
    code: i32,
}

#[derive(Debug, Serialize)]
pub(crate) struct Diagnostic {
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<SystemError>,
}

impl From<&anyhow::Error> for Diagnostic {
    fn from(error: &anyhow::Error) -> Self {
        let origin = if cfg!(target_os = "linux") {
            Origin::Linux
        } else if cfg!(target_os = "macos") {
            Origin::Macos
        } else if cfg!(target_os = "windows") {
            Origin::Windows
        } else {
            Origin::Other
        };
        let code = error.chain().find_map(|source| {
            source
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
        });
        Self {
            message: format!("{error:#}"),
            system: code.map(|code| SystemError { origin, code }),
        }
    }
}

/// Named Varlink errors, not successful replies containing an error string.
/// Each variant fixes its own parameters at the type level. These definitions
/// correspond to the errors in io.github.landstrip.Sandbox.varlink.
#[derive(Debug, Serialize, strum::IntoStaticStr)]
#[serde(untagged)]
pub(super) enum Failure {
    #[strum(serialize = "io.github.landstrip.Sandbox.InvalidArgument")]
    InvalidArgument { message: String },
    #[strum(serialize = "io.github.landstrip.Sandbox.InvalidPolicy")]
    InvalidPolicy { violation: PolicyViolation },
    #[strum(serialize = "io.github.landstrip.Sandbox.PolicyParseFailed")]
    PolicyParseFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        diagnostic: Diagnostic,
    },
    #[strum(serialize = "io.github.landstrip.Sandbox.PolicyIoFailed")]
    PolicyIoFailed {
        #[serde(skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        diagnostic: Diagnostic,
    },
    #[strum(serialize = "io.github.landstrip.Sandbox.SandboxSetupFailed")]
    SandboxSetupFailed { diagnostic: Diagnostic },
    #[strum(serialize = "io.github.landstrip.Sandbox.SuperviseFailed")]
    SuperviseFailed { diagnostic: Diagnostic },
    #[strum(serialize = "io.github.landstrip.Sandbox.LaunchFailed")]
    LaunchFailed {
        program: String,
        diagnostic: Diagnostic,
    },
    #[strum(serialize = "io.github.landstrip.Sandbox.HostJobIncompatible")]
    HostJobIncompatible { diagnostic: Diagnostic },
    #[strum(serialize = "io.github.landstrip.Sandbox.ResourceLimitsUnavailable")]
    #[cfg_attr(not(linux_supported), allow(dead_code))]
    ResourceLimitsUnavailable { diagnostic: Diagnostic },
    #[strum(serialize = "io.github.landstrip.Sandbox.IntegerTooLarge")]
    IntegerTooLarge {},
    #[strum(serialize = "io.github.landstrip.Sandbox.PlatformUnsupported")]
    PlatformUnsupported {},
    #[strum(serialize = "io.github.landstrip.Sandbox.InternalError")]
    InternalError { diagnostic: Diagnostic },
}

#[derive(Serialize)]
pub(super) struct FailureBody<'a> {
    error: &'static str,
    parameters: &'a Failure,
}

impl Failure {
    pub(super) fn body(&self) -> FailureBody<'_> {
        FailureBody {
            error: self.into(),
            parameters: self,
        }
    }
    pub(super) fn reply(&self) -> serde_json::Result<Reply> {
        let name = <&'static str>::from(self);
        Ok(Reply::error(name, Some(serde_json::to_value(self)?)))
    }
}

impl From<&anyhow::Error> for Failure {
    fn from(error: &anyhow::Error) -> Self {
        match Error::find_in(error) {
            Some(Error::Usage { message }) => Self::InvalidArgument {
                message: message.clone(),
            },
            Some(Error::Policy(violation)) => Self::InvalidPolicy {
                violation: *violation,
            },
            Some(Error::PolicyParseFailed { context, .. }) => Self::PolicyParseFailed {
                context: context.clone(),
                diagnostic: error.into(),
            },
            Some(Error::PolicyIoFailed { context, .. }) => Self::PolicyIoFailed {
                context: context.clone(),
                diagnostic: error.into(),
            },
            #[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
            Some(Error::SandboxSetupFailed { .. }) => Self::SandboxSetupFailed {
                diagnostic: error.into(),
            },
            Some(Error::SuperviseFailed { .. }) => Self::SuperviseFailed {
                diagnostic: error.into(),
            },
            Some(Error::LaunchFailed { tool, .. }) => Self::LaunchFailed {
                program: tool.to_string_lossy().into_owned(),
                diagnostic: error.into(),
            },
            Some(Error::HostJobIncompatible { .. }) => Self::HostJobIncompatible {
                diagnostic: error.into(),
            },
            #[cfg(linux_supported)]
            Some(Error::ResourceLimitsUnavailable { .. }) => Self::ResourceLimitsUnavailable {
                diagnostic: error.into(),
            },
            Some(Error::IntegerTooLarge) => Self::IntegerTooLarge {},
            Some(Error::PlatformUnsupported) => Self::PlatformUnsupported {},
            None => Self::InternalError {
                diagnostic: error.into(),
            },
        }
    }
}
