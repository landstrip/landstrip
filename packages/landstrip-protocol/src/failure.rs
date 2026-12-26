// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Failures as Varlink errors.

mod schema;

use crate::frame::Frame;
use crate::jobs::{NoSuchJob, WaitTimeout};
use landstrip_sandbox::error::{Error, PolicyViolation};
use serde::Serialize;
use std::io::{self, Write};

/// The platform's error namespace is explicit: a Windows status must never be
/// interpreted as a Unix errno with the same numeric value.
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum Origin {
    Linux,
    Macos,
    Windows,
    Other,
}

#[derive(Debug, Serialize)]
struct SystemError {
    origin: Origin,
    code: i32,
}

/// An error with its causes, and the system error code among them.
#[derive(Debug, Serialize)]
pub struct Diagnostic {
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

macro_rules! failure_type {
    (string) => {
        String
    };
    ($name:ident) => {
        $name
    };
}

macro_rules! failure_enum {
    ($(
        $name:ident(
            $(? $optional:ident: $optional_type:ident,)*
            $($field:ident: $ty:ident),*
        )
    ),* $(,)?) => {
        /// Named Varlink errors, not successful replies containing an error string.
        /// Each variant fixes its own parameters at the type level. These definitions
        /// correspond to the errors in io.github.landstrip.Sandbox.varlink.
        #[derive(Debug, Serialize, strum::IntoStaticStr)]
        #[serde(untagged)]
        #[strum(prefix = "io.github.landstrip.Sandbox.")]
        pub(crate) enum Failure {
            $(
                $name {
                    $(
                        #[serde(skip_serializing_if = "Option::is_none")]
                        $optional: Option<failure_type!($optional_type)>,
                    )*
                    $($field: failure_type!($ty),)*
                },
            )*
        }
    };
}

schema::failure!(failure_enum);

#[derive(Serialize)]
pub(crate) struct FailureBody<'a> {
    error: &'static str,
    parameters: &'a Failure,
}

impl Failure {
    pub(crate) fn body(&self) -> FailureBody<'_> {
        FailureBody {
            error: self.into(),
            parameters: self,
        }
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
            Some(Error::IntegerTooLarge) => Self::IntegerTooLarge {},
            Some(Error::PlatformUnsupported) => Self::PlatformUnsupported {},
            None => Self::InternalError {
                diagnostic: error.into(),
            },
        }
    }
}

/// A failed call to the Landstrip service.
#[derive(Serialize)]
#[serde(tag = "error", content = "parameters")]
pub enum ServiceFailure {
    #[serde(rename = "io.github.landstrip.Jobs.NotFound")]
    JobNotFound { message: String },
    #[serde(rename = "io.github.landstrip.Jobs.WaitTimeout")]
    JobWaitTimeout { message: String },
    #[serde(rename = "io.github.landstrip.Jobs.Failed")]
    JobFailed { message: String },
    #[serde(rename = "io.github.landstrip.Diagnostics.ProbeFailed")]
    ProbeFailed { message: String },
    #[serde(rename = "io.github.landstrip.Windows.Failed")]
    WindowsFailed { diagnostic: Diagnostic },
}

impl ServiceFailure {
    #[must_use]
    pub fn job(error: &anyhow::Error) -> Self {
        let message = format!("{error:#}");
        if error.is::<NoSuchJob>() {
            Self::JobNotFound { message }
        } else if error.is::<WaitTimeout>() {
            Self::JobWaitTimeout { message }
        } else {
            Self::JobFailed { message }
        }
    }

    #[must_use]
    pub fn probe(error: &anyhow::Error) -> Self {
        Self::ProbeFailed {
            message: format!("{error:#}"),
        }
    }

    #[must_use]
    pub fn windows(error: &anyhow::Error) -> Self {
        Self::WindowsFailed {
            diagnostic: error.into(),
        }
    }

    /// Writes the failure as one frame.
    ///
    /// # Errors
    ///
    /// Returns an error if `output` does not accept the frame.
    pub fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        output.write_all(&Frame::encode(self)?)
    }
}
