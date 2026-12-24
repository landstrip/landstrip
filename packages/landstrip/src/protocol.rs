// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The Varlink boundary. Domain errors retain their sources until this point;
//! only wire types own serialized diagnostics.

mod client;
pub(crate) mod diagnostics;
mod failure;
pub(crate) mod jobs;
pub(crate) mod monitor;
pub(crate) mod outcome;
pub(crate) mod policy;
#[cfg(any(linux_supported, target_os = "macos", windows))]
pub(crate) mod service;
#[cfg(unix)]
#[path = "host/posix/protocol/socket.rs"]
pub(crate) mod socket;
#[cfg(any(windows, feature = "selftest"))]
pub(crate) mod windows;

use serde::Serialize;
use std::io::{self, Write};

#[cfg(unix)]
pub(crate) type Endpoint = std::path::Path;
#[cfg(windows)]
pub(crate) type Endpoint = str;

const MAX_REQUEST_BYTES: u64 = 64 * 1024;
const MAX_REPLY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn reply_frame(reply: impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(&reply)?;
    frame.push(0);
    Ok(frame)
}

/// Encode typed parameters directly, without building a JSON value tree.
pub(crate) fn success_frame(parameters: impl Serialize) -> serde_json::Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Success<T> {
        parameters: T,
    }

    reply_frame(Success { parameters })
}

#[derive(Serialize)]
pub(crate) struct ServiceFailure {
    pub(crate) error: &'static str,
    pub(crate) parameters: serde_json::Value,
}

impl ServiceFailure {
    pub(crate) fn job(error: &anyhow::Error) -> Self {
        let name = if error.is::<crate::jobs::NoSuchJob>() {
            "io.github.landstrip.Jobs.NotFound"
        } else if error.is::<crate::jobs::WaitTimeout>() {
            "io.github.landstrip.Jobs.WaitTimeout"
        } else {
            "io.github.landstrip.Jobs.Failed"
        };
        Self::new(name, error)
    }

    pub(crate) fn probe(error: &anyhow::Error) -> Self {
        Self::new("io.github.landstrip.Diagnostics.ProbeFailed", error)
    }

    #[cfg(windows)]
    pub(crate) fn windows(error: &anyhow::Error) -> Self {
        Self {
            error: "io.github.landstrip.Windows.Failed",
            parameters: serde_json::json!({"diagnostic": failure::Diagnostic::from(error)}),
        }
    }

    fn new(name: &'static str, error: &anyhow::Error) -> Self {
        Self {
            error: name,
            parameters: serde_json::json!({"message": format!("{error:#}")}),
        }
    }

    pub(crate) fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        output.write_all(&reply_frame(self)?)
    }
}
