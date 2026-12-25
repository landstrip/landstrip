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
const MAX_REPLY_CAPACITY: usize = 16 * 1024 * 1024;
const MAX_REPLY_BYTES: u64 = MAX_REPLY_CAPACITY as u64;

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn reply_frame(reply: impl Serialize) -> serde_json::Result<Vec<u8>> {
    let mut frame = serde_json::to_vec(&reply)?;
    frame.push(0);
    Ok(frame)
}

#[cfg(any(linux_supported, target_os = "macos", windows, feature = "selftest"))]
#[derive(Serialize)]
struct Success<T> {
    parameters: T,
}

/// Encode typed parameters directly, without building a JSON value tree.
#[cfg(any(linux_supported, target_os = "macos", windows, feature = "selftest"))]
pub(crate) fn success_frame(parameters: impl Serialize) -> serde_json::Result<Vec<u8>> {
    reply_frame(Success { parameters })
}

#[cfg(any(linux_supported, target_os = "macos", windows))]
fn bounded_success_frame(parameters: impl Serialize, limit: usize) -> serde_json::Result<Vec<u8>> {
    struct Frame {
        bytes: Vec<u8>,
        limit: usize,
    }

    impl Write for Frame {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let len = self.bytes.len();
            // Count the trailing NUL against both the length and capacity limits.
            if buf.len() >= self.limit - len {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            let required = len + buf.len() + 1;
            let capacity = self.bytes.capacity();
            if required > capacity {
                let next = capacity.saturating_mul(2).max(required).min(self.limit);
                self.bytes.reserve_exact(next - len);
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut frame = Frame {
        bytes: Vec::with_capacity(128.min(limit)),
        limit,
    };
    serde_json::to_writer(&mut frame, &Success { parameters })?;
    frame.bytes.push(0);
    Ok(frame.bytes)
}

#[derive(Serialize)]
#[serde(tag = "error", content = "parameters")]
pub(crate) enum ServiceFailure {
    #[serde(rename = "io.github.landstrip.Jobs.NotFound")]
    JobNotFound { message: String },
    #[serde(rename = "io.github.landstrip.Jobs.WaitTimeout")]
    JobWaitTimeout { message: String },
    #[serde(rename = "io.github.landstrip.Jobs.Failed")]
    JobFailed { message: String },
    #[serde(rename = "io.github.landstrip.Diagnostics.ProbeFailed")]
    ProbeFailed { message: String },
    #[cfg(windows)]
    #[serde(rename = "io.github.landstrip.Windows.Failed")]
    WindowsFailed { diagnostic: failure::Diagnostic },
}

impl ServiceFailure {
    pub(crate) fn job(error: &anyhow::Error) -> Self {
        let message = format!("{error:#}");
        if error.is::<crate::jobs::NoSuchJob>() {
            Self::JobNotFound { message }
        } else if error.is::<crate::jobs::WaitTimeout>() {
            Self::JobWaitTimeout { message }
        } else {
            Self::JobFailed { message }
        }
    }

    pub(crate) fn probe(error: &anyhow::Error) -> Self {
        Self::ProbeFailed {
            message: format!("{error:#}"),
        }
    }

    #[cfg(windows)]
    pub(crate) fn windows(error: &anyhow::Error) -> Self {
        Self::WindowsFailed {
            diagnostic: error.into(),
        }
    }

    pub(crate) fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        output.write_all(&reply_frame(self)?)
    }
}
