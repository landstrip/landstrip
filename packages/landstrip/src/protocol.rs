// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The Varlink boundary. Domain errors retain their sources until this point;
//! only wire types own serialized diagnostics.

mod failure;
pub(crate) mod monitor;
pub(crate) mod outcome;
#[cfg(any(linux_supported, target_os = "macos", windows))]
pub(crate) mod service;
#[cfg(unix)]
#[path = "host/posix/protocol/socket.rs"]
pub(crate) mod socket;

use failure::Failure;
use serde::Serialize;
use std::io::{self, Write};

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

pub(crate) fn write_failure(output: &mut impl Write, error: &anyhow::Error) -> io::Result<()> {
    output.write_all(&reply_frame(Failure::from(error).body())?)
}
