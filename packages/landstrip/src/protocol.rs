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
use varlink::{Reply, sansio::protocol::serialize_reply};

pub(crate) fn write_reply(output: &mut impl Write, reply: &Reply) -> io::Result<()> {
    output.write_all(&serialize_reply(reply).map_err(io::Error::other)?)
}

/// Encode typed parameters directly, without building a JSON value tree.
pub(crate) fn success_frame(parameters: impl Serialize) -> serde_json::Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Success<T> {
        parameters: T,
    }

    let mut frame = serde_json::to_vec(&Success { parameters })?;
    frame.push(0);
    Ok(frame)
}

pub(crate) fn write_failure(output: &mut impl Write, error: &anyhow::Error) -> io::Result<()> {
    write_reply(output, &Failure::from(error).reply()?)
}
