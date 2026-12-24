// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Foreground Varlink service. Only Linux accepts descriptors and advertises
//! the instance registry. Diagnostics use the sandbox selected by the CLI.

#[cfg(linux_supported)]
#[path = "../host/linux/protocol/service/attestation.rs"]
mod attestation;
mod diagnostics;
mod jobs;
#[cfg(linux_supported)]
#[path = "../host/linux/protocol/service/rights.rs"]
mod rights;
#[cfg(unix)]
#[path = "../host/posix/protocol/service/unix.rs"]
mod unix;

#[cfg(linux_supported)]
use self::attestation::Attestation;
use self::diagnostics::Diagnostics;
use self::jobs::Jobs;
#[cfg(linux_supported)]
use self::rights::Attachments;
use crate::host::NativeSandbox;
#[cfg(linux_supported)]
use crate::host::linux::instance::Registry;
use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};
use varlink::{Call, ConnectionHandler, VarlinkService};

/// Includes the terminating NUL.
const MAX_REQUEST_BYTES: u64 = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

macro_rules! interface {
    ($($(#[cfg($guard:meta)])? $name:ident),+ $(,)?) => {$(
        $(#[cfg($guard)])?
        impl varlink::Interface for $name {
            fn get_name(&self) -> &'static str {
                concat!("io.github.landstrip.", stringify!($name))
            }

            fn get_description(&self) -> &'static str {
                include_str!(concat!("../../varlink/io.github.landstrip.", stringify!($name), ".varlink"))
            }

            fn call_upgraded(&self, _: &mut Call, _: &mut dyn BufRead) -> varlink::Result<Vec<u8>> {
                Ok(Vec::new())
            }

            fn call(&self, call: &mut Call) -> varlink::Result<()> {
                self.dispatch(call)
            }
        }
    )+};
}

interface! {
    Diagnostics,
    Jobs,
    #[cfg(linux_supported)]
    Attestation,
}

#[derive(Deserialize)]
struct RequestFlags {
    oneway: Option<bool>,
}

/// Each method accepts at most one named parameter. Return the first
/// unexpected name for the error reply.
fn parameter<'a>(
    parameters: Option<&'a Value>,
    known: Option<&str>,
) -> Result<Option<&'a Value>, &'a str> {
    let Some(parameters) = parameters else {
        return Ok(None);
    };
    let object = parameters.as_object().ok_or("parameters")?;
    if let Some(name) = object.keys().find(|name| Some(name.as_str()) != known) {
        return Err(name);
    }
    Ok(known.and_then(|name| object.get(name)))
}

fn write_frame(call: &mut Call, frame: &[u8]) -> varlink::Result<()> {
    call.writer
        .write_all(frame)
        .map_err(varlink::map_context!())?;
    call.writer.flush().map_err(varlink::map_context!())
}

pub(crate) fn serve(
    #[cfg(unix)] path: &std::path::Path,
    #[cfg(windows)] name: &str,
    sandbox: Option<NativeSandbox>,
) -> Result<()> {
    #[cfg(linux_supported)]
    let attachments = Attachments::default();
    #[cfg(linux_supported)]
    let attestation = Attestation::new(Registry::open()?, attachments.clone());
    let service = VarlinkService::new(
        "Landstrip",
        "landstrip",
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_HOMEPAGE"),
        vec![
            Box::new(Diagnostics(sandbox)),
            Box::new(Jobs),
            #[cfg(linux_supported)]
            Box::new(attestation),
        ],
    );
    #[cfg(unix)]
    return unix::serve(path, |client| {
        handle(
            &service,
            client,
            #[cfg(linux_supported)]
            &attachments,
        )
    });
    #[cfg(windows)]
    crate::host::serve_pipe(name, |client| handle(&service, client))
}

fn handle(
    service: &VarlinkService,
    #[cfg(unix)] client: &mut unix::Client<'_>,
    #[cfg(windows)] client: &mut crate::host::Pipe,
    #[cfg(linux_supported)] attachments: &Attachments,
) -> io::Result<()> {
    let mut reader = BufReader::new(client);
    let mut frame = Vec::new();
    loop {
        frame.clear();
        reader
            .get_mut()
            .set_read_deadline(Instant::now() + REQUEST_TIMEOUT);
        let count = reader
            .by_ref()
            .take(MAX_REQUEST_BYTES)
            .read_until(0, &mut frame)?;
        if count == 0 {
            return Ok(());
        }
        if frame.last() != Some(&0) {
            return Err(if count as u64 == MAX_REQUEST_BYTES {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request exceeds the frame limit",
                )
            } else {
                io::Error::new(io::ErrorKind::UnexpectedEof, "request is truncated")
            });
        }
        // The library also writes replies for oneway dispatch errors. Read only
        // the flag here and let its dispatcher decode the method and parameters.
        let flags: RequestFlags = serde_json::from_slice(&frame[..count - 1])?;
        let client = reader.get_mut();
        #[cfg(linux_supported)]
        attachments.replace(std::mem::take(&mut client.rights));
        let mut sink = io::sink();
        let writer: &mut dyn Write = if flags.oneway == Some(true) {
            &mut sink
        } else {
            client
        };
        let handled = service.handle(&mut frame.as_slice(), writer, None);
        #[cfg(linux_supported)]
        attachments.clear();
        handled.map_err(io::Error::other)?;
    }
}
