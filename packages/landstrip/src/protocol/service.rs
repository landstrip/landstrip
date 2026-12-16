// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Foreground Varlink service. Only Linux accepts descriptors and advertises
//! the instance registry. Diagnostics and introspection share the CLI backend.

mod diagnostics;
mod instances;
mod rights;
mod unix;

use self::diagnostics::Diagnostics;
use self::instances::Instances;
use self::rights::Attachments;
use crate::platform::LinuxBackend;
use crate::platform::linux::instance::Registry;
use anyhow::Result;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read};
use varlink::{ConnectionHandler, VarlinkService};

/// Includes the terminating NUL.
const MAX_REQUEST_BYTES: u64 = 64 * 1024;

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

pub(crate) fn serve(path: &std::path::Path, backend: LinuxBackend) -> Result<()> {
    let attachments = Attachments::default();
    let instances = Instances::new(Registry::open()?, attachments.clone());
    let service = VarlinkService::new(
        "Landstrip",
        "landstrip",
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_HOMEPAGE"),
        vec![Box::new(Diagnostics::new(backend)), Box::new(instances)],
    );
    unix::serve(path, |client| handle(&service, client, &attachments))
}

fn handle(
    service: &VarlinkService,
    client: &mut unix::Client<'_>,
    attachments: &Attachments,
) -> io::Result<()> {
    let mut reader = BufReader::new(client);
    let mut frame = Vec::new();
    loop {
        frame.clear();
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
        let client = reader.get_mut();
        attachments.replace(std::mem::take(&mut client.rights));
        let handled = service.handle(&mut frame.as_slice(), *client, None);
        attachments.clear();
        handled.map_err(io::Error::other)?;
    }
}
