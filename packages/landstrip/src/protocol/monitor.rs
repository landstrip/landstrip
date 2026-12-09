// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Calls to the host's Varlink monitor, separate from sandbox domain failures.

#[cfg(linux_supported)]
mod access;
#[cfg(linux_supported)]
pub(crate) use access::*;

use super::failure::Failure;
#[cfg(unix)]
use super::socket::Socket;
use std::io::{self, Write};
use varlink::{Request, sansio::protocol::serialize_request};

#[derive(Debug)]
enum Method {
    #[cfg(linux_supported)]
    Access {
        id: Option<u64>,
        denial: Denial,
    },
    Fail(Failure),
}

#[derive(Debug)]
pub(crate) struct Call(Method);

/// A sink for monitor calls. The supervisor owns reply scheduling so a pending
/// question cannot block unrelated sandbox processes.
pub(crate) trait Monitor {
    fn send(&self, call: &Call) -> io::Result<()>;
}

struct Stderr;

impl Monitor for Stderr {
    fn send(&self, call: &Call) -> io::Result<()> {
        io::stderr().lock().write_all(call.encode()?.as_bytes())
    }
}

impl Call {
    pub(crate) fn encode(&self) -> io::Result<String> {
        let (method, parameters, oneway) = match &self.0 {
            #[cfg(linux_supported)]
            Method::Access { id, denial } => {
                #[derive(serde::Serialize)]
                struct Parameters<'a> {
                    #[serde(skip_serializing_if = "Option::is_none")]
                    id: Option<String>,
                    denial: &'a Denial,
                }

                let method = if id.is_some() {
                    "io.github.landstrip.Monitor.Ask"
                } else {
                    "io.github.landstrip.Monitor.Report"
                };
                let parameters = serde_json::to_value(Parameters {
                    id: id.map(|id| id.to_string()),
                    denial,
                })?;
                (method, parameters, id.is_none())
            }
            Method::Fail(failure) => (
                "io.github.landstrip.Monitor.Fail",
                serde_json::to_value(failure.reply()?)?,
                true,
            ),
        };
        let mut request = Request::create(method, Some(parameters));
        request.oneway = oneway.then_some(true);
        let frame = serialize_request(&request).map_err(io::Error::other)?;
        String::from_utf8(frame).map_err(io::Error::other)
    }

    #[cfg(unix)]
    pub(crate) fn emit_with_fd(&self, socket: Option<&Socket>) {
        let monitor: &dyn Monitor = socket.map_or(&Stderr as &dyn Monitor, |socket| socket);
        if let Err(error) = monitor.send(self) {
            eprintln!("landstrip: write monitor call: {error}");
        }
    }

    /// Forward an already encoded call received over an internal broker channel.
    #[cfg(linux_supported)]
    pub(crate) fn emit_record(record: &str, socket: Option<&Socket>) {
        let result = match socket {
            Some(socket) => socket.write_record(record),
            None => io::stderr().lock().write_all(record.as_bytes()),
        };
        if let Err(error) = result {
            eprintln!("landstrip: write monitor record: {error}");
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn emit(&self) {
        if let Err(error) = Stderr.send(self) {
            eprintln!("landstrip: write monitor call: {error}");
        }
    }
}

impl From<&anyhow::Error> for Call {
    fn from(error: &anyhow::Error) -> Self {
        Self(Method::Fail(Failure::from(error)))
    }
}

impl From<crate::error::Error> for Call {
    fn from(error: crate::error::Error) -> Self {
        Self::from(&anyhow::Error::from(error))
    }
}
