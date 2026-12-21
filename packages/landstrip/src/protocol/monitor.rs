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
use serde::Serialize;
use std::io::{self, Write};

#[derive(Debug)]
enum Method {
    #[cfg(linux_supported)]
    Access {
        id: Option<QueryId>,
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
        #[derive(Serialize)]
        struct Request<T> {
            method: &'static str,
            parameters: T,
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            oneway: bool,
        }

        let mut frame = match &self.0 {
            #[cfg(linux_supported)]
            Method::Access { id, denial } => {
                #[derive(Serialize)]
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
                serde_json::to_string(&Request {
                    method,
                    parameters: Parameters {
                        id: id.map(|id| id.to_string()),
                        denial,
                    },
                    oneway: id.is_none(),
                })
            }
            Method::Fail(failure) => serde_json::to_string(&Request {
                method: "io.github.landstrip.Monitor.Fail",
                parameters: failure.reply()?,
                oneway: true,
            }),
        }?;
        frame.push('\0');
        Ok(frame)
    }

    #[cfg(unix)]
    pub(crate) fn emit_with_fd(&self, socket: Option<&Socket>) {
        self.emit_to(socket.map(|socket| socket as &dyn Monitor));
    }

    pub(crate) fn emit_to(&self, monitor: Option<&dyn Monitor>) {
        if let Err(error) = monitor.unwrap_or(&Stderr).send(self) {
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
