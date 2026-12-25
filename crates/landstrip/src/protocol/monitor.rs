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

pub(crate) const MAX_CALL_BYTES: usize = 1024 * 1024;

#[cfg(any(linux_supported, all(unix, feature = "selftest")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ReplyAction {
    Allow,
    Deny,
}

#[cfg(any(linux_supported, all(unix, feature = "selftest")))]
#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decision<'a> {
    #[serde(borrow)]
    pub(crate) id: std::borrow::Cow<'a, str>,
    pub(crate) verdict: ReplyAction,
}

#[cfg(linux_supported)]
pub(crate) const ASK_FILESYSTEM: &str = "io.github.landstrip.Monitor.AskFilesystem";
#[cfg(linux_supported)]
pub(crate) const ASK_NETWORK: &str = "io.github.landstrip.Monitor.AskNetwork";

#[derive(Debug)]
enum Method {
    #[cfg(linux_supported)]
    Filesystem(FilesystemDenial, Option<QueryId>),
    #[cfg(linux_supported)]
    Network(NetworkDenial, Option<QueryId>),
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

#[derive(Default)]
struct Frame(Vec<u8>);

impl Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_CALL_BYTES - 1 - self.0.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "monitor call exceeds the frame limit",
            ));
        }
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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

        let mut frame = Frame::default();
        match &self.0 {
            #[cfg(linux_supported)]
            Method::Filesystem(denial, id) => serde_json::to_writer(
                &mut frame,
                &Request {
                    method: if id.is_some() {
                        ASK_FILESYSTEM
                    } else {
                        "io.github.landstrip.Monitor.ReportFilesystem"
                    },
                    parameters: FilesystemParameters::new(denial, *id),
                    oneway: id.is_none(),
                },
            ),
            #[cfg(linux_supported)]
            Method::Network(denial, id) => serde_json::to_writer(
                &mut frame,
                &Request {
                    method: if id.is_some() {
                        ASK_NETWORK
                    } else {
                        "io.github.landstrip.Monitor.ReportNetwork"
                    },
                    parameters: NetworkParameters::new(denial, *id),
                    oneway: id.is_none(),
                },
            ),
            Method::Fail(failure) => serde_json::to_writer(
                &mut frame,
                &Request {
                    method: "io.github.landstrip.Monitor.Fail",
                    parameters: failure.body(),
                    oneway: true,
                },
            ),
        }?;
        frame.0.push(0);
        String::from_utf8(frame.0)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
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

impl From<landstrip_sandbox::error::Error> for Call {
    fn from(error: landstrip_sandbox::error::Error) -> Self {
        Self::from(&anyhow::Error::from(error))
    }
}
