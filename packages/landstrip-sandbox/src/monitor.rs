// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! What a sandbox tells the launcher's monitor, and what the monitor may
//! answer. A backend owns descriptors and reply scheduling. A [`Monitor`]
//! owns the encoding.

use crate::policy::DenialReason;
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::io;
#[cfg(unix)]
use std::io::Write;
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

/// Longest record a [`Monitor`] encodes, including its terminator.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

/// Pairs a question with its reply.
pub type QueryId = NonZeroU64;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, strum::IntoStaticStr)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum FilesystemOperation {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, strum::IntoStaticStr)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum NetworkOperation {
    Connect,
    Bind,
}

/// The process that attempted an access.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct ProcessContext {
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// A file access the rules refused.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FilesystemDenial {
    pub operation: FilesystemOperation,
    pub path: PathBuf,
    /// The path as the process spelled it.
    pub requested_path: PathBuf,
    pub syscall: &'static str,
    pub flags: Vec<&'static str>,
    pub reason: DenialReason,
    pub process: ProcessContext,
}

/// A network access the rules refused.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NetworkDenial {
    pub operation: NetworkOperation,
    pub target: OsString,
    pub process: ProcessContext,
}

/// One thing a sandbox tells the monitor. A denial with a [`QueryId`] asks
/// for a decision; every other event is a report without a reply.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    Filesystem(&'a FilesystemDenial, Option<QueryId>),
    Network(&'a NetworkDenial, Option<QueryId>),
    Failure(&'a anyhow::Error),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplyAction {
    Allow,
    Deny,
}

/// The monitor's decision on one question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    pub query_id: QueryId,
    pub action: ReplyAction,
}

/// What one decision covers. A path is kept as raw bytes, so that a name that
/// is not UTF-8 survives an exec handoff.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum QuerySubject {
    FilesystemRead(Box<[u8]>),
    FilesystemWrite(Box<[u8]>),
    NetworkConnect(Box<[u8]>),
    NetworkBind(Box<[u8]>),
}

impl QuerySubject {
    #[must_use]
    pub fn filesystem(operation: FilesystemOperation, path: &Path) -> Self {
        Self::filesystem_bytes(operation, path.as_os_str().as_encoded_bytes().into())
    }

    #[must_use]
    pub fn filesystem_bytes(operation: FilesystemOperation, raw: Box<[u8]>) -> Self {
        match operation {
            FilesystemOperation::Read => Self::FilesystemRead(raw),
            FilesystemOperation::Write => Self::FilesystemWrite(raw),
        }
    }

    #[must_use]
    pub fn network(operation: NetworkOperation, target: &OsStr) -> Self {
        Self::network_bytes(operation, target.as_encoded_bytes().into())
    }

    #[must_use]
    pub fn network_bytes(operation: NetworkOperation, raw: Box<[u8]>) -> Self {
        match operation {
            NetworkOperation::Connect => Self::NetworkConnect(raw),
            NetworkOperation::Bind => Self::NetworkBind(raw),
        }
    }

    #[must_use]
    pub fn byte_len(&self) -> usize {
        match self {
            Self::FilesystemRead(raw)
            | Self::FilesystemWrite(raw)
            | Self::NetworkConnect(raw)
            | Self::NetworkBind(raw) => raw.len(),
        }
    }
}

/// A question read back from an encoded record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    pub id: QueryId,
    pub subject: QuerySubject,
}

/// The encoding between a sandbox and the monitor. A record is one complete
/// encoded event or reply. A backend may store records and relay them between
/// its processes, but only an implementation interprets them.
pub trait Monitor: Sync {
    /// Encodes one event.
    ///
    /// # Errors
    ///
    /// Returns an error if the record would exceed [`MAX_RECORD_BYTES`].
    fn encode(&self, event: &Event<'_>) -> io::Result<String>;

    /// Reads back the question in a record, or `None` if it is a report.
    ///
    /// # Errors
    ///
    /// Returns an error if the record is malformed or no known event.
    fn decode_query(&self, record: &str) -> io::Result<Option<Query>>;

    /// Consumes one reply from `read_byte`, and returns it with its record
    /// for relay. A partial reply stays in `buffer` when `read_byte` fails.
    /// The caller clears `buffer` once it no longer needs the record.
    ///
    /// # Errors
    ///
    /// Returns the error of `read_byte`, or an error if the reply is
    /// malformed or too long.
    fn read_reply<'a>(
        &self,
        buffer: &'a mut Vec<u8>,
        read_byte: &mut dyn FnMut() -> io::Result<u8>,
    ) -> io::Result<(Reply, &'a str)>;

    /// Whether replies can arrive on `stream`.
    #[cfg(unix)]
    fn can_reply(&self, stream: BorrowedFd<'_>) -> bool;

    /// Writes one record to `stream` within a bounded time. A failure ends
    /// the stream, so that no record follows a partial one.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer does not accept the whole record in time.
    #[cfg(unix)]
    fn write_record(&self, stream: BorrowedFd<'_>, record: &str) -> io::Result<()>;
}

/// A monitor and the stream that reaches it. Without a stream, records go to
/// standard error.
#[cfg(unix)]
#[derive(Clone, Copy)]
pub struct MonitorLink<'a> {
    monitor: &'static dyn Monitor,
    stream: Option<BorrowedFd<'a>>,
}

#[cfg(unix)]
impl<'a> MonitorLink<'a> {
    #[must_use]
    pub const fn new(monitor: &'static dyn Monitor, stream: Option<BorrowedFd<'a>>) -> Self {
        Self { monitor, stream }
    }

    #[must_use]
    pub const fn monitor(&self) -> &'static dyn Monitor {
        self.monitor
    }

    #[must_use]
    pub const fn stream(&self) -> Option<BorrowedFd<'a>> {
        self.stream
    }

    /// Whether the monitor can answer questions.
    #[must_use]
    pub fn can_reply(&self) -> bool {
        self.stream
            .is_some_and(|stream| self.monitor.can_reply(stream))
    }

    /// Encodes and writes one event.
    ///
    /// # Errors
    ///
    /// Returns an error if the event cannot be encoded or written.
    pub fn send(&self, event: &Event<'_>) -> io::Result<()> {
        self.send_record(&self.monitor.encode(event)?)
    }

    /// Writes a record that [`Monitor::encode`] produced.
    ///
    /// # Errors
    ///
    /// Returns an error if the record cannot be written.
    pub fn send_record(&self, record: &str) -> io::Result<()> {
        match self.stream {
            Some(stream) => self.monitor.write_record(stream, record),
            None => io::stderr().lock().write_all(record.as_bytes()),
        }
    }

    /// Sends one event, and reports a failure to standard error.
    pub fn emit(&self, event: &Event<'_>) {
        if let Err(error) = self.send(event) {
            eprintln!("landstrip: write monitor call: {error}");
        }
    }

    /// Sends one record, and reports a failure to standard error.
    pub fn emit_record(&self, record: &str) {
        if let Err(error) = self.send_record(record) {
            eprintln!("landstrip: write monitor record: {error}");
        }
    }
}
