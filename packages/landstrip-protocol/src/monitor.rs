// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Calls to the host's Varlink monitor, separate from sandbox domain failures.

use crate::failure::Failure;
#[cfg(unix)]
use crate::socket::Socket;
use landstrip_sandbox::monitor::{
    Event, FilesystemDenial, FilesystemOperation, MAX_RECORD_BYTES, Monitor, NetworkDenial,
    NetworkOperation, ProcessContext, Query, QueryId, QuerySubject, Reply, ReplyAction,
};
use landstrip_sandbox::policy::DenialReason;
use serde::{Deserialize, Serialize, Serializer};
use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::str::FromStr;

/// Longest answer a responder may write back.
const MAX_REPLY_BYTES: usize = 4096;

/// The reply parameters of `AskFilesystem` and `AskNetwork`.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision<'a> {
    #[serde(borrow)]
    pub id: Cow<'a, str>,
    pub verdict: ReplyAction,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Encoding {
    Utf8,
    Hex,
}

/// Native names use UTF-8 where possible, and otherwise preserve exact bytes.
#[derive(Deserialize, Serialize)]
struct NativeText<'a> {
    encoding: Encoding,
    #[serde(borrow)]
    value: Cow<'a, str>,
}

impl<'a> NativeText<'a> {
    fn new(name: &'a OsStr) -> Self {
        match name.to_str() {
            Some(text) => Self {
                encoding: Encoding::Utf8,
                value: Cow::Borrowed(text),
            },
            None => Self {
                encoding: Encoding::Hex,
                value: Cow::Owned(hex::encode(name.as_encoded_bytes())),
            },
        }
    }

    fn into_bytes(self) -> io::Result<Box<[u8]>> {
        match self.encoding {
            Encoding::Utf8 => Ok(self.value.into_owned().into_bytes().into()),
            Encoding::Hex
                if self
                    .value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                hex::decode(self.value.as_bytes())
                    .map(Into::into)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            }
            Encoding::Hex => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid monitor hex value",
            )),
        }
    }
}

struct DecimalId(QueryId);

impl Serialize for DecimalId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl FromStr for DecimalId {
    type Err = io::Error;

    fn from_str(id: &str) -> io::Result<Self> {
        // Integer parsing alone accepts a leading plus sign and leading zeroes.
        if !matches!(id.as_bytes().first(), Some(b'1'..=b'9')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "monitor query ID is not canonical decimal",
            ));
        }
        id.parse()
            .map(Self)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FilesystemParameters<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<DecimalId>,
    operation: FilesystemOperation,
    path: NativeText<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_path: Option<NativeText<'a>>,
    syscall: &'static str,
    flags: &'a [&'static str],
    reason: DenialReason,
    process: &'a ProcessContext,
}

impl<'a> FilesystemParameters<'a> {
    fn new(denial: &'a FilesystemDenial, id: Option<QueryId>) -> Self {
        let path = denial.path.as_os_str();
        let requested_path = denial.requested_path.as_os_str();
        Self {
            id: id.map(DecimalId),
            operation: denial.operation,
            path: NativeText::new(path),
            requested_path: (path != requested_path).then(|| NativeText::new(requested_path)),
            syscall: denial.syscall,
            flags: &denial.flags,
            reason: denial.reason,
            process: &denial.process,
        }
    }
}

#[derive(Serialize)]
struct NetworkParameters<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<DecimalId>,
    operation: NetworkOperation,
    target: NativeText<'a>,
    process: &'a ProcessContext,
}

impl<'a> NetworkParameters<'a> {
    fn new(denial: &'a NetworkDenial, id: Option<QueryId>) -> Self {
        Self {
            id: id.map(DecimalId),
            operation: denial.operation,
            target: NativeText::new(&denial.target),
            process: &denial.process,
        }
    }
}

#[derive(Serialize)]
struct Call<T> {
    method: &'static str,
    parameters: T,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    oneway: bool,
}

#[derive(Default)]
struct Record(Vec<u8>);

impl Write for Record {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RECORD_BYTES - 1 - self.0.len() {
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

/// Speaks `io.github.landstrip.Monitor`.
#[derive(Clone, Copy, Debug)]
pub struct Varlink;

impl Varlink {
    const ASK_FILESYSTEM: &'static str = "io.github.landstrip.Monitor.AskFilesystem";
    const ASK_NETWORK: &'static str = "io.github.landstrip.Monitor.AskNetwork";
    const REPORT_FILESYSTEM: &'static str = "io.github.landstrip.Monitor.ReportFilesystem";
    const REPORT_NETWORK: &'static str = "io.github.landstrip.Monitor.ReportNetwork";
    const FAIL: &'static str = "io.github.landstrip.Monitor.Fail";

    /// Decodes a reply without its terminator.
    ///
    /// # Errors
    ///
    /// Returns an error if `message` is no final reply to a question.
    pub fn decode_reply(message: &str) -> io::Result<Reply> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Answer<'a> {
            #[serde(borrow)]
            parameters: Decision<'a>,
        }
        // Reject non-final replies and duplicate decision fields before they
        // can be interpreted as permission. A generic JSON value would lose
        // duplicate fields in the parameters object.
        let answer: Answer = serde_json::from_str(message)?;
        let DecimalId(query_id) = answer.parameters.id.parse()?;
        Ok(Reply {
            query_id,
            action: answer.parameters.verdict,
        })
    }
}

impl Monitor for Varlink {
    fn encode(&self, event: &Event<'_>) -> io::Result<String> {
        let mut record = Record::default();
        match *event {
            Event::Filesystem(denial, id) => serde_json::to_writer(
                &mut record,
                &Call {
                    method: if id.is_some() {
                        Self::ASK_FILESYSTEM
                    } else {
                        Self::REPORT_FILESYSTEM
                    },
                    parameters: FilesystemParameters::new(denial, id),
                    oneway: id.is_none(),
                },
            ),
            Event::Network(denial, id) => serde_json::to_writer(
                &mut record,
                &Call {
                    method: if id.is_some() {
                        Self::ASK_NETWORK
                    } else {
                        Self::REPORT_NETWORK
                    },
                    parameters: NetworkParameters::new(denial, id),
                    oneway: id.is_none(),
                },
            ),
            Event::Failure(error) => serde_json::to_writer(
                &mut record,
                &Call {
                    method: Self::FAIL,
                    parameters: Failure::from(error).body(),
                    oneway: true,
                },
            ),
        }?;
        record.0.push(0);
        String::from_utf8(record.0)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn decode_query(&self, record: &str) -> io::Result<Option<Query>> {
        #[derive(Deserialize)]
        struct Header<'a> {
            #[serde(borrow)]
            method: Cow<'a, str>,
            #[serde(default)]
            oneway: bool,
        }

        #[derive(Deserialize)]
        struct Request<T> {
            parameters: T,
        }

        #[derive(Deserialize)]
        struct FilesystemAsk<'a> {
            #[serde(borrow)]
            id: Cow<'a, str>,
            operation: FilesystemOperation,
            #[serde(borrow)]
            path: NativeText<'a>,
        }

        #[derive(Deserialize)]
        struct NetworkAsk<'a> {
            #[serde(borrow)]
            id: Cow<'a, str>,
            operation: NetworkOperation,
            #[serde(borrow)]
            target: NativeText<'a>,
        }

        let message = record.strip_suffix('\0').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "unterminated monitor call")
        })?;
        let header: Header<'_> = serde_json::from_str(message)?;
        let (DecimalId(id), subject) = match header.method.as_ref() {
            Self::ASK_FILESYSTEM if !header.oneway => {
                let Request { parameters: ask } =
                    serde_json::from_str::<Request<FilesystemAsk<'_>>>(message)?;
                (
                    ask.id.parse()?,
                    QuerySubject::filesystem_bytes(ask.operation, ask.path.into_bytes()?),
                )
            }
            Self::ASK_NETWORK if !header.oneway => {
                let Request { parameters: ask } =
                    serde_json::from_str::<Request<NetworkAsk<'_>>>(message)?;
                (
                    ask.id.parse()?,
                    QuerySubject::network_bytes(ask.operation, ask.target.into_bytes()?),
                )
            }
            _ if header.oneway => return Ok(None),
            _ => return Err(io::Error::other("invalid broker query method")),
        };
        Ok(Some(Query { id, subject }))
    }

    fn read_reply<'a>(
        &self,
        buffer: &'a mut Vec<u8>,
        read_byte: &mut dyn FnMut() -> io::Result<u8>,
    ) -> io::Result<(Reply, &'a str)> {
        for end in buffer.len()..MAX_REPLY_BYTES {
            let byte = read_byte()?;
            buffer.push(byte);
            if byte == 0 {
                let record = std::str::from_utf8(buffer)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                return Ok((Self::decode_reply(&record[..end])?, record));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "monitor reply exceeds the frame limit",
        ))
    }

    #[cfg(unix)]
    fn can_reply(&self, stream: BorrowedFd<'_>) -> bool {
        Socket::from(stream).is_stream()
    }

    #[cfg(unix)]
    fn write_record(&self, stream: BorrowedFd<'_>, record: &str) -> io::Result<()> {
        Socket::from(stream).write_record(record)
    }
}
