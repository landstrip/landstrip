// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::denial::QuerySubject;
use super::supervise::{CONTROL_BUFFER_MAX, MAX_PENDING_QUERIES};
use crate::protocol::monitor::{FilesystemOperation, NetworkOperation, QueryId, parse_query_id};
use crate::protocol::socket::Socket;
use nix::sys::socket::{MsgFlags, recv};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;

pub(super) struct MonitorRelay {
    pub(super) socket: Socket,
    buffer: Vec<u8>,
    pub(super) pending: HashMap<QueryId, QuerySubject>,
}

#[derive(Deserialize)]
struct Ask {
    id: String,
    denial: Access,
}

#[derive(Deserialize)]
struct Access {
    #[serde(flatten)]
    subject: Subject,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Subject {
    Filesystem {
        operation: FilesystemOperation,
        path: String,
    },
    Network {
        operation: NetworkOperation,
        target: String,
    },
}

impl MonitorRelay {
    pub(super) fn new(stream: UnixStream) -> Self {
        Self {
            socket: Socket::from(OwnedFd::from(stream)),
            buffer: Vec::new(),
            pending: HashMap::new(),
        }
    }

    pub(super) fn forward(
        &mut self,
        monitor: &Socket,
        query_enabled: bool,
        reply_order: &mut VecDeque<QueryId>,
    ) -> io::Result<bool> {
        let mut chunk = [0; 8192];
        loop {
            let len = match recv(self.socket.as_raw_fd(), &mut chunk, MsgFlags::MSG_DONTWAIT) {
                Ok(0) if self.buffer.is_empty() => return Ok(false),
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated broker monitor call",
                    ));
                }
                Ok(len) => len,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(nix::errno::Errno::EAGAIN) => return Ok(true),
                Err(error) => return Err(error.into()),
            };
            for part in chunk[..len].split_inclusive(|byte| *byte == 0) {
                if self.buffer.len() + part.len() > CONTROL_BUFFER_MAX {
                    return Err(io::Error::other("oversized broker monitor call"));
                }
                let complete = part.last() == Some(&0);
                let record = if complete && self.buffer.is_empty() {
                    part
                } else {
                    self.buffer.extend_from_slice(part);
                    if !complete {
                        continue;
                    }
                    self.buffer.as_slice()
                };
                let frame = std::str::from_utf8(record).map_err(io::Error::other)?;
                if let Some((id, subject)) = Self::query(&record[..record.len() - 1])? {
                    if !query_enabled {
                        self.buffer.clear();
                        continue;
                    }
                    if reply_order.len() >= MAX_PENDING_QUERIES
                        || self.pending.insert(id, subject).is_some()
                    {
                        return Err(io::Error::other("invalid pending broker query"));
                    }
                    reply_order.push_back(id);
                }
                monitor.write_record(frame)?;
                self.buffer.clear();
            }
        }
    }

    fn query(frame: &[u8]) -> io::Result<Option<(QueryId, QuerySubject)>> {
        let request: varlink::Request = serde_json::from_slice(frame)?;
        if request.method != "io.github.landstrip.Monitor.Ask" {
            return Ok(None);
        }
        let params = request
            .parameters
            .ok_or_else(|| io::Error::other("missing broker query parameters"))?;
        let ask: Ask = serde_json::from_value(params)?;
        let id = parse_query_id(&ask.id)?;
        if u32::try_from(id.get()).is_ok() {
            return Err(io::Error::other("invalid broker query id"));
        }
        let subject = match ask.denial.subject {
            Subject::Filesystem { operation, path } => QuerySubject::filesystem(operation, path),
            Subject::Network { operation, target } => QuerySubject::network(operation, target),
        };
        Ok(Some((id, subject)))
    }
}
