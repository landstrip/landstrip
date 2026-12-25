// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::supervise::MAX_PENDING_QUERIES;
use landstrip_sandbox::monitor::{MAX_RECORD_BYTES, MonitorLink, Query, QueryId, QuerySubject};
use nix::sys::socket::{MsgFlags, recv};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

pub(super) struct MonitorRelay {
    pub(super) stream: UnixStream,
    buffer: Vec<u8>,
    pub(super) pending: HashMap<QueryId, QuerySubject>,
}

impl MonitorRelay {
    pub(super) fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            pending: HashMap::new(),
        }
    }

    pub(super) fn forward(
        &mut self,
        monitor: MonitorLink<'_>,
        query_enabled: bool,
        reply_order: &mut VecDeque<QueryId>,
    ) -> io::Result<bool> {
        let mut chunk = [0; 8192];
        loop {
            let len = match recv(self.stream.as_raw_fd(), &mut chunk, MsgFlags::MSG_DONTWAIT) {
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
                let complete = part.last() == Some(&0);
                if self.buffer.len() + part.len() + usize::from(!complete) > MAX_RECORD_BYTES {
                    return Err(io::Error::other("oversized broker monitor call"));
                }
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
                if let Some(Query { id, subject }) = monitor.monitor().decode_query(frame)? {
                    if u32::try_from(id.get()).is_ok() {
                        return Err(io::Error::other("invalid broker query id"));
                    }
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
                monitor.send_record(frame)?;
                self.buffer.clear();
            }
        }
    }
}
