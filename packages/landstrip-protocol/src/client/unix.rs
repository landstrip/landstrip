// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::ReplyBudget;
use crate::Endpoint;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub(super) fn connect(endpoint: &Endpoint) -> io::Result<UnixStream> {
    UnixStream::connect(endpoint)
}

pub(super) struct TimedStream(UnixStream);

impl TimedStream {
    pub(super) fn connect(endpoint: &Endpoint) -> io::Result<Self> {
        connect(endpoint).map(Self)
    }

    pub(super) fn send(mut self, request: &[u8], timeout: Duration) -> io::Result<impl Read> {
        self.0.write_all(request)?;
        let budget = ReplyBudget::new(timeout);
        self.0.set_nonblocking(true)?;
        Ok(ReplyReader {
            stream: self.0,
            budget,
        })
    }
}

struct ReplyReader {
    stream: UnixStream,
    budget: ReplyBudget,
}

impl Read for ReplyReader {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut fd = libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let millis = i32::try_from(self.budget.wait_millis()?).unwrap_or(i32::MAX);
            // SAFETY: fd is a valid pollfd for the live stream.
            match unsafe { libc::poll(&raw mut fd, 1, millis) } {
                0 => continue,
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                _ => {}
            }
            match self.stream.read(data) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                result => {
                    self.budget.remaining()?;
                    return result;
                }
            }
        }
    }
}
