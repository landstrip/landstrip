// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::Endpoint;
use crate::frame::{Frame, MAX_REQUEST_CAPACITY};
use crate::outcome::CommandOutcome;
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
#[path = "client/unix.rs"]
mod endpoint;
#[cfg(windows)]
#[path = "host/windows/client.rs"]
mod endpoint;

struct ReplyBudget {
    start: Instant,
    timeout: Duration,
}

impl ReplyBudget {
    fn new(timeout: Duration) -> Self {
        Self {
            start: Instant::now(),
            timeout,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.timeout
            .checked_sub(self.start.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    fn wait_millis(&self) -> io::Result<u128> {
        Ok(self.remaining()?.as_nanos().div_ceil(1_000_000))
    }
}

pub(crate) struct Client {
    pub(crate) max_reply: u64,
}

#[derive(Deserialize)]
pub(crate) struct Reply<T> {
    pub(crate) parameters: T,
}

#[derive(Deserialize)]
struct Header {
    error: Option<String>,
    continues: Option<bool>,
}

impl Client {
    pub(crate) fn call(
        &self,
        endpoint: Option<&Endpoint>,
        request: impl Serialize,
        validate: impl FnOnce(&[u8]) -> Result<bool>,
    ) -> Result<CommandOutcome> {
        self.call_with_reply_timeout(endpoint, request, None, validate)
    }

    pub(crate) fn call_with_reply_timeout(
        &self,
        endpoint: Option<&Endpoint>,
        request: impl Serialize,
        reply_timeout: Option<Duration>,
        validate: impl FnOnce(&[u8]) -> Result<bool>,
    ) -> Result<CommandOutcome> {
        let request = Frame::bounded(request, MAX_REQUEST_CAPACITY).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                anyhow!("Varlink request exceeds the frame limit")
            } else {
                error.into()
            }
        })?;
        let frame = match (endpoint, reply_timeout) {
            (Some(endpoint), Some(timeout)) => {
                let stream = endpoint::TimedStream::connect(endpoint)
                    .context("connect to Varlink service")?;
                self.read_reply(stream.send(&request, timeout)?)?
            }
            (Some(endpoint), None) => {
                let mut stream =
                    endpoint::connect(endpoint).context("connect to Varlink service")?;
                stream.write_all(&request)?;
                self.read_reply(stream)?
            }
            (None, _) => self.stdio(&request)?,
        };
        let body = &frame[..frame.len() - 1];
        let header: Header = serde_json::from_slice(body)?;
        ensure!(header.continues != Some(true), "non-final Varlink reply");
        let ok = header.error.is_none() && validate(body)?;
        Ok(CommandOutcome::Report {
            exit_code: i32::from(!ok),
            frame,
        })
    }

    fn read_reply(&self, reader: impl Read) -> Result<Vec<u8>> {
        let mut frame = Vec::new();
        BufReader::new(reader)
            .take(self.max_reply)
            .read_until(0, &mut frame)?;
        ensure!(
            frame.last() == Some(&0),
            "truncated or oversized Varlink reply"
        );
        Ok(frame)
    }

    fn stdio(&self, request: &[u8]) -> Result<Vec<u8>> {
        let mut child = Command::new(std::env::current_exe()?)
            .args(["serve", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("start Varlink service")?;
        let result = (|| {
            child
                .stdin
                .take()
                .context("missing service stdin")?
                .write_all(request)?;
            self.read_reply(child.stdout.take().context("missing service stdout")?)
        })();
        if result.is_err()
            && let Err(error) = child.kill()
        {
            tracing::warn!(%error, "stop Varlink service");
        }
        let status = child.wait().context("reap Varlink service")?;
        let frame = result?;
        ensure!(status.success(), "Varlink service exited with {status}");
        Ok(frame)
    }
}
