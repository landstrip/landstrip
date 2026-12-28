// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::Endpoint;
use crate::frame::{Frame, MAX_REQUEST_CAPACITY};
use crate::outcome::CommandOutcome;
use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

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
        let request = Frame::bounded(request, MAX_REQUEST_CAPACITY).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                anyhow!("Varlink request exceeds the frame limit")
            } else {
                error.into()
            }
        })?;
        let frame = if let Some(endpoint) = endpoint {
            let mut stream = Self::connect(endpoint).context("connect to Varlink service")?;
            stream.write_all(&request)?;
            self.read_reply(stream)?
        } else {
            self.stdio(&request)?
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

    #[cfg(unix)]
    fn connect(endpoint: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixStream> {
        std::os::unix::net::UnixStream::connect(endpoint)
    }

    #[cfg(windows)]
    fn connect(endpoint: &str) -> std::io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
        };

        std::fs::OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_WRITE_DATA)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(format!(r"\\.\pipe\{endpoint}"))
    }
}
