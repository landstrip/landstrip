// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Foreground Varlink service. Only Linux accepts descriptors and advertises
//! the instance registry.

#[cfg(linux_supported)]
#[path = "../host/linux/protocol/service/attestation.rs"]
mod attestation;
mod diagnostics;
mod jobs;
mod policy;
#[cfg(linux_supported)]
#[path = "../host/linux/protocol/service/rights.rs"]
mod rights;
#[cfg(unix)]
#[path = "../host/posix/protocol/service/unix.rs"]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(linux_supported)]
use self::attestation::Attestation;
use self::diagnostics::Diagnostics;
use self::jobs::Jobs;
use self::policy::Policy;
#[cfg(linux_supported)]
use self::rights::Attachments;
#[cfg(windows)]
use self::windows::Windows;
use super::{Endpoint, MAX_REQUEST_BYTES, ServiceFailure};
#[cfg(linux_supported)]
use crate::host::linux::instance::Registry;
use crate::jobs::{Launcher, WaitSlots};
use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use varlink::{Call, CallTrait, ConnectionHandler, Reply, VarlinkService};

#[cfg(windows)]
use crate::host::Pipe as Client;
#[cfg(unix)]
use unix::Client;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAX_CLIENTS: u16 = 64;

macro_rules! interface {
    ($($(#[cfg($guard:meta)])? $name:ident),+ $(,)?) => {$(
        $(#[cfg($guard)])?
        impl varlink::Interface for $name {
            fn get_name(&self) -> &'static str {
                concat!("io.github.landstrip.", stringify!($name))
            }

            fn get_description(&self) -> &'static str {
                include_str!(concat!("../../varlink/io.github.landstrip.", stringify!($name), ".varlink"))
            }

            fn call_upgraded(&self, _: &mut Call, _: &mut dyn BufRead) -> varlink::Result<Vec<u8>> {
                Ok(Vec::new())
            }

            fn call(&self, call: &mut Call) -> varlink::Result<()> {
                self.dispatch(call)
            }
        }
    )+};
}

interface! {
    Diagnostics,
    Jobs,
    Policy,
    #[cfg(windows)]
    Windows,
    #[cfg(linux_supported)]
    Attestation,
}

#[derive(Deserialize)]
struct RequestFlags {
    oneway: Option<bool>,
}

fn parameter<'a>(
    parameters: Option<&'a Value>,
    known: Option<&str>,
) -> Result<Option<&'a Value>, &'a str> {
    let Some(parameters) = parameters else {
        return Ok(None);
    };
    let object = parameters.as_object().ok_or("parameters")?;
    if let Some(name) = object.keys().find(|name| Some(name.as_str()) != known) {
        return Err(name);
    }
    Ok(known.and_then(|name| object.get(name)))
}

fn write_reply(
    call: &mut Call,
    reply: Result<Vec<u8>>,
    failure: fn(&anyhow::Error) -> ServiceFailure,
) -> varlink::Result<()> {
    match reply {
        Ok(frame) => write_frame(call, &frame),
        Err(cause) => {
            let ServiceFailure { error, parameters } = failure(&cause);
            call.reply_struct(Reply::error(error.to_owned(), Some(parameters)))
        }
    }
}

fn write_frame(call: &mut Call, frame: &[u8]) -> varlink::Result<()> {
    call.writer
        .write_all(frame)
        .map_err(varlink::map_context!())?;
    call.writer.flush().map_err(varlink::map_context!())
}

pub(crate) fn serve(endpoint: Option<&Endpoint>) -> Result<()> {
    let launcher = Launcher::new()?;
    let Some(endpoint) = endpoint else {
        let jobs = Jobs {
            launcher,
            wait_slots: Arc::new(WaitSlots::new(1)),
            disconnected: Box::new(Connection::stdout_closed),
        };
        let mut connection = Connection::new(
            jobs,
            #[cfg(linux_supported)]
            None,
        );
        let mut input = io::stdin().lock();
        let mut output = io::stdout().lock();
        while connection.read(&mut input)? {
            connection.dispatch(&mut output)?;
        }
        return Ok(());
    };
    // Leave half the connection workers available for requests such as Stop.
    let wait_slots = Arc::new(WaitSlots::new(usize::from(MAX_CLIENTS / 2)));
    let handle = move |client: &mut Client| {
        let jobs = Jobs {
            launcher: launcher.clone(),
            wait_slots: Arc::clone(&wait_slots),
            disconnected: Box::new(client.disconnect_probe()?),
        };
        let mut connection = Connection::new(
            jobs,
            #[cfg(linux_supported)]
            Some(Registry::open().map_err(io::Error::other)?),
        );
        let mut reader = BufReader::new(client);
        loop {
            reader
                .get_mut()
                .set_read_deadline(Instant::now() + REQUEST_TIMEOUT);
            if !connection.read(&mut reader)? {
                return Ok(());
            }
            let client = reader.get_mut();
            #[cfg(linux_supported)]
            connection
                .attachments
                .replace(std::mem::take(&mut client.rights));
            connection.dispatch(client)?;
            #[cfg(linux_supported)]
            connection.attachments.clear();
        }
    };
    #[cfg(unix)]
    return unix::serve(endpoint, handle);
    #[cfg(windows)]
    crate::host::serve_pipe(endpoint, handle)
}

struct Connection {
    service: VarlinkService,
    frame: Vec<u8>,
    #[cfg(linux_supported)]
    attachments: Attachments,
}

impl Connection {
    fn new(jobs: Jobs, #[cfg(linux_supported)] registry: Option<Registry>) -> Self {
        let interfaces: Vec<Box<dyn varlink::Interface + Send + Sync>> = vec![
            Box::new(Diagnostics),
            Box::new(jobs),
            Box::new(Policy),
            #[cfg(windows)]
            Box::new(Windows),
        ];
        #[cfg(linux_supported)]
        let attachments = Attachments::default();
        #[cfg(linux_supported)]
        let interfaces = {
            let mut interfaces = interfaces;
            if let Some(registry) = registry {
                interfaces.push(Box::new(Attestation::new(registry, attachments.clone())));
            }
            interfaces
        };
        Self {
            service: VarlinkService::new(
                "Landstrip",
                "landstrip",
                env!("CARGO_PKG_VERSION"),
                env!("CARGO_PKG_HOMEPAGE"),
                interfaces,
            ),
            frame: Vec::new(),
            #[cfg(linux_supported)]
            attachments,
        }
    }

    #[cfg(unix)]
    fn stdout_closed() -> io::Result<bool> {
        use nix::poll::{PollFd, PollFlags, poll};
        use std::os::fd::AsFd;

        let stdout = io::stdout();
        let mut fd = [PollFd::new(stdout.as_fd(), PollFlags::empty())];
        Ok(poll(&mut fd, 0u8)? != 0)
    }

    #[cfg(windows)]
    fn stdout_closed() -> io::Result<bool> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, WriteFile};
        let output = io::stdout();
        let handle = output.as_raw_handle();
        let mut written = 0;
        if unsafe { GetFileType(handle) } == FILE_TYPE_PIPE
            && unsafe {
                WriteFile(
                    handle,
                    b"".as_ptr(),
                    0,
                    &raw mut written,
                    std::ptr::null_mut(),
                )
            } == 0
        {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::BrokenPipe {
                Ok(true)
            } else {
                Err(error)
            };
        }
        Ok(false)
    }

    fn read(&mut self, input: &mut impl BufRead) -> io::Result<bool> {
        self.frame.clear();
        let count = input
            .take(MAX_REQUEST_BYTES)
            .read_until(0, &mut self.frame)?;
        if count == 0 {
            return Ok(false);
        }
        if self.frame.last() != Some(&0) {
            return Err(if count as u64 == MAX_REQUEST_BYTES {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request exceeds the frame limit",
                )
            } else {
                io::Error::new(io::ErrorKind::UnexpectedEof, "request is truncated")
            });
        }
        Ok(true)
    }

    fn dispatch(&self, output: &mut dyn Write) -> io::Result<()> {
        let flags: RequestFlags = serde_json::from_slice(&self.frame[..self.frame.len() - 1])?;
        let mut sink = io::sink();
        let writer = if flags.oneway == Some(true) {
            &mut sink
        } else {
            output
        };
        self.service
            .handle(&mut self.frame.as_slice(), writer, None)
            .map_err(io::Error::other)?;
        Ok(())
    }
}
