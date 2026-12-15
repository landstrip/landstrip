// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! A foreground Varlink service for `io.github.landstrip.Diagnostics`,
//! `io.github.landstrip.Instances`, and `org.varlink.service` on a private
//! Unix stream socket. A call may carry file descriptors with `SCM_RIGHTS`,
//! which its parameters name by index, as in systemd's Varlink.

mod diagnostics;
mod instances;

use self::diagnostics::Diagnostics;
use self::instances::Instances;
use crate::platform::LinuxBackend;
use crate::platform::linux::instance::Registry;
use anyhow::{Context, Result};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SigSet, SigmaskHow, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
use nix::sys::stat::{Mode, umask};
use serde_json::{Map, Value};
use std::fs;
use std::io::{self, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use varlink::{Call, CallTrait, ConnectionHandler, VarlinkService};

/// Longest request a client may send, including the terminating NUL.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Most file descriptors one request may carry.
const MAX_REQUEST_FDS: usize = 4;

/// Room for the most descriptors the kernel passes in one message
/// (`SCM_MAX_FD`), so that it never truncates and drops some unseen.
const SCM_MAX_FD: usize = 253;

/// Clients are served one at a time, so a stalled client is dropped.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The parameters of a call, checked against what its method takes.
struct Parameters(Map<String, Value>);

impl Parameters {
    /// The parameters of `call`, if they name only `known`. Otherwise reply
    /// with the first unknown one and return `None`.
    fn of(call: &mut Call, known: &[&str]) -> varlink::Result<Option<Self>> {
        let parameters = call
            .get_request()
            .and_then(|request| request.parameters.as_ref())
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(unknown) = parameters
            .keys()
            .find(|name| !known.contains(&name.as_str()))
        {
            let unknown = unknown.clone();
            call.reply_invalid_parameter(unknown)?;
            return Ok(None);
        }
        Ok(Some(Self(parameters)))
    }

    fn string(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(Value::as_str)
    }

    fn int(&self, name: &str) -> Option<i64> {
        self.0.get(name).and_then(Value::as_i64)
    }
}

type RequestFds = [Option<OwnedFd>; MAX_REQUEST_FDS];

/// The file descriptors that the call being handled carries.
#[derive(Clone, Default)]
struct Attachments(Arc<Mutex<RequestFds>>);

impl Attachments {
    fn replace(&self, fds: RequestFds) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = fds;
    }

    /// Take the descriptor a parameter names by index.
    fn take(&self, index: i64) -> Option<OwnedFd> {
        let index = usize::try_from(index).ok()?;
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(index)?
            .take()
    }
}

/// A socket path bound by this process. It is removed on drop unless another
/// file has replaced it.
struct Listener {
    socket: UnixListener,
    path: PathBuf,
    id: (u64, u64),
}

impl Listener {
    /// Bind without replacing an existing file, and with owner-only access
    /// from the start.
    fn bind(path: &Path) -> io::Result<Self> {
        let mask = umask(Mode::from_bits_truncate(0o177));
        let socket = UnixListener::bind(path);
        umask(mask);
        let socket = socket?;
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            socket,
            path: path.to_owned(),
            id: (metadata.dev(), metadata.ino()),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.id)
            && let Err(error) = fs::remove_file(&self.path)
        {
            log::warn!("service: remove {}: {error}", self.path.display());
        }
    }
}

/// One client, read as NUL-terminated requests with their descriptors.
struct Connection<'a> {
    stream: &'a UnixStream,
    buffer: Vec<u8>,
    start: usize,
    control: Vec<u8>,
    fds: RequestFds,
}

impl<'a> Connection<'a> {
    fn new(stream: &'a UnixStream) -> io::Result<Self> {
        stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
        stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
        Ok(Self {
            stream,
            buffer: Vec::new(),
            start: 0,
            control: nix::cmsg_space!([RawFd; SCM_MAX_FD]),
            fds: RequestFds::default(),
        })
    }

    /// Borrow the next NUL-terminated frame until the next read. Scan each
    /// byte once and compact the unread suffix only when a refill is needed.
    fn next_request(&mut self) -> io::Result<Option<(&[u8], RequestFds)>> {
        let mut scan = self.start;
        loop {
            if let Some(offset) = self.buffer[scan..].iter().position(|&byte| byte == 0) {
                let end = scan + offset + 1;
                let frame = &self.buffer[self.start..end];
                self.start = end;
                return Ok(Some((frame, std::mem::take(&mut self.fds))));
            }
            if self.start != 0 {
                self.buffer.drain(..self.start);
                self.start = 0;
            }
            scan = self.buffer.len();
            if self.buffer.len() >= MAX_REQUEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request exceeds the frame limit",
                ));
            }
            if self.receive()? == 0 {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "request is truncated",
                ));
            }
        }
    }

    /// Read one chunk. Descriptors arrive with the first byte of the
    /// `sendmsg` that carried them, and the buffer holds no complete request
    /// here, so they belong to the request the chunk continues or starts.
    fn receive(&mut self) -> io::Result<usize> {
        let mut chunk = [0_u8; 4096];
        let capacity = chunk.len().min(MAX_REQUEST_BYTES - self.buffer.len());
        let mut iov = [IoSliceMut::new(&mut chunk[..capacity])];
        let message = recvmsg::<()>(
            self.stream.as_raw_fd(),
            &mut iov,
            Some(self.control.as_mut_slice()),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )?;
        let mut slots = self.fds.iter_mut().filter(|slot| slot.is_none());
        let mut overflow = false;
        for control in message.cmsgs()? {
            if let ControlMessageOwned::ScmRights(raw) = control {
                for fd in raw {
                    // SAFETY: the kernel installed these descriptors for this
                    // process. Own every one, even after the slots fill up.
                    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                    if let Some(slot) = slots.next() {
                        *slot = Some(fd);
                    } else {
                        overflow = true;
                    }
                }
            }
        }
        if overflow {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request carries too many file descriptors",
            ));
        }
        let bytes = message.bytes;
        self.buffer.extend_from_slice(&chunk[..bytes]);
        Ok(bytes)
    }
}

/// Serve at `path` until SIGINT, SIGTERM, or SIGHUP.
pub(crate) fn serve(path: &Path, backend: LinuxBackend) -> Result<()> {
    let signals = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP]
        .into_iter()
        .collect::<SigSet>();
    let mask = signals
        .thread_swap_mask(SigmaskHow::SIG_BLOCK)
        .context("block termination signals")?;
    let result = serve_until_signal(path, backend, &signals);
    mask.thread_set_mask().context("restore the signal mask")?;
    result
}

fn serve_until_signal(path: &Path, backend: LinuxBackend, signals: &SigSet) -> Result<()> {
    let signal = SignalFd::with_flags(signals, SfdFlags::SFD_CLOEXEC)
        .context("create a signal descriptor")?;
    let attachments = Attachments::default();
    let instances = Instances::new(Registry::open()?, attachments.clone());
    let listener = Listener::bind(path).with_context(|| format!("listen on {}", path.display()))?;
    let service = VarlinkService::new(
        "Landstrip",
        "landstrip",
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_HOMEPAGE"),
        vec![Box::new(Diagnostics::new(backend)), Box::new(instances)],
    );
    loop {
        let mut fds = [
            PollFd::new(listener.socket.as_fd(), PollFlags::POLLIN),
            PollFd::new(signal.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(error).context("wait for a client"),
        }
        if fds[1].any().unwrap_or(false) {
            signal.read_signal().context("read a signal")?;
            return Ok(());
        }
        if !fds[0].any().unwrap_or(false) {
            continue;
        }
        match listener.socket.accept() {
            Ok((stream, _)) => {
                if let Err(error) = handle(&service, &attachments, &stream) {
                    log::debug!("service: client: {error}");
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error).context("accept a client"),
        }
    }
}

fn handle(
    service: &VarlinkService,
    attachments: &Attachments,
    stream: &UnixStream,
) -> io::Result<()> {
    let mut connection = Connection::new(stream)?;
    let mut writer = stream;
    while let Some((mut request, fds)) = connection.next_request()? {
        attachments.replace(fds);
        let handled = service
            .handle(&mut request, &mut writer, None)
            .map_err(io::Error::other);
        attachments.replace(RequestFds::default());
        handled?;
    }
    Ok(())
}
