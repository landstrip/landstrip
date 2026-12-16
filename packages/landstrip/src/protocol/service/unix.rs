// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Private Unix stream listener. Wait for shutdown both between clients and
//! during reads, so an idle or continuously writing client cannot pin it.

use anyhow::{Context, Result};
use nix::sys::signal::Signal;
use nix::sys::stat::{Mode, umask};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNALS: [Signal; 3] = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP];

#[derive(Clone, Copy)]
enum Interest {
    Accept,
    Read,
    Write,
}

impl Interest {
    const fn timeout(self) -> Option<Duration> {
        match self {
            Self::Accept => None,
            Self::Read | Self::Write => Some(CLIENT_TIMEOUT),
        }
    }
}

struct Listener<'a> {
    socket: UnixListener,
    path: &'a Path,
    id: (u64, u64),
}

impl<'a> Listener<'a> {
    fn bind(path: &'a Path) -> io::Result<Self> {
        // The foreground service binds before starting any other threads.
        let mask = umask(Mode::from_bits_truncate(0o177));
        let socket = UnixListener::bind(path);
        umask(mask);
        let socket = socket?;
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            socket,
            path,
            id: (metadata.dev(), metadata.ino()),
        })
    }
}

impl Drop for Listener<'_> {
    fn drop(&mut self) {
        if fs::symlink_metadata(self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.id)
            && let Err(error) = fs::remove_file(self.path)
        {
            tracing::warn!(path = %self.path.display(), %error, "remove service socket");
        }
    }
}

pub(super) struct Client<'a> {
    stream: UnixStream,
    shutdown: &'a mut Shutdown,
    pub(super) rights: super::rights::RequestFds,
}

impl<'a> Client<'a> {
    fn new(stream: UnixStream, shutdown: &'a mut Shutdown) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            shutdown,
            rights: super::rights::RequestFds::default(),
        })
    }
}

impl Read for Client<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self.shutdown.wait(self.stream.as_fd(), Interest::Read)? {
                return Ok(0);
            }
            let result = super::rights::receive(self.stream.as_fd(), buf, &mut self.rights);
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }
}

impl Write for Client<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if !self.shutdown.wait(self.stream.as_fd(), Interest::Write)? {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            match self.stream.write(buf) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

pub(super) fn serve(
    path: &Path,
    mut handle: impl FnMut(&mut Client<'_>) -> io::Result<()>,
) -> Result<()> {
    let mut shutdown = Shutdown::new().context("watch termination signals")?;
    let listener = Listener::bind(path).with_context(|| format!("listen on {}", path.display()))?;
    listener.socket.set_nonblocking(true)?;
    while !shutdown.stopped && shutdown.wait(listener.socket.as_fd(), Interest::Accept)? {
        let stream = match listener.socket.accept() {
            Ok((stream, _)) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error).context("accept a client"),
        };
        if let Err(error) =
            Client::new(stream, &mut shutdown).and_then(|mut client| handle(&mut client))
        {
            tracing::debug!(%error, "service client failed");
        }
    }
    Ok(())
}

struct Shutdown {
    signal: nix::sys::signalfd::SignalFd,
    mask: nix::sys::signal::SigSet,
    stopped: bool,
}

impl Shutdown {
    fn new() -> nix::Result<Self> {
        use nix::sys::signal::{SigSet, SigmaskHow};
        use nix::sys::signalfd::{SfdFlags, SignalFd};
        let signals = SIGNALS.into_iter().collect::<SigSet>();
        let signal = SignalFd::with_flags(&signals, SfdFlags::SFD_CLOEXEC)?;
        let mask = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        Ok(Self {
            signal,
            mask,
            stopped: false,
        })
    }

    fn wait(&mut self, fd: BorrowedFd<'_>, interest: Interest) -> io::Result<bool> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        let mut fds = [
            PollFd::new(
                fd,
                match interest {
                    Interest::Accept | Interest::Read => PollFlags::POLLIN,
                    Interest::Write => PollFlags::POLLOUT,
                },
            ),
            PollFd::new(self.signal.as_fd(), PollFlags::POLLIN),
        ];
        let timeout = interest
            .timeout()
            .map(PollTimeout::try_from)
            .transpose()
            .map_err(io::Error::other)?;
        loop {
            match poll(&mut fds, timeout) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => break,
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if fds[1].any().unwrap_or(false) {
            self.signal.read_signal()?;
            self.stopped = true;
        }
        Ok(!self.stopped)
    }
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        if let Err(error) = self.mask.thread_set_mask() {
            tracing::warn!(%error, "restore signal mask");
        }
    }
}
