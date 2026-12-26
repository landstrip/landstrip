// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Private Unix stream listener. Wait for shutdown both between clients and
//! during reads, so an idle or continuously writing client cannot pin it.

use super::MAX_CLIENTS;
use anyhow::{Context, Result};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::Signal;
use nix::sys::stat::{Mode, umask};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNALS: [Signal; 3] = [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP];

/// Waits that end early once the service shuts down.
#[derive(Clone, Copy)]
struct ShutdownWait<'a>(BorrowedFd<'a>);

impl ShutdownWait<'_> {
    fn wait(
        self,
        fd: BorrowedFd<'_>,
        interest: PollFlags,
        deadline: Option<Instant>,
    ) -> io::Result<bool> {
        let mut fds = [
            PollFd::new(fd, interest),
            PollFd::new(self.0, PollFlags::POLLIN),
        ];
        loop {
            let timeout = if let Some(end) = deadline {
                let left = end
                    .checked_duration_since(Instant::now())
                    .ok_or(io::ErrorKind::TimedOut)?;
                PollTimeout::from(u16::try_from(left.as_millis() + 1).unwrap_or(u16::MAX))
            } else {
                PollTimeout::NONE
            };
            match poll(&mut fds, timeout) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => return Ok(!fds[1].any().unwrap_or(false)),
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

pub(super) struct Listener<'a> {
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

    pub(super) fn serve(
        path: &'a Path,
        handle: impl Fn(&mut Client) -> io::Result<()> + Send + Sync + 'static,
    ) -> Result<()> {
        let signals = Shutdown::new().context("watch termination signals")?;
        let listener = Self::bind(path).with_context(|| format!("listen on {}", path.display()))?;
        listener.socket.set_nonblocking(true)?;
        thread::scope(|scope| {
            let (shutdown, _stop_on_drop) = io::pipe()?;
            let shutdown = Arc::new(shutdown);
            let mut clients: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
            while ShutdownWait(signals.signal.as_fd()).wait(
                listener.socket.as_fd(),
                PollFlags::POLLIN,
                None,
            )? {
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
                clients.retain(|client| !client.is_finished());
                if clients.len() == usize::from(MAX_CLIENTS) {
                    continue;
                }
                let shutdown = Arc::clone(&shutdown);
                let handle = &handle;
                let worker = thread::Builder::new().spawn_scoped(scope, move || {
                    let serve =
                        || Client::new(stream, shutdown).and_then(|mut client| handle(&mut client));
                    match catch_unwind(AssertUnwindSafe(serve)) {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::debug!(%error, "service client failed"),
                        Err(_) => tracing::error!("service client panicked"),
                    }
                });
                match worker {
                    Ok(client) => clients.push(client),
                    Err(error) => tracing::warn!(%error, "start service client"),
                }
            }
            #[cfg(linux_supported)]
            signals.signal.read_signal()?;
            Ok(())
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

pub(super) struct Client {
    stream: UnixStream,
    shutdown: Arc<io::PipeReader>,
    read_deadline: Instant,
    #[cfg(linux_supported)]
    pub(super) rights: super::rights::RequestFds,
}

impl Client {
    fn new(stream: UnixStream, shutdown: Arc<io::PipeReader>) -> io::Result<Self> {
        if !Self::is_same_user(&stream)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            shutdown,
            read_deadline: Instant::now(),
            #[cfg(linux_supported)]
            rights: super::rights::RequestFds::default(),
        })
    }

    #[cfg(linux_supported)]
    fn is_same_user(stream: &UnixStream) -> io::Result<bool> {
        use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
        Ok(getsockopt(stream, PeerCredentials)?.uid() == nix::unistd::geteuid().as_raw())
    }

    #[cfg(target_os = "macos")]
    fn is_same_user(stream: &UnixStream) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: the connected stream is live and both output pointers are valid.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid == nix::unistd::geteuid().as_raw())
    }

    pub(super) fn disconnect_probe(
        &self,
    ) -> io::Result<impl Fn() -> io::Result<bool> + Send + Sync + 'static> {
        let stream = self.stream.try_clone()?;
        let shutdown = Arc::clone(&self.shutdown);
        Ok(move || {
            let mut fds = [
                PollFd::new(stream.as_fd(), PollFlags::POLLOUT),
                PollFd::new(shutdown.as_fd(), PollFlags::POLLIN),
            ];
            match poll(&mut fds, PollTimeout::ZERO) {
                Ok(_) => Ok(fds[1].any().unwrap_or(false)
                    || fds[0].revents().is_some_and(|events| {
                        events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR)
                    })),
                Err(nix::errno::Errno::EINTR) => Ok(false),
                Err(error) => Err(error.into()),
            }
        })
    }

    pub(super) fn set_read_deadline(&mut self, deadline: Instant) {
        self.read_deadline = deadline;
    }
}

impl Read for Client {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if !ShutdownWait(self.shutdown.as_fd()).wait(
                self.stream.as_fd(),
                PollFlags::POLLIN,
                Some(self.read_deadline),
            )? {
                return Ok(0);
            }
            #[cfg(linux_supported)]
            let result =
                super::rights::Attachments::receive(self.stream.as_fd(), buf, &mut self.rights);
            #[cfg(target_os = "macos")]
            let result = self.stream.read(buf);
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return result,
            }
        }
    }
}

impl Write for Client {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let deadline = Instant::now() + CLIENT_TIMEOUT;
        loop {
            if !ShutdownWait(self.shutdown.as_fd()).wait(
                self.stream.as_fd(),
                PollFlags::POLLOUT,
                Some(deadline),
            )? {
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

#[cfg(linux_supported)]
struct Shutdown {
    signal: nix::sys::signalfd::SignalFd,
    mask: nix::sys::signal::SigSet,
}

#[cfg(linux_supported)]
impl Shutdown {
    fn new() -> nix::Result<Self> {
        use nix::sys::signal::{SigSet, SigmaskHow};
        use nix::sys::signalfd::{SfdFlags, SignalFd};
        let signals = SIGNALS.into_iter().collect::<SigSet>();
        let signal = SignalFd::with_flags(&signals, SfdFlags::SFD_CLOEXEC)?;
        let mask = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        Ok(Self { signal, mask })
    }
}

#[cfg(linux_supported)]
impl Drop for Shutdown {
    fn drop(&mut self) {
        if let Err(error) = self.mask.thread_set_mask() {
            tracing::warn!(%error, "restore signal mask");
        }
    }
}

#[cfg(target_os = "macos")]
struct Shutdown {
    signal: nix::sys::event::Kqueue,
    previous: Vec<(Signal, nix::sys::signal::SigAction)>,
}

#[cfg(target_os = "macos")]
impl Shutdown {
    fn new() -> nix::Result<Self> {
        use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
        use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, sigaction};
        let mut shutdown = Self {
            signal: Kqueue::new()?,
            previous: Vec::with_capacity(SIGNALS.len()),
        };
        let events = SIGNALS.map(|signal| {
            KEvent::new(
                signal as usize,
                EventFilter::EVFILT_SIGNAL,
                EvFlags::EV_ADD,
                FilterFlag::empty(),
                0,
                0,
            )
        });
        shutdown.signal.kevent(&events, &mut [], None)?;
        let action = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());
        for signal in SIGNALS {
            let old = unsafe { sigaction(signal, &action) }?;
            shutdown.previous.push((signal, old));
        }
        Ok(shutdown)
    }
}

#[cfg(target_os = "macos")]
impl Drop for Shutdown {
    fn drop(&mut self) {
        for (signal, action) in &self.previous {
            // SAFETY: restore the disposition saved for this signal at startup.
            if let Err(error) = unsafe { nix::sys::signal::sigaction(*signal, action) } {
                tracing::warn!(%signal, %error, "restore signal disposition");
            }
        }
    }
}
