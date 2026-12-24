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
use std::time::{Duration, Instant};

const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNALS: [Signal; 4] = [
    Signal::SIGINT,
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGCHLD,
];

impl Shutdown {
    fn handle_signal(&mut self, signal: i32) -> io::Result<()> {
        use nix::errno::Errno;
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        if signal != libc::SIGCHLD {
            self.stopped = true;
            return Ok(());
        }
        loop {
            match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) | Err(Errno::ECHILD) => return Ok(()),
                Ok(_) | Err(Errno::EINTR) => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Interest {
    Accept,
    Read(Instant),
    Write,
}

impl Interest {
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Accept => None,
            Self::Read(deadline) => Some(deadline),
            Self::Write => Some(Instant::now() + CLIENT_TIMEOUT),
        }
    }
}

fn time_left(deadline: Option<Instant>) -> io::Result<Option<Duration>> {
    deadline
        .map(|end| {
            end.checked_duration_since(Instant::now())
                .ok_or_else(|| io::ErrorKind::TimedOut.into())
        })
        .transpose()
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
    read_deadline: Instant,
    #[cfg(linux_supported)]
    pub(super) rights: super::rights::RequestFds,
}

impl<'a> Client<'a> {
    fn new(stream: UnixStream, shutdown: &'a mut Shutdown) -> io::Result<Self> {
        if !same_user(&stream)? {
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

    pub(super) fn set_read_deadline(&mut self, deadline: Instant) {
        self.read_deadline = deadline;
    }
}

impl Read for Client<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self
                .shutdown
                .wait(self.stream.as_fd(), Interest::Read(self.read_deadline))?
            {
                return Ok(0);
            }
            #[cfg(linux_supported)]
            let result = super::rights::receive(self.stream.as_fd(), buf, &mut self.rights);
            #[cfg(target_os = "macos")]
            let result = self.stream.read(buf);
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

#[cfg(linux_supported)]
fn same_user(stream: &UnixStream) -> io::Result<bool> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)?.uid() == nix::unistd::geteuid().as_raw())
}

#[cfg(target_os = "macos")]
fn same_user(stream: &UnixStream) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: the connected stream is live and both output pointers are valid.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid == nix::unistd::geteuid().as_raw())
}

#[cfg(linux_supported)]
struct Shutdown {
    signal: nix::sys::signalfd::SignalFd,
    mask: nix::sys::signal::SigSet,
    stopped: bool,
}

#[cfg(linux_supported)]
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
                    Interest::Accept | Interest::Read(_) => PollFlags::POLLIN,
                    Interest::Write => PollFlags::POLLOUT,
                },
            ),
            PollFd::new(self.signal.as_fd(), PollFlags::POLLIN),
        ];
        let deadline = interest.deadline();
        loop {
            let timeout = time_left(deadline)?
                .map(|left| u16::try_from(left.as_millis() + 1).unwrap_or(u16::MAX))
                .map_or(PollTimeout::NONE, PollTimeout::from);
            match poll(&mut fds, timeout) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(_) => break,
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if fds[1].any().unwrap_or(false)
            && let Some(info) = self.signal.read_signal()?
        {
            self.handle_signal(info.ssi_signo.cast_signed())?;
        }
        Ok(!self.stopped)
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
    queue: nix::sys::event::Kqueue,
    previous: Vec<(Signal, nix::sys::signal::SigAction)>,
    stopped: bool,
}

#[cfg(target_os = "macos")]
impl Shutdown {
    extern "C" fn child_exit(_: libc::c_int) {}
    fn new() -> nix::Result<Self> {
        use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
        use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, sigaction};
        let mut shutdown = Self {
            queue: Kqueue::new()?,
            previous: Vec::with_capacity(SIGNALS.len()),
            stopped: false,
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
        shutdown.queue.kevent(&events, &mut [], None)?;
        for signal in SIGNALS {
            let handler = if signal == Signal::SIGCHLD {
                SigHandler::Handler(Self::child_exit)
            } else {
                SigHandler::SigIgn
            };
            let action = SigAction::new(handler, SaFlags::empty(), SigSet::empty());
            let old = unsafe { sigaction(signal, &action) }?;
            shutdown.previous.push((signal, old));
        }
        Ok(shutdown)
    }

    fn wait(&mut self, fd: BorrowedFd<'_>, interest: Interest) -> io::Result<bool> {
        use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent};
        use std::os::fd::AsRawFd;
        let watch = KEvent::new(
            fd.as_raw_fd().cast_unsigned() as usize,
            match interest {
                Interest::Accept | Interest::Read(_) => EventFilter::EVFILT_READ,
                Interest::Write => EventFilter::EVFILT_WRITE,
            },
            EvFlags::EV_ADD | EvFlags::EV_ONESHOT,
            FilterFlag::empty(),
            0,
            0,
        );
        let mut events = [watch; 2];
        let deadline = interest.deadline();
        let count = loop {
            let timeout = time_left(deadline)?.map(|duration| libc::timespec {
                tv_sec: duration.as_secs().cast_signed(),
                tv_nsec: duration.subsec_nanos().into(),
            });
            match self.queue.kevent(&[watch], &mut events, timeout) {
                Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
                Ok(count) => break count,
                Err(nix::errno::Errno::EINTR) => {}
                Err(error) => return Err(error.into()),
            }
        };
        for event in &events[..count] {
            if event.flags().contains(EvFlags::EV_ERROR) {
                return Err(io::Error::from_raw_os_error(
                    i32::try_from(event.data()).map_err(io::Error::other)?,
                ));
            }
            if event.filter()? == EventFilter::EVFILT_SIGNAL {
                self.handle_signal(i32::try_from(event.ident()).map_err(io::Error::other)?)?;
            }
        }
        Ok(!self.stopped)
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
