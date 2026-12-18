// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Owned monitor stream with bounded writes and broker descriptor isolation.

#[cfg(linux_supported)]
use super::monitor::Reply;
use super::monitor::{Call, Monitor};
#[cfg(linux_supported)]
use crate::platform::linux::machine::fds::BrokerFd;
use std::io;
#[cfg(linux_supported)]
use std::os::fd::FromRawFd;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Longest answer a responder may write back.
#[cfg(linux_supported)]
const MAX_REPLY_BYTES: usize = 4096;

#[derive(Debug)]
pub(crate) enum Socket {
    Owned(OwnedFd),
    #[cfg(linux_supported)]
    Broker(BrokerFd),
}

impl From<OwnedFd> for Socket {
    fn from(fd: OwnedFd) -> Self {
        Self::Owned(fd)
    }
}

#[cfg(linux_supported)]
impl From<BrokerFd> for Socket {
    fn from(fd: BrokerFd) -> Self {
        Self::Broker(fd)
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Owned(fd) => fd.as_fd(),
            #[cfg(linux_supported)]
            Self::Broker(fd) => fd.as_fd(),
        }
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

impl Socket {
    /// Moves the descriptor above `base`, out of the numbers a payload
    /// allocates.
    #[cfg(linux_supported)]
    pub(crate) fn hide(&mut self, base: RawFd) -> io::Result<()> {
        *self = self.clone_above(base)?;
        Ok(())
    }

    /// Duplicates this descriptor above `base` for a broker state that owns its
    /// own handle.
    #[cfg(linux_supported)]
    pub(crate) fn clone_above(&self, base: RawFd) -> io::Result<Self> {
        // SAFETY: the descriptor is open, and the returned descriptor is owned
        // here.
        let moved = unsafe { libc::fcntl(self.as_raw_fd(), libc::F_DUPFD_CLOEXEC, base) };
        if moved < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fcntl` returned a new descriptor this process owns.
        let fd = unsafe { OwnedFd::from_raw_fd(moved) };
        Ok(Self::Broker(BrokerFd::register(fd)))
    }

    #[cfg(linux_supported)]
    pub(crate) fn close_for_forked_parent(&self) {
        match self {
            Self::Broker(fd) => fd.close_for_forked_parent(),
            Self::Owned(fd) => {
                // SAFETY: the forked child forgets the parent state without dropping it.
                unsafe { libc::close(fd.as_raw_fd()) };
            }
        }
    }

    pub(crate) fn connect(path: &Path) -> io::Result<Self> {
        UnixStream::connect(path).map(|stream| Self::from(OwnedFd::from(stream)))
    }

    pub(crate) fn is_stream_socket(&self) -> bool {
        loop {
            let mut socket_type = 0;
            let Ok(mut len) = libc::socklen_t::try_from(std::mem::size_of_val(&socket_type)) else {
                return false;
            };
            let result = unsafe {
                libc::getsockopt(
                    self.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&raw mut socket_type).cast(),
                    &raw mut len,
                )
            };
            if result == 0 {
                return socket_type == libc::SOCK_STREAM;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return false;
            }
        }
    }

    pub(crate) fn check_connected(&self) -> io::Result<()> {
        let mut peer = std::mem::MaybeUninit::<libc::sockaddr_storage>::uninit();
        let mut len =
            libc::socklen_t::try_from(std::mem::size_of_val(&peer)).map_err(io::Error::other)?;
        // SAFETY: The socket is owned and `peer` is writable for `len` bytes.
        let status =
            unsafe { libc::getpeername(self.as_raw_fd(), peer.as_mut_ptr().cast(), &raw mut len) };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(crate) fn write_record(&self, record: &str) -> io::Result<()> {
        let result = self.write_socket(record.as_bytes());
        if result.is_err() {
            // A partial frame must never be followed by another message.
            unsafe { libc::shutdown(self.as_raw_fd(), libc::SHUT_RDWR) };
        }
        result
    }

    /// Consume exactly one bounded NUL-terminated frame, preserving any
    /// coalesced next reply in the socket and partial reads in `buffer`.
    /// The caller clears `buffer` after using the borrowed record for relay.
    #[cfg(linux_supported)]
    pub(crate) fn read_reply(
        buffer: &mut Vec<u8>,
        mut read_byte: impl FnMut() -> io::Result<u8>,
    ) -> io::Result<(Reply, &str)> {
        for end in buffer.len()..MAX_REPLY_BYTES {
            let byte = read_byte()?;
            buffer.push(byte);
            if byte == 0 {
                let record = std::str::from_utf8(buffer)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                return Ok((record[..end].parse()?, record));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "monitor reply exceeds the frame limit",
        ))
    }

    fn write_socket(&self, mut line: &[u8]) -> io::Result<()> {
        let fd = self.as_raw_fd();
        let started = Instant::now();
        while !line.is_empty() {
            if started.elapsed() >= SOCKET_WRITE_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "monitor socket write timed out",
                ));
            }
            let written = unsafe {
                libc::send(
                    fd,
                    line.as_ptr().cast(),
                    line.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if written > 0 {
                let written = usize::try_from(written).map_err(io::Error::other)?;
                line = &line[written..];
                continue;
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "monitor socket accepted no data",
                ));
            }

            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock => self.wait_socket_writable(started)?,
                _ => return Err(error),
            }
        }
        Ok(())
    }

    fn wait_socket_writable(&self, started: Instant) -> io::Result<()> {
        let fd = self.as_raw_fd();
        loop {
            let Some(remaining) = SOCKET_WRITE_TIMEOUT.checked_sub(started.elapsed()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "monitor socket write timed out",
                ));
            };
            let timeout =
                i32::try_from(remaining.as_millis()).map_or(i32::MAX, |value| value.max(1));
            let mut poll_fd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&raw mut poll_fd, 1, timeout) };
            if ready > 0 {
                if poll_fd.revents & libc::POLLOUT != 0 {
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "monitor socket closed while writing",
                ));
            }
            if ready == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "monitor socket write timed out",
                ));
            }

            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

impl Monitor for Socket {
    fn send(&self, call: &Call) -> io::Result<()> {
        self.write_record(&call.encode()?)
    }
}
