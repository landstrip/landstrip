// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Borrowed monitor stream with bounded writes.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// A monitor stream that its holder owns elsewhere.
#[derive(Clone, Copy, Debug)]
pub struct Socket<'a>(BorrowedFd<'a>);

impl<'a> From<BorrowedFd<'a>> for Socket<'a> {
    fn from(fd: BorrowedFd<'a>) -> Self {
        Self(fd)
    }
}

impl Socket<'_> {
    /// Connects to the monitor at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if no monitor listens there.
    pub fn connect(path: &Path) -> io::Result<OwnedFd> {
        UnixStream::connect(path).map(OwnedFd::from)
    }

    /// Whether the descriptor is a stream socket, which can carry replies.
    #[must_use]
    pub fn is_stream(self) -> bool {
        loop {
            let mut socket_type = 0;
            let Ok(mut len) = libc::socklen_t::try_from(std::mem::size_of_val(&socket_type)) else {
                return false;
            };
            let result = unsafe {
                libc::getsockopt(
                    self.0.as_raw_fd(),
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

    /// Checks that the socket has a peer.
    ///
    /// # Errors
    ///
    /// Returns the error of `getpeername(2)`.
    pub fn check_connected(self) -> io::Result<()> {
        let mut peer = std::mem::MaybeUninit::<libc::sockaddr_storage>::uninit();
        let mut len =
            libc::socklen_t::try_from(std::mem::size_of_val(&peer)).map_err(io::Error::other)?;
        // SAFETY: the socket is open and `peer` is writable for `len` bytes.
        let status = unsafe {
            libc::getpeername(self.0.as_raw_fd(), peer.as_mut_ptr().cast(), &raw mut len)
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Writes one whole record within a bounded time. A failure shuts the
    /// socket down.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer does not accept the whole record in time.
    pub fn write_record(self, record: &str) -> io::Result<()> {
        let result = self.write_socket(record.as_bytes());
        if result.is_err() {
            // A partial frame must never be followed by another message.
            unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_RDWR) };
        }
        result
    }

    fn write_socket(self, mut line: &[u8]) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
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

    fn wait_socket_writable(self, started: Instant) -> io::Result<()> {
        let fd = self.0.as_raw_fd();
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
