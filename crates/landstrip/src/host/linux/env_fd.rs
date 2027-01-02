// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result};
use landstrip_sandbox::control::Control;
use landstrip_sandbox::error::Error;
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, ppoll};
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockType, SockaddrLike, SockaddrStorage, getpeername, getsockopt,
    recv, sockopt,
};
use nix::sys::stat::fstat;
use nix::sys::time::TimeSpec;
use std::collections::BTreeMap;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

const MAX_BYTES: usize = 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Reads `--env-fd` for as long as the job may run.
pub(super) struct EnvironmentReader<'a>(pub(super) &'a dyn Control);

impl EnvironmentReader<'_> {
    pub(super) fn read(&self, fd: OwnedFd) -> Result<Option<BTreeMap<String, String>>> {
        let deadline = Instant::now() + READ_TIMEOUT;
        let kind = fstat(&fd).context("stat --env-fd")?.st_mode & libc::S_IFMT;
        let socket = kind == libc::S_IFSOCK;
        let restore_blocking = if kind == libc::S_IFIFO {
            let flags = Self::pipe_flags(fd.as_fd()).context("get --env-fd pipe flags")?;
            if flags.contains(OFlag::O_PATH) || flags & OFlag::O_ACCMODE == OFlag::O_WRONLY {
                return Err(Self::usage("expected a readable pipe").into());
            }
            let changed = !flags.contains(OFlag::O_NONBLOCK);
            if changed {
                fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))
                    .context("set --env-fd pipe nonblocking")?;
            }
            changed
        } else if socket
            && getsockopt(&fd, sockopt::SockType) == Ok(SockType::Stream)
            && getpeername::<SockaddrStorage>(fd.as_raw_fd())
                .is_ok_and(|peer| peer.family() == Some(AddressFamily::Unix))
        {
            false
        } else {
            return Err(
                Self::usage("expected a readable pipe or connected Unix stream socket").into(),
            );
        };

        let bytes = self.read_bytes(fd.as_fd(), socket, deadline);
        let restored = if restore_blocking {
            Self::restore_pipe_blocking(fd.as_fd()).context("restore --env-fd pipe blocking mode")
        } else {
            Ok(())
        };
        drop(fd);

        let environment = bytes.and_then(|bytes| match bytes {
            Some(bytes) => self.decode(bytes),
            None => Ok(None),
        });
        match (environment, restored) {
            (Ok(_), Err(error)) => Err(error),
            (Err(primary), Err(cleanup)) => {
                tracing::warn!("{cleanup:#}");
                Err(primary)
            }
            (result, Ok(())) => result,
        }
    }

    fn usage(message: &str) -> Error {
        Error::Usage {
            message: format!("--env-fd: {message}"),
        }
    }

    fn pipe_flags(fd: BorrowedFd<'_>) -> nix::Result<OFlag> {
        fcntl(fd, FcntlArg::F_GETFL).map(OFlag::from_bits_retain)
    }

    fn restore_pipe_blocking(fd: BorrowedFd<'_>) -> nix::Result<()> {
        // Re-read shared flags so unrelated changes are not undone.
        let flags = Self::pipe_flags(fd)?;
        if flags.contains(OFlag::O_NONBLOCK) {
            fcntl(fd, FcntlArg::F_SETFL(flags - OFlag::O_NONBLOCK))?;
        }
        Ok(())
    }

    fn read_bytes(
        &self,
        fd: BorrowedFd<'_>,
        socket: bool,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>> {
        let mut poll_fds = [PollFd::new(fd, PollFlags::POLLIN)];
        let mut bytes = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            if self.0.tick().context("check job cancellation")?.is_some() {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                return Err(Self::usage("did not reach EOF within 5 seconds").into());
            }
            let available = MAX_BYTES - bytes.len();
            let len = buffer.len().min(available + 1);
            let chunk = &mut buffer[..len];
            let read = if socket {
                recv(fd.as_raw_fd(), chunk, MsgFlags::MSG_DONTWAIT)
            } else {
                nix::unistd::read(fd, chunk)
            };
            match read {
                Ok(0) => break,
                Ok(n) => {
                    if n > available {
                        return Err(Self::usage("input exceeds 1 MiB").into());
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                }
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let timeout = TimeSpec::from_duration(remaining.min(self.0.interval()));
                    match ppoll(&mut poll_fds, Some(timeout), None) {
                        Ok(_) | Err(Errno::EINTR) => {}
                        Err(error) => return Err(error).context("poll --env-fd"),
                    }
                }
                Err(error) => return Err(error).context("read --env-fd"),
            }
        }
        Ok(Some(bytes))
    }

    fn decode(&self, bytes: Vec<u8>) -> Result<Option<BTreeMap<String, String>>> {
        let invalid_json =
            |_| Self::usage("expected a UTF-8 JSON array of [name, value] string pairs");
        let pairs: Vec<(String, String)> = serde_json::from_slice(&bytes).map_err(invalid_json)?;
        drop(bytes);
        let mut environment = BTreeMap::new();
        for (name, value) in pairs {
            if name.is_empty() || name.contains(['=', '\0']) || value.contains('\0') {
                return Err(Self::usage("invalid environment name or value").into());
            }
            if environment.insert(name, value).is_some() {
                return Err(Self::usage("duplicate environment name").into());
            }
        }
        if self.0.tick().context("check job cancellation")?.is_some() {
            return Ok(None);
        }
        Ok(Some(environment))
    }
}
