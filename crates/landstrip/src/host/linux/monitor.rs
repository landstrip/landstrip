// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::RunCommand;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, ppoll};
use nix::sys::socket::{MsgFlags, Shutdown, UnixAddr, getpeername, recv, shutdown};
use nix::sys::time::TimeSpec;
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

const MONITOR_CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

impl RunCommand {
    pub(super) fn finish_monitor(&self) {
        let Some(stream) = &self.monitor_stream else {
            return;
        };
        let fd = stream.as_raw_fd();
        if getpeername::<UnixAddr>(fd).is_err() {
            return;
        }

        // EOF cancels outstanding questions. Let the monitor finish any reply
        // already in flight before we stop accepting writes.
        let mut buffer = [0; 8192];
        if shutdown(fd, Shutdown::Write).is_ok() {
            let deadline = Instant::now() + MONITOR_CLOSE_TIMEOUT;
            let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLIN)];
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                let timeout = TimeSpec::from_duration(left);
                match ppoll(&mut fds, Some(timeout), None) {
                    Err(Errno::EINTR) => continue,
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                match recv(fd, &mut buffer, MsgFlags::MSG_DONTWAIT) {
                    Ok(0) => return,
                    Ok(_) | Err(Errno::EINTR | Errno::EAGAIN) => {}
                    Err(_) => break,
                }
            }
        }

        // Linux resets a Unix stream closed with unread data. Freeze the queue
        // before draining it so a busy peer cannot hold up exit.
        if shutdown(fd, Shutdown::Read).is_ok() {
            while let Ok(1..) | Err(Errno::EINTR) = recv(fd, &mut buffer, MsgFlags::MSG_DONTWAIT) {}
        }
    }
}
