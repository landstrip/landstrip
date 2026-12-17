// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::namespace::{NamespaceParent, wait_for_init};
use super::process::open_pidfd;
use super::signals::ForwardSignals;
use crate::error::Error;
use anyhow::Result;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::wait::WaitStatus;
use nix::unistd::Pid;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

const MAX_SOURCES: usize = 2;

pub(super) trait HostEvents {
    fn descriptors(&self) -> [Option<BorrowedFd<'_>>; 3];
    fn dispatch(&mut self, ready: [PollFlags; 3]) -> Result<()>;

    fn progress(&mut self) -> Result<Option<i32>> {
        Ok(None)
    }
}

pub(super) struct HostSupervisor {
    child: Pid,
    pidfd: OwnedFd,
    signals: ForwardSignals,
}

impl HostSupervisor {
    pub(super) fn new(init: NamespaceParent) -> Result<Self> {
        let signals = ForwardSignals::new(init.pid())
            .map_err(|error| Error::supervise(error.into_boxed_dyn_error()))?;
        let pidfd = open_pidfd(init.pid(), 0).map_err(Error::supervise)?;
        Ok(Self {
            child: init.open(),
            pidfd,
            signals,
        })
    }

    pub(super) fn wait<const N: usize>(
        mut self,
        mut sources: [&mut dyn HostEvents; N],
    ) -> Result<WaitStatus> {
        const { assert!(N <= MAX_SOURCES) };
        loop {
            for source in &mut sources {
                if let Some(status) = source.progress()? {
                    return match WaitStatus::from_raw(self.child, status) {
                        Ok(exit @ (WaitStatus::Exited(..) | WaitStatus::Signaled(..))) => Ok(exit),
                        _ => Err(Error::supervise(format!(
                            "unexpected traced payload status: {status}"
                        ))
                        .into()),
                    };
                }
            }
            let mut fds: [_; 2 + 3 * MAX_SOURCES] =
                std::array::from_fn(|_| PollFd::new(self.pidfd.as_fd(), PollFlags::POLLIN));
            fds[1] = PollFd::new(self.signals.as_fd(), PollFlags::POLLIN);
            let mut len = 2;
            let mut register = |fd| {
                let index = len;
                fds[index] = PollFd::new(fd, PollFlags::POLLIN);
                len += 1;
                index
            };
            let slots = sources
                .each_ref()
                .map(|source| source.descriptors().map(|fd| fd.map(&mut register)));
            match poll(&mut fds[..len], PollTimeout::NONE) {
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(Error::supervise_errno(error).into()),
            }
            let events = fds.map(|fd| fd.revents().unwrap_or_else(PollFlags::empty));
            if events[..len]
                .iter()
                .any(|flags| flags.contains(PollFlags::POLLNVAL))
            {
                return Err(Error::supervise_errno(Errno::EBADF).into());
            }
            if events[1].contains(PollFlags::POLLIN) {
                self.signals.process_pending()?;
            }
            if events[0].intersects(PollFlags::POLLIN | PollFlags::POLLHUP) {
                break;
            }
            for (source, slots) in sources.iter_mut().zip(slots) {
                let ready = slots.map(|slot| slot.map_or_else(PollFlags::empty, |i| events[i]));
                if ready.iter().any(|flags| !flags.is_empty()) {
                    source.dispatch(ready)?;
                }
            }
        }
        wait_for_init(self.child).map_err(|error| Error::supervise_errno(error).into())
    }

    pub(super) fn exit_code(status: WaitStatus) -> i32 {
        match status {
            WaitStatus::Exited(_, code) => code,
            WaitStatus::Signaled(_, signal, _) => 128 + signal as i32,
            _ => 1,
        }
    }
}
