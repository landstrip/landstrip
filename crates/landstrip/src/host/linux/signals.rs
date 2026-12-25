// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result};
use landstrip_sandbox::control::{Action, Control};
use landstrip_sandbox::error::Error;
use nix::sys::signal::{self, SigSet, SigmaskHow, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::unistd::Pid;
use std::os::fd::{AsFd, BorrowedFd};

const FORWARDED_SIGNALS: [Signal; 4] = [
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

/// Blocks launcher signals until the parent can cancel setup or forward them.
pub(super) struct PendingSignals<'a> {
    control: &'a dyn Control,
    sfd: SignalFd,
    old_mask: Option<SigSet>,
}

impl<'a> PendingSignals<'a> {
    /// The signal the job's lifecycle asks for now, if any.
    pub(super) fn tick(&self) -> std::io::Result<Option<Signal>> {
        Ok(self.control.tick()?.map(|action| match action {
            Action::Terminate => Signal::SIGTERM,
            Action::Kill => Signal::SIGKILL,
        }))
    }

    pub(super) fn send(child: Pid, signal: Signal) -> Result<()> {
        match signal::kill(child, signal) {
            Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
            Err(error) => Err(Error::supervise_errno(error).into()),
        }
    }

    pub(super) fn block(control: &'a dyn Control) -> Result<Self> {
        let mut mask = SigSet::empty();
        for &sig in &FORWARDED_SIGNALS {
            mask.add(sig);
        }
        mask.add(Signal::SIGCHLD);
        let mut old_mask = SigSet::empty();
        signal::sigprocmask(SigmaskHow::SIG_BLOCK, Some(&mask), Some(&mut old_mask))
            .context("block forwarded signals")?;

        let sfd = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .inspect_err(|_| {
                if let Err(error) =
                    signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&old_mask), None)
                {
                    tracing::error!(%error, "restore forwarded signal mask");
                }
            })
            .context("create signalfd")?;

        Ok(Self {
            control,
            sfd,
            old_mask: Some(old_mask),
        })
    }

    pub(super) fn as_fd(&self) -> BorrowedFd<'_> {
        self.sfd.as_fd()
    }

    pub(super) fn next_termination(&mut self) -> Result<Option<Signal>> {
        while let Some(info) = self.sfd.read_signal().map_err(Error::supervise)? {
            if let Ok(sig) = Signal::try_from(info.ssi_signo.cast_signed())
                && FORWARDED_SIGNALS.contains(&sig)
            {
                self.control.signal();
                return Ok(Some(sig));
            }
        }
        Ok(None)
    }

    pub(super) fn forward_to(&mut self, child: Pid) -> Result<bool> {
        let mut forwarded = false;
        while let Some(sig) = self.next_termination()? {
            Self::send(child, sig)?;
            forwarded = true;
        }
        Ok(forwarded)
    }

    pub(super) fn restore(mut self) -> Result<()> {
        self.restore_mask().context("restore forwarded signal mask")
    }

    fn restore_mask(&mut self) -> nix::Result<()> {
        if let Some(old_mask) = &self.old_mask {
            signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(old_mask), None)?;
            self.old_mask = None;
        }
        Ok(())
    }
}

impl Drop for PendingSignals<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.restore_mask() {
            tracing::error!(%error, "restore forwarded signal mask");
        }
    }
}

/// Forwards termination signals to the payload. The signalfd also receives
/// `SIGCHLD`, which only wakes the caller for child and tracee stops.
pub(super) struct ForwardSignals<'a> {
    child: Pid,
    pending: PendingSignals<'a>,
}

impl<'a> ForwardSignals<'a> {
    pub(super) fn new(child: Pid, control: &'a dyn Control) -> Result<Self> {
        Ok(Self {
            child,
            pending: PendingSignals::block(control)?,
        })
    }

    pub(super) fn as_fd(&self) -> BorrowedFd<'_> {
        self.pending.as_fd()
    }

    pub(super) fn tick(&self) -> std::io::Result<Option<Signal>> {
        self.pending.tick()
    }

    pub(super) fn process_pending(&mut self) -> Result<bool> {
        self.pending.forward_to(self.child)
    }
}
