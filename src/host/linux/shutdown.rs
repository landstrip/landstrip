// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::SIGNALS;
use nix::sys::signal::{SigSet, SigmaskHow};
use nix::sys::signalfd::{SfdFlags, SignalFd};

pub(super) struct Shutdown {
    pub(super) signal: SignalFd,
    mask: SigSet,
}

impl Shutdown {
    pub(super) fn new() -> nix::Result<Self> {
        let signals = SIGNALS.into_iter().collect::<SigSet>();
        let signal = SignalFd::with_flags(&signals, SfdFlags::SFD_CLOEXEC)?;
        let mask = signals.thread_swap_mask(SigmaskHow::SIG_BLOCK)?;
        Ok(Self { signal, mask })
    }
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        if let Err(error) = self.mask.thread_set_mask() {
            tracing::warn!(%error, "restore signal mask");
        }
    }
}
