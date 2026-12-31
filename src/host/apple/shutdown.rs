// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::SIGNALS;
use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};

pub(super) struct Shutdown {
    pub(super) signal: Kqueue,
    previous: Vec<(Signal, SigAction)>,
}

impl Shutdown {
    pub(super) fn new() -> nix::Result<Self> {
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

impl Drop for Shutdown {
    fn drop(&mut self) {
        for (signal, action) in &self.previous {
            // SAFETY: restore the disposition saved for this signal at startup.
            if let Err(error) = unsafe { sigaction(*signal, action) } {
                tracing::warn!(%signal, %error, "restore signal disposition");
            }
        }
    }
}
