// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The launcher's hold on a running sandbox: cancellation, timeouts, and the
//! outcome of its startup.

use std::io;
use std::time::Duration;

/// The longest a supervisor may sleep before it asks for the next action.
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// What a supervisor must do to its process tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Ask the tree to exit.
    Terminate,
    /// End the tree without waiting for its cooperation.
    Kill,
}

/// The lifecycle a supervisor drives while it waits for a sandbox.
pub trait Control {
    /// Returns the action that is due now, once.
    ///
    /// # Errors
    ///
    /// Returns an error if the state of the job or its owner is unreadable.
    fn tick(&self) -> io::Result<Option<Action>>;

    /// Returns how long the supervisor may sleep before the next
    /// [`tick`](Self::tick).
    fn interval(&self) -> Duration;

    /// Records that the supervisor forwarded a termination signal, which
    /// starts the grace period.
    fn signal(&self);

    /// Records that the sandbox ended before it started the tool.
    fn launch_failed(&self);
}

/// A lifecycle that never ends early, for probes that run outside a job.
#[derive(Clone, Copy, Debug)]
pub struct Unsupervised;

impl Control for Unsupervised {
    fn tick(&self) -> io::Result<Option<Action>> {
        Ok(None)
    }

    fn interval(&self) -> Duration {
        POLL_INTERVAL
    }

    fn signal(&self) {}

    fn launch_failed(&self) {}
}
