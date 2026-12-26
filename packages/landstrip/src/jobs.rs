// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod launch;
mod owner;
mod store;

use anyhow::{Context, Result, ensure};
use landstrip_protocol::jobs::{Job, JobId, State};
use landstrip_protocol::launch::{Ownership, Supervision};
use landstrip_sandbox::control::{Action, Control, POLL_INTERVAL};
pub(crate) use launch::Launcher;
use owner::Owner;
use std::cell::Cell;
use std::ffi::OsStr;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};
pub(crate) use store::{Store, WaitSlots};

const CAPTURE_READY: u8 = 1;

#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) id: Option<JobId>,
    pub(crate) supervision: Supervision,
    pub(crate) output: Option<String>,
}

#[derive(Clone, Copy)]
enum Phase {
    Running,
    Stopping(Instant),
    Killing,
}

#[derive(Clone, Copy)]
enum EndReason {
    Stopped,
    TimedOut,
    Failed,
}

/// The lifecycle of the job this process supervises.
pub(crate) struct JobControl {
    stop: PathBuf,
    owner: Option<Owner>,
    grace: Duration,
    deadline: Option<Instant>,
    phase: Cell<Phase>,
    reason: Cell<Option<EndReason>>,
}

impl JobControl {
    pub(crate) fn supervise(
        options: &Options,
        program: &OsStr,
        execute: impl FnOnce(&dyn Control) -> Result<i32>,
    ) -> Result<i32> {
        if options.output.is_some() {
            use std::io::Read;

            // The launcher publishes the capture before allowing the job to run.
            let mut ready = [0];
            io::stdin()
                .lock()
                .read_exact(&mut ready)
                .context("wait for job output")?;
            ensure!(
                ready == [CAPTURE_READY],
                "invalid job output acknowledgement"
            );
        }
        let owner_pid = match options.supervision.owner {
            None | Some(Ownership::Parent {}) => Some(Owner::parent()?),
            Some(Ownership::Detached {}) => None,
            Some(Ownership::Pid { pid }) => Some(pid.get()),
        };
        let owner = owner_pid
            .map(Owner::open)
            .transpose()
            .context("watch job owner")?;
        let mut job = Job {
            id: match &options.id {
                Some(id) => id.clone(),
                None => JobId::generate()?,
            },
            program: program.to_string_lossy().into_owned(),
            state: State::Running,
            started_usec: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_micros()
                .try_into()?,
            owner_pid,
            output: options.output.clone(),
        };
        let now = Instant::now();
        let grace = Duration::from_millis(options.supervision.grace_ms.unwrap_or(1000));
        now.checked_add(grace)
            .context("grace period out of range")?;
        let deadline = options
            .supervision
            .timeout_ms
            .map(|ms| {
                now.checked_add(Duration::from_millis(ms.get()))
                    .context("timeout out of range")
            })
            .transpose()?;
        let store = Store::open(&job.id)?;
        let _lease = store.publish(&job)?;
        let control = Self {
            stop: store.stop_path(),
            owner,
            grace,
            deadline,
            phase: Cell::new(Phase::Running),
            reason: Cell::new(None),
        };
        let result = execute(&control);
        let (code, state) = match (control.reason.get(), result.as_ref().copied()) {
            (_, Err(_)) => (1, State::Failed { exit_code: Some(1) }),
            (Some(EndReason::Failed), Ok(code)) => (
                code,
                State::Failed {
                    exit_code: Some(code),
                },
            ),
            (Some(EndReason::TimedOut), Ok(_)) => (124, State::TimedOut { exit_code: 124 }),
            (Some(EndReason::Stopped), Ok(_)) => (143, State::Stopped { exit_code: 143 }),
            (None, Ok(code)) => (code, State::Exited { exit_code: code }),
        };
        job.state = state;
        match (result, store.save(&job)) {
            (Ok(_), saved) => saved.map(|()| code),
            (Err(error), saved) => {
                if let Err(save_error) = saved {
                    tracing::error!(id = %job.id, error = %format_args!("{save_error:#}"), "save final job state");
                }
                Err(error)
            }
        }
    }
}

impl Control for JobControl {
    fn tick(&self) -> io::Result<Option<Action>> {
        let now = Instant::now();
        match self.phase.get() {
            Phase::Running => {
                let reason = if self.deadline.is_some_and(|deadline| now >= deadline) {
                    EndReason::TimedOut
                } else if self.stop.try_exists()?
                    || self.owner.as_ref().map(Owner::exited).transpose()? == Some(true)
                {
                    EndReason::Stopped
                } else {
                    return Ok(None);
                };
                self.reason.set(Some(reason));
                if self.grace.is_zero() {
                    self.phase.set(Phase::Killing);
                    return Ok(Some(Action::Kill));
                }
                self.phase.set(Phase::Stopping(now + self.grace));
                Ok(Some(Action::Terminate))
            }
            Phase::Stopping(until) if now >= until => {
                self.phase.set(Phase::Killing);
                Ok(Some(Action::Kill))
            }
            Phase::Stopping(_) | Phase::Killing => Ok(None),
        }
    }

    fn interval(&self) -> Duration {
        let deadline = match self.phase.get() {
            Phase::Running => self.deadline,
            Phase::Stopping(until) => Some(until),
            Phase::Killing => None,
        };
        deadline.map_or(POLL_INTERVAL, |until| {
            POLL_INTERVAL.min(until.saturating_duration_since(Instant::now()))
        })
    }

    fn signal(&self) {
        if matches!(self.phase.get(), Phase::Running) {
            self.phase.set(Phase::Stopping(Instant::now() + self.grace));
        }
    }

    fn launch_failed(&self) {
        if self.reason.get().is_none() {
            self.reason.set(Some(EndReason::Failed));
        }
    }
}
