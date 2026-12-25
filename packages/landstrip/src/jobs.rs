// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod launch;
mod owner;
mod store;

use crate::launch::{Launch, Ownership, Supervision};
use anyhow::{Context, Result, ensure};
pub(crate) use launch::Launcher;
use owner::Owner;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime};
pub(crate) use store::{Store, WaitSlots};

const CAPTURE_READY: u8 = 1;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "String")]
pub(crate) struct JobId(String);

#[derive(Debug, thiserror::Error)]
#[error("invalid job id: expected 32 lowercase hex digits")]
pub(crate) struct InvalidJobId;

impl JobId {
    fn generate() -> Result<Self> {
        let mut bytes = [0; 16];
        crate::random::fill(&mut bytes)?;
        Ok(Self(hex::encode(bytes)))
    }

    fn valid(id: &str) -> bool {
        id.len() == 32 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for JobId {
    type Error = InvalidJobId;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        if Self::valid(&id) {
            Ok(Self(id))
        } else {
            Err(InvalidJobId)
        }
    }
}

impl FromStr for JobId {
    type Err = InvalidJobId;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        id.to_owned().try_into()
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("no such job: {0}")]
pub(crate) struct NoSuchJob(JobId);

#[derive(Debug, thiserror::Error)]
#[error("timed out waiting for job {0}")]
pub(crate) struct WaitTimeout(JobId);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub(crate) enum State {
    Running,
    Exited {
        exit_code: i32,
    },
    Stopped {
        exit_code: i32,
    },
    TimedOut {
        exit_code: i32,
    },
    Failed {
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Job {
    pub(crate) id: JobId,
    pub(crate) program: String,
    #[serde(flatten)]
    pub(crate) state: State,
    pub(crate) started_usec: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) output: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Start {
    pub(crate) program: String,
    #[serde(default)]
    pub(crate) args: Vec<String>,
    #[serde(default)]
    pub(crate) shields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy: Option<String>,
    #[serde(default, deserialize_with = "Launch::object")]
    pub(crate) launch: Launch,
}

#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) id: Option<JobId>,
    pub(crate) supervision: Supervision,
    pub(crate) output: Option<String>,
}

pub(crate) enum Action {
    Terminate,
    Kill,
}

enum Phase {
    Running,
    Stopping(Instant),
    Killing,
}

enum EndReason {
    Stopped,
    TimedOut,
    #[cfg(unix)]
    Failed,
}

pub(crate) struct Control {
    stop: PathBuf,
    owner: Option<Owner>,
    grace: Duration,
    deadline: Option<Instant>,
    phase: Phase,
    reason: Option<EndReason>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Control>> = const { RefCell::new(None) };
}

impl Control {
    #[cfg(unix)]
    pub(crate) fn report_failure(mut writer: io::PipeWriter) {
        use std::io::Write;
        if let Err(error) = writer.write_all(&[1]) {
            tracing::error!(%error, "report launch failure");
        }
    }

    #[cfg(unix)]
    pub(crate) fn check_startup(reader: io::PipeReader) -> io::Result<()> {
        use std::io::Read;
        if io::copy(&mut reader.take(1), &mut io::sink())? != 0 {
            Self::launch_failed();
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn launch_failed() {
        ACTIVE.with_borrow_mut(|slot| {
            if let Some(control) = slot {
                control.reason.get_or_insert(EndReason::Failed);
            }
        });
    }
    pub(crate) fn supervise(
        options: &Options,
        program: &OsStr,
        execute: impl FnOnce() -> Result<i32>,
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
        ACTIVE.set(Some(Self {
            stop: store.stop_path(),
            owner,
            grace,
            deadline,
            phase: Phase::Running,
            reason: None,
        }));
        let result = execute();
        let control = ACTIVE.take().context("missing job control")?;
        let (code, state) = match (control.reason, result.as_ref().copied()) {
            (_, Err(_)) => (1, State::Failed { exit_code: Some(1) }),
            #[cfg(unix)]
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

    pub(crate) fn interval() -> Duration {
        let limit = Duration::from_millis(50);
        ACTIVE.with_borrow(|slot| {
            let deadline = slot.as_ref().and_then(|control| match control.phase {
                Phase::Running => control.deadline,
                Phase::Stopping(until) => Some(until),
                Phase::Killing => None,
            });
            deadline.map_or(limit, |until| {
                limit.min(until.saturating_duration_since(Instant::now()))
            })
        })
    }

    #[cfg(unix)]
    pub(crate) fn signal() {
        ACTIVE.with_borrow_mut(|slot| {
            if let Some(control) = slot
                && matches!(control.phase, Phase::Running)
            {
                control.phase = Phase::Stopping(Instant::now() + control.grace);
            }
        });
    }

    pub(crate) fn tick() -> io::Result<Option<Action>> {
        ACTIVE.with_borrow_mut(|slot| match slot {
            None => Ok(None),
            Some(control) => control.advance(),
        })
    }

    fn advance(&mut self) -> io::Result<Option<Action>> {
        let now = Instant::now();
        match self.phase {
            Phase::Running => {
                self.reason = if self.deadline.is_some_and(|deadline| now >= deadline) {
                    Some(EndReason::TimedOut)
                } else if self.stop.try_exists()?
                    || self.owner.as_ref().map(Owner::exited).transpose()? == Some(true)
                {
                    Some(EndReason::Stopped)
                } else {
                    return Ok(None);
                };
                if self.grace.is_zero() {
                    self.phase = Phase::Killing;
                    return Ok(Some(Action::Kill));
                }
                self.phase = Phase::Stopping(now + self.grace);
                Ok(Some(Action::Terminate))
            }
            Phase::Stopping(until) if now >= until => {
                self.phase = Phase::Killing;
                Ok(Some(Action::Kill))
            }
            Phase::Stopping(_) | Phase::Killing => Ok(None),
        }
    }
}
