// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::SandboxContext;
use hegel::stateful::StateMachine;
use hegel::{Database, HealthCheck, Hegel, Settings, Verbosity};
use std::any::Any;
use std::cell::Cell;
use std::fmt::{self, Debug, Display};
use std::marker::PhantomData;
use std::panic::{
    AssertUnwindSafe, PanicHookInfo, catch_unwind, resume_unwind, set_hook, take_hook,
};
use std::sync::{Arc, Mutex};

pub trait ScenarioMachine: StateMachine + Sized {
    const STEPS: i64;

    fn new(ctx: SandboxContext) -> Self;
}

pub trait Require<T> {
    #[track_caller]
    fn require(self, what: &str) -> T;
}

impl<T, E: Display> Require<T> for Result<T, E> {
    #[track_caller]
    #[allow(
        clippy::panic,
        reason = "Hegel test failures unwind the current test case"
    )]
    fn require(self, what: &str) -> T {
        match self {
            Ok(value) => value,
            Err(error) => panic!("{what}: {error}"),
        }
    }
}

impl<T> Require<T> for Option<T> {
    #[track_caller]
    #[allow(
        clippy::panic,
        reason = "Hegel test failures unwind the current test case"
    )]
    fn require(self, what: &str) -> T {
        match self {
            Some(value) => value,
            None => panic!("{what}"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RunConfig<'a> {
    pub seed: u64,
    pub cases: u32,
    pub reproduce: Option<&'a str>,
}

#[derive(Debug)]
pub enum Failure {
    Check {
        reason: String,
        trace: Vec<String>,
        reproduce: Option<String>,
    },
    Abort(String),
}

impl Failure {
    pub fn reproduce_blob(&self) -> Option<&str> {
        match self {
            Self::Check { reproduce, .. } => reproduce.as_deref(),
            Self::Abort(_) => None,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Check { reason, trace, .. } => {
                writeln!(f, "  reason: {reason}")?;
                if !trace.is_empty() {
                    writeln!(f, "  steps:")?;
                    trace
                        .iter()
                        .try_for_each(|line| writeln!(f, "    {line}"))?;
                }
                Ok(())
            }
            Self::Abort(reason) => writeln!(f, "  aborted: {reason}"),
        }
    }
}

/// Where a run is: the case being generated, or the shrink step after a
/// failure.
#[derive(Debug, Clone, Copy)]
pub enum Progress {
    Case(u32),
    Shrink(u32),
}

type PanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Sync + Send + 'static>;

struct QuietPanicHook(Option<PanicHook>);

impl QuietPanicHook {
    fn install() -> Self {
        let previous = take_hook();
        set_hook(Box::new(|_| {}));
        Self(Some(previous))
    }
}

impl Drop for QuietPanicHook {
    fn drop(&mut self) {
        if let Some(previous) = self.0.take() {
            set_hook(previous);
        }
    }
}
pub struct Machine<M>(PhantomData<M>);

impl<M: ScenarioMachine> Machine<M> {
    const BLOB_PASSED_PREFIX: &str =
        "reproduce_failure: the supplied failure blob did not reproduce a failure.";
    const ABORT_PREFIXES: &[&str] = &[
        "FailedHealthCheck:",
        "Flaky",
        "Unsatisfiable",
        "RunError",
        "reproduce_failure:",
    ];

    pub fn run(
        config: &RunConfig<'_>,
        ctx: &SandboxContext,
        progress: &dyn Fn(Progress),
    ) -> Result<(), Failure> {
        let failed = Cell::new(false);
        let calls = Cell::new(0u32);
        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let settings = Settings::from_profile("base")
            .database(Database::Disabled)
            .suppress_health_check([HealthCheck::TooSlow])
            .verbosity(Verbosity::Normal)
            .print_blob(config.reproduce.is_none())
            .test_cases(u64::from(config.cases))
            .seed(Some(config.seed));
        let mut runner = Hegel::new(|tc| {
            let next = calls.get().saturating_add(1);
            calls.set(next);
            progress(if failed.get() {
                Progress::Shrink(next)
            } else {
                Progress::Case(next)
            });
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                hegel::stateful::machine(M::new(ctx.clone()))
                    .steps(M::STEPS)
                    .run(tc);
            }));
            if let Err(payload) = outcome {
                if Self::is_assertion_payload(payload.as_ref()) && !failed.replace(true) {
                    calls.set(0);
                }
                resume_unwind(payload);
            }
        })
        .settings(settings);
        if let Some(blob) = config.reproduce {
            runner = runner.reproduce_failure(blob);
        }
        let sink_lines = Arc::clone(&captured);
        let sink = Arc::new(move |chunk: &str| {
            if let Ok(mut lines) = sink_lines.lock() {
                lines.extend(chunk.lines().map(str::to_owned));
            }
        });
        let outcome = {
            let _quiet = QuietPanicHook::install();
            hegel::with_output_override(sink, || catch_unwind(AssertUnwindSafe(|| runner.run())))
        };
        let Err(payload) = outcome else {
            return Ok(());
        };
        let reason = Self::panic_text(payload.as_ref());
        if config.reproduce.is_some()
            && !failed.get()
            && reason.starts_with(Self::BLOB_PASSED_PREFIX)
        {
            return Ok(());
        }
        if !failed.get()
            || Self::ABORT_PREFIXES
                .iter()
                .any(|prefix| reason.starts_with(prefix))
        {
            return Err(Failure::Abort(reason));
        }
        let lines = captured
            .lock()
            .map_or_else(|err| err.into_inner().clone(), |guard| guard.clone());
        let (trace, reproduce) = Self::parse_report(&lines);
        Err(Failure::Check {
            reason,
            trace,
            reproduce,
        })
    }

    fn is_assertion_payload(payload: &(dyn Any + Send)) -> bool {
        payload.downcast_ref::<&str>().is_some() || payload.downcast_ref::<String>().is_some()
    }

    fn panic_text(payload: &(dyn Any + Send)) -> String {
        if let Some(message) = payload.downcast_ref::<&str>() {
            (*message).to_owned()
        } else if let Some(message) = payload.downcast_ref::<String>() {
            message.clone()
        } else {
            "test case panicked".to_owned()
        }
    }

    fn parse_report(lines: &[String]) -> (Vec<String>, Option<String>) {
        let reproduce = lines.iter().find_map(|line| {
            line.trim()
                .strip_prefix(".reproduce_failure(\"")
                .and_then(|rest| rest.strip_suffix("\")"))
                .map(str::to_owned)
        });
        let trace = lines
            .iter()
            .take_while(|line| {
                !line.starts_with("thread '") && !line.starts_with("To reproduce this failure")
            })
            .filter(|line| {
                !line.is_empty()
                    && *line != "Checking invariants on the initial state."
                    && *line != "Checking invariants on the final state."
            })
            .cloned()
            .collect();
        (trace, reproduce)
    }
}

thread_local! {
    static FAIL_AT_TWO: Cell<bool> = const { Cell::new(true) };
}

struct CounterMachine {
    total: u32,
}

impl ScenarioMachine for CounterMachine {
    const STEPS: i64 = 4;

    fn new(_ctx: SandboxContext) -> Self {
        Self { total: 0 }
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    reason = "Hegel state machine rules take TestCase by value"
)]
impl CounterMachine {
    #[rule]
    fn add(&mut self, tc: hegel::TestCase) {
        let delta = tc.draw(
            hegel::generators::integers::<u32>()
                .min_value(1)
                .max_value(5),
        );
        self.total += delta;
        assert!(
            !FAIL_AT_TWO.get() || self.total < 2,
            "counter reached {}",
            self.total
        );
    }
}

pub fn verify_reproduce(ctx: &SandboxContext) -> Result<(), Failure> {
    FAIL_AT_TWO.set(true);
    let config = RunConfig {
        seed: 42,
        cases: 8,
        reproduce: None,
    };
    let Some(Failure::Check {
        reason,
        trace,
        reproduce: Some(blob),
    }) = Machine::<CounterMachine>::run(&config, ctx, &|_| {}).err()
    else {
        return Err(Failure::Abort(
            "expected shrunk counterexample with reproduce blob".to_owned(),
        ));
    };
    if reason != "counter reached 2" || trace.is_empty() {
        return Err(Failure::Abort(format!(
            "unexpected counter shrink result: {reason}"
        )));
    }

    let replay = RunConfig {
        seed: 0,
        cases: 1,
        reproduce: Some(&blob),
    };
    match Machine::<CounterMachine>::run(&replay, ctx, &|_| {}) {
        Err(Failure::Check {
            reason,
            reproduce: None,
            ..
        }) if reason == "counter reached 2" => {}
        other => {
            return Err(Failure::Abort(format!(
                "unexpected reproduce replay outcome: {other:?}"
            )));
        }
    }

    FAIL_AT_TWO.set(false);
    Machine::<CounterMachine>::run(&replay, ctx, &|_| {})?;

    let corrupt = RunConfig {
        seed: 0,
        cases: 1,
        reproduce: Some("not-a-valid-hegel-blob!!!"),
    };
    if !matches!(
        Machine::<CounterMachine>::run(&corrupt, ctx, &|_| {}),
        Err(Failure::Abort(_))
    ) {
        return Err(Failure::Abort(
            "corrupt reproduce blob did not abort".to_owned(),
        ));
    }
    Ok(())
}
