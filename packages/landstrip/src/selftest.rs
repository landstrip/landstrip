// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Model-based self-test: drives the sandbox as a randomized state machine
//! across filesystem policy, CLI and descriptor contracts, network mediation,
//! and process isolation, and compares ordinary system calls with the host.

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod broker;
mod cli_and_fds;
#[cfg(target_os = "linux")]
mod compat;
mod context;
mod fs_policy;
mod machine;
#[cfg(unix)]
mod network;
mod oracle;
mod policy;
mod probe;
#[cfg(target_os = "linux")]
mod process;
mod state;

use self::cli_and_fds::CliAndFds;
#[cfg(target_os = "linux")]
use self::compat::Compat;
use self::context::SandboxContext;
use self::fs_policy::FsPolicy;
use self::machine::{Failure, Machine, Progress, RunConfig};
#[cfg(unix)]
use self::network::Network;
use self::policy::Policy;
use self::probe::Probe;
#[cfg(target_os = "linux")]
use self::process::Process;
use crate::error::Error;
use crate::outcome::CommandOutcome;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use crate::platform::LinuxBackend;
use clap::ValueEnum;
use clap::builder::PossibleValue;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, IsTerminal, Write};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Scenario {
    Policy,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    Broker,
    CliAndFds,
    FsPolicy,
    #[cfg(unix)]
    Network,
    #[cfg(target_os = "linux")]
    Process,
    #[cfg(target_os = "linux")]
    Compat,
}

impl Scenario {
    fn default_cases(self) -> u32 {
        match self {
            Self::Policy => 48,
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Self::Broker => 40,
            Self::CliAndFds => 24,
            Self::FsPolicy => 80,
            #[cfg(unix)]
            Self::Network => 40,
            #[cfg(target_os = "linux")]
            Self::Process => 16,
            #[cfg(target_os = "linux")]
            Self::Compat => 1,
        }
    }

    fn run(
        self,
        config: &RunConfig<'_>,
        ctx: &SandboxContext,
        progress: &dyn Fn(Progress),
    ) -> Result<(), Failure> {
        match self {
            Self::Policy => {
                if config.reproduce.is_none() {
                    machine::verify_reproduce(ctx)?;
                }
                Machine::<Policy>::run(config, ctx, progress)
            }
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Self::Broker => broker::run(config, ctx, progress),
            Self::CliAndFds => Machine::<CliAndFds>::run(config, ctx, progress),
            Self::FsPolicy => Machine::<FsPolicy>::run(config, ctx, progress),
            #[cfg(unix)]
            Self::Network => Machine::<Network>::run(config, ctx, progress),
            #[cfg(target_os = "linux")]
            Self::Process => Machine::<Process>::run(config, ctx, progress),
            #[cfg(target_os = "linux")]
            Self::Compat => Machine::<Compat>::run(config, ctx, progress),
        }
    }
}

impl fmt::Display for Scenario {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_possible_value()
            .as_ref()
            .map_or("", PossibleValue::get_name)
            .fmt(f)
    }
}

#[derive(Debug, clap::Args)]
pub(crate) struct SelftestArgs {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[command(flatten)]
    pub(crate) backend: crate::cli::BackendArgs,
    /// Seed for case generation; every run prints the seed it used.
    #[arg(long, value_name = "SEED")]
    seed: Option<u64>,

    /// Cases per scenario, overriding each scenario's default.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    cases: Option<u32>,

    /// Replay a Hegel counterexample blob for a single scenario.
    #[arg(long, value_name = "BLOB", conflicts_with_all = ["cases", "seed"])]
    reproduce: Option<String>,

    /// Scenarios to run; all when omitted.
    #[arg(value_enum, value_name = "SCENARIO")]
    scenarios: Vec<Scenario>,
}

impl SelftestArgs {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.reproduce.as_deref().is_some_and(str::is_empty) {
            return Err(Error::Usage {
                message: "--reproduce blob cannot be empty".to_owned(),
            });
        }
        if self.reproduce.is_some() && self.scenarios.len() != 1 {
            return Err(Error::Usage {
                message: "--reproduce requires exactly one scenario".to_owned(),
            });
        }
        Ok(())
    }

    pub(crate) fn run(
        &self,
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        backend: LinuxBackend,
    ) -> io::Result<CommandOutcome> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let ctx = SandboxContext::with_backend(backend);
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let ctx = SandboxContext::default();
        let seed = self
            .seed
            .unwrap_or_else(|| RandomState::new().hash_one(Instant::now()));
        let scenarios = if self.scenarios.is_empty() {
            Scenario::value_variants()
        } else {
            &self.scenarios
        };
        let mut out = io::stdout();
        if self.reproduce.is_none() {
            writeln!(out, "seed {seed}")?;
        }
        let interactive = io::stderr().is_terminal();
        let mut passed = true;
        for &scenario in scenarios {
            let cases = if self.reproduce.is_some() {
                1
            } else {
                self.cases.unwrap_or_else(|| scenario.default_cases())
            };
            let config = RunConfig {
                seed,
                cases,
                reproduce: self.reproduce.as_deref(),
            };
            let started = Instant::now();
            let progress = |progress| {
                if !interactive {
                    return;
                }
                let elapsed = started.elapsed().as_secs_f64();
                let line = match progress {
                    Progress::Case(case) => format!("case {case}/{cases}"),
                    Progress::Shrink(step) => format!("failed, shrinking step {step}"),
                };
                let _ = write!(io::stderr(), "\r\x1b[K{scenario:<12} {line} {elapsed:.1}s");
            };
            let result = scenario.run(&config, &ctx, &progress);
            if interactive {
                write!(io::stderr(), "\r\x1b[K")?;
            }
            let elapsed = started.elapsed().as_secs_f64();
            let verdict = if result.is_ok() { "passed" } else { "failed" };
            writeln!(
                out,
                "{scenario:<12} {verdict} {cases:>3} cases {elapsed:>7.1}s"
            )?;
            if let Err(failure) = result {
                passed = false;
                write!(out, "{failure}")?;
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                let backend_arg = if backend == LinuxBackend::Auto {
                    String::new()
                } else {
                    format!("--backend {backend} ")
                };
                #[cfg(not(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )))]
                let backend_arg = "";
                if self.reproduce.is_none() {
                    writeln!(
                        out,
                        "  replay: landstrip selftest {backend_arg}--seed {seed} {scenario}"
                    )?;
                }
                if let Some(blob) = failure.reproduce_blob() {
                    writeln!(
                        out,
                        "  reproduce: landstrip selftest {backend_arg}--reproduce {blob} {scenario}"
                    )?;
                }
            }
        }
        let _ = state::robust_remove(&SandboxContext::scratch_root());
        Ok(CommandOutcome::Exit(i32::from(!passed)))
    }
}

#[derive(Debug, clap::Args)]
pub(crate) struct WorkerArgs {
    probe: Probe,
}

impl WorkerArgs {
    pub(crate) const SUBCOMMAND: &str = "__worker";

    pub(crate) fn run(&self) -> CommandOutcome {
        CommandOutcome::Exit(self.probe.run())
    }
}
