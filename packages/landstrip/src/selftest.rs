// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Model-based self-test: drives the sandbox as a randomized state machine
//! across filesystem policy, CLI and descriptor contracts, network mediation,
//! and process isolation, and compares ordinary system calls with the host.

#[cfg(linux_supported)]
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
use crate::host::{NativeSandbox, Sandbox, Shield};
use crate::protocol::outcome::CommandOutcome;
use argh::FromArgs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, IsTerminal, Write};
use std::time::Instant;
use strum::{Display, EnumString, VariantArray};

macro_rules! scenarios {
    ($($(#[cfg($guard:meta)])? $name:ident => ($cases:literal, $runner:path)),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Display, EnumString, VariantArray)]
        #[strum(serialize_all = "kebab-case")]
        pub(crate) enum Scenario {
            $($(#[cfg($guard)])? $name,)+
        }

        impl Scenario {
            fn default_cases(self) -> u32 {
                match self {
                    $($(#[cfg($guard)])? Self::$name => $cases,)+
                }
            }

            fn run(
                self,
                config: &RunConfig<'_>,
                ctx: &SandboxContext,
                progress: &dyn Fn(Progress),
            ) -> Result<(), Failure> {
                match self {
                    $($(#[cfg($guard)])? Self::$name => $runner(config, ctx, progress),)+
                }
            }
        }
    };
}

scenarios! {
    Policy => (48, run_policy),
    #[cfg(linux_supported)]
    Broker => (40, broker::run),
    CliAndFds => (24, Machine::<CliAndFds>::run),
    FsPolicy => (80, Machine::<FsPolicy>::run),
    #[cfg(unix)]
    Network => (40, Machine::<Network>::run),
    #[cfg(target_os = "linux")]
    Process => (16, Machine::<Process>::run),
    #[cfg(target_os = "linux")]
    Compat => (1, Machine::<Compat>::run),
}

fn run_policy(
    config: &RunConfig<'_>,
    ctx: &SandboxContext,
    progress: &dyn Fn(Progress),
) -> Result<(), Failure> {
    if config.reproduce.is_none() {
        machine::verify_reproduce(ctx)?;
    }
    Machine::<Policy>::run(config, ctx, progress)
}

/// Run sandbox tests.
#[derive(Debug, FromArgs)]
#[argh(
    subcommand,
    name = "selftest",
    usage = "--shield <shield> [options] [<scenario>...]",
    help_triggers("-h", "--help", "help")
)]
pub(crate) struct SelftestArgs {
    /// select a shield (repeat in layering order)
    #[argh(
        option,
        short = 's',
        arg_name = "shield",
        from_str_fn(Shield::parse_layer)
    )]
    shield: Vec<Shield>,

    /// generation seed
    #[argh(option)]
    seed: Option<u64>,

    /// cases per scenario
    #[argh(option, arg_name = "n")]
    cases: Option<std::num::NonZeroU32>,

    /// replay one counterexample
    #[argh(option, arg_name = "blob")]
    reproduce: Option<String>,

    /// scenarios (default: all)
    #[argh(positional, arg_name = "scenario")]
    scenarios: Vec<Scenario>,
}

impl SelftestArgs {
    pub(crate) fn validate(&self) -> Result<NativeSandbox, Error> {
        if self.reproduce.is_some() && (self.cases.is_some() || self.seed.is_some()) {
            return Err(Error::Usage {
                message: "--reproduce conflicts with --cases and --seed".to_owned(),
            });
        }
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
        NativeSandbox::from_layers(&self.shield)
    }

    pub(crate) fn run(&self, sandbox: NativeSandbox) -> anyhow::Result<CommandOutcome> {
        sandbox.probe()?;
        let shield = sandbox.shield;
        #[cfg(target_os = "linux")]
        let exe = "/proc/self/exe".into();
        #[cfg(not(target_os = "linux"))]
        let exe = std::env::current_exe()?;
        let ctx = SandboxContext { exe, shield };
        let seed = self
            .seed
            .unwrap_or_else(|| RandomState::new().hash_one(Instant::now()));
        let scenarios = if self.scenarios.is_empty() {
            Scenario::VARIANTS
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
                self.cases
                    .map_or_else(|| scenario.default_cases(), std::num::NonZeroU32::get)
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
                let shield_args = shield.cli_args().collect::<Vec<_>>().join(" ");
                write!(out, "{failure}")?;
                if self.reproduce.is_none() {
                    writeln!(
                        out,
                        "  replay: landstrip selftest {shield_args} --seed {seed} {scenario}"
                    )?;
                }
                if let Some(blob) = failure.reproduce_blob() {
                    writeln!(
                        out,
                        "  reproduce: landstrip selftest {shield_args} --reproduce {blob} {scenario}"
                    )?;
                }
            }
        }
        Ok(CommandOutcome::Exit(i32::from(!passed)))
    }
}

/// Run an internal probe.
#[derive(Debug, FromArgs)]
pub(crate) struct WorkerArgs {
    #[argh(positional)]
    probe: Probe,
}

impl WorkerArgs {
    pub(crate) const SUBCOMMAND: &str = "__worker";

    pub(crate) fn run(&self) -> CommandOutcome {
        CommandOutcome::Exit(self.probe.run())
    }
}
