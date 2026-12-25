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

use self::context::{SandboxContext, ShieldArgs};
use self::machine::ScenarioMachine;
use self::probe::Probe;
use crate::host::Host;
use argh::FromArgs;
use fastrand::Rng;
use landstrip_protocol::monitor::Varlink;
use landstrip_protocol::outcome::CommandOutcome;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::shield::{Shield, ShieldOrder};
use std::io::{self, IsTerminal, Write};
use std::time::Instant;
use strum::{Display, EnumString, VariantArray};

macro_rules! scenarios {
    ($($(#[cfg($guard:meta)])? $module:ident::$name:ident => $cases:literal),+ $(,)?) => {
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

            fn run_case(self, ctx: SandboxContext, rng: &mut Rng) -> anyhow::Result<()> {
                match self {
                    $($(#[cfg($guard)])? Self::$name => $module::$name::run_case(ctx, rng),)+
                }
            }
        }
    };
}

scenarios! {
    policy::Policy => 48,
    #[cfg(linux_supported)]
    broker::Broker => 40,
    cli_and_fds::CliAndFds => 24,
    fs_policy::FsPolicy => 80,
    #[cfg(unix)]
    network::Network => 40,
    #[cfg(target_os = "linux")]
    process::Process => 16,
    #[cfg(target_os = "linux")]
    compat::Compat => 1,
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

    /// replay one case using its reported case seed
    #[argh(option, arg_name = "case-seed")]
    reproduce: Option<u64>,

    /// scenarios (default: all)
    #[argh(positional, arg_name = "scenario")]
    scenarios: Vec<Scenario>,
}

impl SelftestArgs {
    pub(crate) fn validate(&self) -> Result<ShieldOrder, Error> {
        if self.reproduce.is_some() && (self.cases.is_some() || self.seed.is_some()) {
            return Err(Error::Usage {
                message: "--reproduce conflicts with --cases and --seed".to_owned(),
            });
        }
        if self.reproduce.is_some() && self.scenarios.len() != 1 {
            return Err(Error::Usage {
                message: "--reproduce requires exactly one scenario".to_owned(),
            });
        }
        if self.shield.is_empty() {
            return Err(Error::usage("at least one --shield is required"));
        }
        ShieldOrder::from_layers(&self.shield)
    }

    pub(crate) fn run(&self, shields: ShieldOrder) -> anyhow::Result<CommandOutcome> {
        Host::sandbox(shields)?.probe(&Varlink)?;
        #[cfg(target_os = "linux")]
        let exe = "/proc/self/exe".into();
        #[cfg(not(target_os = "linux"))]
        let exe = std::env::current_exe()?;
        let ctx = SandboxContext { exe, shields };
        let seed = self
            .reproduce
            .or(self.seed)
            .unwrap_or_else(|| fastrand::u64(..));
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
            let started = Instant::now();
            let mut seeds = Rng::with_seed(seed);
            let mut failure = None;
            for case in 1..=cases {
                if interactive {
                    let elapsed = started.elapsed().as_secs_f64();
                    write!(
                        io::stderr(),
                        "\r\x1b[K{scenario:<12} case {case}/{cases} {elapsed:.1}s"
                    )?;
                }
                let case_seed = self.reproduce.unwrap_or_else(|| seeds.u64(..));
                if let Err(error) = scenario.run_case(ctx.clone(), &mut Rng::with_seed(case_seed)) {
                    failure = Some((case, case_seed, error));
                    break;
                }
            }
            if interactive {
                write!(io::stderr(), "\r\x1b[K")?;
            }
            let elapsed = started.elapsed().as_secs_f64();
            let (verdict, executed) = match &failure {
                Some((case, ..)) => ("failed", *case),
                None => ("passed", cases),
            };
            writeln!(
                out,
                "{scenario:<12} {verdict} {executed:>3} cases {elapsed:>7.1}s"
            )?;
            if let Some((case, case_seed, error)) = failure {
                passed = false;
                let shield_args = shields.cli_args().collect::<Vec<_>>().join(" ");
                writeln!(out, "  case {case}: {error:#}")?;
                writeln!(
                    out,
                    "  reproduce: landstrip selftest {shield_args} --reproduce {case_seed} {scenario}"
                )?;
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
