// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod args;
#[cfg(any(linux_supported, target_os = "macos"))]
mod domain_proxy;
#[cfg(linux_supported)]
#[path = "../host/linux/env_fd.rs"]
mod env_fd;
#[cfg(linux_supported)]
#[path = "../host/linux/monitor.rs"]
mod monitor;
#[cfg(target_os = "windows")]
#[path = "../host/windows/monitor_pipe.rs"]
mod monitor_pipe;

use self::args::{Command, Invocation, ParseOutcome, RunCommand};
use crate::host::{Host, Native};
#[cfg(target_os = "windows")]
use crate::host::{Management, Worker};
use crate::jobs::JobControl;
#[cfg(any(linux_supported, target_os = "macos", windows))]
use crate::service::Service;
use anyhow::Result;
use landstrip_protocol::failure::ServiceFailure;
use landstrip_protocol::monitor::Varlink;
use landstrip_protocol::outcome::CommandOutcome;
#[cfg(any(linux_supported, target_os = "macos", windows))]
use landstrip_protocol::outcome::DoctorReport;
use landstrip_protocol::policy::{Failure as PolicyFailure, Request as PolicyRequest};
#[cfg(target_os = "windows")]
use landstrip_protocol::windows::StatusRequest;
use landstrip_sandbox::control::Control;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::monitor::Event;
#[cfg(unix)]
use landstrip_sandbox::monitor::MonitorLink;
use landstrip_sandbox::policy::settings::Settings;
use landstrip_sandbox::shield::ShieldOrder;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::AsFd;
use std::process;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;

/// Run the CLI from process arguments, exiting the process on nonzero status.
pub fn execute() {
    #[cfg(all(linux_supported, not(feature = "appimage")))]
    crate::run_broker();
    #[cfg(any(linux_supported, target_os = "macos"))]
    if std::env::args_os().skip(1).eq([domain_proxy::WORKER]) {
        if let Err(error) = domain_proxy::worker() {
            Invocation::fail(None, &error);
        }
        return;
    }
    let mut invocation = match ParseOutcome::parse() {
        Ok(ParseOutcome::Invocation(invocation)) => invocation,
        Ok(ParseOutcome::Display(output)) => {
            if let Err(error) = writeln!(io::stdout().lock(), "{}", output.trim_end()) {
                Invocation::fail(None, &error.into());
            }
            return;
        }
        Err(error) => Invocation::fail(None, &error.into()),
    };

    if let Err(error) = invocation.init_logging() {
        Invocation::fail(Some(&invocation), &error);
    }

    let outcome = match invocation.dispatch() {
        Ok(outcome) => outcome,
        Err(error) => Invocation::fail(Some(&invocation), &error),
    };
    if let Err(error) = outcome
        .write_to(io::stdout().lock())
        .map_err(anyhow::Error::from)
    {
        eprintln!("landstrip: write reply: {error:#}");
        process::exit(1);
    }
    let exit_code = outcome.exit_code();
    if exit_code != 0 {
        process::exit(exit_code);
    }
}

impl Invocation {
    fn init_logging(&self) -> Result<()> {
        let level = if self.debug {
            LevelFilter::DEBUG
        } else {
            LevelFilter::WARN
        };
        let filter = EnvFilter::builder()
            .with_default_directive(level.into())
            .from_env_lossy();
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .without_time()
            .with_writer(io::stderr)
            .try_init()
            .map_err(anyhow::Error::from_boxed)
    }

    fn dispatch(&mut self) -> Result<CommandOutcome> {
        match &mut self.command {
            Command::Run(shields, command, options) => {
                let program = command.tool.to_string_lossy().into_owned();
                let settings = command.settings();
                let limits = settings.as_ref().map(|s| s.limits).unwrap_or_default();
                let code = JobControl::supervise(
                    options,
                    program,
                    limits.timeout_ms,
                    limits.grace_ms,
                    |control| command.run(*shields, control, settings?),
                )?;
                #[cfg(linux_supported)]
                command.finish_monitor();
                Ok(CommandOutcome::Exit(code))
            }
            Command::Job(endpoint, request) => request.call(endpoint.as_deref()),
            Command::Check(endpoint, shields, request) => PolicyRequest::Check {
                input: request.input()?,
                shields: *shields,
            }
            .call(endpoint.as_deref()),
            Command::Resolve(endpoint, request) => PolicyRequest::Resolve {
                input: request.input()?,
            }
            .call(endpoint.as_deref()),
            Command::Doctor(endpoint, probe) => probe.call(endpoint.as_deref()),
            #[cfg(any(linux_supported, target_os = "macos", windows))]
            Command::ProbeWorker(probe) => {
                let shields = probe.shields;
                // Probe namespaces before the systemd client can start a runtime thread.
                let result = if shields.is_empty() {
                    Native::probe(&Varlink)
                } else {
                    Host::sandbox(shields)?.probe(&Varlink)
                };
                let report = DoctorReport::new(
                    shields,
                    #[cfg(linux_supported)]
                    landstrip_linux::placement::Placement::probe(),
                    result,
                );
                Ok(CommandOutcome::report(true, report)?)
            }
            #[cfg(not(any(linux_supported, target_os = "macos", windows)))]
            Command::ProbeWorker(_) => Err(Error::PlatformUnsupported.into()),
            #[cfg(any(linux_supported, target_os = "macos", windows))]
            Command::Serve(endpoint) => {
                Service::serve(endpoint.as_deref()).map(|()| CommandOutcome::Exit(0))
            }
            #[cfg(feature = "selftest")]
            Command::Selftest(shields, args) => args.run(*shields),
            #[cfg(feature = "selftest")]
            Command::SelftestWorker(args) => Ok(args.run()),
            #[cfg(target_os = "windows")]
            Command::WindowsStatus(endpoint) => StatusRequest::call(endpoint.as_deref()),
            #[cfg(windows)]
            Command::Windows(command) => {
                let report = Management::apply(command)?;
                Ok(CommandOutcome::report(report.error().is_none(), report)?)
            }
            #[cfg(target_os = "windows")]
            Command::Worker { request } => Worker::run(request).map(CommandOutcome::Exit),
        }
    }

    fn fail(invocation: Option<&Self>, error: &anyhow::Error) -> ! {
        let exit_code = if matches!(Error::find_in(error), Some(Error::Usage { .. })) {
            2
        } else {
            1
        };
        match invocation.map(|invocation| &invocation.command) {
            Some(Command::Run(_, command, _)) => {
                let event = Event::Failure(error);
                #[cfg(unix)]
                MonitorLink::new(&Varlink, command.monitor_stream.as_ref().map(AsFd::as_fd))
                    .emit(&event);
                #[cfg(linux_supported)]
                command.finish_monitor();
                #[cfg(target_os = "windows")]
                monitor_pipe::MonitorPipe::emit(command.monitor_pipe.as_ref(), &event);
            }
            Some(Command::Job(..)) => write_failure("job error", |output| {
                ServiceFailure::job(error).write_to(output)
            }),
            Some(Command::Doctor(..)) => write_failure("probe error", |output| {
                ServiceFailure::probe(error).write_to(output)
            }),
            Some(Command::Check(..) | Command::Resolve(..)) => {
                write_failure("error reply", |output| {
                    PolicyFailure::from(error).write_to(output)
                });
            }
            #[cfg(target_os = "windows")]
            Some(Command::Windows(_) | Command::WindowsStatus(_)) => {
                write_failure("error reply", |output| {
                    ServiceFailure::windows(error).write_to(output)
                });
            }
            _ => eprintln!("landstrip: {error:#}"),
        }
        process::exit(exit_code)
    }
}

fn write_failure(kind: &str, write: impl FnOnce(&mut io::StdoutLock<'_>) -> io::Result<()>) {
    let mut output = io::stdout().lock();
    if let Err(error) = write(&mut output).and_then(|()| output.flush()) {
        eprintln!("landstrip: write {kind}: {error}");
    }
}

impl RunCommand {
    fn settings(&self) -> Result<Settings, Error> {
        #[cfg(linux_supported)]
        if !matches!(self.roots, args::RunRoots::Host) {
            return self.policy.private_settings(&self.cwd);
        }
        self.policy.load(&self.cwd, &self.tool)
    }

    fn run(
        &mut self,
        shields: ShieldOrder,
        control: &dyn Control,
        settings: Settings,
    ) -> Result<i32> {
        #[cfg(linux_supported)]
        if !matches!(self.roots, args::RunRoots::Host) {
            return self.run_private(shields, control, settings.limits.resources());
        }
        let filters_domains = settings.access.network.filters_domains();
        if filters_domains
            && (shields.is_empty() || !cfg!(any(linux_supported, target_os = "macos")))
        {
            return Err(Error::usage("domain rules require a Linux or Apple shield").into());
        }
        #[cfg(linux_supported)]
        if filters_domains && self.monitor_stream.is_some() {
            return Err(Error::usage("domain rules do not support monitor overrides").into());
        }
        #[cfg(target_os = "macos")]
        let environment = None;
        #[cfg(linux_supported)]
        let environment = if let Some(fd) = self.env_fd.take() {
            let Some(environment) = env_fd::EnvironmentReader(control).read(fd)? else {
                return Ok(1);
            };
            Some(environment)
        } else {
            None
        };
        let launch = LaunchRequest {
            cwd: &self.cwd,
            tool: &self.tool,
            args: &self.tool_args,
            limits: settings.limits.resources(),
            control,
            #[cfg(unix)]
            monitor: &Varlink,
            #[cfg(unix)]
            monitor_stream: &mut self.monitor_stream,
            #[cfg(unix)]
            inherited_fds: std::mem::take(&mut self.inherited_fds),
            #[cfg(any(linux_supported, target_os = "macos"))]
            environment,
        };
        if shields.is_empty() {
            return Native::execute(launch);
        }
        let policy = self.policy.resolve(&self.cwd, settings.access)?;
        #[cfg(any(linux_supported, target_os = "macos"))]
        let (policy, launch, _proxy) = {
            let mut policy = policy;
            let mut launch = launch;
            let proxy =
                domain_proxy::Proxy::start(&mut policy.network_access, &mut launch.environment)?;
            (policy, launch, proxy)
        };
        let sandbox = Host::sandbox(shields)?;
        sandbox.validate(&policy)?;
        sandbox.execute(&policy, launch)
    }

    #[cfg(linux_supported)]
    fn run_private(
        &mut self,
        shields: ShieldOrder,
        control: &dyn Control,
        limits: Option<landstrip_sandbox::resources::ResourceLimits>,
    ) -> Result<i32> {
        use landstrip_container::PrivateLaunch;
        use landstrip_sandbox::shield::Shield;
        use std::path::Path;

        let args::RunRoots::Private { runtime, app } = &self.roots else {
            return Err(Error::usage("--runtime and --app must be specified together").into());
        };
        if shields.layers() != [Shield::Container] {
            return Err(Error::usage("--runtime and --app require the container shield").into());
        }
        if self.inherited_fds.len() > 1 {
            return Err(
                Error::usage("--runtime and --app allow at most one --inherit descriptor").into(),
            );
        }
        if !runtime.is_absolute() || !app.is_absolute() {
            return Err(Error::usage("--runtime and --app require absolute source paths").into());
        }
        if !self.cwd.is_absolute() || !Path::new(&self.tool).is_absolute() {
            return Err(Error::usage("--cwd and PROGRAM must be absolute guest paths").into());
        }
        PrivateLaunch {
            runtime,
            app,
            limits,
            cwd: &self.cwd,
            tool: &self.tool,
            args: &self.tool_args,
            monitor: MonitorLink::new(&Varlink, self.monitor_stream.as_ref().map(AsFd::as_fd)),
            control,
        }
        .execute(self.inherited_fds.pop())
    }
}
