// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod args;
#[cfg(linux_supported)]
mod env_fd;
#[cfg(target_os = "windows")]
#[path = "host/windows/cli/monitor_pipe.rs"]
mod monitor_pipe;

use self::args::{Command, Invocation, ParseOutcome, PolicyRequest, RunCommand};
use crate::error::Error;
use crate::host::{self, Sandbox};
use crate::jobs::{Control, Store};
use crate::protocol;
use crate::protocol::monitor::Call;
#[cfg(target_os = "windows")]
use crate::protocol::monitor::Monitor;
use crate::protocol::outcome::CommandOutcome;
use anyhow::Result;
use std::io::{self, Write};
use std::process;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;

pub fn execute() {
    #[cfg(all(linux_supported, not(feature = "appimage")))]
    crate::run_broker();
    let mut invocation = match ParseOutcome::parse() {
        Ok(ParseOutcome::Invocation(invocation)) => invocation,
        Ok(ParseOutcome::Display(output)) => {
            if let Err(error) = writeln!(io::stdout().lock(), "{}", output.trim_end()) {
                exit_with_error(&error.into(), None);
            }
            return;
        }
        Err(error) => exit_with_error(&error.into(), None),
    };

    if let Err(error) = init_logging(invocation.debug) {
        exit_with_error(&error, Some(&invocation));
    }

    let outcome = match dispatch(&mut invocation) {
        Ok(outcome) => outcome,
        Err(error) => exit_with_error(&error, Some(&invocation)),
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

fn init_logging(debug: bool) -> Result<()> {
    let level = if debug {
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

fn dispatch(invocation: &mut Invocation) -> Result<CommandOutcome> {
    match &mut invocation.command {
        Command::Run(sandbox, command, options) => {
            let program = command.tool.clone();
            Control::supervise(options, &program, || {
                run(command, *sandbox).map(|result| result.exit_code())
            })
            .map(CommandOutcome::Exit)
        }
        Command::Start(request) => Ok(CommandOutcome::report(
            true,
            serde_json::json!({"job": Store::start(request)?}),
        )?),
        Command::List => Ok(CommandOutcome::report(
            true,
            serde_json::json!({"jobs": Store::list()?}),
        )?),
        Command::Info(id) => Ok(CommandOutcome::report(
            true,
            serde_json::json!({"job": Store::info(id)?}),
        )?),
        Command::Wait(id) => Ok(CommandOutcome::report(
            true,
            serde_json::json!({"job": Store::wait(id)?}),
        )?),
        Command::Stop(id) => {
            Store::stop(id)?;
            Ok(CommandOutcome::report(true, serde_json::json!({}))?)
        }
        Command::Check(sandbox, request) => check_policy(request, *sandbox),
        Command::Resolve(request) => resolve_policy(request),
        Command::Doctor(sandbox) => {
            let report = match sandbox {
                Some(sandbox) => sandbox.doctor()?,
                #[cfg(any(linux_supported, target_os = "macos", windows))]
                None => host::NativeLaunch::doctor(),
                #[cfg(not(any(linux_supported, target_os = "macos", windows)))]
                None => return Err(Error::PlatformUnsupported.into()),
            };
            Ok(CommandOutcome::report(report.ok, report)?)
        }
        #[cfg(any(linux_supported, target_os = "macos", windows))]
        Command::Serve(sandbox, endpoint) => {
            // Diagnostics must be available even when the selected shield fails its probe.
            protocol::service::serve(endpoint, *sandbox).map(|()| CommandOutcome::Exit(0))
        }
        #[cfg(feature = "selftest")]
        Command::Selftest(sandbox, args) => args.run(*sandbox),
        #[cfg(feature = "selftest")]
        Command::SelftestWorker(args) => Ok(args.run()),
        #[cfg(target_os = "windows")]
        Command::Windows(command) => {
            let report = host::manage_windows(command)?;
            Ok(CommandOutcome::report(report.healthy, report)?)
        }
        #[cfg(target_os = "windows")]
        Command::Worker { request } => host::run_worker(request).map(CommandOutcome::Exit),
    }
}

fn run(command: &mut RunCommand, sandbox: Option<host::NativeSandbox>) -> Result<CommandOutcome> {
    #[cfg(linux_supported)]
    if !matches!(command.roots, args::RunRoots::Host) {
        return run_private(command, sandbox.map(|sandbox| sandbox.shield));
    }
    #[cfg(linux_supported)]
    let environment = if let Some(fd) = command.env_fd.take() {
        let Some(environment) = env_fd::read(fd)? else {
            return Ok(CommandOutcome::Exit(1));
        };
        Some(environment)
    } else {
        None
    };
    #[cfg(unix)]
    let inherited_fds = command
        .inherited_fds
        .iter()
        .map(std::os::fd::AsRawFd::as_raw_fd)
        .collect::<Vec<_>>();
    let mut launch = host::NativeLaunch {
        cwd: &command.cwd,
        tool: &command.tool,
        args: &command.tool_args,
        limits: None,
        #[cfg(any(linux_supported, target_os = "macos"))]
        monitor: &mut command.monitor_socket,
        #[cfg(any(linux_supported, target_os = "macos"))]
        inherited_fds: &inherited_fds,
        #[cfg(linux_supported)]
        environment: environment.as_ref(),
    };
    let Some(sandbox) = sandbox else {
        launch.limits = command
            .policy
            .native_limits(launch.cwd, Some(launch.tool))?;
        return launch.execute().map(CommandOutcome::Exit);
    };
    let policy = command.policy.resolve(launch.cwd, Some(launch.tool))?;
    sandbox.validate(&policy)?;
    #[cfg(linux_supported)]
    let result = sandbox.execute(&policy, &mut launch);
    #[cfg(not(linux_supported))]
    let result = sandbox.execute(
        &policy,
        launch.cwd,
        launch.tool,
        launch.args,
        #[cfg(target_os = "macos")]
        launch.monitor,
        #[cfg(all(unix, not(target_os = "macos")))]
        &mut command.monitor_socket,
        #[cfg(unix)]
        &inherited_fds,
    );
    result.map(CommandOutcome::Exit)
}

#[cfg(linux_supported)]
fn run_private(command: &mut RunCommand, shield: Option<host::Shield>) -> Result<CommandOutcome> {
    use host::linux::container::PrivateLaunch;
    use std::path::Path;

    let usage = |message: &str| Error::Usage {
        message: message.to_owned(),
    };
    let args::RunRoots::Private { runtime, app } = &command.roots else {
        return Err(usage("--runtime and --app must be specified together").into());
    };
    if shield != Some(host::Shield::Container) {
        return Err(usage("--runtime and --app require the container shield").into());
    }
    if !command.policy.paths.is_empty()
        || command.policy.format.is_some()
        || command.policy.filesystem_root.is_some()
    {
        return Err(usage(
            "--runtime and --app do not support --policy, --policy-format, or --policy-root",
        )
        .into());
    }
    if command.inherited_fds.len() > 1 {
        return Err(usage("--runtime and --app allow at most one --inherit descriptor").into());
    }
    if !runtime.is_absolute() || !app.is_absolute() {
        return Err(usage("--runtime and --app require absolute source paths").into());
    }
    if !command.cwd.is_absolute() || !Path::new(&command.tool).is_absolute() {
        return Err(usage("--cwd and PROGRAM must be absolute guest paths").into());
    }
    PrivateLaunch {
        runtime,
        app,
        cwd: &command.cwd,
        tool: &command.tool,
        args: &command.tool_args,
    }
    .execute(command.monitor_socket.as_ref(), command.inherited_fds.pop())
    .map(CommandOutcome::Exit)
}

fn check_policy(
    request: &PolicyRequest,
    sandbox: Option<host::NativeSandbox>,
) -> Result<CommandOutcome> {
    let tool = request.tool.as_deref();
    if let Some(sandbox) = sandbox {
        let policy = request.policy.resolve(&request.cwd, tool)?;
        sandbox.check(&policy)?;
    } else {
        request.policy.native_limits(&request.cwd, tool)?;
    }
    Ok(CommandOutcome::report(true, serde_json::json!({}))?)
}

fn resolve_policy(request: &PolicyRequest) -> Result<CommandOutcome> {
    #[derive(serde::Serialize)]
    struct ResolvedPolicy {
        policy: crate::policy::AccessPolicy,
    }
    let policy = request
        .policy
        .resolve(&request.cwd, request.tool.as_deref())?;
    CommandOutcome::report(true, ResolvedPolicy { policy }).map_err(|error| {
        Error::Usage {
            message: format!("resolve requires UTF-8 paths and globs for JSON output: {error}"),
        }
        .into()
    })
}

fn exit_with_error(error: &anyhow::Error, invocation: Option<&Invocation>) -> ! {
    let exit_code = if matches!(Error::find_in(error), Some(Error::Usage { .. })) {
        2
    } else {
        1
    };
    match invocation.map(|invocation| &invocation.command) {
        Some(Command::Run(_, command, _)) => {
            let monitor = Call::from(error);
            #[cfg(unix)]
            monitor.emit_with_fd(command.monitor_socket.as_ref());
            #[cfg(target_os = "windows")]
            monitor.emit_to(
                command
                    .monitor_pipe
                    .as_ref()
                    .map(|pipe| pipe as &dyn Monitor),
            );
            #[cfg(not(any(unix, target_os = "windows")))]
            {
                let _ = command;
                monitor.emit_to(None);
            }
        }
        Some(
            Command::Start(_)
            | Command::List
            | Command::Info(_)
            | Command::Wait(_)
            | Command::Stop(_),
        ) => {
            if let Err(write_error) = protocol::JobFailure::new(error).write_to(io::stdout().lock())
            {
                eprintln!("landstrip: write job error: {write_error}");
            }
        }
        Some(Command::Check(..) | Command::Resolve(_) | Command::Doctor(_)) => {
            if let Err(write_error) = protocol::write_failure(&mut io::stdout().lock(), error) {
                eprintln!("landstrip: write error reply: {write_error}");
            }
        }
        #[cfg(target_os = "windows")]
        Some(Command::Windows(_)) => {
            if let Err(write_error) = protocol::write_failure(&mut io::stdout().lock(), error) {
                eprintln!("landstrip: write error reply: {write_error}");
            }
        }
        _ => eprintln!("landstrip: {error:#}"),
    }
    process::exit(exit_code)
}
