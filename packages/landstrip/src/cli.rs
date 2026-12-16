// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod args;
#[cfg(target_os = "windows")]
mod monitor_pipe;

use self::args::{Command, Invocation, ParseOutcome, PolicyRequest, RunCommand};
use crate::error::Error;
use crate::platform;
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
    #[cfg(linux_supported)]
    let backend = invocation.backend;
    #[cfg(linux_supported)]
    let sandbox = backend.sandbox();
    #[cfg(not(linux_supported))]
    let sandbox: &dyn platform::Sandbox = &platform::NativeSandbox;
    match &mut invocation.command {
        Command::Run(command) => {
            #[cfg(linux_supported)]
            if command.runtime.is_some() || command.app.is_some() {
                return run_private(command, backend);
            }
            run(command, sandbox)
        }
        Command::Check(request) => check_policy(request, sandbox),
        Command::Resolve(request) => resolve_policy(request),
        Command::Doctor => {
            let report = sandbox.doctor()?;
            Ok(CommandOutcome::report(report.ok, report)?)
        }
        #[cfg(any(linux_supported, target_os = "macos", windows))]
        Command::Serve(endpoint) => {
            protocol::service::serve(endpoint, sandbox).map(|()| CommandOutcome::Exit(0))
        }
        #[cfg(all(feature = "selftest", linux_supported))]
        Command::Selftest(args) => Ok(args.run(backend)?),
        #[cfg(all(feature = "selftest", not(linux_supported)))]
        Command::Selftest(args) => Ok(args.run()?),
        #[cfg(feature = "selftest")]
        Command::SelftestWorker(args) => Ok(args.run()),
        #[cfg(target_os = "windows")]
        Command::Windows(command) => {
            let report = platform::manage_windows(command)?;
            Ok(CommandOutcome::report(report.healthy, report)?)
        }
        #[cfg(target_os = "windows")]
        Command::Worker { request } => platform::run_worker(request).map(CommandOutcome::Exit),
    }
}

fn run(command: &mut RunCommand, sandbox: &dyn platform::Sandbox) -> Result<CommandOutcome> {
    let policy = command
        .policy
        .resolve(&command.cwd, Some(command.tool.as_os_str()))?;
    sandbox.validate(&policy)?;
    sandbox
        .execute(
            &policy,
            &command.cwd,
            &command.tool,
            &command.tool_args,
            #[cfg(unix)]
            command.monitor_socket.as_mut(),
            #[cfg(unix)]
            &command
                .inherited_fds
                .iter()
                .map(std::os::fd::AsRawFd::as_raw_fd)
                .collect::<Vec<_>>(),
        )
        .map(CommandOutcome::Exit)
}

#[cfg(linux_supported)]
fn run_private(
    command: &mut RunCommand,
    backend: platform::LinuxBackend,
) -> Result<CommandOutcome> {
    use platform::linux::container::PrivateLaunch;
    use std::path::Path;

    let usage = |message: &str| Error::Usage {
        message: message.to_owned(),
    };
    let (Some(runtime), Some(app)) = (&command.runtime, &command.app) else {
        return Err(usage("--runtime and --app must be specified together").into());
    };
    if backend != platform::LinuxBackend::Container {
        return Err(usage("--runtime and --app require the container backend").into());
    }
    if !command.policy.paths.is_empty() || command.policy.format.is_some() {
        return Err(usage("--runtime and --app do not support --policy or --policy-format").into());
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
    sandbox: &dyn platform::Sandbox,
) -> Result<CommandOutcome> {
    let policy = request
        .policy
        .resolve(&request.cwd, request.tool.as_deref())?;
    sandbox.check(&policy)?;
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
        Some(Command::Run(command)) => {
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
        Some(Command::Check(_) | Command::Resolve(_) | Command::Doctor) => {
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
