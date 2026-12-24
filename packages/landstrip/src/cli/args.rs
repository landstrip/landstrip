// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "windows")]
use super::monitor_pipe::MonitorPipe;
use crate::error::Error;
use crate::host::{NativeSandbox, Shield, ShieldOrder};
#[cfg(target_os = "windows")]
use crate::host::{RESTRICTED_USER_RUNNER, WindowsCommand};
use crate::jobs::{Launch, Options};
use crate::policy::AccessPolicy;
use crate::policy::resources::ResourceLimits;
use crate::policy::settings::{PolicyFormat, Settings, Source};
use crate::protocol::policy::{Input, Tool};
#[cfg(unix)]
use crate::protocol::socket::Socket;
use crate::protocol::{Endpoint, diagnostics::Probe, jobs::Request};
#[cfg(feature = "selftest")]
use crate::selftest::{SelftestArgs, WorkerArgs};
use argh::{EarlyExit, FromArgs};
use std::borrow::Cow;
use std::env;
use std::ffi::{OsStr, OsString};
#[cfg(target_os = "windows")]
use std::num::NonZeroU16;
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::str::FromStr;

const PROGRAM_NAME: &str = "landstrip";

#[derive(Debug)]
pub(super) struct Invocation {
    pub(super) debug: bool,
    pub(super) command: Command,
}

#[derive(Debug)]
pub(super) enum ParseOutcome {
    Invocation(Invocation),
    Display(String),
}

#[derive(Debug)]
pub(super) enum Command {
    Run(Option<NativeSandbox>, Box<RunCommand>, Options),
    Job(Option<Box<Endpoint>>, Request),
    Check(Option<Box<Endpoint>>, ShieldOrder, PolicyRequest),
    Resolve(Option<Box<Endpoint>>, PolicyRequest),
    Doctor(Option<Box<Endpoint>>, Probe),
    ProbeWorker(Probe),
    #[cfg(any(linux_supported, target_os = "macos", windows))]
    Serve(Option<Box<Endpoint>>),
    #[cfg(feature = "selftest")]
    Selftest(NativeSandbox, SelftestArgs),
    #[cfg(feature = "selftest")]
    SelftestWorker(WorkerArgs),
    #[cfg(target_os = "windows")]
    Windows(WindowsCommand),
    #[cfg(windows)]
    WindowsStatus(Option<Box<Endpoint>>),
    #[cfg(target_os = "windows")]
    Worker {
        request: PathBuf,
    },
}

#[cfg(linux_supported)]
#[derive(Debug)]
pub(super) enum RunRoots {
    Host,
    Private { runtime: PathBuf, app: PathBuf },
    // Report the usage error through the monitor after it connects.
    Incomplete,
}

#[derive(Debug)]
pub(super) struct RunCommand {
    pub(super) policy: PolicyInput,
    pub(super) cwd: PathBuf,
    #[cfg(linux_supported)]
    pub(super) roots: RunRoots,
    #[cfg(unix)]
    pub(super) monitor_socket: Option<Socket>,
    #[cfg(target_os = "windows")]
    pub(super) monitor_pipe: Option<MonitorPipe>,
    #[cfg(unix)]
    pub(super) inherited_fds: Vec<OwnedFd>,
    #[cfg(linux_supported)]
    pub(super) env_fd: Option<OwnedFd>,
    pub(super) tool: OsString,
    pub(super) tool_args: Vec<OsString>,
}

#[derive(Debug)]
pub(super) struct PolicyRequest {
    policy: PolicyInput,
    cwd: PathBuf,
    tool: Option<OsString>,
}

#[derive(Debug)]
pub(super) struct PolicyInput {
    pub(super) paths: Vec<PathBuf>,
    pub(super) format: Option<PolicyFormat>,
    pub(super) filesystem_root: Option<PathBuf>,
}

/// Supervise commands with resource limits and optional sandboxing.
#[derive(FromArgs)]
#[argh(
    usage = "[options] <command> [<args>]",
    help_triggers("-h", "--help", "help")
)]
struct Cli {
    /// enable debug logs
    #[argh(switch)]
    debug: bool,

    /// print version
    #[argh(switch, short = 'V')]
    version: bool,

    #[argh(subcommand)]
    command: Option<CliCommand>,
}

#[derive(FromArgs)]
#[argh(subcommand)]
enum CliCommand {
    Run(RunArgs),
    Start(StartArgs),
    List(ListArgs),
    Get(GetArgs),
    Wait(WaitArgs),
    Stop(StopArgs),
    Check(CheckArgs),
    Resolve(ResolveArgs),
    Doctor(DoctorArgs),
    #[cfg(any(linux_supported, target_os = "macos", windows))]
    Serve(ServeArgs),
    #[cfg(feature = "selftest")]
    Selftest(SelftestArgs),
    #[cfg(target_os = "windows")]
    Windows(WindowsArgs),
}

#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "start",
    description = "start a background job and return its id"
)]
struct StartArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    #[argh(
        option,
        short = 's',
        description = "shield in activation order (repeatable)"
    )]
    shield: Vec<String>,
    #[argh(option, short = 'p', description = "JSON policy file")]
    policy: Option<String>,
    #[argh(option, description = "working directory")]
    cwd: Option<String>,
    #[argh(option, description = "new file for stdout and stderr")]
    output: Option<String>,
    #[argh(
        option,
        description = "stop when this process exits (default: detached)"
    )]
    owner_pid: Option<u32>,
    #[argh(option, description = "wall-clock timeout in milliseconds")]
    timeout_ms: Option<u64>,
    #[argh(option, description = "termination grace period in milliseconds")]
    grace_ms: Option<u64>,
    #[argh(positional, greedy)]
    program: Vec<String>,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "list", description = "list running jobs")]
struct ListArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "get", description = "inspect a job")]
struct GetArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    #[argh(positional)]
    id: String,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "stop", description = "request job cancellation")]
struct StopArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    #[argh(positional)]
    id: String,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "wait", description = "wait for a job to finish")]
struct WaitArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    #[argh(
        option,
        description = "limit the wait in milliseconds (default: unlimited)"
    )]
    timeout_ms: Option<u64>,
    #[argh(positional)]
    id: String,
}

/// Manage a command's process tree and apply configured resource limits.
#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "run",
    usage = "[--shield <shield>]... [options] [--] <program> [<args>...]",
    help_triggers("-h", "--help", "help")
)]
struct RunArgs {
    #[argh(option, description = "job id (32 lowercase hex digits)")]
    job_id: Option<String>,
    #[argh(option, description = "stop when this process exits (default: parent)")]
    owner_pid: Option<u32>,
    #[argh(switch, description = "continue after the owner exits")]
    detached: bool,
    #[argh(option, description = "wall-clock timeout in milliseconds")]
    timeout_ms: Option<u64>,
    #[argh(option, description = "termination grace period in milliseconds")]
    grace_ms: Option<u64>,
    #[argh(option, hidden_help, description = "background output file")]
    capture_path: Option<String>,
    /// enforce file and network rules (repeat in activation order)
    #[argh(
        option,
        short = 's',
        arg_name = "shield",
        from_str_fn(Shield::parse_layer)
    )]
    shield: Vec<Shield>,

    /// policy file (repeat to merge, - for stdin)
    #[argh(option, short = 'p', arg_name = "file", from_str_fn(parse_policy_path))]
    policy: Vec<String>,

    /// json (default for files) or yaml; required for stdin
    #[argh(option, arg_name = "format")]
    policy_format: Option<PolicyFormat>,

    /// base for relative filesystem rules (default: working directory)
    #[argh(option, arg_name = "dir")]
    policy_root: Option<String>,

    #[cfg(linux_supported)]
    /// read-only guest /usr
    #[argh(option, arg_name = "dir")]
    runtime: Option<String>,

    #[cfg(linux_supported)]
    /// read-only guest /app
    #[argh(option, arg_name = "dir")]
    app: Option<String>,

    /// working directory
    #[argh(option, arg_name = "dir")]
    cwd: Option<String>,

    #[cfg(unix)]
    /// monitor at `unix:/path` or `fd:N`
    #[argh(option, arg_name = "endpoint")]
    monitor: Option<String>,

    #[cfg(target_os = "windows")]
    /// monitor at `pipe:NAME`
    #[argh(option, arg_name = "endpoint", from_str_fn(parse_pipe_endpoint))]
    monitor: Option<String>,

    #[cfg(unix)]
    /// grant access to one descriptor (repeat per descriptor)
    #[argh(option, arg_name = "fd", from_str_fn(parse_fd))]
    inherit: Vec<RawFd>,

    #[cfg(linux_supported)]
    /// replace the program environment from a JSON descriptor
    #[argh(option, arg_name = "fd", from_str_fn(parse_fd))]
    env_fd: Option<RawFd>,

    #[argh(positional, greedy)]
    program: Vec<String>,
}

/// Validate resource limits and the selected shields' policy rules.
#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "check",
    usage = "[--endpoint <endpoint>] [--shield <shield>]... [options]",
    help_triggers("-h", "--help", "help")
)]
struct CheckArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    /// select a shield (repeat in activation order)
    #[argh(
        option,
        short = 's',
        arg_name = "shield",
        from_str_fn(Shield::parse_layer)
    )]
    shield: Vec<Shield>,

    /// policy file (repeat to merge, - for stdin)
    #[argh(option, short = 'p', arg_name = "file", from_str_fn(parse_policy_path))]
    policy: Vec<String>,

    /// json (default for files) or yaml; required for stdin
    #[argh(option, arg_name = "format")]
    policy_format: Option<PolicyFormat>,

    /// base for relative filesystem rules (default: working directory)
    #[argh(option, arg_name = "dir")]
    policy_root: Option<String>,

    /// working directory
    #[argh(option, arg_name = "dir")]
    cwd: Option<String>,

    /// include the executable's policy
    #[argh(option, arg_name = "program")]
    tool: Option<String>,
}

/// Print the resolved policy as JSON.
#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "resolve",
    usage = "[--endpoint <endpoint>] [options]",
    help_triggers("-h", "--help", "help")
)]
struct ResolveArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    /// policy file (repeat to merge, - for stdin)
    #[argh(option, short = 'p', arg_name = "file", from_str_fn(parse_policy_path))]
    policy: Vec<String>,

    /// json (default for files) or yaml; required for stdin
    #[argh(option, arg_name = "format")]
    policy_format: Option<PolicyFormat>,

    /// base for relative filesystem rules (default: working directory)
    #[argh(option, arg_name = "dir")]
    policy_root: Option<String>,

    /// working directory
    #[argh(option, arg_name = "dir")]
    cwd: Option<String>,

    /// include the executable's policy
    #[argh(option, arg_name = "program")]
    tool: Option<String>,
}

/// Report native supervision or shield capabilities.
#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "doctor",
    usage = "[--endpoint <endpoint>] [--shield <shield>]...",
    help_triggers("-h", "--help", "help")
)]
struct DoctorArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
    /// select a shield (repeat in activation order)
    #[argh(
        option,
        short = 's',
        arg_name = "shield",
        from_str_fn(Shield::parse_layer)
    )]
    shield: Vec<Shield>,
}

#[cfg(any(linux_supported, target_os = "macos", windows))]
/// Serve local Varlink requests in the foreground.
#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "serve",
    usage = "--stdio | --listen <endpoint>",
    help_triggers("-h", "--help", "help")
)]
struct ServeArgs {
    #[argh(
        switch,
        description = "read requests on stdin and write replies on stdout"
    )]
    stdio: bool,
    #[argh(
        option,
        arg_name = "endpoint",
        description = "listen on a local socket or named pipe"
    )]
    listen: Option<String>,
}

#[cfg(target_os = "windows")]
/// Manage Windows isolation.
#[derive(FromArgs)]
#[argh(subcommand, name = "windows", help_triggers("-h", "--help", "help"))]
struct WindowsArgs {
    #[argh(subcommand)]
    command: WindowsAction,
}

#[cfg(target_os = "windows")]
#[derive(FromArgs)]
#[argh(subcommand)]
enum WindowsAction {
    Install(WindowsInstallArgs),
    PrepareAppContainer(PrepareAppContainerArgs),
    Status(StatusArgs),
    Uninstall(UninstallArgs),
}

#[cfg(target_os = "windows")]
/// Prepare `AppContainer` access.
#[derive(FromArgs)]
#[argh(
    subcommand,
    name = "prepare-appcontainer",
    help_triggers("-h", "--help", "help")
)]
struct PrepareAppContainerArgs {}

#[cfg(target_os = "windows")]
/// Report isolation status.
#[derive(FromArgs)]
#[argh(subcommand, name = "status", help_triggers("-h", "--help", "help"))]
struct StatusArgs {
    #[argh(option, description = "connect to a running Varlink service")]
    endpoint: Option<String>,
}

#[cfg(target_os = "windows")]
/// Restore `AppContainer` isolation.
#[derive(FromArgs)]
#[argh(subcommand, name = "uninstall", help_triggers("-h", "--help", "help"))]
struct UninstallArgs {}

#[cfg(target_os = "windows")]
/// Install restricted-user isolation.
#[derive(FromArgs)]
#[argh(subcommand, name = "install", help_triggers("-h", "--help", "help"))]
struct WindowsInstallArgs {
    /// restricted accounts (default: 8)
    #[argh(option, default = "8", from_str_fn(parse_restricted_count))]
    restricted_accounts: u16,

    /// unrestricted accounts (default: 2)
    #[argh(option, default = "2", from_str_fn(parse_unrestricted_count))]
    unrestricted_accounts: u16,

    /// proxy ports (default: 60080-60111)
    #[argh(
        option,
        default = "ProxyPortRange { low: 60080, high: 60111 }",
        arg_name = "low-high"
    )]
    proxy_port_range: ProxyPortRange,

    /// requesting user
    #[argh(option, hidden_help)]
    requesting_sid: Option<String>,
}

#[cfg(target_os = "windows")]
#[derive(Clone, Copy, Debug)]
struct ProxyPortRange {
    low: u16,
    high: u16,
}

#[cfg(target_os = "windows")]
impl FromStr for ProxyPortRange {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (low, high) = value
            .split_once('-')
            .ok_or_else(|| "proxy port range must have the form LOW-HIGH".to_owned())?;
        let low = parse_port(low)?;
        let high = parse_port(high)?;
        if low > high {
            return Err("proxy port range must be ordered".to_owned());
        }
        if high - low > 64 {
            return Err("proxy port range may contain at most 65 ports".to_owned());
        }
        Ok(Self { low, high })
    }
}

impl ParseOutcome {
    pub(super) fn parse() -> Result<Self, Error> {
        let args: Vec<_> = env::args_os().skip(1).collect();
        #[cfg(target_os = "windows")]
        if is_restricted_user_runner()? {
            return Invocation::try_from_worker_args(&args).map(Self::Invocation);
        }
        let mut input = Argv(args.iter().map(OsString::as_os_str).collect());
        let strings = input.strings()?;
        let args: Vec<_> = strings.iter().map(AsRef::as_ref).collect();
        if let [Probe::WORKER, request] = args.as_slice() {
            let probe = serde_json::from_str(request).map_err(|error| Error::Usage {
                message: format!("invalid probe request: {error}"),
            })?;
            return Ok(Self::Invocation(Invocation {
                debug: false,
                command: Command::ProbeWorker(probe),
            }));
        }
        #[cfg(feature = "selftest")]
        if let [WorkerArgs::SUBCOMMAND, rest @ ..] = args.as_slice() {
            let worker = WorkerArgs::from_args(&[PROGRAM_NAME, WorkerArgs::SUBCOMMAND], rest)
                .map_err(|exit| Error::Usage {
                    message: exit.output,
                })?;
            return Ok(Self::Invocation(Invocation {
                debug: false,
                command: Command::SelftestWorker(worker),
            }));
        }
        let cli = match Cli::from_args(&[PROGRAM_NAME], &args) {
            Ok(cli) => cli,
            Err(EarlyExit {
                output,
                status: Ok(()),
            }) => return Ok(Self::Display(output)),
            Err(exit) => {
                return Err(Error::Usage {
                    message: exit.output.trim_end().replace('\0', "non-UTF-8 argument #"),
                });
            }
        };
        if cli.version {
            return Ok(Self::Display(format!(
                "{PROGRAM_NAME} {}",
                env!("CARGO_PKG_VERSION")
            )));
        }
        let command = cli.command.ok_or_else(|| Error::Usage {
            message: "expected a command; see landstrip --help".to_owned(),
        })?;
        Ok(Self::Invocation(Invocation {
            debug: cli.debug,
            command: command.into_command(&input)?,
        }))
    }
}

/// argh expects UTF-8. A NUL cannot occur in argv, so use it to identify
/// non-UTF-8 values and recover the original OS strings for paths and tools.
struct Argv<'a>(Vec<&'a OsStr>);

impl<'a> Argv<'a> {
    // Normalize global --debug and attached option values only on the launcher
    // side. The program and its arguments must pass through unchanged.
    fn strings(&mut self) -> Result<Vec<Cow<'a, str>>, Error> {
        enum Position {
            Command,
            Run,
            Other,
        }
        let mut tokens = Vec::with_capacity(self.0.len());
        let token = |(index, arg): (usize, &mut &'a OsStr)| {
            arg.to_str()
                .map_or_else(|| Cow::Owned(format!("\0{index}")), Cow::Borrowed)
        };
        let mut args = self.0.iter_mut().enumerate();
        let mut position = Position::Command;
        while let Some((index, raw)) = args.next() {
            if let Some((key, value)) = Self::attached_value(raw) {
                *raw = value;
                tokens.push(Cow::Borrowed(key));
                tokens.push(token((index, raw)));
                continue;
            }
            let arg = token((index, raw));
            match arg.as_ref() {
                "--" => {
                    tokens.push(arg);
                    break;
                }
                "--debug" => tokens.insert(0, arg),
                "--help" | "-h" | "-V" | "--version" | "--detached" | "--stdio" => tokens.push(arg),
                flag if flag.starts_with('-') => {
                    tokens.push(arg);
                    if let Some(value) = args.next().map(token) {
                        if value.starts_with('-') && value != "-" {
                            return Err(Error::Usage {
                                message: format!("missing value before {value}"),
                            });
                        }
                        tokens.push(value);
                    }
                }
                _ => {
                    match position {
                        Position::Command if matches!(arg.as_ref(), "run" | "start") => {
                            position = Position::Run;
                        }
                        Position::Command if arg != "help" => position = Position::Other,
                        Position::Run => {
                            tokens.push(arg);
                            break;
                        }
                        _ => {}
                    }
                    tokens.push(arg);
                }
            }
        }
        tokens.extend(args.map(token));
        Ok(tokens)
    }

    fn attached_value(flag: &OsStr) -> Option<(&str, &OsStr)> {
        let bytes = flag.as_encoded_bytes();
        let short = ["-p", "-s"].into_iter().find_map(|key| {
            let value = bytes
                .strip_prefix(key.as_bytes())
                .filter(|v| !v.is_empty())?;
            Some((key, value.strip_prefix(b"=").unwrap_or(value)))
        });
        let (key, value) = if let Some(pair) = short {
            pair
        } else if bytes.starts_with(b"--") {
            let end = bytes.iter().position(|&b| b == b'=')?;
            let key = std::str::from_utf8(&bytes[..end]).ok()?;
            if matches!(key, "--" | "--version" | "--debug" | "--help") {
                return None;
            }
            (key, &bytes[end + 1..])
        } else {
            return None;
        };
        // SAFETY: value is a suffix of flag split immediately after ASCII 'p', 's', or '='.
        Some((key, unsafe { OsStr::from_encoded_bytes_unchecked(value) }))
    }

    fn native(&self, value: String) -> OsString {
        if let Some(index) = value
            .strip_prefix('\0')
            .and_then(|s| s.parse::<usize>().ok())
        {
            return self.0[index].to_owned();
        }
        value.into()
    }

    fn policy(
        &self,
        paths: Vec<String>,
        format: Option<PolicyFormat>,
        root: Option<String>,
    ) -> Result<PolicyInput, Error> {
        let filesystem_root = root
            .map(|root| std::path::absolute(self.native(root)))
            .transpose()
            .map_err(|error| Error::Usage {
                message: format!("--policy-root: {error}"),
            })?;
        Ok(PolicyInput {
            paths: paths
                .into_iter()
                .map(|path| self.native(path).into())
                .collect(),
            format,
            filesystem_root,
        })
    }

    fn endpoint(&self, value: Option<String>) -> Result<Option<Box<Endpoint>>, Error> {
        value
            .map(|value| {
                let value = self.native(value);
                #[cfg(unix)]
                let endpoint = parse_listen_endpoint(&value);
                #[cfg(windows)]
                let endpoint = value
                    .to_str()
                    .ok_or_else(|| "invalid pipe name".to_owned())
                    .and_then(parse_pipe_endpoint);
                endpoint
                    .map(Into::into)
                    .map_err(|message| Error::Usage { message })
            })
            .transpose()
    }

    fn cwd(&self, value: Option<String>) -> Result<PathBuf, Error> {
        let cwd = value.map_or_else(|| OsString::from("."), |s| self.native(s));
        std::path::absolute(cwd).map_err(|error| Error::Usage {
            message: format!("--cwd: {error}"),
        })
    }
}

impl CliCommand {
    fn into_command(self, input: &Argv<'_>) -> Result<Command, Error> {
        let request = |paths, format, root, cwd, tool: Option<String>| -> Result<_, Error> {
            Ok(PolicyRequest {
                policy: input.policy(paths, format, root)?,
                cwd: input.cwd(cwd)?,
                tool: tool.map(|tool| input.native(tool)),
            })
        };
        Ok(match self {
            Self::Run(mut args) => {
                let options = Options {
                    id: args.job_id.take(),
                    owner_pid: args.owner_pid,
                    detached: args.detached,
                    timeout_ms: args.timeout_ms,
                    grace_ms: args.grace_ms,
                    output: args.capture_path.take(),
                };
                Command::Run(
                    NativeSandbox::from_optional_layers(&args.shield)?,
                    Box::new(args.into_command(input)?),
                    options,
                )
            }
            Self::Start(args) => {
                let mut words = args.program.into_iter();
                let program = words.next().ok_or_else(|| Error::Usage {
                    message: "start requires a program".to_owned(),
                })?;
                Command::Job(
                    input.endpoint(args.endpoint)?,
                    Request::Start(Launch {
                        program,
                        args: words.collect(),
                        cwd: args.cwd,
                        shields: args.shield,
                        policy: args.policy,
                        output: args.output,
                        owner_pid: args.owner_pid,
                        timeout_ms: args.timeout_ms,
                        grace_ms: args.grace_ms,
                    }),
                )
            }
            Self::List(args) => Command::Job(input.endpoint(args.endpoint)?, Request::List),
            Self::Get(args) => {
                Command::Job(input.endpoint(args.endpoint)?, Request::Get { id: args.id })
            }
            Self::Wait(args) => Command::Job(
                input.endpoint(args.endpoint)?,
                Request::Wait {
                    id: args.id,
                    timeout_ms: args.timeout_ms,
                },
            ),
            Self::Stop(args) => Command::Job(
                input.endpoint(args.endpoint)?,
                Request::Stop { id: args.id },
            ),
            Self::Check(args) => Command::Check(
                input.endpoint(args.endpoint)?,
                ShieldOrder(NativeSandbox::from_optional_layers(&args.shield)?.map(|s| s.shield)),
                request(
                    args.policy,
                    args.policy_format,
                    args.policy_root,
                    args.cwd,
                    args.tool,
                )?,
            ),
            Self::Resolve(args) => Command::Resolve(
                input.endpoint(args.endpoint)?,
                request(
                    args.policy,
                    args.policy_format,
                    args.policy_root,
                    args.cwd,
                    args.tool,
                )?,
            ),
            Self::Doctor(args) => {
                let sandbox = NativeSandbox::from_optional_layers(&args.shield)?;
                let shields = ShieldOrder(sandbox.map(|s| s.shield));
                Command::Doctor(input.endpoint(args.endpoint)?, Probe { shields })
            }
            #[cfg(any(linux_supported, target_os = "macos", windows))]
            Self::Serve(args) => {
                if args.stdio == args.listen.is_some() {
                    return Err(Error::Usage {
                        message: "serve requires exactly one of --stdio or --listen".to_owned(),
                    });
                }
                Command::Serve(input.endpoint(args.listen)?)
            }
            #[cfg(feature = "selftest")]
            Self::Selftest(args) => Command::Selftest(args.validate()?, args),
            #[cfg(target_os = "windows")]
            Self::Windows(args) => args.command.into_command(input)?,
        })
    }
}

#[cfg(windows)]
impl WindowsAction {
    fn into_command(self, input: &Argv<'_>) -> Result<Command, Error> {
        let command = match self {
            Self::Status(args) => {
                return Ok(Command::WindowsStatus(input.endpoint(args.endpoint)?));
            }
            Self::Install(args) => WindowsCommand::Install {
                restricted_accounts: args.restricted_accounts,
                unrestricted_accounts: args.unrestricted_accounts,
                proxy_port_low: args.proxy_port_range.low,
                proxy_port_high: args.proxy_port_range.high,
                requesting_sid: args.requesting_sid,
            },
            Self::PrepareAppContainer(_) => WindowsCommand::PrepareAppContainer,
            Self::Uninstall(_) => WindowsCommand::Uninstall,
        };
        Ok(Command::Windows(command))
    }
}

impl RunArgs {
    fn into_command(self, input: &Argv<'_>) -> Result<RunCommand, Error> {
        let mut program = self.program.into_iter().map(|arg| input.native(arg));
        let tool = program.next().ok_or_else(|| Error::Usage {
            message: "run requires a program".to_owned(),
        })?;
        #[cfg(linux_supported)]
        let roots = match (self.runtime, self.app) {
            (None, None) => RunRoots::Host,
            (Some(runtime), Some(app)) => RunRoots::Private {
                runtime: input.native(runtime).into(),
                app: input.native(app).into(),
            },
            _ => RunRoots::Incomplete,
        };
        #[cfg(linux_supported)]
        let cwd = match roots {
            RunRoots::Host => input.cwd(self.cwd)?,
            RunRoots::Private { .. } | RunRoots::Incomplete => self
                .cwd
                .map_or_else(|| PathBuf::from("/app"), |s| input.native(s).into()),
        };
        #[cfg(not(linux_supported))]
        let cwd = input.cwd(self.cwd)?;
        #[cfg(unix)]
        let monitor = self
            .monitor
            .map(|s| parse_monitor_socket(&input.native(s)))
            .transpose()
            .map_err(|message| Error::Usage { message })?;
        #[cfg(linux_supported)]
        let env_fd = self
            .env_fd
            .map(|fd| {
                take_env_fd(
                    fd,
                    &self.shield,
                    &roots,
                    &tool,
                    &self.inherit,
                    monitor.as_ref(),
                )
            })
            .transpose()?;
        #[cfg(unix)]
        let inherited_fds = Self::take_inherited_fds(self.inherit, monitor.as_ref())?;
        #[cfg(unix)]
        let monitor_socket = monitor.map(SocketTarget::connect).transpose()?;
        #[cfg(target_os = "windows")]
        let monitor_pipe = self
            .monitor
            .map(|name| {
                MonitorPipe::connect(&name).map_err(|error| Error::Usage {
                    message: format!("monitor pipe {name}: {error}"),
                })
            })
            .transpose()?;
        Ok(RunCommand {
            policy: input.policy(self.policy, self.policy_format, self.policy_root)?,
            cwd,
            #[cfg(linux_supported)]
            roots,
            #[cfg(unix)]
            monitor_socket,
            #[cfg(target_os = "windows")]
            monitor_pipe,
            #[cfg(unix)]
            inherited_fds,
            #[cfg(linux_supported)]
            env_fd,
            tool,
            tool_args: program.collect(),
        })
    }

    #[cfg(unix)]
    fn take_inherited_fds(
        mut fds: Vec<RawFd>,
        monitor: Option<&SocketTarget>,
    ) -> Result<Vec<OwnedFd>, Error> {
        fds.sort_unstable();
        if fds.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::Usage {
                message: "--inherit must not contain duplicate descriptors".to_owned(),
            });
        }
        if let Some(SocketTarget::Fd(fd)) = monitor
            && fds.binary_search(fd).is_ok()
        {
            return Err(Error::Usage {
                message: "--inherit must not include --monitor".to_owned(),
            });
        }
        Ok(fds
            .into_iter()
            .map(|fd| {
                // SAFETY: parse_fd validated this inherited descriptor. The
                // CLI owns it; duplicate and monitor checks ensure unique ownership.
                unsafe { OwnedFd::from_raw_fd(fd) }
            })
            .collect())
    }
}

#[cfg(linux_supported)]
fn take_env_fd(
    fd: RawFd,
    shields: &[Shield],
    roots: &RunRoots,
    tool: &OsStr,
    inherited: &[RawFd],
    monitor: Option<&SocketTarget>,
) -> Result<OwnedFd, Error> {
    let usage = |message: &str| Error::Usage {
        message: message.to_owned(),
    };
    if !matches!((shields, roots), ([] | [Shield::Container], RunRoots::Host)) {
        return Err(usage(
            "--env-fd requires native execution or a single container shield with host roots",
        ));
    }
    if !Path::new(tool).is_absolute() {
        return Err(usage("--env-fd requires an absolute PROGRAM"));
    }
    if inherited.contains(&fd)
        || matches!(monitor, Some(SocketTarget::Fd(monitor_fd)) if *monitor_fd == fd)
    {
        return Err(usage(
            "--env-fd must be distinct from --inherit and --monitor",
        ));
    }
    // SAFETY: parse_fd validated the descriptor and no other option takes ownership of it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "windows")]
fn is_restricted_user_runner() -> Result<bool, Error> {
    let executable = env::current_exe().map_err(Error::sandbox_setup)?;
    Ok(executable
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(RESTRICTED_USER_RUNNER)))
}

#[cfg(target_os = "windows")]
impl Invocation {
    fn try_from_worker_args(args: &[OsString]) -> Result<Self, Error> {
        let [request] = args else {
            return Err(Error::Usage {
                message: "restricted-user runner requires one request path".to_owned(),
            });
        };
        Ok(Self {
            debug: false,
            command: Command::Worker {
                request: PathBuf::from(request),
            },
        })
    }
}

fn parse_policy_path(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("policy path cannot be empty".to_owned());
    }
    Ok(path.to_owned())
}

#[cfg(unix)]
#[derive(Debug)]
enum SocketTarget {
    Fd(RawFd),
    Path(PathBuf),
}

#[cfg(unix)]
fn parse_monitor_socket(value: &OsStr) -> Result<SocketTarget, String> {
    let value = value.as_bytes();
    if let Some(fd) = value.strip_prefix(b"fd:") {
        return std::str::from_utf8(fd)
            .map_err(|_| "fd must be an integer greater than or equal to 3".to_owned())
            .and_then(parse_fd)
            .map(SocketTarget::Fd);
    }
    parse_unix_endpoint(value)
        .map(SocketTarget::Path)
        .ok_or_else(|| "monitor endpoint must be unix:/absolute/path or fd:N".to_owned())
}

#[cfg(unix)]
fn parse_listen_endpoint(value: &OsStr) -> Result<PathBuf, String> {
    parse_unix_endpoint(value.as_bytes())
        .ok_or_else(|| "endpoint must be unix:/absolute/path".to_owned())
}

#[cfg(unix)]
fn parse_unix_endpoint(value: &[u8]) -> Option<PathBuf> {
    value
        .strip_prefix(b"unix:")
        .filter(|path| path.starts_with(b"/"))
        .map(|path| PathBuf::from(OsStr::from_bytes(path)))
}

#[cfg(target_os = "windows")]
fn parse_pipe_endpoint(value: &str) -> Result<String, String> {
    let name = value
        .strip_prefix("pipe:")
        .ok_or("endpoint must be pipe:NAME")?;
    if name.is_empty()
        || name.len() > 247
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    {
        return Err("pipe name must be a bare name with up to 247 ASCII letters, digits, hyphens, underscores, or dots".to_owned());
    }
    Ok(name.to_owned())
}

#[cfg(unix)]
impl SocketTarget {
    fn connect(self) -> Result<Socket, Error> {
        match self {
            Self::Fd(fd) => {
                // SAFETY: parse_fd established that the inherited descriptor is open,
                // and the monitor option transfers unique ownership to this process.
                let socket = Socket::from(unsafe { OwnedFd::from_raw_fd(fd) });
                if !socket.is_stream_socket() {
                    return Err(Error::Usage {
                        message: "--monitor requires a stream socket".to_owned(),
                    });
                }
                socket.check_connected().map_err(|error| Error::Usage {
                    message: format!("--monitor requires a connected stream socket: {error}"),
                })?;
                Ok(socket)
            }
            Self::Path(path) => Socket::connect(&path).map_err(|error| Error::Usage {
                message: format!("monitor socket {}: {error}", path.display()),
            }),
        }
    }
}

#[cfg(unix)]
fn parse_fd(value: &str) -> Result<RawFd, String> {
    let fd = value
        .parse::<RawFd>()
        .map_err(|_| "fd must be an integer greater than or equal to 3".to_owned())?;
    if fd < 3 {
        return Err("fd must be an integer greater than or equal to 3".to_owned());
    }

    // SAFETY: F_GETFD only inspects the scalar descriptor number.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(format!(
            "fd {fd} is not open: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(fd)
}

#[cfg(target_os = "windows")]
fn parse_restricted_count(value: &str) -> Result<u16, String> {
    parse_count(value, 1, "restricted accounts")
}

#[cfg(target_os = "windows")]
fn parse_unrestricted_count(value: &str) -> Result<u16, String> {
    parse_count(value, 0, "unrestricted accounts")
}
#[cfg(target_os = "windows")]
fn parse_count(value: &str, minimum: u16, name: &str) -> Result<u16, String> {
    let count = value
        .parse::<u16>()
        .map_err(|_| format!("{name} must be an integer between {minimum} and 64"))?;
    if !(minimum..=64).contains(&count) {
        return Err(format!("{name} must be between {minimum} and 64"));
    }
    Ok(count)
}

#[cfg(target_os = "windows")]
fn parse_port(value: &str) -> Result<u16, String> {
    let port = value
        .parse::<u16>()
        .map_err(|_| "proxy ports must be integers between 1 and 65535".to_owned())?;
    NonZeroU16::new(port)
        .map(NonZeroU16::get)
        .ok_or_else(|| "proxy ports must be between 1 and 65535".to_owned())
}

impl TryFrom<&PolicyInput> for PolicyFormat {
    type Error = Error;

    fn try_from(input: &PolicyInput) -> Result<Self, Self::Error> {
        let stdin_count = input
            .paths
            .iter()
            .filter(|path| path.as_os_str() == "-")
            .count();
        if stdin_count > 1 {
            return Err(Error::Usage {
                message: "standard input may be specified as a policy only once".to_owned(),
            });
        }
        if stdin_count == 1 && input.format.is_none() {
            return Err(Error::Usage {
                message: "--policy-format is required when --policy - is used".to_owned(),
            });
        }
        Ok(input.format.unwrap_or_default())
    }
}

impl PolicyRequest {
    pub(super) fn input(&self) -> Result<Input, Error> {
        let format = PolicyFormat::try_from(&self.policy)?;
        let sources = self
            .policy
            .paths
            .iter()
            .map(|path| {
                if path.as_os_str() == "-" {
                    return Source::stdin(format);
                }
                let path = std::path::absolute(path).map_err(Error::policy_io)?;
                Ok(Source::File { path, format })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Input {
            sources,
            cwd: self.cwd.clone(),
            policy_root: self.policy.filesystem_root.clone(),
            tool: self.tool.as_ref().map(|program| Tool {
                program: program.into(),
                format,
            }),
        })
    }
}

impl PolicyInput {
    pub(super) fn resolve(&self, cwd: &Path, tool: Option<&OsStr>) -> Result<AccessPolicy, Error> {
        self.load(cwd, tool)?
            .resolve(cwd, self.filesystem_root.as_deref())
    }

    pub(super) fn native_limits(
        &self,
        cwd: &Path,
        tool: Option<&OsStr>,
    ) -> Result<Option<ResourceLimits>, Error> {
        let settings = self.load(cwd, tool)?;
        if !cfg!(any(linux_supported, target_os = "macos", windows)) {
            return Err(Error::PlatformUnsupported);
        }
        Ok(settings.resource_limits())
    }

    fn load(&self, cwd: &Path, tool: Option<&OsStr>) -> Result<Settings, Error> {
        let format = PolicyFormat::try_from(self)?;
        tracing::debug!(cwd = %cwd.display(), "load policy");
        Settings::load(&self.paths, format, tool, cwd)
    }
}
