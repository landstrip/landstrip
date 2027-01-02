// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(unix)]
mod unix;

#[cfg(unix)]
use self::unix::TrapCollector;
use super::probe::Probe;
use anyhow::{Context, Result};
#[cfg(not(unix))]
use anyhow::{Error, ensure};
#[cfg(windows)]
use landstrip_sandbox::shield::Shield;
use landstrip_sandbox::shield::ShieldOrder;
use serde::Deserialize;
use serde_json::Value;
#[cfg(not(unix))]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(not(unix))]
use std::thread::{self, JoinHandle};
use std::time::Duration;
#[cfg(not(unix))]
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, strum::VariantArray)]
pub enum PolicyDelivery {
    #[default]
    JsonSingle,
    YamlSingle,
    MergedJson,
    StdinJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResponderMode {
    #[default]
    None,
    ObserveFd,
    ObserveSocket,
    GrantAllow,
    GrantDeny,
}

#[derive(Debug, Clone)]
pub struct SandboxContext {
    pub exe: PathBuf,
    pub shields: ShieldOrder,
}

/// Selects the same shields for a nested run.
pub trait ShieldArgs {
    fn cli_args(self) -> impl Iterator<Item = &'static str>;
}

impl ShieldArgs for ShieldOrder {
    fn cli_args(self) -> impl Iterator<Item = &'static str> {
        self.layers()
            .iter()
            .flat_map(|shield| ["--shield", shield.as_ref()])
    }
}

impl SandboxContext {
    pub(super) fn scratch(prefix: &str) -> Result<tempfile::TempDir> {
        let parent = std::env::temp_dir().canonicalize()?;
        Ok(tempfile::TempDir::with_prefix_in(prefix, parent)?)
    }

    #[cfg(unix)]
    pub(super) fn socket_scratch() -> Result<tempfile::TempDir> {
        // Unix socket paths have a fixed byte limit, independent of TMPDIR.
        let parent = Path::new("/tmp").canonicalize()?;
        Ok(tempfile::TempDir::with_prefix_in("ls-sock-", parent)?)
    }
}

#[derive(Debug, Deserialize)]
pub struct MonitorPath {
    value: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct FailureParameters {
    violation: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "method", content = "parameters")]
pub enum MonitorRecord {
    #[serde(rename = "io.github.landstrip.Monitor.AskFilesystem")]
    AskFilesystem {
        #[cfg(unix)]
        id: String,
        path: MonitorPath,
    },
    #[serde(rename = "io.github.landstrip.Monitor.AskNetwork")]
    AskNetwork {
        #[cfg(unix)]
        id: String,
    },
    #[serde(rename = "io.github.landstrip.Monitor.ReportFilesystem")]
    ReportFilesystem {
        #[cfg(target_os = "linux")]
        path: MonitorPath,
    },
    #[serde(rename = "io.github.landstrip.Monitor.ReportNetwork")]
    ReportNetwork {},
    #[serde(rename = "io.github.landstrip.Monitor.Fail")]
    Fail {
        error: String,
        parameters: FailureParameters,
    },
}

impl MonitorRecord {
    #[cfg(unix)]
    fn query_id(&self) -> Option<&str> {
        match self {
            Self::AskFilesystem { id, .. } | Self::AskNetwork { id } => Some(id),
            _ => None,
        }
    }

    pub fn queries(&self, target: &Path) -> bool {
        matches!(self, Self::AskFilesystem { path, .. } if path.value == target)
    }

    #[cfg(target_os = "linux")]
    pub fn reports(&self, target: &Path) -> bool {
        matches!(self, Self::ReportFilesystem { path } if path.value == target)
    }
}

#[derive(Debug)]
pub struct RunResult {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub traps: Vec<MonitorRecord>,
}

impl RunResult {
    #[cfg(unix)]
    pub fn stdout_str(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.stdout)
    }

    pub fn has_failure(&self, name: &str, violation: Option<&str>) -> bool {
        let matches = |record: &MonitorRecord| {
            matches!(record, MonitorRecord::Fail { error, parameters }
                if error == name && parameters.violation.as_deref() == violation)
        };
        self.traps.iter().any(matches)
            || self
                .stderr
                .split_terminator('\0')
                .filter_map(|frame| serde_json::from_str(frame).ok())
                .any(|record| matches(&record))
    }

    #[cfg(target_os = "linux")]
    pub fn has_query(&self) -> bool {
        self.traps.iter().any(|record| record.query_id().is_some())
    }

    #[cfg(unix)]
    pub fn has_network_event(&self) -> bool {
        self.traps.iter().any(|record| {
            matches!(
                record,
                MonitorRecord::AskNetwork { .. } | MonitorRecord::ReportNetwork {}
            )
        })
    }
}

pub struct RunSpec<'a> {
    pub workdir: &'a Path,
    pub cwd: Option<&'a Path>,
    pub policies: &'a [Value],
    pub delivery: PolicyDelivery,
    pub responder: ResponderMode,
    pub inherited_fds: &'a [i32],
    pub env_overrides: &'a [(&'a str, &'a str)],
    pub tool: &'a Path,
    pub args: Vec<String>,
    pub timeout: Duration,
}

impl<'a> RunSpec<'a> {
    pub fn worker(
        workdir: &'a Path,
        policies: &'a [Value],
        probe: &Probe,
        ctx: &'a SandboxContext,
    ) -> Result<Self> {
        Ok(Self {
            workdir,
            cwd: None,
            policies,
            delivery: PolicyDelivery::JsonSingle,
            responder: ResponderMode::None,
            inherited_fds: &[],
            env_overrides: &[],
            tool: &ctx.exe,
            args: probe.argv().context("encode probe")?,
            timeout: Duration::from_secs(15),
        })
    }
}

impl SandboxContext {
    #[cfg(target_os = "linux")]
    pub(super) fn run_host_probe(&self, probe: &Probe) -> Result<RunResult> {
        let args = probe.argv().context("encode probe")?;
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        self.run_subcommand(&args, None, &[])
    }

    pub fn run_subcommand(
        &self,
        subcmd: &[&str],
        cwd: Option<&Path>,
        env_overrides: &[(&str, &str)],
    ) -> Result<RunResult> {
        let mut cmd = Command::new(&self.exe);
        if let [name @ ("run" | "check" | "doctor"), args @ ..] = subcmd {
            cmd.arg(name).args(self.shields.cli_args()).args(args);
        } else {
            cmd.args(subcmd);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.envs(env_overrides.iter().copied());
        Self::collect_child(cmd, None, None, Duration::from_secs(15))
    }

    pub fn execute(&self, spec: &RunSpec<'_>) -> Result<RunResult> {
        let scratch = match spec.responder {
            #[cfg(unix)]
            ResponderMode::ObserveSocket => Self::socket_scratch()?,
            _ => tempfile::TempDir::with_prefix_in("i-", spec.workdir)?,
        };
        let stage = scratch.path();
        let mut cmd = Command::new(&self.exe);
        cmd.arg("run")
            .args(self.shields.cli_args())
            .envs(spec.env_overrides.iter().copied());
        if let Some(cwd) = spec.cwd {
            let launch = serde_json::json!({"execution": {"cwd": cwd}});
            cmd.arg("--launch").arg(format!("json:{launch}"));
        }
        for fd in spec.inherited_fds {
            cmd.arg("--inherit").arg(fd.to_string());
        }
        #[cfg(windows)]
        if self.shields.layers() == [Shield::RestrictedUser] {
            let path = stage.join("restricted-user.json");
            std::fs::write(&path, br#"{"windows":{"allowAdditiveGrants":true}}"#)
                .context("write restricted-user test policy")?;
            cmd.arg("-p").arg(path);
        }
        let stdin_payload =
            Self::configure_policies(&mut cmd, stage, spec.policies, spec.delivery)?;
        #[cfg(unix)]
        let trap = TrapCollector::configure(&mut cmd, stage, spec.responder)?;
        #[cfg(not(unix))]
        let trap = None;
        cmd.arg("--").arg(spec.tool).args(&spec.args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let result = Self::collect_child(cmd, stdin_payload, trap, spec.timeout)?;
        scratch.close()?;
        Ok(result)
    }

    fn configure_policies(
        cmd: &mut Command,
        stage: &Path,
        policies: &[Value],
        delivery: PolicyDelivery,
    ) -> Result<Option<Vec<u8>>> {
        let empty = serde_json::json!({});
        let first = policies.first().unwrap_or(&empty);
        match delivery {
            PolicyDelivery::JsonSingle | PolicyDelivery::MergedJson => {
                let documents = if delivery == PolicyDelivery::MergedJson && !policies.is_empty() {
                    policies
                } else {
                    std::slice::from_ref(first)
                };
                for (idx, document) in documents.iter().enumerate() {
                    let file = stage.join(format!("policy-{idx}.json"));
                    std::fs::write(&file, serde_json::to_vec(document)?)?;
                    cmd.arg("-p").arg(file);
                }
            }
            PolicyDelivery::YamlSingle => {
                let file = stage.join("policy.yaml");
                std::fs::write(&file, serde_norway::to_string(first)?)?;
                cmd.args(["--policy-format", "yaml", "-p"]).arg(file);
            }
            PolicyDelivery::StdinJson => {
                cmd.args(["--policy-format", "json", "-p", "-"]);
                return Ok(Some(serde_json::to_vec(first)?));
            }
        }
        Ok(None)
    }

    #[cfg(not(unix))]
    fn collect_child(
        mut cmd: Command,
        stdin_payload: Option<Vec<u8>>,
        trap_collector: Option<TrapCollector>,
        timeout: Duration,
    ) -> Result<RunResult> {
        let mut child = cmd.spawn().context("spawn landstrip")?;
        drop(cmd);
        let output = (|| -> Result<_> {
            let stdout = Self::drain_pipe(child.stdout.take().context("child stdout")?)?;
            let stderr = Self::drain_pipe(child.stderr.take().context("child stderr")?)?;
            let deadline = Instant::now() + timeout;
            let stdin = if let Some(payload) = stdin_payload {
                let mut pipe = child.stdin.take().context("child stdin")?;
                Some(thread::Builder::new().spawn(move || pipe.write_all(&payload))?)
            } else {
                None
            };
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok((status, stdin, stdout, stderr));
                }
                ensure!(
                    Instant::now() < deadline,
                    "landstrip timed out after {timeout:?}"
                );
                thread::sleep(Duration::from_millis(10));
            }
        })();
        if output.is_err() {
            let _ = child.kill();
            child.wait().context("reap landstrip")?;
        }
        let (status, stdin, stdout, stderr) = output?;
        if let Some(writer) = stdin {
            Self::join_io(writer, "stdin writer failed")?;
        }
        let stdout = Self::join_io(stdout, "stdout reader failed")?;
        let stderr = Self::join_io(stderr, "stderr reader failed")?;
        let traps = match trap_collector {
            Some(handle) => Self::join_io(handle, "monitor reader failed")?,
            None => Vec::new(),
        };
        Ok(RunResult {
            status,
            stdout,
            stderr: String::from_utf8(stderr)
                .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()),
            traps,
        })
    }

    #[cfg(not(unix))]
    fn join_io<T>(
        handle: JoinHandle<Result<T, impl Into<Error>>>,
        failure: &'static str,
    ) -> Result<T> {
        handle
            .join()
            .map_err(|_| Error::msg(failure))?
            .map_err(Into::into)
    }

    #[cfg(not(unix))]
    fn drain_pipe(
        mut pipe: impl Read + Send + 'static,
    ) -> std::io::Result<JoinHandle<std::io::Result<Vec<u8>>>> {
        thread::Builder::new().spawn(move || {
            let mut buf = Vec::new();
            pipe.read_to_end(&mut buf)?;
            Ok(buf)
        })
    }
}

#[cfg(not(unix))]
type TrapCollector = JoinHandle<Result<Vec<MonitorRecord>>>;
