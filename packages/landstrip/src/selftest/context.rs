// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::machine::Require;
use super::probe::Probe;
use crate::host::Shield;
use hegel::DefaultGenerator;
use serde::Deserialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static INVOCATION_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, DefaultGenerator)]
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
    pub scratch_root: PathBuf,
    pub shield: Shield,
}

impl SandboxContext {
    pub(super) fn with_shield(shield: Shield) -> Self {
        let scratch_root = Self::scratch_root();
        let _ = std::fs::create_dir_all(&scratch_root);
        #[cfg(target_os = "linux")]
        let exe = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let exe = std::env::current_exe().unwrap_or_default();
        Self {
            exe,
            scratch_root,
            shield,
        }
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
    pub code: i32,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub traps: Vec<MonitorRecord>,
}

impl RunResult {
    pub fn success(&self) -> bool {
        self.code == 0 && self.signal.is_none()
    }

    #[cfg(unix)]
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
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
    pub rename_on_query: Option<(PathBuf, PathBuf)>,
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
    ) -> Self {
        Self {
            workdir,
            cwd: None,
            policies,
            delivery: PolicyDelivery::JsonSingle,
            responder: ResponderMode::None,
            rename_on_query: None,
            inherited_fds: &[],
            env_overrides: &[],
            tool: &ctx.exe,
            args: probe.argv().require("encode probe"),
            timeout: Duration::from_secs(15),
        }
    }
}

impl SandboxContext {
    pub fn scratch_root() -> PathBuf {
        std::env::temp_dir().join(format!("ls-{}", std::process::id()))
    }

    pub fn next_id() -> u64 {
        INVOCATION_SEQ.fetch_add(1, Ordering::Relaxed)
    }

    pub fn run_subcommand(
        &self,
        subcmd: &[&str],
        cwd: Option<&Path>,
        env_overrides: &[(&str, &str)],
    ) -> RunResult {
        let mut cmd = Command::new(&self.exe);
        if let [name @ ("run" | "check" | "doctor"), args @ ..] = subcmd {
            cmd.arg(name).args(self.shield.cli_args()).args(args);
        } else {
            cmd.args(subcmd);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        for &(key, val) in env_overrides {
            cmd.env(key, val);
        }
        Self::collect_child(cmd, None, None, Duration::from_secs(15))
    }

    pub fn execute(&self, spec: &RunSpec<'_>) -> RunResult {
        let seq = Self::next_id();
        let stage = spec.workdir.join(format!(".invoke-{seq}"));
        let _ = std::fs::create_dir_all(&stage);
        let mut cmd = Command::new(&self.exe);
        cmd.arg("run").args(self.shield.cli_args());
        for &(key, val) in spec.env_overrides {
            cmd.env(key, val);
        }
        if let Some(cwd) = spec.cwd {
            cmd.arg("--cwd").arg(cwd);
        }
        for fd in spec.inherited_fds {
            cmd.arg("--inherit").arg(fd.to_string());
        }
        #[cfg(windows)]
        if self.shield == Shield::RestrictedUser {
            let path = stage.join("restricted-user.json");
            std::fs::write(&path, br#"{"windows":{"allowAdditiveGrants":true}}"#)
                .require("write restricted-user test policy");
            cmd.arg("-p").arg(path);
        }
        let stdin_payload =
            Self::configure_policies(&mut cmd, &stage, spec.policies, spec.delivery);
        let trap_handle = Self::configure_trap(
            &mut cmd,
            &stage,
            spec.responder,
            spec.rename_on_query.clone(),
        );
        cmd.arg("--").arg(spec.tool).args(&spec.args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.stdin(if stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let result = Self::collect_child(cmd, stdin_payload, trap_handle, spec.timeout);
        let _ = std::fs::remove_dir_all(&stage);
        result
    }

    fn configure_policies(
        cmd: &mut Command,
        stage: &Path,
        policies: &[Value],
        delivery: PolicyDelivery,
    ) -> Option<Vec<u8>> {
        match delivery {
            PolicyDelivery::JsonSingle => {
                let merged = Self::first_or_empty(policies);
                let file = stage.join("policy.json");
                let _ = std::fs::write(&file, merged.to_string());
                cmd.arg("-p").arg(file);
                None
            }
            PolicyDelivery::YamlSingle => {
                let merged = Self::first_or_empty(policies);
                let yaml = serde_norway::to_string(&merged).unwrap_or_else(|_| "{}".to_owned());
                let file = stage.join("policy.yaml");
                let _ = std::fs::write(&file, yaml);
                cmd.args(["--policy-format", "yaml", "-p"]).arg(file);
                None
            }
            PolicyDelivery::MergedJson => {
                if policies.is_empty() {
                    let file = stage.join("policy-0.json");
                    let _ = std::fs::write(&file, "{}");
                    cmd.arg("-p").arg(file);
                } else {
                    for (idx, pol) in policies.iter().enumerate() {
                        let file = stage.join(format!("policy-{idx}.json"));
                        let _ = std::fs::write(&file, pol.to_string());
                        cmd.arg("-p").arg(file);
                    }
                }
                None
            }
            PolicyDelivery::StdinJson => {
                let merged = Self::first_or_empty(policies);
                cmd.args(["--policy-format", "json", "-p", "-"]);
                Some(merged.to_string().into_bytes())
            }
        }
    }

    fn first_or_empty(policies: &[Value]) -> Value {
        policies
            .first()
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}))
    }

    #[cfg(unix)]
    fn configure_trap(
        cmd: &mut Command,
        stage: &Path,
        responder: ResponderMode,
        mut rename_on_query: Option<(PathBuf, PathBuf)>,
    ) -> Option<TrapCollector> {
        use std::ffi::OsString;
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::os::unix::process::CommandExt;

        match responder {
            ResponderMode::None => None,
            ResponderMode::ObserveFd
            | ResponderMode::ObserveSocket
            | ResponderMode::GrantAllow
            | ResponderMode::GrantDeny => {
                let action = match responder {
                    ResponderMode::GrantAllow => Some("allow"),
                    ResponderMode::GrantDeny => Some("deny"),
                    _ => None,
                };
                if responder == ResponderMode::ObserveSocket {
                    let sock_path = stage.join("monitor.sock");
                    let listener = UnixListener::bind(&sock_path).ok()?;
                    let _ = listener.set_nonblocking(false);
                    let mut endpoint = OsString::from("unix:");
                    endpoint.push(&sock_path);
                    cmd.arg("--monitor").arg(endpoint);
                    let handle = std::thread::spawn(move || {
                        let mut records = Vec::new();
                        let mut pfd = libc::pollfd {
                            fd: listener.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        if unsafe { libc::poll(&raw mut pfd, 1, 5000) } > 0
                            && let Ok((mut stream, _)) = listener.accept()
                        {
                            let _ = stream.shutdown(std::net::Shutdown::Write);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            Self::drain_trap_stream(
                                &mut stream,
                                action,
                                &mut rename_on_query,
                                &mut records,
                            );
                        }
                        records
                    });
                    Some(TrapCollector::Thread(handle))
                } else {
                    let (mut host_end, child_end) = UnixStream::pair().ok()?;
                    let _ = host_end.set_read_timeout(Some(Duration::from_secs(10)));
                    if action.is_none() {
                        let _ = host_end.shutdown(std::net::Shutdown::Write);
                    }
                    let owned: OwnedFd = child_end.into();
                    cmd.args(["--monitor", "fd:3"]);
                    unsafe {
                        cmd.pre_exec(move || {
                            if libc::dup2(owned.as_raw_fd(), 3) < 0
                                || libc::fcntl(3, libc::F_SETFD, 0) < 0
                            {
                                return Err(std::io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                    let handle = std::thread::spawn(move || {
                        let mut records = Vec::new();
                        Self::drain_trap_stream(
                            &mut host_end,
                            action,
                            &mut rename_on_query,
                            &mut records,
                        );
                        records
                    });
                    Some(TrapCollector::Thread(handle))
                }
            }
        }
    }

    #[cfg(unix)]
    fn drain_trap_stream(
        stream: &mut std::os::unix::net::UnixStream,
        action: Option<&str>,
        rename_on_query: &mut Option<(PathBuf, PathBuf)>,
        records: &mut Vec<MonitorRecord>,
    ) {
        use std::io::{BufRead, BufReader};
        let Ok(cloned) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(cloned);
        loop {
            let mut frame = Vec::new();
            if reader
                .by_ref()
                .take(crate::protocol::monitor::MAX_CALL_BYTES as u64)
                .read_until(0, &mut frame)
                .is_err()
                || frame.last() != Some(&0)
            {
                break;
            }
            frame.pop();
            let current: MonitorRecord =
                serde_json::from_slice(&frame).require("invalid monitor call");
            if let Some(reply_action) = action
                && let Some(id) = current.query_id()
            {
                if let Some((from, to)) = rename_on_query.take() {
                    std::fs::rename(from, to).require("rename queried path");
                }
                let reply = varlink::Reply::parameters(Some(serde_json::json!({
                    "id": id, "verdict": reply_action,
                })));
                crate::protocol::write_reply(stream, &reply).require("answer monitor question");
                stream.flush().require("flush monitor reply");
            }
            records.push(current);
        }
    }

    #[cfg(not(unix))]
    fn configure_trap(
        _cmd: &mut Command,
        _stage: &Path,
        _responder: ResponderMode,
        _rename_on_query: Option<(PathBuf, PathBuf)>,
    ) -> Option<TrapCollector> {
        None
    }

    fn collect_child(
        mut cmd: Command,
        stdin_payload: Option<Vec<u8>>,
        trap_collector: Option<TrapCollector>,
        timeout: Duration,
    ) -> RunResult {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let Ok(mut child) = cmd.spawn() else {
            return RunResult {
                code: -1,
                signal: None,
                stdout: Vec::new(),
                stderr: "failed to spawn landstrip".to_owned(),
                traps: Vec::new(),
            };
        };
        drop(cmd);
        let stdout = Self::drain_pipe(child.stdout.take());
        let stderr = Self::drain_pipe(child.stderr.take());
        if let Some(payload) = stdin_payload
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(&payload);
        }
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(_) => {
                    return RunResult {
                        code: -1,
                        signal: None,
                        stdout: Vec::new(),
                        stderr: "try_wait failed".to_owned(),
                        traps: Vec::new(),
                    };
                }
            }
            if Instant::now() >= deadline {
                #[cfg(target_os = "linux")]
                if let Ok(pid) = i32::try_from(child.id()) {
                    unsafe {
                        let _ = libc::kill(-pid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return RunResult {
                    code: -2,
                    signal: None,
                    stdout: Vec::new(),
                    stderr: "landstrip timed out".to_owned(),
                    traps: Vec::new(),
                };
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let stdout = stdout.join().unwrap_or_default();
        let stderr = stderr.join().unwrap_or_default();
        let traps = trap_collector.map_or_else(Vec::new, TrapCollector::finish);
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        #[cfg(not(unix))]
        let signal = None;
        RunResult {
            code: status.code().unwrap_or(-1),
            signal,
            stdout,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            traps,
        }
    }

    fn drain_pipe(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    }
}

enum TrapCollector {
    #[cfg(unix)]
    Thread(std::thread::JoinHandle<Vec<MonitorRecord>>),
}

impl TrapCollector {
    fn finish(self) -> Vec<MonitorRecord> {
        match self {
            #[cfg(unix)]
            Self::Thread(handle) => handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        }
    }
}
