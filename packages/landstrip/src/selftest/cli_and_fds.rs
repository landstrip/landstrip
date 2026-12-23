// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::{PolicyDelivery, ResponderMode, RunSpec, SandboxContext};
use super::machine::{Require, ScenarioMachine};
#[cfg(unix)]
use super::probe::FsProbe;
use super::probe::Probe;
#[cfg(unix)]
use super::probe::ProbeReply;
use super::state::SandboxState;
use crate::error::{Error, PolicyViolation};
use crate::protocol;
use crate::protocol::outcome::CommandOutcome;
#[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
use crate::protocol::outcome::DoctorReport;
#[cfg(target_os = "windows")]
use crate::protocol::outcome::WindowsStatusReport;
use hegel::{DefaultGenerator, TestCase, generators as gs};
use serde_json::{Value, json};
use std::path::Path;
#[cfg(target_os = "windows")]
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Copy, Debug, DefaultGenerator)]
enum ValidationCase {
    MalformedJson,
    MissingPolicyFile,
    ZeroHttpProxyPort,
    InvalidLogTag,
}

pub struct CliAndFds {
    state: SandboxState,
}

impl ScenarioMachine for CliAndFds {
    const STEPS: i64 = 8;

    fn new(ctx: SandboxContext) -> Self {
        Self {
            state: SandboxState::new(ctx),
        }
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    reason = "Hegel state machine rules and invariants take TestCase by value"
)]
impl CliAndFds {
    #[rule]
    fn doctor_contract(&mut self, _tc: TestCase) {
        let res = self
            .state
            .ctx
            .run_subcommand(&["doctor"], None, &[])
            .require("run subcommand");
        assert!(
            res.status.success(),
            "landstrip doctor failed: {}",
            res.stderr
        );
        let doc = Self::reply_parameters(&res.stdout);
        assert_eq!(doc.get("ok").and_then(Value::as_bool), Some(true));
        let shields: Vec<_> = self
            .state
            .ctx
            .shield
            .layers()
            .iter()
            .map(AsRef::as_ref)
            .collect();
        assert_eq!(doc["shields"], json!(shields));
        let tiers = doc
            .pointer("/supported/filesystemTiers")
            .and_then(Value::as_array)
            .require("supported.filesystemTiers");
        let expected_tiers: &[&str] = if cfg!(target_os = "windows") {
            &["allowWrite", "denyWrite", "allowRead", "denyRead"]
        } else {
            &[
                "allowWrite",
                "denyWrite",
                "allowRead",
                "denyRead",
                "denyReadAlways",
                "denyWriteAlways",
            ]
        };
        for &expected in expected_tiers {
            assert!(
                tiers.iter().any(|item| item.as_str() == Some(expected)),
                "doctor missing tier {expected}"
            );
        }
    }

    #[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
    #[rule]
    fn doctor_reply(&mut self, tc: TestCase) {
        let error = tc.draw(gs::optional(gs::from_regex(r"[a-z][a-z :]{0,31}")));
        let report = DoctorReport::new(
            Some(self.state.ctx.shield),
            #[cfg(linux_supported)]
            crate::host::linux::placement::PlacementReport::pid(),
            error
                .as_ref()
                .map_or(Ok(()), |message| Err(anyhow::anyhow!("{message}"))),
        );
        let expected = serde_json::to_value(&report).require("doctor parameters");
        let outcome = CommandOutcome::report(error.is_none(), report).require("doctor reply");
        let mut bytes = Vec::new();
        outcome.write_to(&mut bytes).require("encode doctor reply");
        assert_eq!(Self::reply_parameters(&bytes), expected);
        assert_eq!(outcome.exit_code(), i32::from(error.is_some()));
        assert_eq!(expected["ok"], error.is_none());
        assert_eq!(expected["available"]["networkMediation"], error.is_none());
    }

    #[rule]
    #[allow(
        clippy::unused_self,
        reason = "Hegel state machine rules take &mut self"
    )]
    fn check_reply(&mut self, tc: TestCase) {
        let violation = tc.draw(gs::optional(gs::sampled_from(Self::VIOLATIONS)));
        let mut bytes = Vec::new();
        if let Some(violation) = violation {
            let error: anyhow::Error = Error::from(violation).into();
            protocol::write_failure(&mut bytes, &error).require("encode policy error");
            let message = Self::reply(&bytes);
            assert_eq!(
                message["error"],
                "io.github.landstrip.Sandbox.InvalidPolicy"
            );
            let decoded: PolicyViolation =
                serde_json::from_value(message["parameters"]["violation"].clone())
                    .require("typed policy violation");
            assert_eq!(decoded, violation);
        } else {
            CommandOutcome::report(true, json!({}))
                .require("check reply")
                .write_to(&mut bytes)
                .require("encode check reply");
            assert_eq!(Self::reply_parameters(&bytes), json!({}));
        }
    }

    #[cfg(target_os = "windows")]
    #[rule]
    #[allow(
        clippy::unused_self,
        reason = "Hegel state machine rules take &mut self"
    )]
    fn windows_status_reply(&mut self, tc: TestCase) {
        let error = tc
            .draw(gs::optional(gs::sampled_from(&["access denied"])))
            .map(str::to_owned);
        let healthy = error.is_none();
        let report = if tc.draw(gs::booleans()) {
            WindowsStatusReport {
                active: crate::host::Shield::RestrictedUser,
                installed: true,
                healthy,
                version: Some(3),
                complete: Some(true),
                restricted_accounts: Some(4),
                unrestricted_accounts: Some(1),
                proxy_port_low: Some(40000),
                proxy_port_high: Some(40015),
                runner: Some(PathBuf::from(r"C:\landstrip\runner.exe")),
                runner_healthy: Some(true),
                accounts_healthy: Some(healthy),
                error: error.clone(),
            }
        } else {
            WindowsStatusReport::app_container(error.clone())
        };
        let expected = serde_json::to_value(&report).require("Windows status parameters");
        let outcome = CommandOutcome::report(healthy, report).require("Windows status reply");
        let mut bytes = Vec::new();
        outcome
            .write_to(&mut bytes)
            .require("encode Windows status reply");
        assert_eq!(Self::reply_parameters(&bytes), expected);
        assert_eq!(outcome.exit_code(), i32::from(!healthy));
    }

    #[cfg(unix)]
    #[rule]
    fn invalid_cli_usage(&mut self, tc: TestCase) {
        let args = tc.draw(gs::sampled_from(Self::BAD_CLI_CASES));
        let res = self
            .state
            .ctx
            .run_subcommand(args, None, &[])
            .require("run subcommand");
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 for usage error `{args:?}`"
        );
        assert!(
            !res.stderr.is_empty(),
            "missing usage diagnostic for {args:?}"
        );
        if args.get(1) == Some(&"--socket") {
            assert!(
                res.stderr.contains("Unrecognized argument: --socket"),
                "expected the removed option to be unknown: {}",
                res.stderr
            );
        }
        assert!(
            !res.stderr.contains('\0'),
            "usage diagnostic is not plain text"
        );
        assert!(res.stdout.is_empty(), "usage error wrote to payload stdout");
    }

    #[rule]
    fn policy_validation_trap(&mut self, tc: TestCase) {
        let case = tc.draw(gs::default::<ValidationCase>());
        let noop = Probe::Noop.argv().require("encode probe");
        let exe = self.state.ctx.exe.to_string_lossy();
        let run_noop = |policy: &Path| {
            let policy = policy.to_string_lossy();
            let mut args = vec!["run", "-p", &policy, "--", &exe];
            args.extend(noop.iter().map(String::as_str));
            self.state
                .ctx
                .run_subcommand(&args, None, &[])
                .require("run subcommand")
        };
        match case {
            ValidationCase::MalformedJson => {
                let bad_json = self.state.root().join("malformed.json");
                let _ = std::fs::write(&bad_json, b"{invalid");
                let parse_res = run_noop(&bad_json);
                assert!(!parse_res.status.success());
                assert!(
                    parse_res.has_failure("io.github.landstrip.Sandbox.PolicyParseFailed", None)
                );
            }
            ValidationCase::MissingPolicyFile => {
                let missing_res = run_noop(&self.state.root().join("no-such-policy.json"));
                assert!(!missing_res.status.success());
                assert!(
                    missing_res.has_failure("io.github.landstrip.Sandbox.PolicyIoFailed", None)
                );
            }
            ValidationCase::ZeroHttpProxyPort => {
                let bad_port = vec![json!({ "network": { "httpProxyPort": 0 } })];
                let mut spec =
                    RunSpec::worker(self.state.root(), &bad_port, &Probe::Noop, &self.state.ctx)
                        .require("build worker request");
                spec.responder = ResponderMode::ObserveFd;
                let port_res = self.state.ctx.execute(&spec).require("execute sandbox");
                assert!(!port_res.status.success());
                assert!(port_res.has_failure(
                    "io.github.landstrip.Sandbox.InvalidPolicy",
                    Some("invalidPort")
                ));
                #[cfg(unix)]
                assert_eq!(&port_res.stderr, "");
            }
            ValidationCase::InvalidLogTag => {
                let bad_tag = tc.draw(gs::sampled_from(Self::BAD_LOG_TAGS));
                let tag_pol = vec![json!({ "macos": { "logTag": bad_tag } })];
                let tag_spec =
                    RunSpec::worker(self.state.root(), &tag_pol, &Probe::Noop, &self.state.ctx)
                        .require("build worker request");
                let tag_res = self.state.ctx.execute(&tag_spec).require("execute sandbox");
                assert!(!tag_res.status.success());
                assert!(tag_res.has_failure(
                    "io.github.landstrip.Sandbox.InvalidPolicy",
                    Some("invalidLogTag")
                ));
            }
        }
    }

    #[rule]
    fn launch_failure_trap(&mut self, _tc: TestCase) {
        let missing = self.state.root().join("missing-executable-tool");
        let pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowNetwork": true }
        })];
        let spec = RunSpec {
            workdir: self.state.root(),
            cwd: None,
            policies: &pol,
            delivery: PolicyDelivery::JsonSingle,
            responder: ResponderMode::ObserveSocket,
            inherited_fds: &[],
            env_overrides: &[],
            tool: &missing,
            args: Vec::new(),
            timeout: Duration::from_secs(10),
        };
        let res = self.state.ctx.execute(&spec).require("execute sandbox");
        assert!(!res.status.success());
        assert!(
            res.has_failure("io.github.landstrip.Sandbox.LaunchFailed", None),
            "expected LAUNCH_FAILED monitor on missing tool: stderr={} traps={:?}",
            res.stderr,
            res.traps
        );
        #[cfg(unix)]
        assert_eq!(&res.stderr, "");
    }

    #[cfg(unix)]
    #[rule]
    fn descriptor_inheritance(&mut self, _tc: TestCase) {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;

        let sink_path = self.state.root().join("writable/inherited_sink.txt");
        let sink = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&sink_path)
            .require("open sink");
        let owned_sink: OwnedFd = sink.into();

        let pol_path = self.state.root().join("writable/fd_policy.json");
        let pol_json = json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable"), "/dev/null"]
            },
            "network": { "allowNetwork": true }
        });
        let _ = std::fs::write(&pol_path, pol_json.to_string());

        let (mut host, child) =
            std::os::unix::net::UnixStream::pair().require("monitor socketpair");
        host.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .require("monitor read timeout");
        let owned_trap: OwnedFd = child.into();

        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        let can_use_high_fd = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } == 0
            && limit.rlim_max > 5002;

        let mut cmd = std::process::Command::new(&self.state.ctx.exe);
        cmd.arg("run").args(self.state.ctx.shield.cli_args()).args([
            "--monitor",
            "fd:3",
            "--inherit",
            "4",
            "--inherit",
            "6",
        ]);
        if can_use_high_fd {
            cmd.args(["--inherit", "5000"]);
        }
        cmd.arg("-p")
            .arg(&pol_path)
            .arg("--")
            .arg(&self.state.ctx.exe)
            .args(
                Probe::from(FsProbe::OpenFds { write: true })
                    .argv()
                    .require("encode probe"),
            )
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        unsafe {
            cmd.pre_exec(move || {
                Self::prepare_descriptors(
                    owned_trap.as_raw_fd(),
                    owned_sink.as_raw_fd(),
                    limit,
                    can_use_high_fd,
                )
            });
        }

        let out = cmd.output().require("spawn fd-probe");
        assert!(
            out.status.success(),
            "fd-probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected_open: &[u8] = if can_use_high_fd {
            b"open=4,6,5000"
        } else {
            b"open=4,6"
        };
        assert_eq!(
            ProbeReply::try_from(out.stdout.as_slice()).require("fd-probe reply"),
            ProbeReply::Allowed {
                output: expected_open.into()
            },
            "expected only inherited fds open (not monitor fd 3 or unlisted fds 5, 5001)"
        );
        let written = std::fs::read_to_string(&sink_path).unwrap_or_default();
        let expected_written = if can_use_high_fd {
            "fd4;fd6;fd5000;"
        } else {
            "fd4;fd6;"
        };
        assert_eq!(written, expected_written);
        drop(cmd);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut host, &mut bytes).require("read monitor");
        assert!(bytes.is_empty(), "monitor fd 3 leaked payload output");
    }

    #[cfg(unix)]
    #[rule]
    fn executable_policy_cwd(&mut self, tc: TestCase) {
        use std::os::unix::fs::PermissionsExt;

        let caller = self.state.root().join("exec_pol_caller");
        let target = self.state.root().join("exec_pol_target");
        let _ = std::fs::create_dir_all(caller.join("bin"));
        let _ = std::fs::create_dir_all(target.join("bin"));
        let secret = self.state.root().join("exec_pol_secret");
        let public = self.state.root().join("exec_pol_public");
        let _ = std::fs::write(&secret, b"hidden\n");
        let _ = std::fs::write(&public, b"visible\n");

        let valid_pol = json!({
            "filesystem": {
                "denyRead": [secret],
                "allowWrite": ["/dev/null"]
            },
            "macos": { "allowPty": true }
        });
        let invalid_pol = json!({ "unknownFieldShouldFail": true });
        let script = format!(
            "#!/bin/sh\n/bin/cat \"{}\" >/dev/null || exit 41\nif /bin/cat \"{}\" >/dev/null 2>&1; then exit 42; fi\nprintf 'cwd-ok\\n'\n",
            public.display(),
            secret.display()
        );

        for (dir, pol) in [(&caller, &invalid_pol), (&target, &valid_pol)] {
            for rel in ["tool", "bin/tool"] {
                let exe = dir.join(rel);
                let _ = std::fs::write(&exe, &script);
                let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755));
                Self::attach_exec_policy(&exe, &pol.to_string());
            }
            let _ = std::fs::remove_file(dir.join("link"));
            let _ = std::os::unix::fs::symlink("bin/tool", dir.join("link"));
        }
        let _ = std::fs::write(caller.join("policy.json"), valid_pol.to_string());
        let _ = std::fs::write(target.join("policy.json"), invalid_pol.to_string());

        let target_s = target.to_string_lossy().into_owned();
        let (tool, path_env) = tc.draw(gs::sampled_from(Self::EXEC_POLICY_CASES));
        let run_res = self
            .state
            .ctx
            .run_subcommand(
                &["run", "--cwd", &target_s, "--", tool],
                Some(&caller),
                &[("PATH", path_env)],
            )
            .require("run subcommand");
        assert!(
            run_res.status.success() && run_res.stdout_str() == "cwd-ok\n",
            "executable policy run failed for {tool} PATH={path_env}: {}",
            run_res.stderr
        );
        let check_res = self
            .state
            .ctx
            .run_subcommand(
                &["check", "--cwd", &target_s, "--tool", tool],
                Some(&caller),
                &[("PATH", path_env)],
            )
            .require("run subcommand");
        assert!(check_res.status.success());
        assert_eq!(Self::reply_parameters(&check_res.stdout), json!({}));

        let resolve_res = self
            .state
            .ctx
            .run_subcommand(
                &["resolve", "--cwd", &target_s, "--tool", tool],
                Some(&caller),
                &[("PATH", path_env)],
            )
            .require("run subcommand");
        assert!(resolve_res.status.success());
        let resolved = Self::reply_parameters(&resolve_res.stdout);
        let outcome = CommandOutcome::report(true, &resolved).require("resolve outcome");
        let mut bytes = Vec::new();
        outcome.write_to(&mut bytes).require("encode resolve reply");
        assert_eq!(Self::reply_parameters(&bytes), resolved);
        let caller_policy = caller.join("policy.json").to_string_lossy().into_owned();
        let explicit_res = self
            .state
            .ctx
            .run_subcommand(
                &["resolve", "--cwd", &target_s, "--policy", &caller_policy],
                Some(&caller),
                &[("PATH", path_env)],
            )
            .require("run subcommand");
        assert!(explicit_res.status.success());
        assert_eq!(
            resolved.get("policy"),
            Self::reply_parameters(&explicit_res.stdout).get("policy"),
            "executable policy did not resolve to its attached policy"
        );
        #[cfg(target_os = "linux")]
        Self::deleted_executable_policy(&self.state, &valid_pol, &script);
    }

    #[invariant(always_run)]
    fn verify_invariants(&self, _tc: TestCase) {
        self.state.verify_invariants();
    }
}

impl CliAndFds {
    fn reply(bytes: &[u8]) -> Value {
        let body = bytes
            .strip_suffix(&[0])
            .require("NUL-terminated Varlink reply");
        assert!(!body.contains(&0), "expected exactly one reply");
        serde_json::from_slice(body).require("Varlink JSON object")
    }

    fn reply_parameters(bytes: &[u8]) -> Value {
        let mut reply = Self::reply(bytes);
        assert!(
            reply.get("error").is_none(),
            "unexpected Varlink error: {reply}"
        );
        assert!(
            reply["parameters"].is_object(),
            "reply parameters are not an object"
        );
        reply["parameters"].take()
    }
    const BAD_LOG_TAGS: &[&str] = &["", "bad\"quote", "bad\\slash", "bad\nline", "bad\u{7f}"];

    const VIOLATIONS: &[PolicyViolation] = &[
        PolicyViolation::InvalidPort,
        PolicyViolation::EmptyPath,
        PolicyViolation::InvalidLogTag,
        PolicyViolation::GlobTooLong,
    ];

    #[cfg(unix)]
    const BAD_CLI_CASES: &[&[&str]] = &[
        &["run"],
        &["run", "--socket", "/legacy.sock", "--", "/bin/true"],
        &["run", "--monitor", "unix:relative.sock", "--", "/bin/true"],
        &["run", "--monitor", "fd:0", "--", "/bin/true"],
        &["run", "--monitor", "fd:1", "--", "/bin/true"],
        &["run", "--monitor", "fd:2", "--", "/bin/true"],
        &["run", "--monitor", "fd:-1", "--", "/bin/true"],
        &["run", "--monitor", "fd:99", "--", "/bin/true"],
        &["run", "--monitor", "fd:3,4", "--", "/bin/true"],
        &["run", "--monitor", "pipe:monitor", "--", "/bin/true"],
        &["run", "--inherit", "0", "--", "/bin/true"],
        &["run", "--inherit", "4,4", "--", "/bin/true"],
        &[
            "run",
            "--monitor",
            "fd:4",
            "--inherit",
            "4",
            "--",
            "/bin/true",
        ],
    ];

    #[cfg(unix)]
    const EXEC_POLICY_CASES: &[(&str, &str)] = &[
        ("./tool", "/bin"),
        ("bin/tool", "/bin"),
        ("tool", "bin"),
        ("./link", "/bin"),
    ];

    #[cfg(unix)]
    unsafe fn prepare_descriptors(
        monitor_socket: std::os::fd::RawFd,
        sink_fd: std::os::fd::RawFd,
        limit: libc::rlimit,
        can_use_high_fd: bool,
    ) -> std::io::Result<()> {
        let trap_src = unsafe { libc::fcntl(monitor_socket, libc::F_DUPFD_CLOEXEC, 32) };
        let sink_src = unsafe { libc::fcntl(sink_fd, libc::F_DUPFD_CLOEXEC, 32) };
        if trap_src < 0 || sink_src < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::dup2(trap_src, 3) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        for target_fd in [4, 5, 6] {
            if unsafe { libc::dup2(sink_src, target_fd) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        for fd in [3, 4, 5, 6] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if can_use_high_fd {
            let raised = libc::rlimit {
                rlim_cur: limit.rlim_cur.max(5010).min(limit.rlim_max),
                rlim_max: limit.rlim_max,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const raised) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for target_fd in [5000, 5001] {
                if unsafe { libc::dup2(sink_src, target_fd) } < 0
                    || unsafe { libc::fcntl(target_fd, libc::F_SETFD, 0) } < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn deleted_executable_policy(state: &SandboxState, policy: &Value, script: &str) {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        use xattr::FileExt;

        let path = state.root().join("deleted-executable");
        std::fs::write(&path, script).require("write deleted executable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .require("make deleted executable runnable");
        let file = std::fs::File::open(&path).require("open deleted executable");
        nix::fcntl::fcntl(
            &file,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
        )
        .require("inherit deleted executable descriptor");
        std::fs::remove_file(&path).require("unlink open executable");
        let inherited = [file.as_raw_fd()];
        let tool = Path::new("/proc/self/fd").join(file.as_raw_fd().to_string());
        assert_eq!(
            tool.canonicalize().err().map(|error| error.kind()),
            Some(std::io::ErrorKind::NotFound)
        );
        let policies = [json!({ "filesystem": { "allowRead": ["/"] } })];
        let spec = RunSpec {
            workdir: state.root(),
            cwd: None,
            policies: &policies,
            delivery: PolicyDelivery::JsonSingle,
            responder: ResponderMode::None,
            inherited_fds: &inherited,
            env_overrides: &[],
            tool: &tool,
            args: Vec::new(),
            timeout: Duration::from_secs(15),
        };
        file.set_xattr("user.landstrip.policy", policy.to_string().as_bytes())
            .require("attach policy to deleted executable");
        let result = state.ctx.execute(&spec).require("execute sandbox");
        assert!(
            result.status.success() && result.stdout_str() == "cwd-ok\n",
            "deleted executable lost its policy: {}",
            result.stderr
        );
        for invalid in ["{invalid", r#"{"unknownFieldShouldFail":true}"#] {
            file.set_xattr("user.landstrip.policy", invalid.as_bytes())
                .require("attach invalid policy to deleted executable");
            let result = state.ctx.execute(&spec).require("execute sandbox");
            assert!(!result.status.success());
            assert!(
                result.has_failure("io.github.landstrip.Sandbox.PolicyParseFailed", None),
                "invalid deleted-executable policy was not rejected: {}",
                result.stderr
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn attach_exec_policy(path: &Path, json_str: &str) {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::setxattr(
                    cpath.as_ptr(),
                    c"user.landstrip.policy".as_ptr(),
                    json_str.as_ptr().cast(),
                    json_str.len(),
                    0,
                );
            }
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn attach_exec_policy(path: &Path, json_str: &str) {
        let _ = std::process::Command::new("/usr/bin/xattr")
            .args(["-w", "user.landstrip.policy", json_str])
            .arg(path)
            .status();
    }
}
