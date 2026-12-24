// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::{PolicyDelivery, ResponderMode, RunSpec, SandboxContext};
use super::machine::{Sample, sandbox};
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
use anyhow::{Context, ensure};
use fastrand::Rng;
use serde_json::{Value, json};
use std::path::Path;
#[cfg(target_os = "windows")]
use std::path::PathBuf;
use std::time::Duration;
use strum::VariantArray;

#[derive(Clone, Copy, Debug, VariantArray)]
enum ValidationCase {
    MalformedJson,
    MissingPolicyFile,
    ZeroHttpProxyPort,
    InvalidLogTag,
}

sandbox! {
    CliAndFds, 8,
    doctor_contract,
    #[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
    doctor_reply,
    check_reply,
    #[cfg(target_os = "windows")]
    windows_status_reply,
    #[cfg(unix)]
    invalid_cli_usage,
    policy_validation_trap,
    launch_failure_trap,
    #[cfg(unix)]
    descriptor_inheritance,
    #[cfg(unix)]
    executable_policy_cwd,
}

impl CliAndFds {
    fn doctor_contract(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let res = state.ctx.run_subcommand(&["doctor"], None, &[])?;
        ensure!(
            res.status.success(),
            "landstrip doctor failed: {}",
            res.stderr
        );
        let doc = Self::reply_parameters(&res.stdout)?;
        ensure!(doc.get("ok").and_then(Value::as_bool) == Some(true));
        let shields: Vec<_> = state
            .ctx
            .shield
            .layers()
            .iter()
            .map(AsRef::as_ref)
            .collect();
        ensure!(doc["shields"] == json!(shields));
        let tiers = doc
            .pointer("/supported/filesystemTiers")
            .and_then(Value::as_array)
            .context("supported.filesystemTiers")?;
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
            ensure!(
                tiers.iter().any(|item| item.as_str() == Some(expected)),
                "doctor missing tier {expected}"
            );
        }
        Ok(())
    }

    #[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
    fn doctor_reply(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let error = rng.bool().then(|| {
            let mut text = rng.lowercase().to_string();
            for _ in 0..rng.usize(0..32) {
                text.push(match rng.u8(0..28) {
                    0 => ' ',
                    1 => ':',
                    _ => rng.lowercase(),
                });
            }
            text
        });
        let report = DoctorReport::new(
            Some(state.ctx.shield),
            #[cfg(linux_supported)]
            crate::host::linux::placement::PlacementReport::pid(),
            error
                .as_ref()
                .map_or(Ok(()), |message| Err(anyhow::anyhow!("{message}"))),
        );
        let expected = serde_json::to_value(&report).context("doctor parameters")?;
        let outcome = CommandOutcome::report(error.is_none(), report).context("doctor reply")?;
        let mut bytes = Vec::new();
        outcome
            .write_to(&mut bytes)
            .context("encode doctor reply")?;
        ensure!(Self::reply_parameters(&bytes)? == expected);
        ensure!(outcome.exit_code() == i32::from(error.is_some()));
        ensure!(expected["ok"] == error.is_none());
        ensure!(expected["available"]["networkMediation"] == error.is_none());
        Ok(())
    }

    fn check_reply(_state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let violation = if rng.bool() {
            Some(
                *rng.choice(Self::VIOLATIONS)
                    .context("no policy violations")?,
            )
        } else {
            None
        };
        let mut bytes = Vec::new();
        if let Some(violation) = violation {
            let error: anyhow::Error = Error::from(violation).into();
            protocol::policy::write_failure(&mut bytes, &error).context("encode policy error")?;
            let message = Self::reply(&bytes)?;
            ensure!(message["error"] == "io.github.landstrip.Policy.InvalidPolicy");
            let decoded: PolicyViolation =
                serde_json::from_value(message["parameters"]["violation"].clone())
                    .context("typed policy violation")?;
            ensure!(decoded == violation);
        } else {
            CommandOutcome::report(true, json!({}))
                .context("check reply")?
                .write_to(&mut bytes)
                .context("encode check reply")?;
            ensure!(Self::reply_parameters(&bytes)? == json!({}));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn windows_status_reply(_state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let error = rng.bool().then(|| "access denied".to_owned());
        let healthy = error.is_none();
        let report = if rng.bool() {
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
        let expected = serde_json::to_value(&report).context("Windows status parameters")?;
        let outcome = CommandOutcome::report(healthy, report).context("Windows status reply")?;
        let mut bytes = Vec::new();
        outcome
            .write_to(&mut bytes)
            .context("encode Windows status reply")?;
        ensure!(Self::reply_parameters(&bytes)? == expected);
        ensure!(outcome.exit_code() == i32::from(!healthy));
        Ok(())
    }

    #[cfg(unix)]
    fn invalid_cli_usage(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let args = *rng
            .choice(Self::BAD_CLI_CASES)
            .context("empty BAD_CLI_CASES")?;
        let res = state.ctx.run_subcommand(args, None, &[])?;
        ensure!(
            res.status.code() == Some(2),
            "expected exit 2 for usage error `{args:?}`, got {}",
            res.status
        );
        ensure!(
            !res.stderr.is_empty(),
            "missing usage diagnostic for {args:?}"
        );
        if args.get(1) == Some(&"--socket") {
            ensure!(
                res.stderr.contains("Unrecognized argument: --socket"),
                "expected the removed option to be unknown: {}",
                res.stderr
            );
        }
        ensure!(
            !res.stderr.contains('\0'),
            "usage diagnostic is not plain text"
        );
        ensure!(res.stdout.is_empty(), "usage error wrote to payload stdout");
        Ok(())
    }

    fn policy_validation_trap(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let case = ValidationCase::sample(rng)?;
        let noop = Probe::Noop.argv().context("encode probe")?;
        let exe = state.ctx.exe.to_string_lossy();
        let run_noop = |policy: &Path| {
            let policy = policy.to_string_lossy();
            let mut args = vec!["run", "-p", &policy, "--", &exe];
            args.extend(noop.iter().map(String::as_str));
            state.ctx.run_subcommand(&args, None, &[])
        };
        match case {
            ValidationCase::MalformedJson => {
                let bad_json = state.root().join("malformed.json");
                std::fs::write(&bad_json, b"{invalid")?;
                let parse_res = run_noop(&bad_json)?;
                ensure!(!parse_res.status.success());
                ensure!(
                    parse_res.has_failure("io.github.landstrip.Sandbox.PolicyParseFailed", None)
                );
            }
            ValidationCase::MissingPolicyFile => {
                let missing_res = run_noop(&state.root().join("no-such-policy.json"))?;
                ensure!(!missing_res.status.success());
                ensure!(
                    missing_res.has_failure("io.github.landstrip.Sandbox.PolicyIoFailed", None)
                );
            }
            ValidationCase::ZeroHttpProxyPort => {
                let bad_port = [json!({ "network": { "httpProxyPort": 0 } })];
                let mut spec = RunSpec::worker(state.root(), &bad_port, &Probe::Noop, &state.ctx)?;
                spec.responder = ResponderMode::ObserveFd;
                let port_res = state.ctx.execute(&spec)?;
                ensure!(!port_res.status.success());
                ensure!(port_res.has_failure(
                    "io.github.landstrip.Sandbox.InvalidPolicy",
                    Some("invalidPort")
                ));
                #[cfg(unix)]
                ensure!(port_res.stderr.is_empty());
            }
            ValidationCase::InvalidLogTag => {
                let bad_tag = *rng
                    .choice(Self::BAD_LOG_TAGS)
                    .context("empty BAD_LOG_TAGS")?;
                let tag_pol = [json!({ "macos": { "logTag": bad_tag } })];
                let tag_spec = RunSpec::worker(state.root(), &tag_pol, &Probe::Noop, &state.ctx)?;
                let tag_res = state.ctx.execute(&tag_spec)?;
                ensure!(!tag_res.status.success());
                ensure!(tag_res.has_failure(
                    "io.github.landstrip.Sandbox.InvalidPolicy",
                    Some("invalidLogTag")
                ));
            }
        }
        Ok(())
    }

    fn launch_failure_trap(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let missing = state.root().join("missing-executable-tool");
        let pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowNetwork": true }
        })];
        let spec = RunSpec {
            workdir: state.root(),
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
        let res = state.ctx.execute(&spec)?;
        ensure!(!res.status.success());
        ensure!(
            res.has_failure("io.github.landstrip.Sandbox.LaunchFailed", None),
            "expected LAUNCH_FAILED monitor on missing tool: stderr={} traps={:?}",
            res.stderr,
            res.traps
        );
        #[cfg(unix)]
        ensure!(res.stderr.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    fn descriptor_inheritance(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;

        let sink_path = state.root().join("writable/inherited_sink.txt");
        let sink = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&sink_path)
            .context("open sink")?;
        let owned_sink: OwnedFd = sink.into();

        let pol_path = state.root().join("writable/fd_policy.json");
        let pol_json = json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable"), "/dev/null"]
            },
            "network": { "allowNetwork": true }
        });
        std::fs::write(&pol_path, pol_json.to_string())?;

        let (mut host, child) =
            std::os::unix::net::UnixStream::pair().context("monitor socketpair")?;
        host.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .context("monitor read timeout")?;
        let owned_trap: OwnedFd = child.into();

        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        let can_use_high_fd = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } == 0
            && limit.rlim_max > 5002;

        let mut cmd = std::process::Command::new(&state.ctx.exe);
        cmd.arg("run").args(state.ctx.shield.cli_args()).args([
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
            .arg(&state.ctx.exe)
            .args(
                Probe::from(FsProbe::OpenFds { write: true })
                    .argv()
                    .context("encode probe")?,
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

        let out = cmd.output().context("spawn fd-probe")?;
        ensure!(
            out.status.success(),
            "fd-probe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected_open: &[u8] = if can_use_high_fd {
            b"open=4,6,5000"
        } else {
            b"open=4,6"
        };
        ensure!(
            ProbeReply::try_from(out.stdout.as_slice()).context("fd-probe reply")?
                == ProbeReply::Allowed {
                    output: expected_open.into()
                },
            "expected only inherited fds open (not monitor fd 3 or unlisted fds 5, 5001)"
        );
        let written = std::fs::read_to_string(&sink_path)?;
        let expected_written = if can_use_high_fd {
            "fd4;fd6;fd5000;"
        } else {
            "fd4;fd6;"
        };
        ensure!(written == expected_written);
        drop(cmd);
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut host, &mut bytes).context("read monitor")?;
        ensure!(bytes.is_empty(), "monitor fd 3 leaked payload output");
        Ok(())
    }

    #[cfg(unix)]
    fn executable_policy_cwd(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let caller = state.root().join("exec_pol_caller");
        let target = state.root().join("exec_pol_target");
        std::fs::create_dir_all(caller.join("bin"))?;
        std::fs::create_dir_all(target.join("bin"))?;
        let secret = state.root().join("exec_pol_secret");
        let public = state.root().join("exec_pol_public");
        std::fs::write(&secret, b"hidden\n")?;
        std::fs::write(&public, b"visible\n")?;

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
                std::fs::write(&exe, &script)?;
                std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755))?;
                xattr::set(&exe, "user.landstrip.policy", pol.to_string().as_bytes())
                    .context("attach executable policy")?;
            }
            let _ = std::fs::remove_file(dir.join("link"));
            std::os::unix::fs::symlink("bin/tool", dir.join("link"))?;
        }
        std::fs::write(caller.join("policy.json"), valid_pol.to_string())?;
        std::fs::write(target.join("policy.json"), invalid_pol.to_string())?;

        let target_s = target.to_string_lossy().into_owned();
        let (tool, path_env) = *rng
            .choice(Self::EXEC_POLICY_CASES)
            .context("empty EXEC_POLICY_CASES")?;
        let run_res = state.ctx.run_subcommand(
            &["run", "--cwd", &target_s, "--", tool],
            Some(&caller),
            &[("PATH", path_env)],
        )?;
        ensure!(
            run_res.status.success() && run_res.stdout_str() == "cwd-ok\n",
            "executable policy run failed for {tool} PATH={path_env}: {}",
            run_res.stderr
        );
        let check_res = state.ctx.run_subcommand(
            &["check", "--cwd", &target_s, "--tool", tool],
            Some(&caller),
            &[("PATH", path_env)],
        )?;
        ensure!(check_res.status.success());
        ensure!(Self::reply_parameters(&check_res.stdout)? == json!({}));

        let resolve_res = state.ctx.run_subcommand(
            &["resolve", "--cwd", &target_s, "--tool", tool],
            Some(&caller),
            &[("PATH", path_env)],
        )?;
        ensure!(resolve_res.status.success());
        let resolved = Self::reply_parameters(&resolve_res.stdout)?;
        let outcome = CommandOutcome::report(true, &resolved).context("resolve outcome")?;
        let mut bytes = Vec::new();
        outcome
            .write_to(&mut bytes)
            .context("encode resolve reply")?;
        ensure!(Self::reply_parameters(&bytes)? == resolved);
        let caller_policy = caller.join("policy.json").to_string_lossy().into_owned();
        let explicit_res = state.ctx.run_subcommand(
            &["resolve", "--cwd", &target_s, "--policy", &caller_policy],
            Some(&caller),
            &[("PATH", path_env)],
        )?;
        ensure!(explicit_res.status.success());
        ensure!(
            resolved.get("policy") == Self::reply_parameters(&explicit_res.stdout)?.get("policy"),
            "executable policy did not resolve to its attached policy"
        );
        #[cfg(target_os = "linux")]
        Self::deleted_executable_policy(state, &valid_pol, &script)?;
        Ok(())
    }

    fn reply(bytes: &[u8]) -> anyhow::Result<Value> {
        let body = bytes
            .strip_suffix(&[0])
            .context("NUL-terminated Varlink reply")?;
        ensure!(!body.contains(&0), "expected exactly one reply");
        serde_json::from_slice(body).context("Varlink JSON object")
    }

    fn reply_parameters(bytes: &[u8]) -> anyhow::Result<Value> {
        let mut reply = Self::reply(bytes)?;
        ensure!(
            reply.get("error").is_none(),
            "unexpected Varlink error: {reply}"
        );
        ensure!(
            reply["parameters"].is_object(),
            "reply parameters are not an object"
        );
        Ok(reply["parameters"].take())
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
    fn deleted_executable_policy(
        state: &SandboxState,
        policy: &Value,
        script: &str,
    ) -> anyhow::Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        use xattr::FileExt;

        let path = state.root().join("deleted-executable");
        std::fs::write(&path, script).context("write deleted executable")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .context("make deleted executable runnable")?;
        let file = std::fs::File::open(&path).context("open deleted executable")?;
        nix::fcntl::fcntl(
            &file,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
        )
        .context("inherit deleted executable descriptor")?;
        std::fs::remove_file(&path).context("unlink open executable")?;
        let inherited = [file.as_raw_fd()];
        let tool = Path::new("/proc/self/fd").join(file.as_raw_fd().to_string());
        ensure!(
            tool.canonicalize().err().map(|error| error.kind())
                == Some(std::io::ErrorKind::NotFound)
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
            .context("attach policy to deleted executable")?;
        let result = state.ctx.execute(&spec)?;
        ensure!(
            result.status.success() && result.stdout_str() == "cwd-ok\n",
            "deleted executable lost its policy: {}",
            result.stderr
        );
        for invalid in ["{invalid", r#"{"unknownFieldShouldFail":true}"#] {
            file.set_xattr("user.landstrip.policy", invalid.as_bytes())
                .context("attach invalid policy to deleted executable")?;
            let result = state.ctx.execute(&spec)?;
            ensure!(!result.status.success());
            ensure!(
                result.has_failure("io.github.landstrip.Sandbox.PolicyParseFailed", None),
                "invalid deleted-executable policy was not rejected: {}",
                result.stderr
            );
        }
        Ok(())
    }
}
