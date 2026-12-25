// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::{RunSpec, SandboxContext, ShieldArgs};
use super::machine::{Sample, sandbox};
use super::probe::{DaemonMode, ExitProbe, Probe, ProbeOutcome, ProcProbe};
use super::state::SandboxState;
use anyhow::{Context, ensure};
use fastrand::Rng;
use serde_json::json;
use std::os::unix::process::ExitStatusExt;
use std::time::{Duration, Instant};
use strum::VariantArray;

#[derive(Clone, Copy, Debug, VariantArray)]
enum LifetimeCase {
    DaemonExit,
    DaemonTerm,
    DaemonCancel,
    OrphanStorm,
}

#[derive(Clone, Copy, Debug, VariantArray)]
enum FaultCase {
    MmapSuite,
    SignalSuite,
    UnhandledSegv,
}

pub(super) struct TestChild(pub std::process::Child);

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

sandbox! {
    Process, 7,
    signal_and_uring_isolation,
    namespace_isolation,
    daemon_and_orphan_lifetime,
    exec_and_shebang,
    mmap_and_signal_fault,
}

impl Process {
    fn signal_and_uring_isolation(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowNetwork": true }
        })];
        ensure!(
            state.probe(&pol, ProcProbe::SignalIsolation)? == ProbeOutcome::Allowed,
            "signal/tgkill/io_uring isolation check failed"
        );
        Ok(())
    }

    fn namespace_isolation(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": {}
        })];
        let probe = ProcProbe::NamespaceIsolation {
            host_pid: std::process::id(),
        };
        ensure!(
            state.probe(&pol, probe)? == ProbeOutcome::Allowed,
            "PID/procfs namespace isolation check failed"
        );
        let shields = state.ctx.shields;
        for probe in [
            ProcProbe::GroupIsolation {
                shields,
                signal: false,
            },
            ProcProbe::GroupIsolation {
                shields,
                signal: true,
            },
            ProcProbe::IoPriorityIsolation {
                shields,
                user: false,
            },
            ProcProbe::IoPriorityIsolation {
                shields,
                user: true,
            },
        ] {
            let probe = Probe::from(probe);
            let argv = probe.argv().context("encode probe")?;
            let argv: Vec<_> = argv.iter().map(String::as_str).collect();
            let result = state.ctx.run_subcommand(&argv, None, &[])?;
            ensure!(
                ProbeOutcome::try_from(&result).context("outside sentinel")?
                    == ProbeOutcome::Allowed,
                "outside sentinel failed for {probe:?}"
            );
        }
        Ok(())
    }

    fn daemon_and_orphan_lifetime(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let case = LifetimeCase::sample(rng)?;
        let pol_file = state.root().join("writable/lifetime_pol.json");
        let pol_json = json!({
            "filesystem": { "allowRead": ["/"], "allowWrite": ["/dev/null"] },
            "network": { "allowNetwork": true }
        });
        std::fs::write(&pol_file, pol_json.to_string())?;

        match case {
            LifetimeCase::DaemonExit => Self::verify_daemon_mode(
                &state.ctx,
                &pol_file,
                DaemonMode::Exit,
                Some(ExitProbe::DAEMON_EXIT),
            )?,
            LifetimeCase::DaemonTerm => Self::verify_daemon_mode(
                &state.ctx,
                &pol_file,
                DaemonMode::Term,
                Some(ExitProbe::TERM_EXIT),
            )?,
            LifetimeCase::DaemonCancel => {
                Self::verify_daemon_mode(&state.ctx, &pol_file, DaemonMode::Cancel, None)?;
            }
            LifetimeCase::OrphanStorm => {
                let orphan_pol = vec![pol_json];
                let orphan_res = state.ctx.execute(&RunSpec::worker(
                    state.root(),
                    &orphan_pol,
                    &ExitProbe::OrphanStorm.into(),
                    &state.ctx,
                )?)?;
                ensure!(
                    orphan_res.status.code() == Some(ExitProbe::ORPHAN_EXIT),
                    "orphan storm foreground exit mismatch: {}",
                    orphan_res.stderr
                );
            }
        }
        Ok(())
    }

    fn exec_and_shebang(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        state.host_mkdir("writable/exec_work")?;
        let denied_interp = state.abs_path("vault/denied_interp.sh");
        std::fs::write(&denied_interp, b"#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&denied_interp, std::fs::Permissions::from_mode(0o755))?;

        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "denyRead": [denied_interp],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        let probe = ProcProbe::ExecSuite {
            dir: state.abs_path("writable/exec_work"),
            denied_script: denied_interp.clone(),
        };
        ensure!(
            state.probe(&pol, probe)? == ProbeOutcome::Allowed,
            "execve / shebang recursion / denyRead interpreter suite failed"
        );
        let _ = std::fs::remove_dir_all(state.abs_path("writable/exec_work"));
        state.nodes.remove("writable/exec_work");
        let _ = std::fs::remove_file(denied_interp);
        Ok(())
    }

    fn mmap_and_signal_fault(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let case = FaultCase::sample(rng)?;
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        match case {
            FaultCase::MmapSuite => {
                state.host_mkdir("writable/mmap_work")?;
                let probe = ProcProbe::MmapSuite {
                    dir: state.abs_path("writable/mmap_work"),
                };
                ensure!(
                    state.probe(&pol, probe)? == ProbeOutcome::Allowed,
                    "mmap/mremap suite failed"
                );
                let _ = std::fs::remove_dir_all(state.abs_path("writable/mmap_work"));
                state.nodes.remove("writable/mmap_work");
            }
            FaultCase::SignalSuite => {
                ensure!(
                    state.probe(&pol, ProcProbe::SignalSuite)? == ProbeOutcome::Allowed,
                    "RT signal / thread routing / sigaltstack / mprotect SIGSEGV recovery failed"
                );
            }
            FaultCase::UnhandledSegv => {
                let segv_res = state.ctx.execute(&RunSpec::worker(
                    state.root(),
                    &pol,
                    &ExitProbe::UnhandledSegv.into(),
                    &state.ctx,
                )?)?;
                ensure!(
                    segv_res.status.code() == Some(139)
                        || segv_res.status.signal() == Some(libc::SIGSEGV),
                    "expected unhandled guest SIGSEGV to exit 139, got {} reply={}",
                    segv_res.status,
                    segv_res.stdout_str()
                );
            }
        }
        Ok(())
    }

    fn verify_daemon_mode(
        ctx: &SandboxContext,
        pol_file: &std::path::Path,
        mode: DaemonMode,
        expected_code: Option<i32>,
    ) -> anyhow::Result<()> {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};

        let child = Command::new(&ctx.exe)
            .arg("run")
            .args(ctx.shields.cli_args())
            .arg("-p")
            .arg(pol_file)
            .arg("--")
            .arg(&ctx.exe)
            .args(
                Probe::from(ExitProbe::Daemon { mode })
                    .argv()
                    .context("encode probe")?,
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawn daemon mode")?;
        let mut guard = TestChild(child);
        let child = &mut guard.0;

        let mut stdout = child.stdout.take().context("child stdout")?;
        let mut poll_fd = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut ready = [0_u8; 1];
        ensure!(
            unsafe { libc::poll(&raw mut poll_fd, 1, 5000) } > 0
                && stdout.read(&mut ready)? == 1
                && ready == [1],
            "daemon mode {mode:?} did not signal readiness"
        );

        if matches!(mode, DaemonMode::Cancel) {
            child.kill()?;
        } else if matches!(mode, DaemonMode::Term) {
            let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id())?);
            nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM)?;
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = child.try_wait().context("poll child")? {
                break st;
            }
            ensure!(
                Instant::now() < deadline,
                "broker hung in daemon mode {mode:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        if let Some(code) = expected_code {
            ensure!(
                status.code() == Some(code),
                "daemon mode {mode:?} exit status"
            );
        }
        ensure!(
            unsafe { libc::poll(&raw mut poll_fd, 1, 5000) } > 0 && stdout.read(&mut ready)? == 0,
            "double-forked daemon survived broker teardown in mode {mode:?}"
        );
        Ok(())
    }
}
