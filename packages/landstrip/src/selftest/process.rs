// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::{RunSpec, SandboxContext};
use super::machine::{Require, ScenarioMachine};
use super::probe::{DaemonMode, ExitProbe, Probe, ProbeOutcome, ProcProbe};
use super::state::SandboxState;
use hegel::{DefaultGenerator, TestCase, generators as gs};
use serde_json::json;
use std::os::unix::process::ExitStatusExt;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, DefaultGenerator)]
enum LifetimeCase {
    DaemonExit,
    DaemonTerm,
    DaemonCancel,
    OrphanStorm,
}

#[derive(Clone, Copy, Debug, DefaultGenerator)]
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

pub struct Process {
    state: SandboxState,
}

impl ScenarioMachine for Process {
    const STEPS: i64 = 7;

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
impl Process {
    #[rule]
    fn signal_and_uring_isolation(&mut self, _tc: TestCase) {
        let pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowNetwork": true }
        })];
        assert_eq!(
            self.state.probe(&pol, ProcProbe::SignalIsolation),
            ProbeOutcome::Allowed,
            "signal/tgkill/io_uring isolation check failed"
        );
    }

    #[rule]
    fn namespace_isolation(&mut self, _tc: TestCase) {
        let pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": {}
        })];
        let probe = ProcProbe::NamespaceIsolation {
            host_pid: std::process::id(),
        };
        assert_eq!(
            self.state.probe(&pol, probe),
            ProbeOutcome::Allowed,
            "PID/procfs namespace isolation check failed"
        );
        let shield = self.state.ctx.shield;
        for probe in [
            ProcProbe::GroupIsolation {
                shield,
                signal: false,
            },
            ProcProbe::GroupIsolation {
                shield,
                signal: true,
            },
            ProcProbe::IoPriorityIsolation {
                shield,
                user: false,
            },
            ProcProbe::IoPriorityIsolation { shield, user: true },
        ] {
            let probe = Probe::from(probe);
            let argv = probe.argv().require("encode probe");
            let argv: Vec<_> = argv.iter().map(String::as_str).collect();
            let result = self
                .state
                .ctx
                .run_subcommand(&argv, None, &[])
                .require("run subcommand");
            assert_eq!(
                ProbeOutcome::try_from(&result).require("outside sentinel"),
                ProbeOutcome::Allowed,
                "outside sentinel failed for {probe:?}"
            );
        }
    }

    #[rule]
    fn daemon_and_orphan_lifetime(&mut self, tc: TestCase) {
        let case = tc.draw(gs::default::<LifetimeCase>());
        let pol_file = self.state.root().join("writable/lifetime_pol.json");
        let pol_json = json!({
            "filesystem": { "allowRead": ["/"], "allowWrite": ["/dev/null"] },
            "network": { "allowNetwork": true }
        });
        let _ = std::fs::write(&pol_file, pol_json.to_string());

        match case {
            LifetimeCase::DaemonExit => Self::verify_daemon_mode(
                &self.state.ctx,
                &pol_file,
                DaemonMode::Exit,
                Some(ExitProbe::DAEMON_EXIT),
            ),
            LifetimeCase::DaemonTerm => Self::verify_daemon_mode(
                &self.state.ctx,
                &pol_file,
                DaemonMode::Term,
                Some(ExitProbe::TERM_EXIT),
            ),
            LifetimeCase::DaemonCancel => {
                Self::verify_daemon_mode(&self.state.ctx, &pol_file, DaemonMode::Cancel, None);
            }
            LifetimeCase::OrphanStorm => {
                let orphan_pol = vec![pol_json];
                let orphan_res = self
                    .state
                    .ctx
                    .execute(
                        &RunSpec::worker(
                            self.state.root(),
                            &orphan_pol,
                            &ExitProbe::OrphanStorm.into(),
                            &self.state.ctx,
                        )
                        .require("build worker request"),
                    )
                    .require("execute sandbox");
                assert_eq!(
                    orphan_res.status.code(),
                    Some(ExitProbe::ORPHAN_EXIT),
                    "orphan storm foreground exit mismatch: {}",
                    orphan_res.stderr
                );
            }
        }
    }

    #[rule]
    fn exec_and_shebang(&mut self, _tc: TestCase) {
        use std::os::unix::fs::PermissionsExt;

        self.state.host_mkdir("writable/exec_work");
        let denied_interp = self.state.abs_path("vault/denied_interp.sh");
        let _ = std::fs::write(&denied_interp, b"#!/bin/sh\nexit 0\n");
        let _ = std::fs::set_permissions(&denied_interp, std::fs::Permissions::from_mode(0o755));

        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "denyRead": [denied_interp],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        let probe = ProcProbe::ExecSuite {
            dir: self.state.abs_path("writable/exec_work"),
            denied_script: denied_interp.clone(),
        };
        assert_eq!(
            self.state.probe(&pol, probe),
            ProbeOutcome::Allowed,
            "execve / shebang recursion / denyRead interpreter suite failed"
        );
        let _ = std::fs::remove_dir_all(self.state.abs_path("writable/exec_work"));
        self.state.nodes.remove("writable/exec_work");
        let _ = std::fs::remove_file(denied_interp);
    }

    #[rule]
    fn mmap_and_signal_fault(&mut self, tc: TestCase) {
        let case = tc.draw(gs::default::<FaultCase>());
        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        match case {
            FaultCase::MmapSuite => {
                self.state.host_mkdir("writable/mmap_work");
                let probe = ProcProbe::MmapSuite {
                    dir: self.state.abs_path("writable/mmap_work"),
                };
                assert_eq!(
                    self.state.probe(&pol, probe),
                    ProbeOutcome::Allowed,
                    "mmap/mremap suite failed"
                );
                let _ = std::fs::remove_dir_all(self.state.abs_path("writable/mmap_work"));
                self.state.nodes.remove("writable/mmap_work");
            }
            FaultCase::SignalSuite => {
                assert_eq!(
                    self.state.probe(&pol, ProcProbe::SignalSuite),
                    ProbeOutcome::Allowed,
                    "RT signal / thread routing / sigaltstack / mprotect SIGSEGV recovery failed"
                );
            }
            FaultCase::UnhandledSegv => {
                let segv_res = self
                    .state
                    .ctx
                    .execute(
                        &RunSpec::worker(
                            self.state.root(),
                            &pol,
                            &ExitProbe::UnhandledSegv.into(),
                            &self.state.ctx,
                        )
                        .require("build worker request"),
                    )
                    .require("execute sandbox");
                assert!(
                    segv_res.status.code() == Some(139)
                        || segv_res.status.signal() == Some(libc::SIGSEGV),
                    "expected unhandled guest SIGSEGV to exit 139, got {} reply={}",
                    segv_res.status,
                    segv_res.stdout_str()
                );
            }
        }
    }

    #[invariant(always_run)]
    fn verify_invariants(&self, _tc: TestCase) {
        self.state.verify_invariants();
    }
}

impl Process {
    fn verify_daemon_mode(
        ctx: &SandboxContext,
        pol_file: &std::path::Path,
        mode: DaemonMode,
        expected_code: Option<i32>,
    ) {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};

        let child = Command::new(&ctx.exe)
            .arg("run")
            .args(ctx.shield.cli_args())
            .arg("-p")
            .arg(pol_file)
            .arg("--")
            .arg(&ctx.exe)
            .args(
                Probe::from(ExitProbe::Daemon { mode })
                    .argv()
                    .require("encode probe"),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .require("spawn daemon mode");

        let mut guard = TestChild(child);
        let child = &mut guard.0;
        let mut stdout = child.stdout.take().require("child stdout");
        let mut poll_fd = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut ready = [0_u8; 1];
        assert!(
            unsafe { libc::poll(&raw mut poll_fd, 1, 5000) } > 0
                && stdout.read(&mut ready).ok() == Some(1)
                && ready == [1],
            "daemon mode {mode:?} did not signal readiness"
        );

        if matches!(mode, DaemonMode::Cancel) {
            let _ = child.kill();
        } else if matches!(mode, DaemonMode::Term)
            && let Ok(pid) = i32::try_from(child.id())
        {
            unsafe {
                let _ = libc::kill(pid, libc::SIGTERM);
            }
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = child.try_wait().require("poll child") {
                break st;
            }
            assert!(
                Instant::now() < deadline,
                "broker hung in daemon mode {mode:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        if let Some(code) = expected_code {
            assert_eq!(
                status.code(),
                Some(code),
                "daemon mode {mode:?} exit status"
            );
        }
        assert!(
            unsafe { libc::poll(&raw mut poll_fd, 1, 5000) } > 0
                && stdout.read(&mut ready).ok() == Some(0),
            "double-forked daemon survived broker teardown in mode {mode:?}"
        );
    }
}
