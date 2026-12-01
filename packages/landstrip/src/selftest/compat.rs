// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Compatibility with the host: a system call the policy does not concern
//! behaves in the sandbox as it does outside it. The reference is the same
//! probe run unsandboxed, so nothing here states what the kernel should do.

use super::context::{RunResult, RunSpec, SandboxContext};
use super::machine::{Require, ScenarioMachine};
use super::probe::{Probe, ProbeReply, SysCheck, SysProbe};
use super::state::SandboxState;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::platform::ResolvedLinuxBackend;
use hegel::TestCase;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use strum::VariantArray;

pub struct Compat {
    state: SandboxState,
}

impl ScenarioMachine for Compat {
    const STEPS: i64 = 1;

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
impl Compat {
    #[rule]
    fn host_parity(&mut self, _tc: TestCase) {
        const WORK: &str = "writable/compat";
        self.state.host_mkdir(WORK);
        let policy = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        let mut differences = Vec::new();
        for &check in SysCheck::VARIANTS {
            log::debug!("compat: compare {check}");
            let probe = Probe::from(SysProbe::Check {
                check,
                dir: self.state.abs_path(WORK),
            });
            let host = Self::observe(&Self::on_host(&self.state, &probe));
            let sandbox = Self::observe(&Self::in_sandbox(&self.state, &policy, &probe));
            if sandbox != host {
                let difference = format!("{check}: {sandbox} in the sandbox, {host} on the host");
                log::debug!("compat: {difference}");
                differences.push(difference);
            }
        }
        log::debug!("compat: compare syscall sweep");
        let sweep = Probe::from(SysProbe::Sweep);
        let host = Self::sweep(&Self::on_host(&self.state, &sweep));
        let sandbox = Self::sweep(&Self::in_sandbox(&self.state, &policy, &sweep));
        for (name, host) in &host {
            let sandbox = sandbox.get(name).map_or("is not reported", String::as_str);
            let agrees = match Self::ANSWERS.iter().find(|(answered, _)| answered == name) {
                Some((_, answer)) => sandbox == *answer,
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                None if name == "rseq"
                    && self.state.ctx.backend.resolve() == ResolvedLinuxBackend::Machine =>
                {
                    sandbox == "ENOSYS"
                }
                None => Self::kind(sandbox) == Self::kind(host),
            };
            if !agrees {
                let difference =
                    format!("syscall {name}: {sandbox} in the sandbox, {host} on the host");
                log::debug!("compat: {difference}");
                differences.push(difference);
            }
        }
        let _ = std::fs::remove_dir_all(self.state.abs_path(WORK));
        self.state.nodes.remove(WORK);
        assert!(
            differences.is_empty(),
            "{} differences from the host:\n    {}",
            differences.len(),
            differences.join("\n    ")
        );
    }

    #[invariant(always_run)]
    fn verify_invariants(&self, _tc: TestCase) {
        self.state.verify_invariants();
    }
}

impl Compat {
    /// What the sandbox answers whatever the host does. The `EPERM` ones
    /// reach files, the network, kernel subsystems, or host process state
    /// without a brokered path or address, or leave the namespaces and
    /// protections the sandbox runs in. `clone3` (and `rseq` on the `machine`
    /// backend) are refused so that the C library falls back cleanly.
    const ANSWERS: &[(&str, &str)] = &[
        ("io_uring_setup", "EPERM"),
        ("io_uring_enter", "EPERM"),
        ("io_uring_register", "EPERM"),
        ("io_setup", "EPERM"),
        ("io_destroy", "EPERM"),
        ("io_submit", "EPERM"),
        ("io_cancel", "EPERM"),
        ("io_getevents", "EPERM"),
        ("io_pgetevents", "EPERM"),
        ("unshare", "EPERM"),
        ("setns", "EPERM"),
        ("mount", "EPERM"),
        ("umount2", "EPERM"),
        ("pivot_root", "EPERM"),
        ("chroot", "EPERM"),
        ("move_mount", "EPERM"),
        ("fsopen", "EPERM"),
        ("fsconfig", "EPERM"),
        ("fsmount", "EPERM"),
        ("fspick", "EPERM"),
        ("open_tree", "EPERM"),
        ("open_tree_attr", "EPERM"),
        ("mount_setattr", "EPERM"),
        ("statmount", "EPERM"),
        ("listmount", "EPERM"),
        ("name_to_handle_at", "EPERM"),
        ("open_by_handle_at", "EPERM"),
        ("fanotify_init", "EPERM"),
        ("fanotify_mark", "EPERM"),
        ("quotactl", "EPERM"),
        ("quotactl_fd", "EPERM"),
        ("acct", "EPERM"),
        ("swapon", "EPERM"),
        ("swapoff", "EPERM"),
        ("sethostname", "EPERM"),
        ("setdomainname", "EPERM"),
        ("syslog", "EPERM"),
        ("init_module", "EPERM"),
        ("finit_module", "EPERM"),
        ("delete_module", "EPERM"),
        ("kexec_load", "EPERM"),
        ("kexec_file_load", "EPERM"),
        ("ioperm", "EPERM"),
        ("iopl", "EPERM"),
        ("bpf", "EPERM"),
        ("perf_event_open", "EPERM"),
        ("userfaultfd", "EPERM"),
        ("seccomp", "EPERM"),
        ("landlock_create_ruleset", "EPERM"),
        ("landlock_add_rule", "EPERM"),
        ("landlock_restrict_self", "EPERM"),
        ("pidfd_getfd", "EPERM"),
        ("process_vm_readv", "EPERM"),
        ("process_vm_writev", "EPERM"),
        ("process_madvise", "EPERM"),
        ("process_mrelease", "EPERM"),
        ("add_key", "EPERM"),
        ("request_key", "EPERM"),
        ("keyctl", "EPERM"),
        ("lsm_get_self_attr", "EPERM"),
        ("lsm_set_self_attr", "EPERM"),
        ("lsm_list_modules", "EPERM"),
        ("clone3", "ENOSYS"),
    ];
    const SWEEP_LIMIT: Duration = Duration::from_mins(2);

    fn on_host(state: &SandboxState, probe: &Probe) -> RunResult {
        let args = probe.argv().require("encode probe");
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        state.ctx.run_subcommand(&args, None, &[])
    }

    fn in_sandbox(state: &SandboxState, policy: &[Value], probe: &Probe) -> RunResult {
        let mut spec = RunSpec::worker(&state.root, policy, probe, &state.ctx);
        spec.timeout = Self::SWEEP_LIMIT;
        state.ctx.execute(&spec)
    }

    /// What a probe saw, in words that read after its name.
    fn observe(result: &RunResult) -> String {
        match ProbeReply::try_from(result) {
            Ok(ProbeReply::Allowed { output }) if output.is_empty() => "succeeds".to_owned(),
            Ok(ProbeReply::Allowed { output }) => {
                String::from_utf8_lossy(&output).trim().to_owned()
            }
            Ok(ProbeReply::Denied { errno }) => format!("is denied (errno {errno:?})"),
            Ok(ProbeReply::Broken { reason }) => format!("fails ({reason})"),
            Err(_) => format!(
                "ends without a reply (exit {}, signal {:?}, stderr {:?})",
                result.code,
                result.signal,
                result.stderr.trim()
            ),
        }
    }

    /// Which error a call with invalid arguments reports depends on the
    /// order its arguments are checked in, so only the kind of outcome is
    /// compared: whether the call exists, and whether it fails.
    fn kind(outcome: &str) -> &str {
        let is_errno = outcome.starts_with('E') || outcome.starts_with("errno ");
        if is_errno && outcome != "ENOSYS" {
            "fails"
        } else {
            outcome
        }
    }

    fn sweep(result: &RunResult) -> BTreeMap<String, String> {
        let outcomes = ProbeReply::try_from(result)
            .require("system call sweep reply")
            .into_output();
        serde_json::from_slice::<Vec<(String, String)>>(&outcomes)
            .map(BTreeMap::from_iter)
            .require("decode the system call sweep")
    }
}
