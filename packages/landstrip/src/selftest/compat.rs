// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Compatibility with the host: a system call the policy does not concern
//! behaves in the sandbox as it does outside it. The reference is the same
//! probe run unsandboxed, so nothing here states what the kernel should do.

use super::context::{RunResult, RunSpec, SandboxContext};
use super::machine::sandbox;
use super::probe::{Probe, ProbeReply, SysCheck, SysProbe};
use super::state::SandboxState;
#[cfg(linux_supported)]
use anyhow::{Context, ensure};
use fastrand::Rng;
#[cfg(linux_supported)]
use landstrip_sandbox::shield::Shield;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use strum::VariantArray;

sandbox! {
    Compat, 1,
    host_parity,
}

impl Compat {
    fn host_parity(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        const WORK: &str = "writable/compat";
        state.host_mkdir(WORK)?;
        let policy = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        let mut differences = Vec::new();
        for &check in SysCheck::VARIANTS {
            tracing::debug!(%check, "compare host behavior");
            let probe = Probe::from(SysProbe::Check {
                check,
                dir: state.abs_path(WORK),
            });
            let host = Self::observe(&Self::on_host(state, &probe)?);
            let sandbox = Self::observe(&Self::in_sandbox(state, &policy, &probe)?);
            if sandbox != host {
                let difference = format!("{check}: {sandbox} in the sandbox, {host} on the host");
                tracing::debug!(%difference, "host behavior differs");
                differences.push(difference);
            }
        }
        tracing::debug!("compare syscall sweep");
        let sweep = Probe::from(SysProbe::Sweep);
        let host = Self::sweep(&Self::on_host(state, &sweep)?)?;
        let sandbox = Self::sweep(&Self::in_sandbox(state, &policy, &sweep)?)?;
        for (name, host) in &host {
            let sandbox = sandbox.get(name).map_or("is not reported", String::as_str);
            let agrees = match name.as_str() {
                "clone3" => sandbox == "ENOSYS",
                #[cfg(linux_supported)]
                "rseq" if state.ctx.shields.layers() != [Shield::Container] => sandbox == "ENOSYS",
                name if Self::REFUSED.contains(&name) => sandbox == "EPERM",
                _ => Self::kind(sandbox) == Self::kind(host),
            };
            if !agrees {
                let difference =
                    format!("syscall {name}: {sandbox} in the sandbox, {host} on the host");
                tracing::debug!(%difference, "syscall sweep differs");
                differences.push(difference);
            }
        }
        let _ = std::fs::remove_dir_all(state.abs_path(WORK));
        state.nodes.remove(WORK);
        ensure!(
            differences.is_empty(),
            "{} differences from the host:\n    {}",
            differences.len(),
            differences.join("\n    ")
        );
        Ok(())
    }

    /// What the sandbox answers whatever the host does. The `EPERM` ones
    /// reach files, the network, kernel subsystems, or host process state
    /// without a brokered path or address, or leave the namespaces and
    /// protections the sandbox runs in. `clone3` (and `rseq` on the `machine`
    /// shield) are refused so that the C library falls back cleanly.
    const REFUSED: &[&str] = &[
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "io_setup",
        "io_destroy",
        "io_submit",
        "io_cancel",
        "io_getevents",
        "io_pgetevents",
        "unshare",
        "setns",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "move_mount",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "open_tree",
        "open_tree_attr",
        "mount_setattr",
        "statmount",
        "listmount",
        "name_to_handle_at",
        "open_by_handle_at",
        "fanotify_init",
        "fanotify_mark",
        "quotactl",
        "quotactl_fd",
        "acct",
        "swapon",
        "swapoff",
        "sethostname",
        "setdomainname",
        "syslog",
        "init_module",
        "finit_module",
        "delete_module",
        "kexec_load",
        "kexec_file_load",
        "ioperm",
        "iopl",
        "bpf",
        "perf_event_open",
        "userfaultfd",
        "seccomp",
        "landlock_create_ruleset",
        "landlock_add_rule",
        "landlock_restrict_self",
        "pidfd_getfd",
        "process_vm_readv",
        "process_vm_writev",
        "process_madvise",
        "process_mrelease",
        "add_key",
        "request_key",
        "keyctl",
        "lsm_get_self_attr",
        "lsm_set_self_attr",
        "lsm_list_modules",
    ];
    const SWEEP_LIMIT: Duration = Duration::from_mins(2);

    fn on_host(state: &SandboxState, probe: &Probe) -> anyhow::Result<RunResult> {
        let args = probe.argv().context("encode probe")?;
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        state.ctx.run_subcommand(&args, None, &[])
    }

    fn in_sandbox(
        state: &SandboxState,
        policy: &[Value],
        probe: &Probe,
    ) -> anyhow::Result<RunResult> {
        let mut spec = RunSpec::worker(state.root(), policy, probe, &state.ctx)?;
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
                "ends without a reply ({}, stderr {:?})",
                result.status,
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

    fn sweep(result: &RunResult) -> anyhow::Result<BTreeMap<String, String>> {
        let outcomes = ProbeReply::try_from(result)
            .context("system call sweep reply")?
            .into_output();
        serde_json::from_slice::<Vec<(String, String)>>(&outcomes)
            .map(BTreeMap::from_iter)
            .context("decode the system call sweep")
    }
}
