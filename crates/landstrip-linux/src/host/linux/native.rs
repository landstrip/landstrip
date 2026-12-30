// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Unshielded execution inside namespaces.

use super::instance::{HostLaunch, HostPayload, HostRequest};
use super::namespace::{self, NamespaceChild, mount_procfs};
use super::supervision::HostSupervisor;
use anyhow::Result;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::monitor::{Event, Monitor};
use landstrip_sandbox::shield::ShieldOrder;
use nix::mount::MsFlags;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::PipeWriter;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Execution without a shield, in namespaces that only end the process tree.
pub struct Native;

impl Native {
    /// Checks that the kernel supports the namespaces used by unshielded
    /// execution.
    ///
    /// # Errors
    ///
    /// Returns an error when required namespace support is unavailable.
    pub fn probe(_monitor: &'static dyn Monitor) -> Result<()> {
        namespace::Launch::probe()
    }

    /// Executes the payload in namespaces without a shield.
    ///
    /// # Errors
    ///
    /// Returns an error when namespace setup, supervision, or launch fails.
    pub fn execute(mut launch: LaunchRequest<'_>) -> Result<i32> {
        let limits = launch.limits;
        HostRequest {
            shields: ShieldOrder::NATIVE,
            program: launch.tool,
            limits: limits.as_ref(),
            control: launch.control,
        }
        .run(std::mem::take(&mut launch.inherited_fds), launch)
    }

    fn exec_tool(
        launch: &LaunchRequest<'_>,
        child: NamespaceChild,
        writer: &PipeWriter,
        inherited_fds: &[RawFd],
    ) -> Result<()> {
        child
            .spawn_tool(&[], || mount_procfs("/proc", MsFlags::empty()))
            .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        launch
            .prepare_fds(writer, inherited_fds)
            .map_err(Error::supervise)?;
        let error = Self::command(launch.tool, launch.args, launch.environment.as_ref())
            .current_dir(launch.cwd)
            .exec();
        Err(Error::launch(launch.tool, error).into())
    }

    /// Creates the command used to execute the unshielded payload.
    #[must_use]
    pub fn command(
        tool: &OsStr,
        args: &[OsString],
        environment: Option<&BTreeMap<String, String>>,
    ) -> Command {
        let mut command = Command::new(tool);
        command.args(args);
        if let Some(environment) = environment {
            command.env_clear().envs(environment);
        }
        command
    }
}

impl HostPayload for LaunchRequest<'_> {
    fn exec(self, child: NamespaceChild, startup: PipeWriter, inherited_fds: &[RawFd]) -> ! {
        if let Err(error) = Native::exec_tool(&self, child, &startup, inherited_fds) {
            Self::report_failure(startup);
            self.link().emit(&Event::Failure(&error));
        }
        unsafe { libc::_exit(1) }
    }

    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32> {
        drop(self.environment);
        launch.admit(|supervisor| supervisor.wait([]).map(HostSupervisor::exit_code))
    }
}
