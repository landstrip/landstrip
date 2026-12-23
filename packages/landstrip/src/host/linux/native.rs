// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::instance::{HostLaunch, HostPayload, HostRequest};
use super::namespace::{self, NamespaceChild, mount_procfs};
use super::placement::PlacementReport;
use super::supervision::HostSupervisor;
use crate::error::Error;
use crate::host::{NativeLaunch, posix::fd::close_inherited_fds};
use crate::protocol::monitor::Call;
use crate::protocol::outcome::DoctorReport;
use anyhow::Result;
use nix::mount::MsFlags;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

impl NativeLaunch<'_> {
    pub(crate) fn doctor() -> DoctorReport {
        let probe = namespace::probe();
        DoctorReport::new(None, PlacementReport::probe(), probe)
    }

    pub(crate) fn execute(self) -> Result<i32> {
        let limits = self.limits;
        HostRequest {
            shield: None,
            program: self.tool,
            limits: limits.as_ref(),
        }
        .run(self)
    }

    fn exec_tool(&self, child: NamespaceChild) -> Result<()> {
        child
            .spawn_tool(&[], || mount_procfs("/proc", MsFlags::empty()))
            .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        close_inherited_fds(
            self.monitor.map(AsRawFd::as_raw_fd).as_slice(),
            self.inherited_fds,
        )
        .map_err(Error::supervise)?;
        let error = Command::new(self.tool)
            .args(self.args)
            .current_dir(self.cwd)
            .exec();
        Err(Error::launch(self.tool, error).into())
    }
}

impl HostPayload for NativeLaunch<'_> {
    fn exec(self, child: NamespaceChild) -> ! {
        if let Err(error) = self.exec_tool(child) {
            Call::from(&error).emit_with_fd(self.monitor);
        }
        unsafe { libc::_exit(1) }
    }

    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32> {
        launch.admit(|supervisor| supervisor.wait([]).map(HostSupervisor::exit_code))
    }
}
