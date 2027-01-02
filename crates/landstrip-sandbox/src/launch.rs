// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! What a launcher asks of a sandbox.

use crate::control::Control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::descriptors::Retained;
use crate::error;
use crate::monitor::Monitor;
#[cfg(unix)]
use crate::monitor::MonitorLink;
use crate::policy::AccessPolicy;
use crate::resources::ResourceLimits;
#[cfg(any(linux_supported, target_os = "macos"))]
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

/// A backend that enforces an access policy on a process tree.
pub trait Sandbox {
    /// Checks that the host can run this sandbox. The process must be single
    /// threaded.
    ///
    /// # Errors
    ///
    /// Returns an error if the host lacks a required feature.
    fn probe(&self, monitor: &'static dyn Monitor) -> anyhow::Result<()>;

    /// Checks that this sandbox can enforce `policy`.
    ///
    /// # Errors
    ///
    /// Returns the rule the sandbox does not support.
    fn validate(&self, policy: &AccessPolicy) -> error::Result<()>;

    /// Runs a tool under `policy` and returns its exit code. The process must
    /// be single threaded.
    ///
    /// # Errors
    ///
    /// Returns an error if the sandbox cannot be set up or supervised.
    fn execute(&self, policy: &AccessPolicy, launch: LaunchRequest<'_>) -> anyhow::Result<i32>;
}

/// The tool to run, and everything it runs with except its policy.
pub struct LaunchRequest<'a> {
    pub cwd: &'a Path,
    pub tool: &'a OsStr,
    pub args: &'a [OsString],
    pub limits: Option<ResourceLimits>,
    pub control: &'a dyn Control,
    #[cfg(unix)]
    pub monitor: &'static dyn Monitor,
    /// The stream to the monitor. A backend that no longer needs it in the
    /// launcher takes it, which leaves standard error for later failures.
    #[cfg(unix)]
    pub monitor_stream: &'a mut Option<OwnedFd>,
    /// Descriptors the tool keeps.
    #[cfg(unix)]
    pub inherited_fds: Vec<OwnedFd>,
    /// Replaces the environment of the launcher.
    #[cfg(any(linux_supported, target_os = "macos"))]
    pub environment: Option<BTreeMap<String, String>>,
}

#[cfg(unix)]
impl LaunchRequest<'_> {
    /// The monitor with the stream that is still open in this process.
    #[must_use]
    pub fn link(&self) -> MonitorLink<'_> {
        MonitorLink::new(self.monitor, self.monitor_stream.as_ref().map(AsFd::as_fd))
    }

    /// Reports from a forked child that it could not start the tool.
    pub fn report_failure(mut startup: io::PipeWriter) {
        use std::io::Write;
        if let Err(error) = startup.write_all(&[1]) {
            tracing::error!(%error, "report launch failure");
        }
    }

    /// Records a failure that the child reported. The child must have exited.
    ///
    /// # Errors
    ///
    /// Returns an error if the startup pipe is unreadable.
    pub fn check_startup(control: &dyn Control, startup: io::PipeReader) -> io::Result<()> {
        use std::io::Read;
        if io::copy(&mut startup.take(1), &mut io::sink())? != 0 {
            control.launch_failed();
        }
        Ok(())
    }

    /// Closes every descriptor in a forked child that the tool must not
    /// reach. The startup pipe and the monitor stream stay open until exec.
    ///
    /// # Errors
    ///
    /// Returns an error if an inherited descriptor is invalid or a descriptor
    /// cannot be closed.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn prepare_fds(&self, startup: &io::PipeWriter, inherited: &[RawFd]) -> io::Result<()> {
        let startup = startup.as_raw_fd();
        let until_exec: &[_] = match self.monitor_stream.as_ref() {
            Some(stream) => &[startup, stream.as_raw_fd()],
            None => &[startup],
        };
        Retained {
            until_exec,
            inherited,
        }
        .close_others()
    }
}
