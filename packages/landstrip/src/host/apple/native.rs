// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::error::Error;
use crate::host::{NativeLaunch, posix::fd::close_inherited_fds};
use crate::protocol::monitor::Call;
use crate::protocol::outcome::DoctorReport;
use anyhow::{Result, ensure};
use nix::errno::Errno;
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, killpg, sigaction};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork, setsid};
use std::ffi::OsStr;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

extern "C" fn handle_sigchld(_: libc::c_int) {}

impl NativeLaunch<'_> {
    pub(crate) fn doctor() -> DoctorReport {
        DoctorReport::new(None, Self::probe())
    }

    fn probe() -> Result<()> {
        let status = Self {
            cwd: Path::new("/"),
            tool: OsStr::new("/usr/bin/true"),
            args: &[],
            limits: None,
            monitor: None,
            inherited_fds: &[],
        }
        .execute()?;
        ensure!(
            status == 0,
            "native process-group probe exited with status {status}"
        );
        Ok(())
    }

    pub(crate) fn execute(self) -> Result<i32> {
        let mut signals = SigSet::empty();
        for signal in [
            Signal::SIGCHLD,
            Signal::SIGINT,
            Signal::SIGTERM,
            Signal::SIGHUP,
            Signal::SIGQUIT,
        ] {
            signals.add(signal);
        }
        let old_mask = signals
            .thread_swap_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK)
            .map_err(io::Error::from)
            .map_err(Error::supervise)?;
        let outcome = (|| {
            // Darwin discards SIGCHLD with the default disposition, even while blocked.
            let action = SigAction::new(
                SigHandler::Handler(handle_sigchld),
                SaFlags::empty(),
                SigSet::empty(),
            );
            let old_action = unsafe { sigaction(Signal::SIGCHLD, &action) }?;
            let outcome = match unsafe { fork() } {
                Ok(ForkResult::Parent { child }) => ProcessGroup(child).supervise(signals),
                Ok(ForkResult::Child) => {
                    let error = self.exec_tool(old_mask, &old_action);
                    Call::from(&error).emit_with_fd(self.monitor);
                    unsafe { libc::_exit(1) }
                }
                Err(error) => Err(error),
            };
            let reset_action = unsafe { sigaction(Signal::SIGCHLD, &old_action) };
            outcome.and_then(|status| reset_action.map(|_| status))
        })();
        let reset_mask = old_mask.thread_set_mask();
        outcome
            .and_then(|status| reset_mask.map(|()| status))
            .map_err(io::Error::from)
            .map_err(|error| Error::supervise(error).into())
    }

    fn exec_tool(&self, old_mask: SigSet, old_action: &SigAction) -> anyhow::Error {
        let result = (|| {
            setsid()?;
            if let Some(limits) = self.limits {
                limits.apply_to_child();
            }
            close_inherited_fds(
                self.monitor.map(AsRawFd::as_raw_fd).as_slice(),
                self.inherited_fds,
            )?;
            Ok::<_, anyhow::Error>(())
        })();
        let reset_action = unsafe { sigaction(Signal::SIGCHLD, old_action) };
        let reset_mask = old_mask.thread_set_mask();
        if let Err(error) = result
            .and(reset_action.map_err(Into::into))
            .and(reset_mask.map_err(Into::into))
        {
            return Error::sandbox_setup(error.into_boxed_dyn_error()).into();
        }
        let error = Command::new(self.tool)
            .args(self.args)
            .current_dir(self.cwd)
            .exec();
        Error::launch(self.tool, error).into()
    }
}

struct ProcessGroup(Pid);

impl ProcessGroup {
    fn supervise(self, signals: SigSet) -> nix::Result<i32> {
        let observed = self.await_exit(signals);
        if observed == Err(Errno::ECHILD) {
            return Err(Errno::ECHILD);
        }
        let cleanup = match self.send(Signal::SIGKILL) {
            // Darwin can report EPERM for a group containing only its zombie leader.
            Err(Errno::EPERM) if observed.is_ok() && self.has_only_leader() => Ok(()),
            result => result,
        };
        let status = loop {
            match waitpid(self.0, None) {
                Err(Errno::EINTR) => {}
                status => break status,
            }
        };
        observed?;
        cleanup?;
        match status? {
            WaitStatus::Exited(_, code) => Ok(code),
            WaitStatus::Signaled(_, signal, _) => Ok(128 + signal as i32),
            _ => Err(Errno::EIO),
        }
    }

    fn has_only_leader(&self) -> bool {
        // Two slots distinguish a singleton from a truncated list.
        let mut members: [libc::pid_t; 2] = [0; 2];
        let Ok(bytes) = libc::c_int::try_from(size_of_val(&members)) else {
            return false;
        };
        let count =
            unsafe { libc::proc_listpgrppids(self.0.as_raw(), members.as_mut_ptr().cast(), bytes) };
        count == 1 && members[0] == self.0.as_raw()
    }

    fn await_exit(&self, signals: SigSet) -> nix::Result<()> {
        loop {
            let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
            let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.0.as_raw().cast_unsigned(),
                    info.as_mut_ptr(),
                    flags,
                )
            };
            match Errno::result(result) {
                Ok(_) if unsafe { info.assume_init() }.si_pid != 0 => return Ok(()),
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error),
            }
            let signal = signals.wait()?;
            if signal != Signal::SIGCHLD {
                self.send(signal)?;
            }
        }
    }

    fn send(&self, signal: Signal) -> nix::Result<()> {
        match killpg(self.0, signal) {
            Err(Errno::ESRCH) => match kill(self.0, signal) {
                Err(Errno::ESRCH) => Ok(()),
                result => result,
            },
            result => result,
        }
    }
}
