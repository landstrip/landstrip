// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{ProcessLimits, SeatbeltProfile};
use crate::host::NativeLaunch;
use crate::jobs::{Action, Control};
use crate::protocol::monitor::Call;
use crate::protocol::outcome::DoctorReport;
use anyhow::{Result, ensure};
use landstrip_sandbox::error::Error;
use nix::errno::Errno;
use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, killpg, sigaction};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork, setsid};
use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

const SIGNALS: [Signal; 5] = [
    Signal::SIGCHLD,
    Signal::SIGINT,
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

impl NativeLaunch<'_> {
    extern "C" fn handle_signal(_: libc::c_int) {}

    fn restore_signals(previous: &[(Signal, SigAction)], mask: SigSet) -> nix::Result<()> {
        let mut result = Ok(());
        for (signal, action) in previous {
            result = result.and(unsafe { sigaction(*signal, action) }.map(drop));
        }
        result.and(mask.thread_set_mask())
    }

    pub(crate) fn doctor() -> DoctorReport {
        DoctorReport::new(None, Self::probe())
    }

    fn probe() -> Result<()> {
        let status = NativeLaunch {
            cwd: Path::new("/"),
            tool: OsStr::new("/usr/bin/true"),
            args: &[],
            limits: None,
            monitor: &mut None,
            inherited_fds: Vec::new(),
        }
        .execute()?;
        ensure!(
            status == 0,
            "native process-group probe exited with status {status}"
        );
        Ok(())
    }

    pub(crate) fn execute(self) -> Result<i32> {
        self.supervise(None)
    }

    pub(super) fn supervise(self, profile: Option<&SeatbeltProfile>) -> Result<i32> {
        let mut signals = SigSet::empty();
        for signal in SIGNALS {
            signals.add(signal);
        }
        let old_mask = signals
            .thread_swap_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK)
            .map_err(io::Error::from)
            .map_err(Error::supervise)?;
        let mut previous = Vec::with_capacity(SIGNALS.len());
        let outcome = (|| -> io::Result<i32> {
            let queue = Kqueue::new()?;
            let mut events = SIGNALS.map(|signal| {
                KEvent::new(
                    signal as usize,
                    EventFilter::EVFILT_SIGNAL,
                    EvFlags::EV_ADD,
                    FilterFlag::empty(),
                    0,
                    0,
                )
            });
            queue.kevent(&events, &mut [], None)?;
            // Darwin discards SIGCHLD with the default disposition, even while blocked.
            let action = SigAction::new(
                SigHandler::Handler(Self::handle_signal),
                SaFlags::empty(),
                SigSet::empty(),
            );
            for signal in SIGNALS {
                previous.push((signal, unsafe { sigaction(signal, &action) }?));
            }
            let (reader, writer) = io::pipe()?;
            let inherited_fds: Vec<_> = self.inherited_fds.iter().map(AsRawFd::as_raw_fd).collect();
            match unsafe { fork() }? {
                ForkResult::Parent { child } => {
                    drop(writer);
                    drop(self.monitor.take());
                    drop(self.inherited_fds);
                    let code = ProcessGroup(child).supervise(signals, &queue, &mut events)?;
                    Control::check_startup(reader)?;
                    Ok(code)
                }
                ForkResult::Child => {
                    drop(reader);
                    let error =
                        self.exec_tool(old_mask, &previous, profile, &writer, &inherited_fds);
                    Control::report_failure(writer);
                    Call::from(&error).emit_with_fd(self.monitor.as_ref());
                    unsafe { libc::_exit(1) }
                }
            }
        })();
        let reset = Self::restore_signals(&previous, old_mask);
        outcome
            .and_then(|status| reset.map(|()| status).map_err(Into::into))
            .map_err(|error| Error::supervise(error).into())
    }

    fn exec_tool(
        &self,
        old_mask: SigSet,
        previous: &[(Signal, SigAction)],
        profile: Option<&SeatbeltProfile>,
        writer: &io::PipeWriter,
        inherited_fds: &[RawFd],
    ) -> anyhow::Error {
        let result = (|| {
            setsid()?;
            if let Some(limits) = self.limits {
                limits.apply_to_child();
            }
            self.prepare_fds(writer, inherited_fds)?;
            Ok::<_, anyhow::Error>(())
        })();
        let reset = Self::restore_signals(previous, old_mask);
        if let Err(error) = result.and(reset.map_err(Into::into)) {
            return Error::sandbox_setup(error.into_boxed_dyn_error()).into();
        }
        if let Some(profile) = profile
            && let Err(error) = profile.apply()
        {
            return error;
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
    fn supervise(self, signals: SigSet, queue: &Kqueue, events: &mut [KEvent]) -> io::Result<i32> {
        let observed = self.await_exit(signals, queue, events);
        if matches!(observed, Ok(false)) {
            return Err(Errno::ECHILD.into());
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
            _ => Err(Errno::EIO.into()),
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

    fn await_exit(
        &self,
        signals: SigSet,
        queue: &Kqueue,
        events: &mut [KEvent],
    ) -> io::Result<bool> {
        signals.thread_unblock()?;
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
                Ok(_) if unsafe { info.assume_init() }.si_pid != 0 => return Ok(true),
                Ok(_) => {}
                Err(Errno::EINTR) => continue,
                Err(Errno::ECHILD) => return Ok(false),
                Err(error) => return Err(error.into()),
            }
            if let Some(action) = Control::tick()? {
                self.send(match action {
                    Action::Terminate => Signal::SIGTERM,
                    Action::Kill => Signal::SIGKILL,
                })?;
            }
            let interval = Control::interval();
            let timeout = libc::timespec {
                tv_sec: interval.as_secs().cast_signed(),
                tv_nsec: interval.subsec_nanos().into(),
            };
            let count = match queue.kevent(&[], events, Some(timeout)) {
                Ok(count) => count,
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            };
            for event in &events[..count] {
                if event.flags().contains(EvFlags::EV_ERROR) {
                    return Err(io::Error::from_raw_os_error(
                        i32::try_from(event.data()).map_err(io::Error::other)?,
                    ));
                }
                let signal =
                    Signal::try_from(i32::try_from(event.ident()).map_err(io::Error::other)?)?;
                if signal != Signal::SIGCHLD {
                    Control::signal();
                    self.send(signal)?;
                }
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
