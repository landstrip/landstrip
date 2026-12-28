// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::SeatbeltProfile;
use anyhow::{Result, ensure};
use landstrip_sandbox::control::{Action, Control, POLL_INTERVAL, Unsupervised};
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::monitor::{Event, Monitor};
use landstrip_sandbox::resources::ResourceLimits;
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
use std::time::{Duration, Instant};

const SIGNALS: [Signal; 5] = [
    Signal::SIGCHLD,
    Signal::SIGINT,
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGQUIT,
];

/// Execution without a shield, in a process group of its own.
pub struct Native;

impl Native {
    extern "C" fn handle_signal(_: libc::c_int) {}

    fn restore_signals(previous: &[(Signal, SigAction)], mask: SigSet) -> nix::Result<()> {
        let mut result = Ok(());
        for (signal, action) in previous {
            result = result.and(unsafe { sigaction(*signal, action) }.map(drop));
        }
        result.and(mask.thread_set_mask())
    }

    /// Probes unshielded process-group execution with `/usr/bin/true`.
    ///
    /// # Errors
    ///
    /// Returns an error when the probe process cannot be started or exits
    /// with a nonzero status.
    pub fn probe(monitor: &'static dyn Monitor) -> Result<()> {
        let status = Self::execute(LaunchRequest {
            cwd: Path::new("/"),
            tool: OsStr::new("/usr/bin/true"),
            args: &[],
            limits: None,
            control: &Unsupervised,
            monitor,
            monitor_stream: &mut None,
            inherited_fds: Vec::new(),
        })?;
        ensure!(
            status == 0,
            "native process-group probe exited with status {status}"
        );
        Ok(())
    }

    /// Executes a launch without a Seatbelt profile.
    ///
    /// # Errors
    ///
    /// Returns an error when the child cannot be forked, prepared, or
    /// supervised.
    pub fn execute(launch: LaunchRequest<'_>) -> Result<i32> {
        Self::supervise(launch, None)
    }

    pub(super) fn supervise(
        launch: LaunchRequest<'_>,
        profile: Option<SeatbeltProfile>,
    ) -> Result<i32> {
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
            let inherited_fds: Vec<_> = launch
                .inherited_fds
                .iter()
                .map(AsRawFd::as_raw_fd)
                .collect();
            match unsafe { fork() }? {
                ForkResult::Parent { child } => {
                    drop(writer);
                    drop(launch.monitor_stream.take());
                    drop(launch.inherited_fds);
                    drop(inherited_fds);
                    drop(profile);
                    let code = ProcessGroup {
                        leader: child,
                        control: launch.control,
                    }
                    .supervise(signals, &queue, &mut events)?;
                    LaunchRequest::check_startup(launch.control, reader)?;
                    Ok(code)
                }
                ForkResult::Child => {
                    drop(reader);
                    let error = Self::exec_tool(
                        &launch,
                        old_mask,
                        &previous,
                        profile.as_ref(),
                        &writer,
                        &inherited_fds,
                    );
                    LaunchRequest::report_failure(writer);
                    launch.link().emit(&Event::Failure(&error));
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
        launch: &LaunchRequest<'_>,
        old_mask: SigSet,
        previous: &[(Signal, SigAction)],
        profile: Option<&SeatbeltProfile>,
        writer: &io::PipeWriter,
        inherited_fds: &[RawFd],
    ) -> anyhow::Error {
        let result = (|| {
            setsid()?;
            if let Some(limits) = launch.limits {
                apply_limits(limits);
            }
            launch.prepare_fds(writer, inherited_fds)?;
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
        let error = Command::new(launch.tool)
            .args(launch.args)
            .current_dir(launch.cwd)
            .exec();
        Error::launch(launch.tool, error).into()
    }
}

struct ProcessGroup<'a> {
    leader: Pid,
    control: &'a dyn Control,
}

enum LeaderExit {
    Observed,
    NoChild,
}

impl ProcessGroup<'_> {
    fn supervise(self, signals: SigSet, queue: &Kqueue, events: &mut [KEvent]) -> io::Result<i32> {
        let observed = self.await_exit(signals, queue, events);
        if matches!(observed, Ok(LeaderExit::NoChild)) {
            return Err(Errno::ECHILD.into());
        }
        let cleanup = match self.send(Signal::SIGKILL) {
            // Darwin can report EPERM for a group containing only its zombie leader.
            Err(Errno::EPERM) if observed.is_ok() && self.has_only_leader() => Ok(()),
            result => result,
        };
        let status = loop {
            match waitpid(self.leader, None) {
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
        // Exiting descendants can remain listed after killpg stops seeing them.
        let deadline = Instant::now() + POLL_INTERVAL;
        loop {
            let count = unsafe {
                libc::proc_listpgrppids(self.leader.as_raw(), members.as_mut_ptr().cast(), bytes)
            };
            match count {
                1 => return members[0] == self.leader.as_raw(),
                2 => {}
                _ => return false,
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
        }
    }

    fn poll_exit(&self) -> io::Result<Option<LeaderExit>> {
        loop {
            let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
            let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.leader.as_raw().cast_unsigned(),
                    info.as_mut_ptr(),
                    flags,
                )
            };
            match Errno::result(result) {
                Ok(_) => {
                    let exited = unsafe { info.assume_init() }.si_pid != 0;
                    return Ok(exited.then_some(LeaderExit::Observed));
                }
                Err(Errno::EINTR) => {}
                Err(Errno::ECHILD) => return Ok(Some(LeaderExit::NoChild)),
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn forward(&self, signal: Signal) -> io::Result<Option<LeaderExit>> {
        match self.send(signal) {
            Ok(()) => Ok(None),
            Err(Errno::EPERM) => match self.poll_exit()? {
                None => Err(Errno::EPERM.into()),
                exit => Ok(exit),
            },
            Err(error) => Err(error.into()),
        }
    }

    fn await_exit(
        &self,
        signals: SigSet,
        queue: &Kqueue,
        events: &mut [KEvent],
    ) -> io::Result<LeaderExit> {
        signals.thread_unblock()?;
        loop {
            if let Some(exit) = self.poll_exit()? {
                return Ok(exit);
            }
            if let Some(action) = self.control.tick()? {
                let signal = match action {
                    Action::Terminate => Signal::SIGTERM,
                    Action::Kill => Signal::SIGKILL,
                };
                if let Some(exit) = self.forward(signal)? {
                    return Ok(exit);
                }
            }
            let interval = self.control.interval();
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
                    self.control.signal();
                    if let Some(exit) = self.forward(signal)? {
                        return Ok(exit);
                    }
                }
            }
        }
    }

    fn send(&self, signal: Signal) -> nix::Result<()> {
        match killpg(self.leader, signal) {
            Err(Errno::ESRCH) => match kill(self.leader, signal) {
                Err(Errno::ESRCH) => Ok(()),
                result => result,
            },
            result => result,
        }
    }
}

fn apply_limits(limits: ResourceLimits) {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    if let Some(memory) = limits.memory {
        let resource = Resource::RLIMIT_DATA;
        if let Err(error) = getrlimit(resource).and_then(|(soft, hard)| {
            let cap = memory.bytes().min(hard);
            setrlimit(resource, soft.min(cap), cap)
        }) {
            tracing::warn!(%error, "cannot set process data limit");
        }
    }
    if limits.cpu.is_some() || limits.pids.is_some() {
        tracing::warn!("macOS has no per-run CPU rate or process count limit");
    }
}
