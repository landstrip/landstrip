// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::{
    MachineLaunch, RAM_SIZE,
    dbus::ExecProxies,
    fds::{BrokerHandle, Range, SavedFdLimits},
    handoff::{Inherited, RestartImage, SealedFile},
    payload::ExecProgram,
    policy::ExecPolicy,
    ptrace::PtraceTable,
    reaper::{Lease, Reaper},
    robust::RobustMirror,
};
use super::{
    Broker, BrokerFiles, Channel, Client, GuestFd, GuestMemory, GuestSignals, Machine,
    MqueueNamespace, PendingDenials, PreparedExec, Process, QueryState, Regs, SIGNAL_QUEUE,
    ThreadState,
};
use anyhow::{Context, Result, ensure};
use landstrip_sandbox::monitor::Monitor;
use landstrip_sandbox::sync::MutexExt;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::convert::Infallible;
use std::ffi::OsString;
use std::os::fd::{AsFd, RawFd};
use std::os::unix::net::UnixStream;
use syscalls::Errno;

mod serde_mqueue_device {
    use super::{Deserialize, Deserializer, Errno, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: &std::result::Result<libc::dev_t, Errno>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.map_err(Errno::into_raw).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<std::result::Result<libc::dev_t, Errno>, D::Error> {
        let raw = std::result::Result::<libc::dev_t, i32>::deserialize(deserializer)?;
        Ok(raw.map_err(Errno::new))
    }
}

#[derive(Deserialize, Serialize)]
pub(in super::super) struct State {
    fd_limits: SavedFdLimits,
    #[serde(with = "serde_mqueue_device")]
    mqueue_device: std::result::Result<libc::dev_t, Errno>,
    ptrace: RawFd,
    image: RawFd,
    device: RawFd,
    error: Option<RawFd>,
    channel: [RawFd; 2],
    cancellation: [RawFd; 3],
    monitor: Option<RawFd>,
    reaper: Option<RawFd>,
    lease: Option<RawFd>,
    policy: ExecPolicy,
    proxies: Option<ExecProxies>,
    query: QueryState,
    seen: std::collections::HashSet<String>,
    pending: PendingDenials,
    root: bool,
    program: ExecProgram,
    invoked: OsString,
    environment: Vec<OsString>,
    signal_mask: u64,
    ignored: u64,
    signals: Vec<(u32, Vec<u8>)>,
    closed_stdio: Vec<RawFd>,
}

impl Process {
    pub(super) fn restart(
        &self,
        prepared: PreparedExec,
        image: &RestartImage,
    ) -> Result<Infallible> {
        let PreparedExec {
            invoked,
            loaded,
            environment,
            signal_mask,
            ..
        } = prepared;
        if !loaded.executable.as_os_str().is_empty() {
            self.policy.set_exe(&loaded.executable);
        }
        let mut inherit = Inherited::default();
        let error = self
            .error_pipe
            .as_ref()
            .map(|pipe| {
                let pipe = pipe.lock_ignore_poison();
                inherit.keep(pipe.as_fd())
            })
            .transpose()?;
        let tid = ThreadState::current_tid();
        let ignored = self.signals.ignored_mask();
        let signals = SIGNAL_QUEUE.snapshot_for_exec(tid);
        let state = State {
            fd_limits: GuestFd::save_limits(),
            mqueue_device: self.mqueue.save(),
            ptrace: self.ptrace.keep(&mut inherit)?,
            image: image.keep(&mut inherit)?,
            device: inherit.keep(self.machine.device_fd())?,
            error,
            channel: self.denials.keep_channel(&mut inherit)?,
            cancellation: self.cancellation.exec_descriptors(&mut inherit)?,
            monitor: self.denials.keep_monitor(&mut inherit)?,
            reaper: self
                .reaper
                .as_ref()
                .map(|reaper| reaper.keep(&mut inherit))
                .transpose()?,
            lease: self
                .lease
                .as_ref()
                .map(|lease| lease.keep(&mut inherit))
                .transpose()?,
            policy: self.policy.exec_state(),
            proxies: self
                .dbus_proxies
                .as_ref()
                .map(|proxies| proxies.exec_state(&mut inherit))
                .transpose()?,
            query: self.denials.query_snapshot(),
            seen: self.denials.seen_snapshot(),
            pending: self.denials.pending_snapshot(),
            root: self.denials.is_root(),
            program: ExecProgram::save(loaded, &mut inherit)?,
            invoked,
            environment,
            signal_mask,
            ignored,
            signals,
            closed_stdio: (0..3)
                .filter(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } != 0)
                .collect(),
        };
        let capsule = inherit.save(&state)?;
        RobustMirror::prepare_exec(&self.machine.memory)?;
        image.exec(capsule)
    }
}

impl State {
    pub(in super::super) fn resume(capsule: RawFd, monitor: &'static dyn Monitor) -> Result<i32> {
        ensure!(
            RestartImage::can_restart_self(),
            "broker restart requires an executable without runtime library search paths"
        );
        let state: Self = SealedFile::load_json(Inherited::adopt(capsule, 3)?)?;
        let floor = state.fd_limits.broker_base;
        GuestFd::restore_limits(state.fd_limits)?;
        let error = state
            .error
            .map(|fd| {
                Inherited::adopt(fd, floor).map(|handle| handle.map_same_fd(UnixStream::from))
            })
            .transpose()?;
        let result = state.run(error.as_ref(), monitor);
        if let (Some(error_pipe), Err(error)) = (error.as_ref(), result.as_ref())
            && MachineLaunch::report(monitor, error_pipe.get(), error).is_ok()
        {
            return Ok(1);
        }
        result
    }

    fn run(
        self,
        error: Option<&BrokerHandle<UnixStream>>,
        monitor: &'static dyn Monitor,
    ) -> Result<i32> {
        let floor = self.fd_limits.broker_base;
        if let Some(lease) = self.lease {
            Lease::from_handoff(lease, floor)?.release();
        }
        let reaper = self
            .reaper
            .map(|fd| Reaper::from_handoff(fd, floor))
            .transpose()?;
        let mqueue = MqueueNamespace::from_saved(self.mqueue_device);
        let ptrace = PtraceTable::from_handoff(self.ptrace, floor)?;
        let image = RestartImage::from_handoff(self.image, floor)?;
        let channel = Channel::from_exec(self.channel, floor)?;
        let cancellation = Client::from_exec(self.cancellation, floor)?;
        let monitor_stream = self
            .monitor
            .map(|fd| Inherited::adopt(fd, floor))
            .transpose()?;
        let policy = self.policy.restore()?;
        let dbus_proxies = self
            .proxies
            .map(|proxies| proxies.restore(floor))
            .transpose()?;
        let loaded = self.program.restore(floor)?;
        let error_pipe = error.map(BrokerHandle::try_clone).transpose()?;
        let (machine, mut vcpu) = {
            let _range = Range::occupy_unused()?;
            let device = Machine::restore_device(Inherited::adopt(self.device, floor)?);
            Machine::create(GuestMemory::new(RAM_SIZE)?, device)?
        };
        Self::restore_stdio(self.closed_stdio)?;
        let launch = loaded.payload.load(&machine.memory)?;
        let stack = launch.initial_stack(
            &machine.memory,
            &self.invoked,
            &loaded.arguments,
            &self.environment,
            &cancellation.at_random()?,
        )?;
        machine.set_regs(vcpu.get_mut(), &Regs::start(launch.start, stack.pointer))?;
        nix::sys::prctl::set_name(&loaded.comm).context("set resumed payload name")?;
        drop(loaded);
        drop(self.environment);
        drop(self.invoked);
        let mut broker = Broker::new(
            (machine, vcpu),
            launch,
            stack.auxv,
            policy,
            BrokerFiles {
                monitor,
                monitor_stream,
                channel,
                error_pipe,
                cancellation,
                mqueue,
                ptrace,
                restart_image: Some(image),
                reaper,
                dbus_proxies,
            },
        )?;
        let process =
            std::sync::Arc::get_mut(&mut broker.process).context("broker shared before resume")?;
        process
            .denials
            .restore_exec(self.seen, self.pending, self.query, self.root);
        process.signals.restore_ignored(self.ignored);
        let tid = ThreadState::current_tid();
        for (sig, info) in self.signals {
            ensure!((1..=64).contains(&sig), "invalid pending signal");
            let info = info
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid pending signal length"))?;
            SIGNAL_QUEUE.push(sig, tid, false, &info);
        }
        GuestSignals::set_thread_mask(self.signal_mask);
        broker.run()
    }

    fn restore_stdio(closed: Vec<RawFd>) -> Result<()> {
        for fd in closed {
            ensure!((0..3).contains(&fd), "invalid stdio descriptor");
            match nix::unistd::close(fd) {
                Ok(()) | Err(nix::errno::Errno::EBADF) => (),
                Err(error) => {
                    return Err(error).context("restore closed guest standard descriptor");
                }
            }
        }
        Ok(())
    }
}
