// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Namespace creation, identity maps, and launch gates.

use super::process::open_pidfd;
use anyhow::{Context, Result, bail, ensure};
use landstrip_sandbox::descriptors::Retained;
use linux_raw_sys::general::_LINUX_CAPABILITY_VERSION_3;
use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::prctl;
use nix::sys::signal::{self, SaFlags, SigAction, SigHandler, SigSet, SigmaskHow, Signal};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, getgid, getpid, getuid};
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// The launcher or child side of a namespace fork.
pub enum ForkResult {
    /// The launcher side holding the namespace init.
    Parent(NamespaceParent),
    /// The child side running as PID 1 inside the new namespaces.
    Child(NamespaceChild),
}

/// A configured fork point for creating sandbox namespaces.
pub struct Launch {
    uid: libc::uid_t,
    gid: libc::gid_t,
    broker: OwnedFd,
    latch: LaunchLatch,
    gate: PipeWriter,
}

impl Launch {
    /// Creates a launch gate and opens a pidfd for the launcher.
    ///
    /// # Errors
    ///
    /// Returns an error when the launcher pidfd or launch pipe cannot be
    /// created.
    pub fn new() -> Result<Self> {
        let broker = open_pidfd(getpid(), 0).context("open broker pidfd")?;
        let (latch, gate) = io::pipe().context("create launch gate")?;
        Ok(Self {
            uid: getuid().as_raw(),
            gid: getgid().as_raw(),
            broker,
            latch: LaunchLatch(latch),
            gate,
        })
    }

    /// Forks the sandbox namespaces with an isolated IPC namespace.
    ///
    /// # Safety
    ///
    /// The launcher must be single-threaded, and the child must exec or `_exit`.
    ///
    /// # Errors
    ///
    /// Returns an error when `clone` fails or the child PID cannot be
    /// represented.
    pub unsafe fn fork(self) -> Result<ForkResult> {
        unsafe { self.fork_with_ipc(true) }
    }

    /// Forks the sandbox namespaces, optionally isolating IPC.
    ///
    /// # Safety
    ///
    /// The launcher must be single-threaded, and the child must exec or `_exit`.
    ///
    /// # Errors
    ///
    /// Returns an error when `clone` fails or the child PID cannot be
    /// represented.
    pub unsafe fn fork_with_ipc(self, isolate_ipc: bool) -> Result<ForkResult> {
        let ipc = if isolate_ipc { libc::CLONE_NEWIPC } else { 0 };
        let pid = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::CLONE_NEWUSER | libc::CLONE_NEWPID | libc::CLONE_NEWNS | ipc | libc::SIGCHLD,
                0_usize,
                0_usize,
                0_usize,
                0_usize,
            )
        };
        if pid < 0 {
            return Err(std::io::Error::last_os_error()).context("clone sandbox namespaces");
        }
        if pid == 0 {
            drop(self.gate);
            Ok(ForkResult::Child(NamespaceChild {
                uid: self.uid,
                gid: self.gid,
                broker: self.broker,
                latch: self.latch,
            }))
        } else {
            drop(self.latch);
            Ok(ForkResult::Parent(NamespaceParent {
                pid: Pid::from_raw(libc::pid_t::try_from(pid)?),
                gate: self.gate,
            }))
        }
    }
}

/// The launcher's hold on namespace init, which does not fork the tool until
/// the gate opens. Init thus stays the only process in the sandbox while the
/// launcher places it in a cgroup. Dropping the gate unopened makes init fail.
pub struct NamespaceParent {
    pid: Pid,
    gate: PipeWriter,
}

impl NamespaceParent {
    const OPEN: [u8; 1] = [0];

    /// Returns the PID of namespace init.
    #[must_use]
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// Let init fork the tool. Init that has already exited reports its
    /// failure through the shield's own channel.
    pub fn open(mut self) -> Pid {
        if let Err(error) = self.gate.write_all(&Self::OPEN) {
            tracing::debug!(init_pid = self.pid.as_raw(), %error, "open launch gate");
        }
        self.pid
    }
}

/// Namespace init's end of the launch gate.
struct LaunchLatch(PipeReader);

impl LaunchLatch {
    fn pass(mut self) -> Result<()> {
        let mut byte = [0];
        self.0
            .read_exact(&mut byte)
            .context("wait for the launcher to place the sandbox")?;
        ensure!(byte == NamespaceParent::OPEN, "invalid launch gate signal");
        Ok(())
    }
}

/// Namespace init's side of a forked sandbox.
pub struct NamespaceChild {
    uid: libc::uid_t,
    gid: libc::gid_t,
    broker: OwnedFd,
    latch: LaunchLatch,
}

impl NamespaceChild {
    /// Sets up the namespace and forks the tool without a custom launcher
    /// synchronization step.
    ///
    /// # Errors
    ///
    /// Returns an error when namespace setup, mount setup, or reaping the tool
    /// fails.
    pub fn spawn_tool(
        self,
        retained: &[RawFd],
        setup_mounts: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.spawn_tool_with_gate(retained, &mut None, setup_mounts, || Ok(()))
    }

    /// Sets up the namespace, waits for the launcher gate, and forks the tool
    /// after `await_launcher` completes.
    ///
    /// # Errors
    ///
    /// Returns an error when namespace setup, mount setup, `await_launcher`,
    /// forking, or reaping the tool fails.
    pub fn spawn_tool_with_gate(
        self,
        retained: &[RawFd],
        inherited: &mut Option<OwnedFd>,
        setup_mounts: impl FnOnce() -> Result<()>,
        await_launcher: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ensure!(getpid() == Pid::from_raw(1), "namespace child is not PID 1");
        prctl::set_pdeathsig(Signal::SIGKILL).context("set namespace parent-death signal")?;
        self.wait_for_broker()?;
        nix::unistd::setsid().context("isolate sandbox session and process group")?;
        self.configure_id_maps()?;
        // Neither the reaper nor the tool needs the launcher pidfd after setup.
        drop(self.broker);
        make_mounts_private()?;
        setup_mounts()?;
        drop_capabilities()?;
        prctl::set_no_new_privs().context("set namespace no_new_privs")?;
        prctl::set_dumpable(false).context("protect namespace init from ptrace")?;

        let signals = InitSignals::install()?;
        self.latch.pass()?;
        await_launcher()?;
        // SAFETY: namespace init is single-threaded; the tool child execs or _exits.
        match unsafe { nix::unistd::fork() }.context("fork namespace tool")? {
            nix::unistd::ForkResult::Child => {
                prctl::set_pdeathsig(Signal::SIGKILL)
                    .context("set namespace parent-death signal")?;
                ensure!(unsafe { libc::getppid() } == 1, "namespace init exited");
                signals.restore()?;
                prctl::set_dumpable(true).context("restore broker ptrace access")?;
                Ok(())
            }
            nix::unistd::ForkResult::Parent { child } => {
                drop(inherited.take());
                Retained {
                    until_exec: retained,
                    inherited: &[],
                }
                .close_others()
                .context("close namespace init descriptors")?;
                signals.reap(child)
            }
        }
    }

    fn wait_for_broker(&self) -> Result<()> {
        let mut pfd = [PollFd::new(self.broker.as_fd(), PollFlags::POLLIN)];
        loop {
            match poll(&mut pfd, PollTimeout::ZERO) {
                Ok(0) => break Ok(()),
                Ok(_) => bail!("broker exited before namespace setup"),
                Err(Errno::EINTR) => {}
                Err(error) => return Err(error).context("check broker pidfd"),
            }
        }
    }

    fn configure_id_maps(&self) -> Result<()> {
        fs::write("/proc/self/setgroups", "deny").context("deny namespace setgroups")?;
        fs::write(
            "/proc/self/uid_map",
            format!("{} {} 1\n", self.uid, self.uid),
        )
        .context("map namespace uid")?;
        fs::write(
            "/proc/self/gid_map",
            format!("{} {} 1\n", self.gid, self.gid),
        )
        .context("map namespace gid")
    }
}

/// Waits until `child` exits or is terminated by a signal.
///
/// # Errors
///
/// Returns the kernel error from `waitpid`.
pub fn wait_for_init(child: Pid) -> nix::Result<WaitStatus> {
    loop {
        match waitpid(child, None) {
            Ok(status @ (WaitStatus::Exited(..) | WaitStatus::Signaled(..))) => return Ok(status),
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
}

/// Kills `child` if it is still alive and reaps its exit status.
///
/// # Errors
///
/// Returns the kernel error from `waitpid` or `kill`.
pub fn kill_and_reap(child: Pid) -> nix::Result<()> {
    // Do not signal a PID that is no longer our child.
    loop {
        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => break,
            Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => {
                return Ok(());
            }
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
    match signal::kill(child, Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => wait_for_init(child).map(drop),
        Err(error) => Err(error),
    }
}

fn make_mounts_private() -> Result<()> {
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .context("make mount propagation private")
}

/// Mounts a fresh procfs at `target` with the given mount flags.
///
/// # Errors
///
/// Returns an error when the mount fails.
pub fn mount_procfs(target: &str, flags: MsFlags) -> Result<()> {
    mount(
        Some("proc"),
        target,
        Some("proc"),
        flags | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .context("mount namespace procfs")
}

fn drop_capabilities() -> Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    for capability in 0..64 {
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) };
        if present < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(error).context("read namespace capability bounding set");
        }
        if present != 0 {
            Errno::result(unsafe { libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0) })
                .map(drop)
                .context("drop namespace capability bounding set")?;
        }
    }
    Errno::result(unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    })
    .map(drop)
    .context("clear namespace ambient capabilities")?;

    let header = CapHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [0_u32; 6];
    let rc = unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error())
            .context("clear namespace process capabilities");
    }
    Ok(())
}

const INIT_SIGNALS: [Signal; 5] = [
    Signal::SIGTERM,
    Signal::SIGINT,
    Signal::SIGHUP,
    Signal::SIGQUIT,
    Signal::SIGCHLD,
];

extern "C" fn init_signal_noop(_: libc::c_int) {}

struct InitSignals {
    set: SigSet,
    old_mask: SigSet,
    old_actions: Vec<(Signal, SigAction)>,
}

impl InitSignals {
    fn install() -> Result<Self> {
        let mut set = SigSet::empty();
        for &sig in &INIT_SIGNALS {
            set.add(sig);
        }
        let mut old_mask = SigSet::empty();
        signal::sigprocmask(SigmaskHow::SIG_BLOCK, Some(&set), Some(&mut old_mask))
            .context("block init signals")?;

        let action = SigAction::new(
            SigHandler::Handler(init_signal_noop),
            SaFlags::empty(),
            SigSet::empty(),
        );
        let mut old_actions = Vec::with_capacity(INIT_SIGNALS.len());
        for &sig in &INIT_SIGNALS {
            let prev = unsafe { signal::sigaction(sig, &action) }
                .context("install namespace init signal handler")?;
            old_actions.push((sig, prev));
        }

        Ok(Self {
            set,
            old_mask,
            old_actions,
        })
    }

    fn restore(&self) -> Result<()> {
        for &(sig, ref old) in &self.old_actions {
            unsafe { signal::sigaction(sig, old) }.context("restore tool signal handler")?;
        }
        signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&self.old_mask), None)
            .context("restore tool signal mask")
    }

    fn reap(&self, main: Pid) -> Result<()> {
        loop {
            loop {
                match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::Exited(pid, code)) if pid == main => unsafe {
                        libc::_exit(code)
                    },
                    Ok(WaitStatus::Signaled(pid, sig, _)) if pid == main => unsafe {
                        libc::_exit(128 + sig as i32)
                    },
                    Ok(WaitStatus::StillAlive) => break,
                    Ok(_) | Err(Errno::EINTR) => {}
                    Err(error) => return Err(error).context("reap namespace children"),
                }
            }
            let sig = self.set.wait().context("wait for namespace init signal")?;
            if sig != Signal::SIGCHLD {
                let _ = signal::kill(Pid::from_raw(-1), sig);
            }
        }
    }
}

/// Probes namespace creation with a standard procfs mount.
///
/// # Errors
///
/// Returns an error when creating namespaces, mounting procfs, or waiting for
/// the probe fails.
pub fn probe() -> Result<()> {
    probe_with(|| mount_procfs("/proc", MsFlags::empty()), || {}, || ())
}

/// Runs a shield-specific probe between the namespace tool and the launcher.
/// Each callback owns its end of any channel used to communicate with the
/// other; close the unused end before waiting on that channel.
///
/// # Errors
///
/// Returns an error when namespace creation, the callbacks, reading the probe
/// result, or waiting for the probe process fails.
pub fn probe_with<T>(
    setup_mounts: impl FnOnce() -> Result<()>,
    tool: impl FnOnce(),
    broker: impl FnOnce() -> T,
) -> Result<T> {
    let launch = Launch::new()?;
    let (reader, writer) = UnixStream::pair().context("create namespace probe channel")?;
    let mut reader = File::from(OwnedFd::from(reader));
    let mut writer = File::from(OwnedFd::from(writer));
    // SAFETY: the launcher probes before starting threads; every child _exits.
    match unsafe { launch.fork() }? {
        ForkResult::Child(child) => {
            drop(reader);
            drop(broker);
            let result = child.spawn_tool(&[writer.as_raw_fd()], setup_mounts);
            let code = match result {
                Ok(()) => {
                    tool();
                    0
                }
                Err(error) => {
                    if write!(writer, "{error:#}").is_ok() {
                        1
                    } else {
                        2
                    }
                }
            };
            unsafe { libc::_exit(code) }
        }
        ForkResult::Parent(init) => {
            drop(writer);
            drop(setup_mounts);
            drop(tool);
            let child = init.open();
            let outcome = broker();
            let mut message = String::new();
            let received = reader.read_to_string(&mut message);
            let status = loop {
                match waitpid(child, None) {
                    Err(Errno::EINTR) => {}
                    result => break result.context("wait for namespace probe"),
                }
            }?;
            received.context("read namespace probe result")?;
            if !message.is_empty() {
                bail!("namespace probe: {message}");
            }
            ensure!(
                matches!(status, WaitStatus::Exited(_, 0)),
                "namespace probe failed: {status:?}"
            );
            Ok(outcome)
        }
    }
}
