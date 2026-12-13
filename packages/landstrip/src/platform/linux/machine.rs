// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! KVM sandbox backend.
//!
//! The payload runs unprivileged in a kernel-less x86-64 or AArch64 guest of
//! the host architecture. The privileged level is a stub entered by the system
//! call instruction, which exits to the VMM. Because guest and host share one
//! ABI, each trapped syscall is brokered to the host kernel with guest
//! addresses translated, instead of being emulated.
//!
//! Filesystem and network rules are mediated by the syscall broker: every path
//! the payload names is resolved against the rules before the syscall reaches
//! the host kernel, and both socket endpoints and datagram destinations are
//! checked against the network rules. System calls that reach files or the
//! network without a brokered path -- `io_uring` and the mount family -- fail
//! with `EPERM`, and the x86-64 x32 ABI is rejected because the broker cannot
//! decode its numbering.
//!
//! The payload runs in its own user, PID and mount namespaces, so it sees a
//! private `/proc` and cannot reach a host process, and it cannot reach the
//! privileged layout either, which is mapped supervisor-only.
mod abi;
mod cancel;
mod dbus;
pub(crate) mod fds;
mod handoff;
pub(crate) mod memory;
pub(crate) mod network;
pub(crate) mod payload;
pub(crate) mod policy;
mod ptrace;
mod reaper;
mod robust;
pub(crate) mod service;
pub(crate) mod vm;

use super::errno::ErrnoExt;
use super::instance::{Instance, Layout, Origin, PlacementRequest};
use super::namespace::{self, ForkResult, Launch};
use super::placement::PlacementReport;
use super::remote_memory::RemoteMemory;
use super::signals::ForwardSignals;
use crate::error::Error;
use crate::platform::{Sandbox as SandboxBackend, doctor_report};
use crate::policy::AccessPolicy;
use crate::protocol::monitor::Call;
use crate::protocol::outcome::{DoctorReport, SandboxPlatform};
use crate::protocol::socket::Socket;
use anyhow::{Context, Result, bail};
use memory::GuestMemory;
use nix::errno::Errno as NixErrno;
use nix::mount::MsFlags;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use syscalls::Errno;

const RAM_SIZE: usize = vm::ADDRESS_SPACE_SIZE;

fn send_error(mut stream: &UnixStream, error: &anyhow::Error) -> io::Result<()> {
    stream.write_all(Call::from(error).encode()?.as_bytes())
}

pub(super) struct Sandbox;

impl Sandbox {
    pub(crate) fn resume_if_requested() -> Option<Result<i32>> {
        let mut args = std::env::args_os().skip(1);
        let mode = args.next()?;
        let resume: fn(RawFd) -> Result<i32> = if mode == handoff::RESUME {
            service::RestartState::resume
        } else if mode == reaper::REAP {
            reaper::Reaper::serve
        } else {
            return None;
        };
        Some((|| {
            let number = args.next().context("missing broker handoff descriptor")?;
            anyhow::ensure!(args.next().is_none(), "unexpected broker handoff argument");
            resume(
                number
                    .to_str()
                    .context("invalid broker handoff descriptor")?
                    .parse()?,
            )
        })())
    }

    fn probe() -> Result<()> {
        vm::Machine::probe()?;
        RemoteMemory::probe()?;
        namespace::probe()
    }
}

impl SandboxBackend for Sandbox {
    fn validate(&self, _policy: &AccessPolicy) -> crate::error::Result<()> {
        Ok(())
    }

    fn check(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        self.validate(policy)?;
        Self::probe().map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Ok(doctor_report(SandboxPlatform::Linux, Self::probe())
            .with_backend(super::Backend::Machine)
            .with_placement(PlacementReport::probe()))
    }

    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        monitor_socket: Option<&mut Socket>,
        inherited: &[RawFd],
    ) -> Result<i32> {
        let path = Self::resolve(cwd, tool)?;
        let target_cwd = if cwd.is_absolute() {
            cwd.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| cwd.to_path_buf(), |base| base.join(cwd))
        };
        let cwd_fd = nix::fcntl::open(
            &target_cwd,
            nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(|errno| Error::launch(path.clone(), Errno::from_nix(errno).into_io()))?;
        let mut arguments = Vec::with_capacity(args.len() + 1);
        arguments.push(tool.to_os_string());
        arguments.extend_from_slice(args);
        let loaded = payload::LoadRequest::initial(cwd_fd.as_raw_fd(), &path, &arguments)
            .load(|_| None)
            .map_err(|error| match error {
                payload::LoadError::Io(io_err) => Error::launch(path.clone(), io_err),
                payload::LoadError::InvalidElf(elf_err) => {
                    Error::launch(path.clone(), elf_err.to_string())
                }
                payload::LoadError::Denied(_) => {
                    Error::launch(path.clone(), Errno::EACCES.into_io())
                }
            })?;

        let vm_reaper = reaper::Reaper::spawn()
            .inspect_err(|error| log::debug!("kvm: {error:#}"))
            .ok();
        let launch = Launch::new().map_err(Self::namespace_error)?;
        let (mut reader, writer) = UnixStream::pair().context("create the payload channel")?;
        let (supervisor, cancellation) = cancel::Client::pair()?;

        match unsafe { launch.fork() }.map_err(Self::namespace_error)? {
            ForkResult::Child(child) => {
                drop(reader);
                drop(supervisor);
                let code = PayloadChild {
                    writer,
                    cwd_fd,
                    target_cwd: &target_cwd,
                    cwd,
                    path: &path,
                    loaded: &loaded,
                    policy,
                    monitor_socket,
                    inherited,
                    cancellation,
                    reaper: vm_reaper,
                }
                .run(child)
                .unwrap_or(127);
                unsafe { libc::_exit(code) }
            }
            ForkResult::Parent { child, gate } => {
                drop(cwd_fd);
                drop(writer);
                drop(cancellation);
                drop(vm_reaper);
                let mut supervisor = cancel::Supervisor::new(supervisor, child.as_raw());
                let origin = Origin {
                    backend: super::Backend::Machine,
                    layout: Layout::Host,
                    program: tool,
                };
                let request = PlacementRequest::Best(policy.resources.as_ref());
                let _instance = match Instance::admit(&origin, child, gate, request) {
                    Ok(instance) => instance,
                    Err(error) => {
                        Self::wait_code(child, &mut supervisor)?;
                        return Err(error.into());
                    }
                };
                let code = Self::wait_code(child, &mut supervisor)?;
                let mut message = String::new();
                reader
                    .read_to_string(&mut message)
                    .context("read the payload result")?;
                if message.is_empty() {
                    Ok(code)
                } else {
                    Call::emit_record(&message, monitor_socket.as_deref());
                    Ok(1)
                }
            }
        }
    }
}

/// State the forked payload process takes over from `execute`.
struct PayloadChild<'a> {
    /// Reports a launch failure back to the parent.
    writer: UnixStream,
    cwd_fd: OwnedFd,
    target_cwd: &'a Path,
    cwd: &'a Path,
    path: &'a Path,
    loaded: &'a payload::LoadedProgram,
    policy: &'a AccessPolicy,
    monitor_socket: Option<&'a mut Socket>,
    inherited: &'a [RawFd],
    cancellation: cancel::PendingClient,
    reaper: Option<OwnedFd>,
}

impl PayloadChild<'_> {
    fn run(self, child: super::namespace::NamespaceChild) -> Result<i32> {
        let Self {
            writer,
            cwd_fd,
            target_cwd,
            cwd,
            path,
            loaded,
            policy,
            monitor_socket,
            inherited,
            cancellation,
            reaper,
        } = self;
        fds::GuestFd::init_limits(inherited)?;
        let cancellation = cancellation.relocate_above()?;
        let reaper = reaper.map(reaper::Reaper::adopt).transpose()?;
        let writer =
            fds::GuestFd::relocate_above(OwnedFd::from(writer))?.map_same_fd(UnixStream::from);
        let cwd_fd = fds::GuestFd::relocate_above(cwd_fd)?;
        let error_pipe = writer.get().try_clone().ok().and_then(|clone| {
            fds::GuestFd::relocate_above(OwnedFd::from(clone))
                .ok()
                .map(|fd| fd.map_same_fd(UnixStream::from))
        });
        let exe_path = if loaded.executable.as_os_str().is_empty() {
            path
        } else {
            &loaded.executable
        };
        let outcome = child
            .spawn_tool(&[], || namespace::mount_procfs("/proc", MsFlags::empty()))
            .and_then(|()| {
                std::env::set_current_dir(target_cwd)
                    .or_else(|_| nix::unistd::fchdir(cwd_fd.as_fd()).map_err(std::io::Error::from))
                    .context("enter payload working directory")
            })
            .and_then(|()| {
                drop(cwd_fd);
                let active_cwd = std::env::current_dir().unwrap_or_else(|_| cwd.to_path_buf());
                BrokerLaunch {
                    loaded,
                    execfn: path.as_os_str(),
                    policy: policy::Policy::new(policy, &active_cwd, exe_path),
                    monitor_socket,
                    inherited,
                    error_pipe,
                    cancellation,
                    reaper,
                }
                .run()
            });
        if let Err(error) = &outcome
            && let Err(send_error) = send_error(writer.get(), error)
        {
            log::warn!("report payload failure: {send_error}");
            Call::from(error).emit_with_fd(None);
        }
        outcome
    }
}

/// The initial guest image and the descriptors the broker serves it with.
struct BrokerLaunch<'a> {
    loaded: &'a payload::LoadedProgram,
    execfn: &'a OsStr,
    policy: policy::Policy,
    monitor_socket: Option<&'a mut Socket>,
    inherited: &'a [RawFd],
    error_pipe: Option<fds::BrokerHandle<UnixStream>>,
    cancellation: cancel::Client,
    reaper: Option<reaper::Reaper>,
}

impl BrokerLaunch<'_> {
    fn run(self) -> Result<i32> {
        let Self {
            loaded,
            execfn,
            policy,
            mut monitor_socket,
            inherited,
            error_pipe,
            cancellation,
            reaper,
        } = self;
        let restart_image = handoff::RestartImage::pin()?;
        if let Some(fd) = monitor_socket.as_mut() {
            fd.hide(fds::GuestFd::broker_base())?;
        }
        let broker_monitor = monitor_socket
            .as_deref()
            .map(|fd| fd.clone_above(fds::GuestFd::broker_base()))
            .transpose()?;
        let ptrace = ptrace::PtraceTable::new()?;
        let channel = service::Channel::new()?;
        let (machine, mut vcpu, mqueue) = {
            let _range = fds::Range::reserve(inherited)?;
            let mqueue = service::MqueueNamespace::probe();
            let memory = GuestMemory::new(RAM_SIZE)?;
            let (machine, vcpu) = vm::Machine::create(memory).map_err(Sandbox::kvm_error)?;
            (machine, vcpu, mqueue)
        };
        let launch = loaded.payload.load(&machine.memory)?;
        let stack = launch.initial_stack(
            &machine.memory,
            execfn,
            &loaded.arguments,
            &payload::Launch::inherited_environment(),
        )?;
        machine.set_regs(
            vcpu.get_mut(),
            &vm::Regs::start(launch.start, stack.pointer),
        )?;
        nix::sys::prctl::set_name(&loaded.comm).context("set payload exec name")?;
        let broker = service::Broker::new(
            (machine, vcpu),
            &launch,
            stack.auxv,
            policy,
            service::BrokerFiles {
                monitor: broker_monitor,
                channel,
                error_pipe,
                cancellation,
                mqueue,
                ptrace,
                restart_image,
                reaper,
            },
        )?;
        broker.run()
    }
}

impl Sandbox {
    fn namespace_error(error: anyhow::Error) -> anyhow::Error {
        Error::sandbox_setup(error.into_boxed_dyn_error()).into()
    }

    fn kvm_error(error: anyhow::Error) -> anyhow::Error {
        Error::sandbox_setup(error.into_boxed_dyn_error()).into()
    }

    fn wait_code(child: Pid, supervisor: &mut cancel::Supervisor) -> Result<i32> {
        let outcome = Self::wait_payload(child, supervisor);
        if let Err(error) = outcome {
            if supervisor.take_exit().is_some() {
                return Err(error);
            }
            if let Err(cause) = nix::sys::signal::kill(child, nix::sys::signal::Signal::SIGKILL)
                && cause != NixErrno::ESRCH
            {
                return Err(error.context(format!("kill failed payload: {cause}")));
            }
            loop {
                match waitpid(child, None) {
                    Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..))
                    | Err(NixErrno::ECHILD) => {
                        break;
                    }
                    Err(NixErrno::EINTR) | Ok(_) => {}
                    Err(cause) => {
                        return Err(error.context(format!("reap failed payload: {cause}")));
                    }
                }
            }
            return Err(error);
        }
        outcome
    }

    fn wait_payload(child: Pid, supervisor: &mut cancel::Supervisor) -> Result<i32> {
        let mut signals = ForwardSignals::new(child)?;
        let raw = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::pidfd_open,
                child.as_raw().cast_unsigned() as usize,
                0_usize
            )
        }
        .map_err(Errno::into_io)
        .context("open child pidfd")?;
        let pidfd = unsafe { OwnedFd::from_raw_fd(RawFd::try_from(raw)?) };
        loop {
            supervisor.progress()?;
            let (exited, request) = {
                let mut fds = [
                    PollFd::new(signals.as_fd(), PollFlags::POLLIN),
                    PollFd::new(pidfd.as_fd(), PollFlags::POLLIN),
                    PollFd::new(supervisor.as_fd(), PollFlags::POLLIN),
                ];
                // `SIGCHLD` on the signalfd reports every tracee stop.
                match poll(&mut fds, PollTimeout::NONE) {
                    Ok(_) => {
                        let exited = fds[1]
                            .revents()
                            .is_some_and(|events| events.contains(PollFlags::POLLIN));
                        let request = fds[2]
                            .revents()
                            .is_some_and(|events| events.contains(PollFlags::POLLIN));
                        (exited, request)
                    }
                    Err(NixErrno::EINTR) => continue,
                    Err(error) => return Err(error).context("poll payload status"),
                }
            };
            if request {
                supervisor.receive()?;
            }
            signals.process_pending()?;
            if exited {
                break;
            }
        }
        if let Some(status) = supervisor.take_exit() {
            if libc::WIFEXITED(status) {
                return Ok(libc::WEXITSTATUS(status));
            }
            if libc::WIFSIGNALED(status) {
                return Ok(128 + libc::WTERMSIG(status));
            }
            bail!("unexpected traced payload status: {status}");
        }
        loop {
            match waitpid(child, None) {
                Err(NixErrno::EINTR) => {}
                Ok(WaitStatus::Exited(_, code)) => return Ok(code),
                Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as i32),
                Ok(status) => bail!("unexpected payload status: {status:?}"),
                Err(error) => return Err(error).context("wait for the payload"),
            }
        }
    }

    fn resolve(cwd: &Path, tool: &OsStr) -> Result<PathBuf> {
        if tool.is_empty() {
            bail!("empty program name");
        }
        let candidate = Path::new(tool);
        let path = if candidate.is_absolute() || tool.to_string_lossy().contains('/') {
            cwd.join(candidate)
        } else {
            which::which_in(tool, std::env::var_os("PATH"), cwd)
                .map_err(|error| Error::launch(cwd.join(tool), error))?
        };
        let path = std::path::absolute(&path).unwrap_or(path);
        Ok(path)
    }
}
