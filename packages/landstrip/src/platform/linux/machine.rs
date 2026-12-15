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
use super::process::open_pidfd;
use super::remote_memory::RemoteMemory;
use super::signals::ForwardSignals;
use crate::error::Error;
use crate::platform::{Sandbox as SandboxBackend, doctor_report};
use crate::policy::AccessPolicy;
use crate::protocol::monitor::{Call, Monitor};
use crate::protocol::outcome::{DoctorReport, SandboxPlatform};
use crate::protocol::socket::Socket;
use anyhow::{Context, Result, bail};
use memory::GuestMemory;
use nix::errno::Errno as NixErrno;
use nix::mount::MsFlags;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::unistd::Pid;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use syscalls::Errno;

const RAM_SIZE: usize = vm::ADDRESS_SPACE_SIZE;

impl Monitor for UnixStream {
    fn send(&self, call: &Call) -> io::Result<()> {
        (&*self).write_all(call.encode()?.as_bytes())
    }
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
        let launch = Launch::new().map_err(Self::setup_error)?;
        let (reader, writer) = UnixStream::pair().context("create the payload channel")?;
        let (supervisor, cancellation) = cancel::Client::pair()?;

        match unsafe { launch.fork() }.map_err(Self::setup_error)? {
            ForkResult::Child(child) => {
                drop(reader);
                drop(supervisor);
                let code = PayloadChild {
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
                .run(child, writer);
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
                let instance = Instance::admit(&origin, child, gate, request);
                let (code, message) = instance
                    .map_err(anyhow::Error::from)
                    .and_then(|_instance| Self::wait_payload(child, &mut supervisor, reader))
                    .inspect_err(|_| {
                        if let Err(error) = namespace::kill_and_reap(child) {
                            log::error!("clean up namespace init: {error}");
                        }
                    })?;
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
    fn run(self, child: namespace::NamespaceChild, writer: UnixStream) -> i32 {
        // Keep the original channel until we can report failures on the relocated one.
        let channel = fds::GuestFd::init_limits(self.inherited).and_then(|()| {
            fds::BrokerHandle::duplicate_above(&writer).context("relocate payload error channel")
        });
        let channel = match channel {
            Ok(channel) => channel,
            Err(error) => return Self::fail(&writer, &Sandbox::setup_error(error)),
        };
        drop(writer);
        self.launch(child, &channel)
            .unwrap_or_else(|error| Self::fail(channel.get(), &error))
    }

    fn fail(writer: &UnixStream, error: &anyhow::Error) -> i32 {
        let call = Call::from(error);
        if let Err(cause) = writer.send(&call) {
            log::warn!("report payload failure: {cause}");
            call.emit_with_fd(None);
        }
        1
    }

    fn launch(
        self,
        child: namespace::NamespaceChild,
        writer: &fds::BrokerHandle<UnixStream>,
    ) -> Result<i32> {
        let Self {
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
        let cancellation = cancellation
            .relocate_above()
            .context("relocate cancellation sockets")?;
        let reaper = reaper
            .map(reaper::Reaper::adopt)
            .transpose()
            .context("relocate VM reaper")?;
        let cwd_fd = fds::GuestFd::relocate_above(cwd_fd).context("relocate working directory")?;
        let exe_path = if loaded.executable.as_os_str().is_empty() {
            path
        } else {
            &loaded.executable
        };
        child.spawn_tool(&[writer.as_raw_fd()], || {
            namespace::mount_procfs("/proc", MsFlags::empty())
        })?;
        std::env::set_current_dir(target_cwd)
            .or_else(|_| nix::unistd::fchdir(cwd_fd.as_fd()).map_err(std::io::Error::from))
            .context("enter payload working directory")?;
        drop(cwd_fd);
        let active_cwd = std::env::current_dir().unwrap_or_else(|_| cwd.to_path_buf());
        BrokerLaunch {
            loaded,
            execfn: path.as_os_str(),
            policy: policy::Policy::new(policy, &active_cwd, exe_path),
            monitor_socket,
            inherited,
            error_pipe: Some(writer.try_clone().context("clone payload error channel")?),
            cancellation,
            reaper,
        }
        .run()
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
            let (machine, vcpu) = vm::Machine::create(memory).map_err(Sandbox::setup_error)?;
            (machine, vcpu, mqueue)
        };
        let launch = loaded.payload.load(&machine.memory)?;
        let stack = launch.initial_stack(
            &machine.memory,
            execfn,
            &loaded.arguments,
            &payload::Launch::inherited_environment(),
            &cancellation.at_random()?,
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
    fn setup_error(error: anyhow::Error) -> anyhow::Error {
        Error::sandbox_setup(error.into_boxed_dyn_error()).into()
    }

    fn wait_payload(
        child: Pid,
        supervisor: &mut cancel::Supervisor,
        mut reader: UnixStream,
    ) -> Result<(i32, String)> {
        let mut signals = ForwardSignals::new(child)?;
        let pidfd = open_pidfd(child, 0).context("open child pidfd")?;
        let mut message = Vec::new();
        let mut eof = false;
        loop {
            supervisor.progress()?;
            let mut fds = [
                PollFd::new(signals.as_fd(), PollFlags::POLLIN),
                PollFd::new(pidfd.as_fd(), PollFlags::POLLIN),
                PollFd::new(supervisor.as_fd(), PollFlags::POLLIN),
                PollFd::new(reader.as_fd(), PollFlags::POLLIN),
            ];
            let active = if eof { &mut fds[..3] } else { &mut fds[..] };
            match poll(active, PollTimeout::NONE) {
                Ok(_) => {}
                Err(NixErrno::EINTR) => continue,
                Err(error) => return Err(error).context("poll payload status"),
            }
            let [_, exit, request, report] =
                fds.map(|fd| fd.revents().unwrap_or_else(PollFlags::empty));
            // Drain diagnostics while the payload can still be writing. Waiting
            // for exit first deadlocks if the socket buffer fills.
            if report.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) {
                let mut buf = [0; 4096];
                match reader.read(&mut buf) {
                    Ok(0) => eof = true,
                    Ok(len) => message.extend_from_slice(&buf[..len]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error).context("read the payload result"),
                }
            }
            if request.contains(PollFlags::POLLIN) {
                supervisor.receive()?;
            }
            signals.process_pending()?;
            if exit.intersects(PollFlags::POLLIN | PollFlags::POLLHUP) {
                break;
            }
        }
        reader
            .read_to_end(&mut message)
            .context("read the payload result")?;
        let message = String::from_utf8(message).context("decode the payload result")?;
        let code = match supervisor.take_exit() {
            Some(status) if libc::WIFEXITED(status) => libc::WEXITSTATUS(status),
            Some(status) if libc::WIFSIGNALED(status) => 128 + libc::WTERMSIG(status),
            Some(status) => bail!("unexpected traced payload status: {status}"),
            None => namespace::wait_for_init(child).context("wait for the payload")?,
        };
        Ok((code, message))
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
