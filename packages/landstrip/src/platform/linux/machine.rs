// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! KVM machine shield.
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
use super::instance::{HostLaunch, HostShield};
use super::namespace::{self, NamespaceChild};
use super::remote_memory::RemoteMemory;
use super::supervision::{HostEvents, HostSupervisor};
use crate::error::Error;
use crate::policy::AccessPolicy;
use crate::protocol::monitor::{Call, Monitor};
use crate::protocol::socket::Socket;
use anyhow::{Context, Result, bail};
use memory::GuestMemory;
use nix::mount::MsFlags;
use nix::poll::PollFlags;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use syscalls::Errno;

const RAM_SIZE: usize = vm::ADDRESS_SPACE_SIZE;

impl Monitor for UnixStream {
    fn send(&self, call: &Call) -> io::Result<()> {
        (&*self).write_all(call.encode()?.as_bytes())
    }
}

impl<'a> MachineLaunch<'a> {
    pub(super) fn resume_if_requested() -> Option<Result<i32>> {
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

    pub(super) fn probe() -> Result<()> {
        vm::Machine::probe()?;
        RemoteMemory::probe()?;
        namespace::probe()
    }

    pub(super) fn prepare(
        policy: &'a AccessPolicy,
        cwd: &'a Path,
        tool: &OsStr,
        args: &[OsString],
        monitor_socket: Option<&'a mut Socket>,
        inherited: &'a [RawFd],
    ) -> Result<Self> {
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
        let loaded = payload::LoadRequest::initial(cwd_fd.as_raw_fd(), &path, arguments)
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
            .inspect_err(
                |error| tracing::debug!(error = %format_args!("{error:#}"), "start KVM reaper"),
            )
            .ok();
        let (reader, writer) = UnixStream::pair().context("create the payload channel")?;
        let (supervisor, cancellation) = cancel::Client::pair()?;
        Ok(Self {
            reader,
            writer,
            supervisor,
            payload: PayloadChild {
                cwd_fd,
                cancellation,
                reaper: vm_reaper,
                program: MachineProgram {
                    target_cwd,
                    cwd,
                    path,
                    loaded,
                    policy,
                    monitor_socket,
                    inherited,
                },
            },
        })
    }

    pub(super) fn with_payload(
        self,
        start: impl FnOnce(PreparedPayload<'_>) -> Result<i32>,
    ) -> i32 {
        drop(self.reader);
        drop(self.supervisor);
        let writer = self.writer;
        // Keep the original channel until we can report failures on the relocated one.
        let channel = fds::GuestFd::init_limits(self.payload.program.inherited).and_then(|()| {
            fds::BrokerHandle::duplicate_above(&writer).context("relocate payload error channel")
        });
        let channel = match channel {
            Ok(channel) => channel,
            Err(error) => return Self::fail(&writer, &Self::setup_error(error)),
        };
        drop(writer);
        self.payload
            .prepare(&channel)
            .and_then(start)
            .unwrap_or_else(|error| Self::fail(channel.get(), &error))
    }

    fn fail(writer: &UnixStream, error: &anyhow::Error) -> i32 {
        let call = Call::from(error);
        if let Err(cause) = writer.send(&call) {
            tracing::warn!(error = %cause, "report payload failure");
            call.emit_with_fd(None);
        }
        1
    }
}

pub(super) struct MachineLaunch<'a> {
    reader: UnixStream,
    writer: UnixStream,
    supervisor: UnixDatagram,
    payload: PayloadChild<'a>,
}

struct MachineEvents {
    supervisor: cancel::Supervisor,
    reader: Option<UnixStream>,
    message: Vec<u8>,
}

impl HostEvents for MachineEvents {
    fn descriptors(&self) -> [Option<BorrowedFd<'_>>; 3] {
        [
            Some(self.supervisor.as_fd()),
            self.reader.as_ref().map(AsFd::as_fd),
            None,
        ]
    }

    fn progress(&mut self) -> Result<Option<i32>> {
        self.supervisor.progress()?;
        Ok(self.supervisor.take_exit())
    }

    fn dispatch(&mut self, [request, report, _]: [PollFlags; 3]) -> Result<()> {
        // Drain diagnostics while the payload can still be writing. Waiting
        // for exit first deadlocks if the socket buffer fills.
        if report.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
            && let Some(reader) = &mut self.reader
        {
            let mut buf = [0; 4096];
            match reader.read(&mut buf) {
                Ok(0) => self.reader = None,
                Ok(len) => self.message.extend_from_slice(&buf[..len]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error).context("read the payload result"),
            }
        }
        if request.contains(PollFlags::POLLIN) {
            self.supervisor.receive()?;
        }
        Ok(())
    }
}

impl HostShield for MachineLaunch<'_> {
    fn exec(self, child: NamespaceChild) -> ! {
        let code = self.with_payload(|payload| {
            child.spawn_tool(&[payload.writer.as_raw_fd()], || {
                namespace::mount_procfs("/proc", MsFlags::empty())
            })?;
            payload.run()
        });
        unsafe { libc::_exit(code) }
    }

    fn supervise(mut self, launch: HostLaunch<'_>) -> Result<i32> {
        let monitor_socket = self.payload.program.monitor_socket.take();
        drop(self.payload);
        drop(self.writer);
        let mut events = MachineEvents {
            supervisor: cancel::Supervisor::new(self.supervisor, launch.pid().as_raw()),
            reader: Some(self.reader),
            message: Vec::new(),
        };
        let code = HostSupervisor::exit_code(launch.admit(|host| host.wait([&mut events]))?);
        if let Some(mut reader) = events.reader {
            reader
                .read_to_end(&mut events.message)
                .context("read the payload result")?;
        }
        if events.message.is_empty() {
            return Ok(code);
        }
        let message = String::from_utf8(events.message).context("decode the payload result")?;
        Call::emit_record(&message, monitor_socket.as_deref());
        Ok(1)
    }
}

struct MachineProgram<'a> {
    target_cwd: PathBuf,
    cwd: &'a Path,
    path: PathBuf,
    loaded: payload::LoadedProgram,
    policy: &'a AccessPolicy,
    monitor_socket: Option<&'a mut Socket>,
    inherited: &'a [RawFd],
}

struct PayloadChild<'a> {
    program: MachineProgram<'a>,
    cwd_fd: OwnedFd,
    cancellation: cancel::PendingClient,
    reaper: Option<OwnedFd>,
}

impl<'a> PayloadChild<'a> {
    fn prepare(self, writer: &'a fds::BrokerHandle<UnixStream>) -> Result<PreparedPayload<'a>> {
        let cancellation = self
            .cancellation
            .relocate_above()
            .context("relocate cancellation sockets")?;
        let reaper = self
            .reaper
            .map(reaper::Reaper::adopt)
            .transpose()
            .context("relocate VM reaper")?;
        let cwd_fd =
            fds::GuestFd::relocate_above(self.cwd_fd).context("relocate working directory")?;
        Ok(PreparedPayload {
            program: self.program,
            writer,
            cwd_fd,
            cancellation,
            reaper,
        })
    }
}

pub(super) struct PreparedPayload<'a> {
    program: MachineProgram<'a>,
    writer: &'a fds::BrokerHandle<UnixStream>,
    cwd_fd: fds::BrokerFd,
    cancellation: cancel::Client,
    reaper: Option<reaper::Reaper>,
}

impl PreparedPayload<'_> {
    pub(super) fn run(self) -> Result<i32> {
        let MachineProgram {
            target_cwd,
            cwd,
            path,
            loaded,
            policy,
            monitor_socket,
            inherited,
        } = self.program;
        let exe_path = if loaded.executable.as_os_str().is_empty() {
            &path
        } else {
            &loaded.executable
        };
        std::env::set_current_dir(target_cwd)
            .or_else(|_| nix::unistd::fchdir(self.cwd_fd.as_fd()).map_err(std::io::Error::from))
            .context("enter payload working directory")?;
        drop(self.cwd_fd);
        let active_cwd = std::env::current_dir().unwrap_or_else(|_| cwd.to_path_buf());
        BrokerLaunch {
            loaded: &loaded,
            execfn: path.as_os_str(),
            policy: policy::Policy::new(policy, &active_cwd, exe_path),
            monitor_socket,
            inherited,
            error_pipe: Some(
                self.writer
                    .try_clone()
                    .context("clone payload error channel")?,
            ),
            cancellation: self.cancellation,
            reaper: self.reaper,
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
            let device = fds::BrokerHandle::register(
                vm::Machine::open_kvm().map_err(MachineLaunch::setup_error)?,
            );
            let memory = GuestMemory::new(RAM_SIZE)?;
            let (machine, vcpu) =
                vm::Machine::create(memory, device).map_err(MachineLaunch::setup_error)?;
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

impl MachineLaunch<'_> {
    fn setup_error(error: anyhow::Error) -> anyhow::Error {
        Error::sandbox_setup(error.into_boxed_dyn_error()).into()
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
