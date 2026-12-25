// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! KVM machine sandbox backend for Landstrip.
//!
//! # KVM machine shield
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

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

mod abi;
mod arch;
mod cancel;
mod dbus;
pub mod fds;
mod handoff;
pub mod memory;
pub mod network;
pub mod payload;
pub mod policy;
mod ptrace;
mod reaper;
mod robust;
pub mod service;
#[cfg_attr(target_arch = "aarch64", path = "arch/arm64/syscall.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x64/syscall.rs")]
mod syscall;
pub mod vm;

use anyhow::{Context, Result, bail};
use landstrip_container::{Activation, ContainerHost, ContainerShield, Layer};
use landstrip_linux::errno::ErrnoExt;
use landstrip_linux::instance::{HostLaunch, HostPayload, HostRequest};
use landstrip_linux::namespace::{self, NamespaceChild};
use landstrip_linux::remote_memory::RemoteMemory;
use landstrip_linux::supervision::{HostEvents, HostSupervisor};
use landstrip_sandbox::control::Control;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::{LaunchRequest, Sandbox};
use landstrip_sandbox::monitor::{Event, Monitor, MonitorLink};
use landstrip_sandbox::policy::AccessPolicy;
use landstrip_sandbox::shield::{Shield, ShieldOrder};
use memory::GuestMemory;
use nix::mount::MsFlags;
use nix::poll::PollFlags;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use syscalls::Errno;

const RAM_SIZE: usize = vm::ADDRESS_SPACE_SIZE;

/// A KVM guest, alone or stacked with the container shield.
/// A KVM guest, alone or stacked with the container shield.
pub struct MachineShield {
    /// When the container layer is activated relative to the VM.
    pub layer: Option<Activation>,
}

impl MachineShield {
    fn shields(&self) -> landstrip_sandbox::error::Result<ShieldOrder> {
        ShieldOrder::from_layers(match self.layer {
            None => &[Shield::Machine],
            Some(Activation::BeforeVm) => &[Shield::Container, Shield::Machine],
            Some(Activation::AfterVm) => &[Shield::Machine, Shield::Container],
        })
    }

    fn probe_machine() -> Result<()> {
        vm::Machine::probe()?;
        RemoteMemory::probe()?;
        namespace::probe()
    }

    /// Continue a broker or reaper that re-executed this program, before the
    /// command line is parsed. Returns `None` in any other process.
    /// Continues a broker or reaper re-executed by the machine launch.
    ///
    /// # Errors
    ///
    /// Returns an error when the handoff descriptor is missing or invalid,
    /// or when the resumed broker or reaper fails.
    pub fn resume_if_requested(monitor: &'static dyn Monitor) -> Option<Result<i32>> {
        let mut args = std::env::args_os().skip(1);
        let mode = args.next()?;
        let resumes_broker = mode == handoff::RESUME;
        if !resumes_broker && mode != reaper::REAP {
            return None;
        }
        Some((|| {
            let number = args.next().context("missing broker handoff descriptor")?;
            anyhow::ensure!(args.next().is_none(), "unexpected broker handoff argument");
            let descriptor = number
                .to_str()
                .context("invalid broker handoff descriptor")?
                .parse()?;
            if resumes_broker {
                service::RestartState::resume(descriptor, monitor)
            } else {
                reaper::Reaper::serve(descriptor)
            }
        })())
    }
}

impl Sandbox for MachineShield {
    fn probe(&self, monitor: &'static dyn Monitor) -> Result<()> {
        match self.layer {
            None => Self::probe_machine(),
            Some(Activation::BeforeVm) => {
                ContainerShield.probe(monitor)?;
                Self::probe_machine()
            }
            Some(Activation::AfterVm) => {
                Self::probe_machine()?;
                ContainerShield.probe(monitor)
            }
        }
    }

    fn validate(&self, _policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        Ok(())
    }

    fn execute(&self, policy: &AccessPolicy, mut launch: LaunchRequest<'_>) -> Result<i32> {
        let limits = launch.limits;
        let request = HostRequest {
            shields: self.shields()?,
            program: launch.tool,
            limits: limits.as_ref(),
            control: launch.control,
        };
        let inherited_fds = std::mem::take(&mut launch.inherited_fds);
        request.run(
            inherited_fds,
            MachineLaunch::prepare(policy, launch, self.layer)?,
        )
    }
}

impl<'a> MachineLaunch<'a> {
    fn prepare(
        policy: &'a AccessPolicy,
        request: LaunchRequest<'a>,
        activation: Option<Activation>,
    ) -> Result<Self> {
        let LaunchRequest {
            cwd,
            tool,
            args,
            control,
            monitor,
            monitor_stream,
            ..
        } = request;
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
        let (host, layer) = activation
            .map(|order| {
                Layer::prepare(policy, monitor_stream.is_some(), true)
                    .map(|(host, layer)| (host, (order, layer)))
            })
            .transpose()?
            .unzip();
        let relay = if host.is_some()
            && MonitorLink::new(monitor, monitor_stream.as_ref().map(AsFd::as_fd)).can_reply()
        {
            Some(UnixStream::pair().context("create monitor relay")?)
        } else {
            None
        };
        Ok(Self {
            reader,
            writer,
            supervisor,
            host,
            relay,
            control,
            monitor,
            monitor_stream,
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
                    layer,
                },
            },
        })
    }

    pub(crate) fn with_payload(
        self,
        inherited: &[RawFd],
        start: impl FnOnce(PreparedPayload<'_>) -> Result<i32>,
    ) -> i32 {
        drop(self.reader);
        drop(self.supervisor);
        drop(self.host);
        let monitor = self.monitor;
        let mut monitor_stream = self.monitor_stream.take();
        if let Some((parent, child)) = self.relay {
            drop(parent);
            monitor_stream = Some(child.into());
        }
        let writer = self.writer;
        // Keep the original channel until we can report failures on the relocated one.
        let channel = fds::GuestFd::init_limits(inherited).and_then(|()| {
            fds::BrokerHandle::duplicate_above(&writer).context("relocate payload error channel")
        });
        let channel = match channel {
            Ok(channel) => channel,
            Err(error) => return Self::fail(monitor, &writer, &Self::setup_error(error)),
        };
        drop(writer);
        self.payload
            .prepare(&channel, monitor, monitor_stream)
            .and_then(start)
            .unwrap_or_else(|error| Self::fail(monitor, channel.get(), &error))
    }

    fn fail(monitor: &'static dyn Monitor, writer: &UnixStream, error: &anyhow::Error) -> i32 {
        if let Err(cause) = Self::report(monitor, writer, error) {
            tracing::warn!(error = %cause, "report payload failure");
            MonitorLink::new(monitor, None).emit(&Event::Failure(error));
        }
        1
    }

    /// Sends a failure to the launcher, which relays it to the monitor.
    fn report(
        monitor: &dyn Monitor,
        mut writer: &UnixStream,
        error: &anyhow::Error,
    ) -> io::Result<()> {
        let record = monitor.encode(&Event::Failure(error))?;
        writer.write_all(record.as_bytes())
    }
}

pub(crate) struct MachineLaunch<'a> {
    reader: UnixStream,
    writer: UnixStream,
    supervisor: UnixDatagram,
    payload: PayloadChild<'a>,
    host: Option<ContainerHost<'a>>,
    relay: Option<(UnixStream, UnixStream)>,
    control: &'a dyn Control,
    monitor: &'static dyn Monitor,
    monitor_stream: &'a mut Option<OwnedFd>,
}

struct MachineEvents {
    supervisor: cancel::Supervisor,
    request_words: Box<[u64]>,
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
            self.supervisor.receive(&mut self.request_words)?;
        }
        Ok(())
    }
}

impl HostPayload for MachineLaunch<'_> {
    fn exec(self, child: NamespaceChild, startup: io::PipeWriter, inherited: &[RawFd]) -> ! {
        drop(startup);
        let code = self.with_payload(inherited, |payload| {
            child.spawn_tool(&[payload.writer.as_raw_fd()], || {
                let flags = if payload.program.layer.is_some() {
                    MsFlags::MS_RDONLY
                } else {
                    MsFlags::empty()
                };
                namespace::mount_procfs("/proc", flags)
            })?;
            payload.run(inherited)
        });
        unsafe { libc::_exit(code) }
    }

    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32> {
        let monitor = MonitorLink::new(self.monitor, self.monitor_stream.as_ref().map(AsFd::as_fd));
        drop(self.payload);
        drop(self.writer);
        let mut events = MachineEvents {
            supervisor: cancel::Supervisor::new(self.supervisor, launch.pid().as_raw()),
            // A cancellation datagram holds one tag byte and up to 64 KiB total.
            request_words: vec![0; (65536 - 1) / size_of::<u64>()].into_boxed_slice(),
            reader: Some(self.reader),
            message: Vec::new(),
        };
        let code = match self.host {
            Some(host) => host.supervise(
                launch,
                monitor,
                Some(&mut events),
                self.relay.map(|(parent, _)| parent),
            )?,
            None => HostSupervisor::exit_code(launch.admit(|host| host.wait([&mut events]))?),
        };
        if let Some(mut reader) = events.reader {
            reader
                .read_to_end(&mut events.message)
                .context("read the payload result")?;
        }
        if events.message.is_empty() {
            return Ok(code);
        }
        let message = String::from_utf8(events.message).context("decode the payload result")?;
        self.control.launch_failed();
        service::Denials::emit_host_record(&message, monitor);
        Ok(1)
    }
}

struct MachineProgram<'a> {
    target_cwd: PathBuf,
    cwd: &'a Path,
    path: PathBuf,
    loaded: payload::LoadedProgram,
    policy: &'a AccessPolicy,
    layer: Option<(Activation, Layer<'a>)>,
}

struct PayloadChild<'a> {
    program: MachineProgram<'a>,
    cwd_fd: OwnedFd,
    cancellation: cancel::PendingClient,
    reaper: Option<OwnedFd>,
}

impl<'a> PayloadChild<'a> {
    fn prepare(
        self,
        writer: &'a fds::BrokerHandle<UnixStream>,
        monitor: &'static dyn Monitor,
        monitor_stream: Option<OwnedFd>,
    ) -> Result<PreparedPayload<'a>> {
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
            monitor,
            monitor_stream,
            cwd_fd,
            cancellation,
            reaper,
        })
    }
}

pub(crate) struct PreparedPayload<'a> {
    program: MachineProgram<'a>,
    writer: &'a fds::BrokerHandle<UnixStream>,
    monitor: &'static dyn Monitor,
    monitor_stream: Option<OwnedFd>,
    cwd_fd: fds::BrokerFd,
    cancellation: cancel::Client,
    reaper: Option<reaper::Reaper>,
}

impl PreparedPayload<'_> {
    pub(crate) fn run(self, inherited: &[RawFd]) -> Result<i32> {
        let MachineProgram {
            target_cwd,
            cwd,
            path,
            loaded,
            policy,
            layer,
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
            policy: policy::Policy::new(policy, &active_cwd, exe_path),
            loaded,
            execfn: path.as_os_str(),
            layer,
            monitor: self.monitor,
            monitor_stream: self.monitor_stream,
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
    loaded: payload::LoadedProgram,
    execfn: &'a OsStr,
    policy: policy::Policy,
    layer: Option<(Activation, Layer<'a>)>,
    monitor: &'static dyn Monitor,
    monitor_stream: Option<OwnedFd>,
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
            layer,
            monitor,
            monitor_stream,
            inherited,
            error_pipe,
            cancellation,
            reaper,
        } = self;
        let restart_image = handoff::RestartImage::pin()?;
        let monitor_stream = monitor_stream
            .map(|stream| fds::GuestFd::duplicate_above(stream.as_raw_fd()))
            .transpose()?;
        let ptrace = ptrace::PtraceTable::new()?;
        let channel = service::Channel::new()?;
        let dbus_proxies = layer.is_none().then(dbus::DbusProxies::new);
        let (mut before, after) = match layer {
            Some((Activation::BeforeVm, layer)) => (Some(fds::BrokerHandle::register(layer)), None),
            Some((Activation::AfterVm, layer)) => (None, Some(fds::BrokerHandle::register(layer))),
            None => (None, None),
        };
        let (machine, mut vcpu, mqueue) = {
            let _range = fds::Range::reserve(inherited)?;
            let mqueue = service::MqueueNamespace::probe();
            let device = fds::BrokerHandle::register(
                vm::Machine::open_kvm().map_err(MachineLaunch::setup_error)?,
            );
            if let Some(layer) = &mut before {
                layer.get_mut().activate()?;
            }
            let memory = GuestMemory::new(RAM_SIZE)?;
            let (machine, vcpu) =
                vm::Machine::create(memory, device).map_err(MachineLaunch::setup_error)?;
            (machine, vcpu, mqueue)
        };
        drop(before);
        let launch = loaded.payload.load(&machine.memory)?;
        tracing::debug!("machine guest loaded");
        if let Some(mut layer) = after {
            layer.get_mut().activate()?;
        }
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
        drop(loaded);
        let broker = service::Broker::new(
            (machine, vcpu),
            launch,
            stack.auxv,
            policy,
            service::BrokerFiles {
                monitor,
                monitor_stream,
                channel,
                error_pipe,
                cancellation,
                mqueue,
                ptrace,
                restart_image,
                reaper,
                dbus_proxies,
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
