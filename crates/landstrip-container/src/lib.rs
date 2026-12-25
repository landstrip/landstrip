// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Landlock and seccomp mediation on the host kernel.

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

mod dbus;
pub mod error;
mod filter;
mod fs;
mod grant;
mod landlock;
mod mounts;
pub mod network;
mod notify;
mod private;
pub mod process;
pub mod procfs;
mod relay;
mod subreaper;
pub mod supervise;

pub use self::notify::QueryDecision;
pub use self::private::PrivateLaunch;
use anyhow::Result;
use filter::FilterSet;
use landlock::LandlockRuleset;
use landstrip_linux::errno::ErrnoExt;
use landstrip_linux::instance::{HostLaunch, HostPayload, HostRequest};
use landstrip_linux::namespace::{self, NamespaceChild};
use landstrip_linux::native::Native;
use landstrip_linux::supervision::{HostEvents, HostSupervisor};
use landstrip_sandbox::descriptors::Retained;
use landstrip_sandbox::error::Error as LandstripError;
use landstrip_sandbox::launch::{LaunchRequest, Sandbox};
use landstrip_sandbox::monitor::{Event, MAX_RECORD_BYTES, Monitor, MonitorLink};
use landstrip_sandbox::policy::{AccessPolicy, ReadAccess};
use landstrip_sandbox::shield::{Shield, ShieldOrder};
use nix::errno::Errno;
use nix::mount::MsFlags;
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, setsockopt, sockopt};
use nix::unistd::Pid;
use notify::NotificationChannel;
use process::TargetProcess;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{IoSliceMut, PipeWriter, Read, Write};
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use subreaper::Subreaper;
use supervise::{NamespaceId, Supervisor};

enum NotifyStartup {
    Ready(OwnedFd, NamespaceId),
    Call(String),
    Closed { cancelled: bool },
}

struct NotifySocket {
    socket: File,
}

impl AsRawFd for NotifySocket {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl NotifySocket {
    fn pair() -> Result<(Self, Self)> {
        let (parent, child) = UnixStream::pair().map_err(LandstripError::supervise)?;
        setsockopt(&parent, sockopt::PassCred, &true).map_err(LandstripError::supervise_errno)?;
        Ok((
            Self {
                socket: File::from(OwnedFd::from(parent)),
            },
            Self {
                socket: File::from(OwnedFd::from(child)),
            },
        ))
    }

    fn send_listener(&mut self, fd: BorrowedFd<'_>) -> Result<()> {
        let fd_bytes = fd.as_raw_fd().to_ne_bytes();
        let packet = [0_u8, fd_bytes[0], fd_bytes[1], fd_bytes[2], fd_bytes[3]];
        self.socket
            .write_all(&packet)
            .map_err(LandstripError::supervise)?;
        let mut ack = [0_u8];
        self.socket
            .read_exact(&mut ack)
            .map_err(LandstripError::supervise)?;
        if ack != [0] {
            return Err(LandstripError::supervise("notify: invalid acknowledgment").into());
        }
        Ok(())
    }

    fn send_failure(&mut self, monitor: &dyn Monitor, error: &anyhow::Error) -> Result<()> {
        let payload = monitor.encode(&Event::Failure(error))?;
        let length = u32::try_from(payload.len())
            .map_err(|_| LandstripError::supervise("notify: monitor call is too large"))?;

        self.socket
            .write_all(&[1_u8])
            .map_err(LandstripError::supervise)?;
        self.socket
            .write_all(&length.to_be_bytes())
            .map_err(LandstripError::supervise)?;
        self.socket
            .write_all(payload.as_bytes())
            .map_err(LandstripError::supervise)?;
        Ok(())
    }

    fn receive(&mut self, host: Option<&mut HostSupervisor<'_>>) -> Result<NotifyStartup> {
        let cancelled = match host {
            Some(host) => host.wait_readable(self.socket.as_fd())?,
            None => false,
        };
        let mut marker = [0_u8];
        let mut iov = [IoSliceMut::new(&mut marker)];
        let mut control = nix::cmsg_space!(libc::ucred);
        let sender = loop {
            let message = match recvmsg::<()>(
                self.socket.as_raw_fd(),
                &mut iov,
                Some(&mut control),
                MsgFlags::empty(),
            ) {
                Ok(message) => message,
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(LandstripError::supervise_errno(error).into()),
            };
            let mut sender = None;
            for control in message.cmsgs().map_err(LandstripError::supervise_errno)? {
                if let ControlMessageOwned::ScmCredentials(credentials) = control {
                    sender = Some(credentials.pid());
                }
            }
            if message.bytes == 0 {
                return Ok(NotifyStartup::Closed { cancelled });
            }
            break sender;
        };

        match marker[0] {
            0 => {
                let sender = sender.ok_or_else(|| {
                    LandstripError::supervise("notify: missing sender credentials")
                })?;
                let mut number = [0_u8; mem::size_of::<RawFd>()];
                self.socket
                    .read_exact(&mut number)
                    .map_err(LandstripError::supervise)?;
                let target = TargetProcess::new(Pid::from_raw(sender));
                let notify =
                    target
                        .duplicate_fd(RawFd::from_ne_bytes(number))
                        .map_err(|error| {
                            let cause = anyhow::Error::new(error.errno().into_io())
                                .context("duplicate seccomp listener via pidfd");
                            LandstripError::supervise(cause.into_boxed_dyn_error())
                        })?;
                let namespace =
                    NamespaceId::try_from(&target).map_err(LandstripError::supervise)?;
                self.socket
                    .write_all(&[0_u8])
                    .map_err(LandstripError::supervise)?;
                Ok(NotifyStartup::Ready(notify, namespace))
            }
            1 => {
                let mut length = [0_u8; 4];
                self.socket
                    .read_exact(&mut length)
                    .map_err(LandstripError::supervise)?;
                let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
                if length > MAX_RECORD_BYTES {
                    return Err(
                        LandstripError::supervise("notify: monitor call is too large").into(),
                    );
                }
                let mut payload = vec![0_u8; length];
                self.socket
                    .read_exact(&mut payload)
                    .map_err(LandstripError::supervise)?;
                let monitor = String::from_utf8(payload).map_err(|error| {
                    LandstripError::supervise(format!("notify: invalid monitor call: {error}"))
                })?;
                Ok(NotifyStartup::Call(monitor))
            }
            _ => Err(LandstripError::supervise("notify: invalid marker").into()),
        }
    }
}

/// Landlock and seccomp mediation on the host kernel.
pub struct ContainerShield;

impl Sandbox for ContainerShield {
    fn probe(&self, monitor: &'static dyn Monitor) -> Result<()> {
        let seccomp_error = |error: anyhow::Error| match error.downcast::<LandstripError>() {
            Ok(LandstripError::SuperviseFailed { source }) => LandstripError::sandbox_setup(source),
            Ok(error) => error,
            Err(error) => LandstripError::sandbox_setup(error.into_boxed_dyn_error()),
        };
        NotificationChannel::ensure_supported()?;
        let (mut parent, mut child) = NotifySocket::pair().map_err(seccomp_error)?;
        namespace::probe_with(
            || namespace::mount_procfs("/proc", MsFlags::MS_RDONLY),
            move || {
                let listener = LandlockRuleset::probe().and_then(|()| FilterSet::probe_listener());
                let result = match listener {
                    Ok(listener) => child.send_listener(listener.as_fd()),
                    Err(error) => child.send_failure(monitor, &error),
                };
                if let Err(error) = result {
                    tracing::debug!(error = %format_args!("{error:#}"), "seccomp listener probe child");
                }
            },
            move || match parent.receive(None)? {
                NotifyStartup::Ready(..) => Ok(()),
                NotifyStartup::Call(record) => Err(anyhow::anyhow!("{record}")),
                NotifyStartup::Closed { .. } => Err(LandstripError::supervise("notify: unexpected eof").into()),
            },
        )
        .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?
        .map_err(|error| seccomp_error(error).into())
    }

    fn validate(&self, _policy: &AccessPolicy) -> landstrip_sandbox::error::Result<()> {
        Ok(())
    }

    fn execute(&self, policy: &AccessPolicy, launch: LaunchRequest<'_>) -> Result<i32> {
        let LaunchRequest {
            cwd,
            tool,
            args,
            limits,
            control,
            monitor,
            monitor_stream,
            inherited_fds,
            environment,
        } = launch;
        let monitor = MonitorLink::new(monitor, monitor_stream.as_ref().map(AsFd::as_fd));
        let request = HostRequest {
            shields: ShieldOrder::from_layers(&[Shield::Container])?,
            program: tool,
            limits: limits.as_ref(),
            control,
        };
        let (host, layer) = Layer::prepare(policy, monitor.stream().is_some(), false)?;
        let payload = ContainerLaunch {
            container: Container {
                cwd,
                tool,
                monitor,
                layer,
            },
            payload: move || {
                let error = Native::command(tool, args, environment.as_ref()).exec();
                Err(LandstripError::launch(tool, error).into())
            },
            host,
        };
        request.run(inherited_fds, payload)
    }
}

struct Container<'a> {
    cwd: &'a Path,
    tool: &'a OsStr,
    monitor: MonitorLink<'a>,
    layer: Layer<'a>,
}

impl Container<'_> {
    fn enforce(
        &mut self,
        child: NamespaceChild,
        startup: RawFd,
        inherited_fds: &[RawFd],
    ) -> Result<()> {
        child
            .spawn_tool(&[], || namespace::mount_procfs("/proc", MsFlags::MS_RDONLY))
            .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?;
        std::env::set_current_dir(self.cwd)
            .map_err(|error| LandstripError::launch(self.tool, error))?;

        let socket = self.layer.as_raw_fd();
        let until_exec: &[RawFd] = match self.monitor.stream() {
            Some(stream) => &[socket, startup, stream.as_raw_fd()],
            None => &[socket, startup],
        };
        Retained {
            until_exec,
            inherited: inherited_fds,
        }
        .close_others()
        .map_err(LandstripError::supervise)?;
        self.layer.activate()
    }
}

/// When a machine enters its container layer.
#[derive(Clone, Copy)]
pub enum Activation {
    /// Install the container layer before creating the virtual machine.
    BeforeVm,
    /// Install the container layer after creating the virtual machine.
    AfterVm,
}

/// Prepared container mediation state activated by the host process.
pub struct Layer<'a> {
    policy: &'a AccessPolicy,
    socket: NotifySocket,
    filters: FilterSet,
}

impl AsRawFd for Layer<'_> {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl<'a> Layer<'a> {
    /// Prepares the container host state and its activation layer.
    ///
    /// # Errors
    ///
    /// Returns an error when the notification channel or seccomp filter cannot
    /// be prepared, or when the subreaper cannot be acquired.
    pub fn prepare(
        policy: &'a AccessPolicy,
        monitored: bool,
        machine: bool,
    ) -> Result<(ContainerHost<'a>, Self)> {
        NotificationChannel::ensure_supported()?;
        let needs_filesystem = !policy.write_roots.is_empty()
            || !policy.write_denials.roots.is_empty()
            || !policy.write_denials.patterns.is_empty()
            || policy.write_denials.carveouts.has_patterns()
            || !matches!(policy.read_access, ReadAccess::Unrestricted)
            || monitored;
        let filters = FilterSet::new(policy, needs_filesystem, machine)?;
        let (parent, socket) = NotifySocket::pair()?;
        Ok((
            ContainerHost {
                policy,
                needs_filesystem,
                parent,
                subreaper: Subreaper::acquire()?,
            },
            Self {
                policy,
                socket,
                filters,
            },
        ))
    }

    /// Enforces the Landlock ruleset and installs the seccomp filter.
    ///
    /// # Errors
    ///
    /// Returns an error when the ruleset or filter cannot be installed, or when
    /// the notification listener cannot be sent to the host.
    pub fn activate(&mut self) -> Result<()> {
        LandlockRuleset::try_from(self.policy)?.enforce()?;
        let notify = self.filters.install()?;
        self.socket.send_listener(notify.as_fd())?;
        tracing::debug!("container shield active");
        Ok(())
    }
}

struct ContainerLaunch<'a, F> {
    container: Container<'a>,
    payload: F,
    host: ContainerHost<'a>,
}

/// Container supervisor state held by the host process.
pub struct ContainerHost<'a> {
    policy: &'a AccessPolicy,
    needs_filesystem: bool,
    parent: NotifySocket,
    subreaper: Subreaper,
}

impl<F: FnOnce() -> Result<i32>> HostPayload for ContainerLaunch<'_, F> {
    fn exec(mut self, child: NamespaceChild, startup: PipeWriter, inherited_fds: &[RawFd]) -> ! {
        drop(self.host.parent);
        let monitor = self.container.monitor;
        if let Err(error) = self
            .container
            .enforce(child, startup.as_raw_fd(), inherited_fds)
        {
            LaunchRequest::report_failure(startup);
            let socket = &mut self.container.layer.socket;
            if socket.send_failure(monitor.monitor(), &error).is_err() {
                monitor.emit(&Event::Failure(&error));
            }
            unsafe { libc::_exit(1) }
        }
        drop(self.container.layer);
        let status = match (self.payload)() {
            Ok(status) => status,
            Err(error) => {
                LaunchRequest::report_failure(startup);
                monitor.emit(&Event::Failure(&error));
                1
            }
        };
        unsafe { libc::_exit(status) }
    }

    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32> {
        drop(self.container.layer);
        drop(self.payload);
        self.host
            .supervise(launch, self.container.monitor, None, None)
    }
}

impl ContainerHost<'_> {
    /// Supervises the launched container process and returns its exit code.
    ///
    /// # Errors
    ///
    /// Returns an error when notification reception, waiting, or subreaper
    /// teardown fails.
    pub fn supervise(
        mut self,
        launch: HostLaunch<'_>,
        monitor: MonitorLink<'_>,
        machine: Option<&mut dyn HostEvents>,
        relay: Option<UnixStream>,
    ) -> Result<i32> {
        self.subreaper.track_descendants();
        let result = launch.admit(|mut host| match self.parent.receive(Some(&mut host))? {
            NotifyStartup::Ready(notify, namespace) => {
                let notify = self.subreaper.retain_listener(notify);
                let mut supervisor = Supervisor::new(
                    self.policy,
                    notify,
                    self.needs_filesystem,
                    monitor,
                    relay,
                    namespace,
                );
                let status = match machine {
                    Some(events) => host.wait([&mut supervisor, events])?,
                    None => host.wait([&mut supervisor])?,
                };
                Ok(supervisor.finish(status))
            }
            NotifyStartup::Closed { cancelled: true } => {
                let status = match machine {
                    Some(events) => host.wait([events])?,
                    None => host.wait([])?,
                };
                Ok(HostSupervisor::exit_code(status))
            }
            NotifyStartup::Closed { cancelled: false } => {
                let events =
                    machine.ok_or_else(|| LandstripError::supervise("notify: unexpected eof"))?;
                host.wait([events])?;
                Ok(1)
            }
            NotifyStartup::Call(record) => {
                monitor.emit_record(&record);
                host.wait([])?;
                Ok(1)
            }
        });
        let finished = self.subreaper.finish();
        if result.is_err()
            && let Err(error) = &finished
        {
            tracing::error!(error = %format_args!("{error:#}"), "subreaper teardown");
        }
        result.and_then(|status| finished.map(|()| status))
    }
}
