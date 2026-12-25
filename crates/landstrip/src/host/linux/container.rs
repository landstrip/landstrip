// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod dbus;
pub(crate) mod error;
mod filter;
mod fs;
mod grant;
mod landlock;
mod mounts;
pub(crate) mod network;
pub(crate) mod notify;
mod private;
pub(crate) mod process;
pub(crate) mod procfs;
mod relay;
mod subreaper;
pub(crate) mod supervise;

pub(crate) use self::private::PrivateLaunch;
use super::errno::ErrnoExt;
use super::instance::{HostLaunch, HostPayload, HostRequest};
use super::namespace::{self, NamespaceChild};
use super::supervision::{HostEvents, HostSupervisor};
use crate::host::posix::fd::close_inherited_fds;
use crate::jobs::Control;
use crate::protocol::monitor::Call;
use crate::protocol::socket::Socket;
use anyhow::Result;
use filter::FilterSet;
use landlock::LandlockRuleset;
use landstrip_sandbox::error::Error as LandstripError;
use landstrip_sandbox::policy::{AccessPolicy, ReadAccess};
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

    fn send_call(&mut self, monitor: &Call) -> Result<()> {
        let payload = monitor.encode()?;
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

    fn receive(&mut self, host: Option<&mut HostSupervisor>) -> Result<NotifyStartup> {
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
                if length > 1_048_576 {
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

pub(super) struct Container<'a> {
    cwd: &'a Path,
    tool: &'a OsStr,
    monitor_socket: Option<&'a Socket>,
    layer: Layer<'a>,
}

impl Container<'_> {
    pub(super) fn probe() -> landstrip_sandbox::error::Result<()> {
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
                    Err(error) => child.send_call(&Call::from(&error)),
                };
                if let Err(error) = result {
                    tracing::debug!(error = %format_args!("{error:#}"), "seccomp listener probe child");
                }
            },
            move || match parent.receive(None)? {
                NotifyStartup::Ready(..) => Ok(()),
                NotifyStartup::Call(monitor) => Err(anyhow::anyhow!("{monitor}")),
                NotifyStartup::Closed { .. } => Err(LandstripError::supervise("notify: unexpected eof").into()),
            },
        )
        .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?
        .map_err(seccomp_error)
    }

    pub(super) fn execute(
        request: HostRequest<'_>,
        policy: &AccessPolicy,
        cwd: &Path,
        monitor_socket: Option<&Socket>,
        inherited_fds: Vec<OwnedFd>,
        payload: impl FnOnce() -> Result<i32>,
    ) -> Result<i32> {
        let (host, layer) = Layer::prepare(policy, monitor_socket.is_some(), false)?;
        let shield = ContainerLaunch {
            container: Container {
                cwd,
                tool: request.program,
                monitor_socket,
                layer,
            },
            payload,
            host,
        };
        request.run(inherited_fds, shield)
    }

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
        let excluded: &[RawFd] = match self.monitor_socket {
            Some(monitor_socket) => &[socket, startup, monitor_socket.as_raw_fd()],
            None => &[socket, startup],
        };
        close_inherited_fds(excluded, inherited_fds).map_err(LandstripError::supervise)?;
        self.layer.activate()
    }
}

pub(super) enum Activation {
    BeforeVm,
    AfterVm,
}

pub(super) struct Layer<'a> {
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
    pub(super) fn prepare(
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

    pub(super) fn activate(&mut self) -> Result<()> {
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

pub(super) struct ContainerHost<'a> {
    policy: &'a AccessPolicy,
    needs_filesystem: bool,
    parent: NotifySocket,
    subreaper: Subreaper,
}

impl<F: FnOnce() -> Result<i32>> HostPayload for ContainerLaunch<'_, F> {
    fn exec(mut self, child: NamespaceChild, startup: PipeWriter, inherited_fds: &[RawFd]) -> ! {
        drop(self.host.parent);
        let monitor_socket = self.container.monitor_socket;
        if let Err(error) = self
            .container
            .enforce(child, startup.as_raw_fd(), inherited_fds)
        {
            Control::report_failure(startup);
            let monitor = Call::from(&error);
            if self.container.layer.socket.send_call(&monitor).is_err() {
                monitor.emit_with_fd(monitor_socket);
            }
            unsafe { libc::_exit(1) }
        }
        drop(self.container.layer);
        let status = match (self.payload)() {
            Ok(status) => status,
            Err(error) => {
                Control::report_failure(startup);
                Call::from(&error).emit_with_fd(monitor_socket);
                1
            }
        };
        unsafe { libc::_exit(status) }
    }

    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32> {
        drop(self.container.layer);
        drop(self.payload);
        self.host
            .supervise(launch, self.container.monitor_socket, None, None)
    }
}

impl ContainerHost<'_> {
    pub(super) fn supervise(
        mut self,
        launch: HostLaunch<'_>,
        monitor: Option<&Socket>,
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
                Call::emit_record(&record, monitor);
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
