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
mod subreaper;
pub(crate) mod supervise;

pub(crate) use self::private::PrivateLaunch;
use super::errno::ErrnoExt;
use super::instance::{HostBackend, HostLaunch};
use super::namespace::{self, NamespaceChild};
use super::placement::PlacementReport;
use super::signals::ForwardSignals;
use crate::error::Error as LandstripError;
use crate::platform::{Sandbox as SandboxBackend, doctor_report, unix::close_inherited_fds};
use crate::policy::{AccessPolicy, ReadAccess};
use crate::protocol::monitor::Call;
use crate::protocol::outcome::{DoctorReport, SandboxPlatform};
use crate::protocol::socket::Socket;
use anyhow::Result;
use filter::FilterSet;
use landlock::LandlockRuleset;
use nix::errno::Errno;
use nix::mount::MsFlags;
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, setsockopt, sockopt};
use nix::unistd::Pid;
use notify::NotificationChannel;
use process::TargetProcess;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{IoSliceMut, Read, Write};
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use subreaper::Subreaper;
use supervise::{NamespaceId, Supervisor, SyscallClass};

enum NotifyStartup {
    Ready(OwnedFd, NamespaceId),
    Call(String),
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

    fn receive(&mut self) -> Result<NotifyStartup> {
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
                return Err(LandstripError::supervise("notify: unexpected eof").into());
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

pub(super) struct Sandbox;

impl Sandbox {
    fn check_host() -> crate::error::Result<()> {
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
            move || match parent.receive()? {
                NotifyStartup::Ready(..) => Ok(()),
                NotifyStartup::Call(monitor) => Err(anyhow::anyhow!("{monitor}")),
            },
        )
        .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?
        .map_err(seccomp_error)
    }
}

impl SandboxBackend for Sandbox {
    fn validate(&self, _policy: &AccessPolicy) -> crate::error::Result<()> {
        Ok(())
    }

    fn check(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        self.validate(policy)?;
        Self::check_host()
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Ok(doctor_report(
            SandboxPlatform::Linux {
                backend: ContainerLaunch::BACKEND,
                placement: PlacementReport::probe(),
            },
            Self::check_host().map_err(Into::into),
        ))
    }

    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        monitor_socket: Option<&mut Socket>,
        inherited_fds: &[RawFd],
    ) -> Result<i32> {
        NotificationChannel::ensure_supported()?;
        let monitor_socket = monitor_socket.as_deref();

        let needs_filesystem = !policy.write_roots.is_empty()
            || !policy.write_denials.roots.is_empty()
            || !policy.write_denials.patterns.is_empty()
            || policy.write_denials.carveouts.has_patterns()
            || !matches!(policy.read_access, ReadAccess::Unrestricted)
            || monitor_socket.is_some();

        let filters = FilterSet::new(policy, SyscallClass::notified(policy, needs_filesystem))?;
        let (parent, child_sock) = NotifySocket::pair()?;
        let backend = ContainerLaunch {
            policy,
            cwd,
            tool,
            args,
            monitor_socket,
            inherited_fds,
            needs_filesystem,
            filters,
            parent,
            child_sock,
            subreaper: Subreaper::acquire()?,
        };
        HostLaunch::run(tool, policy.resources.as_ref(), backend)
    }
}

struct ContainerLaunch<'a> {
    policy: &'a AccessPolicy,
    cwd: &'a Path,
    tool: &'a OsStr,
    args: &'a [OsString],
    monitor_socket: Option<&'a Socket>,
    inherited_fds: &'a [RawFd],
    needs_filesystem: bool,
    filters: FilterSet,
    parent: NotifySocket,
    child_sock: NotifySocket,
    subreaper: Subreaper,
}

impl HostBackend for ContainerLaunch<'_> {
    const BACKEND: super::Backend = super::Backend::Container;

    fn exec(self, child: NamespaceChild) -> ! {
        drop(self.parent);
        let mut child_sock = self.child_sock;
        let monitor_socket = self.monitor_socket;
        let mut handed_off = false;

        let result = (|| -> Result<()> {
            child
                .spawn_tool(&[], || namespace::mount_procfs("/proc", MsFlags::MS_RDONLY))
                .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?;
            std::env::set_current_dir(self.cwd)
                .map_err(|error| LandstripError::launch(self.tool, error))?;

            let socket = child_sock.as_raw_fd();
            let excluded: &[RawFd] = match monitor_socket {
                Some(monitor_socket) => &[socket, monitor_socket.as_raw_fd()],
                None => &[socket],
            };
            close_inherited_fds(excluded, self.inherited_fds).map_err(LandstripError::supervise)?;
            LandlockRuleset::try_from(self.policy)?.enforce()?;

            {
                let notify = self.filters.install()?;
                child_sock.send_listener(notify.as_fd())?;
                handed_off = true;
            }

            let mut child_tool = Command::new(self.tool);
            child_tool.args(self.args);

            let error = child_tool.exec();
            Err(LandstripError::launch(self.tool, error).into())
        })();

        if let Err(error) = result {
            let monitor = Call::from(&error);
            if handed_off || child_sock.send_call(&monitor).is_err() {
                monitor.emit_with_fd(monitor_socket);
            }
        }

        // Successful exec never returns here; keep the program's own
        // status distinct from a launcher failure.
        unsafe { libc::_exit(1) }
    }

    fn supervise(mut self, launch: HostLaunch<'_>) -> Result<i32> {
        self.subreaper.track_descendants();
        drop(self.child_sock);
        let mut signals = ForwardSignals::new(launch.pid())
            .map_err(|error| LandstripError::supervise(error.into_boxed_dyn_error()))?;
        let result = launch.admit(|child| match self.parent.receive()? {
            NotifyStartup::Ready(notify, namespace) => {
                let notify = self.subreaper.retain_listener(notify);
                signals.process_pending()?;
                Supervisor::new(
                    self.policy,
                    child,
                    notify,
                    self.needs_filesystem,
                    self.monitor_socket,
                    namespace,
                    &mut signals,
                )
                .run()
            }
            NotifyStartup::Call(monitor) => {
                Call::emit_record(&monitor, self.monitor_socket);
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
