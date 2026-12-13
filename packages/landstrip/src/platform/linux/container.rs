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
pub(crate) mod process;
pub(crate) mod procfs;
mod subreaper;
pub(crate) mod supervise;

use super::errno::ErrnoExt;
use super::instance::{Instance, PlacementRequest};
use super::namespace::{self, ForkResult, Launch};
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
use landlock::{Grant, LandlockRuleset};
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

#[derive(Clone, Copy)]
enum Filesystem<'a> {
    Inherited(&'a AccessPolicy),
    Private {
        readonly: &'a [(&'a Path, &'a Path)],
        grants: &'a [Grant<'a>],
    },
}

impl Filesystem<'_> {
    fn mount(self) -> Result<()> {
        match self {
            Self::Inherited(_) => namespace::mount_procfs("/proc", MsFlags::MS_RDONLY),
            Self::Private { readonly, .. } => mounts::enter(readonly),
        }
    }

    fn restrict(self) -> Result<()> {
        let ruleset = match self {
            Self::Inherited(policy) => LandlockRuleset::try_from(policy)?,
            Self::Private { grants, .. } => LandlockRuleset::from_grants(grants)
                .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?,
        };
        ruleset.enforce()
    }
}

pub(super) struct Sandbox;

impl Sandbox {
    fn check_host() -> crate::error::Result<()> {
        LandlockRuleset::probe()?;
        let seccomp_error = |error: anyhow::Error| match error.downcast::<LandstripError>() {
            Ok(LandstripError::SuperviseFailed { source }) => LandstripError::sandbox_setup(source),
            Ok(error) => error,
            Err(error) => LandstripError::sandbox_setup(error.into_boxed_dyn_error()),
        };
        NotificationChannel::ensure_supported()?;
        let (mut parent, mut child) = NotifySocket::pair().map_err(seccomp_error)?;
        let toolchain = Path::new("/usr");
        let filesystem = Filesystem::Private {
            readonly: &[(toolchain, toolchain)],
            grants: &[
                Grant::Read(toolchain),
                Grant::Execute(Path::new("/usr/bin")),
                Grant::Write(Path::new("/tmp")),
            ],
        };
        namespace::probe_with(
            || filesystem.mount(),
            move || {
                let listener = filesystem
                    .restrict()
                    .and_then(|()| FilterSet::probe_listener());
                let result = match listener {
                    Ok(listener) => child.send_listener(listener.as_fd()),
                    Err(error) => child.send_call(&Call::from(&error)),
                };
                if let Err(error) = result {
                    log::debug!("seccomp listener probe child: {error:#}");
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
            SandboxPlatform::Linux,
            Self::check_host().map_err(Into::into),
        )
        .with_backend(super::Backend::Container)
        .with_placement(PlacementReport::probe()))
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
        // Keep the existing policy until the brokerless cutover.
        Self::execute_with_filesystem(
            Filesystem::Inherited(policy),
            policy,
            &ToolCommand {
                cwd,
                tool,
                args,
                monitor_socket: monitor_socket.as_deref(),
                inherited_fds,
            },
        )
    }
}

/// The tool the sandboxed child execs and the descriptors it keeps.
struct ToolCommand<'a> {
    cwd: &'a Path,
    tool: &'a OsStr,
    args: &'a [OsString],
    monitor_socket: Option<&'a Socket>,
    inherited_fds: &'a [RawFd],
}

impl Sandbox {
    fn execute_with_filesystem(
        filesystem: Filesystem<'_>,
        policy: &AccessPolicy,
        command: &ToolCommand<'_>,
    ) -> Result<i32> {
        NotificationChannel::ensure_supported()?;

        let needs_filesystem = !policy.write_roots.is_empty()
            || !policy.write_denials.roots.is_empty()
            || !policy.write_denials.patterns.is_empty()
            || policy.write_denials.carveouts.has_patterns()
            || !matches!(policy.read_access, ReadAccess::Unrestricted)
            || command.monitor_socket.is_some();

        let filters = FilterSet::new(policy, SyscallClass::notified(policy, needs_filesystem))?;
        let (parent, child_sock) = NotifySocket::pair()?;
        let launch = Launch::new()
            .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?;
        let mut subreaper = Subreaper::acquire()?;

        let fork_result = unsafe { launch.fork() }
            .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?;
        match fork_result {
            ForkResult::Child(child) => {
                drop(parent);
                Self::exec_child(child, filesystem, &filters, child_sock, command)
            }
            ForkResult::Parent { child, gate } => {
                subreaper.track_descendants();
                drop(child_sock);
                let mut signals = ForwardSignals::new(child)
                    .map_err(|error| LandstripError::supervise(error.into_boxed_dyn_error()))?;
                let request = PlacementRequest::Best(policy.resources.as_ref());
                let result = Instance::admit(child, gate, request)
                    .map_err(Into::into)
                    .and_then(|_instance| {
                        Self::supervise_child(
                            policy,
                            child,
                            parent,
                            &mut subreaper,
                            &mut signals,
                            needs_filesystem,
                            command.monitor_socket,
                        )
                    });
                let finished = subreaper.finish();
                if result.is_err()
                    && let Err(error) = &finished
                {
                    log::error!("subreaper teardown: {error:#}");
                }
                result.and_then(|status| finished.map(|()| status))
            }
        }
    }

    /// Confines the forked child and execs the tool, reporting a setup
    /// failure to the parent before exiting.
    fn exec_child(
        child: namespace::NamespaceChild,
        filesystem: Filesystem<'_>,
        filters: &FilterSet,
        mut child_sock: NotifySocket,
        command: &ToolCommand<'_>,
    ) -> ! {
        let monitor_socket = command.monitor_socket;
        let mut handed_off = false;

        let result = (|| -> Result<()> {
            child
                .spawn_tool(&[], || filesystem.mount())
                .map_err(|error| LandstripError::sandbox_setup(error.into_boxed_dyn_error()))?;
            std::env::set_current_dir(command.cwd)
                .map_err(|error| LandstripError::launch(command.tool, error))?;

            let socket = child_sock.as_raw_fd();
            let excluded: &[RawFd] = match monitor_socket {
                Some(monitor_socket) => &[socket, monitor_socket.as_raw_fd()],
                None => &[socket],
            };
            close_inherited_fds(excluded, command.inherited_fds)
                .map_err(LandstripError::supervise)?;
            filesystem.restrict()?;

            {
                let notify = filters.install()?;
                child_sock.send_listener(notify.as_fd())?;
                handed_off = true;
            }

            let mut child_tool = Command::new(command.tool);
            child_tool.args(command.args);

            let error = child_tool.exec();
            Err(LandstripError::launch(command.tool, error).into())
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

    /// Supervises the child once it hands over its seccomp listener.
    fn supervise_child(
        policy: &AccessPolicy,
        child: Pid,
        mut parent: NotifySocket,
        subreaper: &mut Subreaper,
        signals: &mut ForwardSignals,
        needs_filesystem: bool,
        monitor_socket: Option<&Socket>,
    ) -> Result<i32> {
        match parent.receive()? {
            NotifyStartup::Ready(notify, namespace) => {
                let notify = subreaper.retain_listener(notify);
                signals.process_pending()?;
                Supervisor::new(
                    policy,
                    child,
                    notify,
                    needs_filesystem,
                    monitor_socket,
                    namespace,
                    signals,
                )
                .run()
            }
            NotifyStartup::Call(monitor) => {
                Call::emit_record(&monitor, monitor_socket);
                Ok(1)
            }
        }
    }
}
