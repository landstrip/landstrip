// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::error::{BrokerError, SysResult};
use super::procfs::ProcFd;
use landstrip_linux::dbus::{self, Invocation, LaunchFds, Proxy, StartError};
use landstrip_linux::errno::ErrnoExt;
use nix::fcntl::OFlag;
use nix::sys::prctl;
use nix::sys::signal::{self, SigSet, SigmaskHow, Signal};
use nix::unistd::pipe2;
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use syscalls::Errno;

pub(super) use landstrip_linux::dbus::InodeKey;

type DbusProxy = Proxy<OwnedFd, ProxyChild>;

pub(super) struct DbusProxies {
    binary: Option<PathBuf>,
    instances: HashMap<InodeKey, DbusProxy>,
}

impl DbusProxies {
    pub(super) fn new() -> Self {
        Self {
            binary: which::which("xdg-dbus-proxy").ok(),
            instances: HashMap::new(),
        }
    }

    pub(super) fn is_available(&self) -> bool {
        self.binary.is_some()
    }

    pub(super) fn socket_for(
        &mut self,
        key: InodeKey,
        upstream: BorrowedFd<'_>,
    ) -> SysResult<BorrowedFd<'_>> {
        let binary = self.binary.as_deref().ok_or(BrokerError::PolicyDenied)?;
        let proxy = dbus::get_or_start(
            &mut self.instances,
            key,
            |proxy| matches!(proxy.process.0.try_wait(), Ok(None)),
            || DbusProxy::launch(binary, upstream),
        )?;
        Ok(proxy.socket.as_fd())
    }

    pub(super) fn evict(&mut self, key: InodeKey) -> bool {
        self.instances.remove(&key).is_some()
    }
}

trait DbusProxyExt: Sized {
    fn launch(binary: &Path, upstream: BorrowedFd<'_>) -> SysResult<Self>;
}

impl DbusProxyExt for DbusProxy {
    fn launch(binary: &Path, upstream: BorrowedFd<'_>) -> SysResult<Self> {
        Self::start(
            binary,
            |path| {
                let dir = dbus::open_dir(path)?;
                let (keepalive, sync) = pipe2(OFlag::O_CLOEXEC).map_err(Errno::from_nix)?;
                Ok(LaunchFds {
                    directory: ProcFd::new(dir.as_fd())
                        .dup_above_stdio()
                        .map_err(BrokerError::errno)?,
                    upstream: ProcFd::new(upstream)
                        .dup_above_stdio()
                        .map_err(BrokerError::errno)?,
                    sync: ProcFd::new(sync.as_fd())
                        .dup_above_stdio()
                        .map_err(BrokerError::errno)?,
                    keepalive,
                })
            },
            ProxyChild::spawn,
            dbus::open_bus,
        )
        .map_err(|error| match error {
            StartError::Setup(Errno::EACCES) | StartError::Readiness(Errno::EACCES) => {
                BrokerError::PolicyDenied
            }
            StartError::Setup(errno) | StartError::Readiness(errno) => BrokerError::syscall(errno),
        })
    }
}

struct ProxyChild(Child);

impl ProxyChild {
    fn spawn(invocation: &Invocation<'_>) -> Result<Self, Errno> {
        let broker_pid = unsafe { libc::getpid() };
        let mut command = Command::new(invocation.binary);
        command
            .args(invocation.args())
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let retained = invocation.retained;
        unsafe {
            command.pre_exec(move || {
                prctl::set_pdeathsig(Signal::SIGKILL).map_err(io::Error::from)?;
                if libc::getppid() != broker_pid {
                    return Err(Errno::ESRCH.into_io());
                }
                signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
                    .map_err(io::Error::from)?;
                dbus::retain_only(&retained).map_err(io::Error::from)
            });
        }

        command.spawn().map(Self).map_err(|error| {
            tracing::warn!(%error, "spawn xdg-dbus-proxy failed");
            Errno::EACCES
        })
    }
}

impl Drop for ProxyChild {
    fn drop(&mut self) {
        for _ in 0..50 {
            match self.0.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => thread::sleep(Duration::from_millis(2)),
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
