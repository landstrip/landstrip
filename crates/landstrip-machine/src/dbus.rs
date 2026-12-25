// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Lazy `xdg-dbus-proxy` broker for filtering user D-Bus session sockets to
//! `org.freedesktop.secrets` without exposing `org.freedesktop.systemd1` or
//! other unsandboxed session services.

use super::ErrnoExt;
use super::fds::{BrokerFd, GuestFd};
use landstrip_linux::dbus::{
    self, InodeKey, Invocation, LaunchFds, Proxy as SharedProxy, StartError,
};
use landstrip_sandbox::sync::MutexExt;
use nix::fcntl::OFlag;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{self, SigSet, SigmaskHow};
use nix::unistd::{pipe2, read};
use serde::{Deserialize, Serialize};
use socket2::{SockAddr, SockRef};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use syscalls::Errno;

type Proxy = SharedProxy<BrokerFd, libc::pid_t>;

pub(crate) struct DbusProxies {
    binary: Option<PathBuf>,
    instances: Mutex<HashMap<InodeKey, Proxy>>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct ExecProxies {
    binary: Option<std::ffi::OsString>,
    instances: Vec<(u64, u64, RawFd, RawFd, i32)>,
}

impl ExecProxies {
    pub(super) fn restore(self, floor: RawFd) -> anyhow::Result<DbusProxies> {
        let instances = self
            .instances
            .into_iter()
            .map(|(dev, ino, socket, keepalive, pid)| {
                Ok((
                    InodeKey { dev, ino },
                    Proxy {
                        socket: super::handoff::Inherited::adopt(socket, floor)?,
                        keepalive: super::handoff::Inherited::adopt(keepalive, floor)?,
                        process: pid,
                    },
                ))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(DbusProxies {
            binary: self.binary.map(PathBuf::from),
            instances: Mutex::new(instances),
        })
    }
}

impl DbusProxies {
    pub(crate) fn new() -> Self {
        Self {
            binary: which::which("xdg-dbus-proxy").ok(),
            instances: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn fresh(&self) -> Self {
        Self {
            binary: self.binary.clone(),
            instances: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn release_forked_fds(&self) {
        if let Ok(instances) = self.instances.try_lock() {
            for proxy in instances.values() {
                proxy.socket.close_for_forked_parent();
                proxy.keepalive.close_for_forked_parent();
            }
        }
    }

    pub(super) fn exec_state(
        &self,
        inherited: &mut super::handoff::Inherited,
    ) -> anyhow::Result<ExecProxies> {
        let instances = self.instances.lock_ignore_poison();
        let instances = instances
            .iter()
            .map(|(key, proxy)| {
                Ok((
                    key.dev,
                    key.ino,
                    inherited.keep(proxy.socket.as_fd())?,
                    inherited.keep(proxy.keepalive.as_fd())?,
                    proxy.process,
                ))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(ExecProxies {
            binary: self.binary.as_ref().map(|path| path.as_os_str().to_owned()),
            instances,
        })
    }

    pub(crate) fn is_available(&self) -> bool {
        self.binary.is_some()
    }

    pub(crate) fn connect(&self, guest_sock: RawFd, upstream: BorrowedFd<'_>) -> Result<(), Errno> {
        let binary = self.binary.as_deref().ok_or(Errno::EACCES)?;
        let key = InodeKey::try_from(upstream)?;

        for attempt in 0..2 {
            let (proc_path, expected_pid) = {
                let mut instances = self.instances.lock_ignore_poison();
                let proxy = dbus::get_or_start(
                    &mut instances,
                    key,
                    |proxy| proxy.is_alive(),
                    || Proxy::launch(binary, upstream),
                )?;
                (
                    PathBuf::from(format!("/proc/self/fd/{}", proxy.socket.as_raw_fd())),
                    proxy.process,
                )
            };

            let addr = SockAddr::unix(proc_path).map_err(|_| Errno::EINVAL)?;
            let scope = NonblockScope::enter(guest_sock)?;
            let mut retry_dead_proxy = false;
            for step in 0..200 {
                let borrowed = unsafe { BorrowedFd::borrow_raw(scope.fd) };
                let sock = SockRef::from(&borrowed);
                match sock.connect(&addr) {
                    Ok(()) => {
                        if !Proxy::verify_peer_pid(scope.fd, expected_pid) {
                            unsafe {
                                libc::shutdown(scope.fd, libc::SHUT_RDWR);
                            }
                            return Err(Errno::EACCES);
                        }
                        return Ok(());
                    }
                    Err(error) => {
                        let errno = Errno::from_io(&error, Errno::EIO);
                        if errno == Errno::EAGAIN && !scope.was_nonblocking && step < 199 {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        if errno == Errno::ECONNREFUSED && attempt == 0 {
                            retry_dead_proxy = true;
                            break;
                        }
                        return Err(errno);
                    }
                }
            }
            drop(scope);
            if retry_dead_proxy {
                let mut instances = self.instances.lock_ignore_poison();
                if instances.remove(&key).is_some() {
                    continue;
                }
            }
            return Err(Errno::ECONNREFUSED);
        }
        Err(Errno::ECONNREFUSED)
    }
}

struct NonblockScope {
    fd: RawFd,
    original_flags: i32,
    was_nonblocking: bool,
}

impl NonblockScope {
    fn enter(fd: RawFd) -> Result<Self, Errno> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(Errno::EBADF);
        }
        let was_nonblocking = (flags & libc::O_NONBLOCK) != 0;
        if !was_nonblocking
            && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(Errno::EBADF);
        }
        Ok(Self {
            fd,
            original_flags: flags,
            was_nonblocking,
        })
    }
}

impl Drop for NonblockScope {
    fn drop(&mut self) {
        if !self.was_nonblocking {
            let _ = unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.original_flags) };
        }
    }
}

trait ProxyExt: Sized {
    fn verify_peer_pid(fd: RawFd, expected_pid: i32) -> bool;

    fn launch(binary: &Path, upstream: BorrowedFd<'_>) -> Result<Self, Errno>;

    fn is_alive(&self) -> bool;

    fn spawn_detached(invocation: &Invocation<'_>) -> Result<libc::pid_t, Errno>;
}

impl ProxyExt for Proxy {
    fn verify_peer_pid(fd: RawFd, expected_pid: i32) -> bool {
        if expected_pid <= 1 {
            return false;
        }
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(0);
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        rc == 0 && cred.pid == expected_pid
    }

    fn launch(binary: &Path, upstream: BorrowedFd<'_>) -> Result<Self, Errno> {
        Self::start(
            binary,
            |path| {
                let _fd_lock = GuestFd::read_fd_table();
                let directory =
                    GuestFd::relocate_above(dbus::open_dir(path)?).map_err(|_| Errno::EACCES)?;
                let (keepalive, sync) = pipe2(OFlag::O_CLOEXEC).map_err(Errno::from_nix)?;
                Ok(LaunchFds {
                    directory,
                    upstream: GuestFd::duplicate_above(upstream.as_raw_fd())
                        .map_err(|_| Errno::EACCES)?,
                    sync: GuestFd::relocate_above(sync).map_err(|_| Errno::EACCES)?,
                    keepalive: GuestFd::relocate_above(keepalive).map_err(|_| Errno::EACCES)?,
                })
            },
            Self::spawn_detached,
            |dir| {
                let _fd_lock = GuestFd::read_fd_table();
                GuestFd::relocate_above(dbus::open_bus(dir)?).map_err(|_| Errno::EACCES)
            },
        )
        .map_err(|error| match error {
            StartError::Setup(_) => Errno::EACCES,
            StartError::Readiness(errno) => errno,
        })
    }

    fn is_alive(&self) -> bool {
        let mut poll_fds = [PollFd::new(
            self.keepalive.as_fd(),
            PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR,
        )];
        match poll(&mut poll_fds, PollTimeout::ZERO) {
            Ok(0) => true,
            Ok(_) => poll_fds[0]
                .revents()
                .is_none_or(|revents| !revents.intersects(PollFlags::POLLHUP | PollFlags::POLLERR)),
            Err(_) => false,
        }
    }

    fn spawn_detached(invocation: &Invocation<'_>) -> Result<libc::pid_t, Errno> {
        let binary =
            CString::new(invocation.binary.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
        let args = invocation
            .args()
            .map(CString::new)
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Errno::EACCES)?;
        let mut ptrs: Vec<_> = std::iter::once(binary.as_ptr())
            .chain(args.iter().map(|arg| arg.as_ptr()))
            .collect();
        ptrs.push(std::ptr::null());
        let (pid_reader, pid_writer) = {
            let _fd_lock = GuestFd::read_fd_table();
            let (pid_r, pid_w) = pipe2(OFlag::O_CLOEXEC).map_err(|_| Errno::EACCES)?;
            let pid_reader = GuestFd::relocate_above(pid_r).map_err(|_| Errno::EACCES)?;
            let pid_writer = GuestFd::relocate_above(pid_w).map_err(|_| Errno::EACCES)?;
            (pid_reader, pid_writer)
        };

        let middle = unsafe { libc::fork() };
        if middle < 0 {
            return Err(Errno::EACCES);
        }
        if middle == 0 {
            let grandchild = unsafe { libc::fork() };
            if grandchild < 0 {
                unsafe { libc::_exit(1) };
            }
            if grandchild > 0 {
                let bytes = grandchild.to_ne_bytes();
                let _ = unsafe {
                    libc::write(pid_writer.as_raw_fd(), bytes.as_ptr().cast(), bytes.len())
                };
                unsafe { libc::_exit(0) };
            }
            let _ = unsafe { libc::setsid() };
            let _ = signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None);
            if let Ok(null) = CString::new("/dev/null") {
                let fd = unsafe { libc::open(null.as_ptr(), libc::O_RDWR) };
                if fd >= 0 {
                    for stdio in 0..=2 {
                        let _ = unsafe { libc::dup2(fd, stdio) };
                    }
                    if fd > 2 {
                        let _ = unsafe { libc::close(fd) };
                    }
                }
            }
            if dbus::retain_only(&invocation.retained).is_err() {
                unsafe { libc::_exit(1) };
            }
            unsafe {
                libc::execv(binary.as_ptr(), ptrs.as_ptr());
                libc::_exit(127);
            }
        }
        drop(pid_writer);

        let mut status = 0;
        loop {
            let waited = unsafe { libc::waitpid(middle, &raw mut status, 0) };
            if waited == middle {
                break;
            }
            if waited < 0 && Errno::last_os(Errno::EIO) != Errno::EINTR {
                return Err(Errno::EACCES);
            }
        }
        if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
            return Err(Errno::EACCES);
        }
        let mut pid_bytes = [0u8; 4];
        match read(pid_reader.as_fd(), &mut pid_bytes) {
            Ok(4) => Ok(i32::from_ne_bytes(pid_bytes)),
            _ => Err(Errno::EACCES),
        }
    }
}
