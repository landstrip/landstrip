// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Shared startup and socket lifetime for the filtered session-bus proxy.

use super::errno::ErrnoExt;
use super::path_resolution::{ResolveFlags, probe};
use nix::errno::Errno as NixErrno;
use nix::fcntl::{OFlag, open};
use nix::poll::{PollFd, PollFlags, poll};
use nix::sys::stat::{Mode, fstat};
use nix::unistd::{UnlinkatFlags, mkdtemp, read, unlinkat};
use socket2::SockRef;
use std::collections::{HashMap, hash_map::Entry};
use std::fs;
use std::hash::BuildHasher;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use syscalls::Errno;

/// Device and inode pair identifying a session-bus socket.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct InodeKey {
    /// Device number of the socket.
    pub dev: u64,
    /// Inode number of the socket.
    pub ino: u64,
}

impl TryFrom<BorrowedFd<'_>> for InodeKey {
    type Error = Errno;

    fn try_from(fd: BorrowedFd<'_>) -> Result<Self, Errno> {
        let stat = fstat(fd).map_err(Errno::from_nix)?;
        Ok(Self {
            dev: stat.st_dev,
            ino: stat.st_ino,
        })
    }
}

/// A proxy cache keyed by the upstream session-bus socket.
pub trait ProxyCache {
    /// The cached proxy type.
    type Proxy;

    /// Returns the live proxy for `key`, replacing a dead entry by calling
    /// `start`.
    ///
    /// # Errors
    ///
    /// Returns the error from `start` when no live proxy exists and starting
    /// one fails.
    fn get_or_start<E>(
        &mut self,
        key: InodeKey,
        is_alive: impl FnOnce(&mut Self::Proxy) -> bool,
        start: impl FnOnce() -> Result<Self::Proxy, E>,
    ) -> Result<&mut Self::Proxy, E>;
}

impl<P, S: BuildHasher> ProxyCache for HashMap<InodeKey, P, S> {
    type Proxy = P;

    fn get_or_start<E>(
        &mut self,
        key: InodeKey,
        is_alive: impl FnOnce(&mut P) -> bool,
        start: impl FnOnce() -> Result<P, E>,
    ) -> Result<&mut P, E> {
        if let Some(proxy) = self.get_mut(&key)
            && !is_alive(proxy)
        {
            self.remove(&key);
        }
        Ok(match self.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(start()?),
        })
    }
}

enum FlagReset {
    None,
    Nonblocking,
    Original(i32),
}

/// Temporarily switches a socket descriptor to nonblocking mode.
pub struct NonblockScope<'a> {
    fd: BorrowedFd<'a>,
    reset: FlagReset,
}

impl<'a> NonblockScope<'a> {
    /// Switches `fd` to nonblocking mode and restores its original flags on
    /// drop if the scope enabled nonblocking mode.
    ///
    /// # Errors
    ///
    /// Returns the kernel error from inspecting or updating the descriptor
    /// flags.
    pub fn enter(fd: BorrowedFd<'a>) -> Result<Self, Errno> {
        let raw = fd.as_raw_fd();
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 {
            return Err(Errno::from_io(&io::Error::last_os_error(), Errno::EBADF));
        }
        let was_nonblocking = flags & libc::O_NONBLOCK != 0;
        if !was_nonblocking
            && unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(Errno::from_io(&io::Error::last_os_error(), Errno::EBADF));
        }
        let reset = if was_nonblocking {
            FlagReset::None
        } else {
            FlagReset::Original(flags)
        };
        Ok(Self { fd, reset })
    }

    /// Switches a socket to nonblocking mode, clearing only `O_NONBLOCK` on
    /// drop if the scope enabled it.
    ///
    /// # Errors
    ///
    /// Returns the kernel error from inspecting or updating the socket flags.
    pub fn enter_socket(fd: BorrowedFd<'a>) -> io::Result<Self> {
        let socket = SockRef::from(&fd);
        let reset = if socket.nonblocking()? {
            FlagReset::None
        } else {
            socket.set_nonblocking(true)?;
            FlagReset::Nonblocking
        };
        Ok(Self { fd, reset })
    }

    /// Returns whether the descriptor was already nonblocking.
    #[must_use]
    pub const fn was_nonblocking(&self) -> bool {
        matches!(self.reset, FlagReset::None)
    }
}

impl AsFd for NonblockScope<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd
    }
}

impl Drop for NonblockScope<'_> {
    fn drop(&mut self) {
        match self.reset {
            FlagReset::None => {}
            FlagReset::Nonblocking => {
                let _ = SockRef::from(&self.fd).set_nonblocking(false);
            }
            FlagReset::Original(flags) => {
                let _ = unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_SETFL, flags) };
            }
        }
    }
}

/// File descriptors passed to a newly spawned session-bus proxy.
pub struct LaunchFds<F> {
    /// Descriptor for the upstream session bus.
    pub upstream: F,
    /// Descriptor for the private proxy directory.
    pub directory: F,
    /// Readiness pipe descriptor.
    pub sync: F,
    /// Keepalive descriptor held by the broker.
    pub keepalive: F,
}

/// Process invocation details for a session-bus proxy.
pub struct Invocation<'a> {
    /// Path to the proxy executable.
    pub binary: &'a Path,
    /// Descriptors retained across the proxy's `exec`.
    pub retained: [RawFd; 3],
}

impl Invocation<'_> {
    /// Returns the proxy arguments selecting the filtered session-bus policy.
    #[must_use]
    pub fn args(&self) -> [String; 5] {
        let [upstream, directory, sync] = self.retained;
        [
            format!("unix:path=/proc/self/fd/{upstream}"),
            format!("/proc/self/fd/{directory}/bus"),
            format!("--fd={sync}"),
            "--filter".to_owned(),
            "--talk=org.freedesktop.secrets".to_owned(),
        ]
    }
}

/// A running session-bus proxy and the descriptors describing it.
pub struct Proxy<F, P> {
    /// Socket connected to the filtered bus.
    pub socket: F,
    /// Keeps the proxy alive while the broker holds it.
    pub keepalive: F,
    /// Handle for waiting on or terminating the proxy process.
    pub process: P,
}

/// Why starting a session-bus proxy failed.
pub enum StartError {
    /// Preparing or spawning the proxy failed.
    Setup(Errno),
    /// The proxy did not signal readiness.
    Readiness(Errno),
}

impl<F: AsFd, P> Proxy<F, P> {
    /// Starts a filtered proxy in a private temporary directory and pins its
    /// socket.
    ///
    /// # Errors
    ///
    /// Returns a [`StartError`] when preparing the directory, spawning the
    /// proxy, waiting for readiness, or pinning the bus socket fails.
    pub fn start(
        binary: &Path,
        prepare: impl FnOnce(&Path) -> Result<LaunchFds<F>, Errno>,
        spawn: impl FnOnce(&Invocation<'_>) -> Result<P, Errno>,
        pin_bus: impl FnOnce(BorrowedFd<'_>) -> Result<F, Errno>,
    ) -> Result<Self, StartError> {
        let mut dir = TempDir {
            path: mkdtemp("/tmp/landstrip-dbus-XXXXXX")
                .map_err(|error| StartError::Setup(Errno::from_nix(error)))?,
            removed: false,
        };
        let LaunchFds {
            upstream,
            directory,
            sync,
            keepalive,
        } = prepare(&dir.path).map_err(StartError::Setup)?;
        let process = spawn(&Invocation {
            binary,
            retained: [
                upstream.as_fd().as_raw_fd(),
                directory.as_fd().as_raw_fd(),
                sync.as_fd().as_raw_fd(),
            ],
        })
        .map_err(StartError::Setup)?;
        // On startup failure, drop the keepalive before dropping the process.
        let keepalive = keepalive;
        drop(sync);
        drop(upstream);
        wait_ready(keepalive.as_fd()).map_err(StartError::Readiness)?;
        let socket = pin_bus(directory.as_fd()).map_err(StartError::Setup)?;
        dir.unlink_bus(directory.as_fd())?;
        Ok(Self {
            socket,
            keepalive,
            process,
        })
    }
}

/// Opens a private proxy directory, verifying ownership and mode `0700`.
///
/// # Errors
///
/// Returns the kernel error from opening or inspecting `path`, or `EACCES`
/// when the directory is not a private directory owned by the current user.
pub fn open_dir(path: &Path) -> Result<OwnedFd, Errno> {
    let fd = open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(Errno::from_nix)?;
    let stat = fstat(&fd).map_err(Errno::from_nix)?;
    let euid = unsafe { libc::geteuid() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_uid != euid
        || stat.st_mode & 0o777 != 0o700
    {
        return Err(Errno::EACCES);
    }
    Ok(fd)
}

/// Opens the `bus` socket inside a private proxy directory without following
/// links.
///
/// # Errors
///
/// Returns the kernel error from opening or inspecting the socket, or `EACCES`
/// when the entry is not a single-link socket owned by the current user.
pub fn open_bus(dir: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    let socket = probe(
        dir.as_raw_fd(),
        c"bus",
        OFlag::O_NOFOLLOW,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?;
    let stat = fstat(&socket).map_err(Errno::from_nix)?;
    let euid = unsafe { libc::geteuid() };
    if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK || stat.st_uid != euid || stat.st_nlink != 1 {
        return Err(Errno::EACCES);
    }
    Ok(socket)
}

/// Marks every descriptor except `retained` close-on-exec.
///
/// # Errors
///
/// Returns the kernel error when `close_range` or `fcntl` fails.
pub fn retain_only(retained: &[RawFd; 3]) -> nix::Result<()> {
    NixErrno::result(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3_u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })?;
    for &fd in retained {
        let flags = NixErrno::result(unsafe { libc::fcntl(fd, libc::F_GETFD) })?;
        NixErrno::result(unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) })?;
    }
    Ok(())
}

fn wait_ready(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    const STARTUP_TIMEOUT_MS: u16 = 5_000;

    let mut poll_fds = [PollFd::new(fd, PollFlags::POLLIN)];
    loop {
        match poll(&mut poll_fds, STARTUP_TIMEOUT_MS) {
            Ok(0) => {
                tracing::warn!("xdg-dbus-proxy startup timed out");
                return Err(Errno::EACCES);
            }
            Ok(_) => break,
            Err(NixErrno::EINTR) => {}
            Err(errno) => return Err(Errno::from_nix(errno)),
        }
    }
    let mut ready = [0_u8; 1];
    loop {
        match read(fd, &mut ready) {
            Ok(1) => return Ok(()),
            Ok(_) => {
                tracing::warn!("xdg-dbus-proxy exited before signaling readiness");
                return Err(Errno::EACCES);
            }
            Err(NixErrno::EINTR) => {}
            Err(errno) => return Err(Errno::from_nix(errno)),
        }
    }
}

struct TempDir {
    path: PathBuf,
    removed: bool,
}

impl TempDir {
    fn unlink_bus(&mut self, fd: BorrowedFd<'_>) -> Result<(), StartError> {
        unlinkat(fd, "bus", UnlinkatFlags::NoRemoveDir)
            .map_err(|errno| StartError::Setup(Errno::from_nix(errno)))?;
        fs::remove_dir(&self.path)
            .map_err(|error| StartError::Setup(Errno::from_io(&error, Errno::EIO)))?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.removed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
