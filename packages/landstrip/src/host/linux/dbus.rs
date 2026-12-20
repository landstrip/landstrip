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
use std::collections::{HashMap, hash_map::Entry};
use std::fs;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use syscalls::Errno;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct InodeKey {
    pub(super) dev: u64,
    pub(super) ino: u64,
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

pub(super) fn get_or_start<P, E>(
    instances: &mut HashMap<InodeKey, P>,
    key: InodeKey,
    is_alive: impl FnOnce(&mut P) -> bool,
    start: impl FnOnce() -> Result<P, E>,
) -> Result<&mut P, E> {
    if let Some(proxy) = instances.get_mut(&key)
        && !is_alive(proxy)
    {
        instances.remove(&key);
    }
    Ok(match instances.entry(key) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => entry.insert(start()?),
    })
}

pub(super) struct LaunchFds<F> {
    pub(super) upstream: F,
    pub(super) directory: F,
    pub(super) sync: F,
    pub(super) keepalive: F,
}

pub(super) struct Invocation<'a> {
    pub(super) binary: &'a Path,
    pub(super) retained: [RawFd; 3],
}

impl Invocation<'_> {
    pub(super) fn args(&self) -> [String; 5] {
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

pub(super) struct Proxy<F, P> {
    pub(super) socket: F,
    // Close the pipe before the container child handle waits for its process.
    pub(super) keepalive: F,
    pub(super) process: P,
}

pub(super) enum StartError {
    Setup(Errno),
    Readiness(Errno),
}

impl<F: AsFd, P> Proxy<F, P> {
    pub(super) fn start(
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

pub(super) fn open_dir(path: &Path) -> Result<OwnedFd, Errno> {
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

pub(super) fn open_bus(dir: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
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

pub(super) fn retain_only(retained: &[RawFd; 3]) -> nix::Result<()> {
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
