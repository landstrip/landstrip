// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{CPath, GuardedPage, OsResult, Probe, ProbeError, ProbeResult, SysCheck, SysProbe};
use nix::poll::{PollFd, PollFlags, poll};
use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, InotifyEvent};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use std::ffi::{CStr, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

#[cfg(target_arch = "x86_64")]
#[path = "../arch/x64/inotify.rs"]
mod arch;

struct Watcher(Inotify);

impl Watcher {
    fn new(flags: i32) -> ProbeResult<Self> {
        let flags = InitFlags::from_bits_retain(flags);
        Ok(Self(Inotify::init(flags).map_err(io::Error::from)?))
    }

    fn fd(&self) -> i32 {
        self.0.as_fd().as_raw_fd()
    }

    fn add(&self, path: &Path, mask: u32) -> ProbeResult<i32> {
        Ok(add_watch(self.fd(), &path.c_path()?, mask)?)
    }

    fn remove(&self, watch: i32) -> ProbeResult<()> {
        Ok(remove_watch(self.fd(), watch)?)
    }

    fn events(&mut self) -> ProbeResult<Vec<InotifyEvent>> {
        let mut fds = [PollFd::new(self.0.as_fd(), PollFlags::POLLIN)];
        if poll(&mut fds, 2000_u16).map_err(io::Error::from)? != 1
            || fds[0].revents() != Some(PollFlags::POLLIN)
        {
            return Err(ProbeError::broken("inotify did not become readable"));
        }
        let events = self.0.read_events().map_err(io::Error::from)?;
        if events.is_empty() {
            return Err(ProbeError::broken("empty inotify read"));
        }
        Ok(events)
    }

    fn expect(&mut self, expected: &[(i32, AddWatchFlags, &[u8])]) -> ProbeResult<()> {
        let mut events = self.events()?;
        // IN_IGNORED can arrive in a later read than IN_DELETE_SELF.
        while events.len() < expected.len() {
            events.extend(self.events()?);
        }
        if events.len() != expected.len()
            || events
                .iter()
                .zip(expected)
                .any(|(event, &(watch, mask, name))| {
                    event.wd.as_raw() != watch
                        || event.mask != mask
                        || event.name.as_deref().unwrap_or_default() != OsStr::from_bytes(name)
                })
        {
            return Err(ProbeError::broken(&format!(
                "inotify events {events:?} differ from {expected:?}"
            )));
        }
        Ok(())
    }

    fn empty(&mut self) -> ProbeResult<()> {
        match self.0.read_events() {
            Err(nix::errno::Errno::EAGAIN) => Ok(()),
            Err(error) => Err(io::Error::from(error).into()),
            Ok(_) => Err(ProbeError::broken(
                "an empty nonblocking inotify read did not return EAGAIN",
            )),
        }
    }
}

// Accept raw descriptor numbers here so the error probes can pass invalid ones.
fn add_watch(fd: i32, path: &CStr, mask: u32) -> io::Result<i32> {
    // SAFETY: path points to a live, NUL-terminated string.
    unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) }.os_result()
}

fn remove_watch(fd: i32, watch: i32) -> io::Result<()> {
    // SAFETY: inotify_rm_watch takes integers only and validates them in the kernel.
    unsafe { libc::inotify_rm_watch(fd, watch) }
        .os_result()
        .map(|_| ())
}

fn faulting_paths(watcher: &Watcher) -> ProbeResult<()> {
    let fd = watcher.fd();
    for pointer in [std::ptr::null(), std::ptr::without_provenance(1)] {
        // SAFETY: the raw syscall checks user addresses and neither libc nor Rust
        // dereferences the pointer. The probe expects the kernel to reject it.
        let result = unsafe { libc::inotify_add_watch(fd, pointer, libc::IN_CREATE) };
        expect_errno(result.os_result(), libc::EFAULT)?;
    }
    let pages = GuardedPage::new()?;
    let data = b"abcdef";
    let tail = pages.tail(data.len())?.cast::<u8>();
    // SAFETY: tail has room for data. The kernel stops reading at the guard page.
    let result = unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), tail, data.len());
        libc::inotify_add_watch(fd, tail.cast(), libc::IN_CREATE)
    };
    expect_errno(result.os_result(), libc::EFAULT)
}

fn fd_flags(fd: i32, command: FlagQuery) -> io::Result<i32> {
    let command = match command {
        FlagQuery::Status => libc::F_GETFL,
        FlagQuery::Descriptor => libc::F_GETFD,
    };
    // SAFETY: both commands take no extra argument and validate the descriptor.
    unsafe { libc::fcntl(fd, command) }.os_result()
}

#[derive(Clone, Copy)]
enum FlagQuery {
    Status,
    Descriptor,
}

impl SysCheck {
    pub(super) fn inotify(dir: &Path) -> ProbeResult<Vec<u8>> {
        const HEADER: usize = size_of::<libc::inotify_event>();
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) }.os_result()?;
        let mut watcher = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let path = dir.c_path()?;
        unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_CREATE) }.os_result()?;
        let created = dir.join("watched");
        fs::write(&created, b"")?;
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&raw mut poll_fd, 1, 2000) }.os_result();
        fs::remove_file(&created)?;
        if ready? == 0 {
            return Err(ProbeError::broken("no inotify event arrived"));
        }
        let mut event = [0_u8; 256];
        let length = watcher.read(&mut event)?;
        let name = event
            .get(HEADER..length)
            .ok_or_else(|| ProbeError::broken("short inotify event"))?;
        let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
        Ok([b"created ", name].concat())
    }
}

pub(super) fn run(check: SysCheck, dir: &Path) -> ProbeResult<Vec<u8>> {
    let root = dir.join(check.to_string());
    fs::create_dir(&root)?;
    match check {
        SysCheck::InotifyEvents => events(&root)?,
        SysCheck::InotifyWatches => watches(&root)?,
        SysCheck::InotifyPaths => paths(&root)?,
        SysCheck::InotifyIo => io(&root)?,
        SysCheck::InotifyErrors => errors(&root)?,
        SysCheck::InotifyFork => fork(&root)?,
        SysCheck::InotifyExec => return exec(&root),
        _ => return Err(ProbeError::broken("not an inotify check")),
    }
    fs::remove_dir_all(&root)?;
    Ok(b"watch state preserved".to_vec())
}

fn events(dir: &Path) -> ProbeResult<()> {
    let mut watcher = Watcher::new(libc::IN_CLOEXEC)?;
    let watch = watcher.add(
        dir,
        libc::IN_CREATE | libc::IN_MODIFY | libc::IN_CLOSE_WRITE,
    )?;
    fs::write(dir.join("before"), b"data")?;
    watcher.expect(&[
        (watch, AddWatchFlags::IN_CREATE, b"before"),
        (watch, AddWatchFlags::IN_MODIFY, b"before"),
        (watch, AddWatchFlags::IN_CLOSE_WRITE, b"before"),
    ])?;
    if watcher.add(dir, libc::IN_MOVED_FROM | libc::IN_MOVED_TO)? != watch {
        return Err(ProbeError::broken(
            "replacing a watch changed its descriptor",
        ));
    }
    fs::rename(dir.join("before"), dir.join("after"))?;
    let events = watcher.events()?;
    if events.len() != 2
        || events[0].wd.as_raw() != watch
        || events[0].mask != AddWatchFlags::IN_MOVED_FROM
        || events[0].name.as_deref() != Some(OsStr::new("before"))
        || events[1].wd.as_raw() != watch
        || events[1].mask != AddWatchFlags::IN_MOVED_TO
        || events[1].name.as_deref() != Some(OsStr::new("after"))
        || events[0].cookie == 0
        || events[0].cookie != events[1].cookie
    {
        return Err(ProbeError::broken(
            "rename events lost their names or paired cookie",
        ));
    }
    Ok(())
}

fn watches(dir: &Path) -> ProbeResult<()> {
    let mut watcher = Watcher::new(libc::IN_CLOEXEC | libc::IN_NONBLOCK)?;
    let watch = watcher.add(dir, libc::IN_CREATE)?;
    if watcher.add(dir, libc::IN_DELETE)? != watch {
        return Err(ProbeError::broken(
            "watch mask replacement allocated another watch",
        ));
    }
    let entry = dir.join("entry");
    fs::write(&entry, b"")?;
    watcher.empty()?;
    fs::remove_file(&entry)?;
    watcher.expect(&[(watch, AddWatchFlags::IN_DELETE, b"entry")])?;
    if watcher.add(dir, libc::IN_MASK_ADD | libc::IN_CREATE)? != watch {
        return Err(ProbeError::broken(
            "adding a watch mask allocated another watch",
        ));
    }
    fs::write(&entry, b"")?;
    fs::remove_file(&entry)?;
    watcher.expect(&[
        (watch, AddWatchFlags::IN_CREATE, b"entry"),
        (watch, AddWatchFlags::IN_DELETE, b"entry"),
    ])?;
    watcher.remove(watch)?;
    watcher.expect(&[(watch, AddWatchFlags::IN_IGNORED, b"")])?;
    fs::write(&entry, b"")?;
    watcher.empty()?;
    let once = watcher.add(dir, libc::IN_CREATE | libc::IN_ONESHOT)?;
    fs::write(dir.join("once"), b"")?;
    fs::write(dir.join("twice"), b"")?;
    watcher.expect(&[
        (once, AddWatchFlags::IN_CREATE, b"once"),
        (once, AddWatchFlags::IN_IGNORED, b""),
    ])?;
    watcher.empty()
}

fn paths(dir: &Path) -> ProbeResult<()> {
    let target = dir.join("target");
    let link = dir.join("link");
    fs::create_dir(&target)?;
    symlink(&target, &link)?;
    let mut watcher = Watcher::new(libc::IN_CLOEXEC)?;
    let cpath = link.c_path()?;
    expect_errno(
        add_watch(
            watcher.fd(),
            &cpath,
            libc::IN_CREATE | libc::IN_ONLYDIR | libc::IN_DONT_FOLLOW,
        ),
        libc::ENOTDIR,
    )?;
    let followed = watcher.add(&link, libc::IN_CREATE | libc::IN_ONLYDIR)?;
    let symlink_watch = watcher.add(&link, libc::IN_DELETE_SELF | libc::IN_DONT_FOLLOW)?;
    if followed == symlink_watch {
        return Err(ProbeError::broken(
            "IN_DONT_FOLLOW watched the symlink target",
        ));
    }
    fs::write(target.join(OsStr::from_bytes(b"raw-\xff")), b"")?;
    watcher.expect(&[(followed, AddWatchFlags::IN_CREATE, b"raw-\xff")])?;
    fs::remove_file(&link)?;
    watcher.expect(&[
        (symlink_watch, AddWatchFlags::IN_DELETE_SELF, b""),
        (symlink_watch, AddWatchFlags::IN_IGNORED, b""),
    ])?;
    std::env::set_current_dir(dir)?;
    let relative = watcher.add(Path::new("."), libc::IN_CREATE)?;
    fs::write("relative", b"")?;
    watcher.expect(&[(relative, AddWatchFlags::IN_CREATE, b"relative")])?;
    std::env::set_current_dir(
        dir.parent()
            .ok_or_else(|| ProbeError::broken("watch root has no parent"))?,
    )?;
    Ok(())
}

fn io(dir: &Path) -> ProbeResult<()> {
    let mut watcher = Watcher::new(libc::IN_CLOEXEC | libc::IN_NONBLOCK)?;
    watcher.empty()?;
    let flags = fd_flags(watcher.fd(), FlagQuery::Status)?;
    let descriptor_flags = fd_flags(watcher.fd(), FlagQuery::Descriptor)?;
    if flags & libc::O_NONBLOCK == 0 || descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(ProbeError::broken("inotify_init1 lost descriptor flags"));
    }
    let watch = watcher.add(dir, libc::IN_CREATE)?;
    let mut epoll = PollEvent::watch(&watcher)?;
    fs::write(dir.join("readable"), b"")?;
    epoll.expect_readable()?;
    if queued_bytes(&watcher)?
        <= i32::try_from(size_of::<libc::inotify_event>()).map_err(io::Error::other)?
    {
        return Err(ProbeError::broken(
            "FIONREAD did not count the inotify event",
        ));
    }
    expect_errno(
        nix::unistd::read(watcher.0.as_fd(), &mut [0_u8; 1]).map_err(io::Error::from),
        libc::EINVAL,
    )?;
    watcher.expect(&[(watch, AddWatchFlags::IN_CREATE, b"readable")])?;
    watcher.empty()
}

struct PollEvent {
    epoll: OwnedFd,
    event: libc::epoll_event,
}

impl PollEvent {
    fn watch(watcher: &Watcher) -> io::Result<Self> {
        // SAFETY: epoll_create1 takes flags only and returns a new descriptor.
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }.os_result()?;
        // SAFETY: the successful call transfers ownership of fd to the caller.
        let epoll = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN.cast_unsigned(),
            u64: 42,
        };
        // SAFETY: event points to a live epoll_event and both descriptors are held.
        unsafe {
            libc::epoll_ctl(
                epoll.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                watcher.fd(),
                &raw mut event,
            )
        }
        .os_result()?;
        Ok(Self { epoll, event })
    }

    fn expect_readable(&mut self) -> ProbeResult<()> {
        // SAFETY: event has space for the one event requested.
        let count =
            unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), &raw mut self.event, 1, 2000) }
                .os_result()?;
        if count != 1 || self.event.events != libc::EPOLLIN.cast_unsigned() || self.event.u64 != 42
        {
            return Err(ProbeError::broken("inotify epoll readiness was lost"));
        }
        Ok(())
    }
}

fn queued_bytes(watcher: &Watcher) -> io::Result<i32> {
    let mut available: libc::c_int = 0;
    // SAFETY: FIONREAD writes one integer to the live output pointer.
    unsafe { libc::ioctl(watcher.fd(), libc::FIONREAD, &raw mut available) }.os_result()?;
    Ok(available)
}

fn expect_errno<T: std::fmt::Debug>(result: io::Result<T>, expected: i32) -> ProbeResult<()> {
    match result {
        Err(error) if error.raw_os_error() == Some(expected) => Ok(()),
        result => Err(ProbeError::broken(&format!(
            "inotify result {result:?}; expected errno {expected}"
        ))),
    }
}

fn descriptor_limit() -> io::Result<libc::rlim_t> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit points to a live rlimit that can hold the kernel output.
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) }.os_result()?;
    Ok(limit.rlim_cur)
}

fn errors(dir: &Path) -> ProbeResult<()> {
    let invalid = InitFlags::from_bits_retain(1);
    expect_errno(
        Inotify::init(invalid).map_err(io::Error::from),
        libc::EINVAL,
    )?;
    #[cfg(target_arch = "x86_64")]
    arch::legacy_init()?;
    let watcher = Watcher::new(libc::IN_CLOEXEC)?;
    let path = dir.c_path()?;
    let fd = watcher.fd();
    expect_errno(add_watch(-1, &path, libc::IN_CREATE), libc::EBADF)?;
    expect_errno(remove_watch(-1, 1), libc::EBADF)?;
    let ordinary = File::open(dir)?;
    expect_errno(
        add_watch(ordinary.as_raw_fd(), &path, libc::IN_CREATE),
        libc::EINVAL,
    )?;
    expect_errno(remove_watch(ordinary.as_raw_fd(), 1), libc::EINVAL)?;
    faulting_paths(&watcher)?;
    expect_errno(add_watch(fd, &path, 0), libc::EINVAL)?;
    expect_errno(
        add_watch(
            fd,
            &path,
            libc::IN_CREATE | libc::IN_MASK_ADD | libc::IN_MASK_CREATE,
        ),
        libc::EINVAL,
    )?;
    let missing = dir.join("missing").c_path()?;
    expect_errno(add_watch(fd, &missing, libc::IN_CREATE), libc::ENOENT)?;
    watcher.add(dir, libc::IN_CREATE)?;
    expect_errno(
        add_watch(fd, &path, libc::IN_CREATE | libc::IN_MASK_CREATE),
        libc::EEXIST,
    )?;
    expect_errno(remove_watch(fd, -1), libc::EINVAL)?;
    let limit = descriptor_limit()?;
    let hidden = i32::try_from(limit).map_err(io::Error::other)?;
    expect_errno(add_watch(hidden, &path, libc::IN_CREATE), libc::EBADF)?;
    expect_errno(remove_watch(hidden, 1), libc::EBADF)
}

fn fork(dir: &Path) -> ProbeResult<()> {
    let mut watcher = Watcher::new(libc::IN_CLOEXEC)?;
    let original = watcher.add(dir, libc::IN_CREATE)?;
    // SAFETY: the probe runs in a single-threaded worker process.
    let child = unsafe { libc::fork() }.os_result()?;
    if child == 0 {
        let result = (|| -> ProbeResult<()> {
            watcher.remove(original)?;
            watcher.add(dir, libc::IN_CREATE)?;
            fs::write(dir.join("forked"), b"")?;
            Ok(())
        })();
        // SAFETY: only the forked child exits here; it does not unwind inherited state.
        unsafe { libc::_exit(i32::from(result.is_err())) }
    }
    if waitpid(Pid::from_raw(child), None).map_err(io::Error::from)?
        != WaitStatus::Exited(Pid::from_raw(child), 0)
    {
        return Err(ProbeError::broken(
            "child could not modify the inherited inotify watch",
        ));
    }
    let events = watcher.events()?;
    if events.len() != 2
        || events[0].wd.as_raw() != original
        || events[0].mask != AddWatchFlags::IN_IGNORED
        || events[1].wd.as_raw() == original
        || events[1].mask != AddWatchFlags::IN_CREATE
        || events[1].name.as_deref() != Some(OsStr::new("forked"))
    {
        return Err(ProbeError::broken(
            "inotify watch state was not shared across fork",
        ));
    }
    let watch = events[1].wd.as_raw();
    watcher.remove(watch)?;
    watcher.expect(&[(watch, AddWatchFlags::IN_IGNORED, b"")])
}

fn exec(dir: &Path) -> ProbeResult<Vec<u8>> {
    let watcher = Watcher::new(0)?;
    let closed = Watcher::new(libc::IN_CLOEXEC)?;
    let watch = watcher.add(dir, libc::IN_CREATE)?;
    closed.add(dir, libc::IN_CREATE)?;
    let probe = Probe::from(SysProbe::AfterInotifyExec {
        keep: watcher.fd(),
        closed: closed.fd(),
        watch,
        dir: dir.to_path_buf(),
    });
    Err(Command::new(SysProbe::SELF_EXE)
        .args(
            probe
                .argv()
                .map_err(|error| ProbeError::broken(&error.to_string()))?,
        )
        .exec()
        .into())
}

pub(super) fn after_exec(keep: i32, closed: i32, watch: i32, dir: &Path) -> ProbeResult<Vec<u8>> {
    fd_flags(keep, FlagQuery::Descriptor)?;
    let label = fs::read_link(Path::new("/proc/self/fd").join(keep.to_string()))?;
    if label != Path::new("anon_inode:inotify") {
        return Err(ProbeError::broken(
            "exec probe did not inherit an inotify descriptor",
        ));
    }
    expect_errno(fd_flags(closed, FlagQuery::Descriptor), libc::EBADF)?;
    // SAFETY: the descriptor survived exec and was verified as inotify above.
    // No Rust owner in this process has taken it yet.
    let mut watcher = Watcher(unsafe { Inotify::from_raw_fd(keep) });
    fs::write(dir.join("after-exec"), b"")?;
    watcher.expect(&[(watch, AddWatchFlags::IN_CREATE, b"after-exec")])?;
    watcher.remove(watch)?;
    watcher.expect(&[(watch, AddWatchFlags::IN_IGNORED, b"")])?;
    fs::remove_dir_all(dir)?;
    Ok(b"inotify descriptor and watch survive exec".to_vec())
}
