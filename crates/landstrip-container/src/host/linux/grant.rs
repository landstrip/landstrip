// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::dbus::{DbusProxies, InodeKey};
use super::error::{BrokerError, SysResult};
use super::notify::{NotificationChannel, NotificationResponse};
use super::process::{ResolvedPath, TargetProcess};
use super::procfs::{Anchor, OpenHow, ProcFd, ProcPath};
use landstrip_linux::dbus::NonblockScope;
use landstrip_linux::errno::ErrnoExt;
use landstrip_linux::mediation::{Request, Target};
use landstrip_linux::path_resolution::SymlinkMode;
use landstrip_sandbox::policy::{AccessPolicy, WriteTarget};
use nix::errno::Errno as NixErrno;
use nix::sys::stat::fstat;
use socket2::{SockAddr, SockRef};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;
use syscalls::{Errno, Sysno};

/// The socket call that applies a saved address.
#[derive(Clone, Copy)]
pub(super) enum SocketAddrCall {
    Bind,
    Connect,
}

impl SocketAddrCall {
    fn invoke(self, fd: RawFd, addr: *const libc::sockaddr, len: libc::socklen_t) -> libc::c_int {
        // SAFETY: the caller passes an address buffer and length that stay
        // valid for the call.
        unsafe {
            match self {
                Self::Bind => libc::bind(fd, addr, len),
                Self::Connect => libc::connect(fd, addr, len),
            }
        }
    }
}

struct CreationUmask(libc::mode_t);

impl CreationUmask {
    fn for_request(
        notify: NotificationChannel<'_>,
        request: &libc::seccomp_notif,
    ) -> SysResult<Self> {
        let mask = TargetProcess::from_raw(request.pid).umask();
        if !notify.is_id_valid(request.id)? {
            return Err(Errno::ENOENT.into());
        }
        // Only used on the single-threaded supervisor, around the creation
        // syscall. Let the kernel apply the umask or inherited default ACL.
        let mask = mask?;
        Ok(Self(unsafe { libc::umask(mask) }))
    }
}

impl Drop for CreationUmask {
    fn drop(&mut self) {
        unsafe { libc::umask(self.0) };
    }
}

pub(super) enum Grant {
    Open(OpenGrant),
    Mutation(SysResult<MutationGrant>),
    Socket(SocketGrant),
    SessionBus(SessionBusGrant),
}

impl Grant {
    pub(super) fn apply(
        &self,
        policy: &AccessPolicy,
        dbus_proxies: &mut DbusProxies,
        abstract_sockets: &mut HashSet<Vec<u8>>,
        notify: NotificationChannel<'_>,
        request: &libc::seccomp_notif,
    ) {
        let id = request.id;
        match self {
            Self::Open(grant) => grant.apply(policy, notify, request),
            Self::Mutation(Ok(grant)) => grant.apply(notify, request),
            Self::Mutation(Err(error)) => {
                let _ = notify.respond(NotificationResponse::error(id, error.errno()));
            }
            Self::Socket(grant) => grant.apply(abstract_sockets, notify, id),
            Self::SessionBus(grant) => grant.apply(dbus_proxies, notify, id),
        }
    }
}

impl From<OpenGrant> for Grant {
    fn from(grant: OpenGrant) -> Self {
        Self::Open(grant)
    }
}

impl From<MutationGrant> for Grant {
    fn from(grant: MutationGrant) -> Self {
        Self::Mutation(Ok(grant))
    }
}

impl From<SocketGrant> for Grant {
    fn from(grant: SocketGrant) -> Self {
        Self::Socket(grant)
    }
}

impl From<SessionBusGrant> for Grant {
    fn from(grant: SessionBusGrant) -> Self {
        Self::SessionBus(grant)
    }
}

pub(super) struct SessionBusGrant {
    sock: OwnedFd,
    upstream: OwnedFd,
}

impl SessionBusGrant {
    pub(super) fn new(sock: OwnedFd, upstream: OwnedFd) -> Self {
        Self { sock, upstream }
    }

    fn connect_proxy(
        &self,
        dbus_proxies: &mut DbusProxies,
        notify: NotificationChannel<'_>,
        id: u64,
    ) -> SysResult<Option<i64>> {
        let key = InodeKey::try_from(self.upstream.as_fd())?;
        for attempt in 0..2 {
            let proc_path = {
                let proxy_fd = dbus_proxies.socket_for(key, self.upstream.as_fd())?;
                ProcFd::new(proxy_fd).proc_path()
            };
            if !notify.is_id_valid(id).unwrap_or(false) {
                return Ok(None);
            }
            let addr = SockAddr::unix(proc_path)?;
            let scope = NonblockScope::enter_socket(self.sock.as_fd())?;
            let sock = SockRef::from(&scope);
            let mut retry_dead_proxy = false;
            for step in 0..200 {
                if step > 0 && !notify.is_id_valid(id).unwrap_or(false) {
                    return Ok(None);
                }
                match sock.connect(&addr) {
                    Ok(()) => return Ok(Some(0)),
                    Err(error) => {
                        let errno = Errno::from_io(&error, Errno::EIO);
                        if errno == Errno::EAGAIN && !scope.was_nonblocking() && step < 199 {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        if errno == Errno::ECONNREFUSED && attempt == 0 {
                            retry_dead_proxy = true;
                            break;
                        }
                        return Err(BrokerError::syscall(errno));
                    }
                }
            }
            drop(scope);
            if retry_dead_proxy && dbus_proxies.evict(key) {
                continue;
            }
            return Err(BrokerError::syscall(Errno::ECONNREFUSED));
        }
        Err(BrokerError::syscall(Errno::ECONNREFUSED))
    }

    pub(super) fn apply(
        &self,
        dbus_proxies: &mut DbusProxies,
        notify: NotificationChannel<'_>,
        id: u64,
    ) {
        let response = match self.connect_proxy(dbus_proxies, notify, id) {
            Ok(Some(value)) => NotificationResponse::success(id, value),
            Ok(None) => return,
            Err(error) => NotificationResponse::error(id, error.errno()),
        };
        let _ = notify.respond(response);
    }
}

pub(super) struct SocketGrant {
    sock: OwnedFd,
    addr: Vec<u8>,
    call: SocketAddrCall,
    _path: Option<Anchor>,
    abstract_bind: Option<Vec<u8>>,
}

impl SocketGrant {
    pub(super) fn new(
        sock: OwnedFd,
        addr: Vec<u8>,
        call: SocketAddrCall,
        path: Option<Anchor>,
        abstract_bind: Option<Vec<u8>>,
    ) -> Self {
        Self {
            sock,
            addr,
            call,
            _path: path,
            abstract_bind,
        }
    }

    fn call_addr(&self) -> SysResult<i64> {
        let len =
            libc::socklen_t::try_from(self.addr.len()).map_err(|_| BrokerError::InvalidAddress)?;
        let rc = self
            .call
            .invoke(self.sock.as_raw_fd(), self.addr.as_ptr().cast(), len);
        if rc < 0 {
            return Err(Errno::last_os(Errno::EIO).into());
        }
        Ok(i64::from(rc))
    }

    pub(super) fn apply(
        &self,
        abstract_sockets: &mut HashSet<Vec<u8>>,
        notify: NotificationChannel<'_>,
        id: u64,
    ) {
        let rc = match self.call_addr() {
            Ok(value) => {
                if let Some(name) = &self.abstract_bind {
                    abstract_sockets.insert(name.clone());
                }
                NotificationResponse::success(id, value)
            }
            Err(error) => NotificationResponse::error(id, error.errno()),
        };
        let _ = notify.respond(rc);
    }
}

pub(super) struct OpenGrant {
    pub(super) flags: i32,
    pub(super) kind: OpenKind,
    label: PathBuf,
    root_label: PathBuf,
}

impl OpenGrant {
    pub(super) fn new(
        mut resolved: ResolvedPath,
        flags: i32,
        mode: u32,
        resolve: u64,
    ) -> SysResult<Self> {
        if flags & libc::O_TMPFILE == libc::O_TMPFILE {
            return Err(BrokerError::syscall(Errno::EOPNOTSUPP));
        }
        let mut anchor = resolved.anchor.take().ok_or_else(|| {
            if resolved.trailing_slash && flags & libc::O_CREAT != 0 {
                BrokerError::syscall(Errno::EISDIR)
            } else {
                BrokerError::syscall(Errno::ENOENT)
            }
        })?;
        let kind = match anchor.target.take() {
            Some(handle) => {
                if flags & libc::O_CREAT != 0 && flags & libc::O_EXCL != 0 {
                    return Err(BrokerError::syscall(Errno::EEXIST));
                }
                ProcFd::new(handle.as_fd()).validate_nofollow(flags)?;
                if flags & libc::O_DIRECTORY != 0 {
                    let stat = fstat(&handle)?;
                    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(BrokerError::syscall(Errno::ENOTDIR));
                    }
                }
                OpenKind::Reopen(handle)
            }
            None if flags & libc::O_CREAT != 0 => OpenKind::Create {
                anchor,
                mode,
                resolve,
            },
            None => return Err(BrokerError::syscall(Errno::ENOENT)),
        };
        Ok(Self {
            flags,
            kind,
            label: resolved.label,
            root_label: resolved.root_label,
        })
    }

    fn open(
        &self,
        notify: NotificationChannel<'_>,
        request: &libc::seccomp_notif,
    ) -> SysResult<OwnedFd> {
        match &self.kind {
            OpenKind::Reopen(handle) => {
                if self.flags & libc::O_PATH != 0 {
                    return handle.try_clone().map_err(BrokerError::from);
                }
                let flags = (self.flags
                    & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_TRUNC))
                    | libc::O_CLOEXEC;
                ProcFd::new(handle.as_fd()).reopen(flags)
            }
            OpenKind::Create {
                anchor,
                mode,
                resolve,
            } => {
                // Do not open a replacement (possibly a FIFO) that appeared
                // after resolving a missing target. Have the caller retry.
                let flags = (self.flags & !libc::O_TRUNC)
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC;
                let result = {
                    let _umask = CreationUmask::for_request(notify, request)?;
                    if *resolve != 0 {
                        let how = OpenHow {
                            flags: u64::try_from(flags)?,
                            mode: u64::from(*mode),
                            resolve: *resolve,
                        };
                        how.openat2(anchor.dir.as_raw_fd(), &anchor.name)
                    } else {
                        let fd = unsafe {
                            libc::openat(anchor.dir.as_raw_fd(), anchor.name.as_ptr(), flags, *mode)
                        };
                        NixErrno::result(fd)
                            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
                            .map_err(BrokerError::from)
                    }
                };
                match result {
                    Err(err) if err.errno() == Errno::EEXIST && self.flags & libc::O_EXCL == 0 => {
                        Err(BrokerError::syscall(Errno::EAGAIN))
                    }
                    result => result,
                }
            }
        }
    }

    fn check_policy(&self, policy: &AccessPolicy, fd: BorrowedFd<'_>) -> SysResult<()> {
        if let Some(label) = ProcFd::new(fd).label_under_root_opt(&self.root_label)? {
            self.check_label(policy, &label)?;
        }
        Ok(())
    }

    /// Refuses an open that lands on `label`. A refusal a responder may grant
    /// was granted for the approved label only.
    fn check_label(&self, policy: &AccessPolicy, label: &Path) -> SysResult<()> {
        let moved = label != self.label;
        let refused = Request::Open {
            target: Target {
                label,
                lexical: label,
            },
            read: self.flags & libc::O_WRONLY == 0,
            write: self.flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC)
                != 0,
            write_target: WriteTarget::Named,
        }
        .decide(policy)
        .into_refusals()
        .into_iter()
        .any(|refusal| moved || !refusal.query.can_query());
        if refused {
            return Err(BrokerError::syscall(Errno::EACCES));
        }
        Ok(())
    }

    fn apply(
        &self,
        policy: &AccessPolicy,
        notify: NotificationChannel<'_>,
        request: &libc::seccomp_notif,
    ) {
        let id = request.id;
        let opened: SysResult<OwnedFd> = (|| {
            match &self.kind {
                OpenKind::Reopen(handle) => self.check_policy(policy, handle.as_fd())?,
                OpenKind::Create { anchor, .. } => {
                    let label = ProcFd::new(anchor.dir.as_fd())
                        .label_under_root(&self.root_label)?
                        .join(OsStr::from_bytes(anchor.name.as_bytes()));
                    self.check_label(policy, &label)?;
                }
            }
            let fd = self.open(notify, request)?;
            self.check_policy(policy, fd.as_fd())?;
            if self.flags & libc::O_TRUNC != 0 {
                let stat = fstat(&fd)?;
                if stat.st_mode & libc::S_IFMT == libc::S_IFREG {
                    if self.flags & libc::O_ACCMODE == libc::O_RDONLY {
                        let writable =
                            ProcFd::new(fd.as_fd()).reopen(libc::O_WRONLY | libc::O_CLOEXEC)?;
                        self.check_policy(policy, writable.as_fd())?;
                        let rc = unsafe { libc::ftruncate(writable.as_raw_fd(), 0) };
                        NixErrno::result(rc)?;
                    } else {
                        let rc = unsafe { libc::ftruncate(fd.as_raw_fd(), 0) };
                        NixErrno::result(rc)?;
                    }
                }
            }
            Ok(fd)
        })();
        let opened = match opened {
            Ok(fd) => fd,
            Err(err) => {
                let _ = notify.respond(NotificationResponse::error(id, err.errno()));
                return;
            }
        };

        let cloexec = self.flags & libc::O_CLOEXEC != 0;
        let addfd = libc::seccomp_notif_addfd {
            id,
            flags: u32::try_from(libc::SECCOMP_ADDFD_FLAG_SEND).unwrap_or(0),
            srcfd: u32::try_from(opened.as_raw_fd()).unwrap_or(0),
            newfd: 0,
            newfd_flags: if cloexec {
                u32::try_from(libc::O_CLOEXEC).unwrap_or(0)
            } else {
                0
            },
        };

        if let Err(error) = notify.add_fd(&addfd)
            && error != NixErrno::ENOENT
        {
            let _ = notify.respond(NotificationResponse::error(id, Errno::from_nix(error)));
        }
    }
}

pub(super) enum OpenKind {
    Reopen(OwnedFd),
    Create {
        anchor: Anchor,
        mode: u32,
        resolve: u64,
    },
}

pub(super) enum MutationGrant {
    Mkdir {
        at: Anchor,
        mode: u32,
    },
    Mknod {
        at: Anchor,
        mode: u32,
        dev: u64,
    },
    Unlink {
        at: Anchor,
        flags: i32,
    },
    Symlink {
        at: Anchor,
        target: CString,
    },
    Truncate {
        target: OwnedFd,
        length: i64,
    },
    Rename {
        from: Anchor,
        to: Anchor,
        flags: u32,
    },
    Link {
        from: MetadataTarget,
        to: Anchor,
        flags: i32,
    },
    Metadata {
        target: MetadataTarget,
        op: MetadataOp,
    },
}

impl MutationGrant {
    fn run(&self, notify: NotificationChannel<'_>, request: &libc::seccomp_notif) -> SysResult<()> {
        match self {
            Self::Mkdir { at, mode } => {
                let _umask = CreationUmask::for_request(notify, request)?;
                NixErrno::result(unsafe {
                    libc::mkdirat(at.dir.as_raw_fd(), at.name.as_ptr(), *mode)
                })?;
            }
            Self::Mknod { at, mode, dev } => {
                let _umask = CreationUmask::for_request(notify, request)?;
                NixErrno::result(unsafe {
                    libc::mknodat(at.dir.as_raw_fd(), at.name.as_ptr(), *mode, *dev)
                })?;
            }
            Self::Unlink { at, flags } => {
                NixErrno::result(unsafe {
                    libc::unlinkat(at.dir.as_raw_fd(), at.name.as_ptr(), *flags)
                })?;
            }
            Self::Symlink { at, target } => {
                NixErrno::result(unsafe {
                    libc::symlinkat(target.as_ptr(), at.dir.as_raw_fd(), at.name.as_ptr())
                })?;
            }
            Self::Truncate { target, length } => {
                let writable =
                    ProcFd::new(target.as_fd()).reopen(libc::O_WRONLY | libc::O_CLOEXEC)?;
                NixErrno::result(unsafe { libc::ftruncate(writable.as_raw_fd(), *length) })?;
            }
            Self::Rename { from, to, flags } => {
                NixErrno::result(unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        from.dir.as_raw_fd(),
                        from.name.as_ptr(),
                        to.dir.as_raw_fd(),
                        to.name.as_ptr(),
                        *flags,
                    )
                })?;
            }
            Self::Link { from, to, flags } => {
                let rc = match from {
                    MetadataTarget::Entry(at) => unsafe {
                        libc::linkat(
                            at.dir.as_raw_fd(),
                            at.name.as_ptr(),
                            to.dir.as_raw_fd(),
                            to.name.as_ptr(),
                            flags & !libc::AT_SYMLINK_FOLLOW,
                        )
                    },
                    MetadataTarget::Pinned(fd) | MetadataTarget::Descriptor(fd) => {
                        let path = MetadataTarget::pinned_path(fd);
                        unsafe {
                            libc::linkat(
                                libc::AT_FDCWD,
                                path.as_ptr(),
                                to.dir.as_raw_fd(),
                                to.name.as_ptr(),
                                libc::AT_SYMLINK_FOLLOW,
                            )
                        }
                    }
                };
                NixErrno::result(rc)?;
            }
            Self::Metadata { target, op } => op.run(target)?,
        }
        Ok(())
    }

    fn apply(&self, notify: NotificationChannel<'_>, request: &libc::seccomp_notif) {
        let id = request.id;
        let rc = match self.run(notify, request) {
            Ok(()) => NotificationResponse::success(id, 0),
            Err(err) => NotificationResponse::error(id, err.errno()),
        };
        let _ = notify.respond(rc);
    }
}

pub(super) enum MetadataTarget {
    Entry(Anchor),
    Pinned(OwnedFd),
    Descriptor(OwnedFd),
}

impl MetadataTarget {
    fn pinned_path(fd: &OwnedFd) -> ProcPath {
        ProcFd::new(fd.as_fd()).proc_path()
    }

    pub(super) fn from_anchor(anchor: Anchor, follow: SymlinkMode) -> SysResult<Self> {
        match follow {
            SymlinkMode::Follow => anchor.into_target().map(Self::Pinned),
            SymlinkMode::NoFollow => Ok(Self::Entry(anchor)),
        }
    }

    fn at_args(&self, fd_flags: i32) -> (BorrowedFd<'_>, &CStr, i32) {
        match self {
            Self::Entry(at) => (at.dir.as_fd(), &at.name, libc::AT_SYMLINK_NOFOLLOW),
            Self::Pinned(fd) => (fd.as_fd(), c"", libc::AT_EMPTY_PATH),
            Self::Descriptor(fd) => (fd.as_fd(), c"", fd_flags),
        }
    }

    fn set_xattr(&self, name: &CStr, value: &[u8], flags: i32) -> SysResult<()> {
        let rc = match self {
            Self::Entry(at) => {
                let path = at.path()?;
                unsafe {
                    libc::lsetxattr(
                        path.as_ptr(),
                        name.as_ptr(),
                        value.as_ptr().cast(),
                        value.len(),
                        flags,
                    )
                }
            }
            Self::Pinned(fd) => {
                let path = Self::pinned_path(fd);
                unsafe {
                    libc::setxattr(
                        path.as_ptr(),
                        name.as_ptr(),
                        value.as_ptr().cast(),
                        value.len(),
                        flags,
                    )
                }
            }
            Self::Descriptor(fd) => unsafe {
                libc::fsetxattr(
                    fd.as_raw_fd(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    flags,
                )
            },
        };
        NixErrno::result(rc)?;
        Ok(())
    }

    fn remove_xattr(&self, name: &CStr) -> SysResult<()> {
        let rc = match self {
            Self::Entry(at) => {
                let path = at.path()?;
                unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) }
            }
            Self::Pinned(fd) => {
                let path = Self::pinned_path(fd);
                unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) }
            }
            Self::Descriptor(fd) => unsafe { libc::fremovexattr(fd.as_raw_fd(), name.as_ptr()) },
        };
        NixErrno::result(rc)?;
        Ok(())
    }
}

pub(super) enum MetadataOp {
    Chmod {
        mode: u32,
    },
    ChmodAt {
        mode: u32,
        flags: i32,
    },
    Chown {
        uid: u32,
        gid: u32,
    },
    ChownAt {
        uid: u32,
        gid: u32,
        flags: i32,
    },
    Utimes {
        times: Option<[libc::timespec; 2]>,
    },
    SetXattr {
        name: CString,
        value: Vec<u8>,
        flags: i32,
    },
    RemoveXattr {
        name: CString,
    },
}

impl MetadataOp {
    fn run(&self, target: &MetadataTarget) -> SysResult<()> {
        match self {
            Self::Chmod { mode } => match target {
                MetadataTarget::Entry(at) => {
                    NixErrno::result(unsafe {
                        libc::syscall(
                            i64::from(Sysno::fchmodat2.id()),
                            at.dir.as_raw_fd(),
                            at.name.as_ptr(),
                            *mode,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    })?;
                }
                MetadataTarget::Pinned(fd) => {
                    let path = MetadataTarget::pinned_path(fd);
                    NixErrno::result(unsafe { libc::chmod(path.as_ptr(), *mode) })?;
                }
                MetadataTarget::Descriptor(fd) => {
                    NixErrno::result(unsafe { libc::fchmod(fd.as_raw_fd(), *mode) })?;
                }
            },
            Self::ChmodAt { mode, flags } => {
                let (dir, name, target_flags) = target.at_args(*flags);
                NixErrno::result(unsafe {
                    libc::syscall(
                        i64::from(Sysno::fchmodat2.id()),
                        dir.as_raw_fd(),
                        name.as_ptr(),
                        *mode,
                        target_flags,
                    )
                })?;
            }
            Self::Chown { uid, gid } => {
                let rc = match target {
                    MetadataTarget::Entry(at) => unsafe {
                        libc::fchownat(
                            at.dir.as_raw_fd(),
                            at.name.as_ptr(),
                            *uid,
                            *gid,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    },
                    MetadataTarget::Pinned(fd) => {
                        let path = MetadataTarget::pinned_path(fd);
                        unsafe { libc::chown(path.as_ptr(), *uid, *gid) }
                    }
                    MetadataTarget::Descriptor(fd) => unsafe {
                        libc::fchown(fd.as_raw_fd(), *uid, *gid)
                    },
                };
                NixErrno::result(rc)?;
            }
            Self::ChownAt { uid, gid, flags } => {
                let (dir, name, target_flags) = target.at_args(*flags);
                NixErrno::result(unsafe {
                    libc::fchownat(dir.as_raw_fd(), name.as_ptr(), *uid, *gid, target_flags)
                })?;
            }
            Self::Utimes { times } => {
                let times = times.as_ref().map_or(ptr::null(), |value| value.as_ptr());
                let rc = match target {
                    MetadataTarget::Entry(at) => unsafe {
                        libc::utimensat(
                            at.dir.as_raw_fd(),
                            at.name.as_ptr(),
                            times,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    },
                    MetadataTarget::Pinned(fd) => {
                        let path = MetadataTarget::pinned_path(fd);
                        unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times, 0) }
                    }
                    MetadataTarget::Descriptor(fd) => unsafe {
                        libc::futimens(fd.as_raw_fd(), times)
                    },
                };
                NixErrno::result(rc)?;
            }
            Self::SetXattr { name, value, flags } => target.set_xattr(name, value, *flags)?,
            Self::RemoveXattr { name } => target.remove_xattr(name)?,
        }
        Ok(())
    }
}
