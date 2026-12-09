// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::errno::ErrnoExt;
use super::super::mediation::Target;
pub(crate) use super::super::path_resolution::MissingTarget;
use super::super::path_resolution::{
    LinkTarget, LinkWalk, Lookup, ResolveFlags, SymlinkMode, WalkBase, WalkResult, probe,
};
use super::error::{BrokerError, SysResult};
use super::procfs::{Anchor, ProcFd, ProcPath};
use crate::paths::PathExt;
use crate::protocol::monitor::ProcessContext;
use nix::errno::Errno as NixErrno;
use nix::fcntl::OFlag;
use nix::sys::stat::fstat;
use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};
use nix::sys::uio::{RemoteIoVec, process_vm_readv};
use nix::unistd::Pid;
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::IoSliceMut;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use syscalls::Errno;

pub(crate) struct TargetProcess {
    pub(super) pid: Pid,
}

impl TargetProcess {
    pub(crate) fn new(pid: Pid) -> Self {
        Self { pid }
    }

    pub(super) fn from_raw(pid: u32) -> Self {
        Self::new(Pid::from_raw(pid.cast_signed()))
    }

    pub(super) fn proc_path(&self, entry: &str) -> ProcPath {
        ProcPath::pid_entry(self.pid, entry)
    }

    pub(super) fn umask(&self) -> SysResult<libc::mode_t> {
        let status = fs::read(self.proc_path("status"))?;
        status
            .split(|byte| *byte == b'\n')
            .find_map(|line| line.strip_prefix(b"Umask:"))
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(|value| libc::mode_t::from_str_radix(value.trim(), 8).ok())
            .filter(|mask| *mask <= 0o777)
            .ok_or_else(|| BrokerError::syscall(Errno::EIO))
    }

    pub(super) fn context(&self) -> ProcessContext {
        let pid = self.pid.as_raw().cast_unsigned();
        ProcessContext {
            pid,
            exe: fs::read_link(self.proc_path("exe"))
                .ok()
                .map(|path| path.to_string_lossy().into_owned()),
            cwd: fs::read_link(self.proc_path("cwd"))
                .ok()
                .map(|path| path.to_string_lossy().into_owned()),
        }
    }

    pub(super) fn read_exact(&self, addr: usize, buf: &mut [u8]) -> SysResult<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if addr == 0 {
            return Err(BrokerError::BadAddress);
        }
        let len = buf.len();
        let mut local = [IoSliceMut::new(buf)];
        let target = [RemoteIoVec { base: addr, len }];
        if process_vm_readv(self.pid, &mut local, &target)? != len {
            return Err(BrokerError::BadAddress);
        }
        Ok(())
    }

    pub(super) fn read_vec(&self, addr: usize, len: usize) -> SysResult<Vec<u8>> {
        let mut buf = vec![0_u8; len];
        self.read_exact(addr, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn read_string(&self, addr: usize, max_len: usize) -> SysResult<Vec<u8>> {
        if addr == 0 {
            return Err(BrokerError::BadAddress);
        }
        let mut page = [0_u8; 4096];
        let mut out = Vec::new();
        let mut cursor = addr;
        let mut remaining = max_len;
        while remaining > 0 {
            let step = remaining.min(4096 - (cursor & 4095));
            let chunk = &mut page[..step];
            let mut local = [IoSliceMut::new(chunk)];
            let target = [RemoteIoVec {
                base: cursor,
                len: step,
            }];
            let n = process_vm_readv(self.pid, &mut local, &target).map_err(|errno| {
                if errno == NixErrno::EFAULT {
                    BrokerError::BadAddress
                } else {
                    BrokerError::from(errno)
                }
            })?;
            if let Some(end) = chunk[..n].iter().position(|byte| *byte == 0) {
                if out.is_empty() {
                    return Ok(chunk[..end].to_vec());
                }
                out.reserve_exact(end);
                out.extend_from_slice(&chunk[..end]);
                return Ok(out);
            }
            if n < step {
                return Err(BrokerError::BadAddress);
            }
            out.extend_from_slice(chunk);
            remaining -= step;
            if remaining > 0 {
                cursor = cursor.checked_add(step).ok_or(BrokerError::BadAddress)?;
            }
        }
        Err(BrokerError::NameTooLong)
    }

    pub(super) fn read_path(&self, path_ptr: usize) -> SysResult<PathBuf> {
        if path_ptr == 0 {
            return Err(BrokerError::BadAddress);
        }
        let buf = self.read_string(path_ptr, libc::PATH_MAX as usize)?;
        Ok(PathBuf::from(OsString::from_vec(buf)))
    }

    pub(crate) fn read_nonempty_path(&self, path_ptr: usize) -> SysResult<PathBuf> {
        let path = self.read_path(path_ptr)?;
        if path.as_os_str().is_empty() {
            return Err(BrokerError::SystemCall {
                errno: Errno::ENOENT,
            });
        }
        Ok(path)
    }

    pub(crate) fn read_bytes(&self, ptr: u64, size: u64) -> SysResult<Vec<u8>> {
        const XATTR_MAX: usize = 65536;

        let len = usize::try_from(size).map_err(|_| BrokerError::SystemCall {
            errno: Errno::E2BIG,
        })?;
        if len > XATTR_MAX {
            return Err(BrokerError::SystemCall {
                errno: Errno::E2BIG,
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        let addr = usize::try_from(ptr).map_err(|_| BrokerError::BadAddress)?;
        self.read_vec(addr, len)
    }

    pub(super) fn read_times(&self, ptr: u64) -> SysResult<Option<[libc::timespec; 2]>> {
        let addr = usize::try_from(ptr).map_err(|_| BrokerError::BadAddress)?;
        if addr == 0 {
            return Ok(None);
        }
        let mut times = [libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }; 2];
        let len = mem::size_of_val(&times);
        let bytes = unsafe { std::slice::from_raw_parts_mut(times.as_mut_ptr().cast::<u8>(), len) };
        self.read_exact(addr, bytes)?;
        Ok(Some(times))
    }

    pub(crate) fn read_xattr_name(&self, ptr: u64) -> SysResult<CString> {
        const XATTR_NAME_MAX: usize = 255;

        let addr = usize::try_from(ptr).map_err(|_| BrokerError::BadAddress)?;
        if addr == 0 {
            return Err(BrokerError::BadAddress);
        }
        let buf = match self.read_string(addr, XATTR_NAME_MAX + 1) {
            Err(BrokerError::NameTooLong) => {
                return Err(BrokerError::SystemCall {
                    errno: Errno::ERANGE,
                });
            }
            result => result?,
        };
        CString::new(buf).map_err(|_| BrokerError::BadAddress)
    }

    pub(super) fn read_target(&self, ptr: u64) -> SysResult<CString> {
        let addr = usize::try_from(ptr).map_err(|_| BrokerError::BadAddress)?;
        if addr == 0 {
            return Err(BrokerError::BadAddress);
        }
        let buf = self.read_string(addr, libc::PATH_MAX as usize)?;
        CString::new(buf).map_err(|_| BrokerError::InvalidAddress)
    }

    pub(super) fn read_sockaddr(&self, target_addr: usize, addr_len: usize) -> SysResult<Vec<u8>> {
        if addr_len < mem::size_of::<libc::sa_family_t>() {
            return Err(BrokerError::InvalidAddress);
        }
        self.read_vec(target_addr, addr_len)
    }

    pub(super) fn thread_group_leader(&self) -> SysResult<Pid> {
        let status = fs::read(self.proc_path("status"))?;
        let value = status
            .split(|byte| *byte == b'\n')
            .find_map(|line| line.strip_prefix(b"Tgid:"))
            .and_then(|value| std::str::from_utf8(value).ok())
            .ok_or(BrokerError::InvalidAddress)?;
        let tgid = value
            .trim()
            .parse::<i32>()
            .map_err(|_| BrokerError::InvalidAddress)?;
        if tgid <= 0 {
            return Err(BrokerError::InvalidAddress);
        }

        Ok(Pid::from_raw(tgid))
    }

    pub(super) fn duplicate_fd(&self, fd: RawFd) -> SysResult<OwnedFd> {
        let pidfd = match self.open_pidfd(libc::O_EXCL as libc::c_uint) {
            Ok(pidfd) => pidfd,
            Err(Errno::EINVAL | Errno::ENOSYS) => match self.open_pidfd(0) {
                Ok(pidfd) => pidfd,
                Err(Errno::EINVAL) => {
                    let leader = TargetProcess::new(self.thread_group_leader()?);
                    leader.open_pidfd(0)?
                }
                Err(error) => return Err(error.into()),
            },
            Err(error) => return Err(error.into()),
        };

        let target = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0) };
        if target < 0 {
            return Err(Errno::last_os(Errno::EIO).into());
        }

        let target = RawFd::try_from(target).map_err(|_| BrokerError::BadFileDescriptor)?;
        Ok(unsafe { OwnedFd::from_raw_fd(target) })
    }

    pub(super) fn open_pidfd(&self, flags: libc::c_uint) -> std::result::Result<OwnedFd, Errno> {
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid.as_raw(), flags) };
        if pidfd < 0 {
            return Err(Errno::last_os(Errno::EIO));
        }
        let pidfd = RawFd::try_from(pidfd).map_err(|_| Errno::EMFILE)?;
        Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
    }

    pub(super) fn open_proc(&self, entry: &str, flags: i32) -> SysResult<OwnedFd> {
        ProcFd::open_c_path(self.proc_path(entry).c_str()?, flags)
    }

    pub(super) fn filesystem(&self) -> SysResult<TargetFilesystem<'_>> {
        let root = self.open_proc("root", libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)?;
        let root_label = ProcFd::new(root.as_fd()).read_link()?;
        Ok(TargetFilesystem {
            process: self,
            root,
            root_label,
        })
    }

    pub(super) fn open_dirfd(&self, dirfd: RawFd) -> SysResult<OwnedFd> {
        if dirfd == libc::AT_FDCWD {
            return self.open_proc("cwd", libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC);
        }
        self.duplicate_fd(dirfd)
    }
}

pub(crate) struct ResolvedPath {
    pub(super) lexical: PathBuf,
    pub(crate) label: PathBuf,
    pub(crate) trailing_slash: bool,
    pub(super) anonymous: bool,
    pub(crate) anchor: Option<Anchor>,
    pub(super) root_label: PathBuf,
}

impl ResolvedPath {
    pub(super) fn target(&self) -> Target<'_> {
        Target {
            label: &self.label,
            lexical: &self.lexical,
        }
    }

    pub(super) fn is_directory(&self) -> bool {
        self.anchor
            .as_ref()
            .and_then(|anchor| anchor.target.as_ref())
            .and_then(|fd| fstat(fd).ok())
            .is_some_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
    }
}

pub(crate) struct TargetFilesystem<'a> {
    process: &'a TargetProcess,
    pub(super) root: OwnedFd,
    pub(super) root_label: PathBuf,
}

#[cfg(feature = "selftest")]
impl<'a> TargetFilesystem<'a> {
    pub(crate) fn for_root(process: &'a TargetProcess, root: OwnedFd, root_label: PathBuf) -> Self {
        Self {
            process,
            root,
            root_label,
        }
    }
}

impl TargetFilesystem<'_> {
    pub(super) fn label(&self, fd: BorrowedFd<'_>) -> SysResult<PathBuf> {
        ProcFd::new(fd).label_under_root(&self.root_label)
    }

    pub(super) fn label_opt(&self, fd: BorrowedFd<'_>) -> SysResult<Option<PathBuf>> {
        ProcFd::new(fd).label_under_root_opt(&self.root_label)
    }

    fn identity(fd: BorrowedFd<'_>) -> SysResult<(u64, u64)> {
        let mut stat = unsafe { mem::zeroed::<libc::statx>() };
        let rc = unsafe {
            libc::statx(
                fd.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_INO | libc::STATX_MNT_ID,
                &raw mut stat,
            )
        };
        NixErrno::result(rc)?;
        if stat.stx_mask & libc::STATX_MNT_ID == 0 {
            return Err(BrokerError::syscall(Errno::EOPNOTSUPP));
        }
        Ok((stat.stx_mnt_id, stat.stx_ino))
    }

    fn same_object(left: BorrowedFd<'_>, right: BorrowedFd<'_>) -> SysResult<bool> {
        Ok(Self::identity(left)? == Self::identity(right)?)
    }

    fn proc_aliases(&self) -> SysResult<(Vec<u8>, Vec<u8>)> {
        let status = fs::read(self.process.proc_path("status"))?;
        let id = |field: &[u8]| -> SysResult<&str> {
            let value = status
                .split(|byte| *byte == b'\n')
                .find_map(|line| line.strip_prefix(field))
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|values| values.split_whitespace().last())
                .ok_or_else(|| BrokerError::syscall(Errno::EIO))?;
            if value
                .parse::<u32>()
                .map_err(|_| BrokerError::syscall(Errno::EIO))?
                == 0
            {
                return Err(BrokerError::syscall(Errno::EIO));
            }
            Ok(value)
        };
        let group_id = id(b"NStgid:")?;
        let thread_id = id(b"NSpid:")?;
        Ok((
            group_id.as_bytes().to_vec(),
            format!("{group_id}/task/{thread_id}").into_bytes(),
        ))
    }

    fn proc_alias(&self, name: &[u8]) -> SysResult<Vec<u8>> {
        let (group, thread) = self.proc_aliases()?;
        Ok(if name == b"self" { group } else { thread })
    }

    fn directory_stack(&self, base: BorrowedFd<'_>) -> SysResult<Vec<OwnedFd>> {
        let mut dirs = vec![self.root.try_clone()?];
        for component in self.label(base)?.components().skip(1) {
            let name = CString::new(component.as_os_str().as_bytes())?;
            let parent = dirs
                .last()
                .ok_or_else(|| BrokerError::syscall(Errno::EIO))?;
            dirs.push(Self::open_child_dir(parent.as_fd(), &name)?);
        }
        if !Self::same_object(
            dirs.last()
                .ok_or_else(|| BrokerError::syscall(Errno::EIO))?
                .as_fd(),
            base,
        )? {
            return Err(BrokerError::syscall(Errno::ESTALE));
        }
        *dirs
            .last_mut()
            .ok_or_else(|| BrokerError::syscall(Errno::EIO))? = base.try_clone_to_owned()?;
        Ok(dirs)
    }

    fn open_child_dir(parent: BorrowedFd<'_>, name: &std::ffi::CStr) -> SysResult<OwnedFd> {
        Ok(probe(
            parent.as_raw_fd(),
            name,
            OFlag::O_DIRECTORY,
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
        )?)
    }

    fn proc_root(&self) -> SysResult<OwnedFd> {
        Self::open_child_dir(self.root.as_fd(), c"proc")
    }

    fn proc_magic(&self, parent: BorrowedFd<'_>, component: &[u8]) -> SysResult<Option<OwnedFd>> {
        let proc = self.proc_root()?;
        let (group, thread) = self.proc_aliases()?;
        for task in [group, thread] {
            let task = CString::new(task)?;
            let task = Self::open_child_dir(proc.as_fd(), &task)?;
            if Self::same_object(parent, task.as_fd())? {
                return match component {
                    b"root" => Ok(Some(self.root.try_clone()?)),
                    b"cwd" => Ok(Some(self.process.open_dirfd(libc::AT_FDCWD)?)),
                    b"exe" => Ok(Some(
                        self.process
                            .open_proc("exe", libc::O_PATH | libc::O_CLOEXEC)?,
                    )),
                    _ => Ok(None),
                };
            }
            let fds = Self::open_child_dir(task.as_fd(), c"fd")?;
            if Self::same_object(parent, fds.as_fd())? {
                let fd = std::str::from_utf8(component)
                    .ok()
                    .and_then(|value| value.parse::<RawFd>().ok())
                    .filter(|fd| *fd >= 0)
                    .ok_or_else(|| BrokerError::syscall(Errno::ELOOP))?;
                return Ok(Some(self.process.duplicate_fd(fd)?));
            }
        }
        Ok(None)
    }

    fn follow_link(
        &self,
        parent: BorrowedFd<'_>,
        name: &[u8],
        link: BorrowedFd<'_>,
        resolve: ResolveFlags,
    ) -> SysResult<LinkTarget> {
        if fstatfs(parent)?.filesystem_type() == PROC_SUPER_MAGIC {
            if matches!(name, b"self" | b"thread-self") {
                if !Self::same_object(parent, self.proc_root()?.as_fd())? {
                    return Err(BrokerError::syscall(Errno::ELOOP));
                }
                return Ok(LinkTarget::Path(OsString::from_vec(self.proc_alias(name)?)));
            }
            if resolve.is_scoped() || resolve.contains(ResolveFlags::NO_MAGICLINKS) {
                return Err(BrokerError::syscall(Errno::ELOOP));
            }
            if let Some(target) = self.proc_magic(parent, name)? {
                return Ok(LinkTarget::Descriptor(target));
            }
        }
        let target = LinkWalk::read(link)?;
        if target.len() >= libc::PATH_MAX as usize {
            return Err(BrokerError::syscall(Errno::ENAMETOOLONG));
        }
        Ok(LinkTarget::Path(target))
    }

    fn resolve_anchor(
        &self,
        anchor: Anchor,
        lexical: PathBuf,
        trailing_slash: bool,
        allow_anonymous: bool,
    ) -> SysResult<ResolvedPath> {
        let label = match &anchor.target {
            Some(fd) if allow_anonymous => self.label_opt(fd.as_fd())?,
            Some(fd) => Some(self.label(fd.as_fd())?),
            None => None,
        };
        let anonymous = allow_anonymous && label.is_none();
        let label = match label {
            Some(label) => label,
            None => self
                .label(anchor.dir.as_fd())?
                .join(OsStr::from_bytes(anchor.name.as_bytes())),
        };
        Ok(ResolvedPath {
            lexical,
            label,
            trailing_slash,
            anonymous,
            anchor: Some(anchor),
            root_label: self.root_label.clone(),
        })
    }

    pub(crate) fn resolve(
        &self,
        dirfd: RawFd,
        path: &Path,
        follow: SymlinkMode,
        missing: MissingTarget,
        resolve: u64,
    ) -> SysResult<ResolvedPath> {
        let flags = ResolveFlags::from_bits_retain(resolve);
        let lookup = Lookup::for_walk(path, flags)?;
        let (lexical, dir) = if path.is_absolute() && !flags.is_scoped() {
            (path.clean_lexically(), None)
        } else {
            let base = self.process.open_dirfd(dirfd)?;
            let lexical = self
                .label(base.as_fd())?
                .join(path.strip_prefix("/").unwrap_or(path))
                .clean_lexically();
            (lexical, Some(base))
        };
        let trailing_slash = lookup.trailing_slash();
        match lookup.walk(
            WalkBase {
                root: &self.root,
                dir,
            },
            follow,
            missing,
            |base| self.directory_stack(base),
            |parent, name, link| self.follow_link(parent, name, link, flags),
        )? {
            WalkResult::Entry(entry) => self.resolve_anchor(
                Anchor {
                    dir: entry.dir,
                    name: entry.name,
                    target: entry.target,
                },
                lexical,
                trailing_slash,
                entry.from_magic_link,
            ),
            WalkResult::Missing(suffix) => {
                let parent = self.label(suffix.dir.as_fd())?;
                Ok(ResolvedPath {
                    lexical,
                    label: suffix.label(parent),
                    trailing_slash,
                    anonymous: false,
                    anchor: None,
                    root_label: self.root_label.clone(),
                })
            }
        }
    }
}
