// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::error::{BrokerError, SysResult};
use super::procfs::{Anchor, OpenHow, ProcFd, ProcPath};
use crate::paths::PathExt;
use crate::trap::ProcessContext;
use nix::errno::Errno;
use nix::sys::stat::fstat;
use nix::sys::uio::{RemoteIoVec, process_vm_readv};
use nix::unistd::Pid;
use std::collections::VecDeque;
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::IoSliceMut;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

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
            .ok_or_else(|| BrokerError::syscall(libc::EIO))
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
                if errno == Errno::EFAULT {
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
                errno: libc::ENOENT,
            });
        }
        Ok(path)
    }

    pub(crate) fn read_bytes(&self, ptr: u64, size: u64) -> SysResult<Vec<u8>> {
        const XATTR_MAX: usize = 65536;

        let len =
            usize::try_from(size).map_err(|_| BrokerError::SystemCall { errno: libc::E2BIG })?;
        if len > XATTR_MAX {
            return Err(BrokerError::SystemCall { errno: libc::E2BIG });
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
                    errno: libc::ERANGE,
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
            return Err(Errno::last().into());
        }

        let target = RawFd::try_from(target).map_err(|_| BrokerError::BadFileDescriptor)?;
        Ok(unsafe { OwnedFd::from_raw_fd(target) })
    }

    pub(super) fn open_pidfd(&self, flags: libc::c_uint) -> std::result::Result<OwnedFd, Errno> {
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid.as_raw(), flags) };
        if pidfd < 0 {
            return Err(Errno::last());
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MissingTarget {
    Disallow,
    File,
    Directory,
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
    pub(super) fn is_directory(&self) -> bool {
        self.anchor
            .as_ref()
            .and_then(|anchor| anchor.target.as_ref())
            .and_then(|fd| fstat(fd).ok())
            .is_some_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
    }
}

struct DirStack {
    dirs: Vec<OwnedFd>,
    rooted: bool,
    scoped: bool,
}

impl DirStack {
    fn rooted(root: OwnedFd) -> Self {
        Self {
            dirs: vec![root],
            rooted: true,
            scoped: false,
        }
    }

    fn rooted_vec(dirs: Vec<OwnedFd>) -> Self {
        Self {
            dirs,
            rooted: true,
            scoped: false,
        }
    }

    fn unrooted(base: OwnedFd, scoped: bool) -> Self {
        Self {
            dirs: vec![base],
            rooted: false,
            scoped,
        }
    }

    fn top(&self) -> SysResult<BorrowedFd<'_>> {
        self.dirs
            .last()
            .map(AsFd::as_fd)
            .ok_or_else(|| BrokerError::syscall(libc::EIO))
    }

    fn into_top(mut self) -> SysResult<OwnedFd> {
        self.dirs
            .pop()
            .ok_or_else(|| BrokerError::syscall(libc::EIO))
    }

    fn push(&mut self, dir: OwnedFd) {
        self.dirs.push(dir);
    }

    fn pop_parent(&mut self, fs: &TargetFilesystem<'_>, beneath: bool) -> SysResult<()> {
        if self.dirs.len() > 1 {
            self.dirs.pop();
            return Ok(());
        }
        if self.scoped {
            if beneath {
                return Err(BrokerError::syscall(libc::EXDEV));
            }
            return Ok(());
        }
        if !self.rooted {
            let base = self.top()?;
            self.dirs = fs.directory_stack(base)?;
            self.rooted = true;
            if self.dirs.len() > 1 {
                self.dirs.pop();
            }
        }
        Ok(())
    }

    fn reset_to_floor(&mut self, fs: &TargetFilesystem<'_>, beneath: bool) -> SysResult<()> {
        if beneath {
            return Err(BrokerError::syscall(libc::EXDEV));
        }
        if self.scoped || self.rooted {
            self.dirs.truncate(1);
            return Ok(());
        }
        let root = fs.root.try_clone()?;
        self.dirs.clear();
        self.dirs.push(root);
        self.rooted = true;
        Ok(())
    }
}

pub(crate) struct TargetFilesystem<'a> {
    process: &'a TargetProcess,
    pub(super) root: OwnedFd,
    pub(super) root_label: PathBuf,
}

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

    fn path_components(path: &[u8]) -> VecDeque<Vec<u8>> {
        path.split(|byte| *byte == b'/')
            .filter(|component| !component.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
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
        Errno::result(rc)?;
        if stat.stx_mask & libc::STATX_MNT_ID == 0 {
            return Err(BrokerError::syscall(libc::EOPNOTSUPP));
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
                .ok_or_else(|| BrokerError::syscall(libc::EIO))?;
            if value
                .parse::<u32>()
                .map_err(|_| BrokerError::syscall(libc::EIO))?
                == 0
            {
                return Err(BrokerError::syscall(libc::EIO));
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
            let how = OpenHow {
                flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: 0x04 | 0x02 | 0x08,
            };
            dirs.push(
                how.openat2(
                    dirs.last()
                        .ok_or_else(|| BrokerError::syscall(libc::EIO))?
                        .as_raw_fd(),
                    &name,
                )?,
            );
        }
        if !Self::same_object(
            dirs.last()
                .ok_or_else(|| BrokerError::syscall(libc::EIO))?
                .as_fd(),
            base,
        )? {
            return Err(BrokerError::syscall(libc::ESTALE));
        }
        *dirs
            .last_mut()
            .ok_or_else(|| BrokerError::syscall(libc::EIO))? = base.try_clone_to_owned()?;
        Ok(dirs)
    }

    fn proc_root(&self) -> SysResult<OwnedFd> {
        OpenHow {
            flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: 0x04 | 0x02 | 0x08,
        }
        .openat2(self.root.as_raw_fd(), c"proc")
    }

    fn proc_magic(&self, parent: BorrowedFd<'_>, component: &[u8]) -> SysResult<Option<OwnedFd>> {
        let how = OpenHow {
            flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: 0x04 | 0x02 | 0x08,
        };
        let proc = self.proc_root()?;
        let (group, thread) = self.proc_aliases()?;
        for task in [group, thread] {
            let task = CString::new(task)?;
            let task = how.openat2(proc.as_raw_fd(), &task)?;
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
            let fds = how.openat2(task.as_raw_fd(), c"fd")?;
            if Self::same_object(parent, fds.as_fd())? {
                let fd = std::str::from_utf8(component)
                    .ok()
                    .and_then(|value| value.parse::<RawFd>().ok())
                    .filter(|fd| *fd >= 0)
                    .ok_or_else(|| BrokerError::syscall(libc::ELOOP))?;
                return Ok(Some(self.process.duplicate_fd(fd)?));
            }
        }
        Ok(None)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "path resolution keeps one component walk with TOCTOU-safe state"
    )]
    pub(crate) fn resolve(
        &self,
        dirfd: RawFd,
        path: &Path,
        follow: bool,
        missing: MissingTarget,
        resolve: u64,
    ) -> SysResult<ResolvedPath> {
        const BENEATH: u64 = 0x08;
        const IN_ROOT: u64 = 0x10;
        const NO_SYMLINKS: u64 = 0x04;
        if resolve & !0x3f != 0 || resolve & (BENEATH | IN_ROOT) == (BENEATH | IN_ROOT) {
            return Err(BrokerError::syscall(libc::EINVAL));
        }
        if resolve & 0x01 != 0 {
            return Err(BrokerError::syscall(libc::EOPNOTSUPP));
        }
        if resolve & 0x20 != 0 {
            return Err(BrokerError::syscall(libc::EAGAIN));
        }
        if path.as_os_str().is_empty() {
            return Err(BrokerError::syscall(libc::ENOENT));
        }
        if path.is_absolute() && resolve & BENEATH != 0 {
            return Err(BrokerError::syscall(libc::EXDEV));
        }
        let scoped = resolve & (IN_ROOT | BENEATH) != 0;
        let (lexical, mut dirs) = if path.is_absolute() && !scoped {
            (
                path.clean_lexically(),
                DirStack::rooted(self.root.try_clone()?),
            )
        } else {
            let base = self.process.open_dirfd(dirfd)?;
            let base_label = self.label(base.as_fd())?;
            let lexical = base_label
                .join(path.strip_prefix("/").unwrap_or(path))
                .clean_lexically();
            (lexical, DirStack::unrooted(base, scoped))
        };
        let mut pending = Self::path_components(path.as_os_str().as_bytes());
        let trailing_slash = path.as_os_str().as_bytes().ends_with(b"/");
        let mut links = 0;
        loop {
            let component = pending.pop_front().unwrap_or_else(|| b".".to_vec());
            if component == b".." {
                dirs.pop_parent(self, resolve & BENEATH != 0)?;
                if !pending.is_empty() {
                    continue;
                }
            } else if component == b"." && !pending.is_empty() {
                continue;
            }
            let name = CString::new(if component == b".." {
                b".".as_slice()
            } else {
                &component
            })?;
            let parent = dirs.top()?;
            let how = OpenHow {
                flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: 0x02 | 0x08,
            };
            let mut object = match how.openat2(parent.as_raw_fd(), &name) {
                Ok(fd) => Some(fd),
                Err(BrokerError::SystemCall {
                    errno: libc::ENOENT,
                }) if missing != MissingTarget::Disallow => {
                    if !pending.is_empty()
                        || (trailing_slash && missing != MissingTarget::Directory)
                    {
                        let mut label = self.label(parent)?.join(OsStr::from_bytes(&component));
                        for part in pending {
                            label.push(OsStr::from_bytes(&part));
                        }
                        return Ok(ResolvedPath {
                            lexical,
                            label: label.clean_lexically(),
                            trailing_slash,
                            anonymous: false,
                            anchor: None,
                            root_label: self.root_label.clone(),
                        });
                    }
                    None
                }
                Err(errno) => return Err(errno),
            };
            if let Some(fd) = &object {
                let stat = fstat(fd)?;
                if stat.st_mode & libc::S_IFMT == libc::S_IFLNK
                    && (!pending.is_empty()
                        || follow
                        || (trailing_slash && missing != MissingTarget::Directory))
                {
                    if resolve & NO_SYMLINKS != 0 || links == 40 {
                        return Err(BrokerError::syscall(libc::ELOOP));
                    }
                    links += 1;
                    let mut filesystem = unsafe { mem::zeroed::<libc::statfs>() };
                    let rc = unsafe { libc::fstatfs(parent.as_raw_fd(), &raw mut filesystem) };
                    Errno::result(rc)?;
                    let procfs = filesystem.f_type == 0x9fa0;
                    let alias_buf: Vec<u8>;
                    let mut link_buf = [0_u8; libc::PATH_MAX as usize];
                    let target: &[u8] = if procfs
                        && (component == b"self" || component == b"thread-self")
                    {
                        if !Self::same_object(parent, self.proc_root()?.as_fd())? {
                            return Err(BrokerError::syscall(libc::ELOOP));
                        }
                        alias_buf = self.proc_alias(&component)?;
                        &alias_buf
                    } else {
                        if procfs {
                            if resolve & (0x02 | BENEATH | IN_ROOT) != 0 {
                                return Err(BrokerError::syscall(libc::ELOOP));
                            }
                            if let Some(target) = self.proc_magic(parent, &component)? {
                                if !pending.is_empty() {
                                    if fstat(&target)?.st_mode & libc::S_IFMT != libc::S_IFDIR {
                                        return Err(BrokerError::syscall(libc::ENOTDIR));
                                    }
                                    dirs =
                                        DirStack::rooted_vec(self.directory_stack(target.as_fd())?);
                                    continue;
                                }
                                if trailing_slash
                                    && missing != MissingTarget::Directory
                                    && fstat(&target)?.st_mode & libc::S_IFMT != libc::S_IFDIR
                                {
                                    return Err(BrokerError::syscall(libc::ENOTDIR));
                                }
                                let (label, anonymous) = match self.label_opt(target.as_fd())? {
                                    Some(label) => (label, false),
                                    None => (
                                        self.label(parent)?
                                            .join(OsStr::from_bytes(name.as_bytes())),
                                        true,
                                    ),
                                };
                                return Ok(ResolvedPath {
                                    lexical,
                                    label,
                                    trailing_slash,
                                    anonymous,
                                    anchor: Some(Anchor {
                                        dir: dirs.into_top()?,
                                        name,
                                        target: Some(target),
                                    }),
                                    root_label: self.root_label.clone(),
                                });
                            }
                        }
                        let length = unsafe {
                            libc::readlinkat(
                                fd.as_raw_fd(),
                                c"".as_ptr(),
                                link_buf.as_mut_ptr().cast(),
                                link_buf.len(),
                            )
                        };
                        let length = Errno::result(length)?;
                        let length = usize::try_from(length)?;
                        if length == link_buf.len() {
                            return Err(BrokerError::syscall(libc::ENAMETOOLONG));
                        }
                        &link_buf[..length]
                    };
                    if target.starts_with(b"/") {
                        dirs.reset_to_floor(self, resolve & BENEATH != 0)?;
                    }
                    let mut expanded = Self::path_components(target);
                    if target.ends_with(b"/") && pending.is_empty() {
                        expanded.push_back(b".".to_vec());
                    }
                    expanded.append(&mut pending);
                    pending = expanded;
                    continue;
                }
                if !pending.is_empty() {
                    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                        return Err(BrokerError::syscall(libc::ENOTDIR));
                    }
                    dirs.push(object.ok_or_else(|| BrokerError::syscall(libc::EIO))?);
                    continue;
                }
                if trailing_slash
                    && missing != MissingTarget::Directory
                    && stat.st_mode & libc::S_IFMT != libc::S_IFDIR
                {
                    return Err(BrokerError::syscall(libc::ENOTDIR));
                }
            }
            let label = match &object {
                Some(fd) => self.label(fd.as_fd())?,
                None => self.label(parent)?.join(OsStr::from_bytes(name.as_bytes())),
            };
            return Ok(ResolvedPath {
                lexical,
                label,
                trailing_slash,
                anonymous: false,
                anchor: Some(Anchor {
                    dir: dirs.into_top()?,
                    name,
                    target: object.take(),
                }),
                root_label: self.root_label.clone(),
            });
        }
    }
}
