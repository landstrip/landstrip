// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::error::{BrokerError, SysResult};
use super::grant::{Grant, MetadataOp, MetadataTarget, MutationGrant, OpenGrant};
use super::notify::NotificationResult;
use super::process::{MissingTarget, ResolvedPath, TargetProcess};
use super::procfs::OpenHow;
use super::supervise::Denials;
use landstrip_linux::denial::Denial;
use landstrip_linux::mediation::{Access, Mutation, Refusal, Request, Target};
use landstrip_linux::mutations::MutationSpec;
use landstrip_linux::path_resolution::SymlinkMode;
use landstrip_sandbox::monitor::ProcessContext;
use landstrip_sandbox::paths::PathExt;
use landstrip_sandbox::policy::{AccessPolicy, WriteTarget};
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use syscalls::{Errno, Sysno};

macro_rules! x86_64_syscall {
    ($nr:ident) => {{
        #[cfg(target_arch = "x86_64")]
        {
            Some(libc::$nr)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            None::<i64>
        }
    }};
}

trait SyscallArg {
    fn to_u32(self) -> u32;
    fn to_i32(self) -> i32;
}

impl SyscallArg for u64 {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "syscall argument registers are zero- or sign-extended u64 in seccomp_notif"
    )]
    fn to_u32(self) -> u32 {
        self as u32
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "syscall argument registers are zero- or sign-extended u64 in seccomp_notif"
    )]
    fn to_i32(self) -> i32 {
        (self as u32).cast_signed()
    }
}

trait MutationSpecExt: Sized {
    fn missing_target(&self, index: usize, source_is_directory: bool) -> MissingTarget;

    fn grant(
        &self,
        request: &libc::seccomp_notif,
        process: &TargetProcess,
        paths: Vec<(ResolvedPath, PathBuf)>,
    ) -> SysResult<Grant>;

    fn metadata_op(&self, process: &TargetProcess, args: &[u64; 6]) -> SysResult<MetadataOp>;

    fn validate_flags(&self, args: &[u64; 6]) -> SysResult<()>;

    fn empty_path_uses_fd(&self, args: &[u64; 6], path: &Path) -> SysResult<bool>;
}

impl MutationSpecExt for MutationSpec {
    /// What the path at `index` may name when it does not exist yet, where
    /// `source_is_directory` tells whether the first path names a directory.
    fn missing_target(&self, index: usize, source_is_directory: bool) -> MissingTarget {
        let renames = match self.syscall {
            #[cfg(target_arch = "x86_64")]
            Sysno::rename => true,
            Sysno::renameat | Sysno::renameat2 => true,
            _ => false,
        };
        if self.mutation == Mutation::Mkdir || (index == 1 && renames && source_is_directory) {
            MissingTarget::Directory
        } else {
            MissingTarget::File
        }
    }

    fn grant(
        &self,
        request: &libc::seccomp_notif,
        process: &TargetProcess,
        paths: Vec<(ResolvedPath, PathBuf)>,
    ) -> SysResult<Grant> {
        let mut paths = paths.into_iter();
        let (mut resolved, _) = paths.next().ok_or(BrokerError::InvalidAddress)?;
        let args = &request.data.args;
        #[cfg(target_arch = "x86_64")]
        if self.syscall == Sysno::creat {
            return OpenGrant::new(
                resolved,
                libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
                args[1].to_u32(),
                0,
            )
            .map(Grant::Open);
        }
        let at = resolved
            .anchor
            .take()
            .ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?;
        let to = paths.next().and_then(|(target, _)| target.anchor);
        let follow = self.paths[0].follow.mode(args);
        let syscall = match self.syscall {
            #[cfg(target_arch = "x86_64")]
            Sysno::rename => Sysno::renameat,
            #[cfg(target_arch = "x86_64")]
            Sysno::link => Sysno::linkat,
            #[cfg(target_arch = "x86_64")]
            Sysno::symlink => Sysno::symlinkat,
            syscall => syscall,
        };
        let operation = match syscall {
            Sysno::mkdirat => Ok(MutationGrant::Mkdir {
                at,
                mode: args[2].to_u32(),
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::mkdir => Ok(MutationGrant::Mkdir {
                at,
                mode: args[1].to_u32(),
            }),
            Sysno::mknodat => Ok(MutationGrant::Mknod {
                at,
                mode: args[2].to_u32(),
                dev: args[3],
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::mknod => Ok(MutationGrant::Mknod {
                at,
                mode: args[1].to_u32(),
                dev: args[2],
            }),
            Sysno::unlinkat => Ok(MutationGrant::Unlink {
                at,
                flags: args[2].to_i32(),
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::unlink => Ok(MutationGrant::Unlink { at, flags: 0 }),
            #[cfg(target_arch = "x86_64")]
            Sysno::rmdir => Ok(MutationGrant::Unlink {
                at,
                flags: libc::AT_REMOVEDIR,
            }),
            Sysno::renameat2 => Ok(MutationGrant::Rename {
                from: at,
                to: to.ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?,
                flags: args[4].to_u32(),
            }),
            Sysno::renameat => Ok(MutationGrant::Rename {
                from: at,
                to: to.ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?,
                flags: 0,
            }),
            Sysno::linkat => {
                let to = to.ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?;
                let flags = if self.syscall == Sysno::linkat {
                    args[4].to_i32()
                } else {
                    0
                };
                MetadataTarget::from_anchor(at, follow).map(|from| MutationGrant::Link {
                    from,
                    to,
                    flags,
                })
            }
            Sysno::symlinkat => {
                let target = process.read_target(args[0])?;
                Ok(MutationGrant::Symlink { at, target })
            }
            Sysno::truncate => at.into_target().map(|target| MutationGrant::Truncate {
                target,
                length: args[1].cast_signed(),
            }),
            _ => {
                let op = self.metadata_op(process, args)?;
                MetadataTarget::from_anchor(at, follow)
                    .map(|target| MutationGrant::Metadata { target, op })
            }
        };

        Ok(Grant::Mutation(operation))
    }

    fn metadata_op(&self, process: &TargetProcess, args: &[u64; 6]) -> SysResult<MetadataOp> {
        let syscall = match self.syscall {
            #[cfg(target_arch = "x86_64")]
            Sysno::chmod => Sysno::fchmod,
            #[cfg(target_arch = "x86_64")]
            Sysno::chown | Sysno::lchown => Sysno::fchown,
            syscall => syscall,
        };
        Ok(match syscall {
            Sysno::fchmod => MetadataOp::Chmod {
                mode: args[1].to_u32(),
            },
            Sysno::fchmodat => MetadataOp::Chmod {
                mode: args[2].to_u32(),
            },
            Sysno::fchmodat2 => MetadataOp::ChmodAt {
                mode: args[2].to_u32(),
                flags: args[3].to_i32(),
            },
            Sysno::fchown => MetadataOp::Chown {
                uid: args[1].to_u32(),
                gid: args[2].to_u32(),
            },
            Sysno::fchownat => MetadataOp::ChownAt {
                uid: args[2].to_u32(),
                gid: args[3].to_u32(),
                flags: args[4].to_i32(),
            },
            Sysno::utimensat => MetadataOp::Utimes {
                times: process.read_times(args[2])?,
            },
            Sysno::setxattr | Sysno::lsetxattr | Sysno::fsetxattr => MetadataOp::SetXattr {
                name: process.read_xattr_name(args[1])?,
                value: process.read_bytes(args[2], args[3])?,
                flags: args[4].to_i32(),
            },
            Sysno::removexattr | Sysno::lremovexattr | Sysno::fremovexattr => {
                MetadataOp::RemoveXattr {
                    name: process.read_xattr_name(args[1])?,
                }
            }
            _ => return Err(BrokerError::syscall(Errno::EINVAL)),
        })
    }

    fn validate_flags(&self, args: &[u64; 6]) -> SysResult<()> {
        let flags = match self.syscall {
            Sysno::fchmodat2 | Sysno::utimensat => args[3].to_i32(),
            Sysno::fchownat => args[4].to_i32(),
            _ => return Ok(()),
        };
        if flags & !(libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) != 0 {
            return Err(BrokerError::syscall(Errno::EINVAL));
        }
        Ok(())
    }

    fn empty_path_uses_fd(&self, args: &[u64; 6], path: &Path) -> SysResult<bool> {
        if !path.as_os_str().is_empty() {
            return Ok(false);
        }
        let flags = match self.syscall {
            Sysno::fchmodat2 => args[3].to_i32(),
            Sysno::fchownat => args[4].to_i32(),
            _ => 0,
        };
        if flags & libc::AT_EMPTY_PATH != 0 {
            Ok(true)
        } else {
            Err(BrokerError::syscall(Errno::ENOENT))
        }
    }
}

struct Open {
    flags: i32,
    mode: u32,
    resolve: u64,
}

impl Open {
    fn from_args(request: &libc::seccomp_notif, legacy_open: bool) -> SysResult<Self> {
        let args = &request.data.args;
        let flags_arg = if legacy_open { 1 } else { 2 };
        let mode_arg = if legacy_open { 2 } else { 3 };
        let flags = i32::try_from(args[flags_arg]).map_err(|_| BrokerError::InvalidAddress)?;
        Ok(Self {
            flags,
            mode: args[mode_arg].to_u32(),
            resolve: 0,
        })
    }

    fn from_how(request: &libc::seccomp_notif, process: &TargetProcess) -> SysResult<Self> {
        let args = &request.data.args;
        let addr = usize::try_from(args[2]).map_err(|_| BrokerError::BadAddress)?;
        let size = usize::try_from(args[3]).map_err(|_| BrokerError::InvalidAddress)?;
        if size < OpenHow::SIZE {
            return Err(BrokerError::InvalidAddress);
        }
        if size > rustix::param::page_size() {
            return Err(BrokerError::SystemCall {
                errno: Errno::E2BIG,
            });
        }
        let buf = process.read_vec(addr, size)?;
        let how = OpenHow::try_from(buf.as_slice())?;
        Ok(Self {
            flags: i32::try_from(how.flags).map_err(|_| BrokerError::InvalidAddress)?,
            mode: u32::try_from(how.mode).map_err(|_| BrokerError::InvalidAddress)?,
            resolve: how.resolve,
        })
    }
}

struct OpenRequest {
    process: TargetProcess,
    dirfd: RawFd,
    path: PathBuf,
    open: Open,
    syscall: &'static str,
}

impl TryFrom<&libc::seccomp_notif> for OpenRequest {
    type Error = BrokerError;

    fn try_from(request: &libc::seccomp_notif) -> SysResult<Self> {
        let nr = i64::from(request.data.nr);
        let openat2 = nr == libc::SYS_openat2;
        let legacy_open = x86_64_syscall!(SYS_open) == Some(nr);
        let dirfd = if legacy_open {
            libc::AT_FDCWD
        } else {
            request.data.args[0].to_i32()
        };
        let path_arg = usize::from(!legacy_open);
        let path_ptr =
            usize::try_from(request.data.args[path_arg]).map_err(|_| BrokerError::BadAddress)?;
        let process = TargetProcess::from_raw(request.pid);
        let open = if openat2 {
            Open::from_how(request, &process)?
        } else {
            Open::from_args(request, legacy_open)?
        };
        let syscall = if openat2 {
            "openat2"
        } else if legacy_open {
            "open"
        } else {
            "openat"
        };
        Ok(Self {
            dirfd,
            path: process.read_nonempty_path(path_ptr)?,
            open,
            syscall,
            process,
        })
    }
}

impl OpenRequest {
    fn resolve(&self) -> SysResult<ResolvedPath> {
        let filesystem = self.process.filesystem()?;
        let follow = SymlinkMode::from_follow(
            self.open.flags & libc::O_NOFOLLOW == 0
                && self.open.flags & (libc::O_CREAT | libc::O_EXCL)
                    != (libc::O_CREAT | libc::O_EXCL),
        );
        let missing = if self.open.flags & libc::O_CREAT != 0 {
            MissingTarget::File
        } else {
            MissingTarget::Disallow
        };
        filesystem.resolve(self.dirfd, &self.path, follow, missing, self.open.resolve)
    }
}

#[derive(Clone, Copy)]
struct AccessMode(i32);

impl AccessMode {
    fn reads(self) -> bool {
        self.0 & libc::R_OK != 0
    }

    fn writes(self) -> bool {
        self.0 & libc::W_OK != 0
    }

    fn is_supported(self) -> bool {
        self.0 & !(libc::R_OK | libc::W_OK | libc::X_OK) == 0
    }
}

impl From<u64> for AccessMode {
    fn from(mode: u64) -> Self {
        Self(mode.to_i32())
    }
}

#[derive(Clone, Copy)]
struct AccessFlags(i32);

impl AccessFlags {
    const KNOWN: i32 = libc::AT_EACCESS | libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;

    fn parse(flags: i32) -> Option<Self> {
        (flags & !Self::KNOWN == 0).then_some(Self(flags))
    }

    fn follows(self) -> bool {
        self.0 & libc::AT_SYMLINK_NOFOLLOW == 0
    }

    fn empty_path(self) -> bool {
        self.0 & libc::AT_EMPTY_PATH != 0
    }
}

#[derive(Clone, Copy)]
enum AccessSyscall {
    Access,
    Faccessat,
    Faccessat2,
}

impl AccessSyscall {
    fn from_nr(nr: i64) -> Option<Self> {
        if x86_64_syscall!(SYS_access) == Some(nr) {
            Some(Self::Access)
        } else if nr == libc::SYS_faccessat {
            Some(Self::Faccessat)
        } else if nr == libc::SYS_faccessat2 {
            Some(Self::Faccessat2)
        } else {
            None
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Faccessat => "faccessat",
            Self::Faccessat2 => "faccessat2",
        }
    }

    fn takes_dirfd(self) -> bool {
        !matches!(self, Self::Access)
    }

    fn flags(self, args: &[u64; 6]) -> Option<AccessFlags> {
        let flags = match self {
            Self::Faccessat2 => args[3].to_i32(),
            Self::Access | Self::Faccessat => 0,
        };
        AccessFlags::parse(flags)
    }
}

struct AccessRequest {
    process: TargetProcess,
    dirfd: RawFd,
    path: PathBuf,
    mode: AccessMode,
    flags: AccessFlags,
    syscall: AccessSyscall,
}

impl AccessRequest {
    fn from_notification(request: &libc::seccomp_notif) -> SysResult<Option<Self>> {
        let Some(syscall) = AccessSyscall::from_nr(i64::from(request.data.nr)) else {
            return Ok(None);
        };
        let args = &request.data.args;
        let Some(flags) = syscall.flags(args) else {
            return Ok(None);
        };
        let path_arg = usize::from(syscall.takes_dirfd());
        let path_ptr = usize::try_from(args[path_arg]).map_err(|_| BrokerError::BadAddress)?;
        let process = TargetProcess::from_raw(request.pid);
        let path = if flags.empty_path() {
            process.read_path(path_ptr)?
        } else {
            process.read_nonempty_path(path_ptr)?
        };
        Ok(Some(Self {
            mode: AccessMode::from(args[path_arg + 1]),
            dirfd: if syscall.takes_dirfd() {
                args[0].to_i32()
            } else {
                libc::AT_FDCWD
            },
            path,
            flags,
            syscall,
            process,
        }))
    }

    fn resolve(&self) -> SysResult<Option<AccessTarget>> {
        if self.flags.empty_path() && self.path.as_os_str().is_empty() {
            let filesystem = self.process.filesystem()?;
            let target = self.process.duplicate_fd(self.dirfd)?;
            let Some(label) = filesystem.label_opt(target.as_fd())? else {
                return Ok(None);
            };
            let lexical = label.clean_lexically();
            return Ok(Some(AccessTarget {
                requested_path: label.clone(),
                label,
                lexical,
            }));
        }
        let target = self.process.filesystem()?.resolve(
            self.dirfd,
            &self.path,
            SymlinkMode::from_follow(self.flags.follows()),
            MissingTarget::Disallow,
            0,
        )?;
        Ok(Some(AccessTarget {
            label: target.label,
            lexical: target.lexical,
            requested_path: self.path.clone(),
        }))
    }
}

struct AccessTarget {
    label: PathBuf,
    lexical: PathBuf,
    requested_path: PathBuf,
}

impl AccessTarget {
    fn target(&self) -> Target<'_> {
        Target {
            label: &self.label,
            lexical: &self.lexical,
        }
    }
}

pub(super) struct FsBroker;

impl FsBroker {
    /// Records a refused filesystem access, reporting the payload's path.
    fn denied(
        refusal: Refusal,
        path: PathBuf,
        requested_path: PathBuf,
        syscall: &'static str,
        flags: Vec<&'static str>,
        process: ProcessContext,
    ) -> Denial {
        Denial::filesystem(
            refusal.access.into(),
            path,
            requested_path,
            syscall,
            flags,
            refusal.reason,
            process,
        )
    }

    fn open_flag_names(flags: i32) -> Vec<&'static str> {
        let mut names = Vec::new();
        match flags & libc::O_ACCMODE {
            libc::O_WRONLY => names.push("O_WRONLY"),
            libc::O_RDWR => names.push("O_RDWR"),
            _ => names.push("O_RDONLY"),
        }
        if flags & libc::O_CREAT != 0 {
            names.push("O_CREAT");
        }
        if flags & libc::O_TRUNC != 0 {
            names.push("O_TRUNC");
        }
        if flags & libc::O_APPEND != 0 {
            names.push("O_APPEND");
        }
        names
    }

    pub(super) fn handle_access(
        policy: &AccessPolicy,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let Some(access) = AccessRequest::from_notification(request)? else {
            return Ok(NotificationResult::Continue);
        };
        if !access.mode.is_supported() || (!access.mode.reads() && !access.mode.writes()) {
            return Ok(NotificationResult::Continue);
        }
        let Some(target) = access.resolve()? else {
            return Ok(NotificationResult::Continue);
        };
        let refusal = Request::Open {
            target: target.target(),
            read: access.mode.reads(),
            write: access.mode.writes(),
            write_target: WriteTarget::Named,
        }
        .decide(policy)
        .first();
        let Some(refusal) = refusal else {
            return Ok(NotificationResult::Continue);
        };
        let denial = Self::denied(
            refusal,
            target.label,
            target.requested_path,
            access.syscall.name(),
            Vec::new(),
            access.process.context(),
        );
        denials.deny(denial, refusal.query, None)
    }

    pub(super) fn handle_inotify_add_watch(
        policy: &AccessPolicy,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let args = &request.data.args;
        let fd = args[0].to_i32();
        if fd < 0 {
            return Err(BrokerError::BadFileDescriptor);
        }
        let process = TargetProcess::from_raw(request.pid);
        let _inotify = process.duplicate_fd(fd)?;
        let path_ptr = usize::try_from(args[1]).map_err(|_| BrokerError::BadAddress)?;
        let path = process.read_nonempty_path(path_ptr)?;
        let mask = args[2].to_u32();
        let follow = SymlinkMode::from_follow(
            mask & libc::IN_DONT_FOLLOW == 0 || path.as_os_str().as_bytes().ends_with(b"/"),
        );
        let target = process.filesystem()?.resolve(
            libc::AT_FDCWD,
            &path,
            follow,
            MissingTarget::Disallow,
            0,
        )?;
        let Some(refusal) = Request::Access(Access::Read, target.target())
            .decide(policy)
            .first()
        else {
            return Ok(NotificationResult::Continue);
        };
        let denial = Self::denied(
            refusal,
            target.label,
            path,
            "inotify_add_watch",
            Vec::new(),
            process.context(),
        );
        denials.deny(denial, refusal.query, None)
    }

    pub(super) fn handle_openat(
        policy: &AccessPolicy,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let open_request = OpenRequest::try_from(request)?;
        let target = open_request.resolve()?;
        let OpenRequest {
            path,
            open:
                Open {
                    flags,
                    mode,
                    resolve,
                },
            syscall,
            process,
            ..
        } = open_request;
        let refusals = Request::Open {
            target: target.target(),
            read: flags & libc::O_WRONLY == 0,
            write: flags & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) != 0,
            write_target: if target.anonymous {
                WriteTarget::Unnamed
            } else {
                WriteTarget::Named
            },
        }
        .decide(policy)
        .into_refusals();
        if refusals.is_empty() {
            let grant = OpenGrant::new(target, flags, mode, resolve)?;
            return Ok(if flags & libc::O_PATH != 0 {
                NotificationResult::Continue
            } else {
                NotificationResult::grant(grant)
            });
        }

        let resolved = target.label.clone();
        let grant = match OpenGrant::new(target, flags, mode, resolve) {
            Ok(grant) if flags & libc::O_PATH == 0 => Some(Grant::Open(grant)),
            Err(err) if refusals.iter().all(|refusal| refusal.query.can_query()) => {
                return Err(err);
            }
            _ => None,
        };
        let items = refusals.into_iter().map(|refusal| {
            let denial = Self::denied(
                refusal,
                resolved.clone(),
                path.clone(),
                syscall,
                Self::open_flag_names(flags),
                process.context(),
            );
            (denial, refusal.query)
        });
        denials.deny_chain(items, grant)
    }

    pub(super) fn handle_mutation(
        policy: &AccessPolicy,
        spec: &MutationSpec,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        spec.validate_flags(&request.data.args)?;
        if spec.paths.is_empty() || (spec.syscall == Sysno::utimensat && request.data.args[1] == 0)
        {
            return Self::handle_fd_mutation(policy, spec, request, denials);
        }

        let process = TargetProcess::from_raw(request.pid);
        let filesystem = process.filesystem()?;
        let mut paths: Vec<(ResolvedPath, PathBuf)> = Vec::with_capacity(spec.paths.len());
        for (index, path_spec) in spec.paths.iter().enumerate() {
            let dirfd = path_spec
                .dirfd
                .map_or(libc::AT_FDCWD, |arg| request.data.args[arg].to_i32());
            let path_ptr = usize::try_from(request.data.args[path_spec.path])
                .map_err(|_| BrokerError::BadAddress)?;
            let path = process.read_path(path_ptr)?;
            if spec.empty_path_uses_fd(&request.data.args, &path)? {
                return Self::handle_fd_mutation(policy, spec, request, denials);
            }
            let follow = path_spec.follow.mode(&request.data.args);
            let source_is_directory = paths.first().is_some_and(|(from, _)| from.is_directory());
            let missing = spec.missing_target(index, source_is_directory);
            let target = filesystem.resolve(dirfd, &path, follow, missing, 0)?;
            if spec.mutation == Mutation::Mkdir
                && target
                    .anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.target.is_some())
            {
                return Err(BrokerError::SystemCall {
                    errno: Errno::EEXIST,
                });
            }
            paths.push((target, path));
        }

        if spec.mutation == Mutation::Removal
            && paths.iter().all(|(target, _)| {
                target
                    .anchor
                    .as_ref()
                    .is_none_or(|anchor| anchor.target.is_none())
            })
        {
            return Err(BrokerError::SystemCall {
                errno: Errno::ENOENT,
            });
        }

        let targets: Vec<_> = paths.iter().map(|(target, _)| target.target()).collect();
        let refusals = Request::Mutation(spec.mutation, &targets)
            .decide(policy)
            .into_refusals()
            .into_iter()
            .map(|refusal| {
                let (target, path) = &paths[refusal.index];
                let denial = Self::denied(
                    refusal,
                    target.label.clone(),
                    path.clone(),
                    spec.syscall.name(),
                    Vec::new(),
                    process.context(),
                );
                (denial, refusal.query)
            });
        let decision = denials.deny_chain(refusals, None)?;
        let grant = spec.grant(request, &process, paths)?;
        Ok(match decision {
            NotificationResult::Query(mut query) => {
                query.grant = Some(grant);
                NotificationResult::Query(query)
            }
            _ => NotificationResult::Grant(grant),
        })
    }

    fn mutation_target_fd(
        process: &TargetProcess,
        child_fd: RawFd,
        syscall: Sysno,
    ) -> SysResult<OwnedFd> {
        let at_cwd =
            child_fd == libc::AT_FDCWD && matches!(syscall, Sysno::fchmodat2 | Sysno::fchownat);
        if child_fd < 0 && !at_cwd {
            return Err(BrokerError::BadFileDescriptor);
        }
        if !at_cwd {
            return process.duplicate_fd(child_fd);
        }

        process.open_proc("cwd", libc::O_PATH | libc::O_CLOEXEC)
    }

    fn handle_fd_mutation(
        policy: &AccessPolicy,
        spec: &MutationSpec,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let args = &request.data.args;
        let process = TargetProcess::from_raw(request.pid);
        if spec.syscall == Sysno::utimensat && args[3].to_i32() != 0 {
            return Err(BrokerError::SystemCall {
                errno: Errno::EINVAL,
            });
        }

        let target = Self::mutation_target_fd(&process, args[0].to_i32(), spec.syscall)?;
        let filesystem = process.filesystem()?;
        let op = spec.metadata_op(&process, args)?;
        let Some(requested_path) = filesystem.label_opt(target.as_fd())? else {
            return Ok(NotificationResult::grant(MutationGrant::Metadata {
                target: MetadataTarget::Descriptor(target),
                op,
            }));
        };
        let lexical = requested_path.clean_lexically();
        let refusal = Request::Access(
            Access::Write,
            Target {
                label: &requested_path,
                lexical: &lexical,
            },
        )
        .decide(policy)
        .first();
        let operation = MutationGrant::Metadata {
            target: MetadataTarget::Descriptor(target),
            op,
        };
        let Some(refusal) = refusal else {
            return Ok(NotificationResult::grant(operation));
        };
        let denial = Self::denied(
            refusal,
            requested_path.clone(),
            requested_path,
            spec.syscall.name(),
            Vec::new(),
            process.context(),
        );
        denials.deny(denial, refusal.query, Some(Grant::from(operation)))
    }
}
