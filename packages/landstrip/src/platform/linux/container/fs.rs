// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::denial::Denial;
use super::super::mediation::{Access, Mutation, Refusal, Request, Target};
use super::super::path_resolution::SymlinkMode;
use super::error::{BrokerError, SysResult};
use super::grant::{Grant, MetadataOp, MetadataTarget, MutationGrant, OpenGrant, SYS_FCHMODAT2};
use super::notify::NotificationResult;
use super::process::{MissingTarget, ResolvedPath, TargetProcess};
use super::procfs::OpenHow;
use super::supervise::Denials;
use crate::paths::PathExt;
use crate::policy::{AccessPolicy, WriteTarget};
use crate::protocol::monitor::{FilesystemDenial, ProcessContext};
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use syscalls::Errno;

#[cfg(target_arch = "x86_64")]
mod legacy_syscall {
    pub const OPEN: Option<i64> = Some(libc::SYS_open);
    pub const ACCESS: Option<i64> = Some(libc::SYS_access);
    pub const RENAME: Option<i64> = Some(libc::SYS_rename);
    pub const LINK: Option<i64> = Some(libc::SYS_link);
    pub const SYMLINK: Option<i64> = Some(libc::SYS_symlink);
    pub const UNLINK: Option<i64> = Some(libc::SYS_unlink);
    pub const RMDIR: Option<i64> = Some(libc::SYS_rmdir);
    pub const MKDIR: Option<i64> = Some(libc::SYS_mkdir);
    pub const MKNOD: Option<i64> = Some(libc::SYS_mknod);
    pub const CREAT: Option<i64> = Some(libc::SYS_creat);
    pub const CHMOD: Option<i64> = Some(libc::SYS_chmod);
    pub const CHOWN: Option<i64> = Some(libc::SYS_chown);
    pub const LCHOWN: Option<i64> = Some(libc::SYS_lchown);
}

#[cfg(not(target_arch = "x86_64"))]
mod legacy_syscall {
    pub const OPEN: Option<i64> = None;
    pub const ACCESS: Option<i64> = None;
    pub const RENAME: Option<i64> = None;
    pub const LINK: Option<i64> = None;
    pub const SYMLINK: Option<i64> = None;
    pub const UNLINK: Option<i64> = None;
    pub const RMDIR: Option<i64> = None;
    pub const MKDIR: Option<i64> = None;
    pub const MKNOD: Option<i64> = None;
    pub const CREAT: Option<i64> = None;
    pub const CHMOD: Option<i64> = None;
    pub const CHOWN: Option<i64> = None;
    pub const LCHOWN: Option<i64> = None;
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

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, strum::IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub(super) enum MutationSyscall {
    Renameat2,
    Renameat,
    Linkat,
    Symlinkat,
    Unlinkat,
    Mkdirat,
    Mknodat,
    Truncate,
    Fchmod,
    Fchmodat,
    Fchmodat2,
    Fchown,
    Fchownat,
    Utimensat,
    Fsetxattr,
    Setxattr,
    Lsetxattr,
    Fremovexattr,
    Removexattr,
    Lremovexattr,
    Rename,
    Link,
    Symlink,
    Unlink,
    Rmdir,
    Mkdir,
    Mknod,
    Creat,
    Chmod,
    Chown,
    Lchown,
}

impl MutationSyscall {
    fn symlink_mode(self, args: &[u64; 6]) -> SymlinkMode {
        let without_nofollow = |index: usize| {
            SymlinkMode::from_follow(args[index].to_i32() & libc::AT_SYMLINK_NOFOLLOW == 0)
        };
        match self {
            Self::Unlink
            | Self::Unlinkat
            | Self::Rmdir
            | Self::Lchown
            | Self::Lsetxattr
            | Self::Lremovexattr
            | Self::Link => SymlinkMode::NoFollow,
            Self::Fchownat => without_nofollow(4),
            Self::Fchmodat2 | Self::Utimensat => without_nofollow(3),
            Self::Linkat => {
                SymlinkMode::from_follow(args[4].to_i32() & libc::AT_SYMLINK_FOLLOW != 0)
            }
            Self::Renameat2
            | Self::Renameat
            | Self::Symlinkat
            | Self::Mkdirat
            | Self::Mknodat
            | Self::Truncate
            | Self::Fchmodat
            | Self::Fchmod
            | Self::Fchown
            | Self::Fsetxattr
            | Self::Fremovexattr
            | Self::Setxattr
            | Self::Removexattr
            | Self::Rename
            | Self::Symlink
            | Self::Mkdir
            | Self::Mknod
            | Self::Creat
            | Self::Chmod
            | Self::Chown => SymlinkMode::Follow,
        }
    }

    pub(super) fn is_mkdir(self) -> bool {
        matches!(self, Self::Mkdir | Self::Mkdirat)
    }

    pub(super) fn is_removal(self) -> bool {
        matches!(self, Self::Unlink | Self::Unlinkat | Self::Rmdir)
    }

    const fn mutation(self) -> Mutation {
        match self {
            Self::Mkdir | Self::Mkdirat => Mutation::Mkdir,
            Self::Unlink | Self::Unlinkat | Self::Rmdir => Mutation::Removal,
            Self::Link | Self::Linkat | Self::Rename | Self::Renameat | Self::Renameat2 => {
                Mutation::Reparent
            }
            _ => Mutation::Metadata,
        }
    }

    fn grant(
        self,
        request: &libc::seccomp_notif,
        process: &TargetProcess,
        paths: Vec<(ResolvedPath, PathBuf)>,
    ) -> SysResult<Grant> {
        let mut paths = paths.into_iter();
        let (mut resolved, _) = paths.next().ok_or(BrokerError::InvalidAddress)?;
        let args = &request.data.args;
        if self == Self::Creat {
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
        let follow = self.symlink_mode(args);
        let operation = match self {
            MutationSyscall::Mkdirat => Ok(MutationGrant::Mkdir {
                at,
                mode: args[2].to_u32(),
            }),
            MutationSyscall::Mkdir => Ok(MutationGrant::Mkdir {
                at,
                mode: args[1].to_u32(),
            }),
            MutationSyscall::Mknodat => Ok(MutationGrant::Mknod {
                at,
                mode: args[2].to_u32(),
                dev: args[3],
            }),
            MutationSyscall::Mknod => Ok(MutationGrant::Mknod {
                at,
                mode: args[1].to_u32(),
                dev: args[2],
            }),
            MutationSyscall::Unlinkat => Ok(MutationGrant::Unlink {
                at,
                flags: args[2].to_i32(),
            }),
            MutationSyscall::Unlink => Ok(MutationGrant::Unlink { at, flags: 0 }),
            MutationSyscall::Rmdir => Ok(MutationGrant::Unlink {
                at,
                flags: libc::AT_REMOVEDIR,
            }),
            MutationSyscall::Renameat2 => Ok(MutationGrant::Rename {
                from: at,
                to: to.ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?,
                flags: args[4].to_u32(),
            }),
            MutationSyscall::Renameat | MutationSyscall::Rename => Ok(MutationGrant::Rename {
                from: at,
                to: to.ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?,
                flags: 0,
            }),
            MutationSyscall::Linkat | MutationSyscall::Link => {
                let to = to.ok_or_else(|| BrokerError::syscall(Errno::ENOENT))?;
                let flags = if self == Self::Linkat {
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
            MutationSyscall::Symlinkat | MutationSyscall::Symlink => {
                let target = process.read_target(args[0])?;
                Ok(MutationGrant::Symlink { at, target })
            }
            MutationSyscall::Truncate => at.into_target().map(|target| MutationGrant::Truncate {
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

    fn metadata_op(self, process: &TargetProcess, args: &[u64; 6]) -> SysResult<MetadataOp> {
        Ok(match self {
            Self::Chmod | Self::Fchmod => MetadataOp::Chmod {
                mode: args[1].to_u32(),
            },
            Self::Fchmodat => MetadataOp::Chmod {
                mode: args[2].to_u32(),
            },
            Self::Fchmodat2 => MetadataOp::ChmodAt {
                mode: args[2].to_u32(),
                flags: args[3].to_i32(),
            },
            Self::Chown | Self::Lchown | Self::Fchown => MetadataOp::Chown {
                uid: args[1].to_u32(),
                gid: args[2].to_u32(),
            },
            Self::Fchownat => MetadataOp::ChownAt {
                uid: args[2].to_u32(),
                gid: args[3].to_u32(),
                flags: args[4].to_i32(),
            },
            Self::Utimensat => MetadataOp::Utimes {
                times: process.read_times(args[2])?,
            },
            Self::Setxattr | Self::Lsetxattr | Self::Fsetxattr => MetadataOp::SetXattr {
                name: process.read_xattr_name(args[1])?,
                value: process.read_bytes(args[2], args[3])?,
                flags: args[4].to_i32(),
            },
            Self::Removexattr | Self::Lremovexattr | Self::Fremovexattr => {
                MetadataOp::RemoveXattr {
                    name: process.read_xattr_name(args[1])?,
                }
            }
            _ => return Err(BrokerError::syscall(Errno::EINVAL)),
        })
    }

    fn validate_flags(self, args: &[u64; 6]) -> SysResult<()> {
        let flags = match self {
            Self::Fchmodat2 | Self::Utimensat => args[3].to_i32(),
            Self::Fchownat => args[4].to_i32(),
            _ => return Ok(()),
        };
        if flags & !(libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW) != 0 {
            return Err(BrokerError::syscall(Errno::EINVAL));
        }
        Ok(())
    }

    fn empty_path_uses_fd(self, args: &[u64; 6], path: &Path) -> SysResult<bool> {
        if !path.as_os_str().is_empty() {
            return Ok(false);
        }
        let flags = match self {
            Self::Fchmodat2 => args[3].to_i32(),
            Self::Fchownat => args[4].to_i32(),
            _ => 0,
        };
        if flags & libc::AT_EMPTY_PATH != 0 {
            Ok(true)
        } else {
            Err(BrokerError::syscall(Errno::ENOENT))
        }
    }
}

pub(super) struct Syscall {
    pub(super) nr: Option<i64>,
    pub(super) kind: MutationSyscall,
    pub(super) paths: &'static [(Option<usize>, usize)],
    pub(super) landlock_backed: bool,
}

pub(super) const MUTATION_SYSCALLS: &[Syscall] = &[
    Syscall {
        nr: Some(libc::SYS_renameat2),
        kind: MutationSyscall::Renameat2,
        paths: &[(Some(0), 1), (Some(2), 3)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_renameat),
        kind: MutationSyscall::Renameat,
        paths: &[(Some(0), 1), (Some(2), 3)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_linkat),
        kind: MutationSyscall::Linkat,
        paths: &[(Some(0), 1), (Some(2), 3)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_symlinkat),
        kind: MutationSyscall::Symlinkat,
        paths: &[(Some(1), 2)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_unlinkat),
        kind: MutationSyscall::Unlinkat,
        paths: &[(Some(0), 1)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_mkdirat),
        kind: MutationSyscall::Mkdirat,
        paths: &[(Some(0), 1)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_mknodat),
        kind: MutationSyscall::Mknodat,
        paths: &[(Some(0), 1)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_truncate),
        kind: MutationSyscall::Truncate,
        paths: &[(None, 0)],
        landlock_backed: true,
    },
    Syscall {
        nr: Some(libc::SYS_fchmod),
        kind: MutationSyscall::Fchmod,
        paths: &[],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_fchown),
        kind: MutationSyscall::Fchown,
        paths: &[],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_fchmodat),
        kind: MutationSyscall::Fchmodat,
        paths: &[(Some(0), 1)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(SYS_FCHMODAT2),
        kind: MutationSyscall::Fchmodat2,
        paths: &[(Some(0), 1)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_fchownat),
        kind: MutationSyscall::Fchownat,
        paths: &[(Some(0), 1)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_utimensat),
        kind: MutationSyscall::Utimensat,
        paths: &[(Some(0), 1)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_fsetxattr),
        kind: MutationSyscall::Fsetxattr,
        paths: &[],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_fremovexattr),
        kind: MutationSyscall::Fremovexattr,
        paths: &[],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_setxattr),
        kind: MutationSyscall::Setxattr,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_lsetxattr),
        kind: MutationSyscall::Lsetxattr,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_removexattr),
        kind: MutationSyscall::Removexattr,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
    Syscall {
        nr: Some(libc::SYS_lremovexattr),
        kind: MutationSyscall::Lremovexattr,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
    Syscall {
        nr: legacy_syscall::RENAME,
        kind: MutationSyscall::Rename,
        paths: &[(None, 0), (None, 1)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::LINK,
        kind: MutationSyscall::Link,
        paths: &[(None, 0), (None, 1)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::SYMLINK,
        kind: MutationSyscall::Symlink,
        paths: &[(None, 1)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::UNLINK,
        kind: MutationSyscall::Unlink,
        paths: &[(None, 0)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::RMDIR,
        kind: MutationSyscall::Rmdir,
        paths: &[(None, 0)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::MKDIR,
        kind: MutationSyscall::Mkdir,
        paths: &[(None, 0)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::MKNOD,
        kind: MutationSyscall::Mknod,
        paths: &[(None, 0)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::CREAT,
        kind: MutationSyscall::Creat,
        paths: &[(None, 0)],
        landlock_backed: true,
    },
    Syscall {
        nr: legacy_syscall::CHMOD,
        kind: MutationSyscall::Chmod,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
    Syscall {
        nr: legacy_syscall::CHOWN,
        kind: MutationSyscall::Chown,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
    Syscall {
        nr: legacy_syscall::LCHOWN,
        kind: MutationSyscall::Lchown,
        paths: &[(None, 0)],
        landlock_backed: false,
    },
];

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
        let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .map_err(|_| BrokerError::SystemCall { errno: Errno::EIO })?;
        if size > page_size {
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
        let legacy_open = matches!(legacy_syscall::OPEN, Some(open) if open == nr);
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
        if legacy_syscall::ACCESS.is_some_and(|access| nr == access) {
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

/// The record of `refusal` to `path`, which the payload spelled
/// `requested_path`.
fn refused(
    refusal: Refusal,
    path: PathBuf,
    requested_path: PathBuf,
    syscall: &'static str,
    flags: Vec<&'static str>,
    process: ProcessContext,
) -> Denial {
    Denial::Filesystem(FilesystemDenial {
        operation: refusal.access.into(),
        path,
        requested_path,
        syscall,
        flags,
        reason: refusal.reason,
        process,
    })
}

pub(super) struct FsBroker;

impl FsBroker {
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
        let denial = refused(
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
        let denial = refused(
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
        let resolved = target.label.clone();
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
        let open_grant = OpenGrant::new(target, flags, mode, resolve);
        if refusals.iter().all(|refusal| refusal.query.can_query())
            && let Err(err) = &open_grant
        {
            return Err(*err);
        }
        let open_grant = open_grant.ok();

        let items: Vec<_> = refusals
            .into_iter()
            .map(|refusal| {
                let denial = refused(
                    refusal,
                    resolved.clone(),
                    path.clone(),
                    syscall,
                    Self::open_flag_names(flags),
                    process.context(),
                );
                (denial, refusal.query)
            })
            .collect();
        if !items.is_empty() {
            let grant = if flags & libc::O_PATH != 0 {
                None
            } else {
                open_grant.map(Grant::Open)
            };
            return denials.deny_chain(items, grant);
        }

        if flags & libc::O_PATH != 0 {
            return Ok(NotificationResult::Continue);
        }
        Ok(NotificationResult::grant(open_grant.ok_or(
            BrokerError::SystemCall {
                errno: Errno::ENOENT,
            },
        )?))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "mutation path checks and grant construction share one policy decision"
    )]
    pub(super) fn handle_mutation(
        policy: &AccessPolicy,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let syscall = i64::from(request.data.nr);
        let Some(spec) = MUTATION_SYSCALLS.iter().find(|s| s.nr == Some(syscall)) else {
            return Ok(NotificationResult::Continue);
        };
        spec.kind.validate_flags(&request.data.args)?;
        if spec.paths.is_empty()
            || (spec.kind == MutationSyscall::Utimensat && request.data.args[1] == 0)
        {
            return Self::handle_fd_mutation(policy, spec, request, denials);
        }

        let process = TargetProcess::from_raw(request.pid);
        let filesystem = process.filesystem()?;
        let mut paths: Vec<(ResolvedPath, PathBuf)> = Vec::with_capacity(spec.paths.len());
        let source_mode = spec.kind.symlink_mode(&request.data.args);
        for (index, (dirfd_arg, path_arg)) in spec.paths.iter().enumerate() {
            let dirfd = match dirfd_arg {
                Some(arg) => request.data.args[*arg].to_i32(),
                None => libc::AT_FDCWD,
            };
            let path_ptr = usize::try_from(request.data.args[*path_arg])
                .map_err(|_| BrokerError::BadAddress)?;
            let path = process.read_path(path_ptr)?;
            if spec.kind.empty_path_uses_fd(&request.data.args, &path)? {
                return Self::handle_fd_mutation(policy, spec, request, denials);
            }
            let follow = SymlinkMode::from_follow(
                source_mode.follows()
                    && match spec.kind {
                        MutationSyscall::Rename
                        | MutationSyscall::Renameat
                        | MutationSyscall::Renameat2
                        | MutationSyscall::Symlink
                        | MutationSyscall::Symlinkat
                        | MutationSyscall::Mkdir
                        | MutationSyscall::Mkdirat
                        | MutationSyscall::Mknod
                        | MutationSyscall::Mknodat => false,
                        MutationSyscall::Link | MutationSyscall::Linkat => index == 0,
                        _ => true,
                    },
            );
            let missing = if spec.kind.is_mkdir()
                || (index == 1
                    && matches!(
                        spec.kind,
                        MutationSyscall::Rename
                            | MutationSyscall::Renameat
                            | MutationSyscall::Renameat2
                    )
                    && paths.first().is_some_and(|(from, _)| from.is_directory()))
            {
                MissingTarget::Directory
            } else {
                MissingTarget::File
            };
            let target = filesystem.resolve(dirfd, &path, follow, missing, 0)?;
            if spec.kind.is_mkdir()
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

        if spec.kind.is_removal()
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
        let refusal = Request::Mutation(spec.kind.mutation(), &targets)
            .decide(policy)
            .first();
        let denial = refusal.map(|refusal| {
            let (target, path) = &paths[refusal.index];
            refused(
                refusal,
                target.label.clone(),
                path.clone(),
                spec.kind.into(),
                Vec::new(),
                process.context(),
            )
        });
        let grant = spec.kind.grant(request, &process, paths);
        let (Some(denial), Some(refusal)) = (denial, refusal) else {
            return Ok(NotificationResult::grant(grant?));
        };
        let grant = denials
            .can_query(refusal.query)
            .then_some(grant)
            .transpose()?;
        denials.deny(denial, refusal.query, grant)
    }

    fn mutation_target_fd(
        process: &TargetProcess,
        child_fd: RawFd,
        kind: MutationSyscall,
    ) -> SysResult<OwnedFd> {
        let at_cwd = child_fd == libc::AT_FDCWD
            && matches!(kind, MutationSyscall::Fchmodat2 | MutationSyscall::Fchownat);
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
        spec: &Syscall,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let args = &request.data.args;
        let process = TargetProcess::from_raw(request.pid);
        if spec.kind == MutationSyscall::Utimensat && args[3].to_i32() != 0 {
            return Err(BrokerError::SystemCall {
                errno: Errno::EINVAL,
            });
        }

        let target = Self::mutation_target_fd(&process, args[0].to_i32(), spec.kind)?;
        let filesystem = process.filesystem()?;
        let op = spec.kind.metadata_op(&process, args)?;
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
        let denial = refused(
            refusal,
            requested_path.clone(),
            requested_path,
            spec.kind.into(),
            Vec::new(),
            process.context(),
        );
        denials.deny(denial, refusal.query, Some(Grant::from(operation)))
    }
}
