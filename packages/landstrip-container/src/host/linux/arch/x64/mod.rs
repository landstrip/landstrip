// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::fs::{FilesystemAbi, Open, SyscallArg};
use super::super::supervise::notification_groups;
pub(crate) use goblin::elf::header::EM_X86_64 as NATIVE_MACHINE;
pub(crate) use linux_raw_sys::ptrace::AUDIT_ARCH_X86_64 as AUDIT_ARCH;
use seccompiler::TargetArch;
use std::os::fd::RawFd;
use syscalls::Sysno;

pub(crate) const TARGET: TargetArch = TargetArch::x86_64;
pub(crate) const SYSCALL_LIMIT: Option<u32> = Some(linux_raw_sys::general::__X32_SYSCALL_BIT);
pub(crate) const EPERM_SYSCALLS: &[Sysno] = &[
    Sysno::ioperm,
    Sysno::iopl,
    Sysno::utime,
    Sysno::utimes,
    Sysno::futimesat,
];
pub(crate) const STATIC_EPERM_SYSCALLS: &[Sysno] = &[Sysno::chmod, Sysno::chown, Sysno::lchown];

notification_groups! {
    ACCESS { SYS_access => Access, }
    FILESYSTEM { SYS_open => Open, }
}

impl FilesystemAbi for Sysno {
    fn path_args(self, args: &[u64; 6]) -> (RawFd, usize) {
        match self {
            Sysno::open | Sysno::access => (libc::AT_FDCWD, 0),
            _ => (args[0].to_i32(), 1),
        }
    }

    fn grant_syscall(self) -> Self {
        match self {
            Sysno::rename => Sysno::renameat,
            Sysno::link => Sysno::linkat,
            Sysno::symlink => Sysno::symlinkat,
            Sysno::mkdir => Sysno::mkdirat,
            Sysno::mknod => Sysno::mknodat,
            Sysno::unlink | Sysno::rmdir => Sysno::unlinkat,
            Sysno::chmod => Sysno::fchmod,
            Sysno::chown | Sysno::lchown => Sysno::fchown,
            _ => self,
        }
    }

    fn open_mutation(self, args: &[u64; 6]) -> Option<Open> {
        (self == Sysno::creat).then(|| Open {
            flags: libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
            mode: args[1].to_u32(),
            resolve: 0,
        })
    }

    fn unlink_flags(self, args: &[u64; 6]) -> i32 {
        match self {
            Sysno::unlink => 0,
            Sysno::rmdir => libc::AT_REMOVEDIR,
            _ => args[2].to_i32(),
        }
    }
}
