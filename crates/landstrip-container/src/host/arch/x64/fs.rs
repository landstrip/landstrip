// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{FilesystemAbi, SyscallArg};
use std::os::fd::RawFd;
use syscalls::Sysno;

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

    fn creat_mode(self, args: &[u64; 6]) -> Option<u32> {
        (self == Sysno::creat).then(|| args[1].to_u32())
    }

    fn unlink_flags(self, args: &[u64; 6]) -> i32 {
        match self {
            Sysno::unlink => 0,
            Sysno::rmdir => libc::AT_REMOVEDIR,
            _ => args[2].to_i32(),
        }
    }
}
