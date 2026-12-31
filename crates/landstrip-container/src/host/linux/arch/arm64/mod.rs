// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::fs::{FilesystemAbi, Open, SyscallArg};
use super::supervise::notification_groups;
pub(super) use goblin::elf::header::EM_AARCH64 as NATIVE_MACHINE;
pub(super) use linux_raw_sys::ptrace::AUDIT_ARCH_AARCH64 as AUDIT_ARCH;
use seccompiler::TargetArch;
use std::os::fd::RawFd;
use syscalls::Sysno;

pub(super) const TARGET: TargetArch = TargetArch::aarch64;
pub(super) const SYSCALL_LIMIT: Option<u32> = None;
pub(super) const EPERM_SYSCALLS: &[Sysno] = &[];
pub(super) const STATIC_EPERM_SYSCALLS: &[Sysno] = &[];

notification_groups! {
    ACCESS {}
    FILESYSTEM {}
}

impl FilesystemAbi for Sysno {
    fn path_args(self, args: &[u64; 6]) -> (RawFd, usize) {
        (args[0].to_i32(), 1)
    }

    fn grant_syscall(self) -> Self {
        self
    }

    fn open_mutation(self, _: &[u64; 6]) -> Option<Open> {
        None
    }

    fn unlink_flags(self, args: &[u64; 6]) -> i32 {
        args[2].to_i32()
    }
}
