// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{FilesystemAbi, SyscallArg};
use std::os::fd::RawFd;
use syscalls::Sysno;

impl FilesystemAbi for Sysno {
    fn path_args(self, args: &[u64; 6]) -> (RawFd, usize) {
        (args[0].to_i32(), 1)
    }

    fn grant_syscall(self) -> Self {
        self
    }

    fn creat_mode(self, _: &[u64; 6]) -> Option<u32> {
        None
    }

    fn unlink_flags(self, args: &[u64; 6]) -> i32 {
        args[2].to_i32()
    }
}
