// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod syscall;
mod vm;

use syscalls::Sysno;
pub(super) use vm::{Machine, Regs, VcpuState};

pub(super) const GUEST_MINSIGSTKSZ: u64 = 5120;
pub(super) const SEMID64_BYTES: usize = 88;
pub(super) const PROT_EXTRA: u32 = linux_raw_sys::general::PROT_BTI;
pub(super) const LOW_MAPPING: Option<(u32, u64)> = None;
pub(super) const FSTATAT: Sysno = Sysno::fstatat;
pub(super) const FORK_SYSCALLS: &[Sysno] = &[];
pub(super) const DENIED: &[Sysno] = &[];
pub(super) const NON_RESTARTABLE: &[Sysno] = &[];
pub(super) const NULL_PATH_TIMES: &[Sysno] = &[];

macro_rules! syscall_entries {
    ($group:ident $args:tt $syscall:ident { $($shared:tt)* }) => {
        dispatch_methods! { $syscall; $($shared)* }
    };
}

pub(super) use syscall_entries;
