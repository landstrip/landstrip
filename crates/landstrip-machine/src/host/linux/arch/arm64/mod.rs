// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod syscall;
mod vm;

use syscalls::Sysno;
pub(crate) use vm::{Machine, Regs, VcpuState};

pub(crate) const GUEST_MINSIGSTKSZ: u64 = 5120;
pub(crate) const SEMID64_BYTES: usize = 88;
pub(crate) const PROT_EXTRA: u32 = linux_raw_sys::general::PROT_BTI;
pub(crate) const LOW_MAPPING: Option<(u32, u64)> = None;
pub(crate) const FSTATAT: Sysno = Sysno::fstatat;
pub(crate) const FORK_SYSCALLS: &[Sysno] = &[];
pub(crate) const DENIED: &[Sysno] = &[];
pub(crate) const NON_RESTARTABLE: &[Sysno] = &[];
pub(crate) const NULL_PATH_TIMES: &[Sysno] = &[];

macro_rules! syscall_entries {
    ($group:ident $args:tt $syscall:ident { $($shared:tt)* }) => {
        dispatch_methods! { $syscall; $($shared)* }
    };
}

pub(crate) use syscall_entries;
