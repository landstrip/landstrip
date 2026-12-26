// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod broker;
mod syscall;
mod vm;

use syscalls::Sysno;
pub(crate) use vm::{Machine, Regs, VcpuState};

pub(crate) const GUEST_MINSIGSTKSZ: u64 = 2048;
pub(crate) const SEMID64_BYTES: usize = 104;
pub(crate) const PROT_EXTRA: u32 = 0;
pub(crate) const LOW_MAPPING: Option<(u32, u64)> =
    Some((linux_raw_sys::general::MAP_32BIT, 0x8000_0000));
pub(crate) const FSTATAT: Sysno = Sysno::newfstatat;
pub(crate) const FORK_SYSCALLS: &[Sysno] = &[Sysno::fork, Sysno::vfork];
pub(crate) const DENIED: &[Sysno] = &[Sysno::ioperm, Sysno::iopl];
pub(crate) const NON_RESTARTABLE: &[Sysno] =
    &[Sysno::pause, Sysno::poll, Sysno::select, Sysno::epoll_wait];
pub(crate) const NULL_PATH_TIMES: &[Sysno] = &[Sysno::futimesat];

pub(crate) use broker::syscall_entries;
