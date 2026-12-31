// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod broker;
mod syscall;
mod vm;

use syscalls::Sysno;
pub(super) use vm::{Machine, Regs, VcpuState};

pub(super) const GUEST_MINSIGSTKSZ: u64 = 2048;
pub(super) const SEMID64_BYTES: usize = 104;
pub(super) const PROT_EXTRA: u32 = 0;
pub(super) const LOW_MAPPING: Option<(u32, u64)> =
    Some((linux_raw_sys::general::MAP_32BIT, 0x8000_0000));
pub(super) const FSTATAT: Sysno = Sysno::newfstatat;
pub(super) const FORK_SYSCALLS: &[Sysno] = &[Sysno::fork, Sysno::vfork];
pub(super) const DENIED: &[Sysno] = &[Sysno::ioperm, Sysno::iopl];
pub(super) const NON_RESTARTABLE: &[Sysno] =
    &[Sysno::pause, Sysno::poll, Sysno::select, Sysno::epoll_wait];
pub(super) const NULL_PATH_TIMES: &[Sysno] = &[Sysno::futimesat];

pub(super) use broker::syscall_entries;
