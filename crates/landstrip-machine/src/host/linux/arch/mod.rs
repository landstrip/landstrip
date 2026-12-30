// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_arch = "aarch64")]
mod arm64;
#[cfg(target_arch = "aarch64")]
use arm64 as native;

#[cfg(target_arch = "x86_64")]
mod x64;
#[cfg(target_arch = "x86_64")]
use x64 as native;

pub(super) use native::{
    DENIED, FORK_SYSCALLS, FSTATAT, GUEST_MINSIGSTKSZ, LOW_MAPPING, Machine, NON_RESTARTABLE,
    NULL_PATH_TIMES, PROT_EXTRA, Regs, SEMID64_BYTES, VcpuState, syscall_entries,
};
