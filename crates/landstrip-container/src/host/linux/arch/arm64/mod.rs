// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(super) use goblin::elf::header::EM_AARCH64 as NATIVE_MACHINE;
pub(super) use linux_raw_sys::ptrace::AUDIT_ARCH_AARCH64 as AUDIT_ARCH;
use seccompiler::TargetArch;
use syscalls::Sysno;

pub(super) const TARGET: TargetArch = TargetArch::aarch64;
pub(super) const SYSCALL_LIMIT: Option<u32> = None;
pub(super) const EPERM_SYSCALLS: &[Sysno] = &[];
pub(super) const STATIC_EPERM_SYSCALLS: &[Sysno] = &[];
