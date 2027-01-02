// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(super) use goblin::elf::header::EM_X86_64 as NATIVE_MACHINE;
pub(super) use linux_raw_sys::ptrace::AUDIT_ARCH_X86_64 as AUDIT_ARCH;
use seccompiler::TargetArch;
use syscalls::Sysno;

pub(super) const TARGET: TargetArch = TargetArch::x86_64;
pub(super) const SYSCALL_LIMIT: Option<u32> = Some(linux_raw_sys::general::__X32_SYSCALL_BIT);
pub(super) const EPERM_SYSCALLS: &[Sysno] = &[
    Sysno::ioperm,
    Sysno::iopl,
    Sysno::utime,
    Sysno::utimes,
    Sysno::futimesat,
];
pub(super) const STATIC_EPERM_SYSCALLS: &[Sysno] = &[Sysno::chmod, Sysno::chown, Sysno::lchown];
