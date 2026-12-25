// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::ErrnoExt;
use super::cancel::SyscallStop;
use std::io;
use syscalls::Errno;

pub(super) const CLONE_CHILD_TID_ARGUMENT: usize = 3;
pub(super) const CLONE_TLS_ARGUMENT: usize = 4;

core::arch::global_asm!(
    ".pushsection .text",
    ".global landstrip_broker_syscall",
    ".hidden landstrip_broker_syscall",
    "landstrip_broker_syscall:",
    "mov rax, rdi",
    "mov r11, rsi",
    "mov rdi, [r11]",
    "mov rsi, [r11 + 8]",
    "mov rdx, [r11 + 16]",
    "mov r10, [r11 + 24]",
    "mov r8, [r11 + 32]",
    "mov r9, [r11 + 40]",
    "syscall",
    ".global landstrip_broker_syscall_return",
    ".hidden landstrip_broker_syscall_return",
    "landstrip_broker_syscall_return:",
    "ret",
    ".popsection",
);

pub(super) fn read_stop(tid: i32) -> io::Result<(libc::user_regs_struct, SyscallStop)> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid, 0usize, &raw mut regs) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let stop = SyscallStop {
        pc: regs.rip,
        number: regs.orig_rax,
        arg1: regs.rsi,
        result: regs.rax,
    };
    Ok((regs, stop))
}

pub(super) fn interrupt(tid: i32, regs: &mut libc::user_regs_struct) -> io::Result<()> {
    regs.orig_rax = u64::MAX;
    regs.rax = Errno::EINTR.negated();
    if unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid, 0usize, std::ptr::from_ref(regs)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
