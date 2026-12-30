// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::host::linux::ErrnoExt;
use crate::host::linux::cancel::SyscallStop;
use std::io;
use syscalls::Errno;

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

impl SyscallStop {
    pub(crate) fn read(tid: i32) -> io::Result<Self> {
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        if unsafe { libc::ptrace(libc::PTRACE_GETREGS, tid, 0usize, &raw mut regs) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            tid,
            pc: regs.rip,
            number: regs.orig_rax,
            arg1: regs.rsi,
            result: regs.rax,
            regs,
        })
    }

    pub(crate) fn interrupt(mut self) -> io::Result<()> {
        let tid = self.tid;
        let regs = &mut self.regs;
        regs.orig_rax = u64::MAX;
        regs.rax = Errno::EINTR.negated();
        if unsafe { libc::ptrace(libc::PTRACE_SETREGS, tid, 0usize, std::ptr::from_ref(regs)) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
