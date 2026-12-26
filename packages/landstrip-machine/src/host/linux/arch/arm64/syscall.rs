// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::host::linux::ErrnoExt;
use crate::host::linux::cancel::SyscallStop;
use linux_raw_sys::elf_uapi::{NT_ARM_SYSTEM_CALL, NT_PRSTATUS};
use std::io;
use syscalls::Errno;

core::arch::global_asm!(
    ".pushsection .text",
    ".global landstrip_broker_syscall",
    ".hidden landstrip_broker_syscall",
    "landstrip_broker_syscall:",
    "mov x8, x0",
    "mov x9, x1",
    "ldp x0, x1, [x9]",
    "ldp x2, x3, [x9, #16]",
    "ldp x4, x5, [x9, #32]",
    "svc #0",
    ".global landstrip_broker_syscall_return",
    ".hidden landstrip_broker_syscall_return",
    "landstrip_broker_syscall_return:",
    "ret",
    ".popsection",
);

impl SyscallStop {
    pub(crate) fn read(tid: i32) -> io::Result<Self> {
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        let mut vector = libc::iovec {
            iov_base: (&raw mut regs).cast(),
            iov_len: std::mem::size_of_val(&regs),
        };
        if unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                tid,
                NT_PRSTATUS as usize,
                &raw mut vector,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            tid,
            pc: regs.pc,
            number: regs.regs[8],
            arg1: regs.regs[1],
            result: regs.regs[0],
            regs,
        })
    }

    pub(crate) fn interrupt(mut self) -> io::Result<()> {
        let tid = self.tid;
        let regs = &mut self.regs;
        let mut number = -1i32;
        let mut syscall = libc::iovec {
            iov_base: (&raw mut number).cast(),
            iov_len: std::mem::size_of_val(&number),
        };
        if unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                tid,
                NT_ARM_SYSTEM_CALL as usize,
                &raw mut syscall,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        regs.regs[0] = Errno::EINTR.negated();
        let mut vector = libc::iovec {
            iov_base: std::ptr::from_mut(regs).cast(),
            iov_len: std::mem::size_of_val(regs),
        };
        if unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                tid,
                NT_PRSTATUS as usize,
                &raw mut vector,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
