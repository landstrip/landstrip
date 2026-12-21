// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::ErrnoExt;
use super::cancel::SyscallStop;
use linux_raw_sys::elf_uapi::{NT_ARM_SYSTEM_CALL, NT_PRSTATUS};
use std::io;
use syscalls::Errno;

pub(super) const CLONE_TLS_ARGUMENT: usize = 3;
pub(super) const CLONE_CHILD_TID_ARGUMENT: usize = 4;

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

pub(super) fn read_stop(tid: i32) -> io::Result<(libc::user_regs_struct, SyscallStop)> {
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
    let stop = SyscallStop {
        pc: regs.pc,
        number: regs.regs[8],
        arg1: regs.regs[1],
        result: regs.regs[0],
    };
    Ok((regs, stop))
}

pub(super) fn interrupt(tid: i32, regs: &mut libc::user_regs_struct) -> io::Result<()> {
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
