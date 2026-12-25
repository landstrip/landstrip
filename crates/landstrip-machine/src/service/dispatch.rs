// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::descriptor::DescriptorCall;
use super::fs::{Call, SysnoExt};
use super::mm::MemoryCall;
use super::socket::SocketCall;
use super::task::TaskCall;
use super::{Process, Regs, SyscallArgs, ThreadState};
use syscalls::{Errno, Sysno};

pub(super) fn serve(
    process: &Process,
    thread: &mut ThreadState,
    syscall: Sysno,
    registers: &Regs,
) -> Result<u64, Errno> {
    if syscall.is_denied() {
        return Err(Errno::EPERM);
    }
    let memory = &process.machine.memory;
    SocketCall { process, registers }
        .dispatch(syscall)
        .or_else(|| {
            let call = Call {
                process,
                sink: &process.denials,
                policy: &process.policy,
                syscall,
                registers,
                memory,
            };
            call.open_syscall()
                .or_else(|| call.mutation_syscall())
                .or_else(|| call.metadata_syscall())
        })
        .or_else(|| MemoryCall { process, registers }.dispatch(syscall))
        .or_else(|| DescriptorCall { process, registers }.dispatch(syscall))
        .or_else(|| super::descriptor::epoll(syscall, registers, memory, thread))
        .or_else(|| {
            TaskCall {
                process,
                registers,
                thread,
            }
            .dispatch(syscall)
        })
        .or_else(|| process.timers.dispatch(syscall, registers, memory))
        .or_else(|| super::transfer::dispatch(syscall, registers, memory))
        .or_else(|| super::ipc::dispatch(process.mqueue, registers, memory, syscall))
        .or_else(|| SyscallArgs::plain_syscall(process, thread, syscall, registers, memory))
        .unwrap_or_else(|| {
            tracing::debug!(syscall = syscall.name(), "unhandled syscall");
            Err(Errno::ENOSYS)
        })
}
