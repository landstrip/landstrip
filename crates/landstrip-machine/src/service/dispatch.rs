// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::descriptor::DescriptorCall;
use super::fs::{Call, SysnoExt};
use super::mm::MemoryCall;
use super::socket::SocketCall;
use super::task::TaskCall;
use super::{Process, Regs, SyscallArgs, ThreadState};
use syscalls::{Errno, Sysno};

impl Process {
    pub(super) fn serve(
        &self,
        thread: &mut ThreadState,
        syscall: Sysno,
        registers: &Regs,
    ) -> Result<u64, Errno> {
        if syscall.is_denied() {
            return Err(Errno::EPERM);
        }
        let memory = &self.machine.memory;
        SocketCall {
            process: self,
            registers,
        }
        .dispatch(syscall)
        .or_else(|| {
            let call = Call {
                process: self,
                sink: &self.denials,
                policy: &self.policy,
                syscall,
                registers,
                memory,
            };
            call.open_syscall()
                .or_else(|| call.mutation_syscall())
                .or_else(|| call.metadata_syscall())
        })
        .or_else(|| {
            MemoryCall {
                process: self,
                registers,
            }
            .dispatch(syscall)
        })
        .or_else(|| {
            let call = DescriptorCall {
                process: self,
                registers,
            };
            call.dispatch(syscall)
                .or_else(|| call.epoll(syscall, thread))
        })
        .or_else(|| {
            TaskCall {
                process: self,
                registers,
                thread,
            }
            .dispatch(syscall)
        })
        .or_else(|| self.timers.dispatch(syscall, registers, memory))
        .or_else(|| super::transfer::IoCall::dispatch(syscall, registers, memory))
        .or_else(|| self.mqueue.dispatch(registers, memory, syscall))
        .or_else(|| SyscallArgs::plain_syscall(self, thread, syscall, registers, memory))
        .unwrap_or_else(|| {
            tracing::debug!(syscall = syscall.name(), "unhandled syscall");
            Err(Errno::ENOSYS)
        })
    }
}
