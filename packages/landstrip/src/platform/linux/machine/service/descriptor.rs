// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::abi::FileCloneRange;
use super::super::fds::GuestFd;
use super::monitor::Request;
use super::{Arg, GuestMemory, GuestReg, Process, Regs, SyscallArgs};
use linux_raw_sys::ioctl::{FICLONE, FICLONERANGE};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use syscalls::{Errno, Sysno};

pub(super) struct DescriptorCall<'a> {
    pub(super) process: &'a Process,
    pub(super) registers: &'a Regs,
}

impl DescriptorCall<'_> {
    pub(super) fn dispatch(&self, syscall: Sysno) -> Option<Result<u64, Errno>> {
        let registers = self.registers;
        let memory = &self.process.machine.memory;
        Some(match syscall {
            Sysno::close => GuestFd::from_reg(registers.arguments()[0]).close(),
            Sysno::close_range => SyscallArgs::close_range(registers),
            Sysno::dup => GuestFd::guard_created(SyscallArgs::forward_translated(
                registers,
                memory,
                Sysno::dup,
                &[Arg::fd(0)],
            )),
            Sysno::fcntl => SyscallArgs::fcntl(registers, memory),
            Sysno::flock
            | Sysno::fadvise64
            | Sysno::fsync
            | Sysno::fdatasync
            | Sysno::syncfs
            | Sysno::sync_file_range
            | Sysno::readahead => {
                SyscallArgs::forward_translated(registers, memory, syscall, &[Arg::fd(0)])
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::dup2 => SyscallArgs::duplicate(registers, memory, syscall),
            Sysno::dup3 => SyscallArgs::duplicate(registers, memory, syscall),
            Sysno::ioctl => self.ioctl_syscall(registers, memory),
            _ => return None,
        })
    }

    fn ioctl_syscall(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let cmd = GuestReg(registers.arguments()[1]).as_u32();
        if cmd == FICLONE || cmd == FICLONERANGE {
            return self.ficlone_ioctl(registers, memory, cmd);
        }
        SyscallArgs::ioctl(registers, memory)
    }

    fn ficlone_ioctl(
        &self,
        registers: &Regs,
        memory: &GuestMemory,
        cmd: u32,
    ) -> Result<u64, Errno> {
        let args = SyscallArgs::raw(registers);
        let dest = GuestFd::from_reg(args[0]).pin()?;
        if cmd == FICLONE {
            let src = GuestFd::from_reg(args[2]).pin()?;
            if let Some(errno) = self.process.denials.refuse_target(
                &self.process.policy,
                registers,
                Request::write_descriptor(dest.as_fd()),
            ) {
                return Err(errno);
            }
            return SyscallArgs::invoke(
                Sysno::ioctl,
                &[
                    u64::from(dest.as_raw_fd().cast_unsigned()),
                    u64::from(cmd),
                    u64::from(src.as_raw_fd().cast_unsigned()),
                    0,
                    0,
                    0,
                ],
            );
        }
        let mut range = memory
            .read_obj::<FileCloneRange>(args[2])
            .map_err(|_| Errno::EFAULT)?;
        let src_raw = RawFd::try_from(range.src_fd).map_err(|_| Errno::EBADF)?;
        let src = GuestFd::from_raw(src_raw).pin()?;
        range.src_fd = i64::from(src.as_raw_fd());
        if let Some(errno) = self.process.denials.refuse_target(
            &self.process.policy,
            registers,
            Request::write_descriptor(dest.as_fd()),
        ) {
            return Err(errno);
        }
        SyscallArgs::invoke(
            Sysno::ioctl,
            &[
                u64::from(dest.as_raw_fd().cast_unsigned()),
                u64::from(cmd),
                (&raw mut range).expose_provenance() as u64,
                0,
                0,
                0,
            ],
        )
    }
}
