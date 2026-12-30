// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{GuestFd, GuestMemory, Regs, SyscallArgs, WORD_SIZE};
use syscalls::{Errno, Sysno};

pub(super) struct BufferIo {
    fd: GuestFd,
    buffer: u64,
    count: u64,
}

pub(super) struct PositionedIo {
    io: BufferIo,
    offset: u64,
}

pub(super) struct Sendfile {
    output: GuestFd,
    input: GuestFd,
    offset: u64,
    count: u64,
}

pub(super) struct Splice {
    input: GuestFd,
    input_offset: u64,
    output: GuestFd,
    output_offset: u64,
    count: u64,
    flags: u64,
}

pub(super) struct Tee {
    input: GuestFd,
    output: GuestFd,
    count: u64,
    flags: u64,
}

pub(super) enum IoCall {
    Read(BufferIo),
    Write(BufferIo),
    Pread(PositionedIo),
    Pwrite(PositionedIo),
    Sendfile(Sendfile),
    Splice(Splice),
    CopyFileRange(Splice),
    Tee(Tee),
}

impl BufferIo {
    fn decode(fd: u64, buffer: u64, count: u64) -> Self {
        Self {
            fd: GuestFd::from_reg(fd),
            buffer,
            count,
        }
    }

    fn forward(self, syscall: Sysno, memory: &GuestMemory, offset: u64) -> Result<u64, Errno> {
        let fd = self.fd.syscall_fd();
        let buffer = memory.translated_address(self.buffer, self.count);
        SyscallArgs::invoke(syscall, &[fd, buffer, self.count, offset, 0, 0])
    }
}

impl Splice {
    fn decode([input, input_offset, output, output_offset, count, flags]: [u64; 6]) -> Self {
        Self {
            input: GuestFd::from_reg(input),
            input_offset,
            output: GuestFd::from_reg(output),
            output_offset,
            count,
            flags,
        }
    }

    fn forward(self, syscall: Sysno, memory: &GuestMemory) -> Result<u64, Errno> {
        SyscallArgs::invoke(
            syscall,
            &[
                self.input.syscall_fd(),
                memory.translated_address(self.input_offset, WORD_SIZE),
                self.output.syscall_fd(),
                memory.translated_address(self.output_offset, WORD_SIZE),
                self.count,
                self.flags,
            ],
        )
    }
}

impl IoCall {
    fn decode(syscall: Sysno, registers: &Regs) -> Option<Self> {
        let args = registers.arguments();
        let [first, second, third, fourth, _, _] = args;
        let buffer = || BufferIo::decode(first, second, third);
        Some(match syscall {
            Sysno::read => Self::Read(buffer()),
            Sysno::write => Self::Write(buffer()),
            Sysno::pread64 => Self::Pread(PositionedIo {
                io: buffer(),
                offset: fourth,
            }),
            Sysno::pwrite64 => Self::Pwrite(PositionedIo {
                io: buffer(),
                offset: fourth,
            }),
            Sysno::sendfile => Self::Sendfile(Sendfile {
                output: GuestFd::from_reg(first),
                input: GuestFd::from_reg(second),
                offset: third,
                count: fourth,
            }),
            Sysno::splice => Self::Splice(Splice::decode(args)),
            Sysno::copy_file_range => Self::CopyFileRange(Splice::decode(args)),
            Sysno::tee => Self::Tee(Tee {
                input: GuestFd::from_reg(first),
                output: GuestFd::from_reg(second),
                count: third,
                flags: fourth,
            }),
            _ => return None,
        })
    }
}

impl IoCall {
    pub(super) fn dispatch(
        syscall: Sysno,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Option<Result<u64, Errno>> {
        Some(match Self::decode(syscall, registers)? {
            Self::Read(args) => args.forward(Sysno::read, memory, 0),
            Self::Write(args) => args.forward(Sysno::write, memory, 0),
            Self::Pread(args) => args.io.forward(Sysno::pread64, memory, args.offset),
            Self::Pwrite(args) => args.io.forward(Sysno::pwrite64, memory, args.offset),
            Self::Sendfile(args) => SyscallArgs::invoke(
                Sysno::sendfile,
                &[
                    args.output.syscall_fd(),
                    args.input.syscall_fd(),
                    memory.translated_address(args.offset, WORD_SIZE),
                    args.count,
                    0,
                    0,
                ],
            ),
            Self::Splice(args) => args.forward(Sysno::splice, memory),
            Self::CopyFileRange(args) => args.forward(Sysno::copy_file_range, memory),
            Self::Tee(args) => SyscallArgs::invoke(
                Sysno::tee,
                &[
                    args.input.syscall_fd(),
                    args.output.syscall_fd(),
                    args.count,
                    args.flags,
                    0,
                    0,
                ],
            ),
        })
    }
}
