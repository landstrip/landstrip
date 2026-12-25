// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::monitor::Request;
use super::{Arg, GuestMemory, GuestReg, Process, Regs, SyscallArgs, TIMESPEC_BYTES, ThreadState};
use crate::abi::{FOwnerEx, FileCloneRange};
use crate::fds::GuestFd;
use linux_raw_sys::general::termios2;
use linux_raw_sys::general::{
    F_ADD_SEALS, F_DUPFD, F_DUPFD_CLOEXEC, F_GET_FILE_RW_HINT, F_GET_RW_HINT, F_GET_SEALS, F_GETFD,
    F_GETFL, F_GETLEASE, F_GETLK, F_GETOWN, F_GETOWN_EX, F_GETPIPE_SZ, F_GETSIG, F_NOTIFY,
    F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SET_FILE_RW_HINT, F_SET_RW_HINT, F_SETFD, F_SETFL,
    F_SETLEASE, F_SETLK, F_SETLKW, F_SETOWN, F_SETOWN_EX, F_SETPIPE_SZ, F_SETSIG,
};
use linux_raw_sys::ioctl::{
    FICLONE, FICLONERANGE, FIOASYNC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, TCFLSH, TCGETS, TCGETS2,
    TCSBRK, TCSBRKP, TCSETS, TCSETS2, TCSETSF, TCSETSF2, TCSETSW, TCSETSW2, TCXONC, TIOCCBRK,
    TIOCEXCL, TIOCGEXCL, TIOCGPGRP, TIOCGPKT, TIOCGPTN, TIOCGPTPEER, TIOCGSID, TIOCGWINSZ,
    TIOCMBIC, TIOCMBIS, TIOCMGET, TIOCMSET, TIOCNOTTY, TIOCNXCL, TIOCOUTQ, TIOCPKT, TIOCSBRK,
    TIOCSCTTY, TIOCSPGRP, TIOCSPTLCK, TIOCSWINSZ,
};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use syscalls::{Errno, Sysno};

const EPOLL_EVENT_BYTES: u64 = size_of::<libc::epoll_event>() as u64;

struct EpollOutput {
    epoll: GuestFd,
    events: u64,
    capacity: i32,
}

struct EpollMask {
    address: u64,
    size: u64,
}

enum EpollTimeout {
    Millis(u64),
    Timespec(u64),
}

enum EpollCall {
    Control {
        epoll: GuestFd,
        operation: u64,
        target: GuestFd,
        event: u64,
    },
    #[cfg(target_arch = "x86_64")]
    Wait { output: EpollOutput, timeout: u64 },
    Pwait {
        output: EpollOutput,
        timeout: EpollTimeout,
        mask: EpollMask,
    },
}

impl EpollOutput {
    fn wait_args(self, memory: &GuestMemory) -> Result<[u64; 6], Errno> {
        self.epoll.valid().ok_or(Errno::EBADF)?;
        let bytes = u64::from(self.capacity.max(0).cast_unsigned()) * EPOLL_EVENT_BYTES;
        let events = memory.translated_address(self.events, bytes);
        Ok([
            self.epoll.syscall_fd(),
            events,
            u64::from(self.capacity.cast_unsigned()),
            0,
            0,
            0,
        ])
    }
}

impl EpollCall {
    fn decode(syscall: Sysno, [fd, second, third, fourth, fifth, sixth]: [u64; 6]) -> Option<Self> {
        let epoll = GuestFd::from_reg(fd);
        let output = || EpollOutput {
            epoll,
            events: second,
            capacity: GuestReg(third).as_i32(),
        };
        Some(match syscall {
            Sysno::epoll_ctl => Self::Control {
                epoll,
                operation: second,
                target: GuestFd::from_reg(third),
                event: fourth,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::epoll_wait => Self::Wait {
                output: output(),
                timeout: fourth,
            },
            Sysno::epoll_pwait | Sysno::epoll_pwait2 => Self::Pwait {
                output: output(),
                timeout: if syscall == Sysno::epoll_pwait {
                    EpollTimeout::Millis(fourth)
                } else {
                    EpollTimeout::Timespec(fourth)
                },
                mask: EpollMask {
                    address: fifth,
                    size: sixth,
                },
            },
            _ => return None,
        })
    }

    fn forward(
        self,
        syscall: Sysno,
        memory: &GuestMemory,
        thread: &mut ThreadState,
    ) -> Result<u64, Errno> {
        let args = match self {
            Self::Control {
                epoll,
                operation,
                target,
                event,
            } => {
                epoll.valid().ok_or(Errno::EBADF)?;
                target.valid().ok_or(Errno::EBADF)?;
                [
                    epoll.syscall_fd(),
                    operation,
                    target.syscall_fd(),
                    memory.translated_address(event, EPOLL_EVENT_BYTES),
                    0,
                    0,
                ]
            }
            #[cfg(target_arch = "x86_64")]
            Self::Wait { output, timeout } => {
                let mut args = output.wait_args(memory)?;
                args[3] = timeout;
                args
            }
            Self::Pwait {
                output,
                timeout,
                mask,
            } => {
                let mut args = output.wait_args(memory)?;
                return thread.run_with_temp_mask(memory, mask.address, mask.size, || {
                    args[3] = match timeout {
                        EpollTimeout::Millis(ms) => ms,
                        EpollTimeout::Timespec(addr) => {
                            memory.translated_address(addr, TIMESPEC_BYTES)
                        }
                    };
                    args[4] = memory.translated_address(mask.address, mask.size);
                    args[5] = mask.size;
                    SyscallArgs::invoke(syscall, &args)
                });
            }
        };
        SyscallArgs::invoke(syscall, &args)
    }
}

struct Fcntl {
    fd: GuestFd,
    command: u64,
    operand: u64,
}

impl Fcntl {
    fn decode([fd, command, operand, ..]: [u64; 6]) -> Self {
        Self {
            fd: GuestFd::from_reg(fd),
            command,
            operand,
        }
    }

    fn forward(self, memory: &GuestMemory) -> Result<u64, Errno> {
        self.fd.valid().ok_or(Errno::EBADF)?;
        let invoke = |operand| {
            SyscallArgs::invoke(
                Sysno::fcntl,
                &[self.fd.syscall_fd(), self.command, operand, 0, 0, 0],
            )
        };
        let translate = |len| invoke(memory.translated_address(self.operand, len));
        match GuestReg(self.command).as_u32() {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let min_fd = GuestReg(self.operand).as_i32();
                if min_fd < 0 || u64::from(min_fd.cast_unsigned()) >= GuestFd::soft_limit() {
                    return Err(self.invalid_command());
                }
                GuestFd::guard_created_from(invoke(self.operand), min_fd)
            }
            F_GETLK | F_SETLK | F_SETLKW | F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW => {
                translate(size_of::<libc::flock>() as u64)
            }
            F_SETOWN_EX => {
                let owner = memory
                    .read_obj::<FOwnerEx>(self.operand)
                    .map_err(|_| Errno::EFAULT)?;
                if matches!(owner.pid, 1 | -1) {
                    return Err(Errno::EPERM);
                }
                translate(size_of::<FOwnerEx>() as u64)
            }
            F_GETOWN_EX | F_GET_RW_HINT | F_SET_RW_HINT | F_GET_FILE_RW_HINT
            | F_SET_FILE_RW_HINT => translate(size_of::<u64>() as u64),
            F_SETOWN => {
                if matches!(GuestReg(self.operand).as_i32(), 1 | -1) {
                    return Err(Errno::EPERM);
                }
                invoke(self.operand)
            }
            F_GETFD | F_SETFD | F_GETFL | F_SETFL | F_GETOWN | F_SETSIG | F_GETSIG | F_SETLEASE
            | F_GETLEASE | F_NOTIFY | F_SETPIPE_SZ | F_GETPIPE_SZ | F_ADD_SEALS | F_GET_SEALS => {
                invoke(self.operand)
            }
            _ => Err(self.invalid_command()),
        }
    }

    fn invalid_command(&self) -> Errno {
        if self.fd.is_open() {
            Errno::EINVAL
        } else {
            Errno::EBADF
        }
    }
}
struct Ioctl {
    fd: GuestFd,
    command: u64,
    operand: u64,
}

impl Ioctl {
    fn decode([fd, command, operand, ..]: [u64; 6]) -> Self {
        Self {
            fd: GuestFd::from_reg(fd),
            command,
            operand,
        }
    }

    fn forward(self, memory: &GuestMemory) -> Result<u64, Errno> {
        if !self.fd.is_open() {
            return Err(Errno::EBADF);
        }
        let invoke = |operand| {
            SyscallArgs::invoke(
                Sysno::ioctl,
                &[self.fd.syscall_fd(), self.command, operand, 0, 0, 0],
            )
        };
        let len = match GuestReg(self.command).as_u32() {
            TIOCGPTPEER => return GuestFd::guard_created(invoke(self.operand)),
            FIOCLEX | FIONCLEX | TCSBRK | TCSBRKP | TCXONC | TCFLSH | TIOCEXCL | TIOCNXCL
            | TIOCSCTTY | TIOCNOTTY | TIOCSBRK | TIOCCBRK => return invoke(self.operand),
            TCGETS | TCSETS | TCSETSW | TCSETSF => 36, // Kernel termios, not libc's layout.
            TCGETS2 | TCSETS2 | TCSETSW2 | TCSETSF2 => size_of::<termios2>() as u64,
            TIOCGWINSZ | TIOCSWINSZ => size_of::<libc::winsize>() as u64,
            TIOCGPGRP | TIOCSPGRP | TIOCOUTQ | TIOCGSID | FIONREAD | FIONBIO | FIOASYNC
            | TIOCMGET | TIOCMBIS | TIOCMBIC | TIOCMSET | TIOCPKT | TIOCGPTN | TIOCSPTLCK
            | TIOCGPKT | TIOCGEXCL => size_of::<libc::c_int>() as u64,
            _ => return Err(Errno::ENOTTY),
        };
        invoke(memory.translated_address(self.operand, len))
    }
}

pub(super) struct DescriptorCall<'a> {
    pub(super) process: &'a Process,
    pub(super) registers: &'a Regs,
}

impl DescriptorCall<'_> {
    pub(super) fn epoll(
        &self,
        syscall: Sysno,
        thread: &mut ThreadState,
    ) -> Option<Result<u64, Errno>> {
        let call = EpollCall::decode(syscall, self.registers.arguments())?;
        Some(call.forward(syscall, &self.process.machine.memory, thread))
    }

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
            Sysno::fcntl => Fcntl::decode(registers.arguments()).forward(memory),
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
            Sysno::dup2 => SyscallArgs::duplicate(registers, syscall),
            Sysno::dup3 => SyscallArgs::duplicate(registers, syscall),
            Sysno::ioctl => self.ioctl_syscall(registers, memory),
            _ => return None,
        })
    }

    fn ioctl_syscall(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let cmd = GuestReg(registers.arguments()[1]).as_u32();
        if cmd == FICLONE || cmd == FICLONERANGE {
            return self.ficlone_ioctl(registers, memory, cmd);
        }
        Ioctl::decode(registers.arguments()).forward(memory)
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
