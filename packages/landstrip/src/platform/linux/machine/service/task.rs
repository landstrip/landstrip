// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::abi::CapUserHeader;
use super::super::cancel::Request as CancelRequest;
use super::super::robust::HEAD_BYTES as ROBUST_HEAD_BYTES;
#[cfg(target_arch = "x86_64")]
use super::Arg;
use super::signal::GuestSignals;
use super::{GuestMemory, GuestReg, Process, Regs, SyscallArgs, TIMESPEC_BYTES, ThreadState};
use linux_raw_sys::general::{
    _LINUX_CAPABILITY_VERSION_1, _LINUX_CAPABILITY_VERSION_2, _LINUX_CAPABILITY_VERSION_3,
    membarrier_cmd, membarrier_cmd_flag,
};
use std::sync::atomic::Ordering;
use syscalls::{Errno, Sysno};

enum ProcessQuery {
    Usage {
        who: u64,
        output: u64,
    },
    Times {
        output: u64,
    },
    Cpu {
        cpu: u64,
        node: u64,
    },
    RoundRobinInterval {
        pid: u64,
        output: u64,
    },
    Uname {
        output: u64,
    },
    Sysinfo {
        output: u64,
    },
    SchedulerParameter {
        pid: u64,
        parameter: u64,
    },
    SetScheduler {
        pid: u64,
        policy: u64,
        parameter: u64,
    },
    SchedulerAttributes {
        pid: u64,
        output: u64,
        size: u32,
        flags: u64,
    },
    Affinity {
        pid: u64,
        size: u64,
        mask: u64,
    },
    Capabilities {
        header: u64,
        data: u64,
    },
}

impl ProcessQuery {
    fn decode(syscall: Sysno, registers: &Regs) -> Option<Self> {
        let [first, second, third, fourth, ..] = registers.arguments();
        Some(match syscall {
            Sysno::getrusage => Self::Usage {
                who: first,
                output: second,
            },
            Sysno::times => Self::Times { output: first },
            Sysno::getcpu => Self::Cpu {
                cpu: first,
                node: second,
            },
            Sysno::sched_rr_get_interval => Self::RoundRobinInterval {
                pid: first,
                output: second,
            },
            Sysno::uname => Self::Uname { output: first },
            Sysno::sysinfo => Self::Sysinfo { output: first },
            Sysno::sched_getparam | Sysno::sched_setparam => Self::SchedulerParameter {
                pid: first,
                parameter: second,
            },
            Sysno::sched_setscheduler => Self::SetScheduler {
                pid: first,
                policy: second,
                parameter: third,
            },
            Sysno::sched_getattr => Self::SchedulerAttributes {
                pid: first,
                output: second,
                size: GuestReg(third).as_u32(),
                flags: fourth,
            },
            Sysno::sched_getaffinity | Sysno::sched_setaffinity => Self::Affinity {
                pid: first,
                size: second,
                mask: third,
            },
            Sysno::capget | Sysno::capset => Self::Capabilities {
                header: first,
                data: second,
            },
            _ => return None,
        })
    }

    fn forward(self, syscall: Sysno, memory: &GuestMemory) -> Result<u64, Errno> {
        let translate = |address, len| memory.translated_address(address, len);
        let parameter_ptr = |address| translate(address, size_of::<libc::sched_param>() as u64);
        let args = match self {
            Self::Usage { who, output } => [
                who,
                translate(output, size_of::<libc::rusage>() as u64),
                0,
                0,
                0,
                0,
            ],
            Self::Times { output } => [
                translate(output, size_of::<libc::tms>() as u64),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::Cpu { cpu, node } => [translate(cpu, 4), translate(node, 4), 0, 0, 0, 0],
            Self::RoundRobinInterval { pid, output } => {
                [pid, translate(output, TIMESPEC_BYTES), 0, 0, 0, 0]
            }
            Self::Uname { output } => [
                translate(output, size_of::<libc::utsname>() as u64),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::Sysinfo { output } => [
                translate(output, size_of::<libc::sysinfo>() as u64),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::SchedulerParameter { pid, parameter } => {
                [pid, parameter_ptr(parameter), 0, 0, 0, 0]
            }
            Self::SetScheduler {
                pid,
                policy,
                parameter,
            } => [pid, policy, parameter_ptr(parameter), 0, 0, 0],
            Self::SchedulerAttributes {
                pid,
                output,
                size,
                flags,
            } => [
                pid,
                translate(output, u64::from(size)),
                u64::from(size),
                flags,
                0,
                0,
            ],
            Self::Affinity { pid, size, mask } => [pid, size, translate(mask, size), 0, 0, 0],
            Self::Capabilities { header, data } => {
                let size = memory
                    .read_obj::<CapUserHeader>(header)
                    .ok()
                    .map_or(0, |hdr| match hdr.version {
                        _LINUX_CAPABILITY_VERSION_1 => 12,
                        _LINUX_CAPABILITY_VERSION_2 | _LINUX_CAPABILITY_VERSION_3 => 24,
                        _ => 0,
                    });
                [
                    translate(header, size_of::<CapUserHeader>() as u64),
                    translate(data, size),
                    0,
                    0,
                    0,
                    0,
                ]
            }
        };
        SyscallArgs::invoke(syscall, &args)
    }
}
pub(super) struct TaskCall<'a> {
    pub(super) process: &'a Process,
    pub(super) registers: &'a Regs,
    pub(super) thread: &'a mut ThreadState,
}

impl TaskCall<'_> {
    pub(super) fn dispatch(self, syscall: Sysno) -> Option<Result<u64, Errno>> {
        let registers = self.registers;
        let memory = &self.process.machine.memory;
        let thread = self.thread;
        Some(match syscall {
            Sysno::ptrace => {
                let args = registers.arguments();
                self.process
                    .ptrace
                    .syscall(args[0], GuestReg(args[1]).as_i32(), args[3])
            }
            Sysno::restart_syscall => Err(Errno::EINTR),
            Sysno::personality => Self::personality(registers),
            #[cfg(target_arch = "x86_64")]
            Sysno::modify_ldt => Self::modify_ldt(registers, memory),
            Sysno::prctl => SyscallArgs::prctl(registers, memory),
            Sysno::rt_sigaction => self.process.signals.rt_sigaction(registers, memory),
            Sysno::rt_sigprocmask => GuestSignals::rt_sigprocmask(registers, memory),
            Sysno::rt_sigsuspend => GuestSignals::rt_sigsuspend(thread, registers, memory),
            Sysno::rt_sigpending => GuestSignals::rt_sigpending(registers, memory),
            Sysno::rt_sigtimedwait => GuestSignals::rt_sigtimedwait(registers, memory),
            Sysno::rt_sigqueueinfo | Sysno::rt_tgsigqueueinfo => {
                SyscallArgs::sigqueue_syscall(registers, memory, syscall)
            }
            Sysno::sigaltstack => Process::sigaltstack(thread, registers, memory),
            Sysno::set_robust_list => {
                Self::set_robust_list(self.process, thread, registers, memory)
            }
            Sysno::get_robust_list => {
                Self::get_robust_list(self.process, thread, registers, memory)
            }
            Sysno::membarrier => Self::membarrier(self.process, registers),
            Sysno::set_tid_address => {
                thread.clear_child_tid = registers.arguments()[0];
                Ok(ThreadState::current_tid())
            }
            Sysno::getpid => Ok(u64::from(std::process::id())),
            Sysno::gettid => Ok(ThreadState::current_tid()),
            Sysno::getuid
            | Sysno::geteuid
            | Sysno::getgid
            | Sysno::getegid
            | Sysno::setuid
            | Sysno::setgid
            | Sysno::setreuid
            | Sysno::setregid
            | Sysno::setresuid
            | Sysno::setresgid
            | Sysno::setfsuid
            | Sysno::setfsgid
            | Sysno::umask => SyscallArgs::invoke(syscall, &SyscallArgs::raw(registers)),
            Sysno::getresuid | Sysno::getresgid => {
                let mut arguments = SyscallArgs::raw(registers);
                for slot in &mut arguments[..3] {
                    *slot = memory.translated_address(*slot, 4);
                }
                SyscallArgs::invoke(syscall, &arguments)
            }
            Sysno::rseq | Sysno::clone3 => Err(Errno::ENOSYS),
            _ => ProcessQuery::decode(syscall, registers)?.forward(syscall, memory),
        })
    }

    fn personality(registers: &Regs) -> Result<u64, Errno> {
        let persona = GuestReg(registers.arguments()[0]).as_u32();
        if persona == u32::MAX || persona == 0 {
            SyscallArgs::invoke(Sysno::personality, &[u64::from(u32::MAX), 0, 0, 0, 0, 0])
        } else {
            Err(Errno::EINVAL)
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn modify_ldt(registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let args = registers.arguments();
        match GuestReg(args[0]).as_i32() {
            0 | 2 => SyscallArgs::forward_translated(
                registers,
                memory,
                Sysno::modify_ldt,
                &[Arg::bytes(1, args[2])],
            ),
            1 | 0x11 => Err(Errno::EPERM),
            _ => SyscallArgs::invoke(Sysno::modify_ldt, &[args[0], 0, 0, 0, 0, 0]),
        }
    }

    /// The supervisor watches the exit of a thread with a list, so that a
    /// fatal signal also releases the guest locks.
    fn set_robust_list(
        process: &Process,
        thread: &mut ThreadState,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Result<u64, Errno> {
        let [head, length, ..] = registers.arguments();
        if length != ROBUST_HEAD_BYTES {
            return Err(Errno::EINVAL);
        }
        if head != 0 && !thread.robust_watched {
            if let Err(error) = process
                .cancellation
                .request(CancelRequest::WatchRobust(ThreadState::current_tid()))
            {
                process.terminate_with_error(&error.context("watch robust list owner"));
            }
            thread.robust_watched = true;
        }
        thread.robust_list = head;
        process.robust.register(memory, head);
        Ok(0)
    }

    /// The kernel checks the target before storing the length, then the head.
    fn get_robust_list(
        process: &Process,
        thread: &ThreadState,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Result<u64, Errno> {
        let [pid, head_pointer, length_pointer, ..] = registers.arguments();
        let pid = GuestReg(pid).as_i32();
        let head = if pid == 0 {
            thread.robust_list
        } else {
            process.cancellation.robust_head(pid)?
        };
        // The kernel treats a head in the syscall error range as an errno.
        Errno::from_ret(usize::try_from(head).map_err(|_| Errno::EOVERFLOW)?)?;
        if memory
            .write_obj(length_pointer, &ROBUST_HEAD_BYTES)
            .is_err()
            || memory.write_obj(head_pointer, &head).is_err()
        {
            return Err(Errno::EFAULT);
        }
        Ok(0)
    }

    /// Execution commands need a registration by the guest image; the rest
    /// are forwarded, so the kernel validates them and performs every barrier.
    fn membarrier(process: &Process, registers: &Regs) -> Result<u64, Errno> {
        const QUERY: u32 = membarrier_cmd::MEMBARRIER_CMD_QUERY as u32;
        const REGISTER_GLOBAL_EXPEDITED: u32 =
            membarrier_cmd::MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED as u32;
        const PRIVATE_EXPEDITED: u32 = membarrier_cmd::MEMBARRIER_CMD_PRIVATE_EXPEDITED as u32;
        const REGISTER_PRIVATE_EXPEDITED: u32 =
            membarrier_cmd::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED as u32;
        const PRIVATE_EXPEDITED_SYNC_CORE: u32 =
            membarrier_cmd::MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE as u32;
        const REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u32 =
            membarrier_cmd::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE as u32;
        const PRIVATE_EXPEDITED_RSEQ: u32 =
            membarrier_cmd::MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ as u32;
        const REGISTER_PRIVATE_EXPEDITED_RSEQ: u32 =
            membarrier_cmd::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ as u32;
        const GET_REGISTRATIONS: u32 = membarrier_cmd::MEMBARRIER_CMD_GET_REGISTRATIONS as u32;
        const FLAG_CPU: u32 = membarrier_cmd_flag::MEMBARRIER_CMD_FLAG_CPU as u32;
        let arguments = SyscallArgs::raw(registers);
        let command = GuestReg(arguments[0]).as_u32();
        let flags = GuestReg(arguments[1]).as_u32();
        let forward = || SyscallArgs::invoke(Sysno::membarrier, &arguments);
        let valid_flags = flags == 0 || (command == PRIVATE_EXPEDITED_RSEQ && flags == FLAG_CPU);
        // Each private execution command is paired with the registration
        // command one bit above it.
        let required = match command {
            PRIVATE_EXPEDITED | PRIVATE_EXPEDITED_SYNC_CORE | PRIVATE_EXPEDITED_RSEQ => {
                command << 1
            }
            _ => 0,
        };
        let registration = matches!(
            command,
            REGISTER_GLOBAL_EXPEDITED
                | REGISTER_PRIVATE_EXPEDITED
                | REGISTER_PRIVATE_EXPEDITED_SYNC_CORE
                | REGISTER_PRIVATE_EXPEDITED_RSEQ
        );
        if !valid_flags || (required == 0 && !registration && command != GET_REGISTRATIONS) {
            return forward();
        }
        let query = [u64::from(QUERY), 0, 0, 0, 0, 0];
        if !SyscallArgs::invoke(Sysno::membarrier, &query)
            .is_ok_and(|supported| supported & u64::from(command) != 0)
        {
            return forward();
        }
        let registered = process.membarrier.load(Ordering::Acquire);
        if command == GET_REGISTRATIONS {
            return Ok(u64::from(registered));
        }
        if registered & required != required {
            return Err(Errno::EPERM);
        }
        let result = forward()?;
        if registration && result == 0 {
            process.membarrier.fetch_or(command, Ordering::AcqRel);
        }
        Ok(result)
    }
}
