// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{GuestFd, GuestMemory, GuestReg, Regs, SyscallArgs, TIMESPEC_BYTES, WORD_SIZE};
use crate::ErrnoExt;
use crate::abi::Sigevent;
use crate::fds::BrokerFd;
use crate::memory::HostCString;
use nix::sys::stat::fstat;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use syscalls::{Errno, Sysno};

// Linux UAPI `struct semid64_ds`; x86-64 has two extra padding words.
#[cfg(target_arch = "x86_64")]
const SEMID64_BYTES: usize = 104;
#[cfg(target_arch = "aarch64")]
const SEMID64_BYTES: usize = 88;
const NOTIFY_COOKIE_LEN: usize = 32;

#[derive(Clone, Copy)]
pub(crate) struct MqueueNamespace(Result<libc::dev_t, Errno>);

impl MqueueNamespace {
    pub(crate) fn probe() -> Self {
        const NAME: &std::ffi::CStr = c"/landstrip-broker-mqueue";
        let mut attr: libc::mq_attr = unsafe { std::mem::zeroed() };
        attr.mq_maxmsg = 1;
        attr.mq_msgsize = 1;
        let raw = unsafe {
            libc::mq_open(
                NAME.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDONLY | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
                &raw const attr,
            )
        };
        if raw < 0 {
            return Self(Err(Errno::last_os(Errno::EIO)));
        }
        let queue = unsafe { OwnedFd::from_raw_fd(raw) };
        if unsafe { libc::mq_unlink(NAME.as_ptr()) } < 0 {
            return Self(Err(Errno::last_os(Errno::EIO)));
        }
        Self(
            fstat(&queue)
                .map(|stat| stat.st_dev)
                .map_err(|errno| Errno::new(errno as i32)),
        )
    }

    pub(super) const fn save(self) -> Result<libc::dev_t, Errno> {
        self.0
    }

    pub(super) const fn from_saved(device: Result<libc::dev_t, Errno>) -> Self {
        Self(device)
    }

    fn device(self) -> Result<libc::dev_t, Errno> {
        self.0
    }

    fn pin(self, fd: GuestFd) -> Result<BrokerFd, Errno> {
        let raw = fd.valid().ok_or(Errno::EBADF)?;
        let device = self.device()?;
        let queue =
            GuestFd::duplicate_above(raw).map_err(|error| Errno::from_io(&error, Errno::EIO))?;
        let stat = fstat(&queue).map_err(|errno| Errno::new(errno as i32))?;
        if stat.st_dev != device {
            return Err(Errno::EBADF);
        }
        Ok(queue)
    }
}

#[derive(Clone, Copy)]
struct MessageBuffer {
    id: u64,
    buffer: u64,
    size: u64,
}

impl MessageBuffer {
    fn translated(self, memory: &GuestMemory) -> u64 {
        memory.translated_address(self.buffer, self.size.saturating_add(WORD_SIZE))
    }
}

struct SemOps {
    id: u64,
    operations: u64,
    count: u32,
}

impl SemOps {
    fn forward(self, syscall: Sysno, timeout: u64, memory: &GuestMemory) -> Result<u64, Errno> {
        let count = u64::from(self.count);
        let operations =
            memory.translated_address(self.operations, count * size_of::<libc::sembuf>() as u64);
        let timeout = memory.translated_address(timeout, TIMESPEC_BYTES);
        SyscallArgs::invoke(syscall, &[self.id, operations, count, timeout, 0, 0])
    }
}

#[derive(Clone, Copy)]
struct MessageQueueBuffer {
    data: u64,
    size: u64,
    timeout: u64,
}

#[derive(Clone, Copy)]
enum MessageQueueCall {
    Attributes {
        new: u64,
        old: u64,
    },
    Send {
        buffer: MessageQueueBuffer,
        priority: u64,
    },
    Receive {
        buffer: MessageQueueBuffer,
        priority_out: u64,
    },
}

const MQ_ATTR_BYTES: u64 = size_of::<libc::mq_attr>() as u64;

impl MqueueNamespace {
    pub(super) fn dispatch(
        self,
        registers: &Regs,
        memory: &GuestMemory,
        syscall: Sysno,
    ) -> Option<Result<u64, Errno>> {
        let args = registers.arguments();
        let [first, second, third, fourth, fifth, _] = args;
        let message = || MessageBuffer {
            id: first,
            buffer: second,
            size: third,
        };
        let operations = || SemOps {
            id: first,
            operations: second,
            count: GuestReg(third).as_u32(),
        };
        let queue = || GuestFd::from_reg(first);
        let buffer = || MessageQueueBuffer {
            data: second,
            size: third,
            timeout: fifth,
        };
        Some(match syscall {
            Sysno::msgget | Sysno::semget | Sysno::shmget => SyscallArgs::invoke(syscall, &args),
            Sysno::msgctl => SyscallArgs(args).msgctl(memory),
            Sysno::semctl => SyscallArgs(args).semctl(memory),
            Sysno::shmctl => SyscallArgs(args).shmctl(memory),
            Sysno::msgsnd => {
                let msg = message();
                SyscallArgs::invoke(
                    syscall,
                    &[msg.id, msg.translated(memory), msg.size, fourth, 0, 0],
                )
            }
            Sysno::msgrcv => {
                let msg = message();
                SyscallArgs::invoke(
                    syscall,
                    &[msg.id, msg.translated(memory), msg.size, fourth, fifth, 0],
                )
            }
            Sysno::semop => operations().forward(syscall, 0, memory),
            Sysno::semtimedop => operations().forward(syscall, fourth, memory),
            Sysno::mq_open => HostCString::read(memory, first).and_then(|name| {
                let attr = memory.translated_address(fourth, MQ_ATTR_BYTES);
                GuestFd::guard_created(SyscallArgs::invoke(
                    syscall,
                    &[name.host_ptr(), second, third, attr, 0, 0],
                ))
            }),
            Sysno::mq_unlink => HostCString::read(memory, first)
                .and_then(|name| SyscallArgs::invoke(syscall, &[name.host_ptr(), 0, 0, 0, 0, 0])),
            Sysno::mq_notify => SyscallArgs(args).mq_notify(self, memory),
            Sysno::mq_getsetattr => MessageQueueCall::Attributes {
                new: second,
                old: third,
            }
            .forward(self, queue(), memory),
            Sysno::mq_timedsend => MessageQueueCall::Send {
                buffer: buffer(),
                priority: fourth,
            }
            .forward(self, queue(), memory),
            Sysno::mq_timedreceive => MessageQueueCall::Receive {
                buffer: buffer(),
                priority_out: fourth,
            }
            .forward(self, queue(), memory),
            _ => return None,
        })
    }
}

impl SyscallArgs {
    fn msgctl(self, memory: &GuestMemory) -> Result<u64, Errno> {
        const MSG_STAT_ANY: libc::c_int = 13;
        let size = match GuestReg(self.0[1]).as_i32() {
            libc::IPC_RMID => return self.forward_raw(Sysno::msgctl),
            libc::IPC_SET | libc::IPC_STAT | libc::MSG_STAT | MSG_STAT_ANY => {
                size_of::<libc::msqid_ds>()
            }
            libc::IPC_INFO | libc::MSG_INFO => size_of::<libc::msginfo>(),
            _ => return Err(Errno::EINVAL),
        };
        let [id, command, buffer, _, _, _] = self.0;
        let buffer = memory.translated_address(buffer, size as u64);
        Self::invoke(Sysno::msgctl, &[id, command, buffer, 0, 0, 0])
    }

    fn semctl(self, memory: &GuestMemory) -> Result<u64, Errno> {
        let size = match GuestReg(self.0[2]).as_i32() {
            libc::IPC_RMID
            | libc::GETPID
            | libc::GETVAL
            | libc::GETNCNT
            | libc::GETZCNT
            | libc::SETVAL => return self.forward_raw(Sysno::semctl),
            libc::IPC_SET | libc::IPC_STAT | libc::SEM_STAT | libc::SEM_STAT_ANY => SEMID64_BYTES,
            libc::IPC_INFO | libc::SEM_INFO => size_of::<[libc::c_int; 10]>(),
            libc::GETALL | libc::SETALL => return Err(Errno::EOPNOTSUPP),
            _ => return Err(Errno::EINVAL),
        };
        let [id, number, command, buffer, _, _] = self.0;
        let buffer = memory.translated_address(buffer, size as u64);
        Self::invoke(Sysno::semctl, &[id, number, command, buffer, 0, 0])
    }

    fn shmctl(self, memory: &GuestMemory) -> Result<u64, Errno> {
        const IPC_64: libc::c_int = 0x0100;
        const SHM_LOCK: libc::c_int = 11;
        const SHM_UNLOCK: libc::c_int = 12;
        const SHM_STAT: libc::c_int = 13;
        const SHM_INFO: libc::c_int = 14;
        const SHM_STAT_ANY: libc::c_int = 15;
        let size = match GuestReg(self.0[1]).as_i32() & !IPC_64 {
            libc::IPC_RMID | SHM_LOCK | SHM_UNLOCK => return self.forward_raw(Sysno::shmctl),
            libc::IPC_SET | libc::IPC_STAT | SHM_STAT | SHM_STAT_ANY => size_of::<libc::shmid_ds>(),
            libc::IPC_INFO => size_of::<[libc::c_ulong; 9]>(),
            SHM_INFO => size_of::<[libc::c_ulong; 6]>(),
            _ => return Err(Errno::EINVAL),
        };
        let [id, command, buffer, _, _, _] = self.0;
        let buffer = memory.translated_address(buffer, size as u64);
        Self::invoke(Sysno::shmctl, &[id, command, buffer, 0, 0, 0])
    }

    fn mq_notify(mut self, mqueue: MqueueNamespace, memory: &GuestMemory) -> Result<u64, Errno> {
        let mut cookie = [0_u8; NOTIFY_COOKIE_LEN];
        let mut event = if self.0[1] == 0 {
            None
        } else {
            let mut event = memory
                .read_obj::<Sigevent>(self.0[1])
                .map_err(|_| Errno::EFAULT)?;
            // With SIGEV_THREAD, the notification socket is in sigev_signo
            // and sigev_value points to the cookie.
            if event.notify == libc::SIGEV_THREAD {
                if GuestFd::from_raw(event.signo).is_broker() {
                    return Err(Errno::EBADF);
                }
                if memory.read_into(event.value, &mut cookie).is_err() {
                    return Err(Errno::EFAULT);
                }
                event.value = cookie.as_ptr().expose_provenance() as u64;
            }
            Some(event)
        };
        // Check mqueue device without duplicating: closing a duplicate handle
        // flushes the process's notification registration in the kernel.
        let raw = GuestFd::from_reg(self.0[0]).valid().ok_or(Errno::EBADF)?;
        let device = mqueue.device()?;
        if unsafe { libc::fcntl(raw, libc::F_GETFD) } < 0 {
            return Err(Errno::EBADF);
        }
        // SAFETY: `raw` was just verified open and is only inspected with `fstat`.
        let borrowed = unsafe { BorrowedFd::borrow_raw(raw) };
        let stat = fstat(borrowed).map_err(|_| Errno::EBADF)?;
        if stat.st_dev != device {
            return Err(Errno::EBADF);
        }
        self.0[0] = u64::from(raw.cast_unsigned());
        self.0[1] = event
            .as_mut()
            .map_or(0, |event| (&raw mut *event).expose_provenance() as u64);
        self.forward_raw(Sysno::mq_notify)
    }
}

impl MessageQueueCall {
    fn forward(
        self,
        mqueue: MqueueNamespace,
        fd: GuestFd,
        memory: &GuestMemory,
    ) -> Result<u64, Errno> {
        let queue = match mqueue.pin(fd) {
            Ok(queue) => Some(queue),
            Err(Errno::EBADF) => None,
            Err(errno) => return Err(errno),
        };
        // Let Linux order pointer and descriptor validation on an invalid fd.
        let fd = queue
            .as_ref()
            .map_or(u64::MAX, |fd| u64::from(fd.as_raw_fd().cast_unsigned()));
        let (syscall, args) = match self {
            Self::Attributes { new, old } => (
                Sysno::mq_getsetattr,
                [
                    fd,
                    memory.translated_address(new, MQ_ATTR_BYTES),
                    memory.translated_address(old, MQ_ATTR_BYTES),
                    0,
                    0,
                    0,
                ],
            ),
            Self::Send { buffer, priority } => (
                Sysno::mq_timedsend,
                [
                    fd,
                    memory.translated_address(buffer.data, buffer.size),
                    buffer.size,
                    priority,
                    memory.translated_address(buffer.timeout, TIMESPEC_BYTES),
                    0,
                ],
            ),
            Self::Receive {
                buffer,
                priority_out,
            } => (
                Sysno::mq_timedreceive,
                [
                    fd,
                    memory.translated_address(buffer.data, buffer.size),
                    buffer.size,
                    memory.translated_address(priority_out, size_of::<libc::c_uint>() as u64),
                    memory.translated_address(buffer.timeout, TIMESPEC_BYTES),
                    0,
                ],
            ),
        };
        let result = SyscallArgs::invoke(syscall, &args);
        drop(queue);
        result
    }
}
