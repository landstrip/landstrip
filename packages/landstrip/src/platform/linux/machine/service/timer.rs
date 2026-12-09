// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::ErrnoExt;
use super::super::abi::Sigevent;
use super::{
    GuestFd, GuestMemory, GuestReg, ITIMERSPEC_BYTES, Regs, SyscallArgs, TIMESPEC_BYTES,
    TIMEVAL_BYTES,
};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::sync::Mutex;
use syscalls::{Errno, Sysno};

#[derive(Default)]
pub(super) struct Timers(Mutex<HashSet<i32>>);

const INTERVAL_BYTES: u64 = size_of::<libc::itimerval>() as u64;

enum ClockCall {
    ReadTime {
        clock: u64,
        output: u64,
    },
    ReadResolution {
        clock: u64,
        output: u64,
    },
    ReadInterval {
        timer: u64,
        output: u64,
    },
    SetInterval {
        timer: u64,
        new: u64,
        old: u64,
    },
    Sleep {
        request: u64,
        remaining: u64,
    },
    ClockSleep {
        clock: u64,
        flags: u64,
        request: u64,
        remaining: u64,
    },
    ReadTimeOfDay {
        time: u64,
        zone: u64,
    },
    #[cfg(target_arch = "x86_64")]
    ReadSeconds {
        output: u64,
    },
}

impl ClockCall {
    fn decode(syscall: Sysno, registers: &Regs) -> Option<Self> {
        let [first, second, third, fourth, ..] = registers.arguments();
        Some(match syscall {
            Sysno::clock_gettime => Self::ReadTime {
                clock: first,
                output: second,
            },
            Sysno::clock_getres => Self::ReadResolution {
                clock: first,
                output: second,
            },
            Sysno::getitimer => Self::ReadInterval {
                timer: first,
                output: second,
            },
            Sysno::setitimer => Self::SetInterval {
                timer: first,
                new: second,
                old: third,
            },
            Sysno::nanosleep => Self::Sleep {
                request: first,
                remaining: second,
            },
            Sysno::clock_nanosleep => Self::ClockSleep {
                clock: first,
                flags: second,
                request: third,
                remaining: fourth,
            },
            Sysno::gettimeofday => Self::ReadTimeOfDay {
                time: first,
                zone: second,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::time => Self::ReadSeconds { output: first },
            _ => return None,
        })
    }

    fn forward(self, memory: &GuestMemory) -> Result<u64, Errno> {
        let timespec = |address| memory.translated_address(address, TIMESPEC_BYTES);
        let interval = |address| memory.translated_address(address, INTERVAL_BYTES);
        let (syscall, args) = match self {
            Self::ReadTime { clock, output } => {
                (Sysno::clock_gettime, [clock, timespec(output), 0, 0, 0, 0])
            }
            Self::ReadResolution { clock, output } => {
                (Sysno::clock_getres, [clock, timespec(output), 0, 0, 0, 0])
            }
            Self::ReadInterval { timer, output } => {
                (Sysno::getitimer, [timer, interval(output), 0, 0, 0, 0])
            }
            Self::SetInterval { timer, new, old } => (
                Sysno::setitimer,
                [timer, interval(new), interval(old), 0, 0, 0],
            ),
            Self::Sleep { request, remaining } => (
                Sysno::nanosleep,
                [timespec(request), timespec(remaining), 0, 0, 0, 0],
            ),
            Self::ClockSleep {
                clock,
                flags,
                request,
                remaining,
            } => (
                Sysno::clock_nanosleep,
                [clock, flags, timespec(request), timespec(remaining), 0, 0],
            ),
            Self::ReadTimeOfDay { time, zone } => (
                Sysno::gettimeofday,
                [
                    memory.translated_address(time, TIMEVAL_BYTES),
                    memory.translated_address(zone, size_of::<libc::timezone>() as u64),
                    0,
                    0,
                    0,
                    0,
                ],
            ),
            #[cfg(target_arch = "x86_64")]
            Self::ReadSeconds { output } => (
                Sysno::time,
                [
                    memory.translated_address(output, size_of::<libc::time_t>() as u64),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            ),
        };
        SyscallArgs::invoke(syscall, &args)
    }
}

#[derive(Clone, Copy)]
struct CreateTimer {
    clock: u64,
    event: u64,
    output: u64,
}

enum TimerCall {
    GetTime {
        id: i32,
        output: u64,
    },
    SetTime {
        id: i32,
        flags: u64,
        new: u64,
        old: u64,
    },
    GetOverrun {
        id: i32,
    },
    Delete {
        id: i32,
    },
}

impl TimerCall {
    fn decode(syscall: Sysno, registers: &Regs) -> Option<Self> {
        let [id, arg1, arg2, arg3, _, _] = registers.arguments();
        let id = GuestReg(id).as_i32();
        Some(match syscall {
            Sysno::timer_gettime => Self::GetTime { id, output: arg1 },
            Sysno::timer_settime => Self::SetTime {
                id,
                flags: arg1,
                new: arg2,
                old: arg3,
            },
            Sysno::timer_getoverrun => Self::GetOverrun { id },
            Sysno::timer_delete => Self::Delete { id },
            _ => return None,
        })
    }

    const fn id(&self) -> i32 {
        match *self {
            Self::GetTime { id, .. }
            | Self::SetTime { id, .. }
            | Self::GetOverrun { id }
            | Self::Delete { id } => id,
        }
    }

    fn forward(&self, memory: &GuestMemory) -> Result<u64, Errno> {
        let id = u64::from(self.id().cast_unsigned());
        let translate = |address| memory.translated_address(address, ITIMERSPEC_BYTES);
        let (syscall, args) = match *self {
            Self::GetTime { output, .. } => {
                (Sysno::timer_gettime, [id, translate(output), 0, 0, 0, 0])
            }
            Self::SetTime {
                flags, new, old, ..
            } => (
                Sysno::timer_settime,
                [id, flags, translate(new), translate(old), 0, 0],
            ),
            Self::GetOverrun { .. } => (Sysno::timer_getoverrun, [id, 0, 0, 0, 0, 0]),
            Self::Delete { .. } => (Sysno::timer_delete, [id, 0, 0, 0, 0, 0]),
        };
        SyscallArgs::invoke(syscall, &args)
    }
}

enum TimerFdCall {
    Get {
        fd: GuestFd,
        output: u64,
    },
    Set {
        fd: GuestFd,
        flags: u64,
        input: u64,
        previous: u64,
    },
}

impl TimerFdCall {
    fn decode(syscall: Sysno, [fd, second, input, previous, _, _]: [u64; 6]) -> Option<Self> {
        let fd = GuestFd::from_reg(fd);
        Some(match syscall {
            Sysno::timerfd_gettime => Self::Get { fd, output: second },
            Sysno::timerfd_settime => Self::Set {
                fd,
                flags: second,
                input,
                previous,
            },
            _ => return None,
        })
    }

    fn forward(self, syscall: Sysno, memory: &GuestMemory) -> Result<u64, Errno> {
        let descriptor = |fd: GuestFd| {
            fd.valid().ok_or(Errno::EBADF)?;
            Ok(fd.syscall_fd())
        };
        let time = |address| memory.translated_address(address, ITIMERSPEC_BYTES);
        let args = match self {
            Self::Get { fd, output } => [descriptor(fd)?, time(output), 0, 0, 0, 0],
            Self::Set {
                fd,
                flags,
                input,
                previous,
            } => [descriptor(fd)?, flags, time(input), time(previous), 0, 0],
        };
        SyscallArgs::invoke(syscall, &args)
    }
}
impl Timers {
    pub(super) fn dispatch(
        &self,
        syscall: Sysno,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Option<Result<u64, Errno>> {
        if let Some(call) = ClockCall::decode(syscall, registers) {
            return Some(call.forward(memory));
        }
        if let Some(call) = TimerFdCall::decode(syscall, registers.arguments()) {
            return Some(call.forward(syscall, memory));
        }
        if syscall == Sysno::timer_create {
            let [clock, event, output, _, _, _] = registers.arguments();
            return Some(self.create(
                CreateTimer {
                    clock,
                    event,
                    output,
                },
                memory,
            ));
        }
        let call = TimerCall::decode(syscall, registers)?;
        let id = call.id();
        let mut timers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !timers.contains(&id) {
            return Some(Err(Errno::EINVAL));
        }
        let result = call.forward(memory);
        if matches!(call, TimerCall::Delete { .. }) && result == Ok(0) {
            timers.remove(&id);
        }
        Some(result)
    }

    fn create(&self, call: CreateTimer, memory: &GuestMemory) -> Result<u64, Errno> {
        let CreateTimer {
            clock,
            event,
            output,
        } = call;
        if memory.address(output, 4).is_err() {
            return Err(Errno::EFAULT);
        }
        // sigev_value is opaque guest data, not a pointer the kernel dereferences.
        // SIGEV_THREAD_ID uses the same thread IDs on the guest and the host.
        let event = if event == 0 {
            None
        } else {
            let Ok(event) = memory.read_obj::<Sigevent>(event) else {
                return Err(Errno::EFAULT);
            };
            Some(event)
        };
        let mut id = 0_i32;
        let host_event = event.as_ref().map_or(0, |event| {
            std::ptr::from_ref(event).expose_provenance() as u64
        });
        let args = [
            clock,
            host_event,
            (&raw mut id).expose_provenance() as u64,
            0,
            0,
            0,
        ];
        let mut timers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = SyscallArgs::invoke(Sysno::timer_create, &args)?;
        if result != 0 {
            return Ok(result);
        }
        // The raw syscall ABI exposes kernel IDs, not libc's timer_t pointers.
        // Keeping those IDs also preserves si_timerid and the default sigval.
        timers.insert(id);
        if memory.write(output, &id.to_ne_bytes()).is_err() {
            let removed = SyscallArgs::invoke(
                Sysno::timer_delete,
                &[id.cast_unsigned().into(), 0, 0, 0, 0, 0],
            );
            if removed == Ok(0) {
                timers.remove(&id);
            }
            return Err(Errno::EFAULT);
        }
        Ok(result)
    }

    pub(super) fn delete_on_exec(&self) -> Result<()> {
        let mut timers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(&id) = timers.iter().next() {
            // SAFETY: id names a timer created by this process; no pointers are passed.
            unsafe { syscalls::syscall!(Sysno::timer_delete, id.cast_unsigned() as usize) }
                .map_err(Errno::into_io)
                .context("delete POSIX timer on exec")?;
            timers.remove(&id);
        }
        Ok(())
    }
}
