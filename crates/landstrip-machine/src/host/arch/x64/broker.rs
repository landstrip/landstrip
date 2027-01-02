// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::host::linux::memory::{GuestMemory, HostCString};
use crate::host::linux::service::{Arg, GuestReg, SyscallArgs};
use crate::host::linux::vm::Regs;
use syscalls::{Errno, Sysno};

impl SyscallArgs {
    pub(super) fn ustat(self, memory: &GuestMemory) -> Result<u64, Errno> {
        let [device, output, ..] = self.0;
        let output = memory.translated_address(output, 32);
        Self::invoke(Sysno::ustat, &[device, output, 0, 0, 0, 0])
    }

    pub(super) fn sysfs(self, memory: &GuestMemory) -> Result<u64, Errno> {
        let [option, first, second, ..] = self.0;
        match GuestReg(option).as_i32() {
            1 => {
                let name = HostCString::read(memory, first)?;
                Self::invoke(Sysno::sysfs, &[option, name.host_ptr(), 0, 0, 0, 0])
            }
            2 => {
                let output = memory.translated_address(second, 256);
                Self::invoke(Sysno::sysfs, &[option, first, output, 0, 0, 0])
            }
            _ => Self::invoke(Sysno::sysfs, &[option, 0, 0, 0, 0, 0]),
        }
    }
}

impl Regs {
    pub(super) fn time(&self, memory: &GuestMemory) -> Result<u64, Errno> {
        let size = size_of::<linux_raw_sys::general::__kernel_old_time_t>() as u64;
        let output = memory.translated_address(self.arguments()[0], size);
        SyscallArgs::invoke(Sysno::time, &[output, 0, 0, 0, 0, 0])
    }

    pub(super) fn modify_ldt(&self, memory: &GuestMemory) -> Result<u64, Errno> {
        let args = self.arguments();
        match GuestReg(args[0]).as_i32() {
            0 | 2 => SyscallArgs::forward_translated(
                self,
                memory,
                Sysno::modify_ldt,
                &[Arg::bytes(1, args[2])],
            ),
            1 | 0x11 => Err(Errno::EPERM),
            _ => SyscallArgs::invoke(Sysno::modify_ldt, &[args[0], 0, 0, 0, 0, 0]),
        }
    }
}

macro_rules! syscall_entries {
    (plain($raw:ident, $mem:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr, $raw($mem) => [ustat, sysfs];
            Sysno::eventfd | Sysno::epoll_create | Sysno::inotify_init => {
                GuestFd::guard_created($raw.forward($nr))
            }
            Sysno::getpgrp | Sysno::pause => $raw.forward($nr),
            $($shared)*
        }
    };
    (directory($raw:ident, $mem:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::getdents => Some($raw.getdents($mem, $nr)),
            $($shared)*
        }
    };
    (time_or_proc($raw:ident, $mem:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::alarm => $raw.forward($nr),
            Sysno::pipe => $raw.forward_fd_pair($mem, $nr, 0),
            Sysno::signalfd => $raw.signalfd($mem, $nr),
            $($shared)*
        }
    };
    (poll($raw:ident, $thread:ident, $mem:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::poll => Some($raw.poll_fds($thread, $mem, $nr)),
            Sysno::select => Some($raw.select_fds($thread, $mem, $nr)),
            $($shared)*
        }
    };
    (task($regs:ident, $mem:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr, $regs($mem) => [modify_ldt];
            $($shared)*
        }
    };
    (clock($regs:ident, $mem:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::time => return Some($regs.time($mem)),
            $($shared)*
        }
    };
    (descriptor($regs:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::dup2 => SyscallArgs::duplicate($regs, $nr),
            $($shared)*
        }
    };
    (epoll($output:ident, $timeout:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::epoll_wait => Self::Wait {
                output: $output(),
                timeout: EpollTimeout::Millis($timeout),
                mask: EpollMask { address: 0, size: 0 },
            },
            $($shared)*
        }
    };
    (metadata($path:ident, $output:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::stat | Sysno::lstat => Self::Path {
                path: $path,
                output: $output,
                size: size_of::<libc::stat>() as u64,
            },
            $($shared)*
        }
    };
    (open($call:ident, $args:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::open => $call.open(0, GuestReg($args[1]).as_i32(), $args[2]),
            Sysno::creat => $call.open(0, libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC, $args[1]),
            Sysno::access => $call.access_syscall(0, &$args),
            Sysno::readlink => $call.readlink_syscall(0, &$args),
            $($shared)*
        }
    };
    (extra_args() $nr:ident { $($shared:tt)* }) => {{
        const UTIME: &[Arg<'static>] = &[Arg::bytes(1, size_of::<libc::utimbuf>() as u64)];
        const UTIMES: &[Arg<'static>] = &[Arg::bytes(1, 2 * super::TIMEVAL_BYTES)];
        const FUTIMESAT: &[Arg<'static>] = &[Arg::bytes(2, 2 * super::TIMEVAL_BYTES)];
        dispatch_methods! {
            $nr;
            Sysno::symlink => SYMLINK,
            Sysno::utime => UTIME,
            Sysno::utimes => UTIMES,
            Sysno::futimesat => FUTIMESAT,
            $($shared)*
        }
    }};
    (pinned($path:ident, $args:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::chmod => unsafe { libc::chmod($path, GuestReg($args[1]).as_u32()) },
            Sysno::chown => unsafe {
                libc::chown($path, GuestReg($args[1]).as_u32(), GuestReg($args[2]).as_u32())
            },
            Sysno::utime => unsafe { libc::utime($path, $args[1] as *const libc::utimbuf) },
            Sysno::utimes => unsafe { libc::utimes($path, $args[1] as *const libc::timeval) },
            Sysno::futimesat => unsafe { libc::utimes($path, $args[2] as *const libc::timeval) },
            $($shared)*
        }
    };
    (control($process:ident, $vcpu:ident, $regs:ident) $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            _ if (u64::from(linux_raw_sys::general::__X32_SYSCALL_BIT)..=i32::MAX as u64)
                .contains(&$regs.number()) => {
                bail!("payload issued the x32 system call {}", $regs.number());
            }
            Some(Sysno::arch_prctl) => {
                $regs.set_syscall_result($process.machine.arch_prctl($vcpu.get_mut(), $regs)?);
            }
            $($shared)*
        }
    };
    (vfork() $nr:ident { $($shared:tt)* }) => {
        dispatch_methods! {
            $nr;
            Sysno::vfork => Some(VforkSync::pair(true)?),
            $($shared)*
        }
    };
}

pub(super) use syscall_entries;
