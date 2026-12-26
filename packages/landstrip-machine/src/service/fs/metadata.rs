// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Call, GuestFd, HostCString, SyscallArgs};
use linux_raw_sys::general::{cachestat, cachestat_range};
use syscalls::{Errno, Sysno};

struct StatAt {
    dir: GuestFd,
    path: u64,
    flags: u64,
    output: u64,
}

enum Metadata {
    Fstat {
        fd: GuestFd,
        output: u64,
    },
    Fstatfs {
        fd: GuestFd,
        output: u64,
    },
    Statfs {
        path: u64,
        output: u64,
    },
    #[cfg(target_arch = "x86_64")]
    Stat {
        path: u64,
        output: u64,
    },
    Fstatat(StatAt),
    Statx {
        args: StatAt,
        mask: u64,
    },
    Cachestat {
        fd: GuestFd,
        range: u64,
        output: u64,
        flags: u64,
    },
}

impl Metadata {
    fn decode(syscall: Sysno, [first, second, third, fourth, fifth, _]: [u64; 6]) -> Option<Self> {
        let fd = || GuestFd::from_reg(first);
        let at = || StatAt {
            dir: fd(),
            path: second,
            flags: fourth,
            output: third,
        };
        Some(match syscall {
            Sysno::fstat => Self::Fstat {
                fd: fd(),
                output: second,
            },
            Sysno::fstatfs => Self::Fstatfs {
                fd: fd(),
                output: second,
            },
            Sysno::statfs => Self::Statfs {
                path: first,
                output: second,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::stat | Sysno::lstat => Self::Stat {
                path: first,
                output: second,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::newfstatat => Self::Fstatat(at()),
            #[cfg(target_arch = "aarch64")]
            Sysno::fstatat => Self::Fstatat(at()),
            Sysno::statx => Self::Statx {
                args: StatAt {
                    dir: fd(),
                    path: second,
                    flags: third,
                    output: fifth,
                },
                mask: fourth,
            },
            Sysno::cachestat => Self::Cachestat {
                fd: fd(),
                range: second,
                output: third,
                flags: fourth,
            },
            _ => return None,
        })
    }

    fn forward(self, call: Call<'_>) -> Result<u64, Errno> {
        const STAT: u64 = size_of::<libc::stat>() as u64;
        const STATFS: u64 = size_of::<libc::statfs>() as u64;
        let translate = |address, len| call.memory.translated_address(address, len);
        let args = match self {
            Self::Fstat { fd, output } => [fd.syscall_fd(), translate(output, STAT), 0, 0, 0, 0],
            Self::Fstatfs { fd, output } => {
                [fd.syscall_fd(), translate(output, STATFS), 0, 0, 0, 0]
            }
            Self::Statfs { path, output } => return call.metadata_path(path, output, STATFS),
            #[cfg(target_arch = "x86_64")]
            Self::Stat { path, output } => return call.metadata_path(path, output, STAT),
            Self::Fstatat(args) => {
                let path = call.metadata_name(Some(args.dir), args.path)?;
                return SyscallArgs::invoke(
                    call.syscall,
                    &[
                        args.dir.syscall_dirfd(),
                        path.host_ptr(),
                        translate(args.output, STAT),
                        args.flags,
                        0,
                        0,
                    ],
                );
            }
            Self::Statx { args, mask } => {
                let path = call.metadata_name(Some(args.dir), args.path)?;
                return SyscallArgs::invoke(
                    call.syscall,
                    &[
                        args.dir.syscall_dirfd(),
                        path.host_ptr(),
                        args.flags,
                        mask,
                        translate(args.output, size_of::<libc::statx>() as u64),
                        0,
                    ],
                );
            }
            Self::Cachestat {
                fd,
                range,
                output,
                flags,
            } => [
                fd.syscall_fd(),
                translate(range, size_of::<cachestat_range>() as u64),
                translate(output, size_of::<cachestat>() as u64),
                flags,
                0,
                0,
            ],
        };
        SyscallArgs::invoke(call.syscall, &args)
    }
}

impl Call<'_> {
    pub(in crate::service) fn metadata_syscall(self) -> Option<Result<u64, Errno>> {
        let call = Metadata::decode(self.syscall, self.registers.arguments())?;
        Some(call.forward(self))
    }

    fn metadata_path(self, address: u64, output: u64, len: u64) -> Result<u64, Errno> {
        let path = self.metadata_name(None, address)?;
        let output = self.memory.translated_address(output, len);
        SyscallArgs::invoke(self.syscall, &[path.host_ptr(), output, 0, 0, 0, 0])
    }

    fn metadata_name(self, dir: Option<GuestFd>, address: u64) -> Result<HostCString, Errno> {
        let path = HostCString::read(self.memory, address)?;
        if let Some(raw) = path.as_bytes()
            && self
                .policy
                .is_broker_proc_fd(dir.map(GuestFd::policy_dirfd), raw)
        {
            return Err(Errno::ENOENT);
        }
        Ok(path)
    }
}
