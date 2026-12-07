// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Guest views of the Linux UAPI structures the broker reads or rewrites.
//!
//! The guest runs the host architecture, so these mirror the kernel's 64-bit
//! layouts in native byte order. Padding is spelled out as fields because
//! zerocopy requires every byte to belong to one. Pointers are `u64` guest
//! addresses, or host addresses once the broker has translated them.

use std::mem::{offset_of, size_of};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

macro_rules! assert_layout {
    ($ours:ty, $theirs:ty $(, $field:ident = $their_field:ident)*) => {
        const _: () = {
            assert!(size_of::<$ours>() == size_of::<$theirs>());
            $(assert!(offset_of!($ours, $field) == offset_of!($theirs, $their_field));)*
        };
    };
}

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Iovec {
    pub(crate) base: u64,
    pub(crate) len: u64,
}
assert_layout!(Iovec, libc::iovec, base = iov_base, len = iov_len);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Timespec {
    pub(crate) sec: i64,
    pub(crate) nsec: i64,
}
assert_layout!(Timespec, libc::timespec, sec = tv_sec, nsec = tv_nsec);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Rlimit {
    pub(crate) cur: u64,
    pub(crate) max: u64,
}
assert_layout!(Rlimit, libc::rlimit64, cur = rlim_cur, max = rlim_max);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct StackT {
    pub(crate) sp: u64,
    pub(crate) flags: i32,
    _pad: u32,
    pub(crate) size: u64,
}
assert_layout!(
    StackT,
    libc::stack_t,
    sp = ss_sp,
    flags = ss_flags,
    size = ss_size
);

impl StackT {
    pub(crate) const fn new(sp: u64, flags: i32, size: u64) -> Self {
        Self {
            sp,
            flags,
            _pad: 0,
            size,
        }
    }
}

/// The kernel's `struct sigaction`, which differs from libc's.
#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct SigAction {
    pub(crate) handler: u64,
    pub(crate) flags: u64,
    pub(crate) restorer: u64,
    pub(crate) mask: u64,
}

/// `siginfo_t` with the `si_pid`/`si_uid` union member.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct SigInfo {
    pub(crate) signo: i32,
    pub(crate) errno: i32,
    pub(crate) code: i32,
    _pad: i32,
    pub(crate) pid: i32,
    pub(crate) uid: u32,
    _rest: [u64; 13],
}
assert_layout!(SigInfo, libc::siginfo_t, signo = si_signo, code = si_code);

/// `siginfo_t` with the `si_addr` union member.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct SigFault {
    pub(crate) signo: i32,
    pub(crate) errno: i32,
    pub(crate) code: i32,
    _pad: i32,
    pub(crate) addr: u64,
    _rest: [u64; 13],
}
assert_layout!(SigFault, libc::siginfo_t, signo = si_signo, code = si_code);

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Sigevent {
    pub(crate) value: u64,
    pub(crate) signo: i32,
    pub(crate) notify: i32,
    _union: [u32; 12],
}
assert_layout!(
    Sigevent,
    libc::sigevent,
    signo = sigev_signo,
    notify = sigev_notify
);

/// The sixth `pselect6` argument: a sigset pointer and its size.
#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct SigsetArg {
    pub(crate) set: u64,
    pub(crate) len: u64,
}

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct FOwnerEx {
    pub(crate) kind: i32,
    pub(crate) pid: i32,
}
assert_layout!(FOwnerEx, linux_raw_sys::general::f_owner_ex, pid = pid);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct CapUserHeader {
    pub(crate) version: u32,
    pub(crate) pid: i32,
}

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct FutexWaitv {
    pub(crate) val: u64,
    pub(crate) uaddr: u64,
    pub(crate) flags: u32,
    pub(crate) reserved: u32,
}
assert_layout!(
    FutexWaitv,
    linux_raw_sys::general::futex_waitv,
    uaddr = uaddr,
    flags = flags
);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct PollFd {
    pub(crate) fd: i32,
    pub(crate) events: i16,
    pub(crate) revents: i16,
}
assert_layout!(PollFd, libc::pollfd, fd = fd, revents = revents);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Cmsghdr {
    pub(crate) len: u64,
    pub(crate) level: i32,
    pub(crate) kind: i32,
}
assert_layout!(
    Cmsghdr,
    libc::cmsghdr,
    len = cmsg_len,
    level = cmsg_level,
    kind = cmsg_type
);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Msghdr {
    pub(crate) name: u64,
    pub(crate) namelen: u32,
    _pad0: u32,
    pub(crate) iov: u64,
    pub(crate) iovlen: u64,
    pub(crate) control: u64,
    pub(crate) controllen: u64,
    pub(crate) flags: i32,
    _pad1: u32,
}
assert_layout!(
    Msghdr,
    libc::msghdr,
    namelen = msg_namelen,
    iov = msg_iov,
    controllen = msg_controllen,
    flags = msg_flags
);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct Mmsghdr {
    pub(crate) hdr: Msghdr,
    pub(crate) len: u32,
    _pad: u32,
}
assert_layout!(Mmsghdr, libc::mmsghdr, len = msg_len);

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub(crate) struct FileCloneRange {
    pub(crate) src_fd: i64,
    pub(crate) src_offset: u64,
    pub(crate) src_length: u64,
    pub(crate) dest_offset: u64,
}
assert_layout!(
    FileCloneRange,
    linux_raw_sys::general::file_clone_range,
    src_offset = src_offset,
    dest_offset = dest_offset
);
