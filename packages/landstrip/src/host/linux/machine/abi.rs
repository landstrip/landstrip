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

// Each ordinary field names its counterpart in the native ABI. Layouts with
// padding, unions or no matching native type stay explicit below.
macro_rules! guest_structs {
    ($($name:ident => $native:ty {
        $($field:ident: $ty:ty => $member:ident),+ $(,)?
    })+) => {
        $(
            #[derive(Clone, Copy, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
            #[repr(C)]
            pub(crate) struct $name {
                $(pub(crate) $field: $ty,)+
            }
            assert_layout!($name, $native, $($field = $member),+);
        )+
    };
}

guest_structs! {
    Iovec => libc::iovec {
        base: u64 => iov_base,
        len: u64 => iov_len,
    }

    Timespec => libc::timespec {
        sec: i64 => tv_sec,
        nsec: i64 => tv_nsec,
    }

    Rlimit => libc::rlimit64 {
        cur: u64 => rlim_cur,
        max: u64 => rlim_max,
    }

    FOwnerEx => linux_raw_sys::general::f_owner_ex {
        kind: i32 => type_,
        pid: i32 => pid,
    }

    CapUserHeader => linux_raw_sys::general::__user_cap_header_struct {
        version: u32 => version,
        pid: i32 => pid,
    }

    FutexWaitv => linux_raw_sys::general::futex_waitv {
        val: u64 => val,
        uaddr: u64 => uaddr,
        flags: u32 => flags,
        reserved: u32 => __reserved,
    }

    PollFd => libc::pollfd {
        fd: i32 => fd,
        events: i16 => events,
        revents: i16 => revents,
    }

    Cmsghdr => libc::cmsghdr {
        len: u64 => cmsg_len,
        level: i32 => cmsg_level,
        kind: i32 => cmsg_type,
    }

    FileCloneRange => linux_raw_sys::general::file_clone_range {
        src_fd: i64 => src_fd,
        src_offset: u64 => src_offset,
        src_length: u64 => src_length,
        dest_offset: u64 => dest_offset,
    }
}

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
