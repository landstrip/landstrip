// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Raw Linux socket-address decoding.

use socket2::{SockAddr, SockAddrStorage};
use std::ffi::OsStr;
use std::mem;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use syscalls::Errno;

/// Mask selecting the socket type bits in `socket` and `socketpair` arguments.
pub const SOCK_TYPE_MASK: i32 = 0xf;

/// Returns the address family of a raw Linux socket address.
///
/// # Errors
///
/// Returns `EINVAL` when `addr` is shorter than the family field.
pub fn family(addr: &[u8]) -> Result<i32, Errno> {
    let (family, _) = addr.split_first_chunk().ok_or(Errno::EINVAL)?;
    Ok(i32::from(libc::sa_family_t::from_ne_bytes(*family)))
}

/// Decodes an IPv4 or IPv6 socket address into a [`SocketAddr`].
///
/// # Errors
///
/// Returns `EINVAL` for a malformed address or `EAFNOSUPPORT` for any other
/// address family.
pub fn ip_endpoint(addr: &[u8]) -> Result<SocketAddr, Errno> {
    let len = match family(addr)? {
        libc::AF_INET => mem::size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => mem::size_of::<libc::sockaddr_in6>(),
        _ => return Err(Errno::EAFNOSUPPORT),
    };
    let bytes = addr.get(..len).ok_or(Errno::EINVAL)?;
    let len = libc::socklen_t::try_from(len).map_err(|_| Errno::EINVAL)?;
    let mut storage = SockAddrStorage::zeroed();
    // SAFETY: the family selects the layout, and bytes contains exactly that
    // layout's length, which fits in the aligned sockaddr storage.
    let addr = unsafe {
        let storage_ptr = std::ptr::from_mut(storage.view_as::<libc::sockaddr_storage>());
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), storage_ptr.cast::<u8>(), bytes.len());
        SockAddr::new(storage, len)
    };
    addr.as_socket().ok_or(Errno::EINVAL)
}

/// The payload of a Linux Unix socket address, after the family field.
pub enum UnixTarget<'a> {
    /// A filesystem path.
    Path(&'a Path),
    /// A Linux abstract socket name.
    Abstract(&'a [u8]),
    /// An address with no payload.
    Unnamed,
}

impl<'a> From<&'a [u8]> for UnixTarget<'a> {
    fn from(addr: &'a [u8]) -> Self {
        let Some(path) = addr.get(mem::offset_of!(libc::sockaddr_un, sun_path)..) else {
            return Self::Unnamed;
        };
        // Unlike socket2's pathname accessor, Linux's syscall input stops at
        // the first NUL and can omit the terminator. Abstract names are bytes.
        match path.split_first() {
            None => Self::Unnamed,
            Some((&0, name)) => Self::Abstract(name),
            Some(_) => {
                let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
                Self::Path(Path::new(OsStr::from_bytes(&path[..end])))
            }
        }
    }
}
