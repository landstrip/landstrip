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

/// Transport class derived from socket domain, type, and protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketClass {
    /// IPv4 or IPv6 TCP stream socket.
    Tcp,
    /// IPv4 or IPv6 UDP datagram socket.
    Udp,
    /// Unix domain socket.
    Unix,
    /// IP socket with a transport the policy cannot mediate.
    Internet,
    /// Packet or netlink socket reserved for network checks.
    Packet,
    /// Any other socket family or type.
    Other,
}

impl SocketClass {
    /// Classifies raw socket metadata.
    #[must_use]
    pub const fn from_parts(domain: i32, ty: i32, proto: i32) -> Self {
        let ty = ty & SOCK_TYPE_MASK;
        let ip = matches!(domain, libc::AF_INET | libc::AF_INET6);
        if ip && ty == libc::SOCK_STREAM && (proto == libc::IPPROTO_TCP || proto == 0) {
            Self::Tcp
        } else if ip && ty == libc::SOCK_DGRAM && (proto == libc::IPPROTO_UDP || proto == 0) {
            Self::Udp
        } else if domain == libc::AF_UNIX {
            Self::Unix
        } else if ip {
            Self::Internet
        } else if matches!(domain, libc::AF_PACKET | libc::AF_NETLINK) {
            Self::Packet
        } else {
            Self::Other
        }
    }
}

/// Decoding operations on raw Linux socket address bytes.
pub trait SockAddrExt {
    /// Returns the address family of the raw socket address.
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` when the address is shorter than the family field.
    fn family(&self) -> Result<i32, Errno>;

    /// Decodes an IPv4 or IPv6 socket address into a [`SocketAddr`].
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` for a malformed address or `EAFNOSUPPORT` for any other
    /// address family.
    fn ip_endpoint(&self) -> Result<SocketAddr, Errno>;
}

impl SockAddrExt for [u8] {
    fn family(&self) -> Result<i32, Errno> {
        let (family, _) = self.split_first_chunk().ok_or(Errno::EINVAL)?;
        Ok(i32::from(libc::sa_family_t::from_ne_bytes(*family)))
    }

    fn ip_endpoint(&self) -> Result<SocketAddr, Errno> {
        let len = match self.family()? {
            libc::AF_INET => mem::size_of::<libc::sockaddr_in>(),
            libc::AF_INET6 => mem::size_of::<libc::sockaddr_in6>(),
            _ => return Err(Errno::EAFNOSUPPORT),
        };
        let bytes = self.get(..len).ok_or(Errno::EINVAL)?;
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
