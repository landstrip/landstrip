// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Network policy mediation for the syscall broker.
//!
//! Endpoints are decoded from the guest socket address and checked against the
//! policy before the broker forwards `bind` or `connect`. Unix socket paths are
//! resolved through the filesystem policy, so a bind also needs a write grant.

use super::ErrnoExt;
use super::policy::{Denial, Policy};
use landstrip_linux::denial::QueryPermission;
use landstrip_linux::mediation::{Request, Target};
use landstrip_linux::path_resolution::SymlinkMode;
use landstrip_linux::sockaddr::{self, UnixTarget};
use landstrip_sandbox::monitor::NetworkOperation;
use landstrip_sandbox::policy::{SessionBusMode, UnixPathAccess, UnixSocketAccess};
use socket2::SockRef;
use std::ffi::{CString, OsStr, OsString};
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use syscalls::Errno;

pub(crate) struct NetworkDenial {
    pub(crate) operation: NetworkOperation,
    pub(crate) target: OsString,
    pub(crate) query: QueryPermission,
}

/// What the broker does with a socket operation.
pub(crate) enum Verdict {
    /// The policy grants the operation; `pinned` holds an `O_PATH` descriptor
    /// for Unix `connect` so the target inode cannot change across queries.
    Allow {
        pinned: Option<super::fds::BrokerFd>,
    },
    /// User D-Bus session socket filtered through `xdg-dbus-proxy`.
    SessionBus {
        upstream: super::fds::BrokerFd,
        target: OsString,
        allowed: bool,
    },
    /// The operation fails with `errno`, reported when `denial` is set.
    Refuse {
        errno: Errno,
        denial: Option<NetworkDenial>,
        pinned: Option<super::fds::BrokerFd>,
    },
    /// A Unix `bind` creates the socket's filesystem entry, so the write the
    /// rules refuse is settled before `then` applies.
    Write { denial: Denial, then: Box<Self> },
}

/// The socket a guest descriptor refers to.
#[derive(Clone, Copy)]
pub struct Info {
    domain: i32,
    ty: i32,
    proto: i32,
}

/// Sockets the policy has something to say about.
#[derive(Clone, Copy)]
pub enum Kind {
    /// An IPv4 or IPv6 TCP stream socket.
    Tcp,
    /// An IPv4 or IPv6 UDP datagram socket.
    Udp,
    /// A Unix domain socket.
    Unix,
    /// A socket family or type the policy cannot mediate.
    Unsupported,
}

impl Info {
    /// Creates socket metadata from raw domain, type, and protocol values.
    #[must_use]
    pub fn new(domain: i32, ty: i32, proto: i32) -> Self {
        Self {
            domain,
            ty: ty & sockaddr::SOCK_TYPE_MASK,
            proto,
        }
    }

    /// Refuses a socket the network policy cannot mediate with `EAFNOSUPPORT`.
    ///
    /// # Errors
    ///
    /// Returns `EAFNOSUPPORT` when the socket is unrestricted or local
    /// binding is disabled for a UDP socket, or when the socket is unsupported.
    pub fn admit(self, policy: &Policy) -> std::result::Result<(), Errno> {
        let network = &policy.rules().network_access;
        match self.kind() {
            _ if network.is_unrestricted() => Ok(()),
            Kind::Udp if !network.allows_local_binding() => Err(Errno::EAFNOSUPPORT),
            Kind::Unsupported => Err(Errno::EAFNOSUPPORT),
            Kind::Tcp | Kind::Udp | Kind::Unix => Ok(()),
        }
    }
    /// Inspects a raw socket descriptor.
    #[must_use]
    pub fn from_fd(descriptor: RawFd) -> Option<Self> {
        let borrowed = unsafe { BorrowedFd::borrow_raw(descriptor) };
        let socket = SockRef::from(&borrowed);
        Some(Self {
            domain: socket.domain().ok()?.into(),
            ty: socket.r#type().ok()?.into(),
            proto: socket.protocol().ok()?.map_or(0, i32::from),
        })
    }

    /// Classifies the socket for policy mediation.
    #[must_use]
    pub fn kind(self) -> Kind {
        let ip = matches!(self.domain, libc::AF_INET | libc::AF_INET6);
        let tcp = self.proto == libc::IPPROTO_TCP || self.proto == 0;
        let udp = self.proto == libc::IPPROTO_UDP || self.proto == 0;
        if ip && self.ty == libc::SOCK_STREAM && tcp {
            Kind::Tcp
        } else if ip && self.ty == libc::SOCK_DGRAM && udp {
            Kind::Udp
        } else if self.domain == libc::AF_UNIX {
            Kind::Unix
        } else {
            Kind::Unsupported
        }
    }
}

impl Kind {
    /// Decodes an endpoint from a raw socket address.
    ///
    /// # Errors
    ///
    /// Returns an error when the address is invalid for the socket kind or
    /// the socket kind has no IP endpoint.
    pub fn endpoint(self, address: &[u8]) -> std::result::Result<Option<SocketAddr>, Errno> {
        if matches!(self, Self::Udp) && sockaddr::family(address)? == libc::AF_UNSPEC {
            return Ok(None);
        }
        if !matches!(self, Self::Tcp | Self::Udp) {
            sockaddr::family(address)?;
            return Err(Errno::EAFNOSUPPORT);
        }
        sockaddr::ip_endpoint(address).map(Some)
    }
}

impl Verdict {
    const fn allow() -> Self {
        Self::Allow { pinned: None }
    }

    pub(crate) fn mediate_listen(policy: &Policy, descriptor: RawFd) -> Self {
        let Some(info) = Info::from_fd(descriptor) else {
            return Self::allow();
        };
        let network = &policy.rules().network_access;
        if network.is_unrestricted() {
            return Self::allow();
        }
        match info.kind() {
            Kind::Unsupported => Self::Refuse {
                errno: Errno::EAFNOSUPPORT,
                denial: None,
                pinned: None,
            },
            Kind::Udp | Kind::Unix => Self::allow(),
            Kind::Tcp => {
                let borrowed = unsafe { BorrowedFd::borrow_raw(descriptor) };
                let sock = SockRef::from(&borrowed);
                let Some(endpoint) = sock.local_addr().ok().and_then(|addr| addr.as_socket())
                else {
                    return Self::refuse(
                        Errno::EACCES,
                        NetworkOperation::Bind,
                        None,
                        QueryPermission::Final,
                    );
                };
                let bound = endpoint.port() != 0;
                let loopback = endpoint.ip().to_canonical().is_loopback();
                if bound && loopback && network.allows_local_binding() {
                    Self::allow()
                } else {
                    Self::refuse(
                        Errno::EACCES,
                        NetworkOperation::Bind,
                        Some(endpoint.to_string().into()),
                        QueryPermission::unless_final(!bound),
                    )
                }
            }
        }
    }

    pub(crate) fn record_bound_socket(policy: &Policy, descriptor: RawFd) {
        let Some(info) = Info::from_fd(descriptor) else {
            return;
        };
        if !matches!(info.kind(), Kind::Unix) {
            return;
        }
        let borrowed = unsafe { BorrowedFd::borrow_raw(descriptor) };
        let socket = SockRef::from(&borrowed);
        if let Ok(addr) = socket.local_addr()
            && let Some(name) = addr.as_abstract_namespace()
        {
            policy.record_abstract_socket(name);
        }
    }

    pub(crate) fn is_abstract_unix(descriptor: RawFd, address: &[u8]) -> bool {
        Info::from_fd(descriptor).is_some_and(|info| matches!(info.kind(), Kind::Unix))
            && matches!(UnixTarget::from(address), UnixTarget::Abstract(_))
    }

    pub(crate) fn verify_sandbox_peer(descriptor: RawFd) -> bool {
        let Some(info) = Info::from_fd(descriptor) else {
            return false;
        };
        if !matches!(info.ty, libc::SOCK_STREAM | libc::SOCK_SEQPACKET) {
            return true;
        }
        let mut cred: libc::ucred = unsafe { mem::zeroed() };
        let mut len = libc::socklen_t::try_from(mem::size_of::<libc::ucred>()).unwrap_or(0);
        let rc = unsafe {
            libc::getsockopt(
                descriptor,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        rc == 0 && cred.pid > 1
    }

    pub(crate) fn mediate(
        policy: &Policy,
        descriptor: RawFd,
        operation: NetworkOperation,
        address: &[u8],
    ) -> Self {
        let Some(info) = Info::from_fd(descriptor) else {
            return Self::Refuse {
                errno: Errno::EBADF,
                denial: None,
                pinned: None,
            };
        };
        let rules = policy.rules();
        let network = &rules.network_access;
        match info.kind() {
            Kind::Unsupported if network.is_unrestricted() => Self::allow(),
            Kind::Unsupported => Self::Refuse {
                errno: Errno::EAFNOSUPPORT,
                denial: None,
                pinned: None,
            },
            Kind::Unix => Self::unix(policy, operation, address),
            Kind::Tcp | Kind::Udp => Self::internet(policy, info.kind(), operation, address),
        }
    }

    pub(crate) fn mediate_datagram(policy: &Policy, descriptor: RawFd, address: &[u8]) -> Self {
        if address.is_empty() {
            return Self::allow();
        }
        let Some(info) = Info::from_fd(descriptor) else {
            return Self::Refuse {
                errno: Errno::EBADF,
                denial: None,
                pinned: None,
            };
        };
        match info.kind() {
            kind @ (Kind::Tcp | Kind::Udp) => {
                Self::internet(policy, kind, NetworkOperation::Connect, address)
            }
            Kind::Unix => Self::unix(policy, NetworkOperation::Connect, address),
            Kind::Unsupported if policy.rules().network_access.is_unrestricted() => Self::allow(),
            Kind::Unsupported => Self::refuse(
                Errno::EAFNOSUPPORT,
                NetworkOperation::Connect,
                None,
                QueryPermission::Final,
            ),
        }
    }

    fn internet(policy: &Policy, kind: Kind, operation: NetworkOperation, address: &[u8]) -> Self {
        let network = &policy.rules().network_access;
        if network.is_unrestricted() {
            return Self::allow();
        }
        let endpoint = match kind.endpoint(address) {
            Ok(Some(endpoint)) => endpoint,
            Ok(None) => return Self::allow(),
            Err(errno) => return Self::refuse(errno, operation, None, QueryPermission::Final),
        };
        let loopback = endpoint.ip().to_canonical().is_loopback();
        let local = network.allows_local_binding();
        let allowed = match (operation, kind) {
            (NetworkOperation::Connect, Kind::Tcp) => {
                loopback && (local || network.connect_tcp_ports().contains(&endpoint.port()))
            }
            (NetworkOperation::Bind | NetworkOperation::Connect, _) => local && loopback,
        };
        if allowed {
            Self::allow()
        } else {
            Self::refuse(
                Errno::EACCES,
                operation,
                Some(endpoint.to_string().into()),
                QueryPermission::Ask,
            )
        }
    }

    fn unix(policy: &Policy, operation: NetworkOperation, address: &[u8]) -> Self {
        let family = match sockaddr::family(address) {
            Ok(family) => family,
            Err(errno) => {
                return Self::Refuse {
                    errno,
                    denial: None,
                    pinned: None,
                };
            }
        };
        if family == libc::AF_UNSPEC && matches!(operation, NetworkOperation::Connect) {
            return Self::allow();
        }
        if family != libc::AF_UNIX {
            return Self::Refuse {
                errno: Errno::EINVAL,
                denial: None,
                pinned: None,
            };
        }
        let unrestricted = matches!(
            policy.rules().network_access.unix_socket_access(),
            UnixSocketAccess::Unrestricted
        );
        match UnixTarget::from(address) {
            UnixTarget::Path(path) => Self::unix_path(policy, operation, path),
            UnixTarget::Unnamed => {
                if unrestricted && matches!(operation, NetworkOperation::Bind) {
                    Self::allow()
                } else if matches!(operation, NetworkOperation::Connect) {
                    Self::Refuse {
                        errno: Errno::EINVAL,
                        denial: None,
                        pinned: None,
                    }
                } else {
                    Self::refuse(
                        Errno::EACCES,
                        operation,
                        Some("abstract".into()),
                        QueryPermission::Final,
                    )
                }
            }
            UnixTarget::Abstract(name) => {
                match operation {
                    NetworkOperation::Bind if unrestricted => Self::allow(),
                    NetworkOperation::Connect
                        if unrestricted && policy.owns_abstract_socket(name) =>
                    {
                        Self::allow()
                    }
                    _ => Self::refuse(
                        match operation {
                            NetworkOperation::Bind => Errno::EACCES,
                            // Clients can fall back to a pathname socket.
                            NetworkOperation::Connect => Errno::ECONNREFUSED,
                        },
                        operation,
                        Some("abstract".into()),
                        QueryPermission::Final,
                    ),
                }
            }
        }
    }

    fn unix_path(policy: &Policy, operation: NetworkOperation, path: &Path) -> Self {
        let (follow, session_bus) = match operation {
            NetworkOperation::Connect => (SymlinkMode::Follow, SessionBusMode::Proxy),
            NetworkOperation::Bind => (SymlinkMode::NoFollow, SessionBusMode::Reject),
        };
        let Some(resolved) = policy.resolved(i64::from(libc::AT_FDCWD), path, follow) else {
            return Self::refuse_unix_path(operation, path);
        };
        if Policy::is_forbidden_proc_or_internal(&resolved.label)
            || Policy::is_forbidden_proc_or_internal(&resolved.lexical)
        {
            return Self::refuse_unix_path(operation, &resolved.label);
        }
        let label = resolved.label;
        let lexical = resolved.lexical;
        let target_fd = match Self::open_path_fd(&label) {
            Ok(fd) => Some(fd),
            Err(errno) if operation == NetworkOperation::Connect => {
                return Self::Refuse {
                    errno,
                    denial: None,
                    pinned: None,
                };
            }
            Err(_) => None,
        };
        let access = policy.rules().unix_path_access(
            &label,
            target_fd.as_ref().map(AsFd::as_fd),
            session_bus,
        );
        match access {
            UnixPathAccess::Allowed | UnixPathAccess::Denied => {}
            UnixPathAccess::SessionBus {
                label: bus_label,
                allowed,
            } if operation == NetworkOperation::Connect => {
                let target = bus_label.as_os_str().to_owned();
                return match target_fd {
                    Some(upstream) => Self::SessionBus {
                        upstream,
                        target,
                        allowed,
                    },
                    None => Self::Refuse {
                        errno: Errno::EACCES,
                        denial: None,
                        pinned: None,
                    },
                };
            }
            UnixPathAccess::Supervisor | UnixPathAccess::SessionBus { .. } => {
                return Self::Refuse {
                    errno: Errno::EACCES,
                    denial: None,
                    pinned: None,
                };
            }
        }
        let write = if operation == NetworkOperation::Connect {
            None
        } else {
            let target = Target {
                label: &label,
                lexical: &lexical,
            };
            Request::UnixBind(target)
                .decide(policy.rules())
                .first()
                .map(|refusal| Denial::refused(refusal, target))
        };
        let pinned = if operation == NetworkOperation::Connect {
            target_fd
        } else {
            None
        };
        let verdict = if matches!(access, UnixPathAccess::Denied) {
            Self::Refuse {
                errno: Errno::EACCES,
                denial: Some(NetworkDenial {
                    operation,
                    target: label.as_os_str().to_owned(),
                    query: QueryPermission::Ask,
                }),
                pinned,
            }
        } else {
            Self::Allow { pinned }
        };
        match write {
            Some(denial) => Self::Write {
                denial,
                then: Box::new(verdict),
            },
            None => verdict,
        }
    }

    fn refuse_unix_path(operation: NetworkOperation, path: &Path) -> Self {
        Self::refuse(
            Errno::EACCES,
            operation,
            Some(path.as_os_str().to_owned()),
            QueryPermission::Final,
        )
    }

    fn refuse(
        errno: Errno,
        operation: NetworkOperation,
        target: Option<OsString>,
        query: QueryPermission,
    ) -> Self {
        Self::Refuse {
            errno,
            denial: target.map(|target| NetworkDenial {
                operation,
                target,
                query,
            }),
            pinned: None,
        }
    }

    fn open_path_fd(path: &Path) -> std::result::Result<super::fds::BrokerFd, Errno> {
        let cpath = CString::new(OsStr::as_bytes(path.as_os_str())).map_err(|_| Errno::EINVAL)?;
        let _fd_lock = super::fds::GuestFd::read_fd_table();
        let raw = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(Errno::last_os(Errno::ENOENT));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        super::fds::GuestFd::relocate_above(owned)
            .map_err(|error| Errno::from_io(&error, Errno::EMFILE))
    }
}
