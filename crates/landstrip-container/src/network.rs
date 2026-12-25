// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Socket address parsing and network syscall mediation.

use super::error::{BrokerError, SysResult};
use super::grant::{Grant, SessionBusGrant, SocketAddrCall, SocketGrant};
use super::notify::NotificationResult;
use super::process::{MissingTarget, TargetProcess};
use super::procfs::ProcFd;
use super::supervise::Denials;
use landstrip_linux::denial::{Denial, QueryPermission};
use landstrip_linux::mediation::{Request, Target};
use landstrip_linux::path_resolution::SymlinkMode;
use landstrip_linux::sockaddr::{self, UnixTarget};
use landstrip_sandbox::monitor::{FilesystemDenial, NetworkOperation};
use landstrip_sandbox::policy::SessionBusMode;
use landstrip_sandbox::policy::{AccessPolicy, UnixPathAccess, UnixSocketAccess};
use socket2::SockRef;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::mem;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use syscalls::Errno;

const USER_MSGHDR_BYTES: usize = 56;
/// Size in bytes of the seccomp user notification message header.
pub const USER_MMSGHDR_BYTES: usize = 64;

/// A socket descriptor being mediated for a guest process.
#[derive(Debug)]
pub struct TargetSocket {
    /// The target socket descriptor.
    pub sock: OwnedFd,
    /// The raw socket address associated with the socket.
    pub addr: Vec<u8>,
    /// The parsed socket domain, type, and protocol.
    pub info: SocketInfo,
}

/// The domain, type, and protocol reported for a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketInfo {
    /// The socket address family.
    pub domain: i32,
    /// The socket type.
    pub ty: i32,
    /// The socket protocol number.
    pub proto: i32,
}

impl TryFrom<BorrowedFd<'_>> for SocketInfo {
    type Error = BrokerError;

    fn try_from(fd: BorrowedFd<'_>) -> SysResult<Self> {
        let socket = SockRef::from(&fd);
        Ok(Self {
            domain: socket.domain()?.into(),
            ty: socket.r#type()?.into(),
            proto: socket.protocol()?.map_or(0, i32::from),
        })
    }
}

impl SocketInfo {
    /// Classifies the socket for policy mediation.
    #[must_use]
    pub fn kind(&self) -> SocketKind {
        if matches!(self.domain, libc::AF_INET | libc::AF_INET6)
            && self.ty == libc::SOCK_STREAM
            && (self.proto == libc::IPPROTO_TCP || self.proto == 0)
        {
            SocketKind::Tcp
        } else if matches!(self.domain, libc::AF_INET | libc::AF_INET6)
            && self.ty == libc::SOCK_DGRAM
            && (self.proto == libc::IPPROTO_UDP || self.proto == 0)
        {
            SocketKind::Udp
        } else if self.domain == libc::AF_UNIX {
            SocketKind::Unix
        } else if matches!(self.domain, libc::AF_INET | libc::AF_INET6)
            || matches!(self.domain, libc::AF_PACKET | libc::AF_NETLINK)
        {
            SocketKind::NotSupported
        } else {
            SocketKind::Other
        }
    }
}

/// The mediation class of a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    /// An IPv4 or IPv6 TCP stream socket.
    Tcp,
    /// An IPv4 or IPv6 UDP datagram socket.
    Udp,
    /// A Unix domain socket.
    Unix,
    /// An address family reserved for network access checks.
    NotSupported,
    /// Any other socket type that does not require network mediation.
    Other,
}

fn abstract_name(addr: &[u8]) -> Option<&[u8]> {
    match UnixTarget::from(addr) {
        UnixTarget::Abstract(name) if !name.is_empty() => Some(name),
        _ => None,
    }
}

/// Decodes an IPv4 or IPv6 endpoint from a raw socket address.
///
/// # Errors
///
/// Returns an error when the address family does not match or the address is
/// malformed.
pub fn ip_endpoint(addr: &[u8], domain: i32) -> SysResult<SocketAddr> {
    if socket_family(addr)? != domain {
        return Err(BrokerError::AddressFamilyNotSupported);
    }
    let endpoint = sockaddr::ip_endpoint(addr).map_err(|errno| match errno {
        Errno::EAFNOSUPPORT => BrokerError::AddressFamilyNotSupported,
        _ => BrokerError::InvalidAddress,
    })?;
    // Container policy reports only the IP address and port, not IPv6 metadata.
    Ok(SocketAddr::new(endpoint.ip(), endpoint.port()))
}

fn socket_family(addr: &[u8]) -> SysResult<i32> {
    sockaddr::family(addr).map_err(|_| BrokerError::InvalidAddress)
}

impl TargetSocket {
    fn ip_endpoint(&self) -> SysResult<SocketAddr> {
        ip_endpoint(&self.addr, self.info.domain)
    }

    fn family(&self) -> SysResult<i32> {
        socket_family(&self.addr)
    }

    /// Returns the target Unix socket path, if the address is pathname based.
    #[must_use]
    pub fn unix_path(&self) -> Option<PathBuf> {
        match UnixTarget::from(self.addr.as_slice()) {
            UnixTarget::Path(path) => Some(path.to_owned()),
            _ => None,
        }
    }

    /// Returns the abstract Unix socket name, if present.
    #[must_use]
    pub fn abstract_name(&self) -> Option<&[u8]> {
        abstract_name(&self.addr)
    }

    /// Rewrites a Unix socket address to a new pathname.
    ///
    /// # Errors
    ///
    /// Returns an error when the path exceeds the `sockaddr_un` size limit.
    pub fn rewrite_unix_path(&mut self, target: &Path) -> SysResult<()> {
        let sun_path = mem::size_of::<libc::sa_family_t>();
        let path = target.as_os_str().as_bytes();
        let max_path = mem::size_of::<libc::sockaddr_un>() - sun_path;
        if path.len() + 1 > max_path {
            return Err(BrokerError::NameTooLong);
        }

        let mut rewritten = vec![0_u8; sun_path + path.len() + 1];
        rewritten[..sun_path].copy_from_slice(&self.addr[..sun_path]);
        rewritten[sun_path..sun_path + path.len()].copy_from_slice(path);
        self.addr = rewritten;

        Ok(())
    }

    fn deny(
        self,
        operation: NetworkOperation,
        endpoint: SocketAddr,
        pid: u32,
        call: SocketAddrCall,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let target = endpoint.to_string();
        let process = TargetProcess::from_raw(pid).context();
        denials.deny(
            Denial::network(operation, target.into(), process),
            QueryPermission::Ask,
            Some(Grant::from(self.into_grant(call))),
        )
    }

    fn into_grant(self, call: SocketAddrCall) -> SocketGrant {
        SocketGrant::new(self.sock, self.addr, call, None, None)
    }
}

impl TryFrom<&libc::seccomp_notif> for TargetSocket {
    type Error = BrokerError;

    fn try_from(request: &libc::seccomp_notif) -> SysResult<Self> {
        let fd =
            RawFd::try_from(request.data.args[0]).map_err(|_| BrokerError::BadFileDescriptor)?;
        let target_addr =
            usize::try_from(request.data.args[1]).map_err(|_| BrokerError::BadAddress)?;
        let addr_len =
            usize::try_from(request.data.args[2]).map_err(|_| BrokerError::InvalidAddress)?;

        if addr_len > mem::size_of::<libc::sockaddr_storage>() {
            return Err(BrokerError::InvalidAddress);
        }

        let target = TargetProcess::from_raw(request.pid);
        let addr = target.read_sockaddr(target_addr, addr_len)?;
        let sock = target.duplicate_fd(fd)?;
        let info = SocketInfo::try_from(sock.as_fd())?;

        Ok(Self { sock, addr, info })
    }
}

#[derive(Clone, Copy)]
enum UnixSocketOp<'a> {
    Connect {
        proxy_available: bool,
        abstract_sockets: &'a HashSet<Vec<u8>>,
    },
    Bind,
}

impl UnixSocketOp<'_> {
    fn operation(self) -> NetworkOperation {
        match self {
            Self::Connect { .. } => NetworkOperation::Connect,
            Self::Bind => NetworkOperation::Bind,
        }
    }

    fn call(self) -> SocketAddrCall {
        match self {
            Self::Connect { .. } => libc::connect,
            Self::Bind => libc::bind,
        }
    }

    fn handle_non_pathname(
        self,
        policy: &AccessPolicy,
        process: &TargetProcess,
        socket: TargetSocket,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        if socket.addr.len() == mem::size_of::<libc::sa_family_t>() {
            return match self {
                Self::Connect { .. } => Err(BrokerError::InvalidAddress),
                Self::Bind => Ok(NotificationResult::grant(socket.into_grant(libc::bind))),
            };
        }
        if matches!(
            policy.network_access.unix_socket_access(),
            UnixSocketAccess::Unrestricted
        ) {
            return match self {
                Self::Connect {
                    abstract_sockets, ..
                } => {
                    let Some(name) = socket.abstract_name() else {
                        return Err(BrokerError::InvalidAddress);
                    };
                    if !abstract_sockets.contains(name) {
                        return Err(BrokerError::syscall(Errno::ECONNREFUSED));
                    }
                    Ok(NotificationResult::Continue)
                }
                Self::Bind => {
                    let abstract_name = socket.abstract_name().map(<[u8]>::to_vec);
                    Ok(NotificationResult::grant(SocketGrant::new(
                        socket.sock,
                        socket.addr,
                        libc::bind,
                        None,
                        abstract_name,
                    )))
                }
            };
        }
        denials.record(Denial::network(
            self.operation(),
            "abstract".into(),
            process.context(),
        ));
        match self {
            // Make the hidden endpoint look absent so clients can try a pathname socket.
            Self::Connect { .. } => Err(BrokerError::syscall(Errno::ECONNREFUSED)),
            Self::Bind => Err(BrokerError::PolicyDenied),
        }
    }

    fn handle(
        self,
        policy: &AccessPolicy,
        pid: u32,
        mut socket: TargetSocket,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        if socket.family()? != libc::AF_UNIX {
            return Err(BrokerError::InvalidAddress);
        }
        let process = TargetProcess::from_raw(pid);
        let operation = self.operation();
        let Some(path) = socket.unix_path() else {
            return self.handle_non_pathname(policy, &process, socket, denials);
        };
        let filesystem = process.filesystem()?;
        let (follow, missing, session_bus) = match self {
            Self::Connect { .. } => (
                SymlinkMode::Follow,
                MissingTarget::Disallow,
                SessionBusMode::Proxy,
            ),
            Self::Bind => (
                SymlinkMode::NoFollow,
                MissingTarget::File,
                SessionBusMode::Reject,
            ),
        };
        let target = filesystem.resolve(libc::AT_FDCWD, &path, follow, missing, 0)?;
        let anchor = target.anchor.ok_or(BrokerError::SystemCall {
            errno: Errno::ENOENT,
        })?;
        let access = policy.unix_path_access(
            &target.label,
            anchor.target.as_ref().map(AsFd::as_fd),
            session_bus,
        );
        match access {
            UnixPathAccess::Supervisor => {
                tracing::debug!(
                    ?operation, path = %target.label.display(),
                    "service manager socket denied"
                );
                return Err(BrokerError::PolicyDenied);
            }
            UnixPathAccess::SessionBus { label, allowed } => {
                let Some(upstream) = anchor.target else {
                    return Err(BrokerError::PolicyDenied);
                };
                return self.handle_session_bus(
                    socket.sock,
                    upstream,
                    label,
                    allowed,
                    &process,
                    denials,
                );
            }
            UnixPathAccess::Allowed | UnixPathAccess::Denied => {}
        }
        let mut items = Vec::new();
        if matches!(self, Self::Bind)
            && let Some(refusal) = Request::UnixBind(Target {
                label: &target.label,
                lexical: &target.lexical,
            })
            .decide(policy)
            .first()
        {
            let denial = Denial::Filesystem(FilesystemDenial {
                operation: refusal.access.into(),
                path: target.label.clone(),
                requested_path: path,
                syscall: "bind",
                flags: Vec::new(),
                reason: refusal.reason,
                process: process.context(),
            });
            if !refusal.query.can_query() {
                return denials.deny(denial, QueryPermission::Final, None);
            }
            items.push((denial, QueryPermission::Ask));
        }
        match self {
            Self::Connect { .. } => {
                let object = anchor.target.as_ref().ok_or(BrokerError::InvalidAddress)?;
                socket.rewrite_unix_path(ProcFd::new(object.as_fd()).proc_path().as_path())?;
            }
            Self::Bind => {
                let broker_path = anchor.path()?;
                socket.rewrite_unix_path(Path::new(OsStr::from_bytes(broker_path.as_bytes())))?;
            }
        }
        if let UnixPathAccess::Denied = access {
            items.push((
                Denial::network(
                    operation,
                    target.label.as_os_str().to_owned(),
                    process.context(),
                ),
                QueryPermission::Ask,
            ));
        }
        let grant = SocketGrant::new(socket.sock, socket.addr, self.call(), Some(anchor), None);
        denials.deny_chain(items, Some(Grant::from(grant)))
    }

    fn handle_session_bus(
        self,
        sock: OwnedFd,
        upstream: OwnedFd,
        label: &Path,
        allowed: bool,
        process: &TargetProcess,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        if !matches!(
            self,
            Self::Connect {
                proxy_available: true,
                ..
            }
        ) {
            tracing::warn!(
                path = %label.display(),
                "session bus connect denied (install xdg-dbus-proxy for keyring access)"
            );
            return Err(BrokerError::PolicyDenied);
        }
        let grant = SessionBusGrant::new(sock, upstream);
        if allowed {
            return Ok(NotificationResult::grant(grant));
        }
        if denials.can_query(QueryPermission::Ask) {
            return denials.deny(
                Denial::network(
                    self.operation(),
                    label.as_os_str().to_owned(),
                    process.context(),
                ),
                QueryPermission::Ask,
                Some(Grant::from(grant)),
            );
        }
        tracing::debug!(
            path = %label.display(),
            "session bus connect denied without interactive broker"
        );
        Err(BrokerError::PolicyDenied)
    }
}

/// Network syscall mediation and socket policy operations.
pub struct NetBroker;

impl NetBroker {
    pub(super) fn handle_bind(
        policy: &AccessPolicy,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let socket = TargetSocket::try_from(request)?;

        match socket.info.kind() {
            SocketKind::Tcp | SocketKind::Udp => {
                if policy.network_access.is_unrestricted() {
                    return Ok(NotificationResult::grant(socket.into_grant(libc::bind)));
                }
                if !policy.network_access.allows_local_binding() {
                    if let Ok(endpoint) = socket.ip_endpoint() {
                        return socket.deny(
                            NetworkOperation::Bind,
                            endpoint,
                            request.pid,
                            libc::bind,
                            denials,
                        );
                    }
                    return Err(BrokerError::PolicyDenied);
                }
                let endpoint = socket.ip_endpoint()?;
                if !endpoint.ip().to_canonical().is_loopback() {
                    return socket.deny(
                        NetworkOperation::Bind,
                        endpoint,
                        request.pid,
                        libc::bind,
                        denials,
                    );
                }

                Ok(NotificationResult::grant(socket.into_grant(libc::bind)))
            }
            SocketKind::Unix => UnixSocketOp::Bind.handle(policy, request.pid, socket, denials),
            SocketKind::NotSupported if policy.network_access.is_unrestricted() => {
                Ok(NotificationResult::grant(socket.into_grant(libc::bind)))
            }
            SocketKind::NotSupported => Err(BrokerError::AddressFamilyNotSupported),
            SocketKind::Other => Ok(NotificationResult::grant(socket.into_grant(libc::bind))),
        }
    }

    pub(super) fn handle_connect(
        policy: &AccessPolicy,
        proxy_available: bool,
        abstract_sockets: &HashSet<Vec<u8>>,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let socket = TargetSocket::try_from(request)?;

        match socket.info.kind() {
            SocketKind::Tcp => {
                if policy.network_access.is_unrestricted() {
                    return Ok(NotificationResult::Continue);
                }
                let endpoint = socket.ip_endpoint()?;
                if !endpoint.ip().to_canonical().is_loopback()
                    || (!policy.network_access.allows_local_binding()
                        && !policy
                            .network_access
                            .connect_tcp_ports()
                            .contains(&endpoint.port()))
                {
                    return socket.deny(
                        NetworkOperation::Connect,
                        endpoint,
                        request.pid,
                        libc::connect,
                        denials,
                    );
                }

                Ok(NotificationResult::grant(socket.into_grant(libc::connect)))
            }
            SocketKind::Udp => {
                if policy.network_access.is_unrestricted() {
                    return Ok(NotificationResult::Continue);
                }
                if socket.family()? == libc::AF_UNSPEC {
                    return Ok(NotificationResult::grant(socket.into_grant(libc::connect)));
                }
                let endpoint = socket.ip_endpoint()?;
                if !endpoint.ip().to_canonical().is_loopback()
                    || !policy.network_access.allows_local_binding()
                {
                    return socket.deny(
                        NetworkOperation::Connect,
                        endpoint,
                        request.pid,
                        libc::connect,
                        denials,
                    );
                }

                Ok(NotificationResult::grant(socket.into_grant(libc::connect)))
            }
            SocketKind::Unix => UnixSocketOp::Connect {
                proxy_available,
                abstract_sockets,
            }
            .handle(policy, request.pid, socket, denials),
            SocketKind::Other => Ok(NotificationResult::Continue),
            SocketKind::NotSupported if policy.network_access.is_unrestricted() => {
                Ok(NotificationResult::Continue)
            }
            SocketKind::NotSupported => Err(BrokerError::AddressFamilyNotSupported),
        }
    }

    pub(super) fn handle_listen(
        policy: &AccessPolicy,
        request: &libc::seccomp_notif,
    ) -> SysResult<NotificationResult> {
        let fd =
            RawFd::try_from(request.data.args[0]).map_err(|_| BrokerError::BadFileDescriptor)?;
        let sock = TargetProcess::from_raw(request.pid).duplicate_fd(fd)?;
        let info = SocketInfo::try_from(sock.as_fd())?;
        match info.kind() {
            SocketKind::Tcp => {
                if !policy.network_access.allows_local_binding() {
                    return Err(BrokerError::PolicyDenied);
                }
                let local = SockRef::from(&sock).local_addr()?;
                let Some(addr) = local.as_socket() else {
                    return Err(BrokerError::PolicyDenied);
                };
                if addr.port() == 0 || !addr.ip().to_canonical().is_loopback() {
                    return Err(BrokerError::PolicyDenied);
                }
                Ok(NotificationResult::Continue)
            }
            SocketKind::NotSupported => Err(BrokerError::AddressFamilyNotSupported),
            SocketKind::Udp | SocketKind::Unix | SocketKind::Other => {
                Ok(NotificationResult::Continue)
            }
        }
    }

    fn check_target_datagram_addr(
        policy: &AccessPolicy,
        abstract_sockets: &HashSet<Vec<u8>>,
        target: &TargetProcess,
        fd: RawFd,
        target_addr: usize,
        addr_len: usize,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        if target_addr == 0 || addr_len == 0 {
            return Ok(NotificationResult::Continue);
        }
        if addr_len > mem::size_of::<libc::sockaddr_storage>() {
            return Err(BrokerError::InvalidAddress);
        }
        let addr = target.read_sockaddr(target_addr, addr_len)?;
        let sock = target.duplicate_fd(fd)?;
        let info = SocketInfo::try_from(sock.as_fd())?;
        match info.kind() {
            SocketKind::Tcp => {
                if policy.network_access.is_unrestricted() {
                    return Ok(NotificationResult::Continue);
                }
                let endpoint = ip_endpoint(&addr, info.domain)?;
                if endpoint.ip().to_canonical().is_loopback()
                    && (policy.network_access.allows_local_binding()
                        || policy
                            .network_access
                            .connect_tcp_ports()
                            .contains(&endpoint.port()))
                {
                    Ok(NotificationResult::Continue)
                } else {
                    denials.deny(
                        Denial::network(
                            NetworkOperation::Connect,
                            endpoint.to_string().into(),
                            target.context(),
                        ),
                        QueryPermission::Ask,
                        None,
                    )
                }
            }
            SocketKind::Udp => {
                if policy.network_access.is_unrestricted() {
                    return Ok(NotificationResult::Continue);
                }
                let endpoint = ip_endpoint(&addr, info.domain)?;
                if policy.network_access.allows_local_binding()
                    && endpoint.ip().to_canonical().is_loopback()
                {
                    Ok(NotificationResult::Continue)
                } else {
                    denials.deny(
                        Denial::network(
                            NetworkOperation::Connect,
                            endpoint.to_string().into(),
                            target.context(),
                        ),
                        QueryPermission::Ask,
                        None,
                    )
                }
            }
            SocketKind::Unix => {
                Self::check_unix_datagram_addr(policy, abstract_sockets, target, &addr, denials)
            }
            SocketKind::Other => Ok(NotificationResult::Continue),
            SocketKind::NotSupported if policy.network_access.is_unrestricted() => {
                Ok(NotificationResult::Continue)
            }
            SocketKind::NotSupported => Err(BrokerError::AddressFamilyNotSupported),
        }
    }

    fn check_unix_datagram_addr(
        policy: &AccessPolicy,
        abstract_sockets: &HashSet<Vec<u8>>,
        target: &TargetProcess,
        addr: &[u8],
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        if socket_family(addr)? != libc::AF_UNIX {
            return Err(BrokerError::InvalidAddress);
        }
        if addr.len() == mem::size_of::<libc::sa_family_t>() {
            return Err(BrokerError::InvalidAddress);
        }
        let UnixTarget::Path(path) = UnixTarget::from(addr) else {
            if !matches!(
                policy.network_access.unix_socket_access(),
                UnixSocketAccess::Unrestricted
            ) {
                denials.record(Denial::network(
                    NetworkOperation::Connect,
                    "abstract".into(),
                    target.context(),
                ));
                return Err(BrokerError::syscall(Errno::ECONNREFUSED));
            }
            let Some(name) = abstract_name(addr) else {
                return Err(BrokerError::InvalidAddress);
            };
            if !abstract_sockets.contains(name) {
                return Err(BrokerError::syscall(Errno::ECONNREFUSED));
            }
            return Ok(NotificationResult::Continue);
        };
        let filesystem = target.filesystem()?;
        let resolved = filesystem.resolve(
            libc::AT_FDCWD,
            path,
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )?;
        let anchor = resolved.anchor.ok_or(BrokerError::SystemCall {
            errno: Errno::ENOENT,
        })?;
        if anchor.target.is_none() {
            return Err(BrokerError::SystemCall {
                errno: Errno::ENOENT,
            });
        }
        match policy.unix_path_access(
            &resolved.label,
            anchor.target.as_ref().map(AsFd::as_fd),
            SessionBusMode::Reject,
        ) {
            UnixPathAccess::Supervisor | UnixPathAccess::SessionBus { .. } => {
                Err(BrokerError::PolicyDenied)
            }
            UnixPathAccess::Denied => denials.deny(
                Denial::network(
                    NetworkOperation::Connect,
                    resolved.label.as_os_str().to_owned(),
                    target.context(),
                ),
                QueryPermission::Ask,
                None,
            ),
            UnixPathAccess::Allowed => Ok(NotificationResult::Continue),
        }
    }

    pub(super) fn handle_sendto(
        policy: &AccessPolicy,
        abstract_sockets: &HashSet<Vec<u8>>,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let target_addr =
            usize::try_from(request.data.args[4]).map_err(|_| BrokerError::BadAddress)?;
        let addr_len =
            usize::try_from(request.data.args[5]).map_err(|_| BrokerError::InvalidAddress)?;
        let fd =
            RawFd::try_from(request.data.args[0]).map_err(|_| BrokerError::BadFileDescriptor)?;
        let target = TargetProcess::from_raw(request.pid);
        Self::check_target_datagram_addr(
            policy,
            abstract_sockets,
            &target,
            fd,
            target_addr,
            addr_len,
            denials,
        )
    }

    pub(super) fn handle_sendmsg(
        policy: &AccessPolicy,
        abstract_sockets: &HashSet<Vec<u8>>,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let target_msg =
            usize::try_from(request.data.args[1]).map_err(|_| BrokerError::BadAddress)?;
        let target = TargetProcess::from_raw(request.pid);
        let mut raw = [0_u8; USER_MSGHDR_BYTES];
        target.read_exact(target_msg, &mut raw)?;
        let (msg_name, msg_namelen) = Self::msghdr_name(&raw);
        let fd =
            RawFd::try_from(request.data.args[0]).map_err(|_| BrokerError::BadFileDescriptor)?;
        Self::check_target_datagram_addr(
            policy,
            abstract_sockets,
            &target,
            fd,
            msg_name,
            msg_namelen,
            denials,
        )
    }

    pub(super) fn handle_sendmmsg(
        policy: &AccessPolicy,
        abstract_sockets: &HashSet<Vec<u8>>,
        request: &libc::seccomp_notif,
        denials: &mut Denials<'_>,
    ) -> SysResult<NotificationResult> {
        let target_msgvec =
            usize::try_from(request.data.args[1]).map_err(|_| BrokerError::BadAddress)?;
        let vlen =
            usize::try_from(request.data.args[2]).map_err(|_| BrokerError::InvalidAddress)?;
        if target_msgvec == 0 || vlen == 0 {
            return Ok(NotificationResult::Continue);
        }
        let vlen = vlen.min(1024);
        let target = TargetProcess::from_raw(request.pid);
        let mut raw = vec![0_u8; vlen * USER_MMSGHDR_BYTES];
        target.read_exact(target_msgvec, &mut raw)?;
        let fd =
            RawFd::try_from(request.data.args[0]).map_err(|_| BrokerError::BadFileDescriptor)?;
        for entry in raw.chunks_exact(USER_MMSGHDR_BYTES) {
            let (msg_name, msg_namelen) = Self::msghdr_name(entry);
            let result = Self::check_target_datagram_addr(
                policy,
                abstract_sockets,
                &target,
                fd,
                msg_name,
                msg_namelen,
                denials,
            )?;
            if !matches!(result, NotificationResult::Continue) {
                return Ok(result);
            }
        }
        Ok(NotificationResult::Continue)
    }

    /// Extracts the message name pointer and length from a raw msghdr.
    #[must_use]
    pub fn msghdr_name(raw: &[u8]) -> (usize, usize) {
        let msg_name = raw
            .first_chunk::<8>()
            .and_then(|bytes| usize::try_from(u64::from_ne_bytes(*bytes)).ok())
            .unwrap_or(usize::MAX);
        let msg_namelen = raw
            .get(8..)
            .and_then(|rest| rest.first_chunk::<4>())
            .and_then(|bytes| usize::try_from(u32::from_ne_bytes(*bytes)).ok())
            .unwrap_or(0);
        (msg_name, msg_namelen)
    }
}
