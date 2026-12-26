// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::fds::{BrokerFd, GuestFd};
use super::super::{network, policy::Denial};
use super::args::KernelMsghdr;
use super::monitor::QueryOutcome;
use super::{Arg, GuestMemory, GuestReg, Process, Regs, SyscallArgs};
use landstrip_sandbox::monitor::NetworkOperation;
use std::ffi::OsString;
use std::os::fd::{AsRawFd, RawFd};
use syscalls::{Errno, Sysno};

const SOCKADDR_STORAGE_LEN: usize = std::mem::size_of::<libc::sockaddr_storage>();

pub(super) struct SocketCall<'a> {
    pub(super) process: &'a Process,
    pub(super) registers: &'a Regs,
}

impl SocketCall<'_> {
    pub(super) fn dispatch(&self, syscall: Sysno) -> Option<Result<u64, Errno>> {
        let registers = self.registers;
        let memory = &self.process.machine.memory;
        let operation = match syscall {
            Sysno::bind => NetworkOperation::Bind,
            Sysno::connect => NetworkOperation::Connect,
            Sysno::listen => return Some(self.listen_syscall(registers, memory)),
            Sysno::sendto | Sysno::sendmsg | Sysno::sendmmsg => {
                return Some(self.datagram_syscall(registers, memory, syscall));
            }
            Sysno::socket => {
                let [domain, ty, proto, ..] =
                    SyscallArgs::raw(registers).map(|reg| GuestReg(reg).as_i32());
                return network::Info::new(domain, ty, proto)
                    .admit(&self.process.policy)
                    .err()
                    .map(Err);
            }
            _ => return None,
        };
        let arguments = SyscallArgs::raw(registers);
        let Some(descriptor) = GuestFd::from_reg(arguments[0]).valid() else {
            return Some(Err(Errno::EBADF));
        };
        let Ok(length) = usize::try_from(GuestReg(arguments[2]).as_i32()) else {
            return Some(Err(Errno::EINVAL));
        };
        if length > SOCKADDR_STORAGE_LEN {
            return Some(Err(Errno::EINVAL));
        }
        let mut addr_buf = [0_u8; SOCKADDR_STORAGE_LEN];
        let address = &mut addr_buf[..length];
        if memory.read_into(arguments[1], address).is_err() {
            return Some(Err(Errno::EFAULT));
        }
        let mut cwd_guard = Some(self.process.policy.read_cwd());
        let mut verdict =
            network::Verdict::mediate(&self.process.policy, descriptor, operation, address);
        if matches!(operation, NetworkOperation::Connect) {
            drop(cwd_guard.take());
        }
        let pinned_fd = loop {
            match verdict {
                network::Verdict::Allow { pinned } => break pinned,
                network::Verdict::SessionBus {
                    upstream,
                    target,
                    allowed,
                } => {
                    drop(cwd_guard);
                    let Some(proxies) = &self.process.dbus_proxies else {
                        break Some(upstream);
                    };
                    return Some(
                        self.connect_session_bus(proxies, descriptor, &upstream, target, allowed),
                    );
                }
                network::Verdict::Refuse {
                    errno,
                    denial,
                    pinned,
                } => {
                    if let Some(status) = self.refuse_network(errno, denial) {
                        return Some(Err(status));
                    }
                    break pinned;
                }
                network::Verdict::Write { denial, then } => {
                    if let Some(status) = self.refuse_socket_write(syscall, denial) {
                        return Some(Err(status));
                    }
                    verdict = *then;
                }
            }
        };
        Some(
            self.forward_socket_endpoint(
                syscall, registers, memory, descriptor, address, pinned_fd,
            ),
        )
    }

    fn listen_syscall(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let arguments = SyscallArgs::raw(registers);
        let descriptor = GuestFd::from_reg(arguments[0])
            .valid()
            .ok_or(Errno::EBADF)?;
        if let network::Verdict::Refuse { errno, denial, .. } =
            network::Verdict::mediate_listen(&self.process.policy, descriptor)
            && let Some(status) = self.refuse_network(errno, denial)
        {
            return Err(status);
        }
        SyscallArgs::forward_translated(registers, memory, Sysno::listen, &[Arg::fd(0)])
    }

    fn connect_session_bus(
        &self,
        proxies: &super::DbusProxies,
        descriptor: RawFd,
        upstream: &BrokerFd,
        target: OsString,
        allowed: bool,
    ) -> Result<u64, Errno> {
        if !proxies.is_available() {
            return Err(Errno::EACCES);
        }
        if !allowed {
            if !self.process.denials.can_query() {
                return Err(Errno::EACCES);
            }
            match self.process.denials.query_network(
                &self.process.policy,
                NetworkOperation::Connect,
                &target,
            ) {
                QueryOutcome::Allowed => {}
                QueryOutcome::Cancelled => return Err(Errno::EACCES),
                QueryOutcome::Denied => {
                    self.process.denials.deny_network(
                        &self.process.policy,
                        NetworkOperation::Connect,
                        target,
                    );
                    return Err(Errno::EACCES);
                }
            }
        }
        proxies.connect(descriptor, std::os::fd::AsFd::as_fd(upstream))?;
        Ok(0)
    }

    fn forward_socket_endpoint(
        &self,
        syscall: Sysno,
        registers: &Regs,
        memory: &GuestMemory,
        descriptor: RawFd,
        address: &[u8],
        pinned_fd: Option<BrokerFd>,
    ) -> Result<u64, Errno> {
        if syscall == Sysno::connect
            && let Some(pinned) = pinned_fd
        {
            use std::os::fd::AsRawFd;
            let proc_path = format!("/proc/self/fd/{}", pinned.as_raw_fd());
            if let Ok(sock_addr) = socket2::SockAddr::unix(proc_path) {
                let rc = unsafe {
                    syscalls::syscall!(
                        Sysno::connect,
                        descriptor.cast_unsigned() as usize,
                        sock_addr.as_ptr().expose_provenance(),
                        sock_addr.len() as usize
                    )
                };
                return rc.map(|value| value as u64);
            }
        }
        let result = SyscallArgs::forward_translated(
            registers,
            memory,
            syscall,
            &[Arg::fd(0), Arg::copied_bytes(1, address)],
        );
        if syscall == Sysno::bind && result == Ok(0) {
            network::Verdict::record_bound_socket(&self.process.policy, descriptor);
        } else if syscall == Sysno::connect
            && matches!(result, Ok(0) | Err(Errno::EINPROGRESS))
            && network::Verdict::is_abstract_unix(descriptor, address)
            && !network::Verdict::verify_sandbox_peer(descriptor)
        {
            unsafe {
                libc::shutdown(descriptor, libc::SHUT_RDWR);
            }
            return Err(Errno::EACCES);
        }
        result
    }

    fn datagram_syscall(
        &self,
        registers: &Regs,
        memory: &GuestMemory,
        syscall: Sysno,
    ) -> Result<u64, Errno> {
        let arguments = SyscallArgs::raw(registers);
        let descriptor = GuestFd::from_reg(arguments[0])
            .valid()
            .ok_or(Errno::EBADF)?;
        match syscall {
            Sysno::sendto => self.sendto_syscall(registers, memory, descriptor, &arguments),
            Sysno::sendmsg => {
                let mut decoded = KernelMsghdr::decode(memory, arguments[1], true)?;
                if let Some(dest) = decoded.send_name().filter(|bytes| !bytes.is_empty())
                    && let Some(pinned) = self.mediate_datagram_bytes(syscall, descriptor, dest)?
                {
                    decoded.set_pinned_dest(pinned);
                }
                decoded.send_single(descriptor, arguments[2])
            }
            Sysno::sendmmsg => {
                let mut decoded =
                    KernelMsghdr::decode_batch(memory, arguments[1], arguments[2], true)?;
                for msg in &mut decoded {
                    if let Some(dest) = msg.send_name().filter(|bytes| !bytes.is_empty())
                        && let Some(pinned) =
                            self.mediate_datagram_bytes(syscall, descriptor, dest)?
                    {
                        msg.set_pinned_dest(pinned);
                    }
                }
                KernelMsghdr::send_multi(descriptor, arguments[1], arguments[3], memory, decoded)
            }
            _ => Err(Errno::ENOSYS),
        }
    }

    fn sendto_syscall(
        &self,
        registers: &Regs,
        memory: &GuestMemory,
        descriptor: RawFd,
        arguments: &[u64; 6],
    ) -> Result<u64, Errno> {
        if arguments[4] == 0 || GuestReg(arguments[5]).as_i32() == 0 {
            let mut raw = *arguments;
            raw[4] = 0;
            raw[5] = 0;
            return SyscallArgs(raw).translate_and_forward(
                memory,
                Sysno::sendto,
                &[Arg::fd(0), Arg::bytes(1, arguments[2])],
            );
        }
        let length = usize::try_from(GuestReg(arguments[5]).as_i32()).map_err(|_| Errno::EINVAL)?;
        if length > SOCKADDR_STORAGE_LEN {
            return Err(Errno::EINVAL);
        }
        let mut dest_buf = [0_u8; SOCKADDR_STORAGE_LEN];
        let dest = &mut dest_buf[..length];
        memory
            .read_into(arguments[4], dest)
            .map_err(|_| Errno::EFAULT)?;
        let pinned = self.mediate_datagram_bytes(Sysno::sendto, descriptor, dest)?;
        if let Some(pinned) = pinned {
            let proc_path = format!("/proc/self/fd/{}", pinned.as_raw_fd());
            if let Ok(sock_addr) = socket2::SockAddr::unix(proc_path)
                && let Ok(addr_len) = usize::try_from(sock_addr.len())
            {
                let bytes = unsafe {
                    std::slice::from_raw_parts(sock_addr.as_ptr().cast::<u8>(), addr_len)
                };
                let mut raw = *arguments;
                raw[5] = u64::from(sock_addr.len());
                return SyscallArgs(raw).translate_and_forward(
                    memory,
                    Sysno::sendto,
                    &[
                        Arg::fd(0),
                        Arg::bytes(1, arguments[2]),
                        Arg::copied_bytes(4, bytes),
                    ],
                );
            }
        }
        SyscallArgs::forward_translated(
            registers,
            memory,
            Sysno::sendto,
            &[
                Arg::fd(0),
                Arg::bytes(1, arguments[2]),
                Arg::copied_bytes(4, dest),
            ],
        )
    }

    fn mediate_datagram_bytes(
        &self,
        syscall: Sysno,
        descriptor: RawFd,
        bytes: &[u8],
    ) -> Result<Option<BrokerFd>, Errno> {
        let mut verdict = {
            let _cwd = self.process.policy.read_cwd();
            network::Verdict::mediate_datagram(&self.process.policy, descriptor, bytes)
        };
        loop {
            match verdict {
                network::Verdict::Allow { pinned } => return Ok(pinned),
                network::Verdict::SessionBus { .. } => return Err(Errno::EACCES),
                network::Verdict::Refuse {
                    errno,
                    denial,
                    pinned,
                } => {
                    return match self.refuse_network(errno, denial) {
                        Some(status) => Err(status),
                        None => Ok(pinned),
                    };
                }
                network::Verdict::Write { denial, then } => {
                    if let Some(status) = self.refuse_socket_write(syscall, denial) {
                        return Err(status);
                    }
                    verdict = *then;
                }
            }
        }
    }

    fn refuse_network(
        &self,
        errno: Errno,
        denial: Option<network::NetworkDenial>,
    ) -> Option<Errno> {
        if let Some(denial) = denial {
            if denial.query.can_query() {
                match self.process.denials.query_network(
                    &self.process.policy,
                    denial.operation,
                    &denial.target,
                ) {
                    QueryOutcome::Allowed => return None,
                    QueryOutcome::Cancelled => return Some(errno),
                    QueryOutcome::Denied => {}
                }
            }
            self.process.denials.deny_network(
                &self.process.policy,
                denial.operation,
                denial.target,
            );
        }
        Some(errno)
    }

    /// Refuses creating a Unix socket's filesystem entry, unless a responder
    /// grants the write the rules refuse.
    fn refuse_socket_write(&self, syscall: Sysno, denial: Denial) -> Option<Errno> {
        self.process
            .denials
            .refuse(&self.process.policy, syscall, denial, Vec::new())
    }
}
