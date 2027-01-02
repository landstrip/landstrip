// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Seccomp notification supervision, denials, and syscall classification.

use super::dbus::DbusProxies;
use super::error::{BrokerError, SysResult};
use super::fs::FsBroker;
use super::grant::Grant;
use super::network::NetBroker;
use super::notify::{NotificationChannel, NotificationResponse, NotificationResult, QueryDecision};
use super::process::TargetProcess;
use super::relay::MonitorRelay;
use anyhow::Result;
use indexmap::IndexSet;
use landstrip_linux::denial::{Approvals, Denial, QueryPermission};
use landstrip_linux::mutations::MutationSpec;
use landstrip_linux::process::ProcessStatus;
use landstrip_linux::supervision::{HostEvents, HostSupervisor};
use landstrip_sandbox::error::Error as LandstripError;
use landstrip_sandbox::monitor::{Event, MonitorLink, QueryId, QuerySubject, ReplyAction};
use landstrip_sandbox::policy::AccessPolicy;
use nix::poll::PollFlags;
use nix::sys::wait::WaitStatus;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use syscalls::Errno;

// Pending queries pin the notification's grant and any descriptors it owns.
pub(super) const MAX_PENDING_QUERIES: usize = 64;
const MAX_REPORTS: usize = 1024;

/// Tracks denied operations and policy queries for a supervised process.
pub struct Denials<'a> {
    monitor: MonitorLink<'a>,
    query_enabled: bool,
    next_query_id: NonZeroU32,
    approvals: Approvals,
    pending: IndexSet<Denial>,
}

impl<'a> Denials<'a> {
    /// Creates denial state for the given monitor connection.
    #[must_use]
    pub fn new(monitor: MonitorLink<'a>) -> Self {
        Self {
            monitor,
            query_enabled: monitor.can_reply(),
            next_query_id: NonZeroU32::MIN,
            approvals: Approvals::default(),
            pending: IndexSet::new(),
        }
    }

    /// Returns whether queries are allowed for the given permission.
    #[must_use]
    pub fn can_query(&self, query: QueryPermission) -> bool {
        self.query_enabled && query.can_query()
    }

    /// Returns the monitor stream descriptor when interactive queries are
    /// enabled.
    #[must_use]
    pub fn control_fd(&self) -> Option<BorrowedFd<'a>> {
        self.monitor.stream().filter(|_| self.query_enabled)
    }

    /// Disables interactive queries for this supervisor.
    pub fn disable_queries(&mut self) {
        self.query_enabled = false;
    }

    /// Caches a monitor decision for a query subject.
    ///
    /// Returns the subject when the cache is full and the decision cannot be
    /// stored.
    pub fn cache_decision(
        &mut self,
        subject: QuerySubject,
        action: ReplyAction,
    ) -> Option<QuerySubject> {
        self.approvals.try_insert(subject, action).err()
    }

    pub(super) fn send(&self, event: &Event<'_>) -> io::Result<()> {
        self.monitor.send(event)
    }

    /// Records a policy denial for reporting at process exit.
    pub fn record(&mut self, denial: Denial) {
        if self.pending.len() < MAX_REPORTS {
            self.pending.insert(denial);
        }
    }

    pub(super) fn deny(
        &mut self,
        denial: Denial,
        query: QueryPermission,
        grant: Option<Grant>,
    ) -> SysResult<NotificationResult> {
        self.deny_chain([(denial, query)], grant)
    }

    pub(super) fn deny_chain(
        &mut self,
        items: impl IntoIterator<Item = (Denial, QueryPermission)>,
        grant: Option<Grant>,
    ) -> SysResult<NotificationResult> {
        let mut iter = items.into_iter();
        while let Some((denial, query)) = iter.next() {
            if query.can_query() {
                let subject = denial.subject();
                match self.approvals.get(&subject) {
                    Some(ReplyAction::Allow) => continue,
                    Some(ReplyAction::Deny) => {
                        self.record(denial);
                        return Err(BrokerError::PolicyDenied);
                    }
                    None if self.query_enabled && self.approvals.has_room_for(&subject) => {
                        let counter = self.next_query_id;
                        let query_id = QueryId::from(counter);
                        self.next_query_id = counter.checked_add(1).ok_or(Errno::EOVERFLOW)?;
                        return Ok(NotificationResult::Query(Box::new(QueryDecision {
                            query_id,
                            subject,
                            denial,
                            remaining: iter.collect(),
                            grant,
                        })));
                    }
                    None => {}
                }
            }
            self.record(denial);
            return Err(BrokerError::PolicyDenied);
        }
        Ok(match grant {
            Some(grant) => NotificationResult::Grant(grant),
            None => NotificationResult::Continue,
        })
    }

    /// Evaluates a chain of denied operations and returns the next query, if
    /// one is required.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy denial cannot be recorded or reported.
    pub fn evaluate_chain(
        &mut self,
        items: Vec<(Denial, QueryPermission)>,
    ) -> SysResult<Option<Box<QueryDecision>>> {
        match self.deny_chain(items, None)? {
            NotificationResult::Continue | NotificationResult::Grant(_) => Ok(None),
            NotificationResult::Query(q) => Ok(Some(q)),
        }
    }

    /// Reports pending denials and converts the wait status to an exit code.
    #[must_use]
    pub fn emit(self, status: WaitStatus) -> i32 {
        let code = HostSupervisor::exit_code(status);
        let Self {
            monitor, pending, ..
        } = self;
        for denial in pending
            .into_iter()
            .filter(|denial| code != 0 || !denial.explains_failure())
        {
            monitor.emit(&denial.event(None));
        }
        code
    }
}

pub(super) enum HandleResult {
    Respond(libc::seccomp_notif_resp),
    Apply(Grant),
    Pending(Box<QueryDecision>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct NamespaceId {
    device: u64,
    inode: u64,
}

impl TryFrom<&TargetProcess> for NamespaceId {
    type Error = io::Error;

    fn try_from(process: &TargetProcess) -> io::Result<Self> {
        let metadata = fs::metadata(process.proc_path("ns/mnt"))?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

impl NamespaceId {
    pub(super) fn verify(self, pid: u32) -> SysResult<()> {
        let actual = Self::try_from(&TargetProcess::from_raw(pid))?;
        if actual != self {
            return Err(BrokerError::PolicyDenied);
        }
        Ok(())
    }
}

/// The mediation class of a notified syscall.
pub enum SyscallClass {
    /// A bind syscall.
    Bind,
    /// A connect syscall.
    Connect,
    /// A listen syscall.
    Listen,
    /// A sendto syscall.
    Sendto,
    /// A remote memory read or write syscall.
    BrokerMemory,
    /// A sendmsg syscall.
    Sendmsg,
    /// A sendmmsg syscall.
    Sendmmsg,
    /// An open syscall.
    Open,
    /// An inotify watch syscall.
    InotifyAddWatch,
    /// An access check syscall.
    Access,
    /// A filesystem mutation syscall.
    Mutation(&'static MutationSpec),
}

macro_rules! notification_groups {
    (@groups $($group:ident { $($nr:ident => $class:ident,)+ })+) => {
        impl SyscallClass {
            $(pub(in crate::host::linux) const $group: &[i64] = &[$(libc::$nr,)+];)+

            #[deny(unreachable_patterns)]
            /// Classifies a syscall number for mediation.
            pub fn classify(syscall: i64) -> Option<Self> {
                match syscall {
                    $($(libc::$nr => Some(Self::$class),)+)+
                    _ => MutationSpec::for_container(syscall).map(Self::Mutation),
                }
            }
        }
    };
    (ACCESS { $($access:tt)* } FILESYSTEM { $($filesystem:tt)* }) => {
        notification_groups! {
            @groups
            ENDPOINTS {
                SYS_bind => Bind,
                SYS_connect => Connect,
            }
            RESTRICTED_NETWORK {
                SYS_listen => Listen,
            }
            ACCESS {
                SYS_faccessat => Access,
                SYS_faccessat2 => Access,
                $($access)*
            }
            DATAGRAM_SEND {
                SYS_sendto => Sendto,
                SYS_sendmsg => Sendmsg,
                SYS_sendmmsg => Sendmmsg,
            }
            FILESYSTEM {
                SYS_openat => Open,
                SYS_openat2 => Open,
                SYS_inotify_add_watch => InotifyAddWatch,
                $($filesystem)*
            }
            BROKER_MEMORY {
                SYS_process_vm_readv => BrokerMemory,
                SYS_process_vm_writev => BrokerMemory,
            }
        }
    };
}

#[cfg(target_arch = "aarch64")]
notification_groups! { ACCESS {} FILESYSTEM {} }

#[cfg(target_arch = "x86_64")]
#[path = "../arch/x64/supervise.rs"]
mod x64;

impl SyscallClass {
    /// Returns notified syscall numbers for the given policy and mediation mode.
    pub fn notified(
        policy: &AccessPolicy,
        needs_filesystem: bool,
        machine: bool,
    ) -> impl Iterator<Item = i64> {
        let network = if policy.network_access.is_unrestricted() {
            &[]
        } else {
            Self::RESTRICTED_NETWORK
        };
        let filesystem = if needs_filesystem {
            Self::FILESYSTEM
        } else {
            &[]
        };
        let memory = if machine { Self::BROKER_MEMORY } else { &[] };
        Self::ENDPOINTS
            .iter()
            .chain(network)
            .chain(Self::ACCESS)
            .chain(Self::DATAGRAM_SEND)
            .chain(filesystem)
            .copied()
            .chain(MutationSpec::notified(needs_filesystem))
            .chain(memory.iter().copied())
    }
}

struct PendingQuery {
    request: libc::seccomp_notif,
    subject: QuerySubject,
    denial: Denial,
    remaining: Vec<(Denial, QueryPermission)>,
    grant: Option<Grant>,
}

pub(super) struct Supervisor<'a> {
    policy: &'a AccessPolicy,
    notify_fd: Option<BorrowedFd<'a>>,
    notify: NotificationChannel<'a>,
    notify_filesystem: bool,
    mount_namespace: NamespaceId,
    denials: Denials<'a>,
    pending_queries: HashMap<QueryId, PendingQuery>,
    reply_order: VecDeque<QueryId>,
    relay: Option<MonitorRelay>,
    frame_buffer: Vec<u8>,
    dbus_proxies: DbusProxies,
    abstract_sockets: HashSet<Vec<u8>>,
}

impl HostEvents for Supervisor<'_> {
    fn descriptors(&self) -> [Option<BorrowedFd<'_>>; 3] {
        [
            self.notify_fd,
            self.notify_fd.and(self.denials.control_fd()),
            self.relay.as_ref().map(|relay| relay.stream.as_fd()),
        ]
    }

    fn dispatch(&mut self, [notify, control, relay]: [PollFlags; 3]) -> Result<()> {
        if !relay.is_empty() {
            self.forward_calls();
        }
        if notify.contains(PollFlags::POLLERR) {
            return Err(LandstripError::supervise("notify: listener error").into());
        }
        if notify.contains(PollFlags::POLLHUP) {
            self.notify_fd = None;
            return Ok(());
        }
        if let Some(fd) = self.denials.control_fd() {
            let dead = if control.contains(PollFlags::POLLIN) {
                self.read_control_responses(fd)?
            } else {
                control.intersects(PollFlags::POLLERR | PollFlags::POLLHUP)
            };
            if dead {
                self.disconnect_control();
            }
        }
        if notify.contains(PollFlags::POLLIN)
            && let Some((request, result)) = self.receive_notification()?
        {
            self.finish_request(request, result)?;
        }
        Ok(())
    }
}

impl<'a> Supervisor<'a> {
    pub(super) fn new(
        policy: &'a AccessPolicy,
        notify_fd: BorrowedFd<'a>,
        notify_filesystem: bool,
        monitor: MonitorLink<'a>,
        relay: Option<UnixStream>,
        mount_namespace: NamespaceId,
    ) -> Self {
        Self {
            policy,
            notify_fd: Some(notify_fd),
            notify: NotificationChannel::new(notify_fd),
            notify_filesystem,
            mount_namespace,
            denials: Denials::new(monitor),
            pending_queries: HashMap::new(),
            reply_order: VecDeque::new(),
            relay: relay.map(MonitorRelay::new),
            frame_buffer: Vec::new(),
            dbus_proxies: DbusProxies::new(),
            abstract_sockets: HashSet::new(),
        }
    }

    fn forward_calls(&mut self) {
        if let Some(relay) = &mut self.relay {
            match relay.forward(
                self.denials.monitor,
                self.denials.query_enabled,
                &mut self.reply_order,
            ) {
                Ok(true) => (),
                Ok(false) => {
                    let unanswered = !relay.pending.is_empty();
                    self.relay = None;
                    if unanswered {
                        self.disconnect_control();
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "relay broker monitor calls");
                    self.relay = None;
                    self.disconnect_control();
                }
            }
        }
    }

    pub(super) fn finish(mut self, status: WaitStatus) -> i32 {
        self.forward_calls();
        self.denials.emit(status)
    }

    fn finish_request(
        &mut self,
        request: libc::seccomp_notif,
        handle_result: HandleResult,
    ) -> Result<()> {
        match handle_result {
            HandleResult::Respond(response) => self.notify.respond(response)?,
            HandleResult::Pending(decision) => {
                let decision = *decision;
                if self.reply_order.len() >= MAX_PENDING_QUERIES {
                    // Release grants the tracee no longer needs, but keep their
                    // slots until the monitor answers in wire order.
                    self.pending_queries.retain(|_, pending| {
                        !matches!(self.notify.is_id_valid(pending.request.id), Ok(false))
                    });
                    self.denials.record(decision.denial);
                    return self
                        .notify
                        .respond(NotificationResponse::error(request.id, Errno::EACCES));
                }
                let query = decision.denial.event(Some(decision.query_id));
                if let Err(error) = self.denials.send(&query) {
                    tracing::debug!(%error, "monitor query write failed");
                    self.denials.record(decision.denial);
                    self.disconnect_control();
                    self.notify
                        .respond(NotificationResponse::error(request.id, Errno::EACCES))?;
                } else {
                    self.reply_order.push_back(decision.query_id);
                    self.pending_queries.insert(
                        decision.query_id,
                        PendingQuery {
                            request,
                            subject: decision.subject,
                            denial: decision.denial,
                            remaining: decision.remaining,
                            grant: decision.grant,
                        },
                    );
                }
            }
            HandleResult::Apply(grant) => {
                grant.apply(
                    self.policy,
                    &mut self.dbus_proxies,
                    &mut self.abstract_sockets,
                    self.notify,
                    &request,
                );
            }
        }
        Ok(())
    }

    fn handle_request(&mut self, request: &libc::seccomp_notif) -> HandleResult {
        let syscall = i64::from(request.data.nr);
        let result = match SyscallClass::classify(syscall) {
            Some(SyscallClass::BrokerMemory) => {
                let target = TargetProcess::from_raw(request.pid);
                let status = ProcessStatus::read(target.proc_path("status"));
                if status.is_ok_and(|status| {
                    [b"NStgid:".as_slice(), b"NSpid:"].iter().any(|key| {
                        status
                            .namespace_id(key)
                            .is_some_and(|id| u64::from(id.get()) == request.data.args[0])
                    })
                }) {
                    Ok(NotificationResult::Continue)
                } else {
                    Err(BrokerError::syscall(Errno::EPERM))
                }
            }
            Some(SyscallClass::Bind) => {
                NetBroker::handle_bind(self.policy, request, &mut self.denials)
            }
            Some(SyscallClass::Connect) => NetBroker::handle_connect(
                self.policy,
                self.dbus_proxies.is_available(),
                &self.abstract_sockets,
                request,
                &mut self.denials,
            ),
            Some(SyscallClass::Listen) => NetBroker::handle_listen(self.policy, request),
            Some(SyscallClass::Sendto) => NetBroker::handle_sendto(
                self.policy,
                &self.abstract_sockets,
                request,
                &mut self.denials,
            ),
            Some(SyscallClass::Sendmsg) => NetBroker::handle_sendmsg(
                self.policy,
                &self.abstract_sockets,
                request,
                &mut self.denials,
            ),
            Some(SyscallClass::Sendmmsg) => NetBroker::handle_sendmmsg(
                self.policy,
                &self.abstract_sockets,
                request,
                &mut self.denials,
            ),
            Some(SyscallClass::Open) if self.notify_filesystem => {
                FsBroker::handle_openat(self.policy, request, &mut self.denials)
            }
            Some(SyscallClass::InotifyAddWatch) if self.notify_filesystem => {
                FsBroker::handle_inotify_add_watch(self.policy, request, &mut self.denials)
            }
            Some(SyscallClass::Access) => {
                FsBroker::handle_access(self.policy, request, &mut self.denials)
            }
            Some(SyscallClass::Mutation(spec))
                if spec.notifies_container(self.notify_filesystem) =>
            {
                FsBroker::handle_mutation(self.policy, spec, request, &mut self.denials)
            }
            Some(
                SyscallClass::Open | SyscallClass::InotifyAddWatch | SyscallClass::Mutation(_),
            )
            | None => Ok(NotificationResult::Continue),
        };
        Self::result_to_handle(request.id, result)
    }

    fn result_to_handle(id: u64, result: SysResult<NotificationResult>) -> HandleResult {
        match result {
            Ok(NotificationResult::Continue) => {
                HandleResult::Respond(NotificationResponse::continue_syscall(id))
            }
            Ok(NotificationResult::Grant(grant)) => HandleResult::Apply(grant),
            Ok(NotificationResult::Query(decision)) => HandleResult::Pending(decision),
            Err(error) => HandleResult::Respond(NotificationResponse::error(id, error.errno())),
        }
    }

    fn receive_notification(&mut self) -> Result<Option<(libc::seccomp_notif, HandleResult)>> {
        let Some(request) = self.notify.receive()? else {
            return Ok(None);
        };
        if !self
            .notify
            .is_id_valid(request.id)
            .map_err(LandstripError::supervise_errno)?
        {
            return Ok(None);
        }
        let handle_result = match self.mount_namespace.verify(request.pid) {
            Ok(()) => self.handle_request(&request),
            Err(error) => {
                HandleResult::Respond(NotificationResponse::error(request.id, error.errno()))
            }
        };
        if !self
            .notify
            .is_id_valid(request.id)
            .map_err(LandstripError::supervise_errno)?
        {
            return Ok(None);
        }
        Ok(Some((request, handle_result)))
    }

    fn read_control_responses(&mut self, control_fd: BorrowedFd<'_>) -> Result<bool> {
        let mut chunk = [0u8; 4096];
        let n = loop {
            let n = unsafe {
                libc::read(
                    control_fd.as_raw_fd(),
                    chunk.as_mut_ptr().cast(),
                    chunk.len(),
                )
            };
            if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break n;
        };
        if n == 0 {
            return Ok(true);
        }
        if n < 0 {
            return Ok(io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock);
        }
        let Ok(n) = usize::try_from(n) else {
            return Ok(true);
        };
        // Drain this read in place. Only a partial reply survives between reads.
        let mut bytes = chunk[..n].iter().copied();
        let monitor = self.denials.monitor.monitor();
        loop {
            let (reply, record) = match monitor.read_reply(&mut self.frame_buffer, &mut || {
                bytes
                    .next()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
            }) {
                Ok(reply) => reply,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(_) => return Ok(true),
            };
            if self.reply_order.pop_front() != Some(reply.query_id) {
                return Ok(true);
            }
            if let Some(relay) = &mut self.relay
                && let Some(subject) = relay.pending.remove(&reply.query_id)
            {
                // Forward the reply even when this supervisor cannot cache it.
                let _ = self.denials.cache_decision(subject, reply.action);
                if monitor.write_record(relay.stream.as_fd(), record).is_err() {
                    return Ok(true);
                }
                self.frame_buffer.clear();
                continue;
            }
            self.frame_buffer.clear();
            let Some(mut pending) = self.pending_queries.remove(&reply.query_id) else {
                continue;
            };
            let id = pending.request.id;
            if !self
                .notify
                .is_id_valid(id)
                .map_err(LandstripError::supervise_errno)?
            {
                continue;
            }
            let uncached = self.denials.cache_decision(pending.subject, reply.action);
            let result = match reply.action {
                ReplyAction::Allow => {
                    if let Some(subject) = uncached {
                        // This reply still covers the subject throughout this request.
                        pending.remaining.retain(|(denial, query)| {
                            !query.can_query() || denial.subject() != subject
                        });
                    }
                    self.denials.deny_chain(pending.remaining, pending.grant)
                }
                ReplyAction::Deny => {
                    self.denials.record(pending.denial);
                    Err(BrokerError::PolicyDenied)
                }
            };
            self.finish_request(pending.request, Self::result_to_handle(id, result))?;
        }
    }

    fn disconnect_control(&mut self) {
        self.reply_order.clear();
        if let Some(relay) = &mut self.relay {
            relay.pending.clear();
            if let Err(error) = nix::sys::socket::shutdown(
                relay.stream.as_raw_fd(),
                nix::sys::socket::Shutdown::Write,
            ) {
                tracing::warn!(%error, "close broker monitor reply channel");
                self.relay = None;
            }
        }
        for (_id, pending) in self.pending_queries.drain() {
            self.denials.record(pending.denial);
            let id = pending.request.id;
            if self.notify.is_id_valid(id).unwrap_or(false) {
                let _ = self
                    .notify
                    .respond(NotificationResponse::error(id, Errno::EACCES));
            }
        }
        self.denials.disable_queries();
    }
}
