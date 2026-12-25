// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::super::denial::{Approvals, Denial};
use super::super::super::path_resolution::SymlinkMode;
use super::super::cancel::Client;
use super::super::fds::{BrokerFd, GuestFd};
use super::super::memory::HostCString;
use super::super::policy::{self, Access, DirBase, Missing, Policy, ResolveFlags};
use super::super::vm::Regs;
use super::super::{ErrnoExt, MachineLaunch};
use super::WORD_SIZE;
use anyhow::{Context, Result};
use indexmap::IndexSet;
use landstrip_sandbox::monitor::{
    Event, FilesystemDenial, Monitor, MonitorLink, NetworkOperation, QueryId, QuerySubject,
    ReplyAction,
};
use landstrip_sandbox::sync::MutexExt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use syscalls::{Errno, Sysno};

const MAX_SEEN_REPORTS: usize = 1024;
const MAX_DEFERRED_REPORTS: usize = 256;

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct QueryState {
    queryable: bool,
    next_query_seq: NonZeroU32,
    reply_buffer: Vec<u8>,
    approvals: Approvals,
}

impl QueryState {
    fn allocate_query_id(&mut self) -> Option<QueryId> {
        let seq = self.next_query_seq;
        self.next_query_seq = seq.checked_add(1)?;
        Some(QueryId::from(seq) | (u64::from(std::process::id()) << 32))
    }
}

#[derive(Clone, Copy)]
pub(super) enum QueryOutcome {
    Allowed,
    Denied,
    Cancelled,
}

impl From<ReplyAction> for QueryOutcome {
    fn from(action: ReplyAction) -> Self {
        match action {
            ReplyAction::Allow => Self::Allowed,
            ReplyAction::Deny => Self::Denied,
        }
    }
}

pub(super) type PendingDenials = IndexSet<String>;

/// The denial records of one payload run.
///
/// A denial is reported as it happens, except for a read that no root grants:
/// that one is reported when the payload fails, because the failed read is what
/// explains the failure. Only the process the payload started reports those, so
/// a process the payload forks hands its own to it over [`Channel`].
pub(in super::super) struct Denials {
    monitor: &'static dyn Monitor,
    stream: Option<BrokerFd>,
    channel: Channel,
    seen: Mutex<HashSet<String>>,
    pending: Mutex<PendingDenials>,
    query: Mutex<QueryState>,
    writer: Mutex<()>,
    /// Whether this process is the one the payload started.
    root: AtomicBool,
    flushed: AtomicBool,
    cancelled: AtomicBool,
}

impl Denials {
    fn read_reply_byte(&self, fd: RawFd) -> io::Result<u8> {
        loop {
            if self.cancelled.load(Ordering::Acquire) {
                return Err(Errno::ECANCELED.into_io());
            }
            let mut byte = 0u8;
            match Client::invoke(
                Sysno::read,
                &[
                    i64::from(fd).cast_unsigned(),
                    (&raw mut byte).expose_provenance() as u64,
                    1,
                    0,
                    0,
                    0,
                ],
            ) {
                Ok(1) => return Ok(byte),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => return Err(Errno::EIO.into_io()),
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => {
                    let mut poll = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    if let Err(errno) = Client::invoke(
                        Sysno::ppoll,
                        &[
                            (&raw mut poll).expose_provenance() as u64,
                            1,
                            0,
                            0,
                            WORD_SIZE,
                            0,
                        ],
                    ) && errno != Errno::EINTR
                    {
                        return Err(errno.into_io());
                    }
                }
                Err(errno) => return Err(errno.into_io()),
            }
        }
    }
    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(super) fn set_cancelled(&self, value: bool) {
        self.cancelled.store(value, Ordering::Release);
    }

    pub(super) fn keep_channel(
        &self,
        inherit: &mut super::super::handoff::Inherited,
    ) -> Result<[RawFd; 2]> {
        self.channel.keep(inherit)
    }

    pub(super) fn keep_monitor(
        &self,
        inherit: &mut super::super::handoff::Inherited,
    ) -> Result<Option<RawFd>> {
        self.stream
            .as_ref()
            .map(|fd| inherit.keep(fd.as_fd()))
            .transpose()
    }

    pub(super) fn seen_snapshot(&self) -> HashSet<String> {
        self.seen.lock_ignore_poison().clone()
    }

    pub(super) fn pending_snapshot(&self) -> PendingDenials {
        self.pending.lock_ignore_poison().clone()
    }

    pub(super) fn is_root(&self) -> bool {
        self.root.load(Ordering::Relaxed)
    }

    pub(super) fn restore_exec(
        &mut self,
        seen: HashSet<String>,
        pending: PendingDenials,
        query: QueryState,
        root: bool,
    ) {
        self.seen = Mutex::new(seen);
        self.pending = Mutex::new(pending);
        self.query = Mutex::new(query);
        *self.root.get_mut() = root;
    }

    pub(super) fn new(
        monitor: &'static dyn Monitor,
        stream: Option<BrokerFd>,
        channel: Channel,
    ) -> Self {
        let queryable = MonitorLink::new(monitor, stream.as_ref().map(AsFd::as_fd)).can_reply();
        Self {
            monitor,
            stream,
            channel,
            seen: Mutex::new(HashSet::new()),
            pending: Mutex::new(PendingDenials::default()),
            query: Mutex::new(QueryState {
                queryable,
                next_query_seq: NonZeroU32::MIN,
                reply_buffer: Vec::new(),
                approvals: Approvals::default(),
            }),
            writer: Mutex::new(()),
            root: AtomicBool::new(true),
            flushed: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        }
    }

    fn lock_query(&self) -> std::sync::MutexGuard<'_, QueryState> {
        self.query.lock_ignore_poison()
    }

    pub(super) fn query_snapshot(&self) -> QueryState {
        self.lock_query().clone()
    }

    pub(super) fn child_clone(&self, query_state: QueryState) -> Result<Self> {
        let stream = self
            .stream
            .as_ref()
            .map(|fd| GuestFd::duplicate_above(fd.as_raw_fd()))
            .transpose()
            .context("duplicate monitor descriptor for child")?;
        let channel = self.channel.clone_above()?;
        let seen = self.seen_snapshot();
        Ok(Self {
            monitor: self.monitor,
            stream,
            channel,
            seen: Mutex::new(seen),
            pending: Mutex::new(PendingDenials::default()),
            query: Mutex::new(query_state),
            writer: Mutex::new(()),
            root: AtomicBool::new(false),
            flushed: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        })
    }

    pub(super) fn can_query(&self) -> bool {
        self.stream.is_some() && self.lock_query().queryable
    }

    pub(super) fn release_forked_fds(&self) {
        if let Some(stream) = &self.stream {
            stream.close_for_forked_parent();
        }
        self.channel.release_forked_fds();
    }

    fn write_record(&self, stream: BorrowedFd<'_>, record: &str) -> io::Result<()> {
        // Record locks serialize processes, not the workers within a process.
        let _writer = self.writer.lock_ignore_poison();
        let _frame = MonitorLock::acquire(stream, MonitorLock::WRITE, &self.cancelled)?;
        self.monitor.write_record(stream, record)
    }

    fn emit_unique(&self, record: &str) {
        {
            let mut seen = self.seen.lock_ignore_poison();
            if seen.contains(record) {
                return;
            }
            // Continue reporting new records even when the deduplication history is full.
            if seen.len() < MAX_SEEN_REPORTS {
                seen.insert(record.to_owned());
            }
        }
        if let Some(stream) = &self.stream {
            if let Err(error) = self.write_record(stream.as_fd(), record)
                && error.raw_os_error() != Some(libc::ECANCELED)
            {
                eprintln!("landstrip: write monitor record: {error}");
            }
        } else {
            MonitorLink::new(self.monitor, None).emit_record(record);
        }
    }

    fn report(&self, event: &Event<'_>) {
        match self.monitor.encode(event) {
            Ok(record) => self.emit_unique(&record),
            Err(error) => tracing::error!(%error, "encode monitor report"),
        }
    }

    /// Hands a refused access to a responder that answers on the monitor
    /// descriptor, and reports what happened.
    fn query(&self, denial: &Denial) -> QueryOutcome {
        let Some(stream) = &self.stream else {
            return QueryOutcome::Denied;
        };
        let subject = denial.subject();
        let mut state = self.lock_query();
        if let Some(action) = state.approvals.get(&subject) {
            return action.into();
        }
        if !state.queryable || !state.approvals.has_room_for(&subject) {
            return QueryOutcome::Denied;
        }
        let Some(query_id) = state.allocate_query_id() else {
            tracing::warn!("monitor query sequence exhausted");
            state.queryable = false;
            return QueryOutcome::Denied;
        };
        let question = denial.event(Some(query_id));
        self.ask(stream.as_fd(), &mut state, subject, query_id, &question)
    }

    /// Hands a refused network operation to the responder, and reports what
    /// happened.
    pub(super) fn query_network(
        &self,
        policy: &Policy,
        operation: NetworkOperation,
        target: &OsStr,
    ) -> QueryOutcome {
        self.query(&Denial::network(
            operation,
            target.to_owned(),
            policy.process_context(),
        ))
    }

    /// Puts a query to the responder and reads the answer that belongs to it.
    fn ask(
        &self,
        stream: BorrowedFd<'_>,
        state: &mut QueryState,
        subject: QuerySubject,
        query_id: QueryId,
        question: &Event<'_>,
    ) -> QueryOutcome {
        // Only asks own the reply channel. Reports take just the frame lock,
        // so they need not wait for the responder to decide an unrelated ask.
        let _reply = match MonitorLock::acquire(stream, MonitorLock::REPLY, &self.cancelled) {
            Ok(guard) => guard,
            Err(error) => return Self::query_write_failed(state, query_id, &error),
        };
        if let Err(error) = self
            .monitor
            .encode(question)
            .and_then(|record| self.write_record(stream, &record))
        {
            return Self::query_write_failed(state, query_id, &error);
        }
        // A process the payload forked shares the monitor descriptor, so answers
        // for its queries arrive here too.
        for _ in 0..MAX_ANSWERS {
            match self.monitor.read_reply(&mut state.reply_buffer, &mut || {
                self.read_reply_byte(stream.as_raw_fd())
            }) {
                Ok((reply, _)) => {
                    state.reply_buffer.clear();
                    if reply.query_id == query_id {
                        let cached = state.approvals.try_insert(subject, reply.action);
                        debug_assert!(cached.is_ok(), "query lock keeps cache space available");
                        return reply.action.into();
                    }
                }
                Err(error) => {
                    if error.raw_os_error() == Some(libc::ECANCELED) {
                        return QueryOutcome::Cancelled;
                    }
                    tracing::debug!(query_id, %error, "cannot read the responder answer");
                    state.queryable = false;
                    return QueryOutcome::Denied;
                }
            }
        }
        tracing::debug!(query_id, "no answer for query");
        state.queryable = false;
        QueryOutcome::Denied
    }

    fn query_write_failed(
        state: &mut QueryState,
        query_id: QueryId,
        error: &io::Error,
    ) -> QueryOutcome {
        if error.raw_os_error() == Some(libc::ECANCELED) {
            return QueryOutcome::Cancelled;
        }
        tracing::debug!(query_id, %error, "cannot send monitor query");
        // fcntl detects lock cycles by process, even when different workers
        // own the two ranges. Deny this request without disabling later asks.
        if error.raw_os_error() != Some(libc::EDEADLK) {
            state.queryable = false;
        }
        QueryOutcome::Denied
    }

    /// Reports a denial, or holds it back until the payload's failure can
    /// be told when only that failure makes it worth telling.
    fn record(&self, denial: &Denial) {
        let event = denial.event(None);
        if denial.explains_failure() {
            self.defer(&event);
        } else {
            self.report(&event);
        }
    }

    /// Holds a denial back until the payload's failure can be told.
    fn defer(&self, event: &Event<'_>) {
        let record = match self.monitor.encode(event) {
            Ok(record) => record,
            Err(error) => {
                tracing::error!(%error, "encode deferred monitor report");
                return;
            }
        };
        let already_emitted = self.seen.lock_ignore_poison().contains(&record);
        if already_emitted {
            return;
        }
        let mut pending = self.pending.lock_ignore_poison();
        if pending.len() < MAX_DEFERRED_REPORTS {
            pending.insert(record);
        }
    }

    /// Reports the denials the payload's failure leaves unexplained, and drops
    /// them when it succeeded.
    pub(super) fn flush(&self, failed: bool) {
        if self.flushed.swap(true, Ordering::AcqRel) {
            return;
        }
        let passed = self.receive();
        let drained = std::mem::take(&mut *self.pending.lock_ignore_poison());
        if !failed {
            return;
        }
        if !self.root.load(Ordering::Acquire) {
            self.channel.send(&drained);
            return;
        }
        for record in drained.into_iter().chain(passed) {
            self.emit_unique(&record);
        }
    }

    /// Collects the records the payload's other processes passed on.
    fn receive(&self) -> Vec<String> {
        if !self.root.load(Ordering::Acquire) {
            return Vec::new();
        }
        self.channel.receive()
    }

    /// Sends a failure of this process to the launcher over `pipe`.
    pub(super) fn report_failure(
        &self,
        pipe: &UnixStream,
        error: &anyhow::Error,
    ) -> io::Result<()> {
        MachineLaunch::report(self.monitor, pipe, error)
    }

    /// Writes a failure that did not reach the launcher to standard error.
    pub(super) fn emit_failure(&self, error: &anyhow::Error) {
        MonitorLink::new(self.monitor, None).emit(&Event::Failure(error));
    }

    /// Emit the host's final broker diagnostic. In machine-only mode the
    /// stream is shared directly with the payload's forked processes.
    pub(in super::super) fn emit_host_record(record: &str, monitor: MonitorLink<'_>) {
        let _frame = if let Some(stream) = monitor.stream() {
            match MonitorLock::acquire(stream, MonitorLock::WRITE, &AtomicBool::new(false)) {
                Ok(guard) => Some(guard),
                Err(error) => {
                    tracing::warn!(%error, "cannot lock the monitor to report payload failure");
                    MonitorLink::new(monitor.monitor(), None).emit_record(record);
                    return;
                }
            }
        } else {
            None
        };
        monitor.emit_record(record);
    }
}

/// The two byte ranges protect the reply reader and the frame writer
/// independently. Process-owned record locks are not inherited across fork.
struct MonitorLock<'fd> {
    fd: BorrowedFd<'fd>,
    offset: libc::off_t,
}

#[allow(clippy::cast_possible_truncation)]
impl<'fd> MonitorLock<'fd> {
    const REPLY: libc::off_t = 0;
    const WRITE: libc::off_t = 1;

    /// Takes the lock, retrying interruption unless exec retires the worker.
    fn acquire(
        fd: BorrowedFd<'fd>,
        offset: libc::off_t,
        cancelled: &AtomicBool,
    ) -> io::Result<Self> {
        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(Errno::ECANCELED.into_io());
            }
            let lock = libc::flock {
                l_type: libc::F_WRLCK as libc::c_short,
                l_whence: libc::SEEK_SET as libc::c_short,
                l_start: offset,
                l_len: 1,
                l_pid: 0,
            };
            match Client::invoke(
                Sysno::fcntl,
                &[
                    i64::from(fd.as_raw_fd()).cast_unsigned(),
                    libc::F_SETLKW as u64,
                    (&raw const lock).expose_provenance() as u64,
                    0,
                    0,
                    0,
                ],
            ) {
                Ok(_) => return Ok(Self { fd, offset }),
                Err(Errno::EINTR) => {}
                Err(errno) => return Err(errno.into_io()),
            }
        }
    }
}

#[allow(clippy::cast_possible_truncation)]
impl Drop for MonitorLock<'_> {
    fn drop(&mut self) {
        let unlock = libc::flock {
            l_type: libc::F_UNLCK as libc::c_short,
            l_whence: libc::SEEK_SET as libc::c_short,
            l_start: self.offset,
            l_len: 1,
            l_pid: 0,
        };
        // SAFETY: the descriptor is open while the lock lives; if it were
        // closed, the kernel would have dropped the lock already.
        unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_SETLK, &unlock) };
    }
}

/// Longest run of answers read while waiting for the one a query names.
const MAX_ANSWERS: u32 = 16;

/// The records a payload's processes hold back for the process it started.
///
/// The broker is shared with the payload, so a forked process inherits the
/// descriptor and passes its records to the process the payload started, which
/// is the one whose failure explains them.
pub(crate) struct Channel {
    reader: BrokerFd,
    writer: BrokerFd,
}

impl Channel {
    pub(crate) fn new() -> Result<Self> {
        let _fd_lock = GuestFd::read_fd_table();
        let (reader, writer) = UnixDatagram::pair().context("create the denial channel")?;
        Ok(Self {
            reader: GuestFd::relocate_above(OwnedFd::from(reader))
                .context("relocate denial channel reader")?,
            writer: GuestFd::relocate_above(OwnedFd::from(writer))
                .context("relocate denial channel writer")?,
        })
    }

    fn release_forked_fds(&self) {
        self.reader.close_for_forked_parent();
        self.writer.close_for_forked_parent();
    }

    pub(super) fn keep(
        &self,
        inherit: &mut super::super::handoff::Inherited,
    ) -> Result<[RawFd; 2]> {
        Ok([
            inherit.keep(self.reader.as_fd())?,
            inherit.keep(self.writer.as_fd())?,
        ])
    }

    pub(super) fn from_exec([reader, writer]: [RawFd; 2], floor: RawFd) -> Result<Self> {
        use super::super::handoff::Inherited;
        Ok(Self {
            reader: Inherited::adopt(reader, floor)?,
            writer: Inherited::adopt(writer, floor)?,
        })
    }

    fn clone_above(&self) -> Result<Self> {
        Ok(Self {
            reader: GuestFd::duplicate_above(self.reader.as_raw_fd())
                .context("duplicate denial channel reader")?,
            writer: GuestFd::duplicate_above(self.writer.as_raw_fd())
                .context("duplicate denial channel writer")?,
        })
    }
    fn send(&self, records: &PendingDenials) {
        for record in records {
            // SAFETY: the descriptor is open, and the record outlives the call.
            let sent = unsafe {
                libc::send(
                    self.writer.as_raw_fd(),
                    record.as_ptr().cast(),
                    record.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if sent < 0 {
                let error = io::Error::last_os_error();
                tracing::debug!(%error, "cannot pass a denial on");
            }
        }
    }

    fn receive(&self) -> Vec<String> {
        let mut records = Vec::new();
        for _ in 0..MAX_DEFERRED_REPORTS {
            // Peek the datagram length so a long denial is not truncated.
            // SAFETY: nothing is read from the null buffer with length 0.
            let length = unsafe {
                libc::recv(
                    self.reader.as_raw_fd(),
                    std::ptr::null_mut(),
                    0,
                    libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                )
            };
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            if length == 0 {
                break;
            }
            let mut buffer = vec![0u8; length];
            // SAFETY: the buffer is writable storage of the length given.
            let received = unsafe {
                libc::recv(
                    self.reader.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            let Ok(count) = usize::try_from(received) else {
                break;
            };
            buffer.truncate(count);
            records
                .push(String::from_utf8(buffer).unwrap_or_else(|error| {
                    String::from_utf8_lossy(error.as_bytes()).into_owned()
                }));
        }
        records
    }
}

/// Resolve `AT_EMPTY_PATH` at the call site, while the flags are in scope.
#[derive(Clone, Copy)]
pub(super) enum Target<'a> {
    Path(DirBase<'a>, &'a HostCString, SymlinkMode),
    Descriptor(DirBase<'a>),
}

#[derive(Clone, Copy)]
pub(super) enum Request<'a> {
    Access(Target<'a>, Access),
    /// access(2) checks open modes but has no open flags to report.
    Probe(Target<'a>, i32),
    Open {
        dir: DirBase<'a>,
        path: &'a HostCString,
        follow: SymlinkMode,
        flags: i32,
        resolve: ResolveFlags,
    },
}

impl<'a> Request<'a> {
    pub(super) const fn read(dir: DirBase<'a>, path: &'a HostCString, follow: SymlinkMode) -> Self {
        Self::Access(Target::Path(dir, path, follow), Access::Read)
    }

    pub(super) const fn write_descriptor(fd: BorrowedFd<'a>) -> Self {
        Self::Access(Target::Descriptor(DirBase::Pinned(fd)), Access::Write)
    }

    pub(super) fn open_symlink_mode(
        flags: i32,
        path: &HostCString,
        resolve: ResolveFlags,
    ) -> SymlinkMode {
        const CREAT_EXCL: i32 = libc::O_CREAT | libc::O_EXCL;
        if resolve.has_no_symlinks() {
            return SymlinkMode::NoFollow;
        }
        if path.as_bytes().is_some_and(|bytes| bytes.ends_with(b"/")) {
            return SymlinkMode::Follow;
        }
        SymlinkMode::from_follow(
            flags & libc::O_NOFOLLOW == 0 && (flags & CREAT_EXCL) != CREAT_EXCL,
        )
    }

    fn open_flag_names(flags: i32) -> Vec<&'static str> {
        let mut names = vec![match flags & libc::O_ACCMODE {
            libc::O_WRONLY => "O_WRONLY",
            libc::O_RDWR => "O_RDWR",
            _ => "O_RDONLY",
        }];
        for (flag, name) in [
            (libc::O_CREAT, "O_CREAT"),
            (libc::O_EXCL, "O_EXCL"),
            (libc::O_TRUNC, "O_TRUNC"),
            (libc::O_APPEND, "O_APPEND"),
            (libc::O_DIRECTORY, "O_DIRECTORY"),
            (libc::O_NOFOLLOW, "O_NOFOLLOW"),
            (libc::O_PATH, "O_PATH"),
        ] {
            if flags & flag != 0 {
                names.push(name);
            }
        }
        names
    }

    pub(super) fn xattr_access(syscall: Sysno) -> Access {
        if matches!(
            syscall,
            Sysno::getxattr
                | Sysno::lgetxattr
                | Sysno::fgetxattr
                | Sysno::listxattr
                | Sysno::llistxattr
                | Sysno::flistxattr
        ) {
            Access::Read
        } else {
            Access::Write
        }
    }

    pub(super) fn xattr_path(syscall: Sysno, path: &'a HostCString) -> Self {
        let access = Self::xattr_access(syscall);
        let trailing_slash = path.as_bytes().is_some_and(|bytes| bytes.ends_with(b"/"));
        let follow = SymlinkMode::from_follow(
            trailing_slash
                || !matches!(
                    syscall,
                    Sysno::lsetxattr | Sysno::lgetxattr | Sysno::llistxattr | Sysno::lremovexattr
                ),
        );
        Self::Access(Target::Path(DirBase::Cwd, path, follow), access)
    }
}

impl Denials {
    /// Refuses an access the policy denied, reporting it when requested.
    ///
    /// Answers with the status to hand back, or `None` when a responder granted
    /// the access and the syscall is to be forwarded.
    pub(super) fn refuse(
        &self,
        policy: &Policy,
        syscall: Sysno,
        denial: policy::Denial,
        flags: Vec<&'static str>,
    ) -> Option<Errno> {
        let query = denial.query;
        let denial = Denial::Filesystem(FilesystemDenial {
            operation: denial.access.into(),
            path: denial.path,
            requested_path: denial.requested_path,
            syscall: syscall.name(),
            flags,
            reason: denial.reason,
            process: policy.process_context(),
        });
        if query.can_query() {
            match self.query(&denial) {
                QueryOutcome::Allowed => return None,
                QueryOutcome::Cancelled => return Some(policy::DENIED),
                QueryOutcome::Denied => {}
            }
        }
        self.record(&denial);
        Some(policy::DENIED)
    }

    /// Reports a network operation the policy denied.
    pub(super) fn deny_network(
        &self,
        policy: &Policy,
        operation: NetworkOperation,
        target: OsString,
    ) {
        self.record(&Denial::network(
            operation,
            target,
            policy.process_context(),
        ));
    }

    pub(super) fn is_cached_allow(&self, access: Access, path: &std::path::Path) -> bool {
        let subject = QuerySubject::filesystem(access.into(), path);
        self.lock_query().approvals.get(&subject) == Some(ReplyAction::Allow)
    }

    /// An unnamed temporary file inherits its directory's approval only
    /// while the operation targets the live, still-unlinked descriptor.
    pub(super) fn inherits_tmpfile_allow(
        &self,
        policy: &Policy,
        denial: &policy::Denial,
        fd: BorrowedFd<'_>,
    ) -> bool {
        let Some(parent) = denial.path.parent() else {
            return false;
        };
        if !denial.query.can_query() || !self.is_cached_allow(denial.access, parent) {
            return false;
        }
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        flags >= 0
            && flags & libc::O_TMPFILE == libc::O_TMPFILE
            && nix::sys::stat::fstat(fd).is_ok_and(|stat| stat.st_nlink == 0)
            && policy
                .denial_at(
                    DirBase::Cwd,
                    parent,
                    denial.access,
                    SymlinkMode::Follow,
                    Missing::Rules,
                )
                .is_some_and(|parent_denial| parent_denial.reason == denial.reason)
    }

    /// Refuses the access `request` names, unless the policy grants it.
    pub(super) fn refuse_target(
        &self,
        policy: &Policy,
        registers: &Regs,
        request: Request<'_>,
    ) -> Option<Errno> {
        let syscall = registers.syscall()?;
        let check_descriptor = |dir: DirBase<'_>, denial: policy::Denial| {
            if let DirBase::Pinned(fd) = dir
                && self.inherits_tmpfile_allow(policy, &denial, fd)
            {
                return None;
            }
            self.refuse(policy, syscall, denial, Vec::new())
        };
        match request {
            Request::Access(Target::Path(_, path, _), _)
            | Request::Probe(Target::Path(_, path, _), _)
            | Request::Open { path, .. }
                if path.as_path().as_os_str().is_empty() =>
            {
                None
            }
            Request::Access(Target::Descriptor(dir), access) => {
                check_descriptor(dir, policy.descriptor_denial_at(dir, access)?)
            }
            Request::Probe(Target::Descriptor(dir), flags) => policy
                .descriptor_open_denials_at(dir, flags)
                .into_iter()
                .find_map(|denial| check_descriptor(dir, denial)),
            Request::Access(Target::Path(dir, path, follow), access) => {
                let missing = match access {
                    Access::Read => Missing::Kernel,
                    Access::Write => Missing::Rules,
                };
                let denial = policy.denial_at(dir, path.as_path(), access, follow, missing)?;
                self.refuse(policy, syscall, denial, Vec::new())
            }
            Request::Probe(Target::Path(dir, path, follow), flags) => policy
                .open_denials_at(
                    dir,
                    path.as_path(),
                    flags,
                    follow,
                    ResolveFlags::empty(),
                    Missing::Kernel,
                )
                .into_iter()
                .find_map(|denial| self.refuse(policy, syscall, denial, Vec::new())),
            Request::Open {
                dir,
                path,
                follow,
                flags,
                resolve,
            } => {
                let missing = if flags & libc::O_CREAT == 0 {
                    Missing::Kernel
                } else {
                    Missing::Rules
                };
                policy
                    .open_denials_at(dir, path.as_path(), flags, follow, resolve, missing)
                    .into_iter()
                    .find_map(|denial| {
                        self.refuse(policy, syscall, denial, Request::open_flag_names(flags))
                    })
            }
        }
    }
}
