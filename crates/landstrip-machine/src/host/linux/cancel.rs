// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The outer supervisor interrupts blocked guest syscalls without reserving a
//! signal or unwinding a Rust worker. Exec first attaches every worker, then
//! requests cancellation; each worker detaches before acknowledging retirement.
//! The syscall return label distinguishes guest operations from Rust/libc's own
//! synchronization, which must remain usable until workers return and join.
//!
//! The supervisor also watches the exit of each thread with a robust list,
//! without tracing its syscalls, to release the guest locks of a thread
//! killed by a fatal signal. A retiring worker then keeps its watch.
use super::ErrnoExt;
use super::fds::{BrokerHandle, GuestFd};
use super::payload::RANDOM_SIZE;
use super::robust::{NativeHead, RobustMirror};
use anyhow::{Context, Result, bail};
use landstrip_linux::process::ProcessStatus;
use landstrip_linux::remote_memory::RemoteMemory;
use landstrip_sandbox::sync::MutexExt;
use linux_raw_sys::general::{FUTEX_PRIVATE_FLAG, FUTEX_WAKE};
use linux_raw_sys::ptrace::{
    PTRACE_GET_SYSCALL_INFO, PTRACE_SYSCALL_INFO_ENTRY, PTRACE_SYSCALL_INFO_EXIT,
    PTRACE_SYSCALL_INFO_NONE, ptrace_syscall_info,
};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recv, recvmsg, sendmsg};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use syscalls::{Errno, Sysno};
use zerocopy::IntoBytes;

#[cfg_attr(target_arch = "aarch64", path = "../arch/arm64/cancel.rs")]
#[cfg_attr(target_arch = "x86_64", path = "../arch/x64/cancel.rs")]
mod arch;

const KVM_RUN: nix::sys::ioctl::ioctl_num_type = nix::request_code_none!(kvm_bindings::KVMIO, 0x80);
const FUTEX_OPCODE_MASK: u64 = (FUTEX_PRIVATE_FLAG - 1) as u64;
// PTRACE_O_TRACESYSGOOD adds bit 7 to the syscall-stop signal.
const SYSCALL_STOP_SIGNAL: i32 = libc::SIGTRAP | 0x80;

struct SyscallStop {
    tid: i32,
    regs: libc::user_regs_struct,
    pc: u64,
    number: u64,
    arg1: u64,
    result: u64,
}

unsafe extern "C" {
    fn landstrip_broker_syscall(number: libc::c_long, arguments: *const u64) -> usize;
    fn landstrip_broker_syscall_return();
}

pub(super) struct PendingClient {
    request: UnixDatagram,
    response: UnixDatagram,
    reply: UnixDatagram,
}

impl PendingClient {
    pub(super) fn relocate_above(self) -> Result<Client> {
        let relocate = |sock: UnixDatagram| -> io::Result<BrokerHandle<UnixDatagram>> {
            GuestFd::relocate_above(OwnedFd::from(sock))
                .map(|fd| fd.map_same_fd(UnixDatagram::from))
        };
        Ok(Client {
            request: relocate(self.request)?,
            response: Mutex::new(relocate(self.response)?),
            reply: relocate(self.reply)?,
        })
    }
}

pub(super) struct Client {
    request: BrokerHandle<UnixDatagram>,
    response: Mutex<BrokerHandle<UnixDatagram>>,
    reply: BrokerHandle<UnixDatagram>,
}

struct Trace {
    process: i32,
    reply: Option<UnixDatagram>,
    /// Present while exec cancellation traces the syscalls of this thread.
    cancel: Option<Cancel>,
    /// Namespace TID of a guest robust list owner watched until exit.
    watch: Option<u64>,
    /// Set once `PTRACE_EVENT_EXIT` has been observed for this thread.
    exiting: bool,
    /// Set when tracing of this thread is being torn down asynchronously.
    detaching: bool,
}

struct Cancel {
    return_pc: u64,
    cancelling: bool,
    skipped: bool,
}

pub(super) struct Supervisor {
    socket: UnixDatagram,
    traced: BTreeMap<i32, Trace>,
    root: i32,
    exited: Option<i32>,
}

impl Client {
    pub(super) fn pair() -> Result<(UnixDatagram, PendingClient)> {
        let (server, request) = UnixDatagram::pair()?;
        let enabled: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&raw const enabled).cast(),
                libc::socklen_t::try_from(std::mem::size_of_val(&enabled))?,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("enable cancellation credentials");
        }
        let (response, reply) = UnixDatagram::pair()?;
        Ok((
            server,
            PendingClient {
                request,
                response,
                reply,
            },
        ))
    }

    fn socket_pair() -> Result<(BrokerHandle<UnixDatagram>, BrokerHandle<UnixDatagram>)> {
        let _fd_lock = GuestFd::read_fd_table();
        let (left, right) = UnixDatagram::pair()?;
        Ok((
            GuestFd::relocate_above(OwnedFd::from(left))?.map_same_fd(UnixDatagram::from),
            GuestFd::relocate_above(OwnedFd::from(right))?.map_same_fd(UnixDatagram::from),
        ))
    }

    pub(super) fn release_forked_fds(&self) {
        self.request.close_for_forked_parent();
        if let Ok(response) = self.response.try_lock() {
            response.close_for_forked_parent();
        }
        self.reply.close_for_forked_parent();
    }

    pub(super) fn child_clone(&self) -> Result<Self> {
        let request =
            GuestFd::duplicate_above(self.request.as_raw_fd())?.map_same_fd(UnixDatagram::from);
        let (response, reply) = Self::socket_pair()?;
        Ok(Self {
            request,
            response: Mutex::new(response),
            reply,
        })
    }

    pub(super) fn exec_descriptors(
        &self,
        inherited: &mut super::handoff::Inherited,
    ) -> Result<[libc::c_int; 3]> {
        let response = self.response.lock_ignore_poison();
        Ok([
            inherited.keep(self.request.as_fd())?,
            inherited.keep(response.as_fd())?,
            inherited.keep(self.reply.as_fd())?,
        ])
    }

    pub(super) fn from_exec(
        [request, response, reply]: [libc::c_int; 3],
        floor: libc::c_int,
    ) -> Result<Self> {
        use super::handoff::Inherited;
        Ok(Self {
            request: Inherited::adopt(request, floor)?.map_same_fd(UnixDatagram::from),
            response: Mutex::new(
                Inherited::adopt(response, floor)?.map_same_fd(UnixDatagram::from),
            ),
            reply: Inherited::adopt(reply, floor)?.map_same_fd(UnixDatagram::from),
        })
    }

    pub(super) fn invoke(syscall: Sysno, arguments: &[u64; 6]) -> std::result::Result<u64, Errno> {
        Errno::from_ret(unsafe {
            landstrip_broker_syscall(libc::c_long::from(syscall.id()), arguments.as_ptr())
        })
        .map(|value| value as u64)
    }

    pub(super) fn request(&self, request: Request<'_>) -> Result<()> {
        let mut status = [0; size_of::<i32>()];
        match request {
            Request::Attach(tids) => {
                let pc = landstrip_broker_syscall_return as *const () as u64;
                self.exchange(Request::TAG_ATTACH, &[pc], tids, &mut status)
            }
            Request::Interrupt => self.exchange(Request::TAG_INTERRUPT, &[], &[], &mut status),
            Request::Retire(tid) => self.exchange(Request::TAG_RETIRE, &[tid], &[], &mut status),
            Request::WatchRobust(tid) => {
                self.exchange(Request::TAG_WATCH_ROBUST, &[tid], &[], &mut status)
            }
        }
        .context("cancel guest workers")
    }

    pub(super) fn at_random(&self) -> Result<[u8; RANDOM_SIZE]> {
        let mut bytes = [0; RANDOM_SIZE];
        self.exchange(Request::TAG_RANDOM, &[], &[], &mut bytes)
            .context("request AT_RANDOM bytes")?;
        Ok(bytes)
    }

    pub(super) fn robust_head(&self, tid: i32) -> Result<u64, Errno> {
        let head = RobustMirror::native_head(tid)?;
        if head == 0 {
            return Ok(0);
        }
        let arguments = [u64::from(tid.cast_unsigned()), head];
        let mut bytes = [0; 8];
        self.exchange(Request::TAG_QUERY_ROBUST, &arguments, &[], &mut bytes)
            .map_err(|error| {
                error
                    .downcast_ref::<io::Error>()
                    .map_or(Errno::EIO, |e| Errno::from_io(e, Errno::EIO))
            })?;
        Ok(u64::from_ne_bytes(bytes))
    }

    // Serialize the entire exchange, including deferred retirement replies.
    // A data reply is always longer than the four-byte errno.
    fn exchange(&self, tag: u8, arguments: &[u64], tids: &[u64], reply: &mut [u8]) -> Result<()> {
        let message = [
            IoSlice::new(std::slice::from_ref(&tag)),
            IoSlice::new(arguments.as_bytes()),
            IoSlice::new(tids.as_bytes()),
        ];
        let response = self.response.lock_ignore_poison();
        let descriptors = [self.reply.as_raw_fd()];
        let length = sendmsg::<()>(
            self.request.as_raw_fd(),
            &message,
            &[ControlMessage::ScmRights(&descriptors)],
            MsgFlags::empty(),
            None,
        )?;
        if length != message.iter().map(|part| part.len()).sum::<usize>() {
            bail!("short supervisor request");
        }
        // MSG_TRUNC reports the full datagram length even for a status buffer.
        let length = loop {
            match recv(response.as_raw_fd(), reply, MsgFlags::MSG_TRUNC) {
                Err(nix::errno::Errno::EINTR) => {}
                result => break result.map_err(io::Error::from)?,
            }
        };
        if length == size_of::<i32>() {
            let errno = i32::from_ne_bytes(reply[..length].try_into()?);
            if errno != 0 {
                return Err(Errno::new(errno).into_io().into());
            }
        }
        if length != reply.len() {
            bail!("invalid supervisor reply length");
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Request<'a> {
    Attach(&'a [u64]),
    Interrupt,
    Retire(u64),
    WatchRobust(u64),
}

#[derive(Clone, Copy)]
enum Command<'a> {
    Attach { return_pc: u64, tids: &'a [u64] },
    Interrupt,
    Retire(u64),
    WatchRobust(u64),
}

impl Request<'_> {
    const TAG_ATTACH: u8 = 0;
    const TAG_INTERRUPT: u8 = 1;
    const TAG_RETIRE: u8 = 2;
    const TAG_WATCH_ROBUST: u8 = 3;
    const TAG_RANDOM: u8 = 4;
    const TAG_QUERY_ROBUST: u8 = 5;
}

impl<'a> Command<'a> {
    fn decode(tag: u8, arguments: &'a [u64]) -> Result<Self> {
        match (tag, arguments) {
            (Request::TAG_ATTACH, &[return_pc, ref tids @ ..]) => {
                Ok(Self::Attach { return_pc, tids })
            }
            (Request::TAG_INTERRUPT, []) => Ok(Self::Interrupt),
            (Request::TAG_RETIRE, &[tid]) => Ok(Self::Retire(tid)),
            (Request::TAG_WATCH_ROBUST, &[tid]) => Ok(Self::WatchRobust(tid)),
            _ => bail!("invalid cancellation operation or arguments"),
        }
    }
}

impl Supervisor {
    pub(super) fn new(socket: UnixDatagram, root: i32) -> Self {
        Self {
            socket,
            root,
            traced: BTreeMap::new(),
            exited: None,
        }
    }
    pub(super) fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.socket.as_fd()
    }

    pub(super) fn take_exit(&mut self) -> Option<i32> {
        self.exited.take()
    }

    fn ptrace(request: impl Into<i64>, tid: i32, data: usize) -> io::Result<()> {
        let request = request.into().try_into().map_err(io::Error::other)?;
        if unsafe { libc::ptrace(request, tid, 0usize, data) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn is_esrch_errno(error: &io::Error) -> bool {
        error.raw_os_error() == Some(libc::ESRCH)
    }

    fn is_esrch(error: &anyhow::Error) -> bool {
        error
            .downcast_ref::<io::Error>()
            .is_some_and(Self::is_esrch_errno)
    }

    fn host_tid(pid: i32, tid: u64) -> Result<i32> {
        let tasks = std::path::Path::new("/proc")
            .join(pid.to_string())
            .join("task");
        let entries = match std::fs::read_dir(tasks) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Errno::ESRCH.into_io().into());
            }
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let Ok(status) = ProcessStatus::read(entry.path().join("status")) else {
                continue;
            };
            if status
                .namespace_id(b"NSpid:")
                .is_some_and(|id| u64::from(id.get()) == tid)
            {
                return Ok(entry.file_name().to_string_lossy().parse()?);
            }
        }
        Err(Errno::ESRCH.into_io().into())
    }

    pub(super) fn receive(&mut self, words: &mut [u64]) -> Result<()> {
        let mut tag = [0];
        let mut ancillary = nix::cmsg_space!(libc::ucred, [libc::c_int; 1]);
        let mut slices = [
            IoSliceMut::new(&mut tag),
            IoSliceMut::new(words.as_mut_bytes()),
        ];
        let msg = recvmsg::<()>(
            self.socket.as_raw_fd(),
            &mut slices,
            Some(&mut ancillary),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )?;
        let length = msg.bytes;
        let truncated = msg
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC);
        let mut pid = None;
        let mut reply = None;
        let mut multiple = false;
        for cmsg in msg.cmsgs()? {
            match cmsg {
                ControlMessageOwned::ScmCredentials(cred) => pid = Some(cred.pid()),
                ControlMessageOwned::ScmRights(fds) => {
                    for fd in fds {
                        // Take ownership of every descriptor, including surplus ones.
                        multiple |= reply.replace(unsafe { OwnedFd::from_raw_fd(fd) }).is_some();
                    }
                }
                _ => {}
            }
        }
        let pid = pid.context("missing cancellation credentials")?;
        if truncated || multiple || length == 0 || !(length - 1).is_multiple_of(size_of::<u64>()) {
            bail!("invalid cancellation request");
        }
        let reply = UnixDatagram::from(reply.context("missing cancellation reply socket")?);
        let [tag] = tag;
        let arguments = &words[..(length - 1) / size_of::<u64>()];
        // RNG failures must not tear down the sender's cancellation or exit watches.
        if tag == Request::TAG_RANDOM {
            if !arguments.is_empty() {
                return Self::respond(&reply, libc::EINVAL);
            }
            let mut bytes = [0; RANDOM_SIZE];
            if let Err(error) = getrandom::fill(&mut bytes) {
                tracing::error!(%error, "generate AT_RANDOM bytes");
                return Self::respond(&reply, libc::EIO);
            }
            return Self::send_reply(&reply, &bytes);
        }
        if tag == Request::TAG_QUERY_ROBUST {
            let &[tid, head] = arguments else {
                return Self::respond(&reply, libc::EINVAL);
            };
            let owner = self
                .traced
                .iter()
                .find(|(_, trace)| trace.watch == Some(tid));
            let value = match owner {
                Some((&host, _)) => match RobustMirror::query(host, head) {
                    Ok(value) => value,
                    Err(error) => return Self::respond(&reply, error.into_raw()),
                },
                None => 0,
            };
            return Self::send_reply(&reply, &value.to_ne_bytes());
        }
        let result = Command::decode(tag, arguments).and_then(|command| self.command(command, pid));
        match result {
            Ok(Some(host)) => {
                self.traced
                    .get_mut(&host)
                    .context("missing retiring worker")?
                    .reply = Some(reply);
            }
            Ok(None) => Self::respond(&reply, 0)?,
            Err(error) => {
                self.detach_process(pid)?;
                Self::respond(
                    &reply,
                    error
                        .downcast_ref::<io::Error>()
                        .and_then(io::Error::raw_os_error)
                        .unwrap_or(libc::EIO),
                )?;
            }
        }
        Ok(())
    }

    fn respond(socket: &UnixDatagram, errno: i32) -> Result<()> {
        Self::send_reply(socket, &errno.to_ne_bytes())
    }

    fn send_reply(socket: &UnixDatagram, bytes: &[u8]) -> Result<()> {
        match socket.send(bytes) {
            Ok(length) if length == bytes.len() => Ok(()),
            Ok(_) => bail!("short supervisor reply"),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ECONNREFUSED | libc::EPIPE | libc::ENOTCONN)
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Traces `host`, which may already be traced for the other purpose.
    fn trace(&mut self, pid: i32, host: i32) -> Result<&mut Trace> {
        Ok(match self.traced.entry(host) {
            Entry::Occupied(trace) => trace.into_mut(),
            Entry::Vacant(vacant) => {
                Self::ptrace(
                    libc::PTRACE_SEIZE,
                    host,
                    (libc::PTRACE_O_TRACESYSGOOD
                        | libc::PTRACE_O_TRACEEXIT
                        | libc::PTRACE_O_TRACEEXEC) as usize,
                )?;
                vacant.insert(Trace {
                    process: pid,
                    reply: None,
                    cancel: None,
                    watch: None,
                    exiting: false,
                    detaching: false,
                })
            }
        })
    }

    fn command(&mut self, command: Command<'_>, pid: i32) -> Result<Option<i32>> {
        self.progress()?;
        match command {
            Command::Attach { return_pc, tids } => {
                for tid in tids {
                    let host = match Self::host_tid(pid, *tid) {
                        Ok(host) => host,
                        Err(error) if Self::is_esrch(&error) => continue,
                        Err(error) => return Err(error),
                    };
                    match self.trace(pid, host) {
                        Ok(trace) => {
                            if !trace.exiting && !trace.detaching {
                                trace.cancel.get_or_insert(Cancel {
                                    return_pc,
                                    cancelling: false,
                                    skipped: false,
                                });
                            }
                        }
                        Err(error) if Self::is_esrch(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Command::Interrupt => {
                for (&tid, trace) in &mut self.traced {
                    if trace.process != pid || trace.exiting || trace.detaching {
                        continue;
                    }
                    let Some(cancel) = trace.cancel.as_mut() else {
                        continue;
                    };
                    cancel.cancelling = true;
                    match Self::ptrace(libc::PTRACE_INTERRUPT, tid, 0) {
                        Err(error) if Self::is_esrch_errno(&error) => {}
                        result => result?,
                    }
                }
            }
            Command::Retire(tid) => {
                let host = match Self::host_tid(pid, tid) {
                    Ok(host) => host,
                    Err(error) if Self::is_esrch(&error) => return Ok(None),
                    Err(error) => return Err(error),
                };
                if self
                    .traced
                    .get(&host)
                    .is_some_and(|trace| !trace.exiting && !trace.detaching)
                {
                    match Self::ptrace(libc::PTRACE_INTERRUPT, host, 0) {
                        Ok(()) => return Ok(Some(host)),
                        Err(error) if Self::is_esrch_errno(&error) => {
                            return Ok(None);
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            Command::WatchRobust(tid) => {
                let host = match Self::host_tid(pid, tid) {
                    Ok(host) => host,
                    Err(error) if Self::is_esrch(&error) => return Ok(None),
                    Err(error) => return Err(error),
                };
                match self.trace(pid, host) {
                    Ok(trace) => {
                        if !trace.detaching {
                            trace.watch = Some(tid);
                        }
                    }
                    Err(error) if Self::is_esrch(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(None)
    }

    fn detach_process(&mut self, pid: i32) -> Result<()> {
        for (&tid, trace) in &mut self.traced {
            if trace.process != pid {
                continue;
            }
            trace.cancel = None;
            trace.watch = None;
            trace.detaching = true;
            if !trace.exiting {
                match Self::ptrace(libc::PTRACE_INTERRUPT, tid, 0) {
                    Ok(()) => {}
                    Err(error) if Self::is_esrch_errno(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        self.progress()
    }

    pub(super) fn progress(&mut self) -> Result<()> {
        let tids = self.traced.keys().copied().collect::<Vec<_>>();
        for tid in tids {
            loop {
                let mut status = 0;
                let rc =
                    unsafe { libc::waitpid(tid, &raw mut status, libc::__WALL | libc::WNOHANG) };
                if rc == 0 {
                    break;
                }
                if rc < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if error.raw_os_error() == Some(libc::ECHILD) {
                        self.traced.remove(&tid);
                        break;
                    }
                    return Err(error.into());
                }
                if !libc::WIFSTOPPED(status) {
                    self.traced.remove(&tid);
                    if tid == self.root {
                        self.exited = Some(status);
                    }
                    break;
                }
                if !self.handle_stopped(tid, status)? {
                    break;
                }
            }
        }
        Ok(())
    }

    fn handle_stopped(&mut self, tid: i32, status: i32) -> Result<bool> {
        let event = status >> 16;
        if event == libc::PTRACE_EVENT_EXEC {
            if let Some(trace) = self.traced.get_mut(&tid) {
                trace.exiting = false;
                trace.detaching = false;
                trace.cancel = None;
                trace.watch = None;
                if let Some(reply) = trace.reply.take() {
                    Self::respond(&reply, 0)?;
                }
            }
            self.resume_alive(tid, 0)?;
            return Ok(true);
        }
        if event == libc::PTRACE_EVENT_EXIT {
            let watch = if let Some(trace) = self.traced.get_mut(&tid) {
                trace.exiting = true;
                if let Some(reply) = trace.reply.take() {
                    Self::respond(&reply, 0)?;
                }
                trace.watch.is_some()
            } else {
                false
            };
            if watch {
                Self::release_robust_list(tid);
            }
            self.resume_alive(tid, 0)?;
            return Ok(true);
        }
        if self.traced.get(&tid).is_some_and(|trace| trace.detaching) {
            if let Some(reply) = self.traced.get_mut(&tid).and_then(|t| t.reply.take()) {
                Self::respond(&reply, libc::EIO)?;
            }
            return match Self::ptrace(libc::PTRACE_DETACH, tid, 0) {
                Ok(()) => {
                    self.traced.remove(&tid);
                    Ok(false)
                }
                Err(error) if Self::is_esrch_errno(&error) => Ok(true),
                Err(error) => Err(error.into()),
            };
        }
        if self.traced[&tid].reply.is_some() {
            return self.complete_retirement(tid);
        }
        let signal = libc::WSTOPSIG(status);
        if event == libc::PTRACE_EVENT_STOP
            && self.traced[&tid].cancel.is_none()
            && matches!(
                signal,
                libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
            )
        {
            // Keep a group-stop until `SIGCONT`.
            match Self::ptrace(libc::PTRACE_LISTEN, tid, 0) {
                Ok(()) => return Ok(true),
                Err(error) if Self::is_esrch_errno(&error) => return Ok(true),
                Err(error) => return Err(error.into()),
            }
        }
        if signal == SYSCALL_STOP_SIGNAL || event == libc::PTRACE_EVENT_STOP {
            if let Some(cancel) = self
                .traced
                .get_mut(&tid)
                .and_then(|trace| trace.cancel.as_mut())
                .filter(|cancel| cancel.cancelling)
            {
                let phase = match Self::syscall_phase(tid) {
                    Ok(phase) => phase,
                    Err(error) if Self::is_esrch(&error) => return Ok(true),
                    Err(error) => return Err(error),
                };
                match Self::interrupt_syscall(tid, phase, cancel) {
                    Ok(skipped) => cancel.skipped = skipped,
                    Err(error) if Self::is_esrch(&error) => return Ok(true),
                    Err(error) => return Err(error),
                }
            }
            self.resume_alive(tid, 0)?;
        } else {
            self.resume_alive(tid, signal)?;
        }
        Ok(true)
    }

    fn complete_retirement(&mut self, tid: i32) -> Result<bool> {
        let trace = self
            .traced
            .get_mut(&tid)
            .context("missing retiring worker")?;
        let reply = trace.reply.take().context("missing retirement reply")?;
        if trace.watch.is_some() {
            trace.cancel = None;
            return match Self::ptrace(libc::PTRACE_CONT, tid, 0) {
                Ok(()) => {
                    Self::respond(&reply, 0)?;
                    Ok(true)
                }
                Err(error) if Self::is_esrch_errno(&error) => {
                    Self::respond(&reply, 0)?;
                    Ok(true)
                }
                Err(error) => Err(error.into()),
            };
        }
        match Self::ptrace(libc::PTRACE_DETACH, tid, 0) {
            Ok(()) => {
                self.traced.remove(&tid);
                Self::respond(&reply, 0)?;
                Ok(false)
            }
            Err(error) if Self::is_esrch_errno(&error) => {
                Self::respond(&reply, 0)?;
                Ok(true)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn resume_alive(&self, tid: i32, signal: i32) -> Result<()> {
        match self.resume(tid, signal) {
            Ok(()) => Ok(()),
            Err(error) if Self::is_esrch(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn resume(&self, tid: i32, signal: i32) -> Result<()> {
        let request = if self.traced[&tid].cancel.is_some() {
            libc::PTRACE_SYSCALL
        } else {
            libc::PTRACE_CONT
        };
        Ok(Self::ptrace(request, tid, usize::try_from(signal)?)?)
    }

    /// Mirrors the guest robust list of a thread stopped at exit into its
    /// native list. Like the kernel, it silently gives up on any failure.
    fn release_robust_list(tid: i32) {
        let Ok(native) = RobustMirror::native_head(tid) else {
            return;
        };
        if native == 0 {
            return;
        }
        let Ok(address) = usize::try_from(native) else {
            return;
        };
        let memory = RemoteMemory::new(tid);
        let mut head = NativeHead::default();
        if memory.read(address, head.as_mut_bytes()) != Ok(size_of::<NativeHead>()) {
            return;
        }
        let read = |address: u64| {
            let mut word = 0u64;
            let copied = memory.read(usize::try_from(address).ok()?, word.as_mut_bytes());
            (copied == Ok(size_of::<u64>())).then_some(word)
        };
        for (address, value) in head.exit_writes(native, read) {
            let Ok(address) = usize::try_from(address) else {
                return;
            };
            if memory.write(address, value.as_bytes()) != Ok(size_of::<u64>()) {
                return;
            }
        }
    }

    fn syscall_phase(tid: i32) -> Result<u32> {
        let mut info = [0u8; size_of::<ptrace_syscall_info>()];
        let request = i64::from(PTRACE_GET_SYSCALL_INFO).try_into()?;
        // SAFETY: the writable buffer is sized for the kernel's syscall info.
        let result = unsafe { libc::ptrace(request, tid, info.len(), info.as_mut_ptr()) };
        if result < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(u32::from(
            info[std::mem::offset_of!(ptrace_syscall_info, op)],
        ))
    }

    fn interrupt_syscall(tid: i32, phase: u32, cancel: &Cancel) -> Result<bool> {
        let stop = SyscallStop::read(tid)?;
        let broker = stop.pc == cancel.return_pc;
        let kvm =
            stop.number == Sysno::ioctl as u64 && stop.arg1 == u64::from(u32::try_from(KVM_RUN)?);
        let futex_wake = (stop.number == Sysno::futex as u64
            && stop.arg1 & FUTEX_OPCODE_MASK == u64::from(FUTEX_WAKE))
            || stop.number == Sysno::futex_wake as u64;
        let eligible = (broker && !futex_wake) || kvm;
        let restarting = matches!(
            usize::try_from(stop.result).map(Errno::from_ret),
            Ok(Err(Errno::ERESTARTSYS
                | Errno::ERESTARTNOINTR
                | Errno::ERESTARTNOHAND
                | Errno::ERESTART_RESTARTBLOCK))
        );
        if phase == PTRACE_SYSCALL_INFO_EXIT && cancel.skipped
            || eligible && (phase == PTRACE_SYSCALL_INFO_ENTRY || restarting)
        {
            stop.interrupt()?;
        }
        Ok(if phase == PTRACE_SYSCALL_INFO_NONE {
            cancel.skipped
        } else {
            eligible && phase == PTRACE_SYSCALL_INFO_ENTRY
        })
    }
}
