// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::host::linux::container::error::BrokerError;
use crate::host::linux::container::network::{
    NetBroker, SocketInfo, SocketKind, TargetSocket, USER_MMSGHDR_BYTES, ip_endpoint,
};
use crate::host::linux::container::process::{MissingTarget, TargetFilesystem, TargetProcess};
use crate::host::linux::container::procfs::{OpenHow, ProcFd, ProcPath};
use crate::host::linux::container::supervise::{Denials, SyscallClass};
use crate::host::linux::denial::{Denial, QueryPermission, QuerySubject};
use crate::host::linux::path_resolution::SymlinkMode;
use crate::policy::DenialReason;
use crate::policy::settings::{SandboxNetwork, Settings};
use crate::protocol::monitor::{
    FilesystemDenial, FilesystemOperation, NetworkOperation, ProcessContext, ReplyAction,
};
use crate::protocol::socket::Socket;
use crate::selftest::context::{MonitorRecord, SandboxContext};
use crate::selftest::machine::Require;
use crate::selftest::state::robust_remove;
use hegel::{TestCase, generators as gs};
use nix::sys::signal::Signal;
use nix::sys::wait::WaitStatus;
use nix::unistd::Pid;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use syscalls::Errno;

const PAGE: usize = 4096;

struct ScratchRoot(PathBuf);

impl ScratchRoot {
    fn new(prefix: &str) -> Self {
        let raw =
            SandboxContext::scratch_root().join(format!("{prefix}-{}", SandboxContext::next_id()));
        fs::create_dir_all(&raw).require("create container scratch");
        let canonical = fs::canonicalize(&raw).require("canonicalize container scratch");
        Self(canonical)
    }
}

impl Drop for ScratchRoot {
    fn drop(&mut self) {
        let _ = robust_remove(&self.0);
    }
}

struct GuardedArena {
    ptr: *mut u8,
    total_len: usize,
}

impl GuardedArena {
    fn new() -> Self {
        let rw_len = 2 * PAGE;
        let total_len = 3 * PAGE;
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(raw, libc::MAP_FAILED);
        let rc = unsafe { libc::mprotect(raw, rw_len, libc::PROT_READ | libc::PROT_WRITE) };
        assert_eq!(rc, 0);
        Self {
            ptr: raw.cast::<u8>(),
            total_len,
        }
    }

    fn rw_end(&self) -> usize {
        self.ptr.addr() + 2 * PAGE
    }

    fn write_at(&mut self, offset: usize, bytes: &[u8]) -> usize {
        assert!(offset + bytes.len() <= 2 * PAGE);
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(offset), bytes.len());
        }
        self.ptr.addr() + offset
    }
}

impl Drop for GuardedArena {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr.cast(), self.total_len);
        }
    }
}

fn raw_sockaddr_v4(ip: [u8; 4], port: u16, extra_len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; mem::size_of::<libc::sockaddr_in>() + extra_len];
    let fam = libc::sa_family_t::try_from(libc::AF_INET).unwrap_or(0);
    buf[0..2].copy_from_slice(&fam.to_ne_bytes());
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[4..8].copy_from_slice(&ip);
    buf
}

fn raw_sockaddr_v6(ip: [u8; 16], port: u16, extra_len: usize) -> Vec<u8> {
    let mut buf = vec![0_u8; mem::size_of::<libc::sockaddr_in6>() + extra_len];
    let fam = libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or(0);
    buf[0..2].copy_from_slice(&fam.to_ne_bytes());
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[8..24].copy_from_slice(&ip);
    buf
}

fn draw_sample_denial(tc: &TestCase) -> Denial {
    let slot = tc.draw(gs::integers::<u8>().min_value(0).max_value(5));
    let process = ProcessContext {
        pid: 42,
        exe: None,
        cwd: None,
    };
    match slot {
        0..=3 => Denial::Filesystem(FilesystemDenial {
            operation: if slot.is_multiple_of(2) {
                FilesystemOperation::Read
            } else {
                FilesystemOperation::Write
            },
            path: PathBuf::from(if slot < 2 { "/work/a" } else { "/work/b" }),
            requested_path: PathBuf::from(if slot < 2 { "/work/a" } else { "/work/b" }),
            syscall: "openat",
            flags: vec!["O_RDONLY"],
            reason: if slot == 0 {
                DenialReason::AllowMiss
            } else {
                DenialReason::DenyMatch
            },
            process,
        }),
        4 => Denial::Network(NetworkOperation::Connect, "1.1.1.1:443".into(), process),
        _ => Denial::Network(NetworkOperation::Bind, "0.0.0.0:8080".into(), process),
    }
}

struct DenialsModel<'a> {
    sut: Denials<'a>,
    query_enabled: bool,
    next_query_id: u64,
    decisions: HashMap<QuerySubject, ReplyAction>,
    seen: HashSet<Denial>,
}

impl<'a> DenialsModel<'a> {
    fn new(monitor_socket: &'a Socket) -> Self {
        Self {
            sut: Denials::new(Some(monitor_socket)),
            query_enabled: true,
            next_query_id: 1,
            decisions: HashMap::new(),
            seen: HashSet::new(),
        }
    }

    fn verify_chain(&mut self, items: Vec<(Denial, bool)>) {
        let actual = self.sut.evaluate_chain(
            items
                .iter()
                .map(|(denial, ask)| {
                    (
                        denial.clone(),
                        if *ask {
                            QueryPermission::Ask
                        } else {
                            QueryPermission::Final
                        },
                    )
                })
                .collect(),
        );
        let mut iter = items.into_iter();
        while let Some((denial, allow_query)) = iter.next() {
            let subject = denial.subject();
            if allow_query {
                match self.decisions.get(&subject).copied() {
                    Some(ReplyAction::Allow) => continue,
                    Some(ReplyAction::Deny) => {
                        self.seen.insert(denial);
                        assert_eq!(actual.err(), Some(BrokerError::PolicyDenied));
                        return;
                    }
                    None if self.query_enabled => {
                        let expected_id = self.next_query_id;
                        self.next_query_id += 1;
                        let expected_remaining: Vec<_> = iter.collect();
                        let decision = actual
                            .require("query notification")
                            .require("expected query outcome");
                        assert_eq!(decision.query_id.get(), expected_id);
                        assert_eq!(decision.subject, subject);
                        assert_eq!(decision.denial, denial);
                        assert_eq!(
                            decision
                                .remaining
                                .into_iter()
                                .map(|(denial, query)| (denial, query.can_query()))
                                .collect::<Vec<_>>(),
                            expected_remaining
                        );
                        return;
                    }
                    None => {}
                }
            }
            self.seen.insert(denial);
            assert_eq!(actual.err(), Some(BrokerError::PolicyDenied));
            return;
        }
        assert!(actual.require("continue notification").is_none());
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    reason = "Hegel state machine rules and invariants take TestCase by value"
)]
impl DenialsModel<'_> {
    #[rule]
    fn single_deny(&mut self, tc: TestCase) {
        let denial = draw_sample_denial(&tc);
        self.verify_chain(vec![(denial, tc.draw(gs::booleans()))]);
    }

    #[rule]
    fn two_step_chain(&mut self, tc: TestCase) {
        let d1 = draw_sample_denial(&tc);
        let q1 = tc.draw(gs::booleans());
        let d2 = draw_sample_denial(&tc);
        let q2 = tc.draw(gs::booleans());
        self.verify_chain(vec![(d1, q1), (d2, q2)]);
    }

    #[rule]
    fn cache_decision(&mut self, tc: TestCase) {
        let subject = draw_sample_denial(&tc).subject();
        let action = if tc.draw(gs::booleans()) {
            ReplyAction::Allow
        } else {
            ReplyAction::Deny
        };
        self.sut.cache_decision(subject.clone(), action);
        self.decisions.insert(subject, action);
    }

    #[rule]
    fn record_direct(&mut self, tc: TestCase) {
        let denial = draw_sample_denial(&tc);
        self.sut.record(denial.clone());
        self.seen.insert(denial);
    }

    #[rule(weight = 0.15)]
    fn disable_queries(&mut self, _tc: TestCase) {
        self.sut.disable_queries();
        self.query_enabled = false;
    }

    #[invariant]
    fn query_state_matches(&self, _tc: TestCase) {
        assert_eq!(self.sut.can_query(QueryPermission::Ask), self.query_enabled);
        assert!(!self.sut.can_query(QueryPermission::Final));
        assert_eq!(self.sut.control_fd().is_some(), self.query_enabled);
    }
}

pub fn check_procfs_paths_and_open_how(tc: &TestCase) {
    let fd = tc.draw(gs::integers::<i32>().min_value(0));
    let pid_raw = tc.draw(gs::integers::<i32>().min_value(1));
    let entry = tc.draw(gs::from_regex(r"[a-z]{1,10}(/[a-z]{1,10})?"));

    let self_path = ProcPath::self_fd(fd);
    let expected_self = format!("/proc/self/fd/{fd}");
    assert_eq!(self_path.as_path(), Path::new(&expected_self));
    assert_eq!(
        self_path.c_str().require("self c_str").to_bytes(),
        expected_self.as_bytes()
    );

    let pid_path = ProcPath::pid_entry(Pid::from_raw(pid_raw), &entry);
    let expected_pid = format!("/proc/{pid_raw}/{entry}");
    assert_eq!(pid_path.as_path(), Path::new(&expected_pid));
    assert_eq!(
        pid_path.c_str().require("pid c_str").to_bytes(),
        expected_pid.as_bytes()
    );

    let zero_pad = tc.draw(gs::integers::<usize>().min_value(0).max_value(32));
    let resolve = if tc.draw(gs::booleans()) {
        0_u64
    } else {
        0x04 | 0x08
    };
    let flags: u64 = (libc::O_RDONLY | libc::O_CLOEXEC).cast_unsigned().into();
    let mut buf = Vec::with_capacity(OpenHow::SIZE + zero_pad);
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&0_u64.to_ne_bytes());
    buf.extend_from_slice(&resolve.to_ne_bytes());
    buf.resize(OpenHow::SIZE + zero_pad, 0);

    let decoded = OpenHow::try_from(buf.as_slice()).require("valid open_how");
    assert_eq!(decoded.flags, flags);
    assert_eq!(decoded.mode, 0);
    assert_eq!(decoded.resolve, resolve);

    if zero_pad > 0 {
        let mut dirty = buf.clone();
        dirty[OpenHow::SIZE + zero_pad - 1] = 1;
        assert!(matches!(
            OpenHow::try_from(dirty.as_slice()),
            Err(BrokerError::SystemCall {
                errno: Errno::E2BIG
            })
        ));
    }
    let short_len = tc.draw(
        gs::integers::<usize>()
            .min_value(0)
            .max_value(OpenHow::SIZE - 1),
    );
    assert_eq!(
        OpenHow::try_from(&buf[..short_len]).err(),
        Some(BrokerError::InvalidAddress)
    );
    let mut invalid_mode = [0_u8; OpenHow::SIZE];
    invalid_mode[0..8].copy_from_slice(&flags.to_ne_bytes());
    invalid_mode[8..16].copy_from_slice(&0o644_u64.to_ne_bytes());
    assert!(matches!(
        OpenHow::try_from(invalid_mode.as_slice()),
        Err(BrokerError::SystemCall {
            errno: Errno::EINVAL
        })
    ));
}

pub fn check_procfs_fd_labels(tc: &TestCase) {
    let root = ScratchRoot::new("procfs");
    let outside = ScratchRoot::new("procfs-ext");
    let dir_seg = tc.draw(gs::from_regex(r"[a-z]{2,6}"));
    let file_seg = tc.draw(gs::from_regex(r"[a-z]{2,6}\.txt"));

    let sub_dir = root.0.join(&dir_seg);
    fs::create_dir_all(&sub_dir).require("create subdir");
    let linked = sub_dir.join(&file_seg);
    fs::write(&linked, b"payload").require("write linked");

    let fd = ProcFd::open_path(&linked, libc::O_RDONLY | libc::O_CLOEXEC).require("open file");
    let expected_linked = Path::new("/").join(&dir_seg).join(&file_seg);
    assert_eq!(
        ProcFd::new(fd.as_fd())
            .label_under_root_opt(&root.0)
            .require("linked label"),
        Some(expected_linked.clone())
    );

    let relinked_name = format!("alt_{file_seg}");
    let relinked = sub_dir.join(&relinked_name);
    fs::hard_link(&linked, &relinked).require("hard link");
    fs::remove_file(&linked).require("unlink original");
    assert_eq!(
        ProcFd::new(fd.as_fd())
            .label_under_root_opt(&root.0)
            .require("relinked label"),
        Some(Path::new("/").join(&dir_seg).join(&relinked_name))
    );

    fs::remove_file(&relinked).require("unlink surviving");
    let after_full_unlink = ProcFd::new(fd.as_fd())
        .label_under_root_opt(&root.0)
        .require("unlinked label");
    assert!(
        after_full_unlink == Some(expected_linked)
            || after_full_unlink == Some(Path::new("/").join(&dir_seg).join(&relinked_name))
    );

    let (pipe_r, _pipe_w) = nix::unistd::pipe().require("create pipe");
    assert_eq!(
        ProcFd::new(pipe_r.as_fd())
            .label_under_root_opt(&root.0)
            .require("anonymous pipe"),
        None
    );

    let ext_file = outside.0.join("ext.txt");
    fs::write(&ext_file, b"x").require("write ext");
    let ext_fd = ProcFd::open_path(&ext_file, libc::O_RDONLY | libc::O_CLOEXEC).require("open ext");
    assert_eq!(
        ProcFd::new(ext_fd.as_fd()).label_under_root_opt(&root.0),
        Err(BrokerError::syscall(Errno::EXDEV))
    );
}

pub fn check_remote_memory_reads(tc: &TestCase) {
    let mut arena = GuardedArena::new();
    let me = TargetProcess::new(Pid::this());
    let len = tc.draw(gs::integers::<usize>().min_value(0).max_value(PAGE + 128));
    let fill_byte = tc.draw(gs::integers::<u8>().min_value(1));
    let mut payload = vec![fill_byte; len];
    for (idx, slot) in payload.iter_mut().enumerate() {
        let mixed = slot.wrapping_add(u8::try_from(idx % 251).unwrap_or(0));
        *slot = if mixed == 0 { 1 } else { mixed };
    }

    let mut with_nul = payload.clone();
    with_nul.push(0);
    let addr = arena.write_at(2 * PAGE - with_nul.len(), &with_nul);
    assert_eq!(addr + with_nul.len(), arena.rw_end());

    let got = me.read_string(addr, 2 * PAGE).require("read before guard");
    assert_eq!(got, payload);
    if len > 0 {
        assert_eq!(me.read_string(addr, len), Err(BrokerError::NameTooLong));
    }

    let _ = arena.write_at(2 * PAGE - 1, b"z");
    assert_eq!(me.read_string(addr, 2 * PAGE), Err(BrokerError::BadAddress));
    assert_eq!(me.read_string(0, 64), Err(BrokerError::BadAddress));

    let path_addr = arena.write_at(PAGE - 4, b"dir/\xff\0");
    let path = me
        .read_nonempty_path(path_addr)
        .require("read non-UTF-8 path");
    assert_eq!(path.as_os_str().as_encoded_bytes(), b"dir/\xff");

    let empty_addr = arena.write_at(0, &[0]);
    assert_eq!(
        me.read_nonempty_path(empty_addr),
        Err(BrokerError::syscall(Errno::ENOENT))
    );
    assert_eq!(
        me.read_bytes(addr as u64, 65_537),
        Err(BrokerError::syscall(Errno::E2BIG))
    );

    let mut over_xattr = vec![b'a'; 256];
    over_xattr.push(0);
    let xattr_addr = arena.write_at(16, &over_xattr);
    assert_eq!(
        me.read_xattr_name(xattr_addr as u64),
        Err(BrokerError::syscall(Errno::ERANGE))
    );
}

pub fn check_scoped_path_resolution(tc: &TestCase) {
    let scratch = ScratchRoot::new("proc");
    let me = TargetProcess::new(Pid::this());
    let root_fd = ProcFd::open_path(
        &scratch.0,
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .require("open scratch root");
    let tfs = TargetFilesystem::for_root(&me, root_fd, scratch.0.clone());

    let leaf_name = tc.draw(gs::from_regex(r"[a-z]{2,8}"));
    let missing_name = format!("missing_{leaf_name}");
    let dir_a = scratch.0.join("a");
    let dir_b = dir_a.join("b");
    fs::create_dir_all(&dir_b).require("create a/b");
    fs::write(dir_a.join(&leaf_name), b"ok").require("write file_a");

    std::os::unix::fs::symlink(format!("../{leaf_name}"), dir_b.join("up_link"))
        .require("symlink up_link");
    std::os::unix::fs::symlink(format!("/a/{leaf_name}"), dir_a.join("abs_link"))
        .require("symlink abs_link");
    std::os::unix::fs::symlink("loop2", dir_a.join("loop1")).require("symlink loop1");
    std::os::unix::fs::symlink("loop1", dir_a.join("loop2")).require("symlink loop2");

    let b_fd = ProcFd::open_path(&dir_b, libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .require("open dir_b");
    let up = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new(&format!("../{leaf_name}")),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )
        .require("resolve parent relative");
    assert_eq!(up.label, Path::new("/a").join(&leaf_name));

    let abs_followed = tfs
        .resolve(
            libc::AT_FDCWD,
            Path::new("/a/abs_link"),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )
        .require("resolve abs_link follow");
    assert_eq!(abs_followed.label, Path::new("/a").join(&leaf_name));

    assert_eq!(
        tfs.resolve(
            b_fd.as_raw_fd(),
            Path::new("up_link"),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0x08,
        )
        .err(),
        Some(BrokerError::syscall(Errno::EXDEV))
    );
    let clamped = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new("../../../../.."),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0x10,
        )
        .require("resolve IN_ROOT clamp");
    assert_eq!(clamped.label, Path::new("/a/b"));
    assert_eq!(
        tfs.resolve(
            libc::AT_FDCWD,
            Path::new("/a/loop1"),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )
        .err(),
        Some(BrokerError::syscall(Errno::ELOOP))
    );
    let missing_file = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new(&missing_name),
            SymlinkMode::Follow,
            MissingTarget::File,
            0,
        )
        .require("missing file");
    assert_eq!(missing_file.label, Path::new("/a/b").join(&missing_name));
    assert!(missing_file.anchor.is_some());
    let missing_slashed = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new(&format!("{missing_name}/")),
            SymlinkMode::Follow,
            MissingTarget::File,
            0,
        )
        .require("missing slashed");
    assert!(missing_slashed.anchor.is_none() && missing_slashed.trailing_slash);
}

pub fn check_network_mediation(tc: &TestCase) {
    let domain = tc.draw(gs::sampled_from(vec![
        libc::AF_INET,
        libc::AF_INET6,
        libc::AF_UNIX,
        libc::AF_PACKET,
        libc::AF_NETLINK,
        libc::AF_VSOCK,
    ]));
    let ty = tc.draw(gs::sampled_from(vec![
        libc::SOCK_STREAM,
        libc::SOCK_DGRAM,
        libc::SOCK_RAW,
        libc::SOCK_SEQPACKET,
    ]));
    let proto = tc.draw(gs::sampled_from(vec![
        0,
        libc::IPPROTO_TCP,
        libc::IPPROTO_UDP,
        libc::IPPROTO_ICMP,
    ]));
    let info = SocketInfo { domain, ty, proto };
    let expected = if matches!(domain, libc::AF_INET | libc::AF_INET6)
        && ty == libc::SOCK_STREAM
        && matches!(proto, 0 | libc::IPPROTO_TCP)
    {
        SocketKind::Tcp
    } else if matches!(domain, libc::AF_INET | libc::AF_INET6)
        && ty == libc::SOCK_DGRAM
        && matches!(proto, 0 | libc::IPPROTO_UDP)
    {
        SocketKind::Udp
    } else if domain == libc::AF_UNIX {
        SocketKind::Unix
    } else if matches!(
        domain,
        libc::AF_INET | libc::AF_INET6 | libc::AF_PACKET | libc::AF_NETLINK
    ) {
        SocketKind::NotSupported
    } else {
        SocketKind::Other
    };
    assert_eq!(info.kind(), expected);

    let ip4: [u8; 4] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let ip6: [u8; 16] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let port = tc.draw(gs::integers::<u16>());
    let extra = tc.draw(gs::integers::<usize>().min_value(0).max_value(16));
    let raw_v4 = raw_sockaddr_v4(ip4, port, extra);
    assert_eq!(
        ip_endpoint(&raw_v4, libc::AF_INET),
        Ok(SocketAddr::from((Ipv4Addr::from(ip4), port)))
    );
    assert_eq!(
        ip_endpoint(&raw_v4, libc::AF_INET6),
        Err(BrokerError::AddressFamilyNotSupported)
    );
    let raw_v6 = raw_sockaddr_v6(ip6, port, extra);
    assert_eq!(
        ip_endpoint(&raw_v6, libc::AF_INET6),
        Ok(SocketAddr::from((Ipv6Addr::from(ip6), port)))
    );
}

pub fn check_unix_socket_mediation(tc: &TestCase) {
    let sun_prefix = libc::sa_family_t::try_from(libc::AF_UNIX)
        .unwrap_or(0)
        .to_ne_bytes();
    let max_sun = mem::size_of::<libc::sockaddr_un>() - sun_prefix.len();
    let path_str = tc.draw(gs::from_regex(r"/run/[a-z0-9._/-]{1,40}"));
    let abstract_bytes = tc.draw(gs::binary().min_size(1).max_size(32));
    let mut sun_abs = sun_prefix.to_vec();
    sun_abs.push(0);
    sun_abs.extend_from_slice(&abstract_bytes);

    let (stream, _peer) = UnixStream::pair().require("unix pair");
    let sock_fd = OwnedFd::from(stream);
    let sock_info = SocketInfo::try_from(sock_fd.as_fd()).require("socket info");
    let mut target_sock = TargetSocket {
        sock: sock_fd,
        addr: sun_abs,
        info: sock_info,
    };
    assert_eq!(target_sock.abstract_name(), Some(abstract_bytes.as_slice()));
    assert_eq!(target_sock.unix_path(), None);
    let rewritten_target = PathBuf::from(&path_str);
    target_sock
        .rewrite_unix_path(&rewritten_target)
        .require("rewrite valid unix path");
    assert_eq!(target_sock.unix_path(), Some(rewritten_target));
    assert_eq!(target_sock.abstract_name(), None);
    let overlong = PathBuf::from(format!("/{}", "a".repeat(max_sun - 1)));
    assert_eq!(
        target_sock.rewrite_unix_path(&overlong),
        Err(BrokerError::NameTooLong)
    );

    let ptr_val = tc.draw(gs::integers::<usize>());
    let len_val = tc.draw(gs::integers::<u32>());
    let mut raw_msg = [0_u8; USER_MMSGHDR_BYTES];
    raw_msg[0..8].copy_from_slice(&(ptr_val as u64).to_ne_bytes());
    raw_msg[8..12].copy_from_slice(&len_val.to_ne_bytes());
    assert_eq!(
        NetBroker::msghdr_name(&raw_msg),
        (ptr_val, usize::try_from(len_val).unwrap_or(0))
    );
    assert_eq!(NetBroker::msghdr_name(&[]), (usize::MAX, 0));
}

fn check_notifications(unrestricted: bool, needs_filesystem: bool) {
    let policy = Settings {
        network: SandboxNetwork {
            allow_network: unrestricted,
            ..SandboxNetwork::default()
        },
        ..Settings::default()
    }
    .resolve(Path::new("/"))
    .require("resolve base policy");

    for machine in [false, true] {
        let mut notified = HashSet::new();
        for nr in SyscallClass::notified(&policy, needs_filesystem, machine) {
            assert!(notified.insert(nr), "duplicate notification for {nr}");
            assert!(
                SyscallClass::classify(nr).is_some(),
                "unclassified syscall {nr}"
            );
        }
        assert_eq!(notified.contains(&libc::SYS_listen), !unrestricted);
        assert_eq!(notified.contains(&libc::SYS_openat), needs_filesystem);
        assert_eq!(notified.contains(&libc::SYS_mkdirat), needs_filesystem);
        assert!(notified.contains(&libc::SYS_fchmod));
        assert!(notified.contains(&libc::SYS_faccessat));
        #[cfg(target_arch = "x86_64")]
        {
            assert!(notified.contains(&libc::SYS_access));
            assert_eq!(notified.contains(&libc::SYS_open), needs_filesystem);
        }
        for nr in [libc::SYS_process_vm_readv, libc::SYS_process_vm_writev] {
            assert_eq!(notified.contains(&nr), machine);
            assert!(matches!(
                SyscallClass::classify(nr),
                Some(SyscallClass::BrokerMemory)
            ));
        }
    }
    assert!(SyscallClass::classify(-1).is_none());
}

pub fn check_supervise_laws(tc: TestCase) {
    let unrestricted = tc.draw(gs::booleans());
    let needs_filesystem = tc.draw(gs::booleans());
    check_notifications(unrestricted, needs_filesystem);

    let exit_zero = tc.draw(gs::booleans());
    let use_signal = !exit_zero && tc.draw(gs::booleans());
    let nonzero_code = tc.draw(gs::integers::<i32>().min_value(1).max_value(125));
    let (stream, mut peer) = UnixStream::pair().require("trap stream pair");
    let monitor_socket = Socket::from(OwnedFd::from(stream));
    let mut denials = Denials::new(Some(&monitor_socket));
    let process = ProcessContext {
        pid: 99,
        exe: None,
        cwd: None,
    };
    let soft_miss = Denial::Filesystem(FilesystemDenial {
        operation: FilesystemOperation::Read,
        path: PathBuf::from("/etc/optional"),
        requested_path: PathBuf::from("/etc/optional"),
        syscall: "openat",
        flags: vec!["O_RDONLY"],
        reason: DenialReason::AllowMiss,
        process: process.clone(),
    });
    denials.record(soft_miss.clone());
    denials.record(soft_miss);
    denials.record(Denial::Filesystem(FilesystemDenial {
        operation: FilesystemOperation::Read,
        path: PathBuf::from("/etc/shadow"),
        requested_path: PathBuf::from("/etc/shadow"),
        syscall: "openat",
        flags: vec!["O_RDONLY"],
        reason: DenialReason::DenyMatch,
        process: process.clone(),
    }));
    denials.record(Denial::Network(
        NetworkOperation::Connect,
        "93.184.216.34:80".into(),
        process,
    ));
    let status = if exit_zero {
        WaitStatus::Exited(Pid::from_raw(99), 0)
    } else if use_signal {
        WaitStatus::Signaled(Pid::from_raw(99), Signal::SIGTERM, false)
    } else {
        WaitStatus::Exited(Pid::from_raw(99), nonzero_code)
    };
    let code = denials.emit(status);
    drop(monitor_socket);
    assert_eq!(
        code,
        if exit_zero {
            0
        } else if use_signal {
            128 + Signal::SIGTERM as i32
        } else {
            nonzero_code
        }
    );
    let mut raw = String::new();
    peer.read_to_string(&mut raw).require("read trap socket");
    let mut records = 0;
    for frame in raw.split_terminator('\0') {
        serde_json::from_str::<MonitorRecord>(frame).require("invalid denial call");
        records += 1;
    }
    assert!(records == if exit_zero { 2 } else { 3 });

    let (sm_stream, _sm_peer) = UnixStream::pair().require("sm trap pair");
    let sm_trap_fd = Socket::from(OwnedFd::from(sm_stream));
    hegel::stateful::machine(DenialsModel::new(&sm_trap_fd))
        .steps(16)
        .run(tc);
}
