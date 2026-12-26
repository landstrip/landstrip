// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::selftest::context::{MonitorRecord, SandboxContext};
use anyhow::{Context, Result, ensure};
use fastrand::Rng;
use landstrip_container::error::BrokerError;
use landstrip_container::network::{
    NetBroker, SocketInfo, SocketKind, TargetSocket, USER_MMSGHDR_BYTES,
};
use landstrip_container::process::{TargetFilesystem, TargetProcess};
use landstrip_container::procfs::{OpenHow, ProcFd, ProcPath};
use landstrip_container::supervise::{Denials, SyscallClass};
use landstrip_linux::denial::{Denial, QueryPermission};
use landstrip_linux::path_resolution::{MissingTarget, SymlinkMode};
use landstrip_machine::memory::GuardedBuffer;
use landstrip_protocol::monitor::Varlink;
use landstrip_sandbox::monitor::{
    FilesystemDenial, FilesystemOperation, MonitorLink, NetworkOperation, ProcessContext,
    QuerySubject, ReplyAction,
};
use landstrip_sandbox::policy::DenialReason;
use landstrip_sandbox::policy::settings::{SandboxNetwork, Settings};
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
use syscalls::Errno;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

fn raw_sockaddr_v4(ip: [u8; 4], port: u16, extra_len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0_u8; mem::size_of::<libc::sockaddr_in>() + extra_len];
    let fam = libc::sa_family_t::try_from(libc::AF_INET)?;
    buf[0..2].copy_from_slice(&fam.to_ne_bytes());
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[4..8].copy_from_slice(&ip);
    Ok(buf)
}

fn raw_sockaddr_v6(ip: [u8; 16], port: u16, extra_len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0_u8; mem::size_of::<libc::sockaddr_in6>() + extra_len];
    let fam = libc::sa_family_t::try_from(libc::AF_INET6)?;
    buf[0..2].copy_from_slice(&fam.to_ne_bytes());
    buf[2..4].copy_from_slice(&port.to_be_bytes());
    buf[8..24].copy_from_slice(&ip);
    Ok(buf)
}

fn draw_sample_denial(rng: &mut Rng) -> Denial {
    let slot = rng.u8(0..=5);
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
        4 => Denial::network(NetworkOperation::Connect, "1.1.1.1:443".into(), process),
        _ => Denial::network(NetworkOperation::Bind, "0.0.0.0:8080".into(), process),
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
    fn new(monitor: MonitorLink<'a>) -> Self {
        Self {
            sut: Denials::new(monitor),
            query_enabled: true,
            next_query_id: 1,
            decisions: HashMap::new(),
            seen: HashSet::new(),
        }
    }

    fn verify_chain(&mut self, items: Vec<(Denial, bool)>) -> Result<()> {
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
                    None if self.query_enabled => {
                        let expected_id = self.next_query_id;
                        self.next_query_id += 1;
                        let expected_remaining: Vec<_> = iter.collect();
                        let decision = actual
                            .context("query notification")?
                            .context("expected query outcome")?;
                        ensure!(decision.query_id.get() == expected_id);
                        ensure!(decision.subject == subject);
                        ensure!(decision.denial == denial);
                        let remaining: Vec<_> = decision
                            .remaining
                            .into_iter()
                            .map(|(denial, query)| (denial, query.can_query()))
                            .collect();
                        ensure!(remaining == expected_remaining);
                        return Ok(());
                    }
                    Some(ReplyAction::Deny) | None => {}
                }
            }
            self.seen.insert(denial);
            ensure!(actual.err() == Some(BrokerError::PolicyDenied));
            return Ok(());
        }
        ensure!(actual.context("continue notification")?.is_none());
        Ok(())
    }

    fn step(&mut self, rng: &mut Rng) -> Result<()> {
        // Disable queries with weight 0.15 relative to each other action.
        let action = match rng.u8(0..83) {
            0..=19 => {
                self.verify_chain(vec![(draw_sample_denial(rng), rng.bool())])
                    .context("single deny")?;
                "single deny"
            }
            20..=39 => {
                self.verify_chain(vec![
                    (draw_sample_denial(rng), rng.bool()),
                    (draw_sample_denial(rng), rng.bool()),
                ])
                .context("two-step chain")?;
                "two-step chain"
            }
            40..=59 => {
                let subject = draw_sample_denial(rng).subject();
                let action = if rng.bool() {
                    ReplyAction::Allow
                } else {
                    ReplyAction::Deny
                };
                self.sut.cache_decision(subject.clone(), action);
                self.decisions.insert(subject, action);
                "cache decision"
            }
            60..=79 => {
                let denial = draw_sample_denial(rng);
                self.sut.record(denial.clone());
                self.seen.insert(denial);
                "record direct"
            }
            _ => {
                self.sut.disable_queries();
                self.query_enabled = false;
                "disable queries"
            }
        };
        self.query_state_matches().context(action)
    }

    fn query_state_matches(&self) -> Result<()> {
        ensure!(self.sut.can_query(QueryPermission::Ask) == self.query_enabled);
        ensure!(!self.sut.can_query(QueryPermission::Final));
        ensure!(self.sut.control_fd().is_some() == self.query_enabled);
        Ok(())
    }
}

pub fn check_procfs_paths_and_open_how(rng: &mut Rng) -> Result<()> {
    let fd = rng.i32(0..);
    let pid_raw = rng.i32(1..);
    let mut entry = super::draw_ascii(rng, LOWERCASE, 1..=10)?;
    if rng.bool() {
        entry.push('/');
        entry.push_str(&super::draw_ascii(rng, LOWERCASE, 1..=10)?);
    }

    let self_path = ProcPath::self_fd(fd);
    let expected_self = format!("/proc/self/fd/{fd}");
    ensure!(self_path.as_path() == Path::new(&expected_self));
    ensure!(self_path.c_str().context("self c_str")?.to_bytes() == expected_self.as_bytes());

    let pid_path = ProcPath::pid_entry(Pid::from_raw(pid_raw), &entry);
    let expected_pid = format!("/proc/{pid_raw}/{entry}");
    ensure!(pid_path.as_path() == Path::new(&expected_pid));
    ensure!(pid_path.c_str().context("pid c_str")?.to_bytes() == expected_pid.as_bytes());

    let zero_pad = rng.usize(0..=32);
    let resolve = if rng.bool() { 0_u64 } else { 0x04 | 0x08 };
    let flags: u64 = (libc::O_RDONLY | libc::O_CLOEXEC).cast_unsigned().into();
    let mut buf = Vec::with_capacity(OpenHow::SIZE + zero_pad);
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&0_u64.to_ne_bytes());
    buf.extend_from_slice(&resolve.to_ne_bytes());
    buf.resize(OpenHow::SIZE + zero_pad, 0);

    let decoded = OpenHow::try_from(buf.as_slice()).context("valid open_how")?;
    ensure!(decoded.flags == flags);
    ensure!(decoded.mode == 0);
    ensure!(decoded.resolve == resolve);

    if zero_pad > 0 {
        let mut dirty = buf.clone();
        *dirty.last_mut().context("open_how padding")? = 1;
        ensure!(
            OpenHow::try_from(dirty.as_slice()).err() == Some(BrokerError::syscall(Errno::E2BIG))
        );
    }
    let short_len = rng.usize(0..OpenHow::SIZE);
    ensure!(OpenHow::try_from(&buf[..short_len]).err() == Some(BrokerError::InvalidAddress));
    let mut invalid_mode = [0_u8; OpenHow::SIZE];
    invalid_mode[0..8].copy_from_slice(&flags.to_ne_bytes());
    invalid_mode[8..16].copy_from_slice(&0o644_u64.to_ne_bytes());
    ensure!(
        OpenHow::try_from(invalid_mode.as_slice()).err()
            == Some(BrokerError::syscall(Errno::EINVAL))
    );
    Ok(())
}

pub fn check_procfs_fd_labels(rng: &mut Rng) -> Result<()> {
    let root = SandboxContext::scratch("procfs")?;
    let outside = SandboxContext::scratch("procfs-ext")?;
    let dir_seg = super::draw_ascii(rng, LOWERCASE, 2..=6)?;
    let file_seg = format!("{}.txt", super::draw_ascii(rng, LOWERCASE, 2..=6)?);

    let sub_dir = root.path().join(&dir_seg);
    fs::create_dir_all(&sub_dir).context("create subdir")?;
    let linked = sub_dir.join(&file_seg);
    fs::write(&linked, b"payload").context("write linked")?;

    let fd = ProcFd::open_path(&linked, libc::O_RDONLY | libc::O_CLOEXEC).context("open file")?;
    let expected_linked = Path::new("/").join(&dir_seg).join(&file_seg);
    let label = ProcFd::new(fd.as_fd())
        .label_under_root_opt(root.path())
        .context("linked label")?;
    ensure!(label.as_ref() == Some(&expected_linked));

    let relinked_name = format!("alt_{file_seg}");
    let relinked = sub_dir.join(&relinked_name);
    fs::hard_link(&linked, &relinked).context("hard link")?;
    fs::remove_file(&linked).context("unlink original")?;
    let expected_relinked = Path::new("/").join(&dir_seg).join(&relinked_name);
    let label = ProcFd::new(fd.as_fd())
        .label_under_root_opt(root.path())
        .context("relinked label")?;
    ensure!(label.as_ref() == Some(&expected_relinked));

    fs::remove_file(&relinked).context("unlink surviving")?;
    let after_full_unlink = ProcFd::new(fd.as_fd())
        .label_under_root_opt(root.path())
        .context("unlinked label")?;
    ensure!(
        after_full_unlink == Some(expected_linked) || after_full_unlink == Some(expected_relinked)
    );

    let (pipe_r, _pipe_w) = nix::unistd::pipe().context("create pipe")?;
    ensure!(
        ProcFd::new(pipe_r.as_fd())
            .label_under_root_opt(root.path())
            .context("anonymous pipe")?
            .is_none()
    );

    let ext_file = outside.path().join("ext.txt");
    fs::write(&ext_file, b"x").context("write ext")?;
    let ext_fd =
        ProcFd::open_path(&ext_file, libc::O_RDONLY | libc::O_CLOEXEC).context("open ext")?;
    ensure!(
        ProcFd::new(ext_fd.as_fd()).label_under_root_opt(root.path())
            == Err(BrokerError::syscall(Errno::EXDEV))
    );
    Ok(())
}

pub fn check_remote_memory_reads(rng: &mut Rng) -> Result<()> {
    let page = rustix::param::page_size();
    let mut buffer = GuardedBuffer::new(2 * page).context("map guarded arena")?;
    let arena = buffer.bytes();
    let me = TargetProcess::new(Pid::this());
    let len = rng.usize(0..=page + 128);
    let fill_byte = rng.u8(1..);
    let payload = &mut arena[2 * page - len - 1..];
    for (slot, delta) in payload.iter_mut().take(len).zip((0_u8..251).cycle()) {
        *slot = fill_byte.wrapping_add(delta).max(1);
    }
    let addr = payload.as_ptr().addr();
    let got = me
        .read_string(addr, 2 * page)
        .context("read before guard")?;
    ensure!(got == payload[..len]);
    if len > 0 {
        ensure!(me.read_string(addr, len) == Err(BrokerError::NameTooLong));
    }

    payload[len] = b'z';
    ensure!(me.read_string(addr, 2 * page) == Err(BrokerError::BadAddress));
    ensure!(me.read_string(0, 64) == Err(BrokerError::BadAddress));

    let path_bytes = &mut arena[page - 4..page + 2];
    path_bytes.copy_from_slice(b"dir/\xff\0");
    let path_addr = path_bytes.as_ptr().addr();
    let path = me
        .read_nonempty_path(path_addr)
        .context("read non-UTF-8 path")?;
    ensure!(path.as_os_str().as_encoded_bytes() == b"dir/\xff");

    arena[0] = 0;
    let empty_addr = arena.as_ptr().addr();
    ensure!(me.read_nonempty_path(empty_addr) == Err(BrokerError::syscall(Errno::ENOENT)));
    ensure!(me.read_bytes(addr as u64, 65_537) == Err(BrokerError::syscall(Errno::E2BIG)));

    let over_xattr = &mut arena[16..=272];
    over_xattr[..256].fill(b'a');
    over_xattr[256] = 0;
    let xattr_addr = over_xattr.as_ptr().addr();
    ensure!(me.read_xattr_name(xattr_addr as u64) == Err(BrokerError::syscall(Errno::ERANGE)));
    Ok(())
}

pub fn check_scoped_path_resolution(rng: &mut Rng) -> Result<()> {
    let scratch = SandboxContext::scratch("proc")?;
    let me = TargetProcess::new(Pid::this());
    let root_fd = ProcFd::open_path(
        scratch.path(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
    )
    .context("open scratch root")?;
    let tfs = TargetFilesystem::for_root(&me, root_fd, scratch.path().to_owned());

    let leaf_name = super::draw_ascii(rng, LOWERCASE, 2..=8)?;
    let missing_name = format!("missing_{leaf_name}");
    let dir_a = scratch.path().join("a");
    let dir_b = dir_a.join("b");
    fs::create_dir_all(&dir_b).context("create a/b")?;
    fs::write(dir_a.join(&leaf_name), b"ok").context("write file_a")?;

    std::os::unix::fs::symlink(format!("../{leaf_name}"), dir_b.join("up_link"))
        .context("symlink up_link")?;
    std::os::unix::fs::symlink(format!("/a/{leaf_name}"), dir_a.join("abs_link"))
        .context("symlink abs_link")?;
    std::os::unix::fs::symlink("loop2", dir_a.join("loop1")).context("symlink loop1")?;
    std::os::unix::fs::symlink("loop1", dir_a.join("loop2")).context("symlink loop2")?;

    let b_fd = ProcFd::open_path(&dir_b, libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .context("open dir_b")?;
    let up = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new(&format!("../{leaf_name}")),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )
        .context("resolve parent relative")?;
    ensure!(up.label == Path::new("/a").join(&leaf_name));

    let abs_followed = tfs
        .resolve(
            libc::AT_FDCWD,
            Path::new("/a/abs_link"),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )
        .context("resolve abs_link follow")?;
    ensure!(abs_followed.label == Path::new("/a").join(&leaf_name));

    ensure!(
        tfs.resolve(
            b_fd.as_raw_fd(),
            Path::new("up_link"),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0x08,
        )
        .err()
            == Some(BrokerError::syscall(Errno::EXDEV))
    );
    let clamped = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new("../../../../.."),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0x10,
        )
        .context("resolve IN_ROOT clamp")?;
    ensure!(clamped.label == Path::new("/a/b"));
    ensure!(
        tfs.resolve(
            libc::AT_FDCWD,
            Path::new("/a/loop1"),
            SymlinkMode::Follow,
            MissingTarget::Disallow,
            0,
        )
        .err()
            == Some(BrokerError::syscall(Errno::ELOOP))
    );
    let missing_file = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new(&missing_name),
            SymlinkMode::Follow,
            MissingTarget::File,
            0,
        )
        .context("missing file")?;
    ensure!(missing_file.label == Path::new("/a/b").join(&missing_name));
    ensure!(missing_file.anchor.is_some());
    let missing_slashed = tfs
        .resolve(
            b_fd.as_raw_fd(),
            Path::new(&format!("{missing_name}/")),
            SymlinkMode::Follow,
            MissingTarget::File,
            0,
        )
        .context("missing slashed")?;
    ensure!(missing_slashed.anchor.is_none() && missing_slashed.trailing_slash);
    Ok(())
}

pub fn check_network_mediation(rng: &mut Rng) -> Result<()> {
    let domain = rng
        .choice([
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_UNIX,
            libc::AF_PACKET,
            libc::AF_NETLINK,
            libc::AF_VSOCK,
        ])
        .context("socket domains")?;
    let ty = rng
        .choice([
            libc::SOCK_STREAM,
            libc::SOCK_DGRAM,
            libc::SOCK_RAW,
            libc::SOCK_SEQPACKET,
        ])
        .context("socket types")?;
    let proto = rng
        .choice([0, libc::IPPROTO_TCP, libc::IPPROTO_UDP, libc::IPPROTO_ICMP])
        .context("socket protocols")?;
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
    ensure!(info.kind() == expected);

    let ip4 = rng.u32(..).to_be_bytes();
    let ip6 = rng.u128(..).to_be_bytes();
    let port = rng.u16(..);
    let extra = rng.usize(0..=16);
    let raw_v4 = raw_sockaddr_v4(ip4, port, extra)?;
    let v4 = SocketInfo {
        domain: libc::AF_INET,
        ty: 0,
        proto: 0,
    };
    ensure!(v4.ip_endpoint(&raw_v4)? == SocketAddr::from((Ipv4Addr::from(ip4), port)));
    let v6 = SocketInfo {
        domain: libc::AF_INET6,
        ty: 0,
        proto: 0,
    };
    ensure!(v6.ip_endpoint(&raw_v4) == Err(BrokerError::AddressFamilyNotSupported));
    let raw_v6 = raw_sockaddr_v6(ip6, port, extra)?;
    ensure!(v6.ip_endpoint(&raw_v6)? == SocketAddr::from((Ipv6Addr::from(ip6), port)));
    Ok(())
}

pub fn check_unix_socket_mediation(rng: &mut Rng) -> Result<()> {
    let sun_prefix = libc::sa_family_t::try_from(libc::AF_UNIX)?.to_ne_bytes();
    let max_sun = mem::size_of::<libc::sockaddr_un>() - sun_prefix.len();
    let suffix = super::draw_ascii(rng, b"abcdefghijklmnopqrstuvwxyz0123456789._/-", 1..=40)?;
    let path_str = format!("/run/{suffix}");
    let mut abstract_bytes = vec![0; rng.usize(1..=32)];
    rng.fill(&mut abstract_bytes);
    let mut sun_abs = sun_prefix.to_vec();
    sun_abs.push(0);
    sun_abs.extend_from_slice(&abstract_bytes);

    let (stream, _peer) = UnixStream::pair().context("unix pair")?;
    let sock_fd = OwnedFd::from(stream);
    let sock_info = SocketInfo::try_from(sock_fd.as_fd()).context("socket info")?;
    let mut target_sock = TargetSocket {
        sock: sock_fd,
        addr: sun_abs,
        info: sock_info,
    };
    ensure!(target_sock.abstract_name() == Some(abstract_bytes.as_slice()));
    ensure!(target_sock.unix_path().is_none());
    let rewritten_target = PathBuf::from(path_str);
    target_sock
        .rewrite_unix_path(&rewritten_target)
        .context("rewrite valid unix path")?;
    ensure!(target_sock.unix_path() == Some(rewritten_target));
    ensure!(target_sock.abstract_name().is_none());
    let overlong = PathBuf::from(format!("/{}", "a".repeat(max_sun - 1)));
    ensure!(target_sock.rewrite_unix_path(&overlong) == Err(BrokerError::NameTooLong));

    let ptr_val = rng.usize(..);
    let len_val = rng.u32(..);
    let mut raw_msg = [0_u8; USER_MMSGHDR_BYTES];
    raw_msg[0..8].copy_from_slice(&(ptr_val as u64).to_ne_bytes());
    raw_msg[8..12].copy_from_slice(&len_val.to_ne_bytes());
    ensure!(NetBroker::msghdr_name(&raw_msg) == (ptr_val, usize::try_from(len_val)?));
    ensure!(NetBroker::msghdr_name(&[]) == (usize::MAX, 0));
    Ok(())
}

fn check_notifications(unrestricted: bool, needs_filesystem: bool) -> Result<()> {
    let policy = Settings {
        network: SandboxNetwork {
            allow_network: unrestricted,
            ..SandboxNetwork::default()
        },
        ..Settings::default()
    }
    .resolve(Path::new("/"), None)
    .context("resolve base policy")?;

    for machine in [false, true] {
        let mut notified = HashSet::new();
        for nr in SyscallClass::notified(&policy, needs_filesystem, machine) {
            ensure!(notified.insert(nr), "duplicate notification for {nr}");
            ensure!(
                SyscallClass::classify(nr).is_some(),
                "unclassified syscall {nr}"
            );
        }
        ensure!(notified.contains(&libc::SYS_listen) != unrestricted);
        ensure!(notified.contains(&libc::SYS_openat) == needs_filesystem);
        ensure!(notified.contains(&libc::SYS_mkdirat) == needs_filesystem);
        ensure!(notified.contains(&libc::SYS_fchmod));
        ensure!(notified.contains(&libc::SYS_faccessat));
        #[cfg(target_arch = "x86_64")]
        {
            ensure!(notified.contains(&libc::SYS_access));
            ensure!(notified.contains(&libc::SYS_open) == needs_filesystem);
        }
        for nr in [libc::SYS_process_vm_readv, libc::SYS_process_vm_writev] {
            ensure!(notified.contains(&nr) == machine);
            ensure!(matches!(
                SyscallClass::classify(nr),
                Some(SyscallClass::BrokerMemory)
            ));
        }
    }
    ensure!(SyscallClass::classify(-1).is_none());
    Ok(())
}

pub fn check_supervise_laws(rng: &mut Rng) -> Result<()> {
    check_notifications(rng.bool(), rng.bool()).context("syscall notifications")?;

    let exit_zero = rng.bool();
    let use_signal = !exit_zero && rng.bool();
    let nonzero_code = rng.i32(1..=125);
    let (stream, mut peer) = UnixStream::pair().context("trap stream pair")?;
    let mut denials = Denials::new(MonitorLink::new(&Varlink, Some(stream.as_fd())));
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
    denials.record(Denial::network(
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
    drop(stream);
    let expected = if exit_zero {
        0
    } else if use_signal {
        128 + Signal::SIGTERM as i32
    } else {
        nonzero_code
    };
    ensure!(code == expected);
    let mut raw = String::new();
    peer.read_to_string(&mut raw).context("read trap socket")?;
    let mut records = 0;
    for frame in raw.split_terminator('\0') {
        serde_json::from_str::<MonitorRecord>(frame).context("invalid denial call")?;
        records += 1;
    }
    ensure!(records == if exit_zero { 2 } else { 3 });

    let (sm_stream, _sm_peer) = UnixStream::pair().context("denials trap pair")?;
    let mut model = DenialsModel::new(MonitorLink::new(&Varlink, Some(sm_stream.as_fd())));
    model
        .query_state_matches()
        .context("initial denial state")?;
    for step in 1..=16 {
        model
            .step(rng)
            .with_context(|| format!("denials step {step}"))?;
    }
    Ok(())
}
