// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Destruction of guest virtual machines off the guest exit path.
//!
//! Releasing the last reference to a KVM virtual machine waits for RCU grace
//! periods, which costs tens of milliseconds per process. A detached reaper
//! process holds an extra reference to every virtual machine and closes it
//! after the owning process has exited. The reaper exits once every sandboxed
//! process has exited.

use super::fds::{BrokerFd, GuestFd};
use anyhow::{Context, Result, ensure};
use kvm_ioctls::VmFd;
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, recvmsg,
    sendmsg, socketpair,
};
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;

pub(super) const REAP: &str = "--kvm-reap";
const HOLDER_STACK_BYTES: usize = 64 << 10;

/// The sending end of the reaper socket, shared by every sandboxed broker.
pub(super) struct Reaper(BrokerFd);

/// A virtual machine held by the reaper until `owner` exits.
struct Held {
    vm: OwnedFd,
    owner: OwnedFd,
}

impl Reaper {
    /// Starts a detached reaper and returns the sending end of its socket.
    pub(super) fn spawn() -> Result<OwnedFd> {
        let (receiver, sender) = Self::socket_pair()?;
        let raw = receiver.as_raw_fd();
        let mut command = Command::new("/proc/self/exe");
        command
            .arg0("landstrip")
            .arg(REAP)
            .arg(raw.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                match libc::fork() {
                    -1 => return Err(io::Error::last_os_error()),
                    0 => {}
                    _ => libc::_exit(0),
                }
                if libc::syscall(
                    libc::SYS_close_range,
                    3_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                    || libc::fcntl(raw, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let status = command
            .spawn()
            .context("start the virtual machine reaper")?
            .wait()
            .context("detach the virtual machine reaper")?;
        ensure!(
            status.success(),
            "detach the virtual machine reaper: {status}"
        );
        Ok(sender)
    }

    /// Serves the reaper socket inherited as `raw` until every sender has
    /// closed it and every held virtual machine has been closed.
    pub(super) fn serve(raw: RawFd) -> Result<i32> {
        ensure!(
            raw >= 3 && unsafe { libc::fcntl(raw, libc::F_GETFD) } == 0,
            "invalid reaper descriptor: {raw}"
        );
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        thread::scope(|scope| {
            while let Some(held) = Self::receive(&socket)? {
                let holder = thread::Builder::new()
                    .name("landstrip-reap".into())
                    .stack_size(HOLDER_STACK_BYTES);
                if let Err(error) = holder.spawn_scoped(scope, move || held.reap()) {
                    log::debug!("kvm: hold virtual machine: {error}");
                }
            }
            Ok(0)
        })
    }

    pub(super) fn adopt(fd: OwnedFd) -> io::Result<Self> {
        GuestFd::relocate_above(fd).map(Self)
    }

    /// Hands the reaper a reference to `vm`, which it keeps until the calling
    /// process exits. A failure leaves the virtual machine to be destroyed by
    /// its owner.
    pub(super) fn register(&self, vm: &VmFd) {
        if let Err(error) = self.try_register(vm) {
            log::debug!("kvm: register virtual machine: {error:#}");
        }
    }

    fn try_register(&self, vm: &VmFd) -> Result<()> {
        let _fd_lock = GuestFd::read_fd_table();
        let pid = usize::try_from(unsafe { libc::getpid() })?;
        let owner = unsafe { syscalls::syscall!(syscalls::Sysno::pidfd_open, pid, 0_usize) }
            .map_err(|errno| io::Error::from_raw_os_error(errno.into_raw()))
            .context("open the broker pidfd")?;
        let owner = unsafe { OwnedFd::from_raw_fd(RawFd::try_from(owner)?) };
        sendmsg::<()>(
            self.0.as_raw_fd(),
            &[IoSlice::new(&[0])],
            &[ControlMessage::ScmRights(&[
                vm.as_raw_fd(),
                owner.as_raw_fd(),
            ])],
            MsgFlags::MSG_NOSIGNAL,
            None,
        )
        .context("send the virtual machine to the reaper")?;
        Ok(())
    }

    fn receive(socket: &OwnedFd) -> Result<Option<Held>> {
        loop {
            let mut byte = [0_u8; 1];
            let mut slices = [IoSliceMut::new(&mut byte)];
            let mut ancillary = nix::cmsg_space!([RawFd; 2]);
            let msg = match recvmsg::<()>(
                socket.as_raw_fd(),
                &mut slices,
                Some(&mut ancillary),
                MsgFlags::MSG_CMSG_CLOEXEC,
            ) {
                Err(Errno::EINTR) => continue,
                result => result.context("receive a virtual machine")?,
            };
            if msg.bytes == 0 {
                return Ok(None);
            }
            let mut fds = Vec::new();
            for cmsg in msg.cmsgs()? {
                if let ControlMessageOwned::ScmRights(raw) = cmsg {
                    fds.extend(
                        raw.into_iter()
                            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
                    );
                }
            }
            if let Ok([vm, owner]) = <[OwnedFd; 2]>::try_from(fds) {
                return Ok(Some(Held { vm, owner }));
            }
        }
    }

    fn socket_pair() -> Result<(OwnedFd, OwnedFd)> {
        socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .context("create a reaper socket")
    }
}

impl Held {
    fn reap(self) {
        let mut fds = [PollFd::new(self.owner.as_fd(), PollFlags::POLLIN)];
        while let Err(Errno::EINTR) = poll(&mut fds, PollTimeout::NONE) {}
        drop(self.vm);
    }
}
