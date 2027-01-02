// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Linux descriptor passing for io.github.landstrip.Attestation.Identify.

use landstrip_sandbox::sync::MutexExt;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recv, recvmsg,
};
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex};

const MAX_REQUEST_FDS: usize = 4;
pub(super) type RequestFds = [Option<OwnedFd>; MAX_REQUEST_FDS];

/// The current call shares its descriptors with the Varlink interface.
#[derive(Clone, Default)]
pub(super) struct Attachments(Arc<Mutex<RequestFds>>);

impl Attachments {
    pub(super) fn replace(&self, fds: RequestFds) {
        *self.0.lock_ignore_poison() = fds;
    }

    pub(super) fn clear(&self) {
        self.replace(RequestFds::default());
    }

    pub(super) fn take(&self, index: i64) -> Option<OwnedFd> {
        let index = usize::try_from(index).ok()?;
        self.0.lock_ignore_poison().get_mut(index)?.take()
    }

    /// Receive at most one frame. Linux can coalesce ordinary bytes with the
    /// following sendmsg, but does not report the offset of its descriptors.
    /// Peek without a control buffer, then consume only through the first NUL.
    pub(super) fn receive(
        socket: BorrowedFd<'_>,
        buf: &mut [u8],
        pending: &mut RequestFds,
    ) -> io::Result<usize> {
        let (_, bytes) = recv(socket, &mut *buf, RecvFlags::PEEK)?;
        if bytes == 0 {
            return Ok(0);
        }
        let limit = buf[..bytes]
            .iter()
            .position(|&b| b == 0)
            .map_or(bytes, |i| i + 1);
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_REQUEST_FDS))];
        let mut control = RecvAncillaryBuffer::new(&mut storage);
        let message = recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut buf[..limit])],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        // The control buffer owns even the descriptors in a truncated message.
        if message.flags.contains(ReturnFlags::CTRUNC) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated descriptor list",
            ));
        }
        let mut slots = pending.iter_mut().filter(|slot| slot.is_none());
        for item in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = item {
                for fd in fds {
                    let slot = slots.next().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "too many file descriptors")
                    })?;
                    *slot = Some(fd);
                }
            }
        }
        Ok(message.bytes)
    }
}
