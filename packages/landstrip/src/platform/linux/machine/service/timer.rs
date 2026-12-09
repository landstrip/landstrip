// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::ErrnoExt;
use super::super::abi::Sigevent;
use super::{Arg, GuestMemory, GuestReg, ITIMERSPEC_BYTES, Regs, SyscallArgs};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::sync::Mutex;
use syscalls::{Errno, Sysno};

#[derive(Default)]
pub(super) struct Timers(Mutex<HashSet<i32>>);

impl Timers {
    pub(super) fn dispatch(
        &self,
        syscall: Sysno,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Option<Result<u64, Errno>> {
        let specs: &[Arg<'_>] = match syscall {
            Sysno::timer_create => return Some(self.create(registers, memory)),
            Sysno::timer_gettime => &[Arg::bytes(1, ITIMERSPEC_BYTES)],
            Sysno::timer_settime => &[
                Arg::bytes(2, ITIMERSPEC_BYTES),
                Arg::bytes(3, ITIMERSPEC_BYTES),
            ],
            Sysno::timer_getoverrun | Sysno::timer_delete => &[],
            _ => return None,
        };
        let id = GuestReg(registers.arguments()[0]).as_i32();
        let mut timers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !timers.contains(&id) {
            return Some(Err(Errno::EINVAL));
        }
        let result = SyscallArgs::forward_translated(registers, memory, syscall, specs);
        if syscall == Sysno::timer_delete && result == Ok(0) {
            timers.remove(&id);
        }
        Some(result)
    }

    fn create(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let mut args = registers.arguments();
        let output = args[2];
        if memory.address(output, 4).is_err() {
            return Err(Errno::EFAULT);
        }
        // sigev_value is opaque guest data, not a pointer the kernel dereferences.
        // SIGEV_THREAD_ID uses the same thread IDs on the guest and the host.
        let event = if args[1] == 0 {
            None
        } else {
            let Ok(event) = memory.read_obj::<Sigevent>(args[1]) else {
                return Err(Errno::EFAULT);
            };
            Some(event)
        };
        let mut id = 0_i32;
        args[1] = event.as_ref().map_or(0, |event| {
            std::ptr::from_ref(event).expose_provenance() as u64
        });
        args[2] = (&raw mut id).expose_provenance() as u64;
        let mut timers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = SyscallArgs::invoke(Sysno::timer_create, &args)?;
        if result != 0 {
            return Ok(result);
        }
        // The raw syscall ABI exposes kernel IDs, not libc's timer_t pointers.
        // Keeping those IDs also preserves si_timerid and the default sigval.
        timers.insert(id);
        if memory.write(output, &id.to_ne_bytes()).is_err() {
            let removed = SyscallArgs::invoke(
                Sysno::timer_delete,
                &[id.cast_unsigned().into(), 0, 0, 0, 0, 0],
            );
            if removed == Ok(0) {
                timers.remove(&id);
            }
            return Err(Errno::EFAULT);
        }
        Ok(result)
    }

    pub(super) fn delete_on_exec(&self) -> Result<()> {
        let mut timers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(&id) = timers.iter().next() {
            // SAFETY: id names a timer created by this process; no pointers are passed.
            unsafe { syscalls::syscall!(Sysno::timer_delete, id.cast_unsigned() as usize) }
                .map_err(Errno::into_io)
                .context("delete POSIX timer on exec")?;
            timers.remove(&id);
        }
        Ok(())
    }
}
