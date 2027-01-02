// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Guest layout and vCPU bootstrap.
//!
//! The VMM writes the page tables and syscall stub before starting the vCPU.
//! Each payload byte has the same virtual and guest physical address.
//!
//! Each architecture provides the same `Machine`, `VcpuState`, and `Regs`
//! interface, so the syscall broker never names a guest register.

use super::ErrnoExt;
use super::fds::BrokerHandle;
use super::memory::GuestMemory;
use anyhow::{Context, Result, bail};
use kvm_ioctls::{Kvm, VcpuFd, VmFd};
use landstrip_sandbox::sync::MutexExt;
use std::mem::offset_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use syscalls::{Errno, Sysno};

#[cfg_attr(target_arch = "aarch64", path = "../arch/arm64/vm.rs")]
#[cfg_attr(target_arch = "x86_64", path = "../arch/x64/vm.rs")]
mod arch;

pub(super) use arch::{Machine, Regs, VcpuState};

/// Mapped guest virtual address space (64 GiB, leaving a 4 KiB mapped page
/// above `STACK_TOP` so wide SIMD or stack-top reads never cross unmapped end).
pub(crate) const ADDRESS_SPACE_SIZE: usize = 64 << 30;
pub(crate) const ADDRESS_SPACE_BYTES: u64 = ADDRESS_SPACE_SIZE as u64;
const PT_ARENA_BYTES: u64 = 128 << 20;
/// Number of guest virtual address bytes usable by the payload.
pub const USER_ADDRESS_BYTES: u64 = ADDRESS_SPACE_BYTES - PT_ARENA_BYTES;
pub(super) const PT_ARENA_BASE: u64 = USER_ADDRESS_BYTES;
pub(crate) const STACK_TOP: u64 = USER_ADDRESS_BYTES - PAGE_BYTES;
const MAPPING_RESERVE: u64 = 0x0100_0000;
/// Highest guest address the broker may map a payload region below.
pub const MAPPING_CEILING: u64 = STACK_TOP - MAPPING_RESERVE;

/// Guest page size, which the payload sees as `AT_PAGESZ`.
pub(super) const PAGE_LEN: usize = 4096;
/// Guest page size in bytes.
pub const PAGE_BYTES: u64 = PAGE_LEN as u64;
pub(super) const HUGE_PAGE_SIZE: u64 = 2 << 20;
pub(super) const GIB_BYTES: u64 = 1 << 30;
pub(super) const TABLE_ENTRIES: u64 = PAGE_BYTES / 8;

/// End of the supervisor-only first huge page, which the payload must not map.
pub const RESERVED_END: u64 = HUGE_PAGE_SIZE;
const KVM_API_VERSION: i32 = 12;
pub(super) const SEGV_MAPERR: i32 = 1;
pub(super) const SEGV_ACCERR: i32 = 2;
pub(super) const FPE_FLTINV: i32 = 7;

#[derive(Clone, Copy)]
pub(super) struct GuestFault {
    pub(super) signal: i32,
    pub(super) code: i32,
    pub(super) address: u64,
    pub(super) is_page_fault: bool,
}

/// Why the vCPU returned to the VMM.
pub(super) enum ExitReason {
    /// The payload issued a system call, which the guest registers describe.
    Syscall,
    /// A host signal interrupted the vCPU.
    Interrupted,
    Fault(GuestFault),
}

impl Regs {
    pub(crate) fn syscall(&self) -> Option<Sysno> {
        usize::try_from(self.number()).ok().and_then(Sysno::new)
    }

    pub(crate) fn set_syscall_result(&mut self, result: std::result::Result<u64, Errno>) {
        self.set_result(match result {
            Ok(value) => value,
            Err(errno) => errno.negated(),
        });
    }

    pub(crate) fn read_ucontext_meta(raw: &[u8]) -> Option<(u64, (u64, i32, u64))> {
        let stack_off = offset_of!(libc::ucontext_t, uc_stack);
        let mask_off = offset_of!(libc::ucontext_t, uc_sigmask);
        if raw.len() < mask_off + 8 || raw.len() < stack_off + 24 {
            return None;
        }
        let mask = u64::from_le_bytes(raw[mask_off..mask_off + 8].try_into().ok()?);
        let sp = u64::from_le_bytes(raw[stack_off..stack_off + 8].try_into().ok()?);
        let flags = i32::from_le_bytes(raw[stack_off + 8..stack_off + 12].try_into().ok()?);
        let size = u64::from_le_bytes(raw[stack_off + 16..stack_off + 24].try_into().ok()?);
        Some((mask, (sp, flags, size)))
    }
}

/// vCPUs of exited guest threads, kept so later threads reuse their kernel
/// slots instead of exhausting the per-VM vCPU limit.
pub(super) struct VcpuPool {
    next_id: AtomicU64,
    id_limit: u64,
    tlb_epoch: AtomicU64,
    idle: Mutex<Vec<BrokerHandle<VcpuFd>>>,
}

impl VcpuPool {
    pub(super) fn new(kvm: &Kvm, arch_limit: u64) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            id_limit: (kvm.get_max_vcpus().min(kvm.get_max_vcpu_id()) as u64).min(arch_limit),
            tlb_epoch: AtomicU64::new(0),
            idle: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn next_id(&self) -> Result<u64> {
        self.next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                if id < self.id_limit {
                    Some(id + 1)
                } else {
                    None
                }
            })
            .map_err(|_| Errno::EAGAIN.into_io())
            .context("allocate a guest vCPU ID")
    }

    pub(super) fn bump_tlb(&self) {
        self.tlb_epoch.fetch_add(1, Ordering::Release);
    }

    pub(super) fn tlb_epoch(&self) -> u64 {
        self.tlb_epoch.load(Ordering::Acquire)
    }
}

impl Machine {
    pub(crate) fn create(
        memory: GuestMemory,
        device: BrokerHandle<Kvm>,
    ) -> Result<(Self, BrokerHandle<VcpuFd>)> {
        let (machine, vcpu) = Self::attach(memory, device)?;
        machine.install_layout()?;
        Ok((machine, vcpu))
    }

    pub(crate) fn reset_page_tables(&self) -> Result<()> {
        self.install_page_tables()?;
        self.memory
            .discard_supervisor(PT_ARENA_BASE, PT_ARENA_BYTES);
        self.pool.bump_tlb();
        Ok(())
    }

    pub(crate) fn tlb_epoch(&self) -> u64 {
        self.pool.tlb_epoch()
    }

    pub(super) fn probe() -> Result<()> {
        Self::open_kvm()?
            .create_vm()
            .context("create a KVM virtual machine")?;
        Ok(())
    }

    pub(super) fn open_kvm() -> Result<Kvm> {
        let kvm = Kvm::new().context("open /dev/kvm")?;
        let version = kvm.get_api_version();
        if version != KVM_API_VERSION {
            bail!("unsupported KVM API version {version}");
        }
        Ok(kvm)
    }

    pub(super) fn device_fd(&self) -> BorrowedFd<'_> {
        unsafe { BorrowedFd::borrow_raw(self.device.as_raw_fd()) }
    }

    pub(super) fn restore_device(fd: super::fds::BrokerFd) -> BrokerHandle<Kvm> {
        fd.map_same_fd(|fd| unsafe { Kvm::from_raw_fd(fd.into_raw_fd()) })
    }

    pub(super) fn clone_device(&self) -> Result<BrokerHandle<Kvm>> {
        Ok(Self::restore_device(super::fds::GuestFd::duplicate_above(
            self.device.as_raw_fd(),
        )?))
    }

    pub(super) fn vm(&self) -> &VmFd {
        self.vm.get()
    }

    /// Returns a recycled vCPU when an earlier guest thread has already exited.
    pub(super) fn pop_idle_vcpu(&self) -> Option<BrokerHandle<VcpuFd>> {
        self.pool.idle.lock_ignore_poison().pop()
    }

    /// Returns an exited thread's vCPU to the pool so later threads reuse its
    /// kernel slot.
    pub(super) fn recycle_vcpu(&self, vcpu: BrokerHandle<VcpuFd>) {
        self.pool.idle.lock_ignore_poison().push(vcpu);
    }

    /// Closes broker VM and pooled vCPU descriptors inherited from a
    /// multithreaded parent when its `Arc<Process>` cannot be dropped safely.
    pub(super) fn release_forked_fds(&self) {
        self.vm.close_for_forked_parent();
        self.device.close_for_forked_parent();
        if let Ok(idle) = self.pool.idle.try_lock() {
            for vcpu in idle.iter() {
                vcpu.close_for_forked_parent();
            }
        }
    }
}
