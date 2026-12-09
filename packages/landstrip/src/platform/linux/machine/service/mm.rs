// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::ErrnoExt;
use super::super::fds::GuestFd;
use super::super::memory::GuestMemory;
use super::super::payload::MappedSegment;
pub(super) use super::super::vm::MAPPING_CEILING;
use super::super::vm::{Machine, PAGE_BYTES, RESERVED_END, Regs, STACK_TOP, USER_ADDRESS_BYTES};
use super::{GuestReg, Process, SyscallArgs, WORD_SIZE};
use anyhow::Result;
#[cfg(target_arch = "x86_64")]
use linux_raw_sys::general::MAP_32BIT;
use linux_raw_sys::general::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, MAP_SHARED_VALIDATE,
    MAP_TYPE, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE, PROT_EXEC, PROT_READ, PROT_WRITE,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use syscalls::{Errno, Sysno};

#[cfg(target_arch = "x86_64")]
const MAP_32BIT_CEILING: u64 = 0x8000_0000;
const PROT_RWX: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;
#[cfg(target_arch = "x86_64")]
const PROT_MASK: u32 = PROT_RWX;
#[cfg(target_arch = "aarch64")]
const PROT_MASK: u32 = PROT_RWX | linux_raw_sys::general::PROT_BTI;

static NEXT_SHM_ID: AtomicU64 = AtomicU64::new(1);

pub(super) struct MemoryCall<'a> {
    pub(super) process: &'a Process,
    pub(super) registers: &'a Regs,
}

impl MemoryCall<'_> {
    pub(super) fn dispatch(&self, syscall: Sysno) -> Option<Result<u64, Errno>> {
        let process = self.process;
        let registers = self.registers;
        let memory = &process.machine.memory;
        Some(match syscall {
            Sysno::mmap => process.mmap(registers, memory),
            Sysno::mremap => process.mremap(registers, memory),
            Sysno::msync => process.msync(registers, memory),
            Sysno::mincore => process.mincore(registers, memory),
            Sysno::shmat => process.shmat(registers, memory),
            Sysno::shmdt => process.shmdt(registers, memory),
            Sysno::mlock | Sysno::mlock2 | Sysno::munlock => {
                process.mlock_range(registers, memory, syscall)
            }
            Sysno::mlockall => process.mlockall(registers),
            Sysno::munlockall => SyscallArgs::invoke(syscall, &SyscallArgs::raw(registers)),
            Sysno::mbind => process.mbind(registers, memory),
            Sysno::set_mempolicy_home_node => process.set_mempolicy_home_node(registers, memory),
            Sysno::mseal => Process::mseal(registers),
            Sysno::remap_file_pages => Process::remap_file_pages(registers),
            Sysno::map_shadow_stack => Process::map_shadow_stack(registers),
            Sysno::pkey_alloc => Process::pkey_alloc(registers),
            Sysno::pkey_free => Process::pkey_free(),
            Sysno::pkey_mprotect => process.pkey_mprotect(registers, memory),
            Sysno::brk => Ok(process.brk(registers.arguments()[0], memory)),
            Sysno::munmap => process.munmap(registers, memory),
            Sysno::mprotect => process.mprotect(registers, memory),
            Sysno::madvise => process.madvise(registers, memory),
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageSource {
    Executable,
    Interpreter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MappingKind {
    Anonymous,
    Image {
        source: ImageSource,
        base_addr: u64,
        file_offset: u64,
    },
    HostBacked,
    SysvShm {
        base: u64,
        id: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MappingMeta {
    pub(crate) kind: MappingKind,
    pub(crate) prot: u32,
    pub(crate) shared: bool,
    /// Host VMA attributes must be reset when this range is reused.
    pub(crate) advised: bool,
    pub(crate) dont_fork: bool,
}

impl MappingMeta {
    const fn anon(prot: u32) -> Self {
        Self {
            kind: MappingKind::Anonymous,
            prot: prot & PROT_MASK,
            shared: false,
            advised: false,
            dont_fork: false,
        }
    }

    pub(crate) const fn needs_host_restore(self) -> bool {
        matches!(
            self.kind,
            MappingKind::HostBacked | MappingKind::SysvShm { .. }
        ) || self.advised
    }

    pub(crate) const fn relocated(mut self, old_addr: u64, new_addr: u64) -> Self {
        match self.kind {
            MappingKind::SysvShm { base, id } => {
                self.kind = if let Some(offset) = old_addr.checked_sub(base)
                    && let Some(relocated_base) = new_addr.checked_sub(offset)
                    && relocated_base >= RESERVED_END
                {
                    MappingKind::SysvShm {
                        base: relocated_base,
                        id,
                    }
                } else {
                    MappingKind::HostBacked
                };
            }
            MappingKind::Image {
                source,
                base_addr,
                file_offset,
            } => {
                let adjusted = file_offset.saturating_add(old_addr.saturating_sub(base_addr));
                self.kind = MappingKind::Image {
                    source,
                    base_addr: new_addr,
                    file_offset: adjusted,
                };
            }
            MappingKind::Anonymous | MappingKind::HostBacked => {}
        }
        self
    }

    const fn format_perms(self) -> [u8; 4] {
        let r = if self.prot & libc::PROT_READ.cast_unsigned() != 0 {
            b'r'
        } else {
            b'-'
        };
        let w = if self.prot & libc::PROT_WRITE.cast_unsigned() != 0 {
            b'w'
        } else {
            b'-'
        };
        let x = if self.prot & libc::PROT_EXEC.cast_unsigned() != 0 {
            b'x'
        } else {
            b'-'
        };
        let s = if self.shared { b's' } else { b'p' };
        [r, w, x, s]
    }
}

#[derive(Clone)]
pub(crate) struct AddressSpace {
    heap_floor: u64,
    break_point: u64,
    interpreter: Option<PathBuf>,
    pub(crate) regions: BTreeMap<u64, (u64, MappingMeta)>,
}

impl AddressSpace {
    pub(crate) const fn page_align_len(size: u64) -> Option<u64> {
        match size.checked_add(PAGE_BYTES - 1) {
            Some(aligned) => Some(aligned & !(PAGE_BYTES - 1)),
            None => None,
        }
    }

    pub(crate) fn new(
        payload_end: u64,
        segments: &[MappedSegment],
        interpreter: Option<PathBuf>,
    ) -> Self {
        let heap_floor = Self::page_align_len(payload_end).unwrap_or(u64::MAX);
        let mut space = Self {
            heap_floor,
            break_point: heap_floor,
            interpreter,
            regions: BTreeMap::new(),
        };
        let rw = (libc::PROT_READ | libc::PROT_WRITE).cast_unsigned();
        for &seg in segments {
            let source = if seg.interpreter {
                ImageSource::Interpreter
            } else {
                ImageSource::Executable
            };
            let file_end = seg.file_end.min(seg.end);
            if seg.start < file_end {
                space.insert_image_segment(seg.start, file_end, seg.prot, source, seg.file_offset);
            }
            if file_end < seg.end {
                space.insert_segment(file_end, seg.end, seg.prot);
            }
        }
        space.insert_range(MAPPING_CEILING, USER_ADDRESS_BYTES, MappingMeta::anon(rw));
        space
    }

    fn insert_image_segment(
        &mut self,
        start: u64,
        end: u64,
        prot: u32,
        source: ImageSource,
        file_offset: u64,
    ) {
        if start >= end {
            return;
        }
        let meta = MappingMeta {
            kind: MappingKind::Image {
                source,
                base_addr: start,
                file_offset,
            },
            prot,
            shared: false,
            advised: false,
            dont_fork: false,
        };
        let overlapped = self.take_overlapping(start, end);
        let mut cursor = start;
        for (ov_start, ov_end, ov_meta) in overlapped {
            if cursor < ov_start {
                self.insert_range(cursor, ov_start, meta);
            }
            let mut merged = meta;
            merged.prot |= ov_meta.prot;
            self.insert_range(ov_start, ov_end, merged);
            cursor = ov_end;
        }
        if cursor < end {
            self.insert_range(cursor, end, meta);
        }
    }

    fn insert_segment(&mut self, start: u64, end: u64, prot: u32) {
        if start >= end {
            return;
        }
        let overlapped = self.take_overlapping(start, end);
        let mut cursor = start;
        for (ov_start, ov_end, ov_meta) in overlapped {
            if cursor < ov_start {
                self.insert_range(cursor, ov_start, MappingMeta::anon(prot));
            }
            self.insert_range(ov_start, ov_end, MappingMeta::anon(ov_meta.prot | prot));
            cursor = ov_end;
        }
        if cursor < end {
            self.insert_range(cursor, end, MappingMeta::anon(prot));
        }
    }

    pub(super) const fn break_point(&self) -> u64 {
        self.break_point
    }

    pub(crate) fn dont_fork_ranges(&self) -> Vec<(u64, u64)> {
        self.regions
            .iter()
            .filter_map(|(&start, &(end, meta))| meta.dont_fork.then_some((start, end)))
            .collect()
    }

    pub(crate) fn writable_private_ranges(&self) -> Vec<(u64, u64)> {
        self.regions
            .iter()
            .filter_map(|(&start, &(end, meta))| {
                (!meta.shared && meta.prot & libc::PROT_WRITE.cast_unsigned() != 0)
                    .then_some((start, end))
            })
            .collect()
    }

    pub(crate) fn mapped_bytes(&self) -> u64 {
        self.regions.iter().fold(0_u64, |acc, (&start, &(end, _))| {
            acc.saturating_add(end.saturating_sub(start))
        })
    }

    pub(crate) fn overlapping_bytes(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        self.regions
            .range(..end)
            .filter(|&(_, &(e, _))| e > start)
            .map(|(&s, &(e, _))| e.min(end).saturating_sub(s.max(start)))
            .fold(0_u64, u64::saturating_add)
    }

    fn allows_as_growth(&self, replaced_start: u64, replaced_end: u64, added_bytes: u64) -> bool {
        let limit = GuestFd::as_soft_limit();
        if limit == libc::RLIM64_INFINITY {
            return true;
        }
        let replaced = self.overlapping_bytes(replaced_start, replaced_end);
        self.mapped_bytes()
            .saturating_sub(replaced)
            .checked_add(added_bytes)
            .is_some_and(|total| total <= limit)
    }

    pub(super) fn sync_page_tables(&self, machine: &Machine) -> Result<()> {
        for (&start, &(end, meta)) in &self.regions {
            if start < end {
                let hprot = Process::host_prot(meta.prot);
                if hprot != (libc::PROT_READ | libc::PROT_WRITE) {
                    machine
                        .memory
                        .protect_host(start, end - start, hprot)
                        .map_err(Errno::into_io)?;
                }
                machine.protect_pages(start, end - start, meta.prot)?;
            }
        }
        Ok(())
    }

    const fn heap_end(&self) -> u64 {
        match Self::page_align_len(self.break_point) {
            Some(end) => end,
            None => u64::MAX,
        }
    }

    pub(crate) fn format_proc_maps(&self, exe: &Path) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let heap_end = self.heap_end();
        for (&start, &(end, meta)) in &self.regions {
            let perms_bytes = meta.format_perms();
            let perms = std::str::from_utf8(&perms_bytes).unwrap_or("rwxp");
            if start >= MAPPING_CEILING {
                let shown_end = end.min(STACK_TOP);
                if start < shown_end {
                    let _ = writeln!(
                        out,
                        "{start:08x}-{shown_end:08x} {perms} 00000000 00:00 0                          [stack]",
                    );
                }
            } else if let MappingKind::Image {
                source,
                base_addr,
                file_offset,
            } = meta.kind
            {
                let off = file_offset.saturating_add(start.saturating_sub(base_addr));
                let path = match source {
                    ImageSource::Executable => Some(exe),
                    ImageSource::Interpreter => self.interpreter.as_deref(),
                };
                if let Some(path) = path {
                    let _ = writeln!(
                        out,
                        "{start:08x}-{end:08x} {perms} {off:08x} 00:00 0                          {}",
                        path.display()
                    );
                } else {
                    let _ = writeln!(out, "{start:08x}-{end:08x} {perms} {off:08x} 00:00 0");
                }
            } else if start >= self.heap_floor && end <= heap_end {
                let _ = writeln!(
                    out,
                    "{start:08x}-{end:08x} {perms} 00000000 00:00 0                          [heap]"
                );
            } else {
                let _ = writeln!(out, "{start:08x}-{end:08x} {perms} 00000000 00:00 0");
            }
        }
        out
    }

    fn regions_overlap(&self, start: u64, end: u64) -> bool {
        start < end
            && self
                .regions
                .range(..end)
                .next_back()
                .is_some_and(|(_, &(entry_end, _))| entry_end > start)
    }

    pub(crate) fn overlaps(&self, start: u64, end: u64) -> bool {
        self.regions_overlap(start, end)
    }

    pub(crate) fn is_fully_mapped(&self, start: u64, end: u64) -> bool {
        let mut cursor = start;
        while cursor < end {
            if let Some((_, &(entry_end, _))) = self.regions.range(..=cursor).next_back()
                && entry_end > cursor
            {
                cursor = entry_end;
                continue;
            }
            return false;
        }
        true
    }

    pub(crate) fn covering_meta(&self, start: u64, end: u64) -> Option<MappingMeta> {
        let (_, &(mut cursor, mut meta)) = self.regions.range(..=start).next_back()?;
        while cursor < end {
            let &(next_end, next) = self.regions.get(&cursor)?;
            if next.kind != meta.kind
                || next.prot != meta.prot
                || next.shared != meta.shared
                || next.dont_fork != meta.dont_fork
            {
                return None;
            }
            // Advice bookkeeping can stay split after the kernel has merged
            // VMAs again. Let host mremap check the actual VMA boundaries.
            meta.advised |= next.advised;
            cursor = next_end;
        }
        Some(meta)
    }

    fn take_overlapping(&mut self, start: u64, end: u64) -> Vec<(u64, u64, MappingMeta)> {
        if start >= end {
            return Vec::new();
        }
        let mut keys = Vec::new();
        if let Some((&prev_start, &(prev_end, _))) = self.regions.range(..start).next_back()
            && prev_end > start
        {
            keys.push(prev_start);
        }
        keys.extend(self.regions.range(start..end).map(|(&key, _)| key));
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some((entry_end, meta)) = self.regions.remove(&key) {
                removed.push((key.max(start), entry_end.min(end), meta));
                if key < start {
                    self.regions.insert(key, (start, meta));
                }
                if entry_end > end {
                    self.regions.insert(end, (entry_end, meta));
                }
            }
        }
        removed
    }

    pub(crate) fn remove_range(&mut self, start: u64, end: u64) -> bool {
        self.take_overlapping(start, end)
            .into_iter()
            .any(|(_, _, meta)| meta.needs_host_restore())
    }

    fn shm_id_at_base(&self, base: u64) -> Option<u64> {
        self.regions
            .values()
            .find_map(|&(_, meta)| match meta.kind {
                MappingKind::SysvShm { base: b, id } if b == base => Some(id),
                _ => None,
            })
    }

    fn take_shm_segments(&mut self, id: u64) -> Vec<(u64, u64)> {
        let starts: Vec<u64> = self
            .regions
            .iter()
            .filter_map(|(&start, &(_, meta))| {
                matches!(meta.kind, MappingKind::SysvShm { id: seg_id, .. } if seg_id == id)
                    .then_some(start)
            })
            .collect();
        let mut segments = Vec::with_capacity(starts.len());
        for start in starts {
            if let Some((end, _)) = self.regions.remove(&start) {
                segments.push((start, end));
            }
        }
        segments
    }

    pub(crate) fn insert_range(&mut self, start: u64, end: u64, meta: MappingMeta) -> bool {
        let had_host = self.remove_range(start, end);
        if start >= end {
            return had_host;
        }
        if meta.kind == MappingKind::Anonymous && !meta.shared && !meta.advised {
            let mut merged_start = start;
            let mut merged_end = end;
            if let Some((&pred_start, &(pred_end, pred_meta))) =
                self.regions.range(..=start).next_back()
                && pred_end == start
                && start != self.heap_floor
                && pred_meta == meta
            {
                merged_start = pred_start;
                self.regions.remove(&pred_start);
            }
            if let Some(&(succ_end, succ_meta)) = self.regions.get(&end)
                && end != self.heap_floor
                && succ_meta == meta
            {
                merged_end = succ_end;
                self.regions.remove(&end);
            }
            self.regions.insert(merged_start, (merged_end, meta));
        } else {
            self.regions.insert(start, (end, meta));
        }
        had_host
    }

    pub(crate) fn set_prot(&mut self, start: u64, end: u64, prot: u32) {
        let slices = self.take_overlapping(start, end);
        for (seg_start, seg_end, mut meta) in slices {
            meta.prot = prot;
            self.insert_range(seg_start, seg_end, meta);
        }
    }

    pub(crate) fn find_free_top_down(&self, length: u64, floor: u64, ceiling: u64) -> Option<u64> {
        let low = floor.max(RESERVED_END);
        if length == 0 || ceiling <= low || ceiling - low < length {
            return None;
        }
        let occupied: Vec<(u64, u64)> = self
            .regions
            .range(..ceiling)
            .filter_map(|(&s, &(e, _))| (e > low).then_some((s.max(low), e.min(ceiling))))
            .collect();
        let mut cursor = ceiling;
        for &(s, e) in occupied.iter().rev() {
            if e < cursor && cursor - e >= length {
                return Some(cursor - length);
            }
            cursor = cursor.min(s);
        }
        (cursor >= low && cursor - low >= length).then(|| cursor - length)
    }
}

/// A guest `mmap` at a chosen address that the host kernel backs.
struct HostMapping {
    address: u64,
    length: u64,
    prot: u32,
    flags: u64,
    fd: u64,
    offset: u64,
    anonymous: bool,
}

impl HostMapping {
    fn install(&self, memory: &GuestMemory) -> std::result::Result<(), Errno> {
        #[cfg(target_arch = "x86_64")]
        let placement_mask = u64::from(MAP_FIXED | MAP_FIXED_NOREPLACE | MAP_32BIT);
        #[cfg(target_arch = "aarch64")]
        let placement_mask = u64::from(MAP_FIXED | MAP_FIXED_NOREPLACE);

        let flags = self.flags;
        let unsupported = u64::from((libc::MAP_GROWSDOWN | libc::MAP_HUGETLB).cast_unsigned());
        if GuestReg(flags).as_u32() & MAP_TYPE == MAP_SHARED_VALIDATE
            && ((flags >> 32) != 0 || flags & unsupported != 0)
        {
            return Err(Errno::EOPNOTSUPP);
        }
        let (host_fd, file_offset) = if self.anonymous {
            (-1, 0)
        } else {
            let Some(descriptor) = GuestFd::from_reg(self.fd).valid() else {
                return Err(Errno::EBADF);
            };
            let Ok(off) = libc::off_t::try_from(self.offset) else {
                return Err(Errno::EINVAL);
            };
            (descriptor, off)
        };
        let host_prot = Process::host_prot(self.prot);
        let host_flags = GuestReg(flags & !placement_mask).as_i32();
        memory.map_host(
            self.address,
            self.length,
            host_prot,
            host_flags,
            host_fd,
            file_offset,
        )
    }
}

/// An existing guest mapping and the length `mremap` resizes it to.
#[derive(Clone, Copy)]
struct Remap {
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    meta: MappingMeta,
}

impl Process {
    const fn host_prot(prot: u32) -> i32 {
        let rwx = prot & PROT_RWX;
        if rwx == 0 {
            libc::PROT_NONE
        } else if rwx & libc::PROT_WRITE.cast_unsigned() != 0 {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        }
    }

    pub(super) fn mmap(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let [hint, size, protection, flags, fd, offset] = registers.arguments();
        if size == 0 {
            return Err(Errno::EINVAL);
        }
        let length = AddressSpace::page_align_len(size).ok_or(Errno::ENOMEM)?;
        let map_type = GuestReg(flags).as_u32() & MAP_TYPE;
        if !matches!(map_type, MAP_SHARED | MAP_PRIVATE | MAP_SHARED_VALIDATE) {
            return Err(Errno::EINVAL);
        }
        let unsupported = u64::from((libc::MAP_GROWSDOWN | libc::MAP_HUGETLB).cast_unsigned());
        if map_type != MAP_SHARED_VALIDATE && flags & unsupported != 0 {
            return Err(Errno::EINVAL);
        }
        let anonymous = flags & u64::from(MAP_ANONYMOUS) != 0;
        if !anonymous && !offset.is_multiple_of(PAGE_BYTES) {
            return Err(Errno::EINVAL);
        }
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let address = Self::select_mmap_address(&space, memory, hint, length, flags)?;
        if !space.allows_as_growth(address, address + length, length) {
            return Err(Errno::ENOMEM);
        }
        let prot = GuestReg(protection).as_u32() & PROT_MASK;
        let hprot = Self::host_prot(prot);
        let is_shared = matches!(map_type, MAP_SHARED | MAP_SHARED_VALIDATE);
        if anonymous && !is_shared {
            return self.install_anon_mmap(&mut space, memory, address, length, prot, hprot);
        }
        HostMapping {
            address,
            length,
            prot,
            flags,
            fd,
            offset,
            anonymous,
        }
        .install(memory)?;
        if self.machine.protect_pages(address, length, prot).is_err() {
            let _ = memory.restore_anonymous(address, length);
            return Err(Errno::ENOMEM);
        }
        space.insert_range(
            address,
            address + length,
            MappingMeta {
                kind: MappingKind::HostBacked,
                prot,
                shared: is_shared,
                advised: false,
                dont_fork: false,
            },
        );
        Ok(address)
    }

    fn install_anon_mmap(
        &self,
        space: &mut AddressSpace,
        memory: &GuestMemory,
        address: u64,
        length: u64,
        prot: u32,
        hprot: i32,
    ) -> Result<u64, Errno> {
        let removed = space.take_overlapping(address, address + length);
        let had_host = removed
            .iter()
            .any(|&(_, _, meta)| meta.needs_host_restore());
        let had_non_rw = removed.iter().any(|&(_, _, meta)| {
            Self::host_prot(meta.prot) != (libc::PROT_READ | libc::PROT_WRITE)
        });
        let cleared = if had_host {
            memory.restore_anonymous(address, length)
        } else {
            if had_non_rw
                && memory
                    .protect_host(address, length, libc::PROT_READ | libc::PROT_WRITE)
                    .is_err()
            {
                let _ = self.machine.protect_pages(address, length, 0);
                return Err(Errno::ENOMEM);
            }
            memory.discard(address, length)
        };
        if cleared.is_err() {
            let _ = self.machine.protect_pages(address, length, 0);
            return Err(Errno::ENOMEM);
        }
        if hprot != (libc::PROT_READ | libc::PROT_WRITE)
            && let Err(errno) = memory.protect_host(address, length, hprot)
        {
            let _ = self.machine.protect_pages(address, length, 0);
            return Err(errno);
        }
        if self.machine.protect_pages(address, length, prot).is_err() {
            return Err(Errno::ENOMEM);
        }
        space.insert_range(address, address + length, MappingMeta::anon(prot));
        Ok(address)
    }

    fn select_mmap_address(
        space: &AddressSpace,
        memory: &GuestMemory,
        hint: u64,
        length: u64,
        flags: u64,
    ) -> std::result::Result<u64, Errno> {
        if flags & u64::from(MAP_FIXED_NOREPLACE) != 0 {
            if !hint.is_multiple_of(PAGE_BYTES) {
                return Err(Errno::EINVAL);
            }
            let Some(end) = hint.checked_add(length) else {
                return Err(Errno::ENOMEM);
            };
            if hint < RESERVED_END || end > memory.size() {
                return Err(Errno::ENOMEM);
            }
            if space.overlaps(hint, end) {
                return Err(Errno::EEXIST);
            }
            return Ok(hint);
        }
        if flags & u64::from(MAP_FIXED) != 0 {
            if !hint.is_multiple_of(PAGE_BYTES) {
                return Err(Errno::EINVAL);
            }
            let Some(end) = hint.checked_add(length) else {
                return Err(Errno::ENOMEM);
            };
            if hint < RESERVED_END || end > memory.size() {
                return Err(Errno::ENOMEM);
            }
            return Ok(hint);
        }
        #[cfg(target_arch = "x86_64")]
        let ceiling = if flags & u64::from(MAP_32BIT) != 0 {
            MAP_32BIT_CEILING
        } else {
            MAPPING_CEILING
        };
        #[cfg(target_arch = "aarch64")]
        let ceiling = MAPPING_CEILING;
        if hint != 0 {
            let aligned_hint = hint & !(PAGE_BYTES - 1);
            if aligned_hint >= RESERVED_END
                && let Some(end) = aligned_hint.checked_add(length)
                && end <= ceiling
                && !space.overlaps(aligned_hint, end)
            {
                return Ok(aligned_hint);
            }
        }
        space
            .find_free_top_down(length, RESERVED_END, ceiling)
            .ok_or(Errno::ENOMEM)
    }

    pub(super) fn munmap(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let [address, size, ..] = registers.arguments();
        if !address.is_multiple_of(PAGE_BYTES) || size == 0 {
            return Err(Errno::EINVAL);
        }
        let length = AddressSpace::page_align_len(size).ok_or(Errno::EINVAL)?;
        let end = address.checked_add(length).ok_or(Errno::EINVAL)?;
        if end > memory.size() {
            return Err(Errno::EINVAL);
        }
        if end <= RESERVED_END {
            return Ok(0);
        }
        let start = address.max(RESERVED_END);
        let unmap_len = end - start;
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = space.take_overlapping(start, end);
        for (seg_start, seg_end, meta) in removed {
            Self::release_host(memory, seg_start, seg_end - seg_start, meta);
        }
        let _ = self.machine.protect_pages(start, unmap_len, 0);
        Ok(0)
    }

    /// Returns an unmapped guest range to the zeroed read-write host state.
    fn release_host(memory: &GuestMemory, start: u64, length: u64, meta: MappingMeta) {
        if meta.needs_host_restore() {
            let _ = memory.restore_anonymous(start, length);
            return;
        }
        if Self::host_prot(meta.prot) != (libc::PROT_READ | libc::PROT_WRITE) {
            let _ = memory.protect_host(start, length, libc::PROT_READ | libc::PROT_WRITE);
        }
        let _ = memory.discard(start, length);
    }

    pub(super) fn mremap(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let valid_flags = u64::from(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP);
        let [old_addr, old_size, new_size, flags, new_addr, ..] = registers.arguments();
        if flags & !valid_flags != 0
            || (flags & u64::from(MREMAP_FIXED | MREMAP_DONTUNMAP) != 0
                && flags & u64::from(MREMAP_MAYMOVE) == 0)
            || !old_addr.is_multiple_of(PAGE_BYTES)
            || old_size == 0
            || new_size == 0
        {
            return Err(Errno::EINVAL);
        }
        let old_len = AddressSpace::page_align_len(old_size).ok_or(Errno::EINVAL)?;
        let new_len = AddressSpace::page_align_len(new_size).ok_or(Errno::ENOMEM)?;
        let old_end = old_addr.checked_add(old_len).ok_or(Errno::EINVAL)?;
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let meta = space
            .covering_meta(old_addr, old_end)
            .ok_or(Errno::EFAULT)?;
        let dont_unmap = flags & u64::from(MREMAP_DONTUNMAP) != 0;
        if dont_unmap && (old_len != new_len || meta.kind != MappingKind::Anonymous || meta.shared)
        {
            return Err(Errno::EINVAL);
        }
        if flags & u64::from(MREMAP_FIXED) != 0 {
            let remap = Remap {
                old_addr,
                old_len,
                new_len,
                meta,
            };
            return self.mremap_fixed(&mut space, memory, remap, new_addr, dont_unmap);
        }
        if dont_unmap {
            if !space.allows_as_growth(0, 0, new_len) {
                return Err(Errno::ENOMEM);
            }
            let dest = space
                .find_free_top_down(new_len, RESERVED_END, MAPPING_CEILING)
                .ok_or(Errno::ENOMEM)?;
            if let Err((errno, _, unmapped_dest)) = memory.remap_host(
                old_addr,
                old_len,
                dest,
                new_len,
                libc::MREMAP_DONTUNMAP,
                true,
            ) {
                if unmapped_dest {
                    space.remove_range(dest, dest + new_len);
                    let _ = self.machine.protect_pages(dest, new_len, 0);
                }
                return Err(errno);
            }
            let _ = self.machine.protect_pages(dest, new_len, meta.prot);
            space.insert_range(dest, dest + new_len, meta);
            return Ok(dest);
        }
        let remap = Remap {
            old_addr,
            old_len,
            new_len,
            meta,
        };
        self.mremap_resize(&mut space, memory, remap, flags)
    }

    fn mremap_fixed(
        &self,
        space: &mut AddressSpace,
        memory: &GuestMemory,
        remap: Remap,
        new_addr: u64,
        dont_unmap: bool,
    ) -> Result<u64, Errno> {
        let Remap {
            old_addr,
            old_len,
            new_len,
            meta,
        } = remap;
        let old_end = old_addr + old_len;
        let new_end = new_addr.checked_add(new_len).ok_or(Errno::EINVAL)?;
        if !new_addr.is_multiple_of(PAGE_BYTES)
            || new_addr < RESERVED_END
            || new_end > memory.size()
            || !(old_end <= new_addr || new_end <= old_addr)
        {
            return Err(Errno::EINVAL);
        }
        let freed = if dont_unmap { 0 } else { old_len };
        let dst_overlap = space.overlapping_bytes(new_addr, new_end);
        let limit = GuestFd::as_soft_limit();
        if limit != libc::RLIM64_INFINITY
            && space
                .mapped_bytes()
                .saturating_sub(freed.saturating_add(dst_overlap))
                .checked_add(new_len)
                .is_none_or(|total| total > limit)
        {
            return Err(Errno::ENOMEM);
        }
        let extra = if dont_unmap {
            libc::MREMAP_DONTUNMAP
        } else {
            0
        };
        if let Err((errno, shrunk_tail, unmapped_dest)) =
            memory.remap_host(old_addr, old_len, new_addr, new_len, extra, dont_unmap)
        {
            if shrunk_tail {
                let tail_start = old_addr + new_len;
                space.remove_range(tail_start, old_end);
                let _ = self.machine.protect_pages(tail_start, old_len - new_len, 0);
            }
            if unmapped_dest {
                space.remove_range(new_addr, new_end);
                let _ = self.machine.protect_pages(new_addr, new_len, 0);
            }
            return Err(errno);
        }
        if !dont_unmap {
            let _ = self.machine.protect_pages(old_addr, old_len, 0);
            space.remove_range(old_addr, old_end);
        }
        let _ = self.machine.protect_pages(new_addr, new_len, meta.prot);
        space.insert_range(new_addr, new_end, meta.relocated(old_addr, new_addr));
        Ok(new_addr)
    }

    fn mremap_resize(
        &self,
        space: &mut AddressSpace,
        memory: &GuestMemory,
        remap: Remap,
        flags: u64,
    ) -> Result<u64, Errno> {
        let Remap {
            old_addr,
            old_len,
            new_len,
            meta,
        } = remap;
        let old_end = old_addr + old_len;
        if new_len == old_len {
            return Ok(old_addr);
        }
        if new_len < old_len {
            let tail_start = old_addr + new_len;
            let tail_len = old_len - new_len;
            space.remove_range(tail_start, old_end);
            Self::release_host(memory, tail_start, tail_len, meta);
            let _ = self.machine.protect_pages(tail_start, tail_len, 0);
            return Ok(old_addr);
        }
        if !space.allows_as_growth(0, 0, new_len - old_len) {
            return Err(Errno::ENOMEM);
        }
        if meta.needs_host_restore()
            && let Some(new_end) = old_addr.checked_add(new_len)
            && new_end <= memory.size()
            && !space.overlaps(old_end, new_end)
        {
            match memory.grow_host(old_addr, old_len, new_len) {
                Ok(()) => {
                    if self
                        .machine
                        .protect_pages(old_end, new_len - old_len, meta.prot)
                        .is_err()
                    {
                        return Err(Errno::ENOMEM);
                    }
                    space.insert_range(old_addr, new_end, meta);
                    return Ok(old_addr);
                }
                Err(errno) if flags & u64::from(MREMAP_MAYMOVE) == 0 => return Err(errno),
                Err(_) => {} // Retry at a different guest address below.
            }
        }
        if !meta.needs_host_restore()
            && !meta.shared
            && let Some(new_end) = old_addr.checked_add(new_len)
            && new_end <= memory.size()
            && !space.overlaps(old_end, new_end)
        {
            let ext_len = new_len - old_len;
            if memory.discard(old_end, ext_len).is_err() {
                return Err(Errno::ENOMEM);
            }
            let hprot = Self::host_prot(meta.prot);
            if hprot != (libc::PROT_READ | libc::PROT_WRITE)
                && memory.protect_host(old_end, ext_len, hprot).is_err()
            {
                return Err(Errno::ENOMEM);
            }
            if self
                .machine
                .protect_pages(old_end, ext_len, meta.prot)
                .is_err()
            {
                return Err(Errno::ENOMEM);
            }
            space.insert_range(old_addr, new_end, meta);
            return Ok(old_addr);
        }
        if flags & u64::from(MREMAP_MAYMOVE) == 0 {
            return Err(Errno::ENOMEM);
        }
        let dest = space
            .find_free_top_down(new_len, RESERVED_END, MAPPING_CEILING)
            .ok_or(Errno::ENOMEM)?;
        if let Err((errno, shrunk_tail, unmapped_dest)) =
            memory.remap_host(old_addr, old_len, dest, new_len, 0, false)
        {
            if shrunk_tail {
                let tail_start = old_addr + new_len;
                space.remove_range(tail_start, old_end);
                let _ = self.machine.protect_pages(tail_start, old_len - new_len, 0);
            }
            if unmapped_dest {
                space.remove_range(dest, dest + new_len);
                let _ = self.machine.protect_pages(dest, new_len, 0);
            }
            return Err(errno);
        }
        let _ = self.machine.protect_pages(old_addr, old_len, 0);
        let _ = self.machine.protect_pages(dest, new_len, meta.prot);
        space.remove_range(old_addr, old_end);
        space.insert_range(dest, dest + new_len, meta.relocated(old_addr, dest));
        Ok(dest)
    }

    pub(super) fn mprotect(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let [address, size, protection, ..] = registers.arguments();
        if !address.is_multiple_of(PAGE_BYTES) || protection & !u64::from(PROT_MASK) != 0 {
            return Err(Errno::EINVAL);
        }
        if size == 0 {
            return Ok(0);
        }
        let length = AddressSpace::page_align_len(size).ok_or(Errno::ENOMEM)?;
        let end = address.checked_add(length).ok_or(Errno::ENOMEM)?;
        if address < RESERVED_END || end > memory.size() {
            return Err(Errno::ENOMEM);
        }
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !space.is_fully_mapped(address, end) {
            return Err(Errno::ENOMEM);
        }
        let prot = GuestReg(protection).as_u32();
        let hprot = Self::host_prot(prot);
        memory.protect_host(address, length, hprot)?;
        if self.machine.protect_pages(address, length, prot).is_err() {
            return Err(Errno::ENOMEM);
        }
        space.set_prot(address, end, prot);
        Ok(0)
    }

    pub(super) fn madvise(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let [address, size, advice, ..] = registers.arguments();
        if !address.is_multiple_of(PAGE_BYTES) {
            return Err(Errno::EINVAL);
        }
        let length = AddressSpace::page_align_len(size).ok_or(Errno::EINVAL)?;
        let end = address.checked_add(length).ok_or(Errno::EINVAL)?;
        // A zero-length call probes the host kernel's supported advice values.
        // In particular, invalid advice must fail even for an unmapped range.
        let valid = SyscallArgs::invoke(Sysno::madvise, &[0, 0, advice, 0, 0, 0])?;
        if length == 0 {
            return Ok(valid);
        }
        let advice = GuestReg(advice).as_i32();
        let persistent = matches!(
            advice,
            libc::MADV_NORMAL
                | libc::MADV_RANDOM
                | libc::MADV_SEQUENTIAL
                | libc::MADV_DONTFORK
                | libc::MADV_DOFORK
                | libc::MADV_WIPEONFORK
                | libc::MADV_KEEPONFORK
                | libc::MADV_DONTDUMP
                | libc::MADV_DODUMP
                | libc::MADV_MERGEABLE
                | libc::MADV_UNMERGEABLE
                | libc::MADV_HUGEPAGE
                | libc::MADV_NOHUGEPAGE
        );
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let regions: Vec<_> = space
            .regions
            .range(..end)
            .filter_map(|(&start, &(stop, meta))| {
                (stop > address).then_some((start.max(address), stop.min(end), meta))
            })
            .collect();
        let mut cursor = address;
        let mut hole = false;
        for (start, stop, mut meta) in regions {
            hole |= cursor < start;
            cursor = stop;
            // The host must be able to read executable guest pages for KVM,
            // even when the guest mapping itself has no read permission.
            if (advice == libc::MADV_POPULATE_READ
                && meta.prot & libc::PROT_READ.cast_unsigned() == 0)
                || (advice == libc::MADV_POPULATE_WRITE
                    && meta.prot & libc::PROT_WRITE.cast_unsigned() == 0)
            {
                return Err(Errno::EINVAL);
            }
            memory.advise(start, stop - start, advice)?;
            if persistent {
                meta.advised = true;
                if advice == libc::MADV_DONTFORK {
                    meta.dont_fork = true;
                } else if advice == libc::MADV_DOFORK {
                    meta.dont_fork = false;
                }
                space.insert_range(start, stop, meta);
            }
        }
        if hole || cursor < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(0)
        }
    }
    pub(super) fn msync(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        const VALID_FLAGS: i32 = libc::MS_ASYNC | libc::MS_INVALIDATE | libc::MS_SYNC;
        let [address, size, flags, ..] = registers.arguments();
        let ms_flags = GuestReg(flags).as_i32();
        if !address.is_multiple_of(PAGE_BYTES)
            || ms_flags & !VALID_FLAGS != 0
            || (ms_flags & libc::MS_ASYNC != 0 && ms_flags & libc::MS_SYNC != 0)
        {
            return Err(Errno::EINVAL);
        }
        if size == 0 {
            return Ok(0);
        }
        let length = AddressSpace::page_align_len(size).ok_or(Errno::ENOMEM)?;
        let end = address.checked_add(length).ok_or(Errno::ENOMEM)?;
        if address < RESERVED_END || end > memory.size() {
            return Err(Errno::ENOMEM);
        }
        let mapped = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_fully_mapped(address, end);
        if !mapped {
            return Err(Errno::ENOMEM);
        }
        let host_addr = memory.address(address, length).map_err(|_| Errno::ENOMEM)?;
        SyscallArgs::invoke(Sysno::msync, &[host_addr, length, flags, 0, 0, 0])
    }

    pub(super) fn mincore(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let [address, size, vector, ..] = registers.arguments();
        if !address.is_multiple_of(PAGE_BYTES) {
            return Err(Errno::EINVAL);
        }
        if size == 0 {
            return Ok(0);
        }
        let length = AddressSpace::page_align_len(size).ok_or(Errno::ENOMEM)?;
        let end = address.checked_add(length).ok_or(Errno::ENOMEM)?;
        let host = memory.address(address, length).map_err(|_| Errno::ENOMEM)?;
        let space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !space.is_fully_mapped(address, end) {
            return Err(Errno::ENOMEM);
        }
        let vector = memory.translated_address(vector, length / PAGE_BYTES);
        let result = SyscallArgs::invoke(Sysno::mincore, &[host, length, vector, 0, 0, 0]);
        drop(space);
        result
    }

    pub(super) fn brk(&self, requested: u64, memory: &GuestMemory) -> u64 {
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if requested < space.heap_floor || requested >= MAPPING_CEILING {
            return space.break_point;
        }
        let Some(new_end) = AddressSpace::page_align_len(requested) else {
            return space.break_point;
        };
        let old_end = space.heap_end();
        if new_end > old_end {
            if space.regions_overlap(old_end, new_end)
                || !space.allows_as_growth(0, 0, new_end - old_end)
            {
                return space.break_point;
            }
            let ext_len = new_end - old_end;
            if memory
                .protect_host(old_end, ext_len, libc::PROT_READ | libc::PROT_WRITE)
                .is_err()
                || memory.discard(old_end, ext_len).is_err()
            {
                return space.break_point;
            }
            let rw = (libc::PROT_READ | libc::PROT_WRITE).cast_unsigned();
            if self.machine.protect_pages(old_end, ext_len, rw).is_err() {
                return space.break_point;
            }
            space.insert_range(old_end, new_end, MappingMeta::anon(rw));
        } else if new_end < old_end {
            if memory
                .restore_anonymous(new_end, old_end - new_end)
                .is_err()
            {
                return space.break_point;
            }
            if self
                .machine
                .protect_pages(new_end, old_end - new_end, 0)
                .is_err()
            {
                return space.break_point;
            }
            space.remove_range(new_end, old_end);
        }
        space.break_point = requested;
        space.break_point
    }

    pub(super) fn shmat(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        const VALID_FLAGS: i32 =
            libc::SHM_RDONLY | libc::SHM_RND | libc::SHM_REMAP | libc::SHM_EXEC;
        let [shmid_raw, shmaddr, shmflg_raw, ..] = registers.arguments();
        let shmid = GuestReg(shmid_raw).as_i32();
        let shmflg = GuestReg(shmflg_raw).as_i32();
        if shmflg & !VALID_FLAGS != 0 || (shmaddr == 0 && shmflg & libc::SHM_REMAP != 0) {
            return Err(Errno::EINVAL);
        }
        let mut ds: libc::shmid_ds = unsafe { std::mem::zeroed() };
        if unsafe { libc::shmctl(shmid, libc::IPC_STAT, &raw mut ds) } < 0 {
            return Err(Errno::last_os(Errno::EINVAL));
        }
        let seg_size = u64::try_from(ds.shm_segsz).unwrap_or(0);
        if seg_size == 0 {
            return Err(Errno::EINVAL);
        }
        let length = AddressSpace::page_align_len(seg_size).ok_or(Errno::ENOMEM)?;
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let address = if shmaddr == 0 {
            space
                .find_free_top_down(length, RESERVED_END, MAPPING_CEILING)
                .ok_or(Errno::ENOMEM)?
        } else {
            let addr = if shmflg & libc::SHM_RND != 0 {
                shmaddr & !(PAGE_BYTES - 1)
            } else if shmaddr.is_multiple_of(PAGE_BYTES) {
                shmaddr
            } else {
                return Err(Errno::EINVAL);
            };
            let end = addr.checked_add(length).ok_or(Errno::EINVAL)?;
            if addr < RESERVED_END || end > memory.size() {
                return Err(Errno::EINVAL);
            }
            if shmflg & libc::SHM_REMAP == 0 && space.overlaps(addr, end) {
                return Err(Errno::EINVAL);
            }
            addr
        };
        if !space.allows_as_growth(address, address + length, length) {
            return Err(Errno::ENOMEM);
        }
        memory.attach_shm(address, length, shmid, shmflg)?;
        let mut prot = libc::PROT_READ.cast_unsigned();
        if shmflg & libc::SHM_RDONLY == 0 {
            prot |= libc::PROT_WRITE.cast_unsigned();
        }
        if shmflg & libc::SHM_EXEC != 0 {
            prot |= libc::PROT_EXEC.cast_unsigned();
        }
        if self.machine.protect_pages(address, length, prot).is_err() {
            let _ = memory.detach_shm(address);
            let _ = memory.restore_anonymous(address, length);
            return Err(Errno::ENOMEM);
        }
        let attachment_id = NEXT_SHM_ID.fetch_add(1, Ordering::Relaxed);
        space.insert_range(
            address,
            address + length,
            MappingMeta {
                kind: MappingKind::SysvShm {
                    base: address,
                    id: attachment_id,
                },
                prot,
                shared: true,
                advised: false,
                dont_fork: false,
            },
        );
        Ok(address)
    }

    pub(super) fn shmdt(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let shmaddr = registers.arguments()[0];
        if !shmaddr.is_multiple_of(PAGE_BYTES) {
            return Err(Errno::EINVAL);
        }
        let mut space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let shm_id = space.shm_id_at_base(shmaddr).ok_or(Errno::EINVAL)?;
        memory.detach_shm(shmaddr)?;
        for (start, end) in space.take_shm_segments(shm_id) {
            let length = end - start;
            let _ = memory.restore_anonymous(start, length);
            let _ = self.machine.protect_pages(start, length, 0);
        }
        Ok(0)
    }

    pub(super) fn mlock_range(
        &self,
        registers: &Regs,
        memory: &GuestMemory,
        syscall: Sysno,
    ) -> Result<u64, Errno> {
        const MLOCK_ONFAULT: i32 = 1;
        let [address, size, flags, ..] = registers.arguments();
        if syscall == Sysno::mlock2 && GuestReg(flags).as_i32() & !MLOCK_ONFAULT != 0 {
            return Err(Errno::EINVAL);
        }
        if size == 0 {
            return Ok(0);
        }
        let start = address & !(PAGE_BYTES - 1);
        let offset = address - start;
        let raw_len = size.checked_add(offset).ok_or(Errno::EINVAL)?;
        let length = AddressSpace::page_align_len(raw_len).ok_or(Errno::EINVAL)?;
        let end = start.checked_add(length).ok_or(Errno::EINVAL)?;
        if start < RESERVED_END || end > memory.size() {
            return Err(Errno::ENOMEM);
        }
        let mapped = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_fully_mapped(start, end);
        if !mapped {
            return Err(Errno::ENOMEM);
        }
        let host_addr = memory.address(start, length).map_err(|_| Errno::ENOMEM)?;
        SyscallArgs::invoke(syscall, &[host_addr, length, flags, 0, 0, 0])
    }

    pub(super) fn mlockall(&self, registers: &Regs) -> Result<u64, Errno> {
        const MCL_VALID: i32 = 1 | 2 | 4;
        let flags = GuestReg(registers.arguments()[0]).as_i32();
        if flags == 0 || flags & !MCL_VALID != 0 {
            return Err(Errno::EINVAL);
        }
        // Lock only active guest mappings, never the 64 GiB backing reservation.
        let space = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lock_flags = u64::from(flags & 4 != 0);
        for (&start, &(end, _)) in &space.regions {
            if start < end
                && let Ok(host_addr) = self.machine.memory.address(start, end - start)
            {
                SyscallArgs::invoke(
                    Sysno::mlock2,
                    &[host_addr, end - start, lock_flags, 0, 0, 0],
                )?;
            }
        }
        Ok(0)
    }

    pub(super) fn mbind(&self, registers: &Regs, memory: &GuestMemory) -> Result<u64, Errno> {
        let [start, len, mode, nodemask, maxnode, flags] = registers.arguments();
        if SyscallArgs::invoke(Sysno::mbind, &[0, 0, u64::MAX, 0, 0, u64::MAX])
            == Err(Errno::ENOSYS)
        {
            return Err(Errno::ENOSYS);
        }
        if !start.is_multiple_of(PAGE_BYTES) || maxnode > 65_536 {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let aligned = AddressSpace::page_align_len(len).ok_or(Errno::EINVAL)?;
        let end = start.checked_add(aligned).ok_or(Errno::EINVAL)?;
        let mapped = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_fully_mapped(start, end);
        if !mapped {
            return Err(Errno::EFAULT);
        }
        let host_start = memory.address(start, aligned).map_err(|_| Errno::EINVAL)?;
        let mask_bytes = maxnode.saturating_sub(1).div_ceil(64) * WORD_SIZE;
        let host_mask = if nodemask == 0 {
            0
        } else {
            memory.translated_address(nodemask, mask_bytes)
        };
        SyscallArgs::invoke(
            Sysno::mbind,
            &[host_start, aligned, mode, host_mask, maxnode, flags],
        )
    }

    pub(super) fn set_mempolicy_home_node(
        &self,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Result<u64, Errno> {
        let [start, len, home_node, flags, ..] = registers.arguments();
        if SyscallArgs::invoke(Sysno::set_mempolicy_home_node, &[0, 0, 0, u64::MAX, 0, 0])
            == Err(Errno::ENOSYS)
        {
            return Err(Errno::ENOSYS);
        }
        if flags != 0 || !start.is_multiple_of(PAGE_BYTES) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let aligned = AddressSpace::page_align_len(len).ok_or(Errno::EINVAL)?;
        let end = start.checked_add(aligned).ok_or(Errno::EINVAL)?;
        let mapped = self
            .space
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_fully_mapped(start, end);
        if !mapped {
            return Err(Errno::ENOMEM);
        }
        let host_start = memory.address(start, aligned).map_err(|_| Errno::EINVAL)?;
        SyscallArgs::invoke(
            Sysno::set_mempolicy_home_node,
            &[host_start, aligned, home_node, flags, 0, 0],
        )
    }

    pub(super) fn mseal(registers: &Regs) -> Result<u64, Errno> {
        if SyscallArgs::invoke(Sysno::mseal, &[0, 0, u64::MAX, 0, 0, 0]) == Err(Errno::ENOSYS) {
            return Err(Errno::ENOSYS);
        }
        let [address, _, flags, ..] = registers.arguments();
        if flags != 0 || !address.is_multiple_of(PAGE_BYTES) {
            return Err(Errno::EINVAL);
        }
        // Sealing host VMAs in `GuestMemory` would prevent `munmap` and `exec`
        // from restoring the backing anonymous reservation.
        Err(Errno::EPERM)
    }

    pub(super) fn remap_file_pages(registers: &Regs) -> Result<u64, Errno> {
        if SyscallArgs::invoke(Sysno::remap_file_pages, &[0, 0, u64::MAX, 0, 0, 0])
            == Err(Errno::ENOSYS)
        {
            return Err(Errno::ENOSYS);
        }
        let _ = registers;
        Err(Errno::EINVAL)
    }

    pub(super) fn map_shadow_stack(registers: &Regs) -> Result<u64, Errno> {
        let probe = SyscallArgs::invoke(Sysno::map_shadow_stack, &[0, 0, u64::MAX, 0, 0, 0]);
        if probe == Err(Errno::ENOSYS) {
            return probe;
        }
        let [_, _, flags, ..] = registers.arguments();
        if flags & !1 != 0 {
            return probe;
        }
        Err(Errno::EOPNOTSUPP)
    }

    pub(super) fn pkey_free() -> Result<u64, Errno> {
        SyscallArgs::invoke(Sysno::pkey_free, &[u64::MAX, 0, 0, 0, 0, 0])
    }

    pub(super) fn pkey_alloc(registers: &Regs) -> Result<u64, Errno> {
        if Self::pkey_free() == Err(Errno::ENOSYS) {
            return Err(Errno::ENOSYS);
        }
        let [flags, access_rights, ..] = registers.arguments();
        if flags != 0 || access_rights & !3 != 0 {
            return Err(Errno::EINVAL);
        }
        Err(Errno::ENOSPC)
    }

    pub(super) fn pkey_mprotect(
        &self,
        registers: &Regs,
        memory: &GuestMemory,
    ) -> Result<u64, Errno> {
        if Self::pkey_free() == Err(Errno::ENOSYS) {
            return Err(Errno::ENOSYS);
        }
        if GuestReg(registers.arguments()[3]).as_i32() == 0 {
            self.mprotect(registers, memory)
        } else {
            Err(Errno::EINVAL)
        }
    }
}
