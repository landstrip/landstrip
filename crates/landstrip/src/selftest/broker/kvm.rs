// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::host::linux::machine::fds::{BrokerBitmap, DEFAULT_RESERVE_FLOOR, HIGH_SPAN, LOW_LIMIT};
use crate::host::linux::machine::memory::{GuestMemory, HostCString};
use crate::host::linux::machine::network::{Info, Kind};
use crate::host::linux::machine::payload::{
    INTERPRETER_FLOOR, Image, MACHINE, PAYLOAD_BASE, SHEBANG_LIMIT, Shebang,
};
use crate::host::linux::machine::policy::{
    Access, DirBase, Missing, Policy, ProbeOpen, ResolveFlags,
};
use crate::host::linux::machine::service::mm::{
    AddressSpace, ImageSource, MappingKind, MappingMeta,
};
use crate::host::linux::machine::vm::{
    MAPPING_CEILING, PAGE_BYTES, RESERVED_END, USER_ADDRESS_BYTES,
};
use crate::host::linux::path_resolution::SymlinkMode;
use crate::host::linux::sockaddr::UnixTarget;
use crate::selftest::context::SandboxContext;
use anyhow::{Context, Result, ensure};
use fastrand::Rng;
use goblin::elf::header::{ET_DYN, ET_EXEC};
use goblin::elf::program_header::program_header64::SIZEOF_PHDR;
use goblin::elf::program_header::{PT_INTERP, PT_LOAD};
use landstrip_sandbox::policy::settings::{
    PathSelector, SandboxFilesystem, SandboxNetwork, Settings,
};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use syscalls::Errno;

const PATH_MAX_BYTES: usize = 4096;
const WINDOW_PAGES: usize = 64;
const HEAP_FLOOR_PAGE: usize = 16;
const WINDOW_BASE: u64 = RESERVED_END;
const STACK_RESERVED_BYTES: u64 = USER_ADDRESS_BYTES - MAPPING_CEILING;

pub struct BitmapModel {
    sut: BrokerBitmap,
    reference: BTreeSet<RawFd>,
}

impl BitmapModel {
    pub fn new() -> Self {
        Self {
            sut: BrokerBitmap::new(),
            reference: BTreeSet::new(),
        }
    }

    fn draw_fd(rng: &mut Rng) -> RawFd {
        match rng.u8(0..4) {
            0 => rng.i32(-16..0),
            1 => rng.i32(0..LOW_LIMIT),
            2 => rng.i32(LOW_LIMIT..=LOW_LIMIT + 2 * HIGH_SPAN),
            _ => rng.i32(LOW_LIMIT + 2 * HIGH_SPAN + 1..=65_536),
        }
    }

    pub fn insert(&mut self, rng: &mut Rng) -> Result<()> {
        let fd = Self::draw_fd(rng);
        self.sut.insert(fd);
        if fd >= 0 {
            self.reference.insert(fd);
        }
        ensure!(self.sut.contains(fd) == (fd >= 0), "inserted fd {fd}");
        Ok(())
    }

    pub fn remove(&mut self, rng: &mut Rng) -> Result<()> {
        let fd = if !self.reference.is_empty() && rng.bool() {
            rng.choice(self.reference.iter().copied())
                .context("choose existing fd")?
        } else {
            Self::draw_fd(rng)
        };
        self.sut.remove(fd);
        self.reference.remove(&fd);
        ensure!(!self.sut.contains(fd), "removed fd {fd} still present");
        Ok(())
    }

    pub fn migrate_base(&mut self, rng: &mut Rng) -> Result<()> {
        let new_base = rng
            .choice([
                DEFAULT_RESERVE_FLOOR,
                LOW_LIMIT - 256,
                LOW_LIMIT,
                LOW_LIMIT + 512,
                LOW_LIMIT + HIGH_SPAN,
                32_768,
            ])
            .context("bitmap bases")?;
        self.sut.set_high_base(new_base);
        Ok(())
    }

    pub fn query_range(&self, rng: &mut Rng) -> Result<()> {
        let a = rng.u32(0..=70_000);
        let b = rng.u32(0..=70_000);
        let (first, last) = if a <= b { (a, b) } else { (b, a) };
        let expected: Vec<u32> = self
            .reference
            .iter()
            .filter_map(|&fd| u32::try_from(fd).ok())
            .filter(|fd| (first..=last).contains(fd))
            .collect();
        ensure!(
            self.sut.in_range(first, last) == expected,
            "bitmap range {first}..={last}"
        );
        Ok(())
    }

    pub fn verify_invariants(&self) -> Result<()> {
        for &fd in &self.reference {
            ensure!(self.sut.contains(fd), "missing fd {fd}");
        }
        ensure!(!self.sut.contains(-1));
        let all_expected: Vec<u32> = self
            .reference
            .iter()
            .filter_map(|&fd| u32::try_from(fd).ok())
            .collect();
        ensure!(self.sut.in_range(0, u32::MAX) == all_expected);
        Ok(())
    }
}

pub struct AddressSpaceModel {
    sut: AddressSpace,
    pages: [Option<MappingMeta>; WINDOW_PAGES],
}

impl AddressSpaceModel {
    pub fn new() -> Self {
        let heap_floor = WINDOW_BASE + Self::page_offset(HEAP_FLOOR_PAGE);
        let sut = AddressSpace::new(
            heap_floor,
            &[],
            Some(PathBuf::from("/lib64/ld-linux-test.so.2")),
        );
        Self {
            sut,
            pages: [None; WINDOW_PAGES],
        }
    }

    fn page_offset(index: usize) -> u64 {
        index as u64 * PAGE_BYTES
    }

    fn page_addr(index: usize) -> u64 {
        WINDOW_BASE + Self::page_offset(index)
    }

    fn window_range(start: u64, end: u64) -> Result<std::ops::Range<usize>> {
        ensure!(
            WINDOW_BASE <= start && start <= end && end <= Self::page_addr(WINDOW_PAGES),
            "range {start:#x}..{end:#x} outside model window"
        );
        ensure!(
            start.is_multiple_of(PAGE_BYTES) && end.is_multiple_of(PAGE_BYTES),
            "unaligned range {start:#x}..{end:#x}"
        );
        let first = usize::try_from((start - WINDOW_BASE) / PAGE_BYTES)?;
        let last = usize::try_from((end - WINDOW_BASE) / PAGE_BYTES)?;
        Ok(first..last)
    }

    fn draw_bounds(rng: &mut Rng) -> (usize, usize) {
        let first = rng.usize(0..=WINDOW_PAGES);
        let second = rng.usize(0..=WINDOW_PAGES);
        (first.min(second), first.max(second))
    }

    fn draw_meta(rng: &mut Rng, start_addr: u64) -> MappingMeta {
        let kind = match rng.u8(0..5) {
            0 | 1 => MappingKind::Anonymous,
            2 => MappingKind::HostBacked,
            3 => MappingKind::SysvShm {
                base: start_addr,
                id: rng.u64(1..=8),
            },
            _ => MappingKind::Image {
                source: if rng.bool() {
                    ImageSource::Executable
                } else {
                    ImageSource::Interpreter
                },
                base_addr: start_addr,
                file_offset: rng.u64(0..=8) * PAGE_BYTES,
            },
        };
        let prot = rng.u32(0..=7);
        let (shared, advised) = match kind {
            MappingKind::Anonymous => (rng.u8(0..4) == 0, rng.u8(0..4) == 0),
            _ => (rng.bool(), rng.bool()),
        };
        MappingMeta {
            kind,
            prot,
            shared,
            advised,
            dont_fork: rng.bool(),
        }
    }

    fn expected_top_down(&self, len_pages: usize, floor_p: usize, ceil_p: usize) -> Option<u64> {
        if len_pages == 0 || ceil_p <= floor_p || ceil_p - floor_p < len_pages {
            return None;
        }
        let mut run = 0_usize;
        for idx in (floor_p..ceil_p).rev() {
            if self.pages[idx].is_none() {
                run += 1;
                if run == len_pages {
                    return Some(Self::page_addr(idx));
                }
            } else {
                run = 0;
            }
        }
        None
    }

    fn expected_covering(&self, q0: usize, q1: usize) -> Option<MappingMeta> {
        let mut base = self.pages[q0]?;
        for slot in &self.pages[q0 + 1..q1] {
            let next = (*slot)?;
            if next.kind != base.kind
                || next.prot != base.prot
                || next.shared != base.shared
                || next.dont_fork != base.dont_fork
            {
                return None;
            }
            base.advised |= next.advised;
        }
        Some(base)
    }

    pub fn map_range(&mut self, rng: &mut Rng) -> Result<()> {
        let (p0, p1) = Self::draw_bounds(rng);
        let start = Self::page_addr(p0);
        let end = Self::page_addr(p1);
        let meta = Self::draw_meta(rng, start);
        let expected_host = self.pages[p0..p1]
            .iter()
            .flatten()
            .any(|existing| existing.needs_host_restore());
        let actual_host = self.sut.insert_range(start, end, meta);
        self.pages[p0..p1].fill(Some(meta));
        ensure!(
            actual_host == expected_host,
            "host restore for pages {p0}..{p1}"
        );
        Ok(())
    }

    pub fn unmap_range(&mut self, rng: &mut Rng) -> Result<()> {
        let (p0, p1) = Self::draw_bounds(rng);
        let expected_host = self.pages[p0..p1]
            .iter()
            .flatten()
            .any(|existing| existing.needs_host_restore());
        let actual_host = self
            .sut
            .remove_range(Self::page_addr(p0), Self::page_addr(p1));
        self.pages[p0..p1].fill(None);
        ensure!(
            actual_host == expected_host,
            "host restore for pages {p0}..{p1}"
        );
        Ok(())
    }

    pub fn protect_range(&mut self, rng: &mut Rng) {
        let (p0, p1) = Self::draw_bounds(rng);
        let prot = rng.u32(0..=7);
        self.sut
            .set_prot(Self::page_addr(p0), Self::page_addr(p1), prot);
        for meta in self.pages[p0..p1].iter_mut().flatten() {
            meta.prot = prot;
        }
    }

    pub fn query_alloc_and_coverage(&self, rng: &mut Rng) -> Result<()> {
        let (floor_p, ceil_p) = Self::draw_bounds(rng);
        let len_pages = rng.usize(0..=WINDOW_PAGES + 1);
        let free = self.sut.find_free_top_down(
            Self::page_offset(len_pages),
            Self::page_addr(floor_p),
            Self::page_addr(ceil_p),
        );
        ensure!(free == self.expected_top_down(len_pages, floor_p, ceil_p));

        let (q0, q1) = Self::draw_bounds(rng);
        let qs = Self::page_addr(q0);
        let qe = Self::page_addr(q1);
        let mapped_count = self.pages[q0..q1].iter().filter(|s| s.is_some()).count();
        ensure!(self.sut.overlaps(qs, qe) == (mapped_count > 0));
        ensure!(self.sut.overlapping_bytes(qs, qe) == Self::page_offset(mapped_count));
        ensure!(self.sut.is_fully_mapped(qs, qe) == (mapped_count == q1 - q0));
        if q0 < q1 {
            ensure!(self.sut.covering_meta(qs, qe) == self.expected_covering(q0, q1));
        }
        Ok(())
    }

    pub fn verify_invariants(&self) -> Result<()> {
        let heap_floor = Self::page_addr(HEAP_FLOOR_PAGE);
        let mut reconstructed = [None; WINDOW_PAGES];
        let mut prev: Option<(u64, MappingMeta)> = None;
        for (&start, &(end, meta)) in self.sut.regions.range(..MAPPING_CEILING) {
            ensure!(start < end);
            reconstructed[Self::window_range(start, end)?].fill(Some(meta));
            if let Some((prev_end, prev_meta)) = prev {
                ensure!(prev_end <= start);
                let mergeable = meta.kind == MappingKind::Anonymous
                    && !meta.shared
                    && !meta.advised
                    && prev_meta == meta;
                if prev_end == start && mergeable {
                    ensure!(start == heap_floor);
                }
            }
            prev = Some((end, meta));
        }
        ensure!(reconstructed == self.pages);

        let window_mapped = self.pages.iter().filter(|slot| slot.is_some()).count();
        ensure!(self.sut.mapped_bytes() == STACK_RESERVED_BYTES + Self::page_offset(window_mapped));

        let mut dont_fork_pages = [false; WINDOW_PAGES];
        for (start, end) in self.sut.dont_fork_ranges() {
            dont_fork_pages[Self::window_range(start, end)?].fill(true);
        }
        let mut writable_priv = [false; WINDOW_PAGES];
        for (start, end) in self.sut.writable_private_ranges() {
            if start < MAPPING_CEILING {
                writable_priv[Self::window_range(start, end)?].fill(true);
            }
        }
        let prot_w = libc::PROT_WRITE.cast_unsigned();
        for (idx, slot) in self.pages.iter().enumerate() {
            ensure!(
                dont_fork_pages[idx] == slot.is_some_and(|m| m.dont_fork),
                "dont_fork page {idx}"
            );
            ensure!(
                writable_priv[idx] == slot.is_some_and(|m| !m.shared && m.prot & prot_w != 0),
                "writable private page {idx}"
            );
        }

        let rendered = self.sut.format_proc_maps(Path::new("/usr/bin/guest"));
        ensure!(
            rendered
                .lines()
                .next_back()
                .is_some_and(|line| line.ends_with("[stack]"))
        );
        let mut last_end = 0_u64;
        for line in rendered.lines() {
            let range = line.split_whitespace().next().context("maps range")?;
            let (low_hex, high_hex) = range.split_once('-').context("maps dash")?;
            let low = u64::from_str_radix(low_hex, 16).context("maps low")?;
            let high = u64::from_str_radix(high_hex, 16).context("maps high")?;
            ensure!(low < high && last_end <= low, "invalid maps range {range}");
            last_end = high;
        }
        Ok(())
    }
}

pub fn check_mapping_meta_relocation_and_alignment(rng: &mut Rng) -> Result<()> {
    let raw_len = rng.u64(0..=u64::MAX - PAGE_BYTES);
    let aligned = AddressSpace::page_align_len(raw_len).context("align non-overflowing len")?;
    ensure!(aligned >= raw_len && aligned - raw_len < PAGE_BYTES);
    ensure!(aligned.is_multiple_of(PAGE_BYTES));
    ensure!(AddressSpace::page_align_len(u64::MAX).is_none());
    ensure!(AddressSpace::page_align_len(0) == Some(0));

    let base_pages = rng.u64(0..=32);
    let slice_delta = rng.u64(0..=16) * PAGE_BYTES;
    let file_off = rng.u64(0..=16) * PAGE_BYTES;
    let base_addr = RESERVED_END + base_pages * PAGE_BYTES;
    let old_addr = base_addr + slice_delta;
    let new_addr = RESERVED_END + rng.u64(0..=64) * PAGE_BYTES;

    let image_meta = MappingMeta {
        kind: MappingKind::Image {
            source: ImageSource::Executable,
            base_addr,
            file_offset: file_off,
        },
        prot: 5,
        shared: false,
        advised: false,
        dont_fork: false,
    };
    let expected_image = MappingKind::Image {
        source: ImageSource::Executable,
        base_addr: new_addr,
        file_offset: file_off + slice_delta,
    };
    ensure!(image_meta.relocated(old_addr, new_addr).kind == expected_image);

    let shm_id = rng.u64(1..=100);
    let shm_meta = MappingMeta {
        kind: MappingKind::SysvShm {
            base: base_addr,
            id: shm_id,
        },
        prot: 3,
        shared: true,
        advised: false,
        dont_fork: false,
    };
    let expected_shm = if let Some(relocated_base) = new_addr.checked_sub(slice_delta)
        && relocated_base >= RESERVED_END
    {
        MappingKind::SysvShm {
            base: relocated_base,
            id: shm_id,
        }
    } else {
        MappingKind::HostBacked
    };
    ensure!(shm_meta.relocated(old_addr, new_addr).kind == expected_shm);
    Ok(())
}

fn allocate_compact_guest() -> Result<GuestMemory> {
    let total = usize::try_from(RESERVED_END + 4 * PAGE_BYTES).context("arena size")?;
    GuestMemory::new(total).context("allocate compact guest memory")
}

pub fn check_guest_memory_isolation(rng: &mut Rng) -> Result<()> {
    let mem = allocate_compact_guest()?;
    let sup_word = rng.u64(..);
    let sup_offset = rng.u64(0..=256) * 8;

    mem.write_supervisor_u64_atomic(sup_offset, sup_word)
        .context("write supervisor word")?;
    ensure!(
        mem.read_supervisor_u64(sup_offset)
            .context("read supervisor word")?
            == sup_word
    );
    ensure!(mem.read(sup_offset, 8).is_err());
    ensure!(mem.write(sup_offset, &[1, 2, 3, 4]).is_err());
    ensure!(HostCString::read(&mem, 8).err() == Some(Errno::EFAULT));
    ensure!(mem.read_comm(8).err() == Some(Errno::EFAULT));
    let null = HostCString::read(&mem, 0)
        .map_err(anyhow::Error::msg)
        .context("null ptr")?;
    ensure!(null.is_null());

    let end = mem.size();
    ensure!(mem.translated_address(0, 1) == 0);
    ensure!(mem.translated_address(RESERVED_END - 1, 1) == 1);
    ensure!(mem.translated_address(RESERVED_END, u64::MAX) == 1);
    ensure!(mem.translated_address(end, 1) == 1);
    ensure!(mem.translated_address(end + 1, 0) == 1);
    ensure!(mem.translated_address(RESERVED_END, 1) == mem.base() + RESERVED_END);
    ensure!(mem.translated_address(end - 1, 1) == mem.base() + end - 1);
    ensure!(mem.translated_address(end, 0) == mem.base() + end);

    let guard_base = RESERVED_END + 2 * PAGE_BYTES;
    let len = rng.usize(0..=4200);
    let payload: Vec<_> = (1_u8..=250).cycle().take(len).collect();
    let mut with_nul = payload.clone();
    with_nul.push(0);
    let str_start = guard_base - u64::try_from(with_nul.len())?;
    mem.write(str_start, &with_nul)
        .context("write string before guard")?;
    mem.protect_host(guard_base, PAGE_BYTES, libc::PROT_NONE)
        .map_err(anyhow::Error::msg)
        .context("protect guard page")?;

    if len < PATH_MAX_BYTES {
        let cstr = HostCString::read(&mem, str_start)
            .map_err(anyhow::Error::msg)
            .context("read cstring before guard")?;
        ensure!(cstr.as_bytes() == Some(payload.as_slice()));
        ensure!(cstr.is_empty_non_null() == payload.is_empty());
    } else {
        ensure!(HostCString::read(&mem, str_start).err() == Some(Errno::ENAMETOOLONG));
    }

    mem.write(guard_base - 4, b"xxxx")
        .context("overwrite nul")?;
    ensure!(HostCString::read(&mem, guard_base - 4).err() == Some(Errno::EFAULT));
    mem.reset(RESERVED_END).context("reset guest memory")?;
    mem.write_obj(guard_base, &sup_word)
        .context("write after reset")?;
    ensure!(
        mem.read_obj::<u64>(guard_base)
            .context("read after reset")?
            == sup_word
    );
    Ok(())
}

pub fn check_guest_memory_vectors_and_cas(rng: &mut Rng) -> Result<()> {
    const ARG_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_=-";
    let mem = allocate_compact_guest()?;
    let items = (0..rng.usize(0..=6))
        .map(|_| super::draw_ascii(rng, ARG_CHARS, 0..=16))
        .collect::<Result<Vec<_>>>()?;
    let vec_base = RESERVED_END;
    let mut str_cursor = RESERVED_END + 256;

    for (idx, item) in items.iter().enumerate() {
        let slot = vec_base + u64::try_from(idx * 8)?;
        mem.write_obj(slot, &str_cursor).context("write argv ptr")?;
        let mut raw = item.as_bytes().to_vec();
        raw.push(0);
        mem.write(str_cursor, &raw).context("write argv string")?;
        str_cursor += u64::try_from(raw.len())?;
    }
    let end_slot = vec_base + u64::try_from(items.len() * 8)?;
    mem.write_obj(end_slot, &0_u64)
        .context("write null terminator")?;

    let decoded = mem
        .read_cstring_vec(vec_base, items.len() + 1, 64, 4096)
        .map_err(anyhow::Error::msg)
        .context("decode valid cstring vec")?;
    let expected: Vec<OsString> = items.iter().map(OsString::from).collect();
    ensure!(decoded == expected);
    ensure!(mem.read_cstring_vec(0, 8, 64, 4096) == Ok(Vec::new()));
    ensure!(mem.read_cstring_vec(vec_base, items.len(), 64, 4096) == Err(Errno::E2BIG));

    let word_offset = RESERVED_END + 3072;
    let initial = rng.u32(..);
    let updated = initial.wrapping_add(1);
    ensure!(mem.write_u32_atomic(word_offset + 1, initial).is_err());
    mem.write_u32_atomic(word_offset, initial)
        .context("atomic u32 store")?;
    let hit = mem
        .compare_exchange_u32(word_offset, initial, updated)
        .context("cas hit")?;
    ensure!(hit.atomic && hit.found == initial);
    ensure!(mem.read_obj::<u32>(word_offset).context("read u32")? == updated);

    mem.advise(RESERVED_END + 3 * PAGE_BYTES, PAGE_BYTES, libc::MADV_NORMAL)
        .map_err(anyhow::Error::msg)
        .context("mark custom mappings")?;
    let fallback = mem
        .compare_exchange_u32(word_offset, updated, initial)
        .context("cas fallback")?;
    ensure!(!fallback.atomic && fallback.found == updated);
    ensure!(
        mem.read_obj::<u32>(word_offset)
            .context("read fallback u32")?
            == initial
    );
    Ok(())
}

pub fn check_policy_and_dangling_symlinks(rng: &mut Rng) -> Result<()> {
    let extra = rng
        .choice([
            0,
            libc::O_CLOEXEC,
            libc::O_NOFOLLOW,
            libc::O_NONBLOCK,
            libc::O_DIRECTORY,
        ])
        .context("open flags")?;
    ensure!(matches!(
        Access::from_open_flags(libc::O_RDONLY | extra),
        Access::Read
    ));
    ensure!(matches!(
        Access::from_open_flags(libc::O_WRONLY | extra),
        Access::Write
    ));

    let raw_bits = rng.u64(0..=0xff);
    let retained = ResolveFlags::from_bits_retain(raw_bits);
    let both = (ResolveFlags::BENEATH | ResolveFlags::IN_ROOT).bits();
    let expected_valid = (raw_bits & !ResolveFlags::all().bits() == 0) && (raw_bits & both != both);
    ensure!(retained.is_valid() == expected_valid);

    let dir = SandboxContext::scratch("kvmpol")?;
    let root = dir.path();
    let allowed_dir = root.join("allowed");
    let secret_dir = allowed_dir.join("secret");
    fs::create_dir_all(&secret_dir).context("create secret dir")?;

    let initial = rng.char('a'..='z');
    let suffix = super::draw_ascii(rng, b"abcdefghijklmnopqrstuvwxyz0123456789_", 1..=8)?;
    let leaf = format!("{initial}{suffix}.txt");
    let hard_deny = rng.bool();
    std::os::unix::fs::symlink(secret_dir.join(&leaf), allowed_dir.join("via_link"))
        .context("dangling symlink")?;
    std::os::unix::fs::symlink(root.join("outside.txt"), allowed_dir.join("abs_link"))
        .context("abs symlink")?;
    let loop_a = allowed_dir.join("loop_a");
    let loop_b = allowed_dir.join("loop_b");
    std::os::unix::fs::symlink(&loop_b, &loop_a).context("loop_a")?;
    std::os::unix::fs::symlink(&loop_a, &loop_b).context("loop_b")?;

    let root_fd = fs::File::open(&allowed_dir).context("open allowed_dir")?;
    ensure!(
        ProbeOpen::creation_target(
            root_fd.as_raw_fd(),
            Path::new("abs_link"),
            ResolveFlags::BENEATH,
        ) == Err(Errno::EXDEV)
    );
    ensure!(
        ProbeOpen::creation_target(
            root_fd.as_raw_fd(),
            Path::new("loop_a"),
            ResolveFlags::empty(),
        ) == Err(Errno::ELOOP)
    );

    let deny_sel = PathSelector::Literal {
        literal: secret_dir.display().to_string(),
    };
    let mut fs_cfg = SandboxFilesystem {
        allow_write: vec![PathSelector::Literal {
            literal: allowed_dir.display().to_string(),
        }],
        ..SandboxFilesystem::default()
    };
    if hard_deny {
        fs_cfg.deny_write_always.push(deny_sel);
    } else {
        fs_cfg.deny_write.push(deny_sel);
    }
    let access_policy = Settings {
        filesystem: fs_cfg,
        ..Settings::default()
    }
    .resolve(root, None)
    .context("resolve policy")?;
    let policy = Policy::new(&access_policy, &allowed_dir, &root.join("payload"));

    ensure!(
        policy
            .denial_at(
                DirBase::from_opt(None),
                &secret_dir.join(&leaf),
                Access::Write,
                SymlinkMode::Follow,
                Missing::Kernel,
            )
            .is_none()
    );
    let create_denials = policy.open_denials_at(
        DirBase::Pinned(root_fd.as_fd()),
        Path::new("via_link"),
        libc::O_WRONLY | libc::O_CREAT,
        SymlinkMode::Follow,
        ResolveFlags::empty(),
        Missing::Rules,
    );
    let denial = create_denials
        .first()
        .context("missing denial for dangling symlink")?;
    ensure!(denial.path == secret_dir.join(&leaf));
    ensure!(denial.query.can_query() != hard_deny);
    Ok(())
}

fn encode_sockaddr_v4(ip: Ipv4Addr, port: u16) -> Result<Vec<u8>> {
    let sin = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET)?,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    let ptr = (&raw const sin).cast::<u8>();
    Ok(unsafe { std::slice::from_raw_parts(ptr, mem::size_of::<libc::sockaddr_in>()) }.to_vec())
}

fn encode_sockaddr_v6(ip: Ipv6Addr, port: u16) -> Result<Vec<u8>> {
    let sin6 = libc::sockaddr_in6 {
        sin6_family: libc::sa_family_t::try_from(libc::AF_INET6)?,
        sin6_port: port.to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: ip.octets(),
        },
        sin6_scope_id: 0,
    };
    let ptr = (&raw const sin6).cast::<u8>();
    Ok(unsafe { std::slice::from_raw_parts(ptr, mem::size_of::<libc::sockaddr_in6>()) }.to_vec())
}

pub fn check_network_endpoints(rng: &mut Rng) -> Result<()> {
    let flags = rng
        .choice([
            0,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        ])
        .context("socket flags")?;
    ensure!(matches!(
        Info::new(libc::AF_INET, libc::SOCK_STREAM | flags, 0).kind(),
        Kind::Tcp
    ));
    ensure!(matches!(
        Info::new(libc::AF_INET6, libc::SOCK_DGRAM | flags, libc::IPPROTO_UDP).kind(),
        Kind::Udp
    ));
    ensure!(matches!(
        Info::new(libc::AF_UNIX, libc::SOCK_SEQPACKET | flags, 0).kind(),
        Kind::Unix
    ));

    let ip4 = Ipv4Addr::from(rng.u32(..));
    let ip6 = Ipv6Addr::from(rng.u128(..));
    let port = rng.u16(..);
    let raw4 = encode_sockaddr_v4(ip4, port)?;
    let raw6 = encode_sockaddr_v6(ip6, port)?;
    ensure!(Kind::Tcp.endpoint(&raw4) == Ok(Some(SocketAddr::V4(SocketAddrV4::new(ip4, port)))));
    ensure!(
        Kind::Udp.endpoint(&raw6) == Ok(Some(SocketAddr::V6(SocketAddrV6::new(ip6, port, 0, 0))))
    );
    ensure!(Kind::Tcp.endpoint(&raw4[..8]) == Err(Errno::EINVAL));
    ensure!(Kind::Unix.endpoint(&raw4) == Err(Errno::EAFNOSUPPORT));

    let sun_prefix = libc::sa_family_t::try_from(libc::AF_UNIX)?.to_ne_bytes();
    ensure!(matches!(
        UnixTarget::from(sun_prefix.as_slice()),
        UnixTarget::Unnamed
    ));
    let mut abs_name = vec![0; rng.usize(0..=24)];
    rng.fill(&mut abs_name);
    let mut abs_buf = sun_prefix.to_vec();
    abs_buf.push(0);
    abs_buf.extend_from_slice(&abs_name);
    ensure!(matches!(
        UnixTarget::from(abs_buf.as_slice()),
        UnixTarget::Abstract(decoded) if decoded == abs_name.as_slice()
    ));

    let unrestricted = rng.bool();
    let allow_local_binding = rng.bool();
    let root = Path::new("/tmp");
    let resolved = Settings {
        network: SandboxNetwork {
            allow_network: unrestricted,
            allow_local_binding,
            ..SandboxNetwork::default()
        },
        ..Settings::default()
    }
    .resolve(root, None)
    .context("resolve policy")?;
    let policy = Policy::new(&resolved, root, Path::new("/bin/sh"));
    let udp = Info::new(libc::AF_INET, libc::SOCK_DGRAM, 0);
    let expected = if unrestricted || allow_local_binding {
        Ok(())
    } else {
        Err(Errno::EAFNOSUPPORT)
    };
    ensure!(udp.admit(&policy) == expected);
    let (sock_a, _sock_b) = UnixStream::pair().context("unix stream pair")?;
    let inspected = Info::from_fd(sock_a.as_raw_fd()).context("inspect unix stream fd")?;
    ensure!(matches!(inspected.kind(), Kind::Unix));
    Ok(())
}

#[derive(Clone, Copy)]
struct RawPhdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

fn encode_elf64(
    e_type: u16,
    e_machine: u16,
    e_entry: u64,
    phdrs: &[RawPhdr],
    tail: &[u8],
) -> Result<Vec<u8>> {
    let phnum = u16::try_from(phdrs.len())?;
    let phentsize = u16::try_from(SIZEOF_PHDR)?;
    let mut buf = Vec::with_capacity(64 + phdrs.len() * SIZEOF_PHDR + tail.len());
    buf.extend_from_slice(b"\x7fELF\x02\x01\x01");
    buf.extend_from_slice(&[0_u8; 9]);
    buf.extend_from_slice(&e_type.to_le_bytes());
    buf.extend_from_slice(&e_machine.to_le_bytes());
    buf.extend_from_slice(&1_u32.to_le_bytes());
    buf.extend_from_slice(&e_entry.to_le_bytes());
    buf.extend_from_slice(&64_u64.to_le_bytes());
    buf.extend_from_slice(&0_u64.to_le_bytes());
    buf.extend_from_slice(&0_u32.to_le_bytes());
    buf.extend_from_slice(&64_u16.to_le_bytes());
    buf.extend_from_slice(&phentsize.to_le_bytes());
    buf.extend_from_slice(&phnum.to_le_bytes());
    buf.extend_from_slice(&[0_u8; 6]);
    for ph in phdrs {
        buf.extend_from_slice(&ph.kind.to_le_bytes());
        buf.extend_from_slice(&ph.flags.to_le_bytes());
        buf.extend_from_slice(&ph.offset.to_le_bytes());
        buf.extend_from_slice(&ph.vaddr.to_le_bytes());
        buf.extend_from_slice(&ph.vaddr.to_le_bytes());
        buf.extend_from_slice(&ph.filesz.to_le_bytes());
        buf.extend_from_slice(&ph.memsz.to_le_bytes());
        buf.extend_from_slice(&PAGE_BYTES.to_le_bytes());
    }
    buf.extend_from_slice(tail);
    Ok(buf)
}

pub fn check_shebang_parsing(rng: &mut Rng) -> Result<()> {
    let lead = super::draw_ascii(rng, b" \t", 0..=4)?;
    let path = super::draw_ascii(rng, b"abcdefghijklmnopqrstuvwxyz0123456789/_.-", 1..=24)?;
    let interp = format!("/{path}");
    let maybe_arg = if rng.bool() {
        let option = super::draw_ascii(rng, b"abcdefghijklmnopqrstuvwxyz0123456789", 1..=6)?;
        let mut arg = format!("-{option}");
        if rng.bool() {
            arg.push(' ');
            arg.push_str(&super::draw_ascii(
                rng,
                b"abcdefghijklmnopqrstuvwxyz0123456789_-",
                1..=6,
            )?);
        }
        Some(arg)
    } else {
        None
    };
    let mut script = Vec::from(b"#!".as_slice());
    script.extend_from_slice(lead.as_bytes());
    script.extend_from_slice(interp.as_bytes());
    if let Some(arg) = &maybe_arg {
        script.push(b' ');
        script.extend_from_slice(arg.as_bytes());
    }
    script.extend_from_slice(b"\nbody");
    let parsed = Shebang::parse(&script).context("valid shebang")?;
    ensure!(parsed.interpreter == interp.as_bytes());
    ensure!(parsed.argument == maybe_arg.as_deref().map(str::as_bytes));
    ensure!(Shebang::parse(b"#!   \n").is_none());

    let mut overlong = Vec::from(b"#!".as_slice());
    overlong.extend_from_slice(&vec![b'a'; SHEBANG_LIMIT + 32]);
    let capped = Shebang::parse(&overlong).context("capped shebang")?;
    ensure!(capped.interpreter.len() == SHEBANG_LIMIT);
    Ok(())
}

pub fn check_elf64_parsing(rng: &mut Rng) -> Result<()> {
    let link_vaddr = rng.u64(0..=8) * PAGE_BYTES;
    let target_pages = rng.u64(0..=64);
    let target_base = PAYLOAD_BASE + target_pages * PAGE_BYTES;
    let bss_extra = rng.u64(0..=PAGE_BYTES * 2);
    let with_interp = rng.bool();
    let interp_bytes = b"/lib64/ld-test.so\0";
    let code_bytes = [0x90_u8; 32];
    let phdr_count = if with_interp { 2 } else { 1 };
    let header_and_phdrs = 64 + phdr_count * SIZEOF_PHDR;
    let mut tail = Vec::new();
    if with_interp {
        tail.extend_from_slice(interp_bytes);
    }
    let entry_file_off = u64::try_from(header_and_phdrs + tail.len())?;
    tail.extend_from_slice(&code_bytes);
    let total_filesz = u64::try_from(header_and_phdrs + tail.len())?;

    let mut phdrs = vec![RawPhdr {
        kind: PT_LOAD,
        flags: 5,
        offset: 0,
        vaddr: link_vaddr,
        filesz: total_filesz,
        memsz: total_filesz + bss_extra,
    }];
    if with_interp {
        let interp_off = u64::try_from(header_and_phdrs)?;
        let interp_len = u64::try_from(interp_bytes.len())?;
        phdrs.push(RawPhdr {
            kind: PT_INTERP,
            flags: 4,
            offset: interp_off,
            vaddr: link_vaddr + interp_off,
            filesz: interp_len,
            memsz: interp_len,
        });
    }
    let dyn_bytes = encode_elf64(
        ET_DYN,
        MACHINE.0,
        link_vaddr + entry_file_off,
        &phdrs,
        &tail,
    )?;
    let dyn_img = Image::parse(dyn_bytes, target_base).context("parse ET_DYN")?;
    let segment = dyn_img.segments.first().context("missing ET_DYN segment")?;
    ensure!(segment.address == target_base);
    ensure!(dyn_img.entry == target_base + entry_file_off);
    ensure!(dyn_img.program_header_address() == target_base + 64);
    ensure!(
        dyn_img.interpreter.as_deref() == with_interp.then_some(Path::new("/lib64/ld-test.so"))
    );

    let exec_base = RESERVED_END + target_pages * PAGE_BYTES;
    let exec_len = u64::try_from(64 + SIZEOF_PHDR + code_bytes.len())?;
    let exec_phdr = RawPhdr {
        kind: PT_LOAD,
        flags: 5,
        offset: 0,
        vaddr: exec_base,
        filesz: exec_len,
        memsz: exec_len,
    };
    let exec_entry = exec_base + u64::try_from(64 + SIZEOF_PHDR)?;
    let exec_bytes = encode_elf64(ET_EXEC, MACHINE.0, exec_entry, &[exec_phdr], &code_bytes)?;
    let exec_img = Image::parse(exec_bytes, INTERPRETER_FLOOR).context("parse ET_EXEC")?;
    ensure!(exec_img.load_bias == 0);
    ensure!(exec_img.entry == exec_entry);

    let mut bad = exec_phdr;
    bad.vaddr += 1;
    let unaligned = encode_elf64(ET_EXEC, MACHINE.0, exec_entry, &[bad], &code_bytes)?;
    ensure!(Image::parse(unaligned, 0).is_err());
    let wrong_machine = encode_elf64(
        ET_EXEC,
        MACHINE.0 ^ 1,
        exec_entry,
        &[exec_phdr],
        &code_bytes,
    )?;
    ensure!(Image::parse(wrong_machine, 0).is_err());
    let mut random_bytes = vec![0; rng.usize(0..=256)];
    rng.fill(&mut random_bytes);
    let _ = Image::parse(random_bytes, PAYLOAD_BASE);
    Ok(())
}
