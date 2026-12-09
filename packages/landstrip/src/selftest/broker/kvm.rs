// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::platform::linux::machine::fds::{
    BrokerBitmap, DEFAULT_RESERVE_FLOOR, HIGH_SPAN, LOW_LIMIT,
};
use crate::platform::linux::machine::memory::{GuestMemory, HostCString};
use crate::platform::linux::machine::network::{Info, Kind};
use crate::platform::linux::machine::payload::{
    INTERPRETER_FLOOR, Image, MACHINE, PAYLOAD_BASE, SHEBANG_LIMIT, Shebang,
};
use crate::platform::linux::machine::policy::{
    Access, DirBase, Missing, Policy, ProbeOpen, ResolveFlags,
};
use crate::platform::linux::machine::service::mm::{
    AddressSpace, ImageSource, MappingKind, MappingMeta,
};
use crate::platform::linux::machine::vm::{
    MAPPING_CEILING, PAGE_BYTES, RESERVED_END, USER_ADDRESS_BYTES,
};
use crate::platform::linux::path_resolution::SymlinkMode;
use crate::platform::linux::sockaddr::UnixTarget;
use crate::policy::settings::{PathSelector, SandboxFilesystem, SandboxNetwork, Settings};
use crate::selftest::context::SandboxContext;
use crate::selftest::machine::Require;
use crate::selftest::state::robust_remove;
use goblin::elf::header::{ET_DYN, ET_EXEC};
use goblin::elf::program_header::program_header64::SIZEOF_PHDR;
use goblin::elf::program_header::{PT_INTERP, PT_LOAD};
use hegel::{TestCase, generators as gs};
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

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let dir =
            SandboxContext::scratch_root().join(format!("kvmpol-{}", SandboxContext::next_id()));
        fs::create_dir_all(&dir).require("create kvm policy scratch dir");
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = robust_remove(&self.0);
    }
}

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

    fn draw_fd(tc: &TestCase) -> RawFd {
        match tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) {
            0 => tc.draw(gs::integers::<RawFd>().min_value(-16).max_value(-1)),
            1 => tc.draw(
                gs::integers::<RawFd>()
                    .min_value(0)
                    .max_value(LOW_LIMIT - 1),
            ),
            2 => tc.draw(
                gs::integers::<RawFd>()
                    .min_value(LOW_LIMIT)
                    .max_value(LOW_LIMIT + 2 * HIGH_SPAN),
            ),
            _ => tc.draw(
                gs::integers::<RawFd>()
                    .min_value(LOW_LIMIT + 2 * HIGH_SPAN + 1)
                    .max_value(65_536),
            ),
        }
    }

    pub fn insert(&mut self, tc: &TestCase) {
        let fd = Self::draw_fd(tc);
        self.sut.insert(fd);
        if fd >= 0 {
            self.reference.insert(fd);
        }
        assert_eq!(self.sut.contains(fd), fd >= 0);
    }

    pub fn remove(&mut self, tc: &TestCase) {
        let fd = if !self.reference.is_empty() && tc.draw(gs::booleans()) {
            let items: Vec<RawFd> = self.reference.iter().copied().collect();
            tc.draw(gs::sampled_from(items))
        } else {
            Self::draw_fd(tc)
        };
        self.sut.remove(fd);
        self.reference.remove(&fd);
        assert!(!self.sut.contains(fd));
    }

    pub fn migrate_base(&mut self, tc: &TestCase) {
        let new_base = tc.draw(gs::sampled_from(vec![
            DEFAULT_RESERVE_FLOOR,
            LOW_LIMIT - 256,
            LOW_LIMIT,
            LOW_LIMIT + 512,
            LOW_LIMIT + HIGH_SPAN,
            32_768,
        ]));
        self.sut.set_high_base(new_base);
    }

    pub fn query_range(&self, tc: &TestCase) {
        let a = tc.draw(gs::integers::<u32>().min_value(0).max_value(70_000));
        let b = tc.draw(gs::integers::<u32>().min_value(0).max_value(70_000));
        let (first, last) = if a <= b { (a, b) } else { (b, a) };
        let expected: Vec<u32> = self
            .reference
            .iter()
            .filter_map(|&fd| u32::try_from(fd).ok())
            .filter(|fd| (first..=last).contains(fd))
            .collect();
        assert_eq!(self.sut.in_range(first, last), expected);
    }

    pub fn verify_invariants(&self) {
        for &fd in &self.reference {
            assert!(self.sut.contains(fd));
        }
        assert!(!self.sut.contains(-1));
        let all_expected: Vec<u32> = self
            .reference
            .iter()
            .filter_map(|&fd| u32::try_from(fd).ok())
            .collect();
        assert_eq!(self.sut.in_range(0, u32::MAX), all_expected);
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
        u64::try_from(index).unwrap_or(0) * PAGE_BYTES
    }

    fn page_addr(index: usize) -> u64 {
        WINDOW_BASE + Self::page_offset(index)
    }

    fn draw_bounds(tc: &TestCase) -> (usize, usize) {
        let first = tc.draw(gs::integers::<usize>().min_value(0).max_value(WINDOW_PAGES));
        let second = tc.draw(gs::integers::<usize>().min_value(0).max_value(WINDOW_PAGES));
        if first <= second {
            (first, second)
        } else {
            (second, first)
        }
    }

    fn draw_meta(tc: &TestCase, start_addr: u64) -> MappingMeta {
        let kind = match tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) {
            0 | 1 => MappingKind::Anonymous,
            2 => MappingKind::HostBacked,
            3 => MappingKind::SysvShm {
                base: start_addr,
                id: tc.draw(gs::integers::<u64>().min_value(1).max_value(8)),
            },
            _ => MappingKind::Image {
                source: if tc.draw(gs::booleans()) {
                    ImageSource::Executable
                } else {
                    ImageSource::Interpreter
                },
                base_addr: start_addr,
                file_offset: u64::from(tc.draw(gs::integers::<u16>().min_value(0).max_value(8)))
                    * PAGE_BYTES,
            },
        };
        let prot = tc.draw(gs::integers::<u32>().min_value(0).max_value(7));
        let shared = match kind {
            MappingKind::Anonymous => tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) == 0,
            _ => tc.draw(gs::booleans()),
        };
        let advised = match kind {
            MappingKind::Anonymous => tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) == 0,
            _ => tc.draw(gs::booleans()),
        };
        MappingMeta {
            kind,
            prot,
            shared,
            advised,
            dont_fork: tc.draw(gs::booleans()),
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

    pub fn map_range(&mut self, tc: &TestCase) {
        let (p0, p1) = Self::draw_bounds(tc);
        let start = Self::page_addr(p0);
        let end = Self::page_addr(p1);
        let meta = Self::draw_meta(tc, start);
        let expected_host = self.pages[p0..p1]
            .iter()
            .flatten()
            .any(|existing| existing.needs_host_restore());
        let actual_host = self.sut.insert_range(start, end, meta);
        self.pages[p0..p1].fill(Some(meta));
        assert_eq!(actual_host, expected_host);
    }

    pub fn unmap_range(&mut self, tc: &TestCase) {
        let (p0, p1) = Self::draw_bounds(tc);
        let expected_host = self.pages[p0..p1]
            .iter()
            .flatten()
            .any(|existing| existing.needs_host_restore());
        let actual_host = self
            .sut
            .remove_range(Self::page_addr(p0), Self::page_addr(p1));
        self.pages[p0..p1].fill(None);
        assert_eq!(actual_host, expected_host);
    }

    pub fn protect_range(&mut self, tc: &TestCase) {
        let (p0, p1) = Self::draw_bounds(tc);
        let prot = tc.draw(gs::integers::<u32>().min_value(0).max_value(7));
        self.sut
            .set_prot(Self::page_addr(p0), Self::page_addr(p1), prot);
        for meta in self.pages[p0..p1].iter_mut().flatten() {
            meta.prot = prot;
        }
    }

    pub fn query_alloc_and_coverage(&self, tc: &TestCase) {
        let (floor_p, ceil_p) = Self::draw_bounds(tc);
        let len_pages = tc.draw(
            gs::integers::<usize>()
                .min_value(0)
                .max_value(WINDOW_PAGES + 1),
        );
        assert_eq!(
            self.sut.find_free_top_down(
                Self::page_offset(len_pages),
                Self::page_addr(floor_p),
                Self::page_addr(ceil_p),
            ),
            self.expected_top_down(len_pages, floor_p, ceil_p),
        );

        let (q0, q1) = Self::draw_bounds(tc);
        let qs = Self::page_addr(q0);
        let qe = Self::page_addr(q1);
        let mapped_count = self.pages[q0..q1].iter().filter(|s| s.is_some()).count();
        assert_eq!(self.sut.overlaps(qs, qe), mapped_count > 0);
        assert_eq!(
            self.sut.overlapping_bytes(qs, qe),
            Self::page_offset(mapped_count),
        );
        assert_eq!(self.sut.is_fully_mapped(qs, qe), mapped_count == q1 - q0);
        if q0 < q1 {
            assert_eq!(
                self.sut.covering_meta(qs, qe),
                self.expected_covering(q0, q1)
            );
        }
    }

    pub fn verify_invariants(&self) {
        let heap_floor = Self::page_addr(HEAP_FLOOR_PAGE);
        let mut prev: Option<(u64, u64, MappingMeta)> = None;
        for (&start, &(end, meta)) in self.sut.regions.range(..MAPPING_CEILING) {
            assert!(
                start < end && start.is_multiple_of(PAGE_BYTES) && end.is_multiple_of(PAGE_BYTES)
            );
            if let Some((_, prev_end, prev_meta)) = prev {
                assert!(prev_end <= start);
                let mergeable = meta.kind == MappingKind::Anonymous
                    && !meta.shared
                    && !meta.advised
                    && prev_meta == meta;
                if prev_end == start && mergeable {
                    assert_eq!(start, heap_floor);
                }
            }
            prev = Some((start, end, meta));
        }

        let mut reconstructed = [None; WINDOW_PAGES];
        for (&start, &(end, meta)) in self.sut.regions.range(..MAPPING_CEILING) {
            let first = usize::try_from((start - WINDOW_BASE) / PAGE_BYTES).unwrap_or(0);
            let last = usize::try_from((end - WINDOW_BASE) / PAGE_BYTES).unwrap_or(0);
            reconstructed[first..last].fill(Some(meta));
        }
        assert_eq!(reconstructed, self.pages);

        let window_mapped = self.pages.iter().filter(|slot| slot.is_some()).count();
        assert_eq!(
            self.sut.mapped_bytes(),
            STACK_RESERVED_BYTES + Self::page_offset(window_mapped),
        );

        let mut dont_fork_pages = [false; WINDOW_PAGES];
        for (start, end) in self.sut.dont_fork_ranges() {
            let first = usize::try_from((start - WINDOW_BASE) / PAGE_BYTES).unwrap_or(0);
            let last = usize::try_from((end - WINDOW_BASE) / PAGE_BYTES).unwrap_or(0);
            dont_fork_pages[first..last].fill(true);
        }
        for (idx, slot) in self.pages.iter().enumerate() {
            assert_eq!(dont_fork_pages[idx], slot.is_some_and(|m| m.dont_fork));
        }

        let mut writable_priv = [false; WINDOW_PAGES];
        for (start, end) in self.sut.writable_private_ranges() {
            if start < MAPPING_CEILING {
                let first = usize::try_from((start - WINDOW_BASE) / PAGE_BYTES).unwrap_or(0);
                let last = usize::try_from((end - WINDOW_BASE) / PAGE_BYTES).unwrap_or(0);
                writable_priv[first..last].fill(true);
            }
        }
        let prot_w = libc::PROT_WRITE.cast_unsigned();
        for (idx, slot) in self.pages.iter().enumerate() {
            assert_eq!(
                writable_priv[idx],
                slot.is_some_and(|m| !m.shared && m.prot & prot_w != 0),
            );
        }

        let rendered = self.sut.format_proc_maps(Path::new("/usr/bin/guest"));
        let lines: Vec<&str> = rendered.lines().collect();
        assert!(lines.last().is_some_and(|line| line.ends_with("[stack]")));
        let mut last_end = 0_u64;
        for line in lines {
            let range = line.split_whitespace().next().require("maps range");
            let (low_hex, high_hex) = range.split_once('-').require("maps dash");
            let low = u64::from_str_radix(low_hex, 16).require("maps low");
            let high = u64::from_str_radix(high_hex, 16).require("maps high");
            assert!(low < high && last_end <= low);
            last_end = high;
        }
    }
}

pub fn check_mapping_meta_relocation_and_alignment(tc: &TestCase) {
    let raw_len = tc.draw(
        gs::integers::<u64>()
            .min_value(0)
            .max_value(u64::MAX - PAGE_BYTES),
    );
    let aligned = AddressSpace::page_align_len(raw_len).require("align non-overflowing len");
    assert!(aligned >= raw_len && aligned - raw_len < PAGE_BYTES);
    assert!(aligned.is_multiple_of(PAGE_BYTES));
    assert!(AddressSpace::page_align_len(u64::MAX).is_none());
    assert_eq!(AddressSpace::page_align_len(0), Some(0));

    let base_pages = tc.draw(gs::integers::<u64>().min_value(0).max_value(32));
    let slice_delta = tc.draw(gs::integers::<u64>().min_value(0).max_value(16)) * PAGE_BYTES;
    let file_off = tc.draw(gs::integers::<u64>().min_value(0).max_value(16)) * PAGE_BYTES;
    let base_addr = RESERVED_END + base_pages * PAGE_BYTES;
    let old_addr = base_addr + slice_delta;
    let new_addr =
        RESERVED_END + tc.draw(gs::integers::<u64>().min_value(0).max_value(64)) * PAGE_BYTES;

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
    assert_eq!(
        image_meta.relocated(old_addr, new_addr).kind,
        MappingKind::Image {
            source: ImageSource::Executable,
            base_addr: new_addr,
            file_offset: file_off + slice_delta,
        },
    );

    let shm_id = tc.draw(gs::integers::<u64>().min_value(1).max_value(100));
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
    assert_eq!(shm_meta.relocated(old_addr, new_addr).kind, expected_shm);
}

fn allocate_compact_guest() -> GuestMemory {
    let total = usize::try_from(RESERVED_END + 4 * PAGE_BYTES).require("arena size");
    GuestMemory::new(total).require("allocate compact guest memory")
}

pub fn check_guest_memory_isolation(tc: &TestCase) {
    let mem = allocate_compact_guest();
    let sup_word = tc.draw(gs::integers::<u64>());
    let sup_offset = tc.draw(gs::integers::<u64>().min_value(0).max_value(256)) * 8;

    mem.write_supervisor_u64_atomic(sup_offset, sup_word)
        .require("write supervisor word");
    assert_eq!(
        mem.read_supervisor_u64(sup_offset)
            .require("read supervisor word"),
        sup_word
    );
    assert!(mem.read(sup_offset, 8).is_err());
    assert!(mem.write(sup_offset, &[1, 2, 3, 4]).is_err());
    assert_eq!(HostCString::read(&mem, 8).err(), Some(Errno::EFAULT));
    assert_eq!(mem.read_comm(8).err(), Some(Errno::EFAULT));
    assert!(HostCString::read(&mem, 0).require("null ptr").is_null());

    let end = mem.size();
    assert_eq!(mem.translated_address(0, 1), 0);
    assert_eq!(mem.translated_address(RESERVED_END - 1, 1), 1);
    assert_eq!(mem.translated_address(RESERVED_END, u64::MAX), 1);
    assert_eq!(mem.translated_address(end, 1), 1);
    assert_eq!(mem.translated_address(end + 1, 0), 1);
    assert_eq!(
        mem.translated_address(RESERVED_END, 1),
        mem.base() + RESERVED_END
    );
    assert_eq!(mem.translated_address(end - 1, 1), mem.base() + end - 1);
    assert_eq!(mem.translated_address(end, 0), mem.base() + end);

    let guard_base = RESERVED_END + 2 * PAGE_BYTES;
    let len = tc.draw(gs::integers::<usize>().min_value(0).max_value(4200));
    let mut payload = vec![b'k'; len];
    for (idx, slot) in payload.iter_mut().enumerate() {
        *slot = u8::try_from((idx % 250) + 1).unwrap_or(1);
    }
    let mut with_nul = payload.clone();
    with_nul.push(0);
    let str_start = guard_base - u64::try_from(with_nul.len()).require("len u64");
    mem.write(str_start, &with_nul)
        .require("write string before guard");
    mem.protect_host(guard_base, PAGE_BYTES, libc::PROT_NONE)
        .require("protect guard page");

    if len < PATH_MAX_BYTES {
        let cstr = HostCString::read(&mem, str_start).require("read cstring before guard");
        assert_eq!(cstr.as_bytes(), Some(payload.as_slice()));
        assert_eq!(cstr.is_empty_non_null(), payload.is_empty());
    } else {
        assert_eq!(
            HostCString::read(&mem, str_start).err(),
            Some(Errno::ENAMETOOLONG)
        );
    }

    mem.write(guard_base - 4, b"xxxx").require("overwrite nul");
    assert_eq!(
        HostCString::read(&mem, guard_base - 4).err(),
        Some(Errno::EFAULT)
    );
    mem.reset(RESERVED_END).require("reset guest memory");
    mem.write_obj(guard_base, &sup_word)
        .require("write after reset");
    assert_eq!(
        mem.read_obj::<u64>(guard_base).require("read after reset"),
        sup_word
    );
}

pub fn check_guest_memory_vectors_and_cas(tc: &TestCase) {
    let mem = allocate_compact_guest();
    let items = tc.draw(gs::vecs(gs::from_regex(r"[a-zA-Z0-9_=-]{0,16}")).max_size(6));
    let vec_base = RESERVED_END;
    let mut str_cursor = RESERVED_END + 256;

    for (idx, item) in items.iter().enumerate() {
        let slot = vec_base + u64::try_from(idx * 8).require("slot offset");
        mem.write_obj(slot, &str_cursor).require("write argv ptr");
        let mut raw = item.as_bytes().to_vec();
        raw.push(0);
        mem.write(str_cursor, &raw).require("write argv string");
        str_cursor += u64::try_from(raw.len()).require("advance cursor");
    }
    let end_slot = vec_base + u64::try_from(items.len() * 8).require("end slot");
    mem.write_obj(end_slot, &0_u64)
        .require("write null terminator");

    let decoded = mem
        .read_cstring_vec(vec_base, items.len() + 1, 64, 4096)
        .require("decode valid cstring vec");
    let expected: Vec<OsString> = items.iter().map(OsString::from).collect();
    assert_eq!(decoded, expected);
    assert_eq!(mem.read_cstring_vec(0, 8, 64, 4096), Ok(Vec::new()));
    assert_eq!(
        mem.read_cstring_vec(vec_base, items.len(), 64, 4096),
        Err(Errno::E2BIG)
    );

    let word_offset = RESERVED_END + 3072;
    let initial = tc.draw(gs::integers::<u32>());
    let updated = initial.wrapping_add(1);
    assert!(mem.write_u32_atomic(word_offset + 1, initial).is_err());
    mem.write_u32_atomic(word_offset, initial)
        .require("atomic u32 store");
    let hit = mem
        .compare_exchange_u32(word_offset, initial, updated)
        .require("cas hit");
    assert!(hit.atomic && hit.found == initial);
    assert_eq!(
        mem.read_obj::<u32>(word_offset).require("read u32"),
        updated
    );

    mem.advise(RESERVED_END + 3 * PAGE_BYTES, PAGE_BYTES, libc::MADV_NORMAL)
        .require("mark custom mappings");
    let fallback = mem
        .compare_exchange_u32(word_offset, updated, initial)
        .require("cas fallback");
    assert!(!fallback.atomic && fallback.found == updated);
    assert_eq!(
        mem.read_obj::<u32>(word_offset)
            .require("read fallback u32"),
        initial
    );
}

pub fn check_policy_and_dangling_symlinks(tc: &TestCase) {
    let extra = tc.draw(gs::sampled_from(vec![
        0,
        libc::O_CLOEXEC,
        libc::O_NOFOLLOW,
        libc::O_NONBLOCK,
        libc::O_DIRECTORY,
    ]));
    assert!(matches!(
        Access::from_open_flags(libc::O_RDONLY | extra),
        Access::Read
    ));
    assert!(matches!(
        Access::from_open_flags(libc::O_WRONLY | extra),
        Access::Write
    ));

    let raw_bits = tc.draw(gs::integers::<u64>().min_value(0).max_value(0xff));
    let retained = ResolveFlags::from_bits_retain(raw_bits);
    let both = (ResolveFlags::BENEATH | ResolveFlags::IN_ROOT).bits();
    let expected_valid = (raw_bits & !ResolveFlags::all().bits() == 0) && (raw_bits & both != both);
    assert_eq!(retained.is_valid(), expected_valid);

    let dir = ScratchDir::new();
    let root = fs::canonicalize(&dir.0).require("canonicalize root");
    let allowed_dir = root.join("allowed");
    let secret_dir = allowed_dir.join("secret");
    fs::create_dir_all(&secret_dir).require("create secret dir");

    let leaf = tc.draw(gs::from_regex(r"[a-z][a-z0-9_]{1,8}\.txt"));
    let hard_deny = tc.draw(gs::booleans());
    std::os::unix::fs::symlink(secret_dir.join(&leaf), allowed_dir.join("via_link"))
        .require("dangling symlink");
    std::os::unix::fs::symlink(root.join("outside.txt"), allowed_dir.join("abs_link"))
        .require("abs symlink");
    let loop_a = allowed_dir.join("loop_a");
    let loop_b = allowed_dir.join("loop_b");
    std::os::unix::fs::symlink(&loop_b, &loop_a).require("loop_a");
    std::os::unix::fs::symlink(&loop_a, &loop_b).require("loop_b");

    let root_fd = fs::File::open(&allowed_dir).require("open allowed_dir");
    assert_eq!(
        ProbeOpen::creation_target(
            root_fd.as_raw_fd(),
            Path::new("abs_link"),
            ResolveFlags::BENEATH,
        ),
        Err(Errno::EXDEV)
    );
    assert_eq!(
        ProbeOpen::creation_target(
            root_fd.as_raw_fd(),
            Path::new("loop_a"),
            ResolveFlags::empty(),
        ),
        Err(Errno::ELOOP)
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
    .resolve(&root)
    .require("resolve policy");
    let policy = Policy::new(&access_policy, &allowed_dir, &root.join("payload"));

    assert!(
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
    assert!(!create_denials.is_empty());
    assert_eq!(create_denials[0].path, secret_dir.join(&leaf));
    assert_eq!(create_denials[0].query.can_query(), !hard_deny);
}

fn encode_sockaddr_v4(ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let sin = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap_or(0),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    let ptr = (&raw const sin).cast::<u8>();
    unsafe { std::slice::from_raw_parts(ptr, mem::size_of::<libc::sockaddr_in>()) }.to_vec()
}

fn encode_sockaddr_v6(ip: Ipv6Addr, port: u16) -> Vec<u8> {
    let sin6 = libc::sockaddr_in6 {
        sin6_family: libc::sa_family_t::try_from(libc::AF_INET6).unwrap_or(0),
        sin6_port: port.to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: ip.octets(),
        },
        sin6_scope_id: 0,
    };
    let ptr = (&raw const sin6).cast::<u8>();
    unsafe { std::slice::from_raw_parts(ptr, mem::size_of::<libc::sockaddr_in6>()) }.to_vec()
}

pub fn check_network_endpoints(tc: &TestCase) {
    let flags = tc.draw(gs::sampled_from(vec![
        0,
        libc::SOCK_CLOEXEC,
        libc::SOCK_NONBLOCK,
        libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
    ]));
    assert!(matches!(
        Info::new(libc::AF_INET, libc::SOCK_STREAM | flags, 0).kind(),
        Kind::Tcp
    ));
    assert!(matches!(
        Info::new(libc::AF_INET6, libc::SOCK_DGRAM | flags, libc::IPPROTO_UDP).kind(),
        Kind::Udp
    ));
    assert!(matches!(
        Info::new(libc::AF_UNIX, libc::SOCK_SEQPACKET | flags, 0).kind(),
        Kind::Unix
    ));

    let octets4: [u8; 4] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let octets6: [u8; 16] = tc.draw(gs::arrays(gs::integers::<u8>()));
    let port = tc.draw(gs::integers::<u16>());
    let raw4 = encode_sockaddr_v4(Ipv4Addr::from(octets4), port);
    let raw6 = encode_sockaddr_v6(Ipv6Addr::from(octets6), port);
    assert_eq!(
        Kind::Tcp.endpoint(&raw4),
        Ok(Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(octets4),
            port
        ))))
    );
    assert_eq!(
        Kind::Udp.endpoint(&raw6),
        Ok(Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(octets6),
            port,
            0,
            0
        ))))
    );
    assert_eq!(Kind::Tcp.endpoint(&raw4[..8]), Err(Errno::EINVAL));
    assert_eq!(Kind::Unix.endpoint(&raw4), Err(Errno::EAFNOSUPPORT));

    let sun_prefix = libc::sa_family_t::try_from(libc::AF_UNIX)
        .require("af_unix")
        .to_ne_bytes();
    assert!(matches!(
        UnixTarget::from(sun_prefix.as_slice()),
        UnixTarget::Unnamed
    ));
    let abs_name = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(24));
    let mut abs_buf = sun_prefix.to_vec();
    abs_buf.push(0);
    abs_buf.extend_from_slice(&abs_name);
    assert!(matches!(
        UnixTarget::from(abs_buf.as_slice()),
        UnixTarget::Abstract(decoded) if decoded == abs_name.as_slice()
    ));

    let unrestricted = tc.draw(gs::booleans());
    let allow_local_binding = tc.draw(gs::booleans());
    let root = Path::new("/tmp");
    let resolved = Settings {
        network: SandboxNetwork {
            allow_network: unrestricted,
            allow_local_binding,
            ..SandboxNetwork::default()
        },
        ..Settings::default()
    }
    .resolve(root)
    .require("resolve policy");
    let policy = Policy::new(&resolved, root, Path::new("/bin/sh"));
    let udp = Info::new(libc::AF_INET, libc::SOCK_DGRAM, 0);
    assert_eq!(
        udp.admit(&policy),
        if unrestricted || allow_local_binding {
            Ok(())
        } else {
            Err(Errno::EAFNOSUPPORT)
        }
    );
    let (sock_a, _sock_b) = UnixStream::pair().require("unix stream pair");
    let inspected = Info::from_fd(sock_a.as_raw_fd()).require("inspect unix stream fd");
    assert!(matches!(inspected.kind(), Kind::Unix));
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
) -> Vec<u8> {
    let phnum = u16::try_from(phdrs.len()).unwrap_or(0);
    let phentsize = u16::try_from(SIZEOF_PHDR).unwrap_or(56);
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
    buf
}

pub fn check_shebang_parsing(tc: &TestCase) {
    let lead = tc.draw(gs::from_regex(r"[ \t]{0,4}"));
    let interp = tc.draw(gs::from_regex(r"/[a-z0-9/_.-]{1,24}"));
    let maybe_arg = tc
        .draw(gs::booleans())
        .then(|| tc.draw(gs::from_regex(r"-[a-z0-9]{1,6}( [a-z0-9_-]{1,6})?")));
    let mut script = Vec::from(b"#!".as_slice());
    script.extend_from_slice(lead.as_bytes());
    script.extend_from_slice(interp.as_bytes());
    if let Some(arg) = &maybe_arg {
        script.push(b' ');
        script.extend_from_slice(arg.as_bytes());
    }
    script.extend_from_slice(b"\nbody");
    let parsed = Shebang::parse(&script).require("valid shebang");
    assert_eq!(parsed.interpreter, interp.as_bytes());
    assert_eq!(parsed.argument, maybe_arg.as_deref().map(str::as_bytes));
    assert!(Shebang::parse(b"#!   \n").is_none());

    let mut overlong = Vec::from(b"#!".as_slice());
    overlong.extend_from_slice(&vec![b'a'; SHEBANG_LIMIT + 32]);
    assert_eq!(
        Shebang::parse(&overlong)
            .require("capped shebang")
            .interpreter
            .len(),
        SHEBANG_LIMIT
    );
}

pub fn check_elf64_parsing(tc: &TestCase) {
    let link_vaddr = tc.draw(gs::integers::<u64>().min_value(0).max_value(8)) * PAGE_BYTES;
    let target_pages = tc.draw(gs::integers::<u64>().min_value(0).max_value(64));
    let target_base = PAYLOAD_BASE + target_pages * PAGE_BYTES;
    let bss_extra = tc.draw(gs::integers::<u64>().min_value(0).max_value(PAGE_BYTES * 2));
    let with_interp = tc.draw(gs::booleans());
    let interp_bytes = b"/lib64/ld-hegel.so\0";
    let code_bytes = [0x90_u8; 32];
    let phdr_count = if with_interp { 2 } else { 1 };
    let header_and_phdrs = 64 + phdr_count * SIZEOF_PHDR;
    let mut tail = Vec::new();
    if with_interp {
        tail.extend_from_slice(interp_bytes);
    }
    let entry_file_off = u64::try_from(header_and_phdrs + tail.len()).unwrap_or(0);
    tail.extend_from_slice(&code_bytes);
    let total_filesz = u64::try_from(header_and_phdrs + tail.len()).unwrap_or(0);

    let mut phdrs = vec![RawPhdr {
        kind: PT_LOAD,
        flags: 5,
        offset: 0,
        vaddr: link_vaddr,
        filesz: total_filesz,
        memsz: total_filesz + bss_extra,
    }];
    if with_interp {
        let interp_off = u64::try_from(header_and_phdrs).unwrap_or(0);
        let interp_len = u64::try_from(interp_bytes.len()).unwrap_or(0);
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
    );
    let dyn_img = Image::parse(dyn_bytes, target_base).require("parse ET_DYN");
    assert_eq!(dyn_img.segments[0].address, target_base);
    assert_eq!(dyn_img.entry, target_base + entry_file_off);
    assert_eq!(dyn_img.program_header_address(), target_base + 64);
    assert_eq!(
        dyn_img.interpreter.as_deref(),
        with_interp.then_some(Path::new("/lib64/ld-hegel.so")),
    );

    let exec_base = RESERVED_END + target_pages * PAGE_BYTES;
    let exec_len = u64::try_from(64 + SIZEOF_PHDR + code_bytes.len()).unwrap_or(0);
    let exec_phdr = RawPhdr {
        kind: PT_LOAD,
        flags: 5,
        offset: 0,
        vaddr: exec_base,
        filesz: exec_len,
        memsz: exec_len,
    };
    let exec_entry = exec_base + u64::try_from(64 + SIZEOF_PHDR).unwrap_or(0);
    let exec_bytes = encode_elf64(ET_EXEC, MACHINE.0, exec_entry, &[exec_phdr], &code_bytes);
    let exec_img = Image::parse(exec_bytes, INTERPRETER_FLOOR).require("parse ET_EXEC");
    assert_eq!(exec_img.load_bias, 0);
    assert_eq!(exec_img.entry, exec_entry);

    let mut bad = exec_phdr;
    bad.vaddr += 1;
    assert!(
        Image::parse(
            encode_elf64(ET_EXEC, MACHINE.0, exec_entry, &[bad], &code_bytes),
            0,
        )
        .is_err()
    );
    assert!(
        Image::parse(
            encode_elf64(
                ET_EXEC,
                MACHINE.0 ^ 1,
                exec_entry,
                &[exec_phdr],
                &code_bytes
            ),
            0,
        )
        .is_err()
    );
    let random_bytes = tc.draw(gs::vecs(gs::integers::<u8>()).max_size(256));
    let _ = Image::parse(random_bytes, PAYLOAD_BASE);
}
