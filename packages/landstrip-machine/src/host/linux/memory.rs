// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Guest physical memory backed by a private anonymous host mapping.
//!
//! Guest physical addresses are offsets into this mapping, so the host address
//! of a guest buffer is the mapping base plus the guest address.

use super::ErrnoExt;
use anyhow::{Context, Result, bail};
use landstrip_linux::remote_memory::RemoteMemory;
use memmap2::{MmapMut, MmapRaw};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::ops::Range;
use std::os::fd::RawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use syscalls::Errno;
use zerocopy::{FromBytes, Immutable, IntoBytes};

const PATH_MAX_BYTES: usize = 4096;

/// A host buffer with a trailing guard page that faults on overrun.
pub struct GuardedBuffer {
    mapping: MmapRaw,
    range: Range<usize>,
}

impl GuardedBuffer {
    /// Allocates a guarded host buffer of at least `len` bytes.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the mapping cannot be created or its guard
    /// page cannot be protected.
    pub fn new(len: usize) -> io::Result<Self> {
        let page = rustix::param::page_size();
        let end = len
            .checked_next_multiple_of(page)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        let total = end.checked_add(page).ok_or(io::ErrorKind::OutOfMemory)?;
        let mapping = MmapRaw::from(MmapMut::map_anon(total)?);
        let guard = mapping.as_mut_ptr().wrapping_add(end);
        if unsafe { libc::mprotect(guard.cast(), page, libc::PROT_NONE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            mapping,
            range: end - len..end,
        })
    }

    /// Returns the writable payload region of the buffer.
    #[must_use]
    pub fn bytes(&mut self) -> &mut [u8] {
        let start = self.mapping.as_mut_ptr().wrapping_add(self.range.start);
        unsafe { std::slice::from_raw_parts_mut(start, self.range.len()) }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum GuestRangeError {
    #[error("guest buffer {0:#x} is in reserved memory")]
    Reserved(u64),
    #[error("guest buffer overflows the address space")]
    Overflow,
    #[error("guest buffer {offset:#x}+{length:#x} is outside guest memory")]
    OutOfBounds { offset: u64, length: u64 },
}

/// The outcome of [`GuestMemory::compare_exchange_u32`].
pub struct Exchange {
    /// The word before the exchange, which happened if it was the expected one.
    pub found: u32,
    /// Whether a concurrent update between reading and writing was excluded.
    pub atomic: bool,
}

/// A NUL-terminated byte string read from guest memory.
pub struct HostCString(Option<CString>);

impl HostCString {
    /// Reads a NUL-terminated string from guest memory at `offset`.
    ///
    /// # Errors
    ///
    /// Returns `EFAULT` for an inaccessible guest range, `ENAMETOOLONG` when
    /// the string exceeds the path limit, or `EINVAL` for malformed bytes.
    pub fn read(memory: &GuestMemory, offset: u64) -> std::result::Result<Self, Errno> {
        if offset == 0 {
            return Ok(Self(None));
        }
        let bytes = memory.scan_cstring(offset, PATH_MAX_BYTES, true)?;
        let value = CString::from_vec_with_nul(bytes).map_err(|_| Errno::EINVAL)?;
        Ok(Self(Some(value)))
    }

    /// Reports whether the guest pointer was null.
    #[must_use]
    pub fn is_null(&self) -> bool {
        self.0.is_none()
    }

    /// Reports whether a non-null pointer names the empty string.
    #[must_use]
    pub fn is_empty_non_null(&self) -> bool {
        self.0
            .as_deref()
            .is_some_and(|value| value.to_bytes().is_empty())
    }

    /// Returns the string bytes without the terminator, if non-null.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        self.as_c_str().map(CStr::to_bytes)
    }

    pub(crate) fn as_c_str(&self) -> Option<&CStr> {
        self.0.as_deref()
    }

    pub(crate) fn as_path(&self) -> &Path {
        match &self.0 {
            Some(cstr) => Path::new(OsStr::from_bytes(cstr.to_bytes())),
            None => Path::new(""),
        }
    }

    pub(crate) fn host_ptr(&self) -> u64 {
        match &self.0 {
            Some(cstr) => cstr.as_ptr().expose_provenance() as u64,
            None => 0,
        }
    }

    pub(crate) fn into_inner(self) -> Option<CString> {
        self.0
    }
}

/// Guest physical memory backed by an anonymous host mapping.
#[derive(Debug)]
pub struct GuestMemory {
    pointer: *mut u8,
    size: usize,
    pid: libc::pid_t,
    owned: AtomicBool,
    custom_mappings: AtomicBool,
}

// SAFETY: `pointer..pointer + size` is a live anonymous host mapping for the
// lifetime of `GuestMemory`, and all accesses copy through raw pointers or
// atomics without creating Rust references that alias concurrent guest writes.
unsafe impl Send for GuestMemory {}
// SAFETY: see `Send` above.
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    const ANONYMOUS_FLAGS: libc::c_int =
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;

    /// Maps `size` bytes of zero-filled guest memory.
    ///
    /// # Errors
    ///
    /// Returns an error when the host mapping fails or is mapped at address zero.
    pub fn new(size: usize) -> Result<Self> {
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                Self::ANONYMOUS_FLAGS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error()).context("map guest memory");
        }
        let pointer: *mut u8 = mapped.cast();
        if pointer.is_null() {
            // SAFETY: `pointer` is null, which `munmap` rejects without
            // touching any mapping.
            let _ = unsafe { libc::munmap(pointer.cast(), size) };
            bail!("guest memory mapped at address zero");
        }
        Ok(Self {
            pointer,
            size,
            pid: unsafe { libc::getpid() },
            owned: AtomicBool::new(true),
            custom_mappings: AtomicBool::new(false),
        })
    }

    /// Wraps the mapping this process inherited from its parent.
    ///
    /// The child of a `fork` owns a copy-on-write view of the same guest
    /// memory, so it addresses the same guest physical memory and unmaps only
    /// its own view.
    pub(crate) fn shared(&self) -> Self {
        Self {
            pointer: self.pointer,
            size: self.size,
            pid: unsafe { libc::getpid() },
            owned: AtomicBool::new(true),
            custom_mappings: AtomicBool::new(self.custom_mappings.load(Ordering::Acquire)),
        }
    }

    /// Releases ownership of the mapping without unmapping it.
    pub(crate) fn disown(&self) {
        self.owned.store(false, Ordering::Relaxed);
    }

    /// Clears the payload address space from `start` to [`Self::size`].
    /// An empty payload range is a no-op.
    ///
    /// Callers must prevent concurrent payload accesses and mapping changes
    /// during the reset.
    ///
    /// # Errors
    ///
    /// Returns an error if `start` is outside payload memory or the range cannot
    /// be restored or discarded.
    pub fn reset(&self, start: u64) -> Result<()> {
        let length = self
            .size()
            .checked_sub(start)
            .ok_or(GuestRangeError::OutOfBounds {
                offset: start,
                length: 0,
            })?;
        if self.range(start, length)?.is_empty() {
            return Ok(());
        }

        let has_custom_mappings = if start == super::vm::RESERVED_END {
            // Clear before restoring so a later store of `true` is not lost.
            self.custom_mappings.swap(false, Ordering::AcqRel)
        } else {
            // A partial reset can leave custom mappings below `start`.
            self.custom_mappings.load(Ordering::Acquire)
        };
        if has_custom_mappings {
            self.restore_anonymous(start, length).inspect_err(|_| {
                self.custom_mappings.store(true, Ordering::Release);
            })
        } else {
            self.discard(start, length)
        }
    }

    /// Replaces `offset..offset + length` with zero-fill-on-demand pages
    /// without faulting untouched reservations into host physical memory.
    pub(crate) fn discard(&self, offset: u64, length: u64) -> Result<()> {
        let range = self.range(offset, length)?;
        if offset.is_multiple_of(super::vm::PAGE_BYTES)
            && length.is_multiple_of(super::vm::PAGE_BYTES)
        {
            // SAFETY: `range` is page-aligned inside the private anonymous
            // mapping, where `MADV_DONTNEED` drops resident pages and leaves
            // untouched pages unbacked.
            let advised = unsafe {
                libc::madvise(
                    self.pointer.add(range.start).cast(),
                    range.len(),
                    libc::MADV_DONTNEED,
                )
            };
            if advised == 0 {
                return Ok(());
            }
        }
        self.write_zeros(offset, length)
    }

    pub(crate) fn allocation_size(&self) -> u64 {
        u64::try_from(self.size).unwrap_or(u64::MAX)
    }

    /// Returns the payload-visible size of guest memory in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.allocation_size().min(super::vm::USER_ADDRESS_BYTES)
    }

    /// Changes host protections on a guest range.
    ///
    /// # Errors
    ///
    /// Returns `ENOMEM` when the range is invalid or the host call fails.
    pub fn protect_host(
        &self,
        offset: u64,
        length: u64,
        prot: i32,
    ) -> std::result::Result<(), Errno> {
        let range = self.range(offset, length).map_err(|_| Errno::ENOMEM)?;
        if range.is_empty() {
            return Ok(());
        }
        let rc = unsafe { libc::mprotect(self.pointer.add(range.start).cast(), range.len(), prot) };
        if rc != 0 {
            return Err(Errno::last_os(Errno::ENOMEM));
        }
        if prot != (libc::PROT_READ | libc::PROT_WRITE) {
            self.custom_mappings.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Applies guest advice only to a checked payload range, never supervisor memory.
    ///
    /// # Errors
    ///
    /// Returns `ENOMEM` when the range is invalid or the host call fails.
    pub fn advise(&self, offset: u64, length: u64, advice: i32) -> std::result::Result<(), Errno> {
        let range = self.range(offset, length).map_err(|_| Errno::ENOMEM)?;
        // SAFETY: the broker has checked that this range is guest-mapped.
        if unsafe { libc::madvise(self.pointer.add(range.start).cast(), range.len(), advice) } != 0
        {
            return Err(Errno::last_os(Errno::ENOMEM));
        }
        // Advice can change VMA flags, protections or inheritance. Exec must
        // replace these VMAs rather than merely discarding their contents.
        self.custom_mappings.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn discard_supervisor(&self, offset: u64, length: u64) {
        if let Ok(range) = self.supervisor_range(offset, length)
            && !range.is_empty()
        {
            unsafe {
                let _ = libc::madvise(
                    self.pointer.add(range.start).cast(),
                    range.len(),
                    libc::MADV_DONTNEED,
                );
            }
        }
    }

    pub(crate) fn restore_anonymous(&self, offset: u64, length: u64) -> Result<()> {
        let range = self.range(offset, length)?;
        if range.is_empty() {
            return Ok(());
        }
        let mapped = unsafe {
            libc::mmap(
                self.pointer.add(range.start).cast(),
                range.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                Self::ANONYMOUS_FLAGS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error()).context("restore anonymous guest mapping");
        }
        Ok(())
    }

    pub(crate) fn map_host(
        &self,
        offset: u64,
        length: u64,
        prot: i32,
        flags: i32,
        fd: RawFd,
        file_offset: libc::off_t,
    ) -> std::result::Result<(), Errno> {
        let range = self.range(offset, length).map_err(|_| Errno::ENOMEM)?;
        let mapped = unsafe {
            libc::mmap(
                self.pointer.add(range.start).cast(),
                range.len(),
                prot,
                flags | libc::MAP_FIXED,
                fd,
                file_offset,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(Errno::last_os(Errno::ENOMEM));
        }
        self.custom_mappings.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn attach_shm(
        &self,
        offset: u64,
        length: u64,
        shmid: i32,
        shmflg: i32,
    ) -> std::result::Result<(), Errno> {
        let range = self.range(offset, length).map_err(|_| Errno::EINVAL)?;
        let host_flags = (shmflg & !(libc::SHM_RND | libc::SHM_EXEC)) | libc::SHM_REMAP;
        let attached =
            unsafe { libc::shmat(shmid, self.pointer.add(range.start).cast(), host_flags) };
        if attached.addr() == usize::MAX {
            return Err(Errno::last_os(Errno::ENOMEM));
        }
        self.custom_mappings.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn detach_shm(&self, offset: u64) -> std::result::Result<(), Errno> {
        let range = self.range(offset, 0).map_err(|_| Errno::EINVAL)?;
        if unsafe { libc::shmdt(self.pointer.add(range.start).cast()) } != 0 {
            return Err(Errno::last_os(Errno::EINVAL));
        }
        Ok(())
    }

    fn refill_unmapped_hole(&self, offset: u64, length: u64) -> bool {
        let Ok(range) = self.range(offset, length) else {
            return false;
        };
        if range.is_empty() {
            return false;
        }
        let mapped = unsafe {
            libc::mmap(
                self.pointer.add(range.start).cast(),
                range.len(),
                libc::PROT_READ | libc::PROT_WRITE,
                Self::ANONYMOUS_FLAGS | libc::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        mapped != libc::MAP_FAILED
    }

    pub(crate) fn remap_host(
        &self,
        old_offset: u64,
        old_length: u64,
        new_offset: u64,
        new_length: u64,
        extra_flags: i32,
        keep_source: bool,
    ) -> std::result::Result<(), (Errno, bool, bool)> {
        let old_range = self
            .range(old_offset, old_length)
            .map_err(|_| (Errno::EFAULT, false, false))?;
        let new_range = self
            .range(new_offset, new_length)
            .map_err(|_| (Errno::ENOMEM, false, false))?;
        self.custom_mappings.store(true, Ordering::Release);
        let moved = unsafe {
            libc::mremap(
                self.pointer.add(old_range.start).cast(),
                old_range.len(),
                new_range.len(),
                libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED | extra_flags,
                self.pointer.add(new_range.start).cast::<libc::c_void>(),
            )
        };
        if moved == libc::MAP_FAILED {
            let errno = Errno::last_os(Errno::ENOMEM);
            let shrunk_tail = !keep_source
                && new_length < old_length
                && self.refill_unmapped_hole(old_offset + new_length, old_length - new_length);
            let unmapped_dest = self.refill_unmapped_hole(new_offset, new_length);
            return Err((errno, shrunk_tail, unmapped_dest));
        }
        if !keep_source {
            let _ = self.restore_anonymous(old_offset, old_length);
        }
        Ok(())
    }

    /// Grows a host VMA into guest-unmapped space, preserving its advice flags.
    pub(crate) fn grow_host(
        &self,
        offset: u64,
        old_length: u64,
        new_length: u64,
    ) -> std::result::Result<(), Errno> {
        let old = self.range(offset, old_length).map_err(|_| Errno::EFAULT)?;
        let new = self.range(offset, new_length).map_err(|_| Errno::ENOMEM)?;
        if new.len() <= old.len() {
            return Err(Errno::EINVAL);
        }
        self.custom_mappings.store(true, Ordering::Release);
        // The guest-unmapped tail is still a host reservation. Temporarily
        // release it so the kernel can extend this VMA without moving it.
        if unsafe { libc::munmap(self.pointer.add(old.end).cast(), new.end - old.end) } != 0 {
            return Err(Errno::last_os(Errno::ENOMEM));
        }
        let grown =
            unsafe { libc::mremap(self.pointer.add(old.start).cast(), old.len(), new.len(), 0) };
        if grown == libc::MAP_FAILED {
            let errno = Errno::last_os(Errno::ENOMEM);
            self.restore_anonymous(offset + old_length, new_length - old_length)
                .map_err(|_| Errno::ENOMEM)?;
            return Err(errno);
        }
        Ok(())
    }

    /// Returns the host address of guest physical address zero.
    #[must_use]
    pub fn base(&self) -> u64 {
        u64::try_from(self.pointer.addr()).unwrap_or(u64::MAX)
    }

    fn supervisor_range(&self, offset: u64, length: u64) -> Result<Range<usize>, GuestRangeError> {
        Self::bounded_range(offset, length, self.allocation_size())
    }

    fn range(&self, offset: u64, length: u64) -> Result<Range<usize>, GuestRangeError> {
        if offset < super::vm::RESERVED_END {
            return Err(GuestRangeError::Reserved(offset));
        }
        Self::bounded_range(offset, length, self.size())
    }

    fn bounded_range(
        offset: u64,
        length: u64,
        limit: u64,
    ) -> Result<Range<usize>, GuestRangeError> {
        let end = offset
            .checked_add(length)
            .ok_or(GuestRangeError::Overflow)?;
        if end > limit {
            return Err(GuestRangeError::OutOfBounds { offset, length });
        }
        let (Ok(start), Ok(end)) = (usize::try_from(offset), usize::try_from(end)) else {
            return Err(GuestRangeError::OutOfBounds { offset, length });
        };
        Ok(start..end)
    }

    fn copy_into(&self, start: usize, dest: &mut [u8]) {
        unsafe {
            std::ptr::copy_nonoverlapping(self.pointer.add(start), dest.as_mut_ptr(), dest.len());
        }
    }

    fn copy_in(&self, range: Range<usize>, bytes: &[u8]) {
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.pointer.add(range.start),
                bytes.len(),
            );
        }
    }

    fn try_copy_into(&self, range: Range<usize>, dest: &mut [u8]) -> Result<()> {
        if !self.custom_mappings.load(Ordering::Acquire) || dest.is_empty() {
            self.copy_into(range.start, dest);
            return Ok(());
        }
        let remote = unsafe { self.pointer.add(range.start) }.addr();
        if RemoteMemory::new(self.pid).read(remote, dest) != Ok(dest.len()) {
            bail!("guest buffer read faulted");
        }
        Ok(())
    }

    fn try_copy_in(&self, range: Range<usize>, bytes: &[u8]) -> Result<()> {
        if !self.custom_mappings.load(Ordering::Acquire) || bytes.is_empty() {
            self.copy_in(range, bytes);
            return Ok(());
        }
        let remote = unsafe { self.pointer.add(range.start) }.addr();
        if RemoteMemory::new(self.pid).write(remote, bytes) != Ok(bytes.len()) {
            bail!("guest buffer write faulted");
        }
        Ok(())
    }

    fn write_zeros_safe(&self, range: Range<usize>) -> Result<()> {
        const CHUNK: usize = 4096;
        let zeros = [0u8; CHUNK];
        let mut cursor = range.start;
        while cursor < range.end {
            let step = (range.end - cursor).min(CHUNK);
            self.try_copy_in(cursor..cursor + step, &zeros[..step])?;
            cursor += step;
        }
        Ok(())
    }

    /// Host address of a guest buffer of `length` bytes.
    pub(crate) fn address(&self, offset: u64, length: u64) -> Result<u64, GuestRangeError> {
        self.range(offset, length)?;
        Ok(self.base() + offset)
    }

    /// Translates a guest range to its host address.
    ///
    /// Returns zero for a null offset and one for an invalid range, values no
    /// valid guest mapping can occupy.
    #[must_use]
    pub fn translated_address(&self, offset: u64, length: u64) -> u64 {
        if offset == 0 {
            return 0;
        }
        self.address(offset, length).unwrap_or(1)
    }

    pub(crate) fn read_into(&self, offset: u64, dest: &mut [u8]) -> Result<()> {
        let length = u64::try_from(dest.len()).context("guest buffer length")?;
        let range = self.range(offset, length)?;
        self.try_copy_into(range, dest)
    }

    /// Reads a guest object at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is outside payload memory.
    pub fn read_obj<T: FromBytes + IntoBytes>(&self, offset: u64) -> Result<T> {
        let mut value = T::new_zeroed();
        self.read_into(offset, value.as_mut_bytes())?;
        Ok(value)
    }

    /// Reads `count` consecutive guest objects, checking the range before
    /// allocating.
    pub(crate) fn read_slice<T: FromBytes + IntoBytes>(
        &self,
        offset: u64,
        count: u64,
    ) -> Result<Vec<T>> {
        let length = count
            .checked_mul(size_of::<T>() as u64)
            .context("guest buffer length")?;
        let range = self.range(offset, length)?;
        let count = usize::try_from(count)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .context("guest read buffer")?;
        values.resize_with(count, T::new_zeroed);
        self.try_copy_into(range, values.as_mut_bytes())?;
        Ok(values)
    }

    /// Reads `length` bytes from guest memory at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is outside payload memory or allocation fails.
    pub fn read(&self, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.read_slice(offset, length)
    }

    pub(crate) fn read_supervisor_words(&self, offset: u64, words: &mut [u64]) -> Result<()> {
        let bytes = words.as_mut_bytes();
        let length = u64::try_from(bytes.len()).context("supervisor read length")?;
        let range = self.supervisor_range(offset, length)?;
        self.copy_into(range.start, bytes);
        Ok(())
    }

    /// Reads a 64-bit supervisor word at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is outside supervisor memory.
    pub fn read_supervisor_u64(&self, offset: u64) -> Result<u64> {
        let mut word = [0];
        self.read_supervisor_words(offset, &mut word)?;
        Ok(u64::from_le(word[0]))
    }

    /// Writes `bytes` to guest memory at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is outside payload memory.
    pub fn write(&self, offset: u64, bytes: &[u8]) -> Result<()> {
        let length = u64::try_from(bytes.len()).context("guest buffer length")?;
        self.try_copy_in(self.range(offset, length)?, bytes)
    }

    pub(crate) fn write_supervisor(&self, offset: u64, bytes: &[u8]) -> Result<()> {
        let length = u64::try_from(bytes.len()).context("guest buffer length")?;
        self.copy_in(self.supervisor_range(offset, length)?, bytes);
        Ok(())
    }

    pub(crate) fn write_zeros(&self, offset: u64, length: u64) -> Result<()> {
        let range = self.range(offset, length)?;
        if self.custom_mappings.load(Ordering::Acquire) {
            return self.write_zeros_safe(range);
        }
        // SAFETY: `range` is within the mapping.
        unsafe {
            std::ptr::write_bytes(self.pointer.add(range.start), 0, range.len());
        }
        Ok(())
    }

    /// Makes instructions the VMM or the host kernel wrote to a guest buffer
    /// visible to instruction fetch, which is not coherent with data writes
    /// on every architecture.
    pub(crate) fn synchronize_instructions(&self, offset: u64, length: u64) -> Result<()> {
        let range = self.range(offset, length)?;
        // SAFETY: `range` is within the mapping.
        let synchronized = unsafe {
            clear_cache::clear_cache(self.pointer.add(range.start), self.pointer.add(range.end))
        };
        if !synchronized {
            bail!("synchronize guest instructions at {offset:#x}+{length:#x}");
        }
        Ok(())
    }

    /// Writes a guest object at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is outside payload memory.
    pub fn write_obj<T: IntoBytes + Immutable>(&self, offset: u64, value: &T) -> Result<()> {
        self.write(offset, value.as_bytes())
    }

    /// Atomically stores a 64-bit supervisor word at `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is invalid or not 8-byte aligned.
    pub fn write_supervisor_u64_atomic(&self, offset: u64, value: u64) -> Result<()> {
        let range = self.supervisor_range(offset, 8)?;
        if !offset.is_multiple_of(8) {
            bail!("supervisor word {offset:#x} is not 8-byte aligned");
        }
        // SAFETY: `range` is 8 valid bytes inside the guest mapping.
        let target = unsafe { self.pointer.add(range.start) };
        if !target.addr().is_multiple_of(align_of::<AtomicU64>()) {
            bail!("supervisor word {offset:#x} is not 8-byte aligned");
        }
        #[allow(clippy::cast_ptr_alignment)]
        // SAFETY: `target` was verified to be 8-byte aligned and valid for 8 bytes.
        unsafe { AtomicU64::from_ptr(target.cast::<u64>()) }.store(value, Ordering::Release);
        Ok(())
    }

    /// Writes a 32-bit word visible to concurrent guest threads and futexes,
    /// returning its host address.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is invalid or not 4-byte aligned.
    pub fn write_u32_atomic(&self, offset: u64, value: u32) -> Result<u64> {
        let range = self.range(offset, 4)?;
        if !offset.is_multiple_of(4) {
            bail!("guest word {offset:#x} is not 4-byte aligned");
        }
        if self.custom_mappings.load(Ordering::Acquire) {
            self.try_copy_in(range, &value.to_le_bytes())?;
            std::sync::atomic::fence(Ordering::Release);
            return Ok(self.base() + offset);
        }
        // SAFETY: `range` is 4 valid bytes inside the guest mapping.
        let target = unsafe { self.pointer.add(range.start) };
        if !target.addr().is_multiple_of(align_of::<AtomicU32>()) {
            bail!("guest word {offset:#x} is not 4-byte aligned");
        }
        #[allow(clippy::cast_ptr_alignment)]
        // SAFETY: `target` was just verified to be 4-byte aligned and valid for 4 bytes.
        unsafe { AtomicU32::from_ptr(target.cast::<u32>()) }.store(value, Ordering::Release);
        Ok(self.base() + offset)
    }

    /// Replaces the guest word with `new` if it holds `current`, returning the
    /// word found. A direct access could fault with custom mappings, so then
    /// the word is copied in and out, and the exchange is not atomic.
    ///
    /// # Errors
    ///
    /// Returns an error when the range is invalid or not 4-byte aligned.
    pub fn compare_exchange_u32(&self, offset: u64, current: u32, new: u32) -> Result<Exchange> {
        let range = self.range(offset, 4)?;
        if !offset.is_multiple_of(4) {
            bail!("guest word {offset:#x} is not 4-byte aligned");
        }
        if self.custom_mappings.load(Ordering::Acquire) {
            let mut raw = [0u8; 4];
            self.try_copy_into(range.clone(), &mut raw)?;
            let found = u32::from_le_bytes(raw);
            if found == current {
                self.try_copy_in(range, &new.to_le_bytes())?;
            }
            return Ok(Exchange {
                found,
                atomic: false,
            });
        }
        // SAFETY: `range` is 4 valid bytes inside the guest mapping.
        let target = unsafe { self.pointer.add(range.start) };
        if !target.addr().is_multiple_of(align_of::<AtomicU32>()) {
            bail!("guest word {offset:#x} is not 4-byte aligned");
        }
        #[allow(clippy::cast_ptr_alignment)]
        // SAFETY: `target` was just verified to be 4-byte aligned and valid for 4 bytes.
        let word = unsafe { AtomicU32::from_ptr(target.cast::<u32>()) };
        let found = word
            .compare_exchange(current, new, Ordering::AcqRel, Ordering::Acquire)
            .unwrap_or_else(|found| found);
        Ok(Exchange {
            found,
            atomic: true,
        })
    }

    fn string_range(&self, offset: u64) -> Result<Range<usize>, Errno> {
        let available = self.size().checked_sub(offset).ok_or(Errno::EFAULT)?;
        if available == 0 {
            return Err(Errno::EFAULT);
        }
        self.range(offset, available).map_err(|_| Errno::EFAULT)
    }

    fn scan_cstring(
        &self,
        offset: u64,
        limit: usize,
        include_nul: bool,
    ) -> std::result::Result<Vec<u8>, Errno> {
        let range = self.string_range(offset)?;
        let end = range.start + range.len().min(limit);
        let mut cursor = range.start;
        let mut page = [0u8; 4096];
        let mut bytes = Vec::new();
        let extra = usize::from(include_nul);
        while cursor < end {
            let page_end = ((cursor + 4096) & !4095).min(end);
            let step = page_end - cursor;
            let chunk = &mut page[..step];
            self.try_copy_into(cursor..page_end, chunk)
                .map_err(|_| Errno::EFAULT)?;
            if let Some(pos) = chunk.iter().position(|&b| b == 0) {
                let keep = pos + extra;
                bytes.try_reserve_exact(keep).map_err(|_| Errno::ENOMEM)?;
                bytes.extend_from_slice(&chunk[..keep]);
                return Ok(bytes);
            }
            bytes.try_reserve(step).map_err(|_| Errno::ENOMEM)?;
            bytes.extend_from_slice(chunk);
            cursor = page_end;
        }
        if range.len() < limit {
            Err(Errno::EFAULT)
        } else {
            Err(Errno::ENAMETOOLONG)
        }
    }

    /// Reads up to 15 bytes of `comm` and pads the buffer with NULs.
    ///
    /// # Errors
    ///
    /// Returns `EFAULT` if memory ends before a NUL or the 15-byte limit.
    pub fn read_comm(&self, offset: u64) -> std::result::Result<[u8; 16], Errno> {
        let range = self.string_range(offset)?;
        let mut comm = [0u8; 16];
        let end = range.start + range.len().min(15);
        let mut cursor = range.start;
        while cursor < end {
            let page_end = ((cursor + 4096) & !4095).min(end);
            let step = page_end - cursor;
            let written = cursor - range.start;
            let chunk = &mut comm[written..written + step];
            self.try_copy_into(cursor..page_end, chunk)
                .map_err(|_| Errno::EFAULT)?;
            if let Some(pos) = chunk.iter().position(|&b| b == 0) {
                chunk[pos..].fill(0);
                return Ok(comm);
            }
            cursor = page_end;
        }
        if range.len() >= 15 {
            Ok(comm)
        } else {
            Err(Errno::EFAULT)
        }
    }

    /// Reads a NUL-terminated string vector from guest memory.
    ///
    /// # Errors
    ///
    /// Returns `EFAULT` for an invalid pointer, `E2BIG` when the vector exceeds
    /// the supplied limits, or `ENOMEM` when allocation fails.
    pub fn read_cstring_vec(
        &self,
        offset: u64,
        max_count: usize,
        max_item_len: usize,
        max_total_bytes: usize,
    ) -> std::result::Result<Vec<OsString>, Errno> {
        let mut values = Vec::new();
        if offset == 0 {
            return Ok(values);
        }
        let mut remaining = max_total_bytes;
        for index in 0..max_count {
            let Some(slot) = u64::try_from(index)
                .ok()
                .and_then(|i| i.checked_mul(8))
                .and_then(|bytes| offset.checked_add(bytes))
            else {
                return Err(Errno::EFAULT);
            };
            let Ok(at) = self.read_obj::<u64>(slot) else {
                return Err(Errno::EFAULT);
            };
            if at == 0 {
                return Ok(values);
            }
            let item = self
                .scan_cstring(at, max_item_len.min(remaining), false)
                .map_err(|errno| {
                    if errno == Errno::ENAMETOOLONG {
                        Errno::E2BIG
                    } else {
                        errno
                    }
                })?;
            // The scan limit includes the terminator, which is not in `item`.
            remaining -= item.len() + 1;
            values.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            values.push(OsString::from_vec(item));
        }
        Err(Errno::E2BIG)
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        if self.owned.load(Ordering::Relaxed) {
            // SAFETY: `pointer` and `size` came from `mmap` and are owned here.
            unsafe {
                libc::munmap(self.pointer.cast(), self.size);
            }
        }
    }
}
