// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Remote process memory access with page-protection checks.

use super::errno::ErrnoExt;
use linux_raw_sys::general::{PROCFS_IOCTL_MAGIC, procmap_query, procmap_query_flags};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use syscalls::Errno;

nix::ioctl_readwrite!(
    /// Queries the virtual memory area covering a remote address.
    ///
    /// # Safety
    ///
    /// `data` must point to a valid, sized `procmap_query` request.
    query_vma,
    PROCFS_IOCTL_MAGIC,
    17,
    procmap_query
);

/// Whether `process_vm_readv` and `process_vm_writev` exist on this kernel.
static CROSS_MEMORY_ATTACH: AtomicBool = AtomicBool::new(true);

/// Memory of a process or thread, accessed under that task's own page
/// protections.
///
/// Kernels built without `CONFIG_CROSS_MEMORY_ATTACH` fail the
/// `process_vm_*` calls with `ENOSYS`; accesses then go through
/// `/proc/<pid>/mem` instead.
pub struct RemoteMemory {
    pid: libc::pid_t,
}

impl RemoteMemory {
    /// Creates a remote-memory view for process `pid`.
    #[must_use]
    pub const fn new(pid: libc::pid_t) -> Self {
        Self { pid }
    }

    /// Checks that this kernel offers a way to access the memory of another
    /// process.
    ///
    /// # Errors
    ///
    /// Returns an error when neither `process_vm_readv` nor the
    /// `PROCMAP_QUERY` fallback is available.
    pub fn probe() -> anyhow::Result<()> {
        let source = [1_u8];
        let mut copy = [0_u8];
        Self::new(std::process::id().cast_signed())
            .read(source.as_ptr().addr(), &mut copy)
            .map(drop)
            .map_err(|errno| {
                anyhow::anyhow!(
                    "cannot access process memory ({errno}): the kernel needs \
                     CONFIG_CROSS_MEMORY_ATTACH or PROCMAP_QUERY (Linux 6.11)"
                )
            })
    }

    /// Copies from `addr` until the first unreadable page and returns the
    /// count, or fails with `EFAULT` when `addr` itself is unreadable.
    ///
    /// # Errors
    ///
    /// Returns `EFAULT` when `addr` is unreadable, or the kernel error from
    /// opening or querying the remote memory.
    pub fn read(&self, addr: usize, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        if CROSS_MEMORY_ATTACH.load(Ordering::Relaxed) {
            let local = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let remote = Self::iovec(addr, buf.len());
            // SAFETY: `local` covers `buf`; the kernel validates `remote`.
            let copied = unsafe {
                libc::process_vm_readv(self.pid, &raw const local, 1, &raw const remote, 1, 0)
            };
            if let Some(result) = Self::cross_memory_result(copied) {
                return result;
            }
        }
        ProcMemory::open(self.pid, Access::Read)?.transfer(addr, buf.len(), |file, range, at| {
            file.read_at(&mut buf[range], at)
        })
    }

    /// Copies to `addr` until the first unwritable page and returns the
    /// count, or fails with `EFAULT` when `addr` itself is unwritable.
    ///
    /// # Errors
    ///
    /// Returns `EFAULT` when `addr` is unwritable, or the kernel error from
    /// opening or querying the remote memory.
    pub fn write(&self, addr: usize, bytes: &[u8]) -> Result<usize, Errno> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if CROSS_MEMORY_ATTACH.load(Ordering::Relaxed) {
            let local = libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            };
            let remote = Self::iovec(addr, bytes.len());
            // SAFETY: `local` covers `bytes`; the kernel validates `remote`.
            let copied = unsafe {
                libc::process_vm_writev(self.pid, &raw const local, 1, &raw const remote, 1, 0)
            };
            if let Some(result) = Self::cross_memory_result(copied) {
                return result;
            }
        }
        ProcMemory::open(self.pid, Access::Write)?.transfer(addr, bytes.len(), |file, range, at| {
            file.write_at(&bytes[range], at)
        })
    }

    fn iovec(addr: usize, len: usize) -> libc::iovec {
        libc::iovec {
            iov_base: std::ptr::without_provenance_mut(addr),
            iov_len: len,
        }
    }

    /// Returns `None` when the kernel lacks cross-memory attach.
    fn cross_memory_result(copied: isize) -> Option<Result<usize, Errno>> {
        if let Ok(copied) = usize::try_from(copied) {
            return Some(Ok(copied));
        }
        let errno = Errno::last_os(Errno::EIO);
        if errno == Errno::ENOSYS {
            CROSS_MEMORY_ATTACH.store(false, Ordering::Relaxed);
            return None;
        }
        Some(Err(errno))
    }
}

#[derive(Clone, Copy)]
enum Access {
    Read,
    Write,
}

/// `/proc/<pid>/mem` with each transfer clamped to mappings that allow the
/// access.
///
/// The file accesses memory with `FOLL_FORCE`, which would also reach pages
/// the task cannot access itself; `PROCMAP_QUERY` bounds every transfer so
/// protections hold as they do for `process_vm_readv`.
struct ProcMemory {
    memory: File,
    maps: File,
    access: Access,
}

impl ProcMemory {
    fn open(pid: libc::pid_t, access: Access) -> Result<Self, Errno> {
        let errno = |error: io::Error| Errno::from_io(&error, Errno::EIO);
        let memory = OpenOptions::new()
            .read(matches!(access, Access::Read))
            .write(matches!(access, Access::Write))
            .open(format!("/proc/{pid}/mem"))
            .map_err(errno)?;
        let maps = File::open(format!("/proc/{pid}/maps")).map_err(errno)?;
        Ok(Self {
            memory,
            maps,
            access,
        })
    }

    /// Returns the end of the mapping that covers `addr` and allows the
    /// access.
    fn accessible_end(&self, addr: u64) -> Result<Option<u64>, Errno> {
        let flag = match self.access {
            Access::Read => procmap_query_flags::PROCMAP_QUERY_VMA_READABLE,
            Access::Write => procmap_query_flags::PROCMAP_QUERY_VMA_WRITABLE,
        };
        // SAFETY: `procmap_query` is plain integers; all-zero is valid.
        let mut query = unsafe { mem::zeroed::<procmap_query>() };
        query.size = mem::size_of::<procmap_query>() as u64;
        query.query_flags = flag as u64;
        query.query_addr = addr;
        // SAFETY: `query` is a valid, sized request for this ioctl.
        match unsafe { query_vma(self.maps.as_raw_fd(), &raw mut query) } {
            Ok(_) => Ok(Some(query.vma_end)),
            Err(nix::errno::Errno::ENOENT) => Ok(None),
            // Without the query, page protections cannot be honoured.
            Err(nix::errno::Errno::ENOTTY) => Err(Errno::ENOSYS),
            Err(errno) => Err(Errno::from_nix(errno)),
        }
    }

    fn transfer(
        &self,
        addr: usize,
        len: usize,
        mut io: impl FnMut(&File, Range<usize>, u64) -> io::Result<usize>,
    ) -> Result<usize, Errno> {
        let mut done = 0;
        while done < len {
            let start = addr
                .checked_add(done)
                .and_then(|start| u64::try_from(start).ok())
                .ok_or(Errno::EFAULT)?;
            let Some(end) = self.accessible_end(start)? else {
                break;
            };
            let span = usize::try_from(end - start)
                .unwrap_or(usize::MAX)
                .min(len - done);
            let moved = match io(&self.memory, done..done + span, start) {
                Ok(moved) => moved,
                // A transfer that starts in an unmapped page fails with EIO.
                Err(error) if error.raw_os_error() == Some(libc::EIO) => 0,
                Err(error) => return Err(Errno::from_io(&error, Errno::EIO)),
            };
            done += moved;
            if moved < span {
                break;
            }
        }
        if done == 0 {
            return Err(Errno::EFAULT);
        }
        Ok(done)
    }
}
