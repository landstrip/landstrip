// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Path lookup and resolution helpers shared by the Linux shields.

mod walk;

use super::errno::ErrnoExt;
use bitflags::bitflags;
use landstrip_sandbox::paths::PathExt;
use linux_raw_sys::general::{
    RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS,
    RESOLVE_NO_XDEV, open_how,
};
use nix::fcntl::{OFlag, readlinkat};
use std::borrow::Cow;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use syscalls::{Errno, Sysno};
pub use walk::MissingTarget;
pub use walk::{LinkTarget, WalkBase, WalkResult};

/// Whether a path lookup follows a trailing symlink.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SymlinkMode {
    /// Follow the symlink.
    Follow,
    /// Resolve the symlink itself.
    NoFollow,
}

impl SymlinkMode {
    /// Selects [`SymlinkMode::Follow`] when `follow` is true.
    #[must_use]
    pub const fn from_follow(follow: bool) -> Self {
        if follow { Self::Follow } else { Self::NoFollow }
    }

    /// Returns whether the lookup follows a trailing symlink.
    #[must_use]
    pub const fn follows(self) -> bool {
        matches!(self, Self::Follow)
    }
}

bitflags! {
    /// `openat2(2)` resolution flags accepted by the kernel-backed lookup.
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    pub struct ResolveFlags: u64 {
        /// Refuse crossing mount points.
        const NO_XDEV = RESOLVE_NO_XDEV as u64;
        /// Refuse magic links such as `/proc/self/fd`.
        const NO_MAGICLINKS = RESOLVE_NO_MAGICLINKS as u64;
        /// Refuse symbolic links.
        const NO_SYMLINKS = RESOLVE_NO_SYMLINKS as u64;
        /// Keep resolution beneath the starting directory descriptor.
        const BENEATH = RESOLVE_BENEATH as u64;
        /// Treat the starting directory descriptor as `/`.
        const IN_ROOT = RESOLVE_IN_ROOT as u64;
        /// Use only entries currently in the dentry cache.
        const CACHED = RESOLVE_CACHED as u64;
    }
}

impl ResolveFlags {
    /// Returns whether symlinks are forbidden.
    #[must_use]
    pub const fn has_no_symlinks(self) -> bool {
        self.contains(Self::NO_SYMLINKS)
    }

    /// Returns whether resolution is confined below the directory descriptor.
    #[must_use]
    pub const fn is_beneath(self) -> bool {
        self.contains(Self::BENEATH)
    }

    /// Returns whether resolution is confined to a lookup root.
    #[must_use]
    pub const fn is_scoped(self) -> bool {
        self.intersects(Self::BENEATH.union(Self::IN_ROOT))
    }

    /// Returns whether the flags are known and mutually compatible.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        Self::from_bits(self.bits()).is_some() && !self.contains(Self::BENEATH.union(Self::IN_ROOT))
    }

    /// Validates the flags and `path` for a kernel-backed lookup.
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` for invalid flags, `ENOENT` for an empty path, or
    /// `EXDEV` for an absolute path under `BENEATH`.
    pub fn validate_path(self, path: &Path) -> Result<(), Errno> {
        if !self.is_valid() {
            return Err(Errno::EINVAL);
        }
        self.validate_name(path)
    }

    /// Validates the flags and `path` for a component-wise walk.
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` for invalid flags, `ENOENT` for an empty path,
    /// `EXDEV` for an absolute path under `BENEATH`, `EOPNOTSUPP` for
    /// `NO_XDEV`, or `EAGAIN` for `CACHED`.
    pub fn validate_walk(self, path: &Path) -> Result<(), Errno> {
        if !self.is_valid() {
            return Err(Errno::EINVAL);
        }
        if self.contains(Self::NO_XDEV) {
            return Err(Errno::EOPNOTSUPP);
        }
        if self.contains(Self::CACHED) {
            return Err(Errno::EAGAIN);
        }
        self.validate_name(path)
    }

    fn validate_name(self, path: &Path) -> Result<(), Errno> {
        if path.as_os_str().is_empty() {
            return Err(Errno::ENOENT);
        }
        if self.is_beneath() && path.is_absolute() {
            return Err(Errno::EXDEV);
        }
        Ok(())
    }

    /// Labels the portion of a path beyond a known ancestor without probing
    /// it. A scoped lookup may not grow a label outside its lookup root.
    #[must_use]
    pub fn label_suffix<'a>(
        self,
        floor: &Path,
        base: PathBuf,
        suffix: impl IntoIterator<Item = &'a [u8]>,
    ) -> Option<PathBuf> {
        if !self.is_scoped() {
            return Some(append_suffix(base, suffix));
        }
        let mut relative = base
            .strip_prefix(floor)
            .unwrap_or(Path::new(""))
            .to_path_buf();
        for part in suffix {
            match part {
                b"" | b"." => {}
                b".." => {
                    if !relative.pop() && self.is_beneath() {
                        return None;
                    }
                }
                name => relative.push(OsStr::from_bytes(name)),
            }
        }
        Some(floor.join(relative).clean_lexically())
    }

    /// Resolves `path` relative to `base` lexically for diagnostic labels.
    #[must_use]
    pub fn lexical_path(self, base: &Path, path: &Path) -> Option<PathBuf> {
        if self.is_scoped() {
            let suffix = components(path.as_os_str().as_bytes());
            return self.label_suffix(base, base.to_path_buf(), suffix);
        }
        Some(base.join(path).clean_lexically())
    }
}

/// A lookup shared by the kernel-backed and pinned-root resolution strategies.
#[derive(Clone, Copy)]
pub struct Lookup<'a> {
    path: &'a Path,
    flags: ResolveFlags,
}

impl<'a> Lookup<'a> {
    /// Creates a kernel-backed lookup from `path` and validated `flags`.
    ///
    /// # Errors
    ///
    /// Returns the error from [`ResolveFlags::validate_path`].
    pub fn new(path: &'a Path, flags: ResolveFlags) -> Result<Self, Errno> {
        flags.validate_path(path)?;
        Ok(Self { path, flags })
    }

    /// Creates a component-wise lookup from `path` and validated `flags`.
    ///
    /// # Errors
    ///
    /// Returns the error from [`ResolveFlags::validate_walk`].
    pub fn for_walk(path: &'a Path, flags: ResolveFlags) -> Result<Self, Errno> {
        flags.validate_walk(path)?;
        Ok(Self { path, flags })
    }

    /// Returns whether the path has a trailing slash.
    #[must_use]
    pub fn trailing_slash(self) -> bool {
        self.path.as_os_str().as_bytes().ends_with(b"/")
    }

    /// Pins the looked-up path relative to `dirfd` for inspection.
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` when the path contains a NUL byte, or the kernel error
    /// from `openat2`.
    pub fn pin(self, dirfd: RawFd, follow: SymlinkMode, directory: bool) -> Result<OwnedFd, Errno> {
        let name = CString::new(self.path.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
        let mut flags = OFlag::empty();
        if !follow.follows() {
            flags |= OFlag::O_NOFOLLOW;
        }
        if directory {
            flags |= OFlag::O_DIRECTORY;
        }
        // Policy lookup must work even when the eventual guest open needs the cache.
        probe(dirfd, &name, flags, self.flags - ResolveFlags::CACHED)
    }

    /// Follows the last link of a creation path. The pin callback isolates
    /// descriptors opened during the lookup from the guest descriptor table.
    ///
    /// # Errors
    ///
    /// Returns the error from the link callback or from walking too many
    /// links.
    pub fn creation_target(
        self,
        pin_link: impl Fn(&Path) -> Result<Option<OsString>, Errno>,
    ) -> Result<Cow<'a, Path>, Errno> {
        let mut walk = LinkWalk::new(self.flags);
        let mut target = Cow::Borrowed(self.path);
        while let Some(link) = pin_link(&target)? {
            let link = PathBuf::from(link);
            walk.step()?;
            if walk.target_is_absolute(&link)? {
                target = Cow::Owned(link);
            } else {
                let raw = target.as_os_str().as_bytes();
                let parent = raw.iter().rposition(|&byte| byte == b'/');
                let parent = parent.map_or(b"".as_slice(), |index| &raw[..=index]);
                target = Cow::Owned(Path::new(OsStr::from_bytes(parent)).join(link));
            }
        }
        Ok(target)
    }
}
// This also serves the container's diagnostic labels for missing, unwalked
// suffixes, which historically do not clamp against a dirfd.
/// Appends path suffixes to `base` and lexically cleans the result.
#[must_use]
pub fn append_suffix<'a>(mut base: PathBuf, suffix: impl IntoIterator<Item = &'a [u8]>) -> PathBuf {
    base.extend(suffix.into_iter().map(OsStr::from_bytes));
    base.clean_lexically()
}

/// State for lookups that cannot finish in a single openat2.
/// Each shield supplies descriptors and interprets its own root and procfs.
pub struct LinkWalk {
    resolve: ResolveFlags,
    followed: u8,
}

impl LinkWalk {
    /// Creates link-walk state enforcing `resolve`.
    #[must_use]
    pub const fn new(resolve: ResolveFlags) -> Self {
        Self {
            resolve,
            followed: 0,
        }
    }

    /// Counts one followed link.
    ///
    /// # Errors
    ///
    /// Returns `ELOOP` when symlinks are forbidden or the link limit is
    /// exceeded.
    pub fn step(&mut self) -> Result<(), Errno> {
        if self.resolve.has_no_symlinks() || self.followed == 40 {
            return Err(Errno::ELOOP);
        }
        self.followed += 1;
        Ok(())
    }

    /// Absolute targets restart at the traversal root, except under BENEATH.
    ///
    /// # Errors
    ///
    /// Returns `EXDEV` for an absolute target under `BENEATH`.
    pub fn target_is_absolute(&self, target: &Path) -> Result<bool, Errno> {
        let absolute = target.is_absolute();
        if absolute && self.resolve.is_beneath() {
            return Err(Errno::EXDEV);
        }
        Ok(absolute)
    }

    /// Reads a link pinned by an `O_PATH | O_NOFOLLOW` descriptor.
    ///
    /// # Errors
    ///
    /// Returns the kernel error from `readlinkat`.
    pub fn read(fd: BorrowedFd<'_>) -> Result<OsString, Errno> {
        readlinkat(fd, "").map_err(Errno::from_nix)
    }
}

/// Iterates over the non-empty components of a path in both directions.
#[must_use]
pub fn components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty())
}

/// Opens a path relative to `dir` with the exact `open_how` request.
///
/// # Errors
///
/// Returns `EMFILE` when the returned descriptor cannot be converted, or the
/// kernel error from `openat2`.
pub fn openat2(dir: RawFd, path: &CStr, how: &open_how) -> Result<OwnedFd, Errno> {
    // SAFETY: path is NUL-terminated and how points to the exact kernel layout.
    let fd = unsafe {
        syscalls::syscall!(
            Sysno::openat2,
            dir,
            path.as_ptr(),
            std::ptr::from_ref(how),
            size_of::<open_how>()
        )
    }?;
    // SAFETY: openat2 returned a new descriptor owned by this caller.
    Ok(unsafe { OwnedFd::from_raw_fd(RawFd::try_from(fd).map_err(|_| Errno::EMFILE)?) })
}

/// Pins a path for inspection without opening it for I/O.
///
/// # Errors
///
/// Returns the kernel error from `openat2`.
pub fn probe(
    dir: RawFd,
    path: &CStr,
    flags: OFlag,
    resolve: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    openat2(
        dir,
        path,
        &open_how {
            flags: u64::from(
                (OFlag::O_PATH | OFlag::O_CLOEXEC | flags)
                    .bits()
                    .cast_unsigned(),
            ),
            mode: 0,
            resolve: resolve.bits(),
        },
    )
}
