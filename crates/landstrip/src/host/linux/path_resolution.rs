// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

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
pub(crate) use walk::MissingTarget;
pub(super) use walk::{LinkTarget, WalkBase, WalkResult};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SymlinkMode {
    Follow,
    NoFollow,
}

impl SymlinkMode {
    pub(crate) const fn from_follow(follow: bool) -> Self {
        if follow { Self::Follow } else { Self::NoFollow }
    }

    pub(crate) const fn follows(self) -> bool {
        matches!(self, Self::Follow)
    }
}

bitflags! {
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct ResolveFlags: u64 {
        const NO_XDEV = RESOLVE_NO_XDEV as u64;
        const NO_MAGICLINKS = RESOLVE_NO_MAGICLINKS as u64;
        const NO_SYMLINKS = RESOLVE_NO_SYMLINKS as u64;
        const BENEATH = RESOLVE_BENEATH as u64;
        const IN_ROOT = RESOLVE_IN_ROOT as u64;
        const CACHED = RESOLVE_CACHED as u64;
    }
}

impl ResolveFlags {
    pub(crate) const fn has_no_symlinks(self) -> bool {
        self.contains(Self::NO_SYMLINKS)
    }

    pub(super) const fn is_beneath(self) -> bool {
        self.contains(Self::BENEATH)
    }

    pub(super) const fn is_scoped(self) -> bool {
        self.intersects(Self::BENEATH.union(Self::IN_ROOT))
    }

    pub(crate) const fn is_valid(self) -> bool {
        Self::from_bits(self.bits()).is_some() && !self.contains(Self::BENEATH.union(Self::IN_ROOT))
    }

    pub(super) fn validate_path(self, path: &Path) -> Result<(), Errno> {
        if !self.is_valid() {
            return Err(Errno::EINVAL);
        }
        self.validate_name(path)
    }

    pub(super) fn validate_walk(self, path: &Path) -> Result<(), Errno> {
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

    /// Label the portion of a path beyond a known ancestor without probing it.
    /// A scoped lookup may not grow a label outside its lookup root.
    pub(super) fn label_suffix<'a>(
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

    pub(super) fn lexical_path(self, base: &Path, path: &Path) -> Option<PathBuf> {
        if self.is_scoped() {
            let suffix = components(path.as_os_str().as_bytes());
            return self.label_suffix(base, base.to_path_buf(), suffix);
        }
        Some(base.join(path).clean_lexically())
    }
}

/// A lookup shared by the kernel-backed and pinned-root resolution strategies.
#[derive(Clone, Copy)]
pub(super) struct Lookup<'a> {
    path: &'a Path,
    flags: ResolveFlags,
}

impl<'a> Lookup<'a> {
    pub(super) fn new(path: &'a Path, flags: ResolveFlags) -> Result<Self, Errno> {
        flags.validate_path(path)?;
        Ok(Self { path, flags })
    }

    pub(super) fn for_walk(path: &'a Path, flags: ResolveFlags) -> Result<Self, Errno> {
        flags.validate_walk(path)?;
        Ok(Self { path, flags })
    }

    pub(super) fn trailing_slash(self) -> bool {
        self.path.as_os_str().as_bytes().ends_with(b"/")
    }

    pub(super) fn pin(
        self,
        dirfd: RawFd,
        follow: SymlinkMode,
        directory: bool,
    ) -> Result<OwnedFd, Errno> {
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

    /// Follow the last link of a creation path. The pin callback isolates
    /// descriptors opened during the lookup from the guest descriptor table.
    pub(super) fn creation_target(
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
pub(super) fn append_suffix<'a>(
    mut base: PathBuf,
    suffix: impl IntoIterator<Item = &'a [u8]>,
) -> PathBuf {
    base.extend(suffix.into_iter().map(OsStr::from_bytes));
    base.clean_lexically()
}

/// State for lookups that cannot finish in a single openat2.
/// Each shield supplies descriptors and interprets its own root and procfs.
pub(super) struct LinkWalk {
    resolve: ResolveFlags,
    followed: u8,
}

impl LinkWalk {
    pub(super) const fn new(resolve: ResolveFlags) -> Self {
        Self {
            resolve,
            followed: 0,
        }
    }

    pub(super) fn step(&mut self) -> Result<(), Errno> {
        if self.resolve.has_no_symlinks() || self.followed == 40 {
            return Err(Errno::ELOOP);
        }
        self.followed += 1;
        Ok(())
    }

    /// Absolute targets restart at the traversal root, except under BENEATH.
    pub(super) fn target_is_absolute(&self, target: &Path) -> Result<bool, Errno> {
        let absolute = target.is_absolute();
        if absolute && self.resolve.is_beneath() {
            return Err(Errno::EXDEV);
        }
        Ok(absolute)
    }

    /// Reads a link pinned by an `O_PATH | O_NOFOLLOW` descriptor.
    pub(super) fn read(fd: BorrowedFd<'_>) -> Result<OsString, Errno> {
        readlinkat(fd, "").map_err(Errno::from_nix)
    }
}

pub(super) fn components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty())
}

pub(crate) fn openat2(dir: RawFd, path: &CStr, how: &open_how) -> Result<OwnedFd, Errno> {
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

/// Pin a path for inspection without opening it for I/O.
pub(super) fn probe(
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
