// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{
    ErrnoExt, LinkWalk, Lookup, ResolveFlags, SymlinkMode, append_suffix, components, probe,
};
use nix::fcntl::OFlag;
use nix::sys::stat::fstat;
use std::collections::VecDeque;
use std::ffi::{CString, NulError, OsString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use syscalls::Errno;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MissingTarget {
    Disallow,
    File,
    Directory,
}

pub(in super::super) enum LinkTarget {
    Path(OsString),
    Descriptor(OwnedFd),
}

pub(in super::super) struct Entry {
    pub(in super::super) dir: OwnedFd,
    pub(in super::super) name: CString,
    pub(in super::super) target: Option<OwnedFd>,
    pub(in super::super) from_magic_link: bool,
}

pub(in super::super) struct MissingSuffix {
    pub(in super::super) dir: OwnedFd,
    suffix: VecDeque<Vec<u8>>,
}

impl MissingSuffix {
    pub(in super::super) fn label(self, parent: PathBuf) -> PathBuf {
        append_suffix(parent, self.suffix.iter().map(Vec::as_slice))
    }
}

pub(in super::super) enum WalkResult {
    Entry(Entry),
    Missing(MissingSuffix),
}

struct DirStack {
    current: OwnedFd,
    ancestors: Vec<OwnedFd>,
    rooted: bool,
    scoped: bool,
}

impl DirStack {
    fn set_rooted(&mut self, mut dirs: Vec<OwnedFd>) -> Result<(), Errno> {
        self.current = dirs.pop().ok_or(Errno::EIO)?;
        self.ancestors = dirs;
        self.rooted = true;
        self.scoped = false;
        Ok(())
    }

    fn parent<E: From<Errno>>(
        &mut self,
        resolve: ResolveFlags,
        ancestry: &impl Fn(BorrowedFd<'_>) -> Result<Vec<OwnedFd>, E>,
    ) -> Result<(), E> {
        if let Some(parent) = self.ancestors.pop() {
            self.current = parent;
        } else if self.scoped {
            if resolve.is_beneath() {
                return Err(Errno::EXDEV.into());
            }
        } else if !self.rooted {
            self.set_rooted(ancestry(self.current.as_fd())?)?;
            if let Some(parent) = self.ancestors.pop() {
                self.current = parent;
            }
        }
        Ok(())
    }

    fn reset(&mut self, root: &OwnedFd) -> io::Result<()> {
        if self.rooted || self.scoped {
            if !self.ancestors.is_empty() {
                self.current = self.ancestors.remove(0);
                self.ancestors.clear();
            }
        } else {
            self.current = root.try_clone()?;
            self.rooted = true;
        }
        Ok(())
    }
}

fn prepend_link(pending: &mut VecDeque<Vec<u8>>, target: &[u8]) {
    let mut expanded: VecDeque<_> = components(target).map(<[u8]>::to_vec).collect();
    if target.ends_with(b"/") && pending.is_empty() {
        expanded.push_back(b".".to_vec());
    }
    expanded.append(pending);
    *pending = expanded;
}
pub(in super::super) struct WalkBase<'a> {
    pub(in super::super) root: &'a OwnedFd,
    /// A pinned dirfd, or None for a lookup starting at the filesystem root.
    pub(in super::super) dir: Option<OwnedFd>,
}

impl Lookup<'_> {
    /// Walk from a pinned root when the host cannot look up procfs as the target.
    pub(in super::super) fn walk<E: From<Errno> + From<io::Error> + From<NulError>>(
        self,
        base: WalkBase<'_>,
        follow: SymlinkMode,
        missing: MissingTarget,
        ancestry: impl Fn(BorrowedFd<'_>) -> Result<Vec<OwnedFd>, E>,
        read_link: impl Fn(BorrowedFd<'_>, &[u8], BorrowedFd<'_>) -> Result<LinkTarget, E>,
    ) -> Result<WalkResult, E> {
        let rooted = base.dir.is_none();
        let mut dirs = DirStack {
            current: match base.dir {
                Some(dir) => dir,
                None => base.root.try_clone()?,
            },
            ancestors: Vec::new(),
            rooted,
            scoped: self.flags.is_scoped(),
        };
        let mut pending = components(self.path.as_os_str().as_bytes())
            .map(<[u8]>::to_vec)
            .collect::<VecDeque<_>>();
        let require_directory = self.trailing_slash() && missing != MissingTarget::Directory;
        let mut links = LinkWalk::new(self.flags);
        loop {
            let component = pending.pop_front().unwrap_or_else(|| b".".to_vec());
            let name = if component == b".." {
                dirs.parent(self.flags, &ancestry)?;
                c".".to_owned()
            } else {
                CString::new(component.as_slice())?
            };
            let needs_directory = !pending.is_empty() || require_directory;
            if name.as_bytes() == b"." && !pending.is_empty() {
                continue;
            }
            let parent = dirs.current.as_fd();
            let object = match probe(
                parent.as_raw_fd(),
                &name,
                OFlag::O_NOFOLLOW,
                ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
            ) {
                Ok(fd) => Some(fd),
                Err(Errno::ENOENT) if missing != MissingTarget::Disallow => {
                    if needs_directory {
                        pending.push_front(component);
                        return Ok(WalkResult::Missing(MissingSuffix {
                            dir: dirs.current,
                            suffix: pending,
                        }));
                    }
                    None
                }
                Err(errno) => return Err(errno.into()),
            };
            if let Some(fd) = &object {
                let kind = fstat(fd).map_err(Errno::from_nix)?.st_mode & libc::S_IFMT;
                if kind == libc::S_IFLNK && (needs_directory || follow.follows()) {
                    links.step()?;
                    match read_link(parent, &component, fd.as_fd())? {
                        LinkTarget::Path(target) => {
                            if links.target_is_absolute(Path::new(&target))? {
                                dirs.reset(base.root)?;
                            }
                            prepend_link(&mut pending, target.as_bytes());
                        }
                        LinkTarget::Descriptor(target) => {
                            if needs_directory
                                && fstat(&target).map_err(Errno::from_nix)?.st_mode & libc::S_IFMT
                                    != libc::S_IFDIR
                            {
                                return Err(Errno::ENOTDIR.into());
                            }
                            if pending.is_empty() {
                                return Ok(WalkResult::Entry(Entry {
                                    dir: dirs.current,
                                    name,
                                    target: Some(target),
                                    from_magic_link: true,
                                }));
                            }
                            dirs.set_rooted(ancestry(target.as_fd())?)?;
                        }
                    }
                    continue;
                }
                if needs_directory && kind != libc::S_IFDIR {
                    return Err(Errno::ENOTDIR.into());
                }
            }
            if !pending.is_empty()
                && let Some(fd) = object
            {
                dirs.ancestors
                    .push(std::mem::replace(&mut dirs.current, fd));
                continue;
            }
            return Ok(WalkResult::Entry(Entry {
                dir: dirs.current,
                name,
                target: object,
                from_magic_link: false,
            }));
        }
    }
}
