// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Syscall mutation metadata shared by the filesystem brokers.

use super::arch::MUTATIONS;
use super::mediation::Mutation;
use super::path_resolution::SymlinkMode;
use bitflags::bitflags;
use syscalls::{Sysno, SysnoMap, SysnoSet};

/// How a mutation resolves the entry a path argument names.
#[derive(Clone, Copy)]
pub enum Follow {
    /// The entry itself, never a link it may be.
    Never,
    /// Through a link, as `utimes` and its relatives do.
    Always,
    /// Through a link unless the flags argument at `index` asks otherwise.
    Unless(usize),
    /// Through a link when the flags argument at `index` asks for it.
    Flag(usize),
}

impl Follow {
    /// Returns the symlink resolution mode selected by `arguments`.
    #[must_use]
    pub fn mode(self, arguments: &[u64; 6]) -> SymlinkMode {
        let set = |index: usize, flag: i32| arguments[index] & u64::from(flag.cast_unsigned()) != 0;
        match self {
            Self::Never => SymlinkMode::NoFollow,
            Self::Always => SymlinkMode::Follow,
            Self::Unless(index) => SymlinkMode::from_follow(!set(index, libc::AT_SYMLINK_NOFOLLOW)),
            Self::Flag(index) => SymlinkMode::from_follow(set(index, libc::AT_SYMLINK_FOLLOW)),
        }
    }
}

/// One path argument of a mutation.
pub struct PathSpec {
    /// The argument that holds the directory descriptor the path is relative
    /// to, absent when the syscall takes an absolute or working directory
    /// relative path.
    pub dirfd: Option<usize>,
    /// The argument that holds the path.
    pub path: usize,
    /// How the mutation resolves the path's final component.
    pub follow: Follow,
}

impl PathSpec {
    /// Returns whether a single following path specification pins a directory.
    #[must_use]
    pub fn pins(specs: &[Self], arguments: &[u64; 6]) -> bool {
        let follows = specs
            .first()
            .is_some_and(|spec| spec.follow.mode(arguments).follows());
        follows && matches!(specs.len(), 1)
    }
}

bitflags! {
    pub(super) struct Route: u8 {
        const MACHINE = 1;
        const BROKER = 2;
        const LANDLOCK = 4;
    }
}

/// Metadata for one mutating syscall understood by the Linux brokers.
pub struct MutationSpec {
    /// Syscall represented by this specification.
    pub syscall: Sysno,
    /// Mutation kind presented to the policy.
    pub mutation: Mutation,
    /// Path arguments named by the syscall.
    pub paths: &'static [PathSpec],
    pub(super) route: Route,
}

impl MutationSpec {
    /// Returns the container specification for syscall number `syscall`.
    #[must_use]
    pub fn for_container(syscall: i64) -> Option<&'static Self> {
        let syscall = Sysno::new(usize::try_from(syscall).ok()?)?;
        MUTATION_INDEX
            .get(syscall)
            .copied()
            .filter(|spec| spec.notifies_container(true))
    }

    /// Returns the machine specification for `syscall`.
    #[must_use]
    pub fn for_machine(syscall: Sysno) -> Option<&'static Self> {
        MUTATION_INDEX
            .get(syscall)
            .copied()
            .filter(|spec| spec.route.contains(Route::MACHINE))
    }

    /// Returns whether a container broker must notify a monitor for this
    /// specification.
    #[must_use]
    pub fn notifies_container(&self, needs_filesystem: bool) -> bool {
        self.route.contains(Route::BROKER)
            || (needs_filesystem && self.route.contains(Route::LANDLOCK))
    }

    /// Iterates over syscall numbers a container broker must notify for.
    pub fn notified(needs_filesystem: bool) -> impl Iterator<Item = i64> {
        MUTATIONS
            .iter()
            .filter(move |(_, spec)| spec.notifies_container(needs_filesystem))
            .map(|(syscall, _)| i64::from(syscall.id()))
    }
}

macro_rules! mutations {
    (@table $vis:vis static $table:ident; $(
        $syscall:ident($($arg:ident),*) => $kind:ident, $route:ident $(| $other:ident)?
        [$(($dirfd:expr, $path:ident, $follow:expr)),* $(,)?];
    )+) => {
        $vis static $table: &[(syscalls::Sysno, &crate::mutations::MutationSpec)] = {
            use crate::mediation::Mutation;
            use crate::mutations::Follow::{Always, Flag, Never, Unless};
            use crate::mutations::{MutationSpec, PathSpec, Route};
            use syscalls::Sysno;

            &[$(
                (Sysno::$syscall, &const {
                    #[allow(unused_variables)]
                    let [$($arg,)* ..] = [0, 1, 2, 3, 4, 5];
                    MutationSpec {
                        syscall: Sysno::$syscall,
                        mutation: Mutation::$kind,
                        paths: &[$(PathSpec { dirfd: $dirfd, path: $path, follow: $follow }),*],
                        route: Route::$route$(.union(Route::$other))?,
                    }
                }),
            )+]
        };
    };
    ($vis:vis static $table:ident; $($extra:tt)*) => {
        crate::mutations::mutations! {
            @table $vis static $table;
            renameat2(old_dirfd, old_path, new_dirfd, new_path, flags)
                => Reparent, MACHINE | LANDLOCK [
                (Some(old_dirfd), old_path, Never), (Some(new_dirfd), new_path, Never),
            ];
            renameat(old_dirfd, old_path, new_dirfd, new_path) => Reparent, MACHINE | LANDLOCK [
                (Some(old_dirfd), old_path, Never), (Some(new_dirfd), new_path, Never),
            ];
            linkat(old_dirfd, old_path, new_dirfd, new_path, flags)
                => Reparent, MACHINE | LANDLOCK [
                (Some(old_dirfd), old_path, Flag(flags)), (Some(new_dirfd), new_path, Never),
            ];
            symlinkat(target, new_dirfd, link_path) => Metadata, MACHINE | LANDLOCK [
                (Some(new_dirfd), link_path, Never),
            ];
            unlinkat(dirfd, pathname, flags) => Removal, MACHINE | LANDLOCK [
                (Some(dirfd), pathname, Never),
            ];
            mkdirat(dirfd, pathname, mode) => Mkdir, MACHINE | LANDLOCK [
                (Some(dirfd), pathname, Never),
            ];
            mknodat(dirfd, pathname, mode, dev) => Metadata, MACHINE | LANDLOCK [
                (Some(dirfd), pathname, Never),
            ];
            truncate(pathname, length) => Metadata, MACHINE | LANDLOCK [(None, pathname, Always)];
            fchmod(fd, mode) => Metadata, MACHINE | BROKER [];
            fchown(fd, owner, group) => Metadata, MACHINE | BROKER [];
            fchmodat(dirfd, pathname, mode) => Metadata, MACHINE | BROKER [
                (Some(dirfd), pathname, Always),
            ];
            fchmodat2(dirfd, pathname, mode, flags) => Metadata, MACHINE | BROKER [
                (Some(dirfd), pathname, Unless(flags)),
            ];
            fchownat(dirfd, pathname, owner, group, flags) => Metadata, MACHINE | BROKER [
                (Some(dirfd), pathname, Unless(flags)),
            ];
            utimensat(dirfd, pathname, times, flags) => Metadata, MACHINE | BROKER [
                (Some(dirfd), pathname, Unless(flags)),
            ];
            fsetxattr(fd, name, value, size, flags) => Metadata, BROKER [];
            fremovexattr(fd, name) => Metadata, BROKER [];
            setxattr(pathname, name, value, size, flags) => Metadata, BROKER [
                (None, pathname, Always),
            ];
            lsetxattr(pathname, name, value, size, flags) => Metadata, BROKER [
                (None, pathname, Never),
            ];
            removexattr(pathname, name) => Metadata, BROKER [(None, pathname, Always)];
            lremovexattr(pathname, name) => Metadata, BROKER [(None, pathname, Never)];
            $($extra)*
        }
    };
}

pub(super) use mutations;

static MUTATION_INDEX: SysnoMap<&MutationSpec> = {
    let mut seen = SysnoSet::empty();
    let mut entries = MUTATIONS;
    while let [(syscall, _), rest @ ..] = entries {
        assert!(!seen.contains(*syscall), "duplicate mutation syscall");
        seen = seen.union(&SysnoSet::new(&[*syscall]));
        entries = rest;
    }
    SysnoMap::from_slice(MUTATIONS)
};
