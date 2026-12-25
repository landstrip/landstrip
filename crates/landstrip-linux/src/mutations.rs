// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Syscall mutation metadata shared by the filesystem brokers.

use self::Follow::{Always, Flag, Never, Unless};
use super::mediation::Mutation;
use super::path_resolution::SymlinkMode;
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
    const fn new(dirfd: Option<usize>, path: usize, follow: Follow) -> Self {
        Self {
            dirfd,
            path,
            follow,
        }
    }

    /// Returns whether a single following path specification pins a directory.
    #[must_use]
    pub fn pins(specs: &[Self], arguments: &[u64; 6]) -> bool {
        let follows = specs
            .first()
            .is_some_and(|spec| spec.follow.mode(arguments).follows());
        follows && matches!(specs.len(), 1)
    }
}

#[derive(Clone, Copy)]
enum Route {
    SharedLandlock,
    SharedBroker,
    ContainerBroker,
    #[cfg(target_arch = "x86_64")]
    ContainerLandlock,
    #[cfg(target_arch = "x86_64")]
    Machine,
}

/// Metadata for one mutating syscall understood by the Linux brokers.
pub struct MutationSpec {
    /// Syscall represented by this specification.
    pub syscall: Sysno,
    /// Mutation kind presented to the policy.
    pub mutation: Mutation,
    /// Path arguments named by the syscall.
    pub paths: &'static [PathSpec],
    route: Route,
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
            .filter(|spec| match spec.route {
                Route::SharedLandlock | Route::SharedBroker => true,
                #[cfg(target_arch = "x86_64")]
                Route::Machine => true,
                _ => false,
            })
    }

    /// Returns whether a container broker must notify a monitor for this
    /// specification.
    #[must_use]
    pub fn notifies_container(&self, needs_filesystem: bool) -> bool {
        match self.route {
            Route::SharedBroker | Route::ContainerBroker => true,
            Route::SharedLandlock => needs_filesystem,
            #[cfg(target_arch = "x86_64")]
            Route::ContainerLandlock => needs_filesystem,
            #[cfg(target_arch = "x86_64")]
            Route::Machine => false,
        }
    }

    /// Iterates over syscall numbers a container broker must notify for.
    pub fn notified(needs_filesystem: bool) -> impl Iterator<Item = i64> {
        MUTATIONS
            .iter()
            .filter(move |(_, spec)| spec.notifies_container(needs_filesystem))
            .map(|(syscall, _)| i64::from(syscall.id()))
    }
}

macro_rules! mutation {
    ($syscall:ident($($arg:ident),*) => $kind:ident, $route:ident
        [$(($dirfd:expr, $path:ident, $follow:expr)),* $(,)?]) => {
        (Sysno::$syscall, &const {
            #[allow(unused_variables)]
            let [$($arg,)* ..] = [0, 1, 2, 3, 4, 5];
            MutationSpec {
                syscall: Sysno::$syscall,
                mutation: Mutation::$kind,
                paths: &[$(PathSpec::new($dirfd, $path, $follow)),*],
                route: Route::$route,
            }
        })
    };
}

static MUTATIONS: &[(Sysno, &MutationSpec)] = &[
    mutation! { renameat2(old_dirfd, old_path, new_dirfd, new_path, flags)
        => Reparent, SharedLandlock [
        (Some(old_dirfd), old_path, Never), (Some(new_dirfd), new_path, Never),
    ] },
    mutation! { renameat(old_dirfd, old_path, new_dirfd, new_path) => Reparent, SharedLandlock [
        (Some(old_dirfd), old_path, Never), (Some(new_dirfd), new_path, Never),
    ] },
    mutation! { linkat(old_dirfd, old_path, new_dirfd, new_path, flags)
        => Reparent, SharedLandlock [
        (Some(old_dirfd), old_path, Flag(flags)), (Some(new_dirfd), new_path, Never),
    ] },
    mutation! { symlinkat(target, new_dirfd, link_path) => Metadata, SharedLandlock [
        (Some(new_dirfd), link_path, Never),
    ] },
    mutation! { unlinkat(dirfd, pathname, flags) => Removal, SharedLandlock [
        (Some(dirfd), pathname, Never),
    ] },
    mutation! { mkdirat(dirfd, pathname, mode) => Mkdir, SharedLandlock [
        (Some(dirfd), pathname, Never),
    ] },
    mutation! { mknodat(dirfd, pathname, mode, dev) => Metadata, SharedLandlock [
        (Some(dirfd), pathname, Never),
    ] },
    mutation! { truncate(pathname, length) => Metadata, SharedLandlock [(None, pathname, Always)] },
    mutation! { fchmod(fd, mode) => Metadata, SharedBroker [] },
    mutation! { fchown(fd, owner, group) => Metadata, SharedBroker [] },
    mutation! { fchmodat(dirfd, pathname, mode) => Metadata, SharedBroker [
        (Some(dirfd), pathname, Always),
    ] },
    mutation! { fchmodat2(dirfd, pathname, mode, flags) => Metadata, SharedBroker [
        (Some(dirfd), pathname, Unless(flags)),
    ] },
    mutation! { fchownat(dirfd, pathname, owner, group, flags) => Metadata, SharedBroker [
        (Some(dirfd), pathname, Unless(flags)),
    ] },
    mutation! { utimensat(dirfd, pathname, times, flags) => Metadata, SharedBroker [
        (Some(dirfd), pathname, Unless(flags)),
    ] },
    mutation! { fsetxattr(fd, name, value, size, flags) => Metadata, ContainerBroker [] },
    mutation! { fremovexattr(fd, name) => Metadata, ContainerBroker [] },
    mutation! { setxattr(pathname, name, value, size, flags) => Metadata, ContainerBroker [
        (None, pathname, Always),
    ] },
    mutation! { lsetxattr(pathname, name, value, size, flags) => Metadata, ContainerBroker [
        (None, pathname, Never),
    ] },
    mutation! { removexattr(pathname, name) => Metadata, ContainerBroker [
        (None, pathname, Always),
    ] },
    mutation! { lremovexattr(pathname, name) => Metadata, ContainerBroker [
        (None, pathname, Never),
    ] },
    #[cfg(target_arch = "x86_64")]
    mutation! { rename(old_path, new_path) => Reparent, SharedLandlock [
        (None, old_path, Never), (None, new_path, Never),
    ] },
    #[cfg(target_arch = "x86_64")]
    mutation! { link(old_path, new_path) => Reparent, SharedLandlock [
        (None, old_path, Never), (None, new_path, Never),
    ] },
    #[cfg(target_arch = "x86_64")]
    mutation! { symlink(target, link_path) => Metadata, SharedLandlock [(None, link_path, Never)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { unlink(pathname) => Removal, SharedLandlock [(None, pathname, Never)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { rmdir(pathname) => Removal, SharedLandlock [(None, pathname, Never)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { mkdir(pathname, mode) => Mkdir, SharedLandlock [(None, pathname, Never)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { mknod(pathname, mode, dev) => Metadata, SharedLandlock [(None, pathname, Never)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { creat(pathname, mode) => Metadata, ContainerLandlock [(None, pathname, Always)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { chmod(pathname, mode) => Metadata, SharedBroker [(None, pathname, Always)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { chown(pathname, owner, group) => Metadata, SharedBroker [
        (None, pathname, Always),
    ] },
    #[cfg(target_arch = "x86_64")]
    mutation! { lchown(pathname, owner, group) => Metadata, SharedBroker [
        (None, pathname, Never),
    ] },
    #[cfg(target_arch = "x86_64")]
    mutation! { utime(filename, times) => Metadata, Machine [(None, filename, Always)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { utimes(filename, times) => Metadata, Machine [(None, filename, Always)] },
    #[cfg(target_arch = "x86_64")]
    mutation! { futimesat(dirfd, pathname, times) => Metadata, Machine [
        (Some(dirfd), pathname, Always),
    ] },
];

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
