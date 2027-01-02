// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Follow, Mutation, MutationSpec, PathSpec, Route, Sysno};

pub(super) static MUTATIONS: &[(Sysno, &MutationSpec)] = mutations! {
    rename(old_path, new_path) => Reparent, MACHINE | LANDLOCK [
        (None, old_path, Never), (None, new_path, Never),
    ];
    link(old_path, new_path) => Reparent, MACHINE | LANDLOCK [
        (None, old_path, Never), (None, new_path, Never),
    ];
    symlink(target, link_path) => Metadata, MACHINE | LANDLOCK [(None, link_path, Never)];
    unlink(pathname) => Removal, MACHINE | LANDLOCK [(None, pathname, Never)];
    rmdir(pathname) => Removal, MACHINE | LANDLOCK [(None, pathname, Never)];
    mkdir(pathname, mode) => Mkdir, MACHINE | LANDLOCK [(None, pathname, Never)];
    mknod(pathname, mode, dev) => Metadata, MACHINE | LANDLOCK [(None, pathname, Never)];
    creat(pathname, mode) => Metadata, LANDLOCK [(None, pathname, Always)];
    chmod(pathname, mode) => Metadata, MACHINE | BROKER [(None, pathname, Always)];
    chown(pathname, owner, group) => Metadata, MACHINE | BROKER [(None, pathname, Always)];
    lchown(pathname, owner, group) => Metadata, MACHINE | BROKER [(None, pathname, Never)];
    utime(filename, times) => Metadata, MACHINE [(None, filename, Always)];
    utimes(filename, times) => Metadata, MACHINE [(None, filename, Always)];
    futimesat(dirfd, pathname, times) => Metadata, MACHINE [(Some(dirfd), pathname, Always)];
};
