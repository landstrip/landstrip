// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::platform::linux::namespace;
use anyhow::{Context, Result, ensure};
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, OFlag, OpenHow, ResolveFlag, openat2};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::stat::fstat;
use nix::unistd::{chdir, pivot_root};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Component, Path};

const STAGING_ROOT: &str = "/tmp";
const SAFE_MOUNT: MsFlags = MsFlags::MS_NOSUID.union(MsFlags::MS_NODEV);

/// Bind these directories read-only, without bringing along nested host mounts.
/// Call only in the single-threaded namespace init after isolating mount
/// propagation. Failure aborts launch; the namespace owns all attached mounts.
pub(super) fn enter(readonly: &[(&Path, &Path)]) -> Result<()> {
    let mut mounts = BTreeMap::new();
    let sources: BTreeSet<_> = readonly.iter().map(|&(source, _)| source).collect();
    for &(source, target) in readonly {
        ensure!(
            source.is_absolute()
                && source != Path::new("/")
                && !source.components().any(|c| c == Component::ParentDir),
            "invalid mount source {}",
            source.display()
        );
        ensure!(
            !source.ancestors().skip(1).any(|p| sources.contains(p)),
            "overlapping mount source {}",
            source.display()
        );
        let relative = target
            .strip_prefix("/")
            .context("mount target must be absolute")?;
        ensure!(
            !relative.as_os_str().is_empty()
                && relative
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)))
                && !relative.starts_with("proc")
                && !relative.starts_with("tmp"),
            "invalid mount target {}",
            target.display()
        );
        ensure!(
            mounts.insert(relative, source).is_none(),
            "duplicate mount target {}",
            target.display()
        );
    }
    let mut trees = Vec::with_capacity(mounts.len());
    let mut identities = HashSet::with_capacity(mounts.len());
    for (&target, source) in &mounts {
        ensure!(
            !target
                .ancestors()
                .skip(1)
                .any(|parent| mounts.contains_key(parent)),
            "overlapping mount target /{}",
            target.display()
        );
        let source_fd = openat2(
            AT_FDCWD,
            *source,
            OpenHow::new()
                .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .with_context(|| format!("open mount source {}", source.display()))?;
        let stat =
            fstat(&source_fd).with_context(|| format!("stat mount source {}", source.display()))?;
        ensure!(
            identities.insert((stat.st_dev, stat.st_ino)),
            "aliased mount source {}",
            source.display()
        );
        let tree = clone_readonly(source_fd.as_fd())
            .with_context(|| format!("prepare read-only mount {}", source.display()))?;
        trees.push((target, tree));
    }

    mount_tmpfs(Path::new(STAGING_ROOT), "mode=0755").context("mount staging root")?;
    chdir(STAGING_ROOT).context("enter staging root")?;
    fs::create_dir("proc").context("create proc mount point")?;
    // A rootless procfs mount requires an existing visible procfs. Mount it
    // before detaching the inherited root.
    namespace::mount_procfs("proc", MsFlags::MS_RDONLY)?;
    fs::create_dir("tmp").context("create temporary mount point")?;
    mount_tmpfs(Path::new("tmp"), "mode=1777").context("mount private /tmp")?;

    for (target, tree) in trees {
        (|| -> Result<()> {
            fs::create_dir_all(target)?;
            attach(tree.as_fd(), target)?;
            Ok(())
        })()
        .with_context(|| format!("attach read-only mount /{}", target.display()))?;
    }

    mount(
        None::<&str>,
        ".",
        None::<&str>,
        SAFE_MOUNT | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
        None::<&str>,
    )
    .context("make staging root read-only")?;

    // Stack the old root at the new root and detach it without exposing a
    // put-old directory to the workload.
    pivot_root(".", ".").context("switch to container root")?;
    umount2(".", MntFlags::MNT_DETACH).context("detach inherited root")?;
    chdir("/").context("enter container root")
}

fn mount_tmpfs(target: &Path, opts: &str) -> nix::Result<()> {
    mount(Some("tmpfs"), target, Some("tmpfs"), SAFE_MOUNT, Some(opts))
}

fn clone_readonly(source: BorrowedFd<'_>) -> Result<OwnedFd> {
    // SAFETY: the source is a live directory fd, and the pathname is a NUL.
    let fd = Errno::result(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            source.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH.cast_unsigned() | libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
        )
    })?;
    let fd = i32::try_from(fd)?;
    // SAFETY: open_tree returned a new descriptor owned by the caller.
    let tree = unsafe { OwnedFd::from_raw_fd(fd) };
    let attrs = libc::mount_attr {
        attr_set: libc::MOUNT_ATTR_RDONLY | libc::MOUNT_ATTR_NODEV | libc::MOUNT_ATTR_NOSUID,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    // SAFETY: the mount fd, empty path and fixed-size attributes live through the call.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            &raw const attrs,
            size_of::<libc::mount_attr>(),
        )
    })?;
    Ok(tree)
}

fn attach(tree: BorrowedFd<'_>, target: &Path) -> nix::Result<()> {
    use nix::NixPath as _;

    target.with_nix_path(|target| {
        // SAFETY: both paths and the detached mount fd live through the call.
        Errno::result(unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                tree.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_FDCWD,
                target.as_ptr(),
                libc::MOVE_MOUNT_F_EMPTY_PATH,
            )
        })
        .map(drop)
    })?
}
