// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, OFlag, OpenHow, ResolveFlag, openat2};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::stat::{fstat, stat};
use nix::sys::statfs::{self, FsType};
use nix::unistd::{chdir, pivot_root};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::symlink;
use std::path::{Component, Path};

const STAGING_ROOT: &str = "/tmp";
const SAFE_MOUNT: MsFlags = MsFlags::MS_NOSUID.union(MsFlags::MS_NODEV);
const SOURCE_FLAGS: OFlag = OFlag::O_PATH
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_CLOEXEC);

// Filesystem magic numbers from linux/magic.h not exported by nix on all targets.
const SQUASHFS: FsType = FsType(0x7371_7368);
const EROFS: FsType = FsType(0xe0f5_e1e2);
const XFS: FsType = FsType(0x5846_5342);

/// Bind these directories read-only, without bringing along nested host mounts.
/// Call only in the single-threaded namespace init after isolating mount
/// propagation. Failure aborts launch; the namespace owns all attached mounts.
pub(super) fn enter(readonly: &[(&Path, &Path)]) -> Result<()> {
    let trees = prepare_readonly(readonly)?;
    mount_tmpfs(Path::new(STAGING_ROOT), "mode=0755").context("mount staging root")?;
    chdir(STAGING_ROOT).context("enter staging root")?;
    symlink("usr/lib", "lib").context("create guest /lib alias")?;
    symlink("usr/lib64", "lib64").context("create guest /lib64 alias")?;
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

fn prepare_readonly<'a>(readonly: &[(&Path, &'a Path)]) -> Result<Vec<(&'a Path, OwnedFd)>> {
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
    let mut pinned = Vec::with_capacity(mounts.len());
    let mut lineages: Vec<Vec<FileIdentity>> = Vec::with_capacity(mounts.len());
    let host_root = file_identity(stat("/").context("stat inherited root")?);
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
                .flags(SOURCE_FLAGS)
                .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
        .with_context(|| format!("open mount source {}", source.display()))?;
        let identity = file_identity(fstat(&source_fd)?);
        ensure!(
            identity != host_root,
            "mount source {} aliases the inherited root",
            source.display()
        );
        validate_source_type(source_fd.as_fd())
            .with_context(|| format!("validate mount source {}", source.display()))?;
        let lineage = source_lineage(source_fd.as_fd(), identity)
            .with_context(|| format!("resolve mount source ancestry {}", source.display()))?;
        for previous in &lineages {
            // A bind mount can hide the filesystem ancestry above its root.
            let same_device = identity.0 == previous[0].0;
            ensure!(
                !previous.contains(&identity)
                    && !lineage.contains(&previous[0])
                    && (!same_device || lineage.last() == previous.last()),
                "overlapping or aliased mount source {}",
                source.display()
            );
        }
        lineages.push(lineage);
        pinned.push((target, source, source_fd));
    }

    let mut trees = Vec::with_capacity(pinned.len());
    for (target, source, source_fd) in pinned {
        let tree = clone_readonly(source_fd.as_fd())
            .with_context(|| format!("prepare read-only mount {}", source.display()))?;
        trees.push((target, tree));
    }
    Ok(trees)
}

type FileIdentity = (libc::dev_t, libc::ino_t);

fn file_identity(stat: libc::stat) -> FileIdentity {
    (stat.st_dev, stat.st_ino)
}

fn validate_source_type(fd: BorrowedFd<'_>) -> Result<()> {
    let kind = statfs::fstatfs(fd)?.filesystem_type();
    ensure!(
        matches!(
            kind,
            statfs::BTRFS_SUPER_MAGIC
                | statfs::EXT4_SUPER_MAGIC
                | statfs::F2FS_SUPER_MAGIC
                | statfs::NFS_SUPER_MAGIC
                | statfs::OVERLAYFS_SUPER_MAGIC
                | statfs::TMPFS_MAGIC
                | XFS
                | SQUASHFS
                | EROFS
        ),
        "unsupported source filesystem type {:#x}",
        kind.0
    );
    Ok(())
}

fn source_lineage(fd: BorrowedFd<'_>, identity: FileIdentity) -> nix::Result<Vec<FileIdentity>> {
    let mut lineage = vec![identity];
    let mut ancestor: Option<OwnedFd> = None;
    loop {
        let dir = ancestor.as_ref().map_or(fd, AsFd::as_fd);
        let parent = match openat2(
            dir,
            "..",
            OpenHow::new()
                .flags(SOURCE_FLAGS)
                .resolve(ResolveFlag::RESOLVE_NO_XDEV),
        ) {
            Ok(parent) => parent,
            Err(Errno::EXDEV) => return Ok(lineage),
            Err(error) => return Err(error),
        };
        let identity = file_identity(fstat(&parent)?);
        if lineage.last() == Some(&identity) {
            return Ok(lineage);
        }
        lineage.push(identity);
        ancestor = Some(parent);
    }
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
