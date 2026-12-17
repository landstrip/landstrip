// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Shared Unix helpers.

use std::io;
use std::os::fd::RawFd;

#[cfg(target_os = "macos")]
const FIRST_INHERITED_FD: RawFd = 3;

/// Close every descriptor the launcher left open so the tool cannot reach them.
///
/// An inherited descriptor is writable regardless of the sandbox profile.
/// Excluded descriptors are marked close-on-exec instead: they survive long
/// enough to report an `exec` that never happened, and the kernel drops them
/// the instant the tool starts. Only caller-selected `inherited` descriptors survive
/// exec; these explicitly grant capabilities outside the filesystem/network policy.
/// All supplied descriptors are borrowed and must remain open until exec.
pub(crate) fn close_inherited_fds(excluded: &[RawFd], inherited: &[RawFd]) -> io::Result<()> {
    if inherited.iter().any(|fd| *fd < 3 || excluded.contains(fd)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid inherited descriptor",
        ));
    }
    for &fd in excluded {
        set_cloexec(fd, true)?;
    }
    for &fd in inherited {
        set_cloexec(fd, false)?;
    }
    #[cfg(target_os = "linux")]
    close_inherited_except(excluded, inherited)?;
    #[cfg(target_os = "macos")]
    close_inherited_except(excluded, inherited);
    Ok(())
}

fn set_cloexec(fd: RawFd, enabled: bool) -> io::Result<()> {
    // SAFETY: fcntl(2) copies scalar arguments only.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }

    let flags = if enabled {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    // SAFETY: fcntl(2) copies scalar arguments only.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn close_inherited_except(excluded: &[RawFd], inherited: &[RawFd]) -> io::Result<()> {
    const FIRST: u32 = 3;

    let mut retained: Vec<u32> = excluded
        .iter()
        .chain(inherited)
        .filter_map(|fd| u32::try_from(*fd).ok())
        .filter(|fd| *fd >= FIRST)
        .collect();
    retained.sort_unstable();
    retained.dedup();

    let mut first = Some(FIRST);
    for fd in retained {
        let Some(start) = first else {
            break;
        };
        if start < fd {
            close_range(start, fd - 1)?;
        }
        first = fd.checked_add(1);
    }

    if let Some(start) = first {
        close_range(start, u32::MAX)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn close_range(first: u32, last: u32) -> io::Result<()> {
    // SAFETY: close_range(2) copies scalar arguments only and closes descriptors
    // in this process.
    let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0_u32) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn close_inherited_except(excluded: &[RawFd], inherited: &[RawFd]) {
    const FALLBACK_FD_LIMIT: RawFd = 1_048_576;
    let retained = |fd| excluded.contains(&fd) || inherited.contains(&fd);

    // Finish enumerating before closing anything, including the directory fd.
    let fds = std::fs::read_dir("/dev/fd").and_then(|entries| {
        let mut fds = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            if let Some(fd) = name.to_str().and_then(|name| name.parse::<RawFd>().ok())
                && fd >= FIRST_INHERITED_FD
                && !retained(fd)
            {
                fds.push(fd);
            }
        }
        Ok(fds)
    });
    if let Ok(fds) = fds {
        for fd in fds {
            unsafe { libc::close(fd) };
        }
        return;
    }

    for fd in FIRST_INHERITED_FD..open_fd_limit(FALLBACK_FD_LIMIT) {
        if !retained(fd) {
            unsafe { libc::close(fd) };
        }
    }
}

#[cfg(target_os = "macos")]
fn open_fd_limit(fallback: RawFd) -> RawFd {
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    if limit < i64::from(FIRST_INHERITED_FD) {
        return fallback;
    }
    RawFd::try_from(limit).map_or(fallback, |limit| limit.min(fallback))
}
