// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::Result;
use landstrip_linux::process::ProcessStatus;
use landstrip_sandbox::error::Error as LandstripError;
use nix::errno::Errno;
use nix::sys::prctl;
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, getpid};
use std::fs;
use std::mem;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

pub(super) struct Subreaper {
    restore_needed: bool,
    cleanup_pending: bool,
    listener: Option<OwnedFd>,
}

impl Subreaper {
    pub(super) fn acquire() -> Result<Self> {
        let was_subreaper =
            prctl::get_child_subreaper().map_err(LandstripError::supervise_errno)?;
        if !was_subreaper {
            prctl::set_child_subreaper(true).map_err(LandstripError::supervise_errno)?;
        }
        Ok(Self {
            restore_needed: !was_subreaper,
            cleanup_pending: false,
            listener: None,
        })
    }

    pub(super) fn track_descendants(&mut self) {
        self.cleanup_pending = true;
    }

    pub(super) fn retain_listener(&mut self, listener: OwnedFd) -> BorrowedFd<'_> {
        let listener: &OwnedFd = self.listener.insert(listener);
        listener.as_fd()
    }

    pub(super) fn finish(mut self) -> Result<()> {
        self.teardown()
    }

    fn teardown(&mut self) -> Result<()> {
        let cleanup = if mem::take(&mut self.cleanup_pending) {
            Self::cleanup_descendants()
        } else {
            Ok(())
        };
        let restore = if mem::take(&mut self.restore_needed) {
            prctl::set_child_subreaper(false)
                .map_err(LandstripError::supervise_errno)
                .map_err(Into::into)
        } else {
            Ok(())
        };
        if cleanup.is_err()
            && let Err(error) = &restore
        {
            tracing::error!(error = %format_args!("{error:#}"), "restore subreaper");
        }
        cleanup.and(restore)
    }

    /// The children of this process, including orphans reparented to it.
    /// `/proc/<tid>/children` is per thread and needs `CONFIG_PROC_CHILDREN`,
    /// so scan each process's parent instead.
    fn child_pids() -> Result<Vec<Pid>> {
        let me = getpid();
        let mut children = Vec::new();
        for entry in fs::read_dir("/proc").map_err(LandstripError::supervise)? {
            let entry = entry.map_err(LandstripError::supervise)?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
                .map(Pid::from_raw)
            else {
                continue;
            };
            match ProcessStatus::parent_of(pid) {
                Ok(parent) if parent == me => children.push(pid),
                Ok(_) => {}
                Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {}
                Err(error) => return Err(LandstripError::supervise(error).into()),
            }
        }
        Ok(children)
    }

    fn cleanup_descendants() -> Result<()> {
        loop {
            // Normally the supervisor already reaped init. Only scan /proc if
            // there are still live children, including reparented clone tasks.
            let flags = WaitPidFlag::WNOHANG | WaitPidFlag::__WALL;
            match waitpid(None, Some(flags)) {
                Err(Errno::ECHILD) => return Ok(()),
                Ok(WaitStatus::StillAlive) => {}
                Ok(_) | Err(Errno::EINTR) => continue,
                Err(error) => return Err(LandstripError::supervise_errno(error).into()),
            }

            let mut kill_error = None;
            for child in Self::child_pids()? {
                if let Err(error) = kill(child, Signal::SIGKILL)
                    && error != Errno::ESRCH
                {
                    kill_error.get_or_insert(error);
                }
            }
            if let Some(error) = kill_error {
                return Err(LandstripError::supervise_errno(error).into());
            }
            std::thread::yield_now();
        }
    }
}

impl Drop for Subreaper {
    fn drop(&mut self) {
        if let Err(error) = self.teardown() {
            tracing::error!(error = %format_args!("{error:#}"), "subreaper teardown");
        }
    }
}
