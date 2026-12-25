// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use landstrip_protocol::diagnostics::Probe;
use std::io::{self, Read};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The process that runs one probe.
pub(super) struct Worker(Child);

impl Worker {
    pub(super) fn capture(
        command: &mut Command,
        timeout: Duration,
    ) -> Result<(ExitStatus, Vec<u8>)> {
        let deadline = Deadline(Instant::now() + timeout);
        let mut worker = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .map(Self)
            .context("run probe worker")?;
        let result = worker.collect(deadline);
        // The stdout reader has been dropped, even if a descendant kept its end open.
        if let Err(error) = &result
            && let Err(cleanup) = worker.kill_and_reap()
        {
            return Err(
                anyhow::Error::new(cleanup).context(format!("{error:#}; clean up probe worker"))
            );
        }
        result
    }

    fn collect(&mut self, deadline: Deadline) -> Result<(ExitStatus, Vec<u8>)> {
        let stdout = self.0.stdout.take().context("missing probe stdout")?;
        let mut frame = Vec::new();
        DeadlinePipe { stdout, deadline }
            .take(Probe::MAX_REPLY + 1)
            .read_to_end(&mut frame)
            .context("read probe reply")?;
        ensure!(
            frame.len() as u64 <= Probe::MAX_REPLY,
            "probe reply exceeds the frame limit"
        );
        loop {
            if let Some(status) = self.0.try_wait().context("wait for probe worker")? {
                return Ok((status, frame));
            }
            deadline.pause().context("wait for probe worker")?;
        }
    }

    fn kill_and_reap(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            // The process may exit between try_wait and kill.
            if let Err(error) = self.0.kill()
                && self.0.try_wait()?.is_none()
            {
                return Err(error);
            }
            self.0.wait()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Deadline(Instant);

impl Deadline {
    fn remaining(self) -> io::Result<Duration> {
        let left = self.0.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "host probe timed out",
            ));
        }
        Ok(left)
    }

    fn pause(self) -> io::Result<()> {
        thread::sleep(self.remaining()?.min(POLL_INTERVAL));
        Ok(())
    }
}

struct DeadlinePipe {
    stdout: ChildStdout,
    deadline: Deadline,
}

#[cfg(unix)]
impl Read for DeadlinePipe {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        use nix::poll::{PollFd, PollFlags, poll};
        use std::os::fd::AsFd;

        if data.is_empty() {
            return Ok(0);
        }
        loop {
            let mut fd = [PollFd::new(self.stdout.as_fd(), PollFlags::POLLIN)];
            // Round up to milliseconds so a sub-millisecond remainder cannot spin.
            let ms = u16::try_from(self.deadline.remaining()?.as_millis() + 1).unwrap_or(u16::MAX);
            match poll(&mut fd, ms) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => {}
                Ok(_) => return self.stdout.read(data),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(windows)]
impl Read for DeadlinePipe {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        use std::os::windows::io::AsRawHandle;
        use std::ptr;
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;

        if data.is_empty() {
            return Ok(0);
        }
        loop {
            self.deadline.remaining()?;
            let mut available = 0;
            // SAFETY: stdout owns the live pipe handle; only this reader consumes it.
            let ok = unsafe {
                PeekNamedPipe(
                    self.stdout.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &raw mut available,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::BrokenPipe {
                    Ok(0)
                } else {
                    Err(error)
                };
            }
            if available != 0 {
                let limit = data.len().min(available as usize);
                return self.stdout.read(&mut data[..limit]);
            }
            self.deadline.pause()?;
        }
    }
}
