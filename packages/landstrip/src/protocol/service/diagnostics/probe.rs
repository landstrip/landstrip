// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use std::io::{self, Read};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_FRAME: u64 = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(super) fn capture(command: &mut Command, timeout: Duration) -> Result<(ExitStatus, Vec<u8>)> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("run landstrip doctor")?;
    let result = collect(&mut child, deadline);
    // The stdout reader has been dropped, even if a descendant kept its end open.
    if let Err(error) = &result
        && let Err(cleanup) = kill_and_reap(&mut child)
    {
        return Err(
            anyhow::Error::new(cleanup).context(format!("{error:#}; clean up landstrip doctor"))
        );
    }
    result
}

fn collect(child: &mut Child, deadline: Instant) -> Result<(ExitStatus, Vec<u8>)> {
    let stdout = child.stdout.take().context("missing doctor stdout")?;
    let mut frame = Vec::new();
    DeadlinePipe { stdout, deadline }
        .take(MAX_FRAME + 1)
        .read_to_end(&mut frame)
        .context("read landstrip doctor reply")?;
    ensure!(
        frame.len() as u64 <= MAX_FRAME,
        "doctor reply exceeds the frame limit"
    );
    loop {
        if let Some(status) = child.try_wait().context("wait for landstrip doctor")? {
            return Ok((status, frame));
        }
        pause(deadline).context("wait for landstrip doctor")?;
    }
}

fn kill_and_reap(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_none() {
        // The process may exit between try_wait and kill.
        if let Err(error) = child.kill()
            && child.try_wait()?.is_none()
        {
            return Err(error);
        }
        child.wait()?;
    }
    Ok(())
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "doctor probe timed out",
        ));
    }
    Ok(left)
}

fn pause(deadline: Instant) -> io::Result<()> {
    thread::sleep(remaining(deadline)?.min(POLL_INTERVAL));
    Ok(())
}

struct DeadlinePipe {
    stdout: ChildStdout,
    deadline: Instant,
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
            let ms = u16::try_from(remaining(self.deadline)?.as_millis() + 1).unwrap_or(u16::MAX);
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
            remaining(self.deadline)?;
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
            pause(self.deadline)?;
        }
    }
}
