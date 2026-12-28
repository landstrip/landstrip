// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{MonitorRecord, ResponderMode, RunResult, SandboxContext};
use anyhow::{Context, Result, anyhow, ensure};
use landstrip_sandbox::monitor::MAX_RECORD_BYTES;
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, poll};
use serde_json::json;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc::{self, Sender};
use std::thread::{self, Scope};
use std::time::{Duration, Instant};

const MONITOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) enum TrapCollector {
    Socket(UnixListener),
    Fd(UnixStream, Option<&'static str>),
}

impl TrapCollector {
    pub(super) fn configure(
        cmd: &mut Command,
        stage: &Path,
        responder: ResponderMode,
    ) -> Result<Option<Self>> {
        let action = match responder {
            ResponderMode::None => return Ok(None),
            ResponderMode::GrantAllow => Some("allow"),
            ResponderMode::GrantDeny => Some("deny"),
            ResponderMode::ObserveFd | ResponderMode::ObserveSocket => None,
        };
        if responder == ResponderMode::ObserveSocket {
            let path = stage.join("monitor.sock");
            let listener = UnixListener::bind(&path).context("bind monitor socket")?;
            let mut endpoint = OsString::from("unix:");
            endpoint.push(path);
            cmd.arg("--monitor").arg(endpoint);
            return Ok(Some(Self::Socket(listener)));
        }
        let (host, child) = UnixStream::pair()?;
        cmd.args(["--monitor", "fd:3"]);
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(child.as_raw_fd(), 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(Some(Self::Fd(host, action)))
    }

    fn collect(
        self,
        wait: IoWait<'_>,
        started: Instant,
        records: &mut Vec<MonitorRecord>,
    ) -> Result<()> {
        let (stream, action) = match self {
            Self::Socket(mut listener) => {
                listener.set_nonblocking(true)?;
                let connect = IoWait {
                    deadline: wait.deadline.min(started + MONITOR_CONNECT_TIMEOUT),
                    ..wait
                };
                let (stream, _) = connect
                    .retry(&mut listener, PollFlags::POLLIN, |listener| {
                        listener.accept()
                    })
                    .context("accept monitor connection")?;
                (stream, None)
            }
            Self::Fd(stream, action) => (stream, action),
        };
        if action.is_none() {
            stream
                .shutdown(Shutdown::Write)
                .context("close monitor reply channel")?;
        }
        let mut reader = BufReader::new(TimedIo::new(stream, wait)?);
        let mut frame = Vec::new();
        loop {
            time_left(wait.deadline).context("read monitor frame")?;
            frame.clear();
            if reader
                .by_ref()
                .take(MAX_RECORD_BYTES as u64)
                .read_until(0, &mut frame)
                .context("read monitor frame")?
                == 0
            {
                return Ok(());
            }
            ensure!(frame.pop() == Some(0), "unterminated monitor frame");
            let current: MonitorRecord =
                serde_json::from_slice(&frame).context("invalid monitor call")?;
            if let Some(verdict) = action
                && let Some(id) = current.query_id()
            {
                let mut frame = serde_json::to_vec(&json!({
                    "parameters": { "id": id, "verdict": verdict },
                }))?;
                frame.push(0);
                reader
                    .get_mut()
                    .write_all(&frame)
                    .context("answer monitor question")?;
            }
            records.push(current);
        }
    }
}

#[derive(Default)]
struct ChildOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    traps: Vec<MonitorRecord>,
}

impl SandboxContext {
    pub(super) fn collect_child(
        mut cmd: Command,
        stdin_payload: Option<Vec<u8>>,
        trap: Option<TrapCollector>,
        timeout: Duration,
    ) -> Result<RunResult> {
        #[cfg(target_os = "linux")]
        cmd.process_group(0);
        let mut child = cmd.spawn().context("spawn landstrip")?;
        let started = Instant::now();
        let deadline = started + timeout;
        drop(cmd); // Release the child end of any monitor socket pair.

        let result =
            collect_io(&mut child, stdin_payload, trap, started, deadline).and_then(|output| {
                wait_child(&mut child, deadline, timeout).map(|status| (status, output))
            });
        if result.is_err() {
            // No successful try_wait has reaped this child, so its PGID cannot
            // have been reused. Signal the Linux group before reaping.
            #[cfg(target_os = "linux")]
            if let Ok(pid) = i32::try_from(child.id()) {
                use nix::sys::signal::{Signal, killpg};
                use nix::unistd::Pid;
                let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
            }
            let _ = child.kill();
            if let Err(error) = child.wait() {
                tracing::warn!(%error, "reap landstrip");
            }
        }
        let (status, output) = result?;
        Ok(RunResult {
            status,
            stdout: output.stdout,
            stderr: String::from_utf8(output.stderr)
                .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()),
            traps: output.traps,
        })
    }
}

fn collect_io(
    child: &mut Child,
    stdin_payload: Option<Vec<u8>>,
    trap: Option<TrapCollector>,
    started: Instant,
    deadline: Instant,
) -> Result<ChildOutput> {
    let (cancel, stop_on_drop) = io::pipe().context("create selftest I/O cancellation pipe")?;
    let wait = IoWait {
        cancel: cancel.as_fd(),
        deadline,
    };
    let mut output = ChildOutput::default();
    thread::scope(|scope| {
        // Close before the scope joins workers, including on partial startup.
        let _stop_on_drop = stop_on_drop;
        let (done, results) = mpsc::channel();
        let stdout = child.stdout.take().context("child stdout")?;
        let bytes = &mut output.stdout;
        start_io(scope, &done, "stdout reader", move || {
            TimedIo::new(stdout, wait)?
                .read_to_end(bytes)
                .context("read child stdout")?;
            Ok(())
        })?;
        let stderr = child.stderr.take().context("child stderr")?;
        let bytes = &mut output.stderr;
        start_io(scope, &done, "stderr reader", move || {
            TimedIo::new(stderr, wait)?
                .read_to_end(bytes)
                .context("read child stderr")?;
            Ok(())
        })?;
        if let Some(payload) = stdin_payload {
            let stdin = child.stdin.take().context("child stdin")?;
            start_io(scope, &done, "stdin writer", move || {
                TimedIo::new(stdin, wait)?
                    .write_all(&payload)
                    .context("write child stdin")
            })?;
        }
        if let Some(trap) = trap {
            let records = &mut output.traps;
            start_io(scope, &done, "monitor reader", move || {
                trap.collect(wait, started, records)
            })?;
        }
        drop(done);
        results.into_iter().collect::<Result<()>>()
    })?;
    Ok(output)
}

fn start_io<'scope>(
    scope: &'scope Scope<'scope, '_>,
    done: &Sender<Result<()>>,
    name: &'static str,
    task: impl FnOnce() -> Result<()> + Send + 'scope,
) -> Result<()> {
    let done = done.clone();
    thread::Builder::new()
        .spawn_scoped(scope, move || {
            let result = catch_unwind(AssertUnwindSafe(task))
                .map_err(|_| anyhow!("{name} panicked"))
                .and_then(|result| result);
            let _ = done.send(result);
        })
        .with_context(|| format!("start {name}"))?;
    Ok(())
}

fn wait_child(child: &mut Child, deadline: Instant, timeout: Duration) -> Result<ExitStatus> {
    loop {
        time_left(deadline).with_context(|| format!("landstrip timed out after {timeout:?}"))?;
        if let Some(status) = child.try_wait().context("wait for landstrip")? {
            return Ok(status);
        }
        thread::sleep(
            Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

#[derive(Clone, Copy)]
struct IoWait<'a> {
    cancel: BorrowedFd<'a>,
    deadline: Instant,
}

impl IoWait<'_> {
    fn retry<T: AsFd, U>(
        self,
        fd: &mut T,
        interest: PollFlags,
        mut operation: impl FnMut(&mut T) -> io::Result<U>,
    ) -> io::Result<U> {
        loop {
            let mut fds = [
                PollFd::new(fd.as_fd(), interest),
                PollFd::new(self.cancel, PollFlags::POLLIN),
            ];
            let timeout =
                u16::try_from(time_left(self.deadline)?.as_millis() + 1).unwrap_or(u16::MAX);
            match poll(&mut fds, timeout) {
                Ok(0) | Err(Errno::EINTR) => continue,
                Ok(_) if fds[1].any() == Some(true) => {
                    return Err(io::Error::other("selftest I/O cancelled"));
                }
                Ok(_) => {}
                Err(error) => return Err(error.into()),
            }
            time_left(self.deadline)?;
            match operation(fd) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}

struct TimedIo<'a, T> {
    inner: T,
    wait: IoWait<'a>,
}

impl<'a, T: AsFd> TimedIo<'a, T> {
    fn new(inner: T, wait: IoWait<'a>) -> io::Result<Self> {
        let flags = OFlag::from_bits_retain(fcntl(&inner, FcntlArg::F_GETFL)?);
        fcntl(&inner, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
        Ok(Self { inner, wait })
    }
}

impl<T: AsFd + Read> Read for TimedIo<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.wait
            .retry(&mut self.inner, PollFlags::POLLIN, |inner| inner.read(buf))
    }
}

impl<T: AsFd + Write> Write for TimedIo<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.wait
            .retry(&mut self.inner, PollFlags::POLLOUT, |inner| {
                inner.write(buf)
            })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
