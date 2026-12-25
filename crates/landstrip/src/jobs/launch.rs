// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{CAPTURE_READY, Store};
use anyhow::{Context, Result, bail};
use landstrip_protocol::jobs::{Job, JobId, NoSuchJob, Start};
use landstrip_protocol::launch::Ownership;
#[cfg(unix)]
use landstrip_sandbox::sync::MutexExt;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempPath;

struct Capture {
    destination: PathBuf,
    staged: TempPath,
}

impl Capture {
    fn stage(command: &mut Command, output: String) -> Result<Self> {
        let destination = std::path::absolute(output)?;
        let directory = destination
            .parent()
            .context("missing job output directory")?;
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        // Keep the inherited handles write-only. Windows also needs the default
        // delete sharing to publish the capture while the supervisor holds them.
        let file = tempfile::Builder::new()
            .prefix(".landstrip-output-")
            .make_in(directory, |path| options.open(path))
            .context("stage job output")?;
        let stdout = match file.as_file().try_clone() {
            Ok(stdout) => stdout,
            Err(error) => {
                // Close the Windows file handle before removing the staging path.
                if let Err(cleanup) = file.close() {
                    tracing::warn!(%cleanup, "remove staged job output");
                }
                return Err(error).context("clone job output");
            }
        };
        let (stderr, staged) = file.into_parts();
        command
            .arg("--capture-path")
            .arg(&destination)
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(stderr);
        Ok(Self {
            destination,
            staged,
        })
    }

    fn publish(self, child: &mut Child) -> Result<()> {
        // Never roll back the destination: another process may claim it first.
        self.staged
            .persist_noclobber(&self.destination)
            .map_err(io::Error::from)
            .context("publish job output")?;
        child
            .stdin
            .take()
            .context("missing supervisor input")?
            .write_all(&[CAPTURE_READY])
            .context("release supervisor after publishing job output")
    }
}

#[cfg(unix)]
#[derive(Default)]
struct ReaperState {
    running: bool,
    launching: usize,
    children: Vec<Child>,
}

#[cfg(unix)]
impl ReaperState {
    fn is_idle(&self) -> bool {
        self.launching == 0 && self.children.is_empty()
    }
}

#[cfg(unix)]
struct LaunchSlot<'a>(&'a Mutex<ReaperState>);

#[cfg(unix)]
impl LaunchSlot<'_> {
    fn track(self, child: Child) {
        self.0.lock_ignore_poison().children.push(child);
    }
}

#[cfg(unix)]
impl Drop for LaunchSlot<'_> {
    fn drop(&mut self) {
        self.0.lock_ignore_poison().launching -= 1;
    }
}

#[derive(Clone)]
pub(crate) struct Launcher {
    executable: Arc<Path>,
    #[cfg(unix)]
    reaper: Arc<Mutex<ReaperState>>,
}

impl Launcher {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            executable: std::env::current_exe()?.into(),
            #[cfg(unix)]
            reaper: Arc::default(),
        })
    }

    #[cfg(unix)]
    fn reserve_reaper(&self) -> Result<LaunchSlot<'_>> {
        let mut state = self.reaper.lock_ignore_poison();
        if !state.running {
            let active = Arc::clone(&self.reaper);
            thread::Builder::new()
                .name("job-reaper".into())
                .spawn(move || {
                    loop {
                        let mut running = active.lock_ignore_poison();
                        running.children.retain_mut(|child| match child.try_wait() {
                            Ok(status) => status.is_none(),
                            Err(error) => {
                                tracing::error!(pid = child.id(), %error, "reap supervisor");
                                false
                            }
                        });
                        if running.is_idle() {
                            *running = ReaperState::default();
                            break;
                        }
                        drop(running);
                        thread::sleep(Duration::from_millis(100));
                    }
                })
                .context("start supervisor reaper")?;
            state.running = true;
        }
        state.launching += 1;
        Ok(LaunchSlot(&self.reaper))
    }

    fn command(&self, mut request: Start, id: &JobId) -> Result<(Command, Option<Capture>)> {
        let mut command = Command::new(&*self.executable);
        command.args(["run", "--job-id", id.as_str()]);
        for shield in request.shields.layers() {
            command.arg("--shield").arg(shield.as_ref());
        }
        if let Some(policy) = &request.policy {
            let mut argument = OsString::from("--policy=");
            argument.push(policy);
            command.arg(argument);
        }
        let output = request.launch.execution.output.take();
        request
            .launch
            .supervision
            .owner
            .get_or_insert(Ownership::Detached {});
        command
            .arg("--launch")
            .arg(format!("json:{}", serde_json::to_string(&request.launch)?));
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let capture = output
            .map(|path| Capture::stage(&mut command, path))
            .transpose()?;
        command.arg("--").arg(&request.program).args(&request.args);
        Ok((command, capture))
    }

    fn spawn(mut command: Command) -> io::Result<Child> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let mut empty = std::mem::zeroed();
                    if libc::sigemptyset(&raw mut empty) != 0
                        || libc::sigprocmask(
                            libc::SIG_SETMASK,
                            &raw const empty,
                            std::ptr::null_mut(),
                        ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
                        if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::{
                CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS,
            };
            command.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
        }
        command.spawn()
    }

    pub(crate) fn start(&self, request: Start) -> Result<Job> {
        let id = JobId::generate()?;
        let (command, capture) = self.command(request, &id)?;
        #[cfg(unix)]
        let slot = self.reserve_reaper()?;
        let mut child = Self::spawn(command).context("launch supervisor")?;
        let job = (|| {
            if let Some(capture) = capture {
                capture.publish(&mut child)?;
            }
            Self::registered(&id, &mut child)
        })()
        .inspect_err(|_| {
            if let Err(cleanup) = Self::kill_and_reap(&mut child) {
                tracing::error!(%id, error = %format_args!("{cleanup:#}"), "clean up supervisor");
            }
        })?;
        #[cfg(unix)]
        slot.track(child);
        Ok(job)
    }

    fn kill_and_reap(child: &mut Child) -> Result<()> {
        if child.try_wait().context("check supervisor exit")?.is_some() {
            return Ok(());
        }
        if let Err(error) = child.kill() {
            // The supervisor may have exited after the first check.
            if child
                .try_wait()
                .context("recheck supervisor exit")?
                .is_some()
            {
                return Ok(());
            }
            return Err(error).context("kill supervisor");
        }
        child.wait().context("reap supervisor")?;
        Ok(())
    }

    fn registered(id: &JobId, child: &mut Child) -> Result<Job> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match Store::info(id) {
                Ok(job) => return Ok(job),
                Err(error) if error.is::<NoSuchJob>() => {}
                Err(error) => return Err(error),
            }
            if let Some(status) = child.try_wait()? {
                return match Store::info(id) {
                    Err(error) if error.is::<NoSuchJob>() => {
                        bail!("supervisor exited before registration: {status}");
                    }
                    result => result,
                };
            }
            if Instant::now() >= deadline {
                bail!("supervisor did not register job {id}");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}
