// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Job, Launch, Store};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

impl Launch {
    fn command(&self, executable: &Path, id: &str) -> Result<Command> {
        let mut command = Command::new(executable);
        command.args(["run", "--job-id", id]);
        for shield in &self.shields {
            command.arg("--shield").arg(shield);
        }
        if let Some(policy) = &self.policy {
            command.arg("--policy").arg(policy);
        }
        if let Some(cwd) = &self.cwd {
            command.arg("--cwd").arg(cwd);
        }
        if let Some(pid) = self.owner_pid {
            command.arg("--owner-pid").arg(pid.to_string());
        } else {
            command.arg("--detached");
        }
        if let Some(ms) = self.timeout_ms {
            command.arg("--timeout-ms").arg(ms.to_string());
        }
        if let Some(ms) = self.grace_ms {
            command.arg("--grace-ms").arg(ms.to_string());
        }
        command.stdin(Stdio::null());
        if let Some(output) = &self.output {
            let path = std::path::absolute(output)?;
            let mut options = File::options();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options
                .write(true)
                .create_new(true)
                .open(&path)
                .context("create job output")?;
            command
                .arg("--capture-path")
                .arg(path)
                .stdout(file.try_clone()?)
                .stderr(file);
        } else {
            command.stdout(Stdio::null()).stderr(Stdio::null());
        }
        command.arg("--").arg(&self.program).args(&self.args);
        Ok(command)
    }
}

#[derive(Clone)]
pub(crate) struct Launcher {
    executable: Arc<Path>,
    #[cfg(unix)]
    children: Arc<std::sync::Mutex<Vec<Child>>>,
}

impl Launcher {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            executable: std::env::current_exe()?.into(),
            #[cfg(unix)]
            children: Arc::default(),
        })
    }

    #[cfg(unix)]
    fn track(&self, child: Child) -> Result<()> {
        use std::sync::PoisonError;

        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        if children.is_empty() {
            let active = Arc::clone(&self.children);
            let reaper = thread::Builder::new()
                .name("job-reaper".into())
                .spawn(move || {
                    loop {
                        let mut running = active.lock().unwrap_or_else(PoisonError::into_inner);
                        running.retain_mut(|child| match child.try_wait() {
                            Ok(status) => status.is_none(),
                            Err(error) => {
                                tracing::error!(pid = child.id(), %error, "reap supervisor");
                                false
                            }
                        });
                        if running.is_empty() {
                            break;
                        }
                        drop(running);
                        thread::sleep(Duration::from_millis(100));
                    }
                });
            if let Err(error) = reaper {
                drop(children);
                let mut child = child;
                Self::kill_and_reap(&mut child)?;
                return Err(error).context("start supervisor reaper");
            }
        }
        children.push(child);
        Ok(())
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

    pub(crate) fn start(&self, request: &Launch) -> Result<Job> {
        let id = Store::generate_id()?;
        let mut child =
            Self::spawn(request.command(&self.executable, &id)?).context("launch supervisor")?;
        let job = Self::registered(&id, &mut child).inspect_err(|_| {
            if let Err(cleanup) = Self::kill_and_reap(&mut child) {
                tracing::error!(%id, error = %format_args!("{cleanup:#}"), "clean up supervisor");
            }
        })?;
        #[cfg(unix)]
        self.track(child)?;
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

    fn registered(id: &str, child: &mut Child) -> Result<Job> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match Store::info(id) {
                Ok(job) => return Ok(job),
                Err(error) if error.is::<super::NoSuchJob>() => {}
                Err(error) => return Err(error),
            }
            if let Some(status) = child.try_wait()? {
                return match Store::info(id) {
                    Err(error) if error.is::<super::NoSuchJob>() => {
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
