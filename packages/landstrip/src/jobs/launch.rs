// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Job, Launch, Store};
use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
use std::io;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

impl Launch {
    fn command(&self, id: &str) -> Result<Command> {
        ensure!(!self.program.is_empty(), "missing program");
        ensure!(self.timeout_ms != Some(0), "timeout must be positive");
        ensure!(
            self.policy.as_deref() != Some("-"),
            "background jobs require a policy file"
        );
        let mut command = Command::new(std::env::current_exe()?);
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

impl Store {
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

    pub(crate) fn start(request: &Launch) -> Result<Job> {
        let id = Self::generate_id()?;
        let mut child = Self::spawn(request.command(&id)?).context("launch supervisor")?;
        Self::registered(&id, &mut child).inspect_err(|_| {
            if let Err(cleanup) = Self::kill_and_reap(&mut child) {
                tracing::error!(%id, error = %format_args!("{cleanup:#}"), "clean up supervisor");
            }
        })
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
            match Self::info(id) {
                Ok(job) => return Ok(job),
                Err(error) if error.is::<super::NoSuchJob>() => {}
                Err(error) => return Err(error),
            }
            if let Some(status) = child.try_wait()? {
                return match Self::info(id) {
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
