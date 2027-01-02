// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::filter::FilterSet;
use super::landlock::{Grant, LandlockRuleset};
use super::mounts;
use anyhow::{Context, Result, ensure};
use goblin::elf::header::{EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ET_DYN, ET_EXEC, header64};
use landstrip_linux::instance::{Instance, LaunchMode};
use landstrip_linux::namespace::{ForkResult, Launch, NamespaceChild};
use landstrip_linux::process::PidExt;
use landstrip_linux::signals::PendingSignals;
use landstrip_linux::supervision::HostSupervisor;
use landstrip_sandbox::control::Control;
use landstrip_sandbox::descriptors::Retained;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::monitor::{Event, MAX_RECORD_BYTES, MonitorLink};
use landstrip_sandbox::policy::settings::EXECUTABLE_POLICY_XATTR;
use landstrip_sandbox::resources::ResourceLimits;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, OpenHow, ResolveFlag, openat2};
use nix::poll::{PollFd, PollFlags};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
use nix::sys::socket::{
    AddressFamily, SockType, SockaddrLike, SockaddrStorage, getpeername, getsockopt, sockopt,
};
use nix::sys::stat::{SFlag, fstat};
use nix::unistd::{Pid, chdir, execveat};
use std::convert::Infallible;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

#[cfg_attr(target_arch = "aarch64", path = "../../arch/arm64/elf.rs")]
#[cfg_attr(target_arch = "x86_64", path = "../../arch/x64/elf.rs")]
mod elf;

// A Varlink failure starts with JSON, never this byte.
const READY: [u8; 1] = [0];

/// A private container launch using explicit runtime and application trees.
pub struct PrivateLaunch<'a> {
    /// The runtime tree granted to the container.
    pub runtime: &'a Path,
    /// The application tree granted to the container.
    pub app: &'a Path,
    /// The working directory inside the guest filesystem.
    pub cwd: &'a Path,
    /// The absolute guest executable path.
    pub tool: &'a OsStr,
    /// The arguments passed to the guest executable.
    pub args: &'a [OsString],
    /// Resource limits for the entire container, including namespace init.
    pub limits: Option<ResourceLimits>,
    /// The monitor connection for policy events.
    pub monitor: MonitorLink<'a>,
    /// The job control interface for the launch.
    pub control: &'a dyn Control,
}

impl PrivateLaunch<'_> {
    /// Runs the private container and returns its exit status.
    ///
    /// # Errors
    ///
    /// Returns an error when the runtime or application tree is invalid,
    /// mediation setup fails, or the guest process cannot be launched.
    pub fn execute(self, inherited: Option<OwnedFd>) -> Result<i32> {
        if let Some(fd) = &inherited
            && !(getsockopt(fd, sockopt::SockType) == Ok(SockType::Stream)
                && getpeername::<SockaddrStorage>(fd.as_raw_fd())
                    .is_ok_and(|peer| peer.family() == Some(AddressFamily::Unix)))
        {
            return Err(Error::Usage {
                message: "--inherit requires a connected AF_UNIX SOCK_STREAM socket".to_owned(),
            }
            .into());
        }
        Self::validate_stdio()
            .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        let (parent, mut startup) = UnixStream::pair().map_err(Error::supervise)?;
        let launch =
            Launch::new().map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        let mut signals = PendingSignals::block(self.control)
            .map_err(|error| Error::supervise(error.into_boxed_dyn_error()))?;
        // SAFETY: the CLI is single-threaded, and the child execs or _exits.
        let fork = unsafe { launch.fork() }
            .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        match fork {
            ForkResult::Child(child) => {
                drop(parent);
                if let Err(error) = signals.restore() {
                    self.fail_startup(
                        &mut startup,
                        &Error::supervise(error.into_boxed_dyn_error()).into(),
                    );
                }
                self.exec_child(child, startup, inherited)
            }
            ForkResult::Parent(init) => {
                drop(inherited);
                drop(startup);
                let mode = LaunchMode::PrivateContainer {
                    program: self.tool,
                    limits: self.limits.as_ref(),
                };
                Instance::admit(mode, init, |init| {
                    self.supervise(init.open(), parent, &mut signals)
                })
            }
        }
    }

    fn exec_child(
        self,
        child: NamespaceChild,
        mut startup: UnixStream,
        mut inherited: Option<OwnedFd>,
    ) -> ! {
        let usr = Path::new("/usr");
        let guest_app = Path::new("/app");
        let tmp = Path::new("/tmp");
        let result = (|| -> Result<Infallible> {
            let retain = [startup.as_raw_fd()];
            child
                .spawn_tool_with_gate(
                    &retain,
                    &mut inherited,
                    || mounts::enter(&[(self.runtime, usr), (self.app, guest_app)]),
                    || {
                        // PID 1 has handlers, but must not fork before the parent accepts readiness.
                        startup
                            .write_all(&READY)
                            .context("announce namespace readiness")?;
                        let mut ack = [0];
                        startup
                            .read_exact(&mut ack)
                            .context("wait for namespace readiness acknowledgment")?;
                        ensure!(ack == READY, "invalid namespace readiness acknowledgment");
                        Ok(())
                    },
                )
                .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
            let inherited_fd = inherited.as_ref().map(AsRawFd::as_raw_fd);
            Retained {
                until_exec: &retain,
                inherited: inherited_fd.as_slice(),
            }
            .close_others()
            .map_err(Error::supervise)?;
            let grants = [
                Grant::Read(usr),
                Grant::Execute(usr),
                Grant::Read(guest_app),
                Grant::Execute(guest_app),
                Grant::Read(tmp),
                Grant::Write(tmp),
            ];
            LandlockRuleset::from_grants(&grants)
                .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?
                .enforce()?;
            chdir(self.cwd)
                .map_err(io::Error::from)
                .with_context(|| format!("enter guest cwd {}", self.cwd.display()))
                .map_err(|error| Error::launch(self.tool, error.into_boxed_dyn_error()))?;
            let executable = Self::open_executable(Path::new(self.tool))
                .map_err(|error| Error::launch(self.tool, error.into_boxed_dyn_error()))?;
            FilterSet::install_static(inherited.is_some())?;
            self.exec(&executable)
                .map_err(|error| Error::launch(self.tool, error.into_boxed_dyn_error()).into())
        })();
        match result {
            Ok(never) => match never {},
            Err(error) => self.fail_startup(&mut startup, &error),
        }
    }

    fn validate_stdio() -> Result<()> {
        let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
        for (name, fd) in [
            ("stdin", stdin.as_fd()),
            ("stdout", stdout.as_fd()),
            ("stderr", stderr.as_fd()),
        ] {
            let stat = fstat(fd)
                .map_err(io::Error::from)
                .with_context(|| format!("inspect {name}"))?;
            ensure!(
                matches!(
                    SFlag::from_bits_truncate(stat.st_mode),
                    SFlag::S_IFREG | SFlag::S_IFCHR | SFlag::S_IFIFO
                ),
                "{name} must be a regular file, character device, or pipe"
            );
        }
        Ok(())
    }

    fn fail_startup(&self, startup: &mut UnixStream, error: &anyhow::Error) -> ! {
        if let Err(error) = self
            .monitor
            .monitor()
            .encode(&Event::Failure(error))
            .and_then(|record| startup.write_all(record.as_bytes()))
        {
            tracing::error!(%error, "write startup failure");
        }
        // SAFETY: leave the forked child without running launcher destructors.
        unsafe { libc::_exit(1) }
    }

    fn open_executable(path: &Path) -> Result<File> {
        let fd = openat2(
            AT_FDCWD,
            path,
            OpenHow::new()
                .flags(OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_NO_MAGICLINKS),
        )
        .map_err(io::Error::from)
        .context("open guest executable")?;
        let file = File::from(fd);
        ensure!(
            file.metadata()?.is_file(),
            "guest executable is not a regular file"
        );
        let mut bytes = [0; header64::SIZEOF_EHDR];
        file.read_exact_at(&mut bytes, 0)
            .context("read guest ELF header")?;
        let header = header64::Header::parse(&bytes).context("parse guest ELF header")?;
        ensure!(
            header.e_ident[EI_CLASS] == ELFCLASS64
                && header.e_ident[EI_DATA] == ELFDATA2LSB
                && header.e_machine == elf::NATIVE_MACHINE
                && matches!(header.e_type, ET_EXEC | ET_DYN),
            "guest executable must be a native ELF"
        );
        ensure!(
            xattr::FileExt::get_xattr(&file, EXECUTABLE_POLICY_XATTR)
                .context("read guest executable policy attribute")?
                .is_none(),
            "guest executable has an attached policy, unsupported with --runtime and --app"
        );
        Ok(file)
    }

    fn exec(&self, executable: &File) -> Result<Infallible> {
        let arguments = std::iter::once(self.tool)
            .chain(self.args.iter().map(OsString::as_os_str))
            .map(|arg| CString::new(arg.as_encoded_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let sigpipe = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
        // SAFETY: SIG_DFL does not install a user signal handler.
        unsafe { sigaction(Signal::SIGPIPE, &sigpipe) }
            .map_err(io::Error::from)
            .context("reset guest SIGPIPE disposition")?;
        execveat(
            executable,
            c"",
            &arguments,
            &[c"PATH=/usr/bin:/app/bin", c"TMPDIR=/tmp"],
            AtFlags::AT_EMPTY_PATH,
        )
        .map_err(io::Error::from)
        .context("exec pinned guest executable")
    }

    fn supervise(
        &self,
        child: Pid,
        mut startup: UnixStream,
        signals: &mut PendingSignals<'_>,
    ) -> Result<i32> {
        let mut ready = false;
        let mut record = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let mut fds = [
                PollFd::new(signals.as_fd(), PollFlags::POLLIN),
                PollFd::new(startup.as_fd(), PollFlags::POLLIN),
            ];
            HostSupervisor::poll(self.control, &mut fds)?;
            let events = fds[1]
                .revents()
                .filter(|flags| !flags.contains(PollFlags::POLLNVAL))
                .ok_or_else(|| Error::supervise("invalid startup socket poll status"))?;
            let mut acknowledge = false;
            let mut eof = false;
            if events.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) {
                match startup.read(&mut buf) {
                    Ok(0) => eof = true,
                    Ok(1) if !ready && record.is_empty() && buf[0] == READY[0] => {
                        acknowledge = true;
                    }
                    Ok(len) if record.len() + len <= MAX_RECORD_BYTES => {
                        record.extend_from_slice(&buf[..len]);
                    }
                    Ok(_) => return Err(Error::supervise("startup call is too large").into()),
                    // The peer can exit without reading the acknowledgment.
                    Err(error) if ready && error.kind() == io::ErrorKind::ConnectionReset => {
                        eof = true;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(Error::supervise(error).into()),
                }
            }
            let action = signals.tick().map_err(Error::supervise)?;
            if ready {
                if let Some(signal) = action {
                    PendingSignals::send(child, signal)?;
                }
                signals.forward_to(child)?;
            } else if let Some(signal) = signals.next_termination()?.or(action) {
                // PID 1 may not have handlers yet. SIGKILL also tears down its namespace.
                child.kill_and_reap().map_err(Error::supervise_errno)?;
                return Ok(128 + signal as i32);
            } else if acknowledge {
                // Check pending cancellation before allowing PID 1 to fork.
                match startup.write_all(&READY) {
                    Ok(()) => ready = true,
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => eof = true,
                    Err(error) => return Err(Error::supervise(error).into()),
                }
            }
            if eof {
                // PID 1 retains the startup socket and never execs or shuts it down.
                // EOF means PID 1 is exiting, so waitpid can block here.
                break;
            }
        }
        let record = String::from_utf8(record).map_err(Error::supervise)?;
        let status = child.wait_for_init().map_err(Error::supervise_errno)?;
        if record.is_empty() {
            Ok(HostSupervisor::exit_code(status))
        } else {
            self.monitor.emit_record(&record);
            self.control.launch_failed();
            Ok(1)
        }
    }
}
