// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::super::Backend;
use super::super::instance::{Instance, Layout, Origin, PlacementRequest};
use super::super::namespace::{ForkResult, Launch, NamespaceChild};
use super::super::signals::PendingSignals;
use super::filter::FilterSet;
use super::landlock::{Grant, LandlockRuleset};
use super::mounts;
use crate::error::Error;
use crate::platform::unix::close_inherited_fds;
use crate::policy::settings::EXECUTABLE_POLICY_XATTR;
use crate::protocol::monitor::Call;
use crate::protocol::socket::Socket;
use anyhow::{Context, Result, ensure};
#[cfg(target_arch = "aarch64")]
use goblin::elf::header::EM_AARCH64 as NATIVE_MACHINE;
#[cfg(target_arch = "x86_64")]
use goblin::elf::header::EM_X86_64 as NATIVE_MACHINE;
use goblin::elf::header::{EI_CLASS, EI_DATA, ELFCLASS64, ELFDATA2LSB, ET_DYN, ET_EXEC, header64};
use nix::errno::Errno;
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, OpenHow, ResolveFlag, openat2};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, sigaction};
use nix::sys::socket::{
    AddressFamily, SockType, SockaddrLike, SockaddrStorage, getpeername, getsockopt, sockopt,
};
use nix::sys::stat::{SFlag, fstat};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, chdir, execveat};
use std::convert::Infallible;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

// A Varlink failure starts with JSON, never this byte.
const READY: [u8; 1] = [0];
const MAX_STARTUP_CALL: usize = 1_048_576;

pub(crate) struct PrivateLaunch<'a> {
    pub(crate) runtime: &'a Path,
    pub(crate) app: &'a Path,
    pub(crate) cwd: &'a Path,
    pub(crate) tool: &'a OsStr,
    pub(crate) args: &'a [OsString],
}

impl PrivateLaunch<'_> {
    pub(crate) fn execute(
        self,
        monitor: Option<&Socket>,
        inherited: Option<OwnedFd>,
    ) -> Result<i32> {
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
        validate_stdio().map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        let (parent, mut startup) = UnixStream::pair().map_err(Error::supervise)?;
        let launch =
            Launch::new().map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        let mut signals = PendingSignals::block()
            .map_err(|error| Error::supervise(error.into_boxed_dyn_error()))?;
        // SAFETY: the CLI is single-threaded, and the child execs or _exits.
        let fork = unsafe { launch.fork() }
            .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
        match fork {
            ForkResult::Child(child) => {
                drop(parent);
                if let Err(error) = signals.restore() {
                    fail_startup(
                        &mut startup,
                        &Error::supervise(error.into_boxed_dyn_error()).into(),
                    );
                }
                self.exec_child(child, startup, inherited)
            }
            ForkResult::Parent { child, gate } => {
                drop(inherited);
                drop(startup);
                let origin = Origin {
                    backend: Backend::Container,
                    layout: Layout::Private,
                    program: self.tool,
                };
                // Private launches take no resource limits, so they skip
                // cgroup placement for startup latency.
                Instance::admit(&origin, child, gate, PlacementRequest::Inherit)
                    .map_err(Into::into)
                    .and_then(|_instance| supervise(child, parent, &mut signals, monitor))
                    .inspect_err(|_| {
                        if let Err(error) = kill_and_reap(child) {
                            log::error!("clean up namespace init: {error}");
                        }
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
            close_inherited_fds(&retain, inherited_fd.as_slice()).map_err(Error::supervise)?;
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
            let executable = open_executable(Path::new(self.tool))
                .map_err(|error| Error::launch(self.tool, error.into_boxed_dyn_error()))?;
            FilterSet::install_static(inherited.is_some())?;
            exec(&executable, self.tool, self.args)
                .map_err(|error| Error::launch(self.tool, error.into_boxed_dyn_error()).into())
        })();
        match result {
            Ok(never) => match never {},
            Err(error) => fail_startup(&mut startup, &error),
        }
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

fn fail_startup(startup: &mut UnixStream, error: &anyhow::Error) -> ! {
    if let Err(error) = Call::from(error)
        .encode()
        .and_then(|record| startup.write_all(record.as_bytes()))
    {
        log::error!("write startup failure: {error}");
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
            && header.e_machine == NATIVE_MACHINE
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

fn exec(executable: &File, tool: &OsStr, args: &[OsString]) -> Result<Infallible> {
    let arguments = std::iter::once(tool)
        .chain(args.iter().map(OsString::as_os_str))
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
    child: Pid,
    mut startup: UnixStream,
    signals: &mut PendingSignals,
    monitor: Option<&Socket>,
) -> Result<i32> {
    let mut ready = false;
    let mut record = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let mut fds = [
            PollFd::new(signals.as_fd(), PollFlags::POLLIN),
            PollFd::new(startup.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) => {}
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(Error::supervise_errno(error).into()),
        }
        let events = fds[1]
            .revents()
            .filter(|flags| !flags.contains(PollFlags::POLLNVAL))
            .ok_or_else(|| Error::supervise("invalid startup socket poll status"))?;
        let mut acknowledge = false;
        let mut eof = false;
        if events.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) {
            match startup.read(&mut buf) {
                Ok(0) => eof = true,
                Ok(1) if !ready && record.is_empty() && buf[0] == READY[0] => acknowledge = true,
                Ok(len) if record.len() + len <= MAX_STARTUP_CALL => {
                    record.extend_from_slice(&buf[..len]);
                }
                Ok(_) => return Err(Error::supervise("startup call is too large").into()),
                // The peer can exit without reading the acknowledgment.
                Err(error) if ready && error.kind() == io::ErrorKind::ConnectionReset => eof = true,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Error::supervise(error).into()),
            }
        }
        if ready {
            signals.forward_to(child)?;
        } else if let Some(signal) = signals.next_termination()? {
            // PID 1 may not have handlers yet. SIGKILL also tears down its namespace.
            kill_and_reap(child).map_err(Error::supervise_errno)?;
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
    let code = wait_for_init(child).map_err(Error::supervise_errno)?;
    if record.is_empty() {
        Ok(code)
    } else {
        Call::emit_record(&record, monitor);
        Ok(1)
    }
}

fn wait_for_init(child: Pid) -> nix::Result<i32> {
    loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as i32),
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
}

fn kill_and_reap(child: Pid) -> nix::Result<()> {
    // Do not signal a PID that is no longer our child.
    loop {
        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => break,
            Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => {
                return Ok(());
            }
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
    match kill(child, Signal::SIGKILL) {
        Ok(()) | Err(Errno::ESRCH) => wait_for_init(child).map(drop),
        Err(error) => Err(error),
    }
}
