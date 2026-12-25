// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(super) mod startup;

use self::startup::{ProcThreadAttributeList, StandardHandles};
use super::win32::{OsStatus, ToWideNul};
use anyhow::{Context, Result, bail};
use landstrip_sandbox::control::Control;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::monitor::Monitor;
use landstrip_sandbox::resources::ResourceLimits;
use std::env;
use std::ffi::{OsStr, OsString};
use std::io;
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHELLEXECUTEINFOW_0,
    ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Execution without a shield, in a job object with resource limits.
pub struct Native;

impl Native {
    /// Probes native process execution in a job object.
    ///
    /// # Errors
    ///
    /// Returns an error when the probe process cannot be created or waited for.
    pub fn probe(_monitor: &'static dyn Monitor) -> Result<()> {
        let executable = env::current_exe().context("locate executable for suspended job probe")?;
        let job = SandboxJob::new(None)?;
        let mut job_handle = job.as_raw();
        let mut attributes = ProcThreadAttributeList::new(1)?;
        attributes.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, &mut job_handle)?;
        let mut startup = STARTUPINFOEXW {
            StartupInfo: unsafe { mem::zeroed() },
            lpAttributeList: attributes.as_mut_ptr(),
        };
        startup.StartupInfo.cb = u32::try_from(mem::size_of_val(&startup))?;
        let process = SpawnedProcess::create_extended(
            ExtendedCommand::Probe(&executable),
            &mut startup,
            HostJob::Keep,
        )
        .map_err(BreakawayError::into_io)
        .context("create suspended process in native job")?;
        drop(attributes);
        drop(job);
        SpawnedProcess::wait_exit(&process.process).map(|_| ())
    }

    #[expect(clippy::needless_pass_by_value, reason = "platform execution contract")]
    /// Executes a launch in a job object with resource limits.
    ///
    /// # Errors
    ///
    /// Returns an error when the child process cannot be created, assigned, or
    /// supervised.
    pub fn execute(launch: LaunchRequest<'_>) -> Result<i32> {
        let job = SandboxJob::new(launch.limits)?;
        let mut job_handle = job.as_raw();
        let handles = StandardHandles::duplicate()?;
        let mut inherited_handles = handles.raw();
        let mut startup = handles.startup_info()?;
        let mut attributes = ProcThreadAttributeList::new(2)?;
        attributes.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, &mut job_handle)?;
        attributes.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &mut inherited_handles)?;
        startup.lpAttributeList = attributes.as_mut_ptr();
        let mut command_line = CommandLine::for_program(launch.tool, launch.args)
            .map_err(|error| Error::launch(launch.tool, error))?;
        let process = SpawnedProcess::create_extended(
            ExtendedCommand::Run {
                command_line: &mut command_line,
                cwd: launch.cwd,
            },
            &mut startup,
            HostJob::Keep,
        )
        .map_err(|error| Error::launch(launch.tool, error.into_io()))?;
        drop(attributes);
        drop(handles);
        job.wait(&process.process, launch.control)
            .map(u32::cast_signed)
    }
}

pub(super) struct SandboxJob {
    handle: OwnedHandle,
}

impl SandboxJob {
    pub(super) fn new(resources: Option<ResourceLimits>) -> Result<Self> {
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }

        let job = Self {
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        job.set_limits(&limits).map_err(Error::sandbox_setup)?;
        if let Some(resources) = resources {
            job.apply(resources, limits);
        }
        Ok(job)
    }

    pub(super) fn wait(&self, process: &impl AsRawHandle, control: &dyn Control) -> Result<u32> {
        let handle = process.as_raw_handle();
        loop {
            let action = control.tick();
            if !matches!(action, Ok(None)) {
                if unsafe { TerminateJobObject(self.as_raw(), 1) } == 0 {
                    return Err(Error::supervise(io::Error::last_os_error()).into());
                }
                let status = SpawnedProcess::wait_exit(process)?;
                action.map_err(Error::supervise)?;
                return Ok(status);
            }
            let timeout = u32::try_from(control.interval().as_nanos().div_ceil(1_000_000))?;
            match unsafe { WaitForSingleObject(handle, timeout) } {
                WAIT_OBJECT_0 => return SpawnedProcess::exit_code(handle),
                WAIT_TIMEOUT => {}
                WAIT_FAILED => return Err(Error::supervise(io::Error::last_os_error()).into()),
                status => {
                    return Err(
                        Error::supervise(format!("unexpected wait status: {status}")).into(),
                    );
                }
            }
        }
    }

    fn set_limits(&self, limits: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> io::Result<()> {
        let ok = unsafe {
            SetInformationJobObject(
                self.as_raw(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(limits).cast(),
                u32::try_from(mem::size_of_val(limits)).map_err(io::Error::other)?,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn apply(&self, resources: ResourceLimits, mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION) {
        if let Some(memory) = resources.memory {
            limits.JobMemoryLimit = usize::try_from(memory.bytes()).unwrap_or(usize::MAX);
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            if let Err(error) = self.set_limits(&limits) {
                tracing::warn!(%error, "cannot set job memory limit");
                limits.BasicLimitInformation.LimitFlags &= !JOB_OBJECT_LIMIT_JOB_MEMORY;
            }
        }
        if let Some(pids) = resources.pids {
            limits.BasicLimitInformation.ActiveProcessLimit =
                u32::try_from(pids.count()).unwrap_or(u32::MAX);
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            if let Err(error) = self.set_limits(&limits) {
                tracing::warn!(%error, "cannot set job process limit");
            }
        }
        if let Some(cpu) = resources.cpu
            && let Err(error) = self.set_cpu_rate(cpu.quota_per_second_us())
        {
            tracing::warn!(%error, "cannot set job CPU rate");
        }
    }

    fn set_cpu_rate(&self, quota_us: u64) -> io::Result<()> {
        // Job CPU rates are hundredths of a percent of total CPU capacity.
        let cpus =
            u64::try_from(std::thread::available_parallelism()?.get()).map_err(io::Error::other)?;
        let rate = quota_us.div_ceil(cpus * 100);
        if rate >= 10_000 {
            return Ok(());
        }
        let info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                CpuRate: u32::try_from(rate).map_err(io::Error::other)?,
            },
        };
        let ok = unsafe {
            SetInformationJobObject(
                self.as_raw(),
                JobObjectCpuRateControlInformation,
                (&raw const info).cast(),
                u32::try_from(mem::size_of_val(&info)).map_err(io::Error::other)?,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn as_raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }
}

pub(super) struct CommandLine(Vec<u16>);

impl CommandLine {
    // cmd /s strips the outer quotes and parses the rest as command text, not argv.
    pub(super) fn for_program(program: &OsStr, args: &[OsString]) -> Result<Self, &'static str> {
        if let [disable_autorun, strip_quotes, execute, command] = args
            && disable_autorun == "/d"
            && strip_quotes == "/s"
            && execute == "/c"
            && Path::new(program).file_name().is_some_and(|name| {
                name.eq_ignore_ascii_case(OsStr::new("cmd.exe"))
                    || name.eq_ignore_ascii_case(OsStr::new("cmd"))
            })
        {
            let mut out = Vec::new();
            Self::push_quoted(&mut out, program)?;
            out.extend(" /d /s /c \"".encode_utf16());
            for unit in command.encode_wide() {
                if unit == 0 {
                    return Err("command line contains an interior NUL");
                }
                out.push(unit);
            }
            out.extend([u16::from(b'"'), 0]);
            return Ok(Self(out));
        }
        Self::encode(program, args.iter().map(OsString::as_os_str))
    }
    pub(super) fn encode<'a>(
        program: &OsStr,
        args: impl IntoIterator<Item = &'a OsStr>,
    ) -> std::result::Result<Self, &'static str> {
        let mut out = Vec::new();
        Self::push_quoted(&mut out, program)?;
        for arg in args {
            out.push(u16::from(b' '));
            Self::push_quoted(&mut out, arg)?;
        }
        out.push(0);
        Ok(Self(out))
    }

    pub(super) fn as_mut_ptr(&mut self) -> *mut u16 {
        self.0.as_mut_ptr()
    }

    fn push_quoted(out: &mut Vec<u16>, arg: &OsStr) -> std::result::Result<(), &'static str> {
        let mut empty = true;
        let mut needs_quotes = false;
        for unit in arg.encode_wide() {
            if unit == 0 {
                return Err("command line contains an interior NUL");
            }
            empty = false;
            if matches!(unit, 0x20 | 0x09 | 0x0a | 0x22) {
                needs_quotes = true;
            }
        }
        if empty {
            out.extend_from_slice(&[u16::from(b'"'), u16::from(b'"')]);
            return Ok(());
        }
        if !needs_quotes {
            out.extend(arg.encode_wide());
            return Ok(());
        }

        out.push(u16::from(b'"'));
        let mut backslashes = 0;
        for unit in arg.encode_wide() {
            match unit {
                0x5c => backslashes += 1,
                0x22 => {
                    out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2 + 1));
                    out.push(u16::from(b'"'));
                    backslashes = 0;
                }
                _ => {
                    out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
                    out.push(unit);
                    backslashes = 0;
                }
            }
        }
        out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2));
        out.push(u16::from(b'"'));
        Ok(())
    }
}

pub(super) enum ExtendedCommand<'a> {
    Probe(&'a Path),
    Run {
        command_line: &'a mut CommandLine,
        cwd: &'a Path,
    },
}

#[derive(Clone, Copy)]
pub(super) enum HostJob {
    Keep,
    BreakAwayIfNeeded,
}
pub(super) enum BreakawayError {
    IncompatibleJob(io::Error),
    JobQuery(io::Error),
    Os(io::Error),
}

impl BreakawayError {
    pub(super) fn into_io(self) -> io::Error {
        match self {
            Self::IncompatibleJob(error) | Self::JobQuery(error) | Self::Os(error) => error,
        }
    }
}

pub(super) struct SpawnedProcess {
    pub(super) process: OwnedHandle,
    pub(super) thread: OwnedHandle,
}

impl SpawnedProcess {
    pub(super) unsafe fn from_raw(info: PROCESS_INFORMATION) -> Self {
        Self {
            process: unsafe { OwnedHandle::from_raw_handle(info.hProcess) },
            thread: unsafe { OwnedHandle::from_raw_handle(info.hThread) },
        }
    }

    pub(super) fn std_startup_info() -> Result<STARTUPINFOW> {
        let mut startup = unsafe { mem::zeroed::<STARTUPINFOW>() };
        startup.cb = u32::try_from(mem::size_of::<STARTUPINFOW>())?;
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        startup.hStdOutput = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        startup.hStdError = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        Ok(startup)
    }

    pub(super) fn create_extended(
        command: ExtendedCommand<'_>,
        startup_info: &mut STARTUPINFOEXW,
        host_job: HostJob,
    ) -> std::result::Result<Self, BreakawayError> {
        let path;
        let (app_ptr, command_ptr, cwd_ptr, inherit, creation_flags) = match command {
            ExtendedCommand::Probe(executable) => {
                path = executable.to_wide_nul();
                (
                    path.as_ptr(),
                    ptr::null_mut(),
                    ptr::null(),
                    0,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW,
                )
            }
            ExtendedCommand::Run { command_line, cwd } => {
                path = cwd.to_wide_nul();
                (ptr::null(), command_line.as_mut_ptr(), path.as_ptr(), 1, 0)
            }
        };
        let mut spawn = |flags: u32| -> io::Result<Self> {
            let mut info = unsafe { mem::zeroed::<PROCESS_INFORMATION>() };
            let created = unsafe {
                CreateProcessW(
                    app_ptr,
                    command_ptr,
                    ptr::null(),
                    ptr::null(),
                    inherit,
                    flags,
                    ptr::null(),
                    cwd_ptr,
                    (&raw mut *startup_info).cast(),
                    &raw mut info,
                )
            };
            if created == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(unsafe { Self::from_raw(info) })
        };

        let flags = EXTENDED_STARTUPINFO_PRESENT | creation_flags;
        match spawn(flags) {
            Ok(process) => Ok(process),
            Err(source)
                if matches!(host_job, HostJob::BreakAwayIfNeeded)
                    && OsStatus::code(&source) == Some(ERROR_ACCESS_DENIED) =>
            {
                match Self::current_in_job() {
                    Ok(true) => spawn(flags | CREATE_BREAKAWAY_FROM_JOB).map_err(|retry| {
                        if OsStatus::code(&retry) == Some(ERROR_ACCESS_DENIED) {
                            BreakawayError::IncompatibleJob(retry)
                        } else {
                            BreakawayError::Os(retry)
                        }
                    }),
                    Ok(false) => Err(BreakawayError::Os(source)),
                    Err(query_error) => Err(BreakawayError::JobQuery(query_error)),
                }
            }
            Err(source) => Err(BreakawayError::Os(source)),
        }
    }

    pub(super) fn assign_to_job(&self, job: &SandboxJob) -> Result<()> {
        if unsafe { AssignProcessToJobObject(job.as_raw(), self.process.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            unsafe {
                TerminateProcess(self.process.as_raw_handle(), 1);
            }
            return Err(Error::sandbox_setup(format!("AssignProcessToJobObject: {error}")).into());
        }
        Ok(())
    }

    pub(super) fn resume(self) -> Result<OwnedHandle> {
        if unsafe { ResumeThread(self.thread.as_raw_handle()) } == u32::MAX {
            let error = io::Error::last_os_error();
            unsafe {
                TerminateProcess(self.process.as_raw_handle(), 1);
            }
            return Err(Error::sandbox_setup(format!("ResumeThread: {error}")).into());
        }
        Ok(self.process)
    }

    pub(super) fn wait_exit(process: &impl AsRawHandle) -> Result<u32> {
        let handle = process.as_raw_handle();
        if unsafe { WaitForSingleObject(handle, INFINITE) } == WAIT_FAILED {
            return Err(Error::supervise(io::Error::last_os_error()).into());
        }
        Self::exit_code(handle)
    }

    fn exit_code(handle: HANDLE) -> Result<u32> {
        let mut exit_code = 0;
        if unsafe { GetExitCodeProcess(handle, &raw mut exit_code) } == 0 {
            return Err(Error::supervise(io::Error::last_os_error()).into());
        }

        Ok(exit_code)
    }

    pub(super) fn elevate(parameters: &str) -> Result<()> {
        let executable = env::current_exe().context("locate current landstrip executable")?;
        let executable = executable.to_wide_nul();
        let parameters = parameters.to_wide_nul();
        let verb = OsStr::new("runas").to_wide_nul();
        let mut execute = SHELLEXECUTEINFOW {
            cbSize: u32::try_from(mem::size_of::<SHELLEXECUTEINFOW>())
                .context("ShellExecute structure is too large")?,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
            hwnd: ptr::null_mut(),
            lpVerb: verb.as_ptr(),
            lpFile: executable.as_ptr(),
            lpParameters: parameters.as_ptr(),
            lpDirectory: ptr::null(),
            nShow: SW_SHOWNORMAL,
            hInstApp: ptr::null_mut(),
            lpIDList: ptr::null_mut(),
            lpClass: ptr::null(),
            hkeyClass: ptr::null_mut(),
            dwHotKey: 0,
            Anonymous: SHELLEXECUTEINFOW_0::default(),
            hProcess: ptr::null_mut(),
        };
        if unsafe { ShellExecuteExW(&raw mut execute) } == 0 {
            return Err(io::Error::last_os_error()).context("request Windows elevation");
        }
        if execute.hProcess.is_null() {
            bail!("Windows elevation returned no process handle");
        }
        let process = unsafe { OwnedHandle::from_raw_handle(execute.hProcess) };
        let exit_code = Self::wait_exit(&process).context("wait for elevated landstrip")?;
        if exit_code != 0 {
            bail!("elevated landstrip exited with status {exit_code}");
        }
        Ok(())
    }

    fn current_in_job() -> io::Result<bool> {
        let mut in_job = 0;
        if unsafe { IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &raw mut in_job) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(in_job != 0)
    }
}
