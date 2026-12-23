// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Per-user Varlink listener with cancellable, overlapped pipe I/O.
use super::win32::{OsStatus, OwnedSecurityDescriptor, ProcessToken, ToWideNul};
use crate::sync::MutexExt;
use anyhow::{Context, Result};
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_NOT_FOUND, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Console::{CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

const IDLE_MS: u32 = 5_000;

fn event() -> io::Result<OwnedHandle> {
    // SAFETY: create an unnamed manual-reset event without inheritance.
    let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call returned a new, owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

// The console callback runs on another thread, possibly during unregistration.
// Keep its copy of the handle alive until it has finished signaling the event.
static STOP: Mutex<Option<OwnedHandle>> = Mutex::new(None);

unsafe extern "system" fn on_ctrl(event: u32) -> i32 {
    if event != CTRL_C_EVENT {
        return 0;
    }
    let stop = STOP.lock_ignore_poison();
    match stop.as_ref() {
        Some(handle) => unsafe { SetEvent(handle.as_raw_handle()) },
        None => 0,
    }
}

struct Shutdown(OwnedHandle);

impl Shutdown {
    fn register() -> io::Result<Self> {
        let mut stop = STOP.lock_ignore_poison();
        if stop.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let handle = event()?;
        let signal = handle.try_clone()?;
        if unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        *stop = Some(signal);
        Ok(Self(handle))
    }

    fn requested(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn wait(&self, ready: &OwnedHandle, timeout: u32) -> io::Result<()> {
        let events = [self.0.as_raw_handle(), ready.as_raw_handle()];
        match unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, timeout) } {
            WAIT_OBJECT_0 => Err(io::ErrorKind::ConnectionAborted.into()),
            status if status == WAIT_OBJECT_0 + 1 => Ok(()),
            WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
            WAIT_FAILED => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected pipe wait status")),
        }
    }
}

impl Drop for Shutdown {
    fn drop(&mut self) {
        if unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 0) } == 0 {
            tracing::warn!(error = %io::Error::last_os_error(), "remove console handler");
        }
        *STOP.lock_ignore_poison() = None;
    }
}

pub(crate) struct Pipe {
    handle: OwnedHandle,
    ready: OwnedHandle,
    shutdown: Shutdown,
    read_deadline: Instant,
    last_write: Option<Instant>,
}

impl Pipe {
    fn bind(name: &str) -> io::Result<Self> {
        let sid = ProcessToken::current(TOKEN_QUERY)?.user_sid_string()?;
        let descriptor = OwnedSecurityDescriptor::from_sddl(format!("D:P(A;;GA;;;{sid})"))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        let name = format!(r"\\.\pipe\{name}").to_wide_nul();
        let shutdown = Shutdown::register()?;
        let ready = event()?;
        // SAFETY: the NUL-terminated name and the security descriptor behind
        // attributes remain live for the duration of CreateNamedPipeW.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &raw const attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: the checked pipe handle has not been transferred.
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
            ready,
            shutdown,
            read_deadline: Instant::now(),
            last_write: None,
        })
    }

    pub(crate) fn set_read_deadline(&mut self, deadline: Instant) {
        self.read_deadline = deadline;
    }

    fn transfer(
        &mut self,
        timeout: u32,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        // Also interrupt clients whose requests always complete synchronously.
        if self.shutdown.requested()? {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let handle = self.handle.as_raw_handle();
        let mut operation = OVERLAPPED {
            hEvent: self.ready.as_raw_handle(),
            ..Default::default()
        };
        let mut interrupted = None;
        if start(handle, &raw mut operation) == 0 {
            let error = io::Error::last_os_error();
            if OsStatus::code(&error) != Some(ERROR_IO_PENDING) {
                return Err(error);
            }
            interrupted = self.shutdown.wait(&self.ready, timeout).err();
            if interrupted.is_some() && unsafe { CancelIoEx(handle, &raw const operation) } == 0 {
                let error = io::Error::last_os_error();
                if OsStatus::code(&error) != Some(ERROR_NOT_FOUND) {
                    interrupted = Some(error);
                }
            }
        }
        // SAFETY: Reap even a cancelled operation before releasing its stack
        // storage or the caller's buffer. Completion can race cancellation.
        let mut bytes = 0;
        if unsafe { GetOverlappedResult(handle, &raw const operation, &raw mut bytes, 1) } == 0 {
            return Err(interrupted.unwrap_or_else(io::Error::last_os_error));
        }
        Ok(bytes as usize)
    }

    fn receive(&mut self, data: &mut [u8], timeout: u32) -> io::Result<usize> {
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: transfer waits for completion while data is exclusively borrowed.
        match self.transfer(timeout, |handle, operation| unsafe {
            ReadFile(handle, data.as_mut_ptr(), size, ptr::null_mut(), operation)
        }) {
            Err(error)
                if matches!(
                    OsStatus::code(&error),
                    Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
                ) =>
            {
                self.last_write = None;
                Ok(0)
            }
            result => result,
        }
    }

    fn disconnect(&mut self) -> io::Result<()> {
        // DisconnectNamedPipe discards unread replies. If the handler returned
        // before EOF, give the peer the remaining idle interval to read and
        // close. FlushFileBuffers would wait indefinitely for a stalled peer.
        if let Some(sent) = self.last_write.take() {
            let deadline = sent + Duration::from_millis(IDLE_MS.into());
            let mut discard = [0; 4096];
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                let timeout = u32::try_from(left.as_millis()).map_err(io::Error::other)?;
                match self.receive(&mut discard, timeout) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) => {
                        tracing::debug!(%error, "wait for pipe client to close");
                        break;
                    }
                }
            }
        }
        // On shutdown close the server handle without discarding queued data.
        if self.shutdown.requested()? {
            return Ok(());
        }
        if unsafe { DisconnectNamedPipe(self.handle.as_raw_handle()) } == 0 {
            let error = io::Error::last_os_error();
            if OsStatus::code(&error) != Some(ERROR_PIPE_NOT_CONNECTED) {
                return Err(error);
            }
        }
        Ok(())
    }
}

impl Read for Pipe {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let left = self
            .read_deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        let timeout = u32::try_from(left.as_millis() + 1).map_err(io::Error::other)?;
        self.receive(data, timeout)
    }
}

impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: transfer keeps the operation and the input slice live until completion.
        let written = self.transfer(IDLE_MS, |handle, operation| unsafe {
            WriteFile(handle, data.as_ptr(), size, ptr::null_mut(), operation)
        })?;
        self.last_write = Some(Instant::now());
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serve one client at a time on a validated bare pipe name until Ctrl+C.
pub(crate) fn serve_pipe(
    name: &str,
    mut handle: impl FnMut(&mut Pipe) -> io::Result<()>,
) -> Result<()> {
    let mut pipe = Pipe::bind(name).with_context(|| format!("listen on pipe {name}"))?;
    loop {
        // SAFETY: transfer owns the operation until the connection completes.
        let connected = pipe.transfer(INFINITE, |handle, operation| unsafe {
            ConnectNamedPipe(handle, operation)
        });
        if pipe.shutdown.requested()? {
            return Ok(());
        }
        match connected {
            Err(error) if OsStatus::code(&error) == Some(ERROR_NO_DATA) => {}
            Err(error) if OsStatus::code(&error) != Some(ERROR_PIPE_CONNECTED) => {
                return Err(error).context("accept a pipe client");
            }
            _ => {
                if let Err(error) = handle(&mut pipe) {
                    tracing::debug!(%error, "service client failed");
                }
            }
        }
        pipe.disconnect().context("disconnect a pipe client")?;
    }
}
