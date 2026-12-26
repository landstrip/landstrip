// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Per-user Varlink listener with cancellable, overlapped pipe I/O.

use super::win32::{OsStatus, OwnedSecurityDescriptor, ProcessToken, ToWideNul};
use anyhow::{Context, Result};
use landstrip_sandbox::sync::MutexExt;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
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
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, PeekNamedPipe,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

const IDLE_MS: u32 = 5_000;

trait PipeErrorExt {
    fn peer_closed(&self) -> bool;
}

impl PipeErrorExt for io::Error {
    fn peer_closed(&self) -> bool {
        matches!(
            OsStatus::code(self),
            Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
        )
    }
}

struct Event(OwnedHandle);

impl Event {
    fn new() -> io::Result<Self> {
        // SAFETY: create an unnamed manual-reset event without inheritance.
        let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful call returned a new, owned handle.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    fn set(&self) -> io::Result<()> {
        if unsafe { SetEvent(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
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

struct Shutdown(Event);

impl Shutdown {
    fn register() -> io::Result<Self> {
        let mut stop = STOP.lock_ignore_poison();
        if stop.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let event = Event::new()?;
        let signal = event.0.try_clone()?;
        if unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        *stop = Some(signal);
        Ok(Self(event))
    }

    fn requested(&self) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.0.raw(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn wait(&self, ready: &Event, timeout: u32) -> io::Result<()> {
        let events = [self.0.raw(), ready.raw()];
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

/// A per-user Windows named pipe listener and client stream.
pub struct Pipe {
    handle: OwnedHandle,
    ready: Event,
    shutdown: Arc<Shutdown>,
    read_deadline: Instant,
    last_write: Option<Instant>,
}

struct Listener {
    name: Vec<u16>,
    descriptor: OwnedSecurityDescriptor,
    shutdown: Arc<Shutdown>,
    max_clients: u16,
}

impl Listener {
    fn new(name: &str, max_clients: u16) -> io::Result<Self> {
        let sid = ProcessToken::current(TOKEN_QUERY)?.user_sid_string()?;
        Ok(Self {
            name: format!(r"\\.\pipe\{name}").to_wide_nul(),
            descriptor: OwnedSecurityDescriptor::from_sddl(format!("D:P(A;;GA;;;{sid})"))?,
            shutdown: Arc::new(Shutdown::register()?),
            max_clients,
        })
    }

    fn open(&self, first: bool) -> io::Result<Pipe> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: self.descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        let mut mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let ready = Event::new()?;
        // SAFETY: the NUL-terminated name and the security descriptor behind
        // attributes remain live for the duration of CreateNamedPipeW.
        let handle = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                u32::from(self.max_clients) + 1,
                64 * 1024,
                64 * 1024,
                0,
                &raw const attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Pipe {
            // SAFETY: the checked pipe handle has not been transferred.
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
            ready,
            shutdown: Arc::clone(&self.shutdown),
            read_deadline: Instant::now(),
            last_write: None,
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown.0.set() {
            tracing::warn!(%error, "stop pipe clients");
        }
    }
}

impl Pipe {
    /// Returns a probe that reports whether the pipe peer has disconnected.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe handle cannot be cloned.
    pub fn disconnect_probe(
        &self,
    ) -> io::Result<impl Fn() -> io::Result<bool> + Send + Sync + 'static> {
        let handle = self.handle.try_clone()?;
        let shutdown = Arc::clone(&self.shutdown);
        Ok(move || {
            if shutdown.requested()? {
                return Ok(true);
            }
            let mut available = 0;
            if unsafe {
                PeekNamedPipe(
                    handle.as_raw_handle(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    &raw mut available,
                    ptr::null_mut(),
                )
            } != 0
            {
                return Ok(false);
            }
            let error = io::Error::last_os_error();
            if error.peer_closed() {
                Ok(true)
            } else {
                Err(error)
            }
        })
    }

    /// Sets the deadline for the next read.
    pub fn set_read_deadline(&mut self, deadline: Instant) {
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
            hEvent: self.ready.raw(),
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
            Err(error) if error.peer_closed() => {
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

impl Pipe {
    /// Serve a validated bare pipe name until Ctrl+C.
    ///
    /// # Errors
    ///
    /// Returns an error if the pipe cannot be created or accepted.
    pub fn serve(
        name: &str,
        max_clients: u16,
        handle: impl Fn(&mut Pipe) -> io::Result<()> + Send + Sync + 'static,
    ) -> Result<()> {
        thread::scope(|scope| {
            let listener = Listener::new(name, max_clients)?;
            let mut pipe = listener
                .open(true)
                .with_context(|| format!("listen on pipe {name}"))?;
            let mut clients: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
            loop {
                // SAFETY: transfer owns the operation until the connection completes.
                let connected = pipe.transfer(INFINITE, |handle, operation| unsafe {
                    ConnectNamedPipe(handle, operation)
                });
                if pipe.shutdown.requested()? {
                    return Ok(());
                }
                if let Err(error) = connected {
                    if error.peer_closed() {
                        pipe.disconnect().context("disconnect a pipe client")?;
                        continue;
                    }
                    if OsStatus::code(&error) != Some(ERROR_PIPE_CONNECTED) {
                        return Err(error).context("accept a pipe client");
                    }
                }
                clients.retain(|client| !client.is_finished());
                if clients.len() == usize::from(max_clients) {
                    pipe.disconnect().context("disconnect a pipe client")?;
                    continue;
                }
                let next = listener.open(false).context("create a pipe instance")?;
                let mut client = std::mem::replace(&mut pipe, next);
                let handle = &handle;
                let worker = thread::Builder::new().spawn_scoped(scope, move || {
                    match catch_unwind(AssertUnwindSafe(|| handle(&mut client))) {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::debug!(%error, "service client failed"),
                        Err(_) => tracing::error!("service client panicked"),
                    }
                    if let Err(error) = client.disconnect() {
                        tracing::debug!(%error, "disconnect a pipe client");
                    }
                });
                match worker {
                    Ok(client) => clients.push(client),
                    Err(error) => tracing::warn!(%error, "start service client"),
                }
            }
        })
    }
}
