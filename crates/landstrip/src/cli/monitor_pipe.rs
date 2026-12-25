// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use landstrip_protocol::monitor::Varlink;
use landstrip_sandbox::monitor::{Event, Monitor};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NOT_FOUND, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_WRITE_DATA, SECURITY_IDENTIFICATION, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::CreateEventW;

const WRITE_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(super) struct MonitorPipe(OwnedHandle);

impl MonitorPipe {
    pub(super) fn connect(name: &str) -> io::Result<Self> {
        let file = OpenOptions::new()
            .access_mode(FILE_WRITE_DATA)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(format!(r"\\.\pipe\{name}"))?;
        Ok(Self(file.into()))
    }

    /// Sends one event to the monitor, or to standard error without one.
    pub(super) fn emit(pipe: Option<&Self>, event: &Event<'_>) {
        let sent = Varlink.encode(event).and_then(|record| match pipe {
            Some(pipe) => pipe.write_frame(record.as_bytes()),
            None => io::stderr().lock().write_all(record.as_bytes()),
        });
        if let Err(error) = sent {
            eprintln!("landstrip: write monitor call: {error}");
        }
    }

    fn timeout() -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, "monitor pipe write timed out")
    }

    fn write_frame(&self, mut frame: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + WRITE_TIMEOUT;
        // SAFETY: Null arguments request an unnamed, non-inheritable event.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW returned a valid handle owned by this process.
        let event = unsafe { OwnedHandle::from_raw_handle(event) };

        while !frame.is_empty() {
            if Instant::now() >= deadline {
                return Err(Self::timeout());
            }
            let written = self.write_chunk(frame, event.as_handle(), deadline)?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            frame = frame
                .get(written as usize..)
                .ok_or(io::ErrorKind::InvalidData)?;
        }
        Ok(())
    }

    fn write_chunk(
        &self,
        bytes: &[u8],
        event: BorrowedHandle<'_>,
        deadline: Instant,
    ) -> io::Result<u32> {
        let len = u32::try_from(bytes.len()).map_err(io::Error::other)?;
        let handle = self.0.as_raw_handle();
        let mut operation = OVERLAPPED {
            hEvent: event.as_raw_handle(),
            ..Default::default()
        };
        // SAFETY: The handle is overlapped. The buffer, operation and private
        // manual-reset event live until the write either fails to start or completes.
        let started = unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                len,
                ptr::null_mut(),
                &raw mut operation,
            )
        };
        if started == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
                return Err(error);
            }
        }

        let mut written = 0;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: This queries the write above while all its resources remain live.
        let completed = unsafe {
            GetOverlappedResultEx(handle, &raw const operation, &raw mut written, timeout, 0)
        };
        if completed != 0 {
            return Ok(written);
        }

        let error = io::Error::last_os_error();
        // SAFETY: This requests cancellation of only the write issued above.
        let canceled = unsafe { CancelIoEx(handle, &raw const operation) };
        let cancel_error = (canceled == 0).then(io::Error::last_os_error);
        // SAFETY: Whether cancellation won the race or not, wait for terminal
        // completion on the private event before releasing the operation or buffer.
        unsafe { GetOverlappedResult(handle, &raw const operation, &raw mut written, 1) };
        if let Some(cancel_error) = cancel_error
            && cancel_error.raw_os_error() != Some(ERROR_NOT_FOUND.cast_signed())
        {
            tracing::debug!(error = %cancel_error, "cancel monitor pipe write");
        }
        match error.raw_os_error().map(i32::cast_unsigned) {
            Some(WAIT_TIMEOUT | ERROR_IO_INCOMPLETE) => Err(Self::timeout()),
            _ => Err(error),
        }
    }
}
