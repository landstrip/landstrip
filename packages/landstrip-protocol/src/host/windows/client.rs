// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::ReplyBudget;
use crate::Endpoint;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_READ_DATA, FILE_WRITE_DATA, ReadFile, SECURITY_IDENTIFICATION,
    WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

fn open(endpoint: &Endpoint, flags: u32) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .custom_flags(flags)
        .open(format!(r"\\.\pipe\{endpoint}"))
}

pub(super) fn connect(endpoint: &Endpoint) -> io::Result<File> {
    open(endpoint, 0)
}

pub(super) struct TimedStream {
    file: File,
    event: OwnedHandle,
}

impl TimedStream {
    pub(super) fn connect(endpoint: &Endpoint) -> io::Result<Self> {
        let file = open(endpoint, FILE_FLAG_OVERLAPPED)?;
        // SAFETY: Null arguments request an unnamed, non-inheritable event.
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW returned a valid handle owned by this process.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self { file, event })
    }

    pub(super) fn send(mut self, request: &[u8], timeout: Duration) -> io::Result<impl Read> {
        self.write_all(request)?;
        Ok(ReplyReader {
            stream: self,
            budget: ReplyBudget::new(timeout),
        })
    }

    fn transfer(
        &mut self,
        budget: Option<&ReplyBudget>,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
    ) -> io::Result<usize> {
        let handle = self.file.as_raw_handle();
        let event = self.event.as_raw_handle();
        let mut operation = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        let operation = &raw mut operation;
        if start(handle, operation) == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
                return Err(error);
            }
            let mut pending = Pending {
                handle,
                operation,
                cancel: true,
            };
            loop {
                let millis = match budget {
                    Some(budget) => u32::try_from(budget.wait_millis()?)
                        .unwrap_or(INFINITE - 1)
                        .min(INFINITE - 1),
                    None => INFINITE,
                };
                // SAFETY: The private manual-reset event belongs to this operation.
                match unsafe { WaitForSingleObject(event, millis) } {
                    WAIT_OBJECT_0 => {
                        pending.cancel = false;
                        break;
                    }
                    WAIT_TIMEOUT => {}
                    WAIT_FAILED => return Err(io::Error::last_os_error()),
                    _ => return Err(io::ErrorKind::Other.into()),
                }
            }
        }
        let mut count = 0;
        // SAFETY: The operation, event, and buffer remain live through completion.
        if unsafe { GetOverlappedResult(handle, operation, &raw mut count, 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(count as usize)
    }
}

struct Pending {
    handle: HANDLE,
    operation: *const OVERLAPPED,
    cancel: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.cancel {
            let mut count = 0;
            // SAFETY: Only cancel this operation and reap it before releasing any
            // resources, even if it completed just before cancellation.
            unsafe {
                CancelIoEx(self.handle, self.operation);
                GetOverlappedResult(self.handle, self.operation, &raw mut count, 1);
            }
        }
    }
}

impl Write for TimedStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: transfer does not return until the write either failed to
        // start or completed. No reply budget applies to the request write.
        self.transfer(None, |handle, operation| unsafe {
            WriteFile(handle, data.as_ptr(), size, ptr::null_mut(), operation)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ReplyReader {
    stream: TimedStream,
    budget: ReplyBudget,
}

impl Read for ReplyReader {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.budget.remaining()?;
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: transfer keeps the operation and the exclusive buffer live
        // until the read fails to start or completes, even after cancellation.
        let result = self
            .stream
            .transfer(Some(&self.budget), |handle, operation| unsafe {
                ReadFile(handle, data.as_mut_ptr(), size, ptr::null_mut(), operation)
            });
        self.budget.remaining()?;
        match result {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            result => result,
        }
    }
}
