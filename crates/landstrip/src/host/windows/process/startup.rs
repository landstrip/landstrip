// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::Result;
use landstrip_sandbox::error::Error;
use std::io;
use std::marker::PhantomData;
use std::mem;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE,
    GetFileType, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{
    DeleteProcThreadAttributeList, GetCurrentProcess, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
};

pub(in crate::host::windows) struct StandardHandles {
    stdin: OwnedHandle,
    stdout: OwnedHandle,
    stderr: OwnedHandle,
}

impl StandardHandles {
    pub(in crate::host::windows) fn duplicate() -> Result<Self> {
        Ok(Self {
            stdin: Self::inheritable(io::stdin().as_raw_handle(), Direction::Input)?,
            stdout: Self::inheritable(io::stdout().as_raw_handle(), Direction::Output)?,
            stderr: Self::inheritable(io::stderr().as_raw_handle(), Direction::Output)?,
        })
    }

    pub(in crate::host::windows) fn raw(&self) -> [HANDLE; 3] {
        [
            self.stdin.as_raw_handle(),
            self.stdout.as_raw_handle(),
            self.stderr.as_raw_handle(),
        ]
    }

    pub(in crate::host::windows) fn startup_info(&self) -> Result<STARTUPINFOEXW> {
        let [stdin, stdout, stderr] = self.raw();
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = u32::try_from(mem::size_of::<STARTUPINFOEXW>())?;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = stdin;
        startup.StartupInfo.hStdOutput = stdout;
        startup.StartupInfo.hStdError = stderr;
        Ok(startup)
    }

    fn inheritable(source: HANDLE, direction: Direction) -> Result<OwnedHandle> {
        if source as isize <= 0 || !Self::is_io_file_type(unsafe { GetFileType(source) }) {
            return Self::null_handle(direction);
        }

        let process = unsafe { GetCurrentProcess() };
        let mut duplicate = ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                process,
                source,
                process,
                &raw mut duplicate,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }
        let duplicate = unsafe { OwnedHandle::from_raw_handle(duplicate) };
        if duplicate.as_raw_handle() as isize <= 0
            || !Self::is_io_file_type(unsafe { GetFileType(duplicate.as_raw_handle()) })
        {
            return Self::null_handle(direction);
        }
        Ok(duplicate)
    }

    fn null_handle(direction: Direction) -> Result<OwnedHandle> {
        const NUL: [u16; 4] = [b'N' as u16, b'U' as u16, b'L' as u16, 0];

        let security_attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(mem::size_of::<SECURITY_ATTRIBUTES>())
                .map_err(|_| Error::IntegerTooLarge)?,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        let access = match direction {
            Direction::Input => GENERIC_READ,
            Direction::Output => GENERIC_WRITE,
        };
        let handle = unsafe {
            CreateFileW(
                NUL.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &raw const security_attributes,
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        if !Self::is_io_file_type(unsafe { GetFileType(handle.as_raw_handle()) }) {
            return Err(Error::sandbox_setup("NUL did not produce an I/O handle").into());
        }
        Ok(handle)
    }

    fn is_io_file_type(file_type: u32) -> bool {
        matches!(file_type, FILE_TYPE_CHAR | FILE_TYPE_DISK | FILE_TYPE_PIPE)
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Input,
    Output,
}

pub(in crate::host::windows) struct ProcThreadAttributeList<'a> {
    // The opaque list stores native pointers, so give it word alignment.
    storage: Box<[usize]>,
    // Win32 retains pointers to attribute values until the list is deleted.
    _values: PhantomData<&'a mut ()>,
}

impl<'a> ProcThreadAttributeList<'a> {
    pub(in crate::host::windows) fn new(count: u32) -> Result<Self> {
        let mut size = 0;
        let ok =
            unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &raw mut size) };
        let code = unsafe { GetLastError() };
        if ok != 0 || code != ERROR_INSUFFICIENT_BUFFER {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }

        let mut storage = vec![0_usize; size.div_ceil(mem::size_of::<usize>())].into_boxed_slice();
        let list = storage.as_mut_ptr().cast();
        let ok = unsafe { InitializeProcThreadAttributeList(list, count, 0, &raw mut size) };
        if ok == 0 {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }

        Ok(Self {
            storage,
            _values: PhantomData,
        })
    }

    pub(in crate::host::windows) fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }

    pub(in crate::host::windows) fn update<T>(
        &mut self,
        attribute: u32,
        value: &'a mut T,
    ) -> Result<()> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                attribute as usize,
                (&raw mut *value).cast(),
                mem::size_of::<T>(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttributeList<'_> {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) };
    }
}
