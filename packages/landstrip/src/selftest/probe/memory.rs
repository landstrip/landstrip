// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{ProbeError, ProbeResult};
use std::{io, ptr};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

pub(super) fn commit(bytes: usize) -> ProbeResult {
    let ptr = unsafe { VirtualAlloc(ptr::null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if ptr.is_null() {
        return Err(ProbeError::Denied(io::Error::last_os_error()));
    }
    if unsafe { VirtualFree(ptr, 0, MEM_RELEASE) } == 0 {
        return Err(ProbeError::Broken(io::Error::last_os_error()));
    }
    Ok(())
}
