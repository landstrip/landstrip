// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{ProbeError, ProbeResult};
use serde::{Deserialize, Serialize};
use std::{io, ptr};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryProbe {
    bytes: usize,
}

impl MemoryProbe {
    pub fn run(&self) -> ProbeResult {
        commit(self.bytes)
    }
}

fn commit(bytes: usize) -> ProbeResult {
    let flags = MEM_COMMIT | MEM_RESERVE;
    let ptr = unsafe { VirtualAlloc(ptr::null(), bytes, flags, PAGE_READWRITE) };
    if ptr.is_null() {
        return Err(ProbeError::Denied(io::Error::last_os_error()));
    }
    if unsafe { VirtualFree(ptr, 0, MEM_RELEASE) } == 0 {
        return Err(ProbeError::Broken(io::Error::last_os_error()));
    }
    Ok(())
}
