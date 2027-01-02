// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! OS-specific sandbox implementations that enforce a lowered policy.
//!
//! The CLI uses the same sandbox operations on every target.

#[cfg(target_os = "macos")]
mod apple;
#[cfg(not(any(linux_supported, target_os = "macos", target_os = "windows")))]
mod fallback;
#[cfg(linux_supported)]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use apple::Native;
#[cfg(not(any(linux_supported, target_os = "macos", target_os = "windows")))]
pub(crate) use fallback::Native;
#[cfg(linux_supported)]
pub(crate) use linux::{MachineShield, Native};
#[cfg(target_os = "windows")]
pub(crate) use windows::{
    Management, Native, Pipe, RESTRICTED_USER_RUNNER, WindowsCommand, Worker,
};

/// The sandboxes of this platform.
pub(crate) struct Host;
