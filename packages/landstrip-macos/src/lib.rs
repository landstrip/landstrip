// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! macOS Seatbelt sandbox backend for Landstrip.

#![cfg(target_os = "macos")]

mod host;

pub use host::apple::{Native, Seatbelt};
