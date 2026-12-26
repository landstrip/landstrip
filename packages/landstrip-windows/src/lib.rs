// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Windows `AppContainer` and restricted-user sandbox backend for Landstrip.

#![cfg(target_os = "windows")]

mod host;

pub use host::windows::{
    AppContainer, Management, Native, Pipe, RESTRICTED_USER_RUNNER, RestrictedUser, WindowsCommand,
    Worker,
};
