// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Access policies that every Landstrip sandbox backend enforces, and the
//! interfaces between a backend and its launcher.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

pub mod control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod descriptors;
pub mod error;
pub mod launch;
pub mod monitor;
pub mod paths;
#[cfg(linux_supported)]
pub mod placement;
pub mod policy;
pub mod resources;
pub mod shield;
pub mod sync;
pub mod windows;
