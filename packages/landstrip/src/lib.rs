// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

//! Sandbox library: policy loading and lowering, platform enforcement, and
//! structured outcomes and traps.

mod cli;
pub use cli::execute;
pub(crate) mod error;
pub(crate) mod outcome;
pub(crate) mod paths;
pub(crate) mod platform;
pub(crate) mod policy;
#[cfg(feature = "selftest")]
pub(crate) mod selftest;
pub(crate) mod trap;
#[cfg(unix)]
pub(crate) mod trap_fd;
