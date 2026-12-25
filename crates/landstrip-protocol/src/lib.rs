// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The Varlink boundary. Domain errors retain their sources until this point;
//! only wire types own serialized diagnostics.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

mod client;
pub mod diagnostics;
pub mod failure;
pub mod frame;
pub mod interfaces;
pub mod jobs;
pub mod launch;
pub mod monitor;
pub mod outcome;
pub mod parameters;
pub mod policy;
#[cfg(unix)]
pub mod socket;
pub mod windows;

/// The address of a Varlink service: a socket path.
#[cfg(unix)]
pub type Endpoint = std::path::Path;
/// The address of a Varlink service: a bare pipe name.
#[cfg(windows)]
pub type Endpoint = str;
