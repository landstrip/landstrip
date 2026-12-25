// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

//! Sandbox launcher: the command line, jobs, the Varlink service, and platform
//! enforcement.

#[cfg(linux_supported)]
mod arch;
mod cli;
pub use cli::execute;
pub(crate) mod host;
pub(crate) mod jobs;
#[cfg(feature = "selftest")]
pub(crate) mod selftest;
#[cfg(any(linux_supported, target_os = "macos", windows))]
mod service;

/// Handle a private KVM broker or reaper invocation before parsing CLI options.
#[cfg(linux_supported)]
#[doc(hidden)]
pub fn run_broker() {
    if let Some(result) =
        host::MachineShield::resume_if_requested(&landstrip_protocol::monitor::Varlink)
    {
        std::process::exit(result.unwrap_or_else(|error| {
            eprintln!("broker restart: {error:#}");
            127
        }));
    }
}
