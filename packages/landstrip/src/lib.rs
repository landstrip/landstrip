// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

//! Sandbox library: policy loading and lowering, platform enforcement, and
//! structured Varlink replies and monitor calls.

#[cfg(linux_supported)]
mod arch;
mod cli;
pub use cli::execute;
pub(crate) mod error;
pub(crate) mod host;
pub(crate) mod jobs;
pub(crate) mod launch;
pub(crate) mod paths;
pub(crate) mod policy;
pub(crate) mod protocol;
mod random;
#[cfg(feature = "selftest")]
pub(crate) mod selftest;
#[cfg(any(linux_supported, windows))]
pub(crate) mod sync;

/// Handle a private KVM broker or reaper invocation before parsing CLI options.
#[cfg(linux_supported)]
#[doc(hidden)]
pub fn run_broker() {
    if let Some(result) = host::resume_if_requested() {
        std::process::exit(result.unwrap_or_else(|error| {
            eprintln!("broker restart: {error:#}");
            127
        }));
    }
}
