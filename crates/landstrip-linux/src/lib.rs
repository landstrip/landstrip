// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Shared Linux kernel interfaces: path walks, mediation, namespaces, and
//! process supervision used by the container and KVM sandboxes.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

pub mod dbus;
pub mod denial;
pub mod errno;
pub mod instance;
pub mod mediation;
pub mod mutations;
pub mod namespace;
pub mod native;
pub mod path_resolution;
pub mod placement;
pub mod process;
pub mod remote_memory;
pub mod signals;
pub mod sockaddr;
pub mod supervision;
