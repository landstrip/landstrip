// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Landlock and seccomp mediation on the host kernel.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod host;

pub use host::linux::{
    Activation, ContainerHost, ContainerShield, Layer, PrivateLaunch, QueryDecision, error,
    network, process, procfs, supervise,
};
