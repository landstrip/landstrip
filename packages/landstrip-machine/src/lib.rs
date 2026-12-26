// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! KVM machine sandbox backend for Landstrip.
//!
//! The payload runs unprivileged in a kernel-less x86-64 or AArch64 guest of
//! the host architecture. Trapped syscalls exit to the VMM, where a broker
//! resolves paths and checks socket endpoints and datagram destinations before
//! forwarding them to the host kernel. Calls that reach files or the network
//! without a brokered path -- `io_uring` and the mount family -- fail with
//! `EPERM`, and the x86-64 x32 ABI is rejected.
//!
//! The payload has its own user, PID, and mount namespaces with a private
//! `/proc`; the privileged layout is mapped supervisor-only.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod arch;
mod host;

pub use host::linux::{MachineShield, fds, memory, network, payload, policy, service, vm};
