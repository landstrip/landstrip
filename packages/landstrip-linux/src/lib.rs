// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Shared Linux kernel interfaces: path walks, mediation, namespaces, and
//! process supervision used by the container and KVM sandboxes.

#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod host;

pub use host::linux::{
    dbus, denial, errno, instance, mediation, mutations, namespace, native, path_resolution,
    placement, process, remote_memory, signals, sockaddr, supervision,
};
