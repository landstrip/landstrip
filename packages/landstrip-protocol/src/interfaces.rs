// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! The published definitions of the interfaces that the service implements.

pub const ATTESTATION: &str = include_str!("../varlink/io.github.landstrip.Attestation.varlink");
pub const DIAGNOSTICS: &str = include_str!("../varlink/io.github.landstrip.Diagnostics.varlink");
pub const JOBS: &str = include_str!("../varlink/io.github.landstrip.Jobs.varlink");
pub const POLICY: &str = include_str!("../varlink/io.github.landstrip.Policy.varlink");
pub const WINDOWS: &str = include_str!("../varlink/io.github.landstrip.Windows.varlink");
