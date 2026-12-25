// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Access policies that every Landstrip sandbox backend enforces.

#![deny(clippy::all)]
#![deny(clippy::pedantic)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::todo, clippy::unimplemented, clippy::unreachable)]

pub mod error;
pub mod paths;
pub mod policy;
pub mod resources;
pub mod sync;
