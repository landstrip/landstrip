// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg_attr(target_arch = "aarch64", path = "arm64/elf.rs")]
#[cfg_attr(target_arch = "x86_64", path = "x64/elf.rs")]
pub(crate) mod elf;
