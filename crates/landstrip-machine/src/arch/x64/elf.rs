// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

/// The ELF machine identifier and architecture name.
pub const MACHINE: (u16, &str) = (goblin::elf::header::EM_X86_64, "x86-64");
