// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_arch = "x86_64")]
mod x64;
#[cfg(target_arch = "x86_64")]
pub(super) use x64::MUTATIONS;

#[cfg(target_arch = "aarch64")]
super::mutations::mutations! {
    pub(super) static MUTATIONS;
}
