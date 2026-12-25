// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

/// Fill the entire buffer with host randomness or return the provider error.
pub(crate) fn fill(buffer: &mut [u8]) -> anyhow::Result<()> {
    getrandom::fill(buffer)?;
    Ok(())
}
