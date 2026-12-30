// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

fn main() -> anyhow::Result<()> {
    #[cfg(linux_supported)]
    landstrip::run_broker();
    anyhow::bail!("expected a private Linux KVM broker command");
}
