// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

fn main() {
    cfg_aliases::cfg_aliases! {
        linux_supported: {
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
        },
    }
}
