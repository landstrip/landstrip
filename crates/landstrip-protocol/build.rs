// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(linux_supported)");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && matches!(
            std::env::var("CARGO_CFG_TARGET_ARCH").as_deref(),
            Ok("aarch64" | "x86_64")
        )
    {
        println!("cargo::rustc-cfg=linux_supported");
    }
}
