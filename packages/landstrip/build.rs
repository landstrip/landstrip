// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::{env, path::Path, process::Command};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    cfg_aliases::cfg_aliases! {
        linux_supported: {
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
        },
    }
    if cfg!(feature = "appimage")
        && env::var("CARGO_CFG_TARGET_OS")? == "linux"
        && env::var("CARGO_CFG_TARGET_ENV")? == "gnu"
    {
        // Only the host loads the AppImage's OpenSSL DSOs. The broker must
        // restart without a library search path or an environment.
        println!("cargo::rustc-link-arg-bin=landstrip=-Wl,-rpath,$ORIGIN/../lib");
        println!(
            "cargo::rustc-link-arg-bin=landstrip=-Wl,--push-state,--no-as-needed,-lssl,--pop-state"
        );

        // GNU ld can retain OpenSSL dependencies from discarded host code.
        // Rust's bundled LLD evaluates --as-needed after section collection.
        let output = Command::new(env::var_os("RUSTC").ok_or("missing RUSTC")?)
            .args(["--print", "target-libdir"])
            .output()?;
        if !output.status.success() {
            return Err("cannot locate the Rust host toolchain".into());
        }
        let libdir = std::str::from_utf8(&output.stdout)?.trim();
        let drivers = Path::new(libdir).with_file_name("bin").join("gcc-ld");
        if !drivers.join("ld.lld").is_file() {
            return Err("the AppImage broker requires Rust's bundled ld.lld".into());
        }
        println!(
            "cargo::rustc-link-arg-bin=landstrip-broker=-B{}/",
            drivers.display()
        );
        println!("cargo::rustc-link-arg-bin=landstrip-broker=-fuse-ld=lld");
    }
    Ok(())
}
