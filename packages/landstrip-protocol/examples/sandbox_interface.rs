// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[path = "../src/failure/schema.rs"]
mod schema;

use anyhow::{Context, bail, ensure};
use std::{
    env,
    fmt::Write as _,
    fs,
    io::{self, Write},
    path::Path,
};

macro_rules! failure_signatures {
    ($(
        $name:ident(
            $(? $optional:ident: $optional_type:ident,)*
            $($field:ident: $ty:ident),*
        )
    ),* $(,)?) => {
        const ERRORS: &[(&str, &[&str])] = &[
            $(
                (stringify!($name), &[
                    $(concat!(stringify!($optional), ": ?", stringify!($optional_type)),)*
                    $(concat!(stringify!($field), ": ", stringify!($ty)),)*
                ]),
            )*
        ];
    };
}

schema::failure!(failure_signatures);

fn main() -> anyhow::Result<()> {
    let mut args = env::args_os().skip(1);
    let check = match (args.next().as_deref(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--check" => true,
        _ => bail!("usage: sandbox_interface [--check]"),
    };

    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("varlink/io.github.landstrip.Sandbox.varlink");
    let interface =
        fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let start = interface
        .find("\nerror ")
        .context("Sandbox interface has no error declarations")?
        + 1;
    let (prefix, suffix) = interface.split_at(start);
    let mut errors = String::new();
    for (name, fields) in ERRORS {
        writeln!(errors, "error {name}({})", fields.join(", "))?;
    }

    if check {
        ensure!(
            suffix == errors,
            "Sandbox Varlink errors are out of date; see packages/landstrip/README.md"
        );
    } else {
        let mut output = io::stdout().lock();
        output.write_all(prefix.as_bytes())?;
        output.write_all(errors.as_bytes())?;
        output.flush()?;
    }
    Ok(())
}
