// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! `io.github.landstrip.Diagnostics`: the host check of `landstrip doctor`.

mod probe;

use super::{parameter, write_frame};
use crate::host::NativeSandbox;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::io::BufRead;
use std::process::Command;
use std::time::Duration;
use varlink::{Call, CallTrait, Interface, Reply};

const INTERFACE: &str = "io.github.landstrip.Diagnostics";
const DOCTOR: &str = "io.github.landstrip.Diagnostics.Doctor";
const DOCTOR_FAILED: &str = "io.github.landstrip.Diagnostics.DoctorFailed";
const DESCRIPTION: &str = include_str!("../../../varlink/io.github.landstrip.Diagnostics.varlink");
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct ProbeReply {
    continues: Option<bool>,
    error: Option<String>,
    parameters: Option<ProbeParameters>,
}

#[derive(Deserialize)]
struct ProbeParameters {
    ok: Option<bool>,
    diagnostic: Option<Diagnostic>,
    message: Option<String>,
}

#[derive(Deserialize)]
struct Diagnostic {
    message: String,
}

pub(super) struct Diagnostics(pub(super) Option<NativeSandbox>);

impl Diagnostics {
    fn probe(&self) -> Result<Vec<u8>> {
        #[cfg(linux_supported)]
        let exe = "/proc/self/exe";
        #[cfg(not(linux_supported))]
        let exe = std::env::current_exe().context("locate landstrip executable")?;
        // Namespace probes require a fresh single-threaded process.
        let mut command = Command::new(exe);
        command
            .arg("doctor")
            .args(self.0.iter().flat_map(|sandbox| sandbox.shield.cli_args()));
        let (status, output) = probe::capture(&mut command, PROBE_TIMEOUT)?;
        let frame = output
            .strip_suffix(b"\0")
            .with_context(|| format!("doctor returned no complete reply ({status})"))?;
        let frame = std::str::from_utf8(frame).context("decode landstrip doctor reply as UTF-8")?;
        let reply: ProbeReply =
            serde_json::from_str(frame).context("decode landstrip doctor reply")?;
        ensure!(
            reply.continues != Some(true),
            "doctor returned a non-final reply"
        );
        if let Some(error) = reply.error {
            if let Some(message) = reply.parameters.and_then(|params| {
                params
                    .diagnostic
                    .map(|diagnostic| diagnostic.message)
                    .or(params.message)
            }) {
                bail!("{error}: {message}");
            }
            bail!("{error}");
        }
        let ok = reply
            .parameters
            .and_then(|params| params.ok)
            .context("doctor reply has no health status")?;
        ensure!(
            status.code() == Some(i32::from(!ok)),
            "doctor exited with unexpected status {status}"
        );
        Ok(output)
    }
}

impl Interface for Diagnostics {
    fn get_description(&self) -> &'static str {
        DESCRIPTION
    }

    fn get_name(&self) -> &'static str {
        INTERFACE
    }

    fn call_upgraded(
        &self,
        _call: &mut Call,
        _bufreader: &mut dyn BufRead,
    ) -> varlink::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    fn call(&self, call: &mut Call) -> varlink::Result<()> {
        if call.is_oneway() {
            return Ok(());
        }
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        if request.method != DOCTOR {
            let method = request.method.to_string();
            return call.reply_method_not_found(method);
        }
        if let Err(name) = parameter(request.parameters.as_ref(), None) {
            return call.reply_invalid_parameter(name.to_owned());
        }
        match self.probe() {
            // Forward the validated frame without building a second JSON tree.
            Ok(frame) => write_frame(call, &frame),
            Err(error) => call.reply_struct(Reply::error(
                DOCTOR_FAILED,
                Some(serde_json::json!({ "message": format!("{error:#}") })),
            )),
        }
    }
}
