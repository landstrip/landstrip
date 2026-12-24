// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

mod probe;

use super::{parameter, write_frame};
use crate::host::ShieldOrder;
use crate::protocol::ServiceFailure;
use crate::protocol::diagnostics::Probe;
use crate::protocol::outcome::DoctorReport;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::process::Command;
use std::time::Duration;
use varlink::{Call, CallTrait, Interface, Reply};

pub(super) struct Diagnostics;

impl Diagnostics {
    pub(super) fn probe(request: &Probe) -> Result<(Vec<u8>, DoctorReport)> {
        #[cfg(linux_supported)]
        let exe = "/proc/self/exe";
        #[cfg(not(linux_supported))]
        let exe = std::env::current_exe().context("locate landstrip executable")?;
        // Namespace probes require a fresh single-threaded process.
        let mut command = Command::new(exe);
        command
            .arg(Probe::WORKER)
            .arg(serde_json::to_string(request)?);
        let (status, output) = probe::capture(&mut command, Duration::from_secs(5))?;
        ensure!(status.success(), "probe worker exited with {status}");
        let body = output
            .strip_suffix(b"\0")
            .context("incomplete probe reply")?;
        let report = request.decode(body).context("invalid probe reply")?;
        Ok((output, report))
    }

    pub(super) fn dispatch(&self, call: &mut Call) -> varlink::Result<()> {
        if call.is_oneway() {
            return Ok(());
        }
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        if request.method.strip_prefix(self.get_name()) != Some(".Probe") {
            return call.reply_method_not_found(request.method.to_string());
        }
        let shields = match parameter(request.parameters.as_ref(), Some("shields")) {
            Ok(Some(value)) => ShieldOrder::deserialize(value).ok(),
            Ok(None) => None,
            Err(name) => return call.reply_invalid_parameter(name.to_owned()),
        };
        let Some(shields) = shields else {
            return call.reply_invalid_parameter("shields".into());
        };
        match Self::probe(&Probe { shields }) {
            Ok((frame, _)) => write_frame(call, &frame),
            Err(error) => {
                let failure = ServiceFailure::probe(&error);
                call.reply_struct(Reply::error(
                    failure.error.to_owned(),
                    Some(failure.parameters),
                ))
            }
        }
    }
}
