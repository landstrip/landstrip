// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! `io.github.landstrip.Diagnostics`: the host check of `landstrip doctor`.

use super::parameter;
use crate::platform::LinuxBackend;
use std::io::BufRead;
use varlink::{Call, CallTrait, Interface, Reply};

const INTERFACE: &str = "io.github.landstrip.Diagnostics";
const DOCTOR: &str = "io.github.landstrip.Diagnostics.Doctor";
const DOCTOR_FAILED: &str = "io.github.landstrip.Diagnostics.DoctorFailed";
const DESCRIPTION: &str = include_str!("../../../varlink/io.github.landstrip.Diagnostics.varlink");

/// Checks the backend selected when the service started.
pub(super) struct Diagnostics(LinuxBackend);

impl Diagnostics {
    pub(super) const fn new(backend: LinuxBackend) -> Self {
        Self(backend)
    }

    fn doctor(&self) -> Reply {
        let report = self
            .0
            .sandbox()
            .doctor()
            .and_then(|report| Ok(serde_json::to_value(report)?));
        match report {
            Ok(parameters) => Reply::parameters(Some(parameters)),
            Err(error) => Reply::error(
                DOCTOR_FAILED,
                Some(serde_json::json!({ "message": format!("{error:#}") })),
            ),
        }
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
        let reply = self.doctor();
        if call.is_oneway() {
            return Ok(());
        }
        call.reply_struct(reply)
    }
}
