// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::CallExt;
use crate::host::Management;
use landstrip_protocol::failure::ServiceFailure;
use landstrip_protocol::frame::Frame;
use landstrip_protocol::parameters::Parameters;
use varlink::{Call, CallTrait, Interface};

pub(super) struct Windows;

impl Windows {
    pub(super) fn dispatch(&self, call: &mut Call) -> varlink::Result<()> {
        if call.is_oneway() {
            return Ok(());
        }
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        if request.method.strip_prefix(self.get_name()) != Some(".Status") {
            return call.reply_method_not_found(request.method.to_string());
        }
        if let Err(name) = Parameters::new(request.parameters.as_ref()).only(None) {
            return call.reply_invalid_parameter(name.to_owned());
        }
        let reply = Management::status().and_then(|status| Ok(Frame::success(status)?));
        call.write_outcome(reply, ServiceFailure::windows)
    }
}
