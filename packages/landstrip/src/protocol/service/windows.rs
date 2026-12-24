// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{parameter, write_reply};
use crate::host;
use crate::protocol::{ServiceFailure, success_frame};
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
        if let Err(name) = parameter(request.parameters.as_ref(), None) {
            return call.reply_invalid_parameter(name.to_owned());
        }
        let reply = host::windows_status().and_then(|status| Ok(success_frame(status)?));
        write_reply(call, reply, ServiceFailure::windows)
    }
}
