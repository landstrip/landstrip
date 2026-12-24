// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{parameter, write_frame};
use crate::host;
use crate::protocol::{ServiceFailure, success_frame};
use varlink::{Call, CallTrait, Interface, Reply};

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
        match host::windows_status().and_then(|status| Ok(success_frame(status)?)) {
            Ok(frame) => write_frame(call, &frame),
            Err(error) => {
                let failure = ServiceFailure::windows(&error);
                call.reply_struct(Reply::error(
                    failure.error.to_owned(),
                    Some(failure.parameters),
                ))
            }
        }
    }
}
