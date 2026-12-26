// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{CallExt, Diagnostics};
use crate::host::Host;
use anyhow::{Context, Result, bail};
use landstrip_protocol::diagnostics::Probe;
use landstrip_protocol::frame::{Empty, Frame, MAX_REPLY_CAPACITY};
use landstrip_protocol::policy::{Failure, Request, Resolved};
use landstrip_sandbox::error::Error;
use std::io::ErrorKind;
use varlink::{Call, CallTrait, Interface};

pub(super) struct Policy;

impl Policy {
    fn execute(request: Request) -> Result<Vec<u8>> {
        match request {
            Request::Check { input, shields } => {
                let settings = input.load()?;
                if !shields.is_empty() {
                    let policy = settings.resolve(&input.cwd, input.policy_root.as_deref())?;
                    Host::sandbox(shields)?.validate(&policy)?;
                    let (_, report) = Diagnostics::probe(&Probe { shields })
                        .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
                    if let Some(error) = report.error {
                        return Err(Error::sandbox_setup(error).into());
                    }
                }
                Ok(Frame::success(Empty {})?)
            }
            Request::Resolve { input } => {
                let policy = input
                    .load()?
                    .resolve(&input.cwd, input.policy_root.as_deref())?;
                match Frame::bounded_success(Resolved { policy }, MAX_REPLY_CAPACITY) {
                    Err(error) if error.io_error_kind() == Some(ErrorKind::FileTooLarge) => {
                        bail!("resolved policy exceeds the frame limit")
                    }
                    frame => frame.context("encode resolved policy as UTF-8 JSON"),
                }
            }
        }
    }

    pub(super) fn dispatch(&self, call: &mut Call) -> varlink::Result<()> {
        if call.is_oneway() {
            return Ok(());
        }
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        let Some(method @ (".Check" | ".Resolve")) = request.method.strip_prefix(self.get_name())
        else {
            return call.reply_method_not_found(request.method.to_string());
        };
        let request = match Request::bind(method, request.parameters.as_ref()) {
            Ok(request) => request,
            Err(name) => return call.reply_invalid_parameter(name.to_owned()),
        };
        match Self::execute(request) {
            Ok(frame) => call.write_frame(&frame),
            Err(error) => {
                Failure::from(&error)
                    .write_to(&mut call.writer)
                    .map_err(varlink::map_context!())?;
                call.writer.flush().map_err(varlink::map_context!())
            }
        }
    }
}
