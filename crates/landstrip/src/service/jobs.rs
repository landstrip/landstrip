// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::CallExt;
use crate::jobs::{Launcher, Store, WaitSlots};
use anyhow::{Result, bail};
use landstrip_protocol::failure::ServiceFailure;
use landstrip_protocol::frame::{Empty, Frame, MAX_REPLY_BYTES, MAX_REPLY_CAPACITY};
use landstrip_protocol::jobs::{JobReply, ListReply, Request};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use varlink::{Call, CallTrait, Interface};

pub(super) struct Jobs {
    pub(super) launcher: Launcher,
    pub(super) wait_slots: Arc<WaitSlots>,
    pub(super) disconnected: Box<dyn Fn() -> io::Result<bool> + Send + Sync>,
}

impl Jobs {
    fn execute(&self, request: Request) -> Result<Vec<u8>> {
        let job = match request {
            Request::Start(request) => self.launcher.start(*request)?,
            Request::List => {
                let reply = ListReply {
                    jobs: Store::list(MAX_REPLY_BYTES)?,
                };
                return match Frame::bounded_success(reply, MAX_REPLY_CAPACITY) {
                    Err(error) if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) => {
                        bail!("job list exceeds the frame limit")
                    }
                    frame => Ok(frame?),
                };
            }
            Request::Get { id } => Store::info(&id)?,
            Request::Stop { id } => {
                Store::stop(&id)?;
                return Ok(Frame::success(Empty {})?);
            }
            Request::Wait { id, timeout_ms } => Store::wait(
                &id,
                timeout_ms.map(Duration::from_millis),
                &self.disconnected,
                &self.wait_slots,
            )?,
        };
        Ok(Frame::success(JobReply { job })?)
    }

    pub(super) fn dispatch(&self, call: &mut Call) -> varlink::Result<()> {
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        let request = match request
            .method
            .strip_prefix(self.get_name())
            .and_then(|method| Request::bind(method, request.parameters.as_ref()).transpose())
        {
            Some(Ok(request)) => request,
            None => return call.reply_method_not_found(request.method.to_string()),
            Some(Err(name)) => return call.reply_invalid_parameter(name.to_owned()),
        };
        if call.is_oneway() {
            if matches!(request, Request::Start(_) | Request::Stop { .. })
                && let Err(error) = self.execute(request)
            {
                tracing::warn!(%error, "oneway job request failed");
            }
            return Ok(());
        }
        call.write_outcome(self.execute(request), ServiceFailure::job)
    }
}
