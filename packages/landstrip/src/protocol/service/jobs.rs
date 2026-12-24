// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{parameter, write_frame};
use crate::jobs::{JobId, Launcher, Start, Store, WaitSlots};
use crate::launch::Ownership;
use crate::protocol::jobs::{JobReply, ListReply, Request};
use crate::protocol::{Empty, MAX_REPLY_BYTES, ServiceFailure, success_frame};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use varlink::{Call, CallTrait, Interface, Reply};

impl Request {
    fn bind<'a>(method: &str, parameters: Option<&'a Value>) -> Result<Option<Self>, &'a str> {
        let id = || {
            parameters
                .and_then(|p| p.get("id"))
                .and_then(Value::as_str)
                .and_then(|id| id.parse::<JobId>().ok())
                .ok_or("id")
        };
        Ok(Some(match method {
            ".Start" => {
                let params = parameters.filter(|p| p.is_object()).ok_or("parameters")?;
                if params
                    .pointer("/launch/resources/memory")
                    .is_some_and(|v| !v.is_u64())
                {
                    return Err("launch");
                }
                let request = Start::deserialize(params).map_err(|_| "parameters")?;
                request.validate()?;
                Self::Start(Box::new(request))
            }
            ".List" => {
                parameter(parameters, None)?;
                Self::List
            }
            ".Get" => {
                parameter(parameters, Some("id"))?;
                Self::Get { id: id()? }
            }
            ".Stop" => {
                parameter(parameters, Some("id"))?;
                Self::Stop { id: id()? }
            }
            ".Wait" => {
                let params = parameters.and_then(Value::as_object).ok_or("id")?;
                if let Some(key) = params
                    .keys()
                    .find(|k| !matches!(k.as_str(), "id" | "timeoutMs"))
                {
                    return Err(key);
                }
                let timeout_ms = params
                    .get("timeoutMs")
                    .map(|v| {
                        v.as_u64()
                            .filter(|ms| i64::try_from(*ms).is_ok())
                            .ok_or("timeoutMs")
                    })
                    .transpose()?;
                Self::Wait {
                    id: id()?,
                    timeout_ms,
                }
            }
            _ => return Ok(None),
        }))
    }
}

impl Start {
    fn validate(&self) -> Result<(), &'static str> {
        for (name, value) in [
            ("program", Some(&self.program)),
            ("policy", self.policy.as_ref()),
        ] {
            if value.is_some_and(|v| v.is_empty() || v.contains('\0')) {
                return Err(name);
            }
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err("args");
        }
        if self
            .shields
            .iter()
            .any(|s| s.is_empty() || s.contains('\0'))
        {
            return Err("shields");
        }
        if self.policy.as_deref() == Some("-") {
            return Err("policy");
        }
        if matches!(self.launch.supervision.owner, Some(Ownership::Parent {})) {
            return Err("launch");
        }
        self.launch.validate().map_err(|_| "launch")
    }
}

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
                let frame = success_frame(ListReply {
                    jobs: Store::list(MAX_REPLY_BYTES)?,
                })?;
                ensure!(
                    frame.len() as u64 <= MAX_REPLY_BYTES,
                    "job list exceeds the frame limit"
                );
                return Ok(frame);
            }
            Request::Get { id } => Store::info(&id)?,
            Request::Stop { id } => {
                Store::stop(&id)?;
                return Ok(success_frame(Empty {})?);
            }
            Request::Wait { id, timeout_ms } => Store::wait(
                &id,
                timeout_ms.map(Duration::from_millis),
                &self.disconnected,
                &self.wait_slots,
            )?,
        };
        Ok(success_frame(JobReply { job })?)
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
        match self.execute(request) {
            Ok(frame) => write_frame(call, &frame),
            Err(error) => {
                let failure = ServiceFailure::job(&error);
                call.reply_struct(Reply::error(
                    failure.error.to_owned(),
                    Some(failure.parameters),
                ))
            }
        }
    }
}
