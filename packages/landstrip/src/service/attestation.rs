// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! `io.github.landstrip.Attestation`: the running sandboxes of the calling
//! user.

use super::{Attachments, CallExt};
use anyhow::anyhow;
use landstrip_linux::instance::{InstanceRecord, LookupError, Registry, Usage};
use landstrip_protocol::frame::{Frame, MAX_REPLY_BYTES, MAX_REPLY_CAPACITY};
use landstrip_protocol::parameters::Parameters;
use serde::Serialize;
use serde_json::{Value, json};
use std::io;
use varlink::{Call, CallTrait, Interface, Reply};

/// A call with its parameter.
enum Request<'a> {
    List,
    Info(&'a str),
    Identify(i64),
    Kill(&'a str),
}

impl<'a> Request<'a> {
    fn bind(method: &str, parameters: Option<&'a Value>) -> Result<Option<Self>, &'a str> {
        let parameters = Parameters::new(parameters);
        let id = || {
            parameters
                .only(Some("id"))?
                .and_then(Value::as_str)
                .ok_or("id")
        };
        Ok(Some(match method {
            ".List" => {
                parameters.only(None)?;
                Self::List
            }
            ".Info" => Self::Info(id()?),
            ".Identify" => Self::Identify(
                parameters
                    .only(Some("pidfd"))?
                    .and_then(Value::as_i64)
                    .ok_or("pidfd")?,
            ),
            ".Kill" => Self::Kill(id()?),
            _ => return Ok(None),
        }))
    }
}

#[derive(Serialize)]
struct ListReply {
    records: Vec<InstanceRecord>,
}

#[derive(Serialize)]
struct InfoReply<'a> {
    record: &'a InstanceRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Usage>,
}

#[derive(Serialize)]
struct IdentifyReply<'a> {
    record: &'a InstanceRecord,
}

/// Serves the registry, with the descriptors of the call being handled.
pub(super) struct Attestation {
    registry: Registry,
    attachments: Attachments,
}

impl Attestation {
    pub(super) const fn new(registry: Registry, attachments: Attachments) -> Self {
        Self {
            registry,
            attachments,
        }
    }

    fn list(&self) -> Result<Vec<u8>, LookupError> {
        let reply = ListReply {
            records: self.registry.list_bounded(MAX_REPLY_BYTES)?,
        };
        Frame::bounded_success(reply, MAX_REPLY_CAPACITY).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                anyhow!("instance list exceeds the frame limit").into()
            } else {
                LookupError::Failed(error.into())
            }
        })
    }

    fn info(&self, id: &str) -> Result<Vec<u8>, LookupError> {
        let running = self.registry.find(id)?;
        Self::encode(&InfoReply {
            record: running.record(),
            usage: running.usage(),
        })
    }

    fn identify(&self, index: i64) -> Result<Vec<u8>, LookupError> {
        let pidfd = self
            .attachments
            .take(index)
            .ok_or(LookupError::NotProcess)?;
        let running = self.registry.identify(pidfd)?;
        Self::encode(&IdentifyReply {
            record: running.record(),
        })
    }

    fn kill(&self, id: &str) -> Result<(), LookupError> {
        self.registry.find(id)?.kill()
    }

    fn encode(reply: &impl Serialize) -> Result<Vec<u8>, LookupError> {
        Frame::success(reply).map_err(|error| LookupError::Failed(error.into()))
    }

    fn error_reply(&self, error: LookupError) -> Reply {
        let (error, parameters) = match error {
            LookupError::NoSuchInstance(id) => ("NoSuchRecord", Some(json!({ "id": id }))),
            LookupError::NotSandboxed => ("NotSandboxed", None),
            LookupError::NotProcess => ("InvalidPidfd", None),
            LookupError::Exited => ("ProcessExited", None),
            LookupError::Failed(error) => (
                "LookupFailed",
                Some(json!({ "message": format!("{error:#}") })),
            ),
        };
        Reply::error(format!("{}.{error}", self.get_name()), parameters)
    }

    pub(super) fn dispatch(&self, call: &mut Call) -> varlink::Result<()> {
        let Some(request) = call.get_request() else {
            return Ok(());
        };
        let Some(request) = request
            .method
            .strip_prefix(self.get_name())
            .and_then(|method| Request::bind(method, request.parameters.as_ref()).transpose())
        else {
            let method = request.method.to_string();
            return call.reply_method_not_found(method);
        };
        if call.is_oneway() {
            // Only Kill has a side effect; read-only methods have no reply to build.
            if let Ok(Request::Kill(id)) = request {
                let _ = self.kill(id);
            }
            return Ok(());
        }
        let result = match request {
            Ok(Request::List) => self.list(),
            Ok(Request::Info(id)) => self.info(id),
            Ok(Request::Identify(index)) => self.identify(index),
            Ok(Request::Kill(id)) => match self.kill(id) {
                Ok(()) => return call.reply_struct(Reply::parameters(Some(json!({})))),
                Err(error) => Err(error),
            },
            Err(name) => return call.reply_invalid_parameter(name.to_owned()),
        };
        match result {
            Ok(frame) => call.write_frame(&frame),
            Err(error) => call.reply_struct(self.error_reply(error)),
        }
    }
}
