// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! `io.github.landstrip.Instances`: the running sandboxes of the calling
//! user.

use super::{Attachments, parameter, write_frame};
use crate::host::linux::instance::{InstanceRecord, LookupError, Registry, Usage};
use crate::protocol::success_frame;
use serde::Serialize;
use serde_json::{Value, json};
use std::io::BufRead;
use varlink::{Call, CallTrait, Interface, Reply};

const INTERFACE: &str = "io.github.landstrip.Instances";
const DESCRIPTION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/varlink/io.github.landstrip.Instances.varlink"
));

/// A method of the interface, with the parameter it takes.
enum Method {
    List,
    Info,
    Identify,
    Kill,
}

impl Method {
    fn parse(name: &str) -> Option<Self> {
        match name.strip_prefix(INTERFACE)?.strip_prefix('.')? {
            "List" => Some(Self::List),
            "Info" => Some(Self::Info),
            "Identify" => Some(Self::Identify),
            "Kill" => Some(Self::Kill),
            _ => None,
        }
    }

    const fn parameter(&self) -> Option<&'static str> {
        match self {
            Self::List => None,
            Self::Info | Self::Kill => Some("id"),
            Self::Identify => Some("pidfd"),
        }
    }

    /// The call with its parameter, or the name of a parameter that is
    /// missing or of the wrong type.
    fn bind(self, parameters: Option<&Value>) -> Result<Request<'_>, &str> {
        let value = parameter(parameters, self.parameter())?;
        match self {
            Self::List => Ok(Request::List),
            Self::Info => value.and_then(Value::as_str).map(Request::Info).ok_or("id"),
            Self::Kill => value.and_then(Value::as_str).map(Request::Kill).ok_or("id"),
            Self::Identify => value
                .and_then(Value::as_i64)
                .map(Request::Identify)
                .ok_or("pidfd"),
        }
    }
}

/// A call with its parameter.
enum Request<'a> {
    List,
    Info(&'a str),
    Identify(i64),
    Kill(&'a str),
}

#[derive(Serialize)]
struct ListReply {
    instances: Vec<InstanceRecord>,
}

#[derive(Serialize)]
struct InfoReply<'a> {
    instance: &'a InstanceRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Usage>,
}

#[derive(Serialize)]
struct IdentifyReply<'a> {
    instance: &'a InstanceRecord,
}

/// Serves the registry, with the descriptors of the call being handled.
pub(super) struct Instances {
    registry: Registry,
    attachments: Attachments,
}

impl Instances {
    pub(super) const fn new(registry: Registry, attachments: Attachments) -> Self {
        Self {
            registry,
            attachments,
        }
    }

    fn list(&self) -> Result<Vec<u8>, LookupError> {
        Self::encode(&ListReply {
            instances: self.registry.list()?,
        })
    }

    fn info(&self, id: &str) -> Result<Vec<u8>, LookupError> {
        let running = self.registry.find(id)?;
        Self::encode(&InfoReply {
            instance: running.record(),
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
            instance: running.record(),
        })
    }

    fn kill(&self, id: &str) -> Result<(), LookupError> {
        self.registry.find(id)?.kill()
    }

    fn encode(reply: &impl Serialize) -> Result<Vec<u8>, LookupError> {
        success_frame(reply).map_err(|error| LookupError::Failed(error.into()))
    }

    fn error_reply(error: LookupError) -> Reply {
        let (error, parameters) = match error {
            LookupError::NoSuchInstance(id) => ("NoSuchInstance", Some(json!({ "id": id }))),
            LookupError::NotSandboxed => ("NotSandboxed", None),
            LookupError::NotProcess => ("InvalidPidfd", None),
            LookupError::Exited => ("ProcessExited", None),
            LookupError::Failed(error) => (
                "LookupFailed",
                Some(json!({ "message": format!("{error:#}") })),
            ),
        };
        Reply::error(format!("{INTERFACE}.{error}"), parameters)
    }
}

impl Interface for Instances {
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
        let Some(method) = Method::parse(&request.method) else {
            let method = request.method.to_string();
            return call.reply_method_not_found(method);
        };
        let request = method.bind(request.parameters.as_ref());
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
            Ok(frame) => write_frame(call, &frame),
            Err(error) => call.reply_struct(Self::error_reply(error)),
        }
    }
}
