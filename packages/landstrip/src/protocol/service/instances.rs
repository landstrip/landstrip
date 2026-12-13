// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! `io.github.landstrip.Instances`: the running sandboxes of the calling
//! user.

use super::{Attachments, Parameters};
use crate::platform::linux::instance::{InstanceRecord, LookupError, Registry, Running, Usage};
use serde::Serialize;
use serde_json::{Value, json};
use std::io::BufRead;
use varlink::{Call, CallTrait, Interface, Reply};

const INTERFACE: &str = "io.github.landstrip.Instances";
const DESCRIPTION: &str = include_str!("../../../varlink/io.github.landstrip.Instances.varlink");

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
    fn bind(self, parameters: &Parameters) -> Result<Request<'_>, &'static str> {
        match self {
            Self::List => Ok(Request::List),
            Self::Info => parameters.string("id").map(Request::Info).ok_or("id"),
            Self::Kill => parameters.string("id").map(Request::Kill).ok_or("id"),
            Self::Identify => parameters
                .int("pidfd")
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
struct ListReply<'a> {
    instances: Vec<&'a InstanceRecord>,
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

    fn list(&self) -> Result<Value, LookupError> {
        let running = self.registry.list()?;
        Self::encode(&ListReply {
            instances: running.iter().map(Running::record).collect(),
        })
    }

    fn info(&self, id: &str) -> Result<Value, LookupError> {
        let running = self.registry.find(id)?;
        Self::encode(&InfoReply {
            instance: running.record(),
            usage: running.usage()?,
        })
    }

    fn identify(&self, index: i64) -> Result<Value, LookupError> {
        let pidfd = self
            .attachments
            .take(index)
            .ok_or(LookupError::NotProcess)?;
        let running = self.registry.identify(pidfd)?;
        Self::encode(&IdentifyReply {
            instance: running.record(),
        })
    }

    fn kill(&self, id: &str) -> Result<Value, LookupError> {
        self.registry.find(id)?.kill()?;
        Ok(json!({}))
    }

    fn encode(reply: &impl Serialize) -> Result<Value, LookupError> {
        serde_json::to_value(reply).map_err(|error| LookupError::Failed(error.into()))
    }

    fn reply(result: Result<Value, LookupError>) -> Reply {
        let (error, parameters) = match result {
            Ok(parameters) => return Reply::parameters(Some(parameters)),
            Err(LookupError::NoSuchInstance(id)) => ("NoSuchInstance", Some(json!({ "id": id }))),
            Err(LookupError::NotSandboxed) => ("NotSandboxed", None),
            Err(LookupError::NotProcess) => ("InvalidPidfd", None),
            Err(LookupError::Exited) => ("ProcessExited", None),
            Err(LookupError::Failed(error)) => (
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
        let known = method.parameter();
        let Some(parameters) = Parameters::of(call, known.as_slice())? else {
            return Ok(());
        };
        let result = match method.bind(&parameters) {
            Ok(Request::List) => self.list(),
            Ok(Request::Info(id)) => self.info(id),
            Ok(Request::Identify(index)) => self.identify(index),
            Ok(Request::Kill(id)) => self.kill(id),
            Err(name) => return call.reply_invalid_parameter(name.to_owned()),
        };
        if call.is_oneway() {
            return Ok(());
        }
        call.reply_struct(Self::reply(result))
    }
}
