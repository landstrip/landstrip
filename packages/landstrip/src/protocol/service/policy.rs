// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Diagnostics, write_frame};
use crate::error::Error;
use crate::host::{NativeSandbox, Sandbox, ShieldOrder};
use crate::policy::settings::{Settings, Source};
use crate::protocol::diagnostics::Probe;
use crate::protocol::policy::{Input, Request, Resolved, write_failure};
use crate::protocol::{Empty, MAX_REPLY_CAPACITY, bounded_success_frame, success_frame};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;
use std::io::ErrorKind;
use std::path::Path;
use varlink::{Call, CallTrait, Interface};

pub(super) struct Policy;

impl Input {
    fn valid(&self) -> bool {
        let absolute =
            |path: &Path| path.is_absolute() && !path.as_os_str().as_encoded_bytes().contains(&0);
        absolute(&self.cwd)
            && self.policy_root.as_deref().is_none_or(absolute)
            && self.tool.as_ref().is_none_or(|tool| {
                !tool.program.as_os_str().is_empty()
                    && !tool.program.as_os_str().as_encoded_bytes().contains(&0)
            })
            && self.sources.iter().all(|source| match source {
                Source::File { path, .. } => absolute(path),
                Source::Inline { .. } => true,
            })
    }

    fn load(&self) -> Result<Settings, Error> {
        let (tool, format) = self
            .tool
            .as_ref()
            .map(|tool| (Some(tool.program.as_os_str()), tool.format))
            .unwrap_or_default();
        Settings::load_sources(&self.sources, format, tool, &self.cwd)
    }
}

impl Request {
    fn bind<'a>(method: &str, parameters: Option<&'a Value>) -> Result<Self, &'a str> {
        let params = parameters.and_then(Value::as_object).ok_or("input")?;
        if let Some(key) = params.keys().find(|key| {
            key.as_str() != "input" && !(method == ".Check" && key.as_str() == "shields")
        }) {
            return Err(key);
        }
        let input = Input::deserialize(params.get("input").ok_or("input")?).map_err(|_| "input")?;
        if !input.valid() {
            return Err("input");
        }
        if method == ".Check" {
            let shields = ShieldOrder::deserialize(params.get("shields").ok_or("shields")?)
                .map_err(|_| "shields")?;
            Ok(Self::Check { input, shields })
        } else {
            Ok(Self::Resolve { input })
        }
    }

    fn execute(self) -> Result<Vec<u8>> {
        match self {
            Self::Check { input, shields } => {
                let settings = input.load()?;
                if let Some(shield) = shields.0 {
                    let policy = settings.resolve(&input.cwd, input.policy_root.as_deref())?;
                    NativeSandbox { shield }.validate(&policy)?;
                    let (_, report) = Diagnostics::probe(&Probe { shields })
                        .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))?;
                    if let Some(error) = report.error {
                        return Err(Error::sandbox_setup(error).into());
                    }
                }
                Ok(success_frame(Empty {})?)
            }
            Self::Resolve { input } => {
                let policy = input
                    .load()?
                    .resolve(&input.cwd, input.policy_root.as_deref())?;
                match bounded_success_frame(Resolved { policy }, MAX_REPLY_CAPACITY) {
                    Err(error) if error.io_error_kind() == Some(ErrorKind::FileTooLarge) => {
                        bail!("resolved policy exceeds the frame limit")
                    }
                    frame => frame.context("encode resolved policy as UTF-8 JSON"),
                }
            }
        }
    }
}

impl Policy {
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
        match request.execute() {
            Ok(frame) => write_frame(call, &frame),
            Err(error) => {
                write_failure(&mut call.writer, &error).map_err(varlink::map_context!())?;
                call.writer.flush().map_err(varlink::map_context!())
            }
        }
    }
}
