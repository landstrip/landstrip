// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{parameter, write_frame};
use crate::jobs::{Job, Launch, State, Store};
use crate::protocol::success_frame;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use varlink::{Call, CallTrait, Interface, Reply};

const WAIT_TIMEOUT: Duration = Duration::from_millis(100);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

enum Request<'a> {
    List,
    Info(&'a str),
    Stop(&'a str),
    Wait(&'a str),
    Start(Launch),
    Run(Launch),
}

impl<'a> Request<'a> {
    fn bind(method: &str, parameters: Option<&'a Value>) -> Result<Option<Self>, &'a str> {
        let id = || {
            parameter(parameters, Some("id"))?
                .and_then(Value::as_str)
                .ok_or("id")
        };
        let launch = || {
            let request = parameter(parameters, Some("request"))?
                .filter(|value| value.is_object())
                .ok_or("request")?;
            Launch::deserialize(request).map_err(|_| "request")
        };
        Ok(Some(match method {
            ".List" => {
                parameter(parameters, None)?;
                Self::List
            }
            ".Info" => Self::Info(id()?),
            ".Stop" => Self::Stop(id()?),
            ".Wait" => Self::Wait(id()?),
            ".Start" => Self::Start(launch()?),
            ".Run" => Self::Run(launch()?),
            _ => return Ok(None),
        }))
    }

    fn execute(self) -> Result<Vec<u8>> {
        let job = match self {
            Self::List => {
                let jobs = Store::list()?;
                return Ok(success_frame(ListReply { jobs })?);
            }
            Self::Info(id) => Store::info(id)?,
            Self::Stop(id) => {
                Store::stop(id)?;
                return Ok(success_frame(json!({}))?);
            }
            Self::Wait(id) => Jobs::wait(Store::info(id)?)?,
            Self::Start(request) => Store::start(&request)?,
            Self::Run(request) => Jobs::wait(Store::start(&request)?)?,
        };
        Ok(success_frame(JobReply { job })?)
    }

    fn oneway(self) -> Result<()> {
        match self {
            Self::Stop(id) => Store::stop(id),
            Self::Start(request) | Self::Run(request) => Store::start(&request).map(drop),
            Self::List | Self::Info(_) | Self::Wait(_) => Ok(()),
        }
    }
}

impl Jobs {
    fn wait(mut job: Job) -> Result<Job> {
        let deadline = Instant::now() + WAIT_TIMEOUT;
        while matches!(job.state, State::Running) {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            std::thread::sleep(left.min(POLL_INTERVAL));
            job = Store::info(&job.id)?;
        }
        Ok(job)
    }
}

#[derive(Serialize)]
struct ListReply {
    jobs: Vec<Job>,
}

#[derive(Serialize)]
struct JobReply {
    job: Job,
}

pub(super) struct Jobs;

impl Jobs {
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
            if let Err(error) = request.oneway() {
                tracing::warn!(%error, "oneway job request failed");
            }
            return Ok(());
        }
        match request.execute() {
            Ok(frame) => write_frame(call, &frame),
            Err(error) => {
                let failure = crate::protocol::JobFailure::new(&error);
                call.reply_struct(Reply::error(
                    failure.error.to_owned(),
                    Some(failure.parameters),
                ))
            }
        }
    }
}
