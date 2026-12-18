// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Call, Method};
use crate::policy::DenialReason;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io;
pub(crate) use std::num::NonZeroU64 as QueryId;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, strum::IntoStaticStr)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub(crate) enum FilesystemOperation {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, strum::IntoStaticStr)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub(crate) enum NetworkOperation {
    Connect,
    Bind,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
pub(crate) struct ProcessContext {
    pub(crate) pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cwd: Option<String>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FilesystemDenial {
    pub(crate) operation: FilesystemOperation,
    pub(crate) path: PathBuf,
    pub(crate) requested_path: PathBuf,
    pub(crate) syscall: &'static str,
    pub(crate) flags: Vec<&'static str>,
    pub(crate) reason: DenialReason,
    pub(crate) process: ProcessContext,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FilesystemAccess {
    operation: FilesystemOperation,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_path: Option<String>,
    syscall: &'static str,
    flags: Vec<&'static str>,
    reason: DenialReason,
}

#[derive(Debug, Serialize)]
pub(crate) struct NetworkAccess {
    operation: NetworkOperation,
    target: String,
    syscall: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum Access {
    Filesystem(FilesystemAccess),
    Network(NetworkAccess),
}

/// The enum guarantees exactly one access family is present on the wire.
#[derive(Debug, Serialize)]
pub(crate) struct Denial {
    #[serde(flatten)]
    access: Access,
    process: ProcessContext,
}

impl FilesystemDenial {
    pub(crate) fn to_call(&self, query_id: Option<QueryId>) -> Call {
        self.clone().into_call(query_id)
    }

    pub(crate) fn into_call(self, query_id: Option<QueryId>) -> Call {
        // Reuse the owned path buffers for UTF-8 paths, including cloned queries.
        let display = |path: PathBuf| {
            path.into_os_string()
                .into_string()
                .unwrap_or_else(|path| path.to_string_lossy().into_owned())
        };
        let path = display(self.path);
        let requested = display(self.requested_path);
        let requested_path = (requested != path).then_some(requested);
        Call::access(
            Denial {
                access: Access::Filesystem(FilesystemAccess {
                    operation: self.operation,
                    path,
                    requested_path,
                    syscall: self.syscall,
                    flags: self.flags,
                    reason: self.reason,
                }),
                process: self.process,
            },
            query_id,
        )
    }
}

impl Call {
    fn access(denial: Denial, id: Option<QueryId>) -> Self {
        Self(Method::Access { id, denial })
    }

    pub(crate) fn network(
        operation: NetworkOperation,
        target: String,
        process: ProcessContext,
        query_id: Option<QueryId>,
    ) -> Self {
        Self::access(
            Denial {
                access: Access::Network(NetworkAccess {
                    operation,
                    target,
                    syscall: operation.into(),
                }),
                process,
            },
            query_id,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ReplyAction {
    Allow,
    Deny,
}

pub(crate) fn parse_query_id(id: &str) -> io::Result<QueryId> {
    // Integer parsing alone accepts a leading plus sign and leading zeroes.
    if !matches!(id.as_bytes().first(), Some(b'1'..=b'9')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "monitor query ID is not canonical decimal",
        ));
    }
    id.parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Reply {
    pub(crate) query_id: QueryId,
    pub(crate) action: ReplyAction,
}

impl FromStr for Reply {
    type Err = io::Error;

    fn from_str(message: &str) -> io::Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Answer<'a> {
            #[serde(borrow)]
            parameters: Decision<'a>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Decision<'a> {
            #[serde(borrow)]
            id: Cow<'a, str>,
            verdict: ReplyAction,
        }
        // Reject non-final replies and duplicate decision fields before they
        // can be interpreted as permission. A generic JSON value would lose
        // duplicate fields in the parameters object.
        let answer: Answer = serde_json::from_str(message)?;
        Ok(Self {
            query_id: parse_query_id(&answer.parameters.id)?,
            action: answer.parameters.verdict,
        })
    }
}
