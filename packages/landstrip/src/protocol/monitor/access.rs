// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{Call, Method};
use crate::policy::DenialReason;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::io;
pub(crate) use std::num::NonZeroU64 as QueryId;
use std::os::unix::ffi::OsStrExt;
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

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Encoding {
    Utf8,
    Hex,
}

/// Native names use UTF-8 where possible, and otherwise preserve exact bytes.
#[derive(Deserialize, Serialize)]
pub(crate) struct NativeText<'a> {
    encoding: Encoding,
    #[serde(borrow)]
    value: Cow<'a, str>,
}

impl<'a> NativeText<'a> {
    fn new(name: &'a OsStr) -> Self {
        match name.to_str() {
            Some(text) => Self {
                encoding: Encoding::Utf8,
                value: Cow::Borrowed(text),
            },
            None => Self {
                encoding: Encoding::Hex,
                value: Cow::Owned(hex::encode(name.as_bytes())),
            },
        }
    }

    pub(crate) fn into_bytes(self) -> io::Result<Vec<u8>> {
        match self.encoding {
            Encoding::Utf8 => Ok(self.value.into_owned().into_bytes()),
            Encoding::Hex
                if self
                    .value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                hex::decode(self.value.as_bytes())
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
            }
            Encoding::Hex => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid monitor hex value",
            )),
        }
    }
}

struct DecimalId(QueryId);

impl Serialize for DecimalId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FilesystemParameters<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<DecimalId>,
    operation: FilesystemOperation,
    path: NativeText<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_path: Option<NativeText<'a>>,
    syscall: &'static str,
    flags: &'a [&'static str],
    reason: DenialReason,
    process: &'a ProcessContext,
}

impl<'a> FilesystemParameters<'a> {
    pub(crate) fn new(denial: &'a FilesystemDenial, id: Option<QueryId>) -> Self {
        let path = denial.path.as_os_str();
        let requested_path = denial.requested_path.as_os_str();
        Self {
            id: id.map(DecimalId),
            operation: denial.operation,
            path: NativeText::new(path),
            requested_path: (path != requested_path).then(|| NativeText::new(requested_path)),
            syscall: denial.syscall,
            flags: &denial.flags,
            reason: denial.reason,
            process: &denial.process,
        }
    }
}

#[derive(Debug)]
pub(crate) struct NetworkDenial {
    operation: NetworkOperation,
    target: OsString,
    process: ProcessContext,
}

#[derive(Serialize)]
pub(crate) struct NetworkParameters<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<DecimalId>,
    operation: NetworkOperation,
    target: NativeText<'a>,
    process: &'a ProcessContext,
}

impl<'a> NetworkParameters<'a> {
    pub(crate) fn new(denial: &'a NetworkDenial, id: Option<QueryId>) -> Self {
        Self {
            id: id.map(DecimalId),
            operation: denial.operation,
            target: NativeText::new(&denial.target),
            process: &denial.process,
        }
    }
}

impl FilesystemDenial {
    pub(crate) fn to_call(&self, query_id: Option<QueryId>) -> Call {
        self.clone().into_call(query_id)
    }

    pub(crate) fn into_call(self, query_id: Option<QueryId>) -> Call {
        Call(Method::Filesystem(self, query_id))
    }
}

impl Call {
    pub(crate) fn network(
        operation: NetworkOperation,
        target: OsString,
        process: ProcessContext,
        query_id: Option<QueryId>,
    ) -> Self {
        Self(Method::Network(
            NetworkDenial {
                operation,
                target,
                process,
            },
            query_id,
        ))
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
