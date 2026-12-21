// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Access denials and monitor decisions shared by both Linux shields.

use crate::policy::DenialReason;
use crate::protocol::monitor::{
    Call, FilesystemDenial, FilesystemOperation, NetworkOperation, ProcessContext, QueryId,
    ReplyAction,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QueryPermission {
    Ask,
    Final,
}

impl QueryPermission {
    pub(crate) const fn unless_final(final_denial: bool) -> Self {
        if final_denial { Self::Final } else { Self::Ask }
    }

    pub(crate) const fn can_query(self) -> bool {
        matches!(self, Self::Ask)
    }
}

/// An access the rules refused.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Denial {
    Filesystem(FilesystemDenial),
    Network(NetworkOperation, OsString, ProcessContext),
}

impl Denial {
    /// What a responder's answer for this denial covers.
    pub(crate) fn subject(&self) -> QuerySubject {
        match self {
            Self::Filesystem(denial) => QuerySubject::filesystem(denial.operation, &denial.path),
            Self::Network(operation, target, _) => QuerySubject::network(*operation, target),
        }
    }

    /// Whether the denial is reported only when the payload fails: a read no
    /// root grants is what explains the failure, and is noise otherwise.
    pub(crate) fn explains_failure(&self) -> bool {
        matches!(
            self,
            Self::Filesystem(FilesystemDenial {
                operation: FilesystemOperation::Read,
                reason: DenialReason::AllowMiss,
                ..
            })
        )
    }

    pub(crate) fn to_call(&self, query_id: Option<QueryId>) -> Call {
        match self {
            Self::Filesystem(denial) => denial.to_call(query_id),
            Self::Network(operation, target, process) => {
                Call::network(*operation, target.clone(), process.clone(), query_id)
            }
        }
    }

    pub(crate) fn into_call(self, query_id: Option<QueryId>) -> Call {
        match self {
            Self::Filesystem(denial) => denial.into_call(query_id),
            Self::Network(operation, target, process) => {
                Call::network(operation, target, process, query_id)
            }
        }
    }
}

impl From<Denial> for Call {
    fn from(denial: Denial) -> Self {
        denial.into_call(None)
    }
}

/// What one responder answer covers. A path is kept as raw bytes, so that
/// a name that is not UTF-8 survives the exec handoff.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub(crate) enum QuerySubject {
    FilesystemRead(Vec<u8>),
    FilesystemWrite(Vec<u8>),
    NetworkConnect(Vec<u8>),
    NetworkBind(Vec<u8>),
}

impl QuerySubject {
    pub(crate) fn filesystem(operation: FilesystemOperation, path: impl Into<PathBuf>) -> Self {
        Self::filesystem_bytes(operation, path.into().into_os_string().into_vec())
    }

    pub(crate) fn filesystem_bytes(operation: FilesystemOperation, raw: Vec<u8>) -> Self {
        match operation {
            FilesystemOperation::Read => Self::FilesystemRead(raw),
            FilesystemOperation::Write => Self::FilesystemWrite(raw),
        }
    }

    pub(crate) fn network(operation: NetworkOperation, target: impl Into<OsString>) -> Self {
        Self::network_bytes(operation, target.into().into_vec())
    }

    pub(crate) fn network_bytes(operation: NetworkOperation, raw: Vec<u8>) -> Self {
        match operation {
            NetworkOperation::Connect => Self::NetworkConnect(raw),
            NetworkOperation::Bind => Self::NetworkBind(raw),
        }
    }
}

/// The answers a responder gave, so that it is asked once per subject.
#[derive(Clone, Default, Deserialize)]
#[serde(from = "Vec<(QuerySubject, ReplyAction)>")]
pub(crate) struct Approvals(HashMap<QuerySubject, ReplyAction>);

impl Approvals {
    pub(crate) fn get(&self, subject: &QuerySubject) -> Option<ReplyAction> {
        self.0.get(subject).copied()
    }

    pub(crate) fn insert(&mut self, subject: QuerySubject, action: ReplyAction) {
        self.0.insert(subject, action);
    }
}

impl From<Vec<(QuerySubject, ReplyAction)>> for Approvals {
    fn from(entries: Vec<(QuerySubject, ReplyAction)>) -> Self {
        Self(entries.into_iter().collect())
    }
}

impl Serialize for Approvals {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.0)
    }
}
