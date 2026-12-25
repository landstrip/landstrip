// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Access denials and monitor decisions shared by both Linux shields.

use crate::protocol::monitor::{
    Call, FilesystemDenial, FilesystemOperation, NetworkOperation, ProcessContext, QueryId,
    ReplyAction,
};
use landstrip_sandbox::policy::DenialReason;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, hash_map::Entry};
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
    FilesystemRead(Box<[u8]>),
    FilesystemWrite(Box<[u8]>),
    NetworkConnect(Box<[u8]>),
    NetworkBind(Box<[u8]>),
}

impl QuerySubject {
    pub(crate) fn filesystem(operation: FilesystemOperation, path: impl Into<PathBuf>) -> Self {
        Self::filesystem_bytes(operation, path.into().into_os_string().into_vec())
    }

    pub(crate) fn filesystem_bytes(operation: FilesystemOperation, raw: Vec<u8>) -> Self {
        let raw = raw.into_boxed_slice();
        match operation {
            FilesystemOperation::Read => Self::FilesystemRead(raw),
            FilesystemOperation::Write => Self::FilesystemWrite(raw),
        }
    }

    pub(crate) fn network(operation: NetworkOperation, target: impl Into<OsString>) -> Self {
        Self::network_bytes(operation, target.into().into_vec())
    }

    pub(crate) fn network_bytes(operation: NetworkOperation, raw: Vec<u8>) -> Self {
        let raw = raw.into_boxed_slice();
        match operation {
            NetworkOperation::Connect => Self::NetworkConnect(raw),
            NetworkOperation::Bind => Self::NetworkBind(raw),
        }
    }

    fn byte_len(&self) -> usize {
        match self {
            Self::FilesystemRead(raw)
            | Self::FilesystemWrite(raw)
            | Self::NetworkConnect(raw)
            | Self::NetworkBind(raw) => raw.len(),
        }
    }
}

const MAX_DECISIONS: usize = 1024;
const MAX_SUBJECT_BYTES: usize = 1024 * 1024;

/// Retains responder decisions without eviction for the lifetime of the cache.
#[derive(Clone, Default)]
pub(crate) struct Approvals {
    decisions: HashMap<QuerySubject, ReplyAction>,
    subject_bytes: usize,
}

impl Approvals {
    pub(crate) fn get(&self, subject: &QuerySubject) -> Option<ReplyAction> {
        self.decisions.get(subject).copied()
    }

    /// Whether a cache miss can become a new entry. Capacity only decreases, so
    /// a subject that cannot fit will also be denied on future cache misses.
    pub(crate) fn has_room_for(&self, subject: &QuerySubject) -> bool {
        self.decisions.len() < MAX_DECISIONS
            && subject.byte_len() <= MAX_SUBJECT_BYTES - self.subject_bytes
    }

    /// Returns the subject if its decision could not be retained.
    pub(crate) fn try_insert(
        &mut self,
        subject: QuerySubject,
        action: ReplyAction,
    ) -> Result<(), QuerySubject> {
        let has_room = self.has_room_for(&subject);
        let bytes = subject.byte_len();
        match self.decisions.entry(subject) {
            Entry::Occupied(mut entry) => {
                entry.insert(action);
            }
            Entry::Vacant(entry) if has_room => {
                entry.insert(action);
                self.subject_bytes += bytes;
            }
            Entry::Vacant(entry) => return Err(entry.into_key()),
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Approvals {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Decisions;

        impl<'de> Visitor<'de> for Decisions {
            type Value = Approvals;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of monitor decisions")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> Result<Approvals, A::Error> {
                let mut approvals = Approvals::default();
                while let Some((subject, action)) = entries.next_element()? {
                    approvals
                        .try_insert(subject, action)
                        .map_err(|_| A::Error::custom("monitor decision cache exceeds capacity"))?;
                }
                Ok(approvals)
            }
        }

        deserializer.deserialize_seq(Decisions)
    }
}

impl Serialize for Approvals {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.decisions)
    }
}
