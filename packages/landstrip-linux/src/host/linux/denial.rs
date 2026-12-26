// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Access denials and monitor decisions shared by both Linux shields.

use landstrip_sandbox::monitor::{
    Event, FilesystemDenial, FilesystemOperation, NetworkDenial, NetworkOperation, ProcessContext,
    QueryId, QuerySubject, ReplyAction,
};
use landstrip_sandbox::policy::DenialReason;
use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, hash_map::Entry};
use std::ffi::OsString;
use std::path::PathBuf;

/// Whether a denial may be sent to the monitor for a user decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryPermission {
    /// The monitor may ask the responder.
    Ask,
    /// The denial is final and must not be queried.
    Final,
}

impl QueryPermission {
    /// Returns [`QueryPermission::Final`] when `final_denial` is set, otherwise
    /// [`QueryPermission::Ask`].
    #[must_use]
    pub const fn unless_final(final_denial: bool) -> Self {
        if final_denial { Self::Final } else { Self::Ask }
    }

    /// Returns whether the monitor may query this denial.
    #[must_use]
    pub const fn can_query(self) -> bool {
        matches!(self, Self::Ask)
    }
}

/// An access the rules refused.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Denial {
    /// A filesystem access refusal.
    Filesystem(FilesystemDenial),
    /// A network access refusal.
    Network(NetworkDenial),
}

impl Denial {
    /// Names the access mode and selected open flags in monitor wire order.
    #[must_use]
    pub fn open_flag_names(flags: i32) -> Vec<&'static str> {
        let mut names = Vec::new();
        names.push(match flags & libc::O_ACCMODE {
            libc::O_WRONLY => "O_WRONLY",
            libc::O_RDWR => "O_RDWR",
            _ => "O_RDONLY",
        });
        for (flag, name) in [
            (libc::O_CREAT, "O_CREAT"),
            (libc::O_EXCL, "O_EXCL"),
            (libc::O_TRUNC, "O_TRUNC"),
            (libc::O_APPEND, "O_APPEND"),
            (libc::O_DIRECTORY, "O_DIRECTORY"),
            (libc::O_NOFOLLOW, "O_NOFOLLOW"),
            (libc::O_PATH, "O_PATH"),
        ] {
            if flags & flag != 0 {
                names.push(name);
            }
        }
        names
    }

    /// Creates a filesystem denial.
    #[must_use]
    pub fn filesystem(
        operation: FilesystemOperation,
        path: PathBuf,
        requested_path: PathBuf,
        syscall: &'static str,
        flags: Vec<&'static str>,
        reason: DenialReason,
        process: ProcessContext,
    ) -> Self {
        Self::Filesystem(FilesystemDenial {
            operation,
            path,
            requested_path,
            syscall,
            flags,
            reason,
            process,
        })
    }

    /// Creates a network denial for the given operation and target.
    #[must_use]
    pub fn network(operation: NetworkOperation, target: OsString, process: ProcessContext) -> Self {
        Self::Network(NetworkDenial {
            operation,
            target,
            process,
        })
    }

    /// Returns the query subject covered by a responder's answer.
    #[must_use]
    pub fn subject(&self) -> QuerySubject {
        match self {
            Self::Filesystem(denial) => QuerySubject::filesystem(denial.operation, &denial.path),
            Self::Network(denial) => QuerySubject::network(denial.operation, &denial.target),
        }
    }

    /// Returns whether the denial explains a payload failure rather than
    /// being noise.
    #[must_use]
    pub fn explains_failure(&self) -> bool {
        matches!(
            self,
            Self::Filesystem(FilesystemDenial {
                operation: FilesystemOperation::Read,
                reason: DenialReason::AllowMiss,
                ..
            })
        )
    }

    /// Builds the monitor event for this denial.
    #[must_use]
    pub const fn event(&self, query_id: Option<QueryId>) -> Event<'_> {
        match self {
            Self::Filesystem(denial) => Event::Filesystem(denial, query_id),
            Self::Network(denial) => Event::Network(denial, query_id),
        }
    }
}

const MAX_DECISIONS: usize = 1024;
const MAX_SUBJECT_BYTES: usize = 1024 * 1024;

/// Retains responder decisions without eviction for the lifetime of the cache.
#[derive(Clone, Default)]
pub struct Approvals {
    decisions: HashMap<QuerySubject, ReplyAction>,
    subject_bytes: usize,
}

impl Approvals {
    /// Returns the retained decision for `subject`, if any.
    #[must_use]
    pub fn get(&self, subject: &QuerySubject) -> Option<ReplyAction> {
        self.decisions.get(subject).copied()
    }

    /// Whether a cache miss can become a new entry. Capacity only decreases, so
    /// a subject that cannot fit will also be denied on future cache misses.
    /// Returns whether a cache miss for `subject` can be retained.
    #[must_use]
    pub fn has_room_for(&self, subject: &QuerySubject) -> bool {
        self.decisions.len() < MAX_DECISIONS
            && subject.byte_len() <= MAX_SUBJECT_BYTES - self.subject_bytes
    }

    /// Stores a decision, returning the subject unchanged if the cache is full.
    ///
    /// # Errors
    ///
    /// Returns the given subject when retaining its decision would exceed the
    /// cache's entry or size limit.
    pub fn try_insert(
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
