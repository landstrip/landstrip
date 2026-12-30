// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! What the rules refuse for a filesystem or socket request.
//!
//! Each Linux shield resolves the paths named by a syscall. Both use
//! [`Request::decide`] to apply the same access rules.

use super::denial::QueryPermission;
use landstrip_sandbox::monitor::FilesystemOperation;
use landstrip_sandbox::policy::{AccessPolicy, DenialReason, WriteTarget};
use std::path::Path;

/// Kind of access a syscall asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Reading a path.
    Read,
    /// Writing a path.
    Write,
}

impl Access {
    /// Classifies `open` flags as read-only or writable access.
    #[must_use]
    pub const fn from_open_flags(flags: i32) -> Self {
        const WRITES: i32 = libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND;
        if flags & libc::O_ACCMODE == libc::O_RDONLY && flags & WRITES == 0 {
            Self::Read
        } else {
            Self::Write
        }
    }
}

impl From<Access> for FilesystemOperation {
    fn from(access: Access) -> Self {
        match access {
            Access::Read => Self::Read,
            Access::Write => Self::Write,
        }
    }
}

/// What a mutation does, in the terms the rules distinguish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutation {
    /// Creates a directory, which an existing name answers with `EEXIST`.
    Mkdir,
    /// Removes a name, which a missing one answers with `ENOENT`.
    Removal,
    /// Moves or links one name to another.
    Reparent,
    /// Rewrites the metadata of the name.
    Metadata,
}

impl Mutation {
    const fn changes_name(self) -> bool {
        matches!(self, Self::Removal | Self::Reparent)
    }
}

/// A path a syscall names, in the forms the rules are written against.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    /// The canonical path the rules match.
    pub label: &'a Path,
    /// The path as the payload spelled it, cleaned lexically.
    pub lexical: &'a Path,
}

impl Target<'_> {
    fn aliased(&self) -> bool {
        self.label != self.lexical
    }
}

/// An access the rules refuse to one target of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// Which of the request's targets is refused.
    pub index: usize,
    /// Access direction that was refused.
    pub access: Access,
    /// Policy reason for the refusal.
    pub reason: DenialReason,
    /// Whether a responder may grant the access. A refusal that rests on a
    /// rule the payload cannot argue with is not.
    pub query: QueryPermission,
}

impl Refusal {
    const fn at(
        index: usize,
        access: Access,
        reason: DenialReason,
        query: QueryPermission,
    ) -> Self {
        Self {
            index,
            access,
            reason,
            query,
        }
    }

    const fn hard(index: usize, access: Access) -> Self {
        Self::at(
            index,
            access,
            DenialReason::DenyMatch,
            QueryPermission::Final,
        )
    }

    const fn ask(index: usize, access: Access, reason: DenialReason) -> Self {
        Self::at(index, access, reason, QueryPermission::Ask)
    }
}

/// A request a syscall makes of the filesystem.
pub enum Request<'a> {
    /// One access to a target.
    Access(Access, Target<'a>),
    /// An `open`-style request for reading, writing, or both. An unnamed
    /// temporary file uses `WriteTarget::Unnamed`.
    Open {
        /// Target path of the open.
        target: Target<'a>,
        /// Whether read access is requested.
        read: bool,
        /// Whether write access is requested.
        write: bool,
        /// Write target classification for policy matching.
        write_target: WriteTarget,
    },
    /// A Unix socket `bind`, which creates the socket's filesystem entry.
    UnixBind(Target<'a>),
    /// A mutation of one or more names.
    Mutation(Mutation, &'a [Target<'a>]),
}

/// The refusals of a request, in the order a responder is asked about them.
/// An empty verdict allows the request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict(Vec<Refusal>);

impl Verdict {
    fn one(refusal: Option<Refusal>) -> Self {
        Self(refusal.into_iter().collect())
    }

    /// Returns all refusals in responder order.
    #[must_use]
    pub fn into_refusals(self) -> Vec<Refusal> {
        self.0
    }

    /// The refusal a responder is asked about first.
    #[must_use]
    pub fn first(self) -> Option<Refusal> {
        self.0.into_iter().next()
    }
}

impl Request<'_> {
    /// Applies `rules` to the request.
    #[must_use]
    pub fn decide(&self, rules: &AccessPolicy) -> Verdict {
        match *self {
            Self::Access(access, target) => Verdict::one(Self::access(rules, access, target)),
            Self::Open {
                target,
                read,
                write,
                write_target,
            } => Self::open(rules, target, read, write, write_target),
            Self::UnixBind(target) => Verdict::one(Self::unix_bind(rules, target)),
            Self::Mutation(mutation, targets) => Self::mutation(rules, mutation, targets),
        }
    }

    fn access(rules: &AccessPolicy, access: Access, target: Target<'_>) -> Option<Refusal> {
        let (reason, hard) = match access {
            Access::Read => (
                rules.read_access_reason(target.label, target.lexical),
                &rules.read_denials,
            ),
            Access::Write => (
                rules.write_reason(target.label, WriteTarget::Named),
                &rules.write_denials,
            ),
        };
        let query =
            QueryPermission::unless_final(hard.is_denied_always(target.label, target.lexical));
        Some(Refusal::at(0, access, reason?, query))
    }

    fn open(
        rules: &AccessPolicy,
        target: Target<'_>,
        read: bool,
        write: bool,
        write_target: WriteTarget,
    ) -> Verdict {
        let hard_read = read
            && rules
                .read_denials
                .is_denied_always(target.label, target.lexical);
        let hard_write = write
            && rules
                .write_denials
                .is_denied_always(target.label, target.lexical);
        let query = QueryPermission::unless_final(hard_read || hard_write);
        let mut refusals = Vec::new();
        if read
            && (!hard_write || hard_read)
            && let Some(reason) = rules.read_access_reason(target.label, target.lexical)
        {
            refusals.push(Refusal::at(0, Access::Read, reason, query));
            if !query.can_query() {
                return Verdict(refusals);
            }
        }
        if write && let Some(reason) = rules.write_reason(target.label, write_target) {
            refusals.push(Refusal::at(0, Access::Write, reason, query));
        }
        Verdict(refusals)
    }

    /// A grant for the resolved path cannot override a rule on an alias, so a
    /// refusal on the spelled path is not offered to a responder.
    fn unix_bind(rules: &AccessPolicy, target: Target<'_>) -> Option<Refusal> {
        if target.aliased() && rules.write_denials.is_denied(target.lexical) {
            return Some(Refusal::hard(0, Access::Write));
        }
        let reason = rules.write_reason(target.label, WriteTarget::Named)?;
        let query = QueryPermission::unless_final(
            rules
                .write_denials
                .is_denied_always(target.label, target.lexical),
        );
        Some(Refusal::at(0, Access::Write, reason, query))
    }

    /// A hard refusal ends evaluation; otherwise collect every required
    /// approval, checking writes before reads.
    fn mutation(rules: &AccessPolicy, mutation: Mutation, targets: &[Target<'_>]) -> Verdict {
        let reparent = mutation == Mutation::Reparent;
        let name_change = mutation.changes_name();
        let position = |denied: &dyn Fn(&Target<'_>) -> bool| targets.iter().position(denied);

        let hard = (name_change
            .then(|| {
                position(&|target| {
                    rules
                        .read_denials
                        .is_denied_always(target.label, target.lexical)
                        || rules.read_denials.has_denied_always_under(target.label)
                })
            })
            .flatten()
            .map(|index| Refusal::hard(index, Access::Read)))
        .or_else(|| {
            position(&|target| {
                rules
                    .write_denials
                    .is_denied_always(target.label, target.lexical)
                    || (reparent && rules.write_denials.has_denied_always_under(target.label))
            })
            .map(|index| Refusal::hard(index, Access::Write))
        })
        .or_else(|| {
            name_change
                .then(|| {
                    position(&|target| {
                        rules.is_denied_link_always(target.lexical)
                            || (target.aliased() && rules.is_denied_link_always(target.label))
                    })
                })
                .flatten()
                .map(|index| Refusal::hard(index, Access::Write))
        });
        if hard.is_some() {
            return Verdict::one(hard);
        }

        let mut refusals = Vec::new();
        for (index, target) in targets.iter().enumerate() {
            if let Some(reason) = rules.write_reason(target.label, WriteTarget::Named) {
                refusals.push(Refusal::ask(index, Access::Write, reason));
            }
            if reparent && rules.write_denials.has_denied_under(target.label) {
                refusals.push(Refusal::ask(index, Access::Write, DenialReason::DenyMatch));
            }
        }
        if name_change {
            for (index, target) in targets.iter().enumerate() {
                if rules.is_denied_link(target.lexical)
                    || (target.aliased() && rules.is_denied_link(target.label))
                {
                    refusals.push(Refusal::ask(index, Access::Write, DenialReason::DenyMatch));
                }
            }
        }
        match mutation {
            Mutation::Removal => {
                if let Some(source) = targets.first()
                    && rules
                        .read_denials
                        .is_denied_pair(source.label, source.lexical)
                {
                    refusals.push(Refusal::ask(0, Access::Read, DenialReason::DenyMatch));
                }
            }
            Mutation::Reparent => {
                let unreadable = |target: &Target<'_>| {
                    rules.read_reason(target.label).or_else(|| {
                        rules
                            .read_denials
                            .has_denied_under(target.label)
                            .then_some(DenialReason::DenyMatch)
                    })
                };
                for (index, target) in targets.iter().enumerate().take(2) {
                    if let Some(reason) = unreadable(target) {
                        refusals.push(Refusal::ask(index, Access::Read, reason));
                    }
                }
            }
            Mutation::Mkdir | Mutation::Metadata => {}
        }
        Verdict(refusals)
    }
}
