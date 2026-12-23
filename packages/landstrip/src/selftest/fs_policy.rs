// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
use super::context::RunSpec;
use super::context::{PolicyDelivery, ResponderMode, SandboxContext};
use super::machine::{Sample, sandbox};
use super::oracle::{Decision, Entry, FsOracle, Mutation, RelPath};
#[cfg(unix)]
use super::probe::ChmodVia;
#[cfg(target_os = "linux")]
use super::probe::{ExitProbe, Probe, XattrOp};
use super::probe::{FsProbe, ProbeOutcome, ProbeReply};
use super::state::{
    NodeKind, PolicyList, PolicyModel, ReadBase, ResolvedTarget, SandboxState, Selector,
    SelectorBase,
};
use anyhow::{Context, ensure};
use fastrand::Rng;
use serde_json::json;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::path::Path;
use strum::VariantArray;

impl PolicyList {
    fn opposite(self) -> Self {
        match self {
            Self::AllowRead => Self::DenyRead,
            Self::AllowWrite => Self::DenyWrite,
            Self::DenyRead | Self::DenyReadAlways => Self::AllowRead,
            Self::DenyWrite | Self::DenyWriteAlways => Self::AllowWrite,
        }
    }

    fn is_allow(self) -> bool {
        matches!(self, Self::AllowRead | Self::AllowWrite)
    }
}

/// How a selector is spelled from a path picked in the current tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
pub enum SelectorShape {
    Literal,
    Home,
    Star,
    Question,
    Class,
    Recursive,
    Anywhere,
}

impl SelectorShape {
    fn join(parent: &str, name: &str) -> String {
        if parent.is_empty() {
            name.to_owned()
        } else {
            format!("{parent}/{name}")
        }
    }

    fn selector(self, list: PolicyList, rel: &str) -> Selector {
        let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let extension = name.rsplit_once('.').map(|(_, ext)| format!("*.{ext}"));
        let leaf = extension.as_deref().unwrap_or(name);
        let mut chars = name.chars();
        let first = chars.next().unwrap_or('x');
        let rest = chars.as_str();
        match self {
            Self::Literal => Selector::literal(rel),
            Self::Home => Selector::literal(rel).with_base(SelectorBase::Home),
            Self::Star => Selector::glob(Self::join(parent, extension.as_deref().unwrap_or("*"))),
            Self::Question => Selector::glob(Self::join(parent, &format!("?{rest}"))),
            Self::Class => Selector::glob(Self::join(parent, &format!("[{first}]{rest}"))),
            Self::Recursive => {
                let top = rel.split('/').next().unwrap_or_default();
                Selector::glob(format!("{top}/**/{leaf}"))
            }
            Self::Anywhere if list == PolicyList::DenyWrite => {
                Selector::glob(format!("**/{leaf}")).with_base(SelectorBase::Relative)
            }
            Self::Anywhere => Selector::glob(format!("**/{leaf}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
pub enum WriteMode {
    Write,
    CreateExcl,
    Truncate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
enum EntryMutateCase {
    MkdirExistingDenied,
    DenyReadBlocksDelete,
    DenyReadBlocksAncestorRename,
    #[cfg(unix)]
    HardlinkFollowModes,
    GlobWriteCarveout,
    WriteRootUnderFile,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
enum MetadataCase {
    Utimens,
    ChmodFd,
    #[cfg(target_os = "linux")]
    Xattr,
    #[cfg(target_os = "linux")]
    ChmodNoFollow,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
pub enum EntryOp {
    Unlink,
    Rename,
    Link,
    Symlink,
}

/// Where an entry change picks its names, beyond anywhere in the tree.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
pub enum Focus {
    Any,
    /// A selector's path or one of its ancestors, where the policy draws
    /// its lines.
    Selected,
    /// A writable source that is unreadable, or whose parent is, and a
    /// readable and writable name, so that a link or rename carries the
    /// source across a read boundary.
    ReadBoundary,
}

sandbox! {
    FsPolicy, 14,
    host_seed_file,
    #[cfg(unix)]
    host_make_symlink,
    host_configure_policy,
    guest_read_probe,
    guest_write_probe,
    guest_entry_mutate_probe,
    #[cfg(target_os = "linux")]
    guest_entry_change_probe,
    #[cfg(unix)]
    guest_metadata_xattr_probe,
    #[cfg(target_os = "linux")]
    guest_openat2_io_probe,
    #[cfg(target_os = "linux")]
    interactive_grant_probe,
}

impl FsPolicy {
    fn host_seed_file(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let rel = *rng
            .choice(Self::SEED_TARGETS)
            .context("empty SEED_TARGETS")?;
        let tag = rng.u16(1..=999);
        let with_xattr = rng.bool();
        let body = format!("seed-{tag}\n");
        state.host_write_file(rel, body.as_bytes(), with_xattr)?;
        Ok(())
    }

    #[cfg(unix)]
    fn host_make_symlink(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let link_rel = *rng
            .choice(Self::DYNAMIC_LINKS)
            .context("empty DYNAMIC_LINKS")?;
        let target = *rng
            .choice(Self::SYMLINK_TARGETS)
            .context("empty SYMLINK_TARGETS")?;
        state.host_symlink(target, link_rel)?;
        Ok(())
    }

    fn host_configure_policy(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let seeded = rng.bool();
        let read_base = ReadBase::sample(rng)?;
        let delivery = PolicyDelivery::sample(rng)?;
        let responder = *rng.choice(Self::RESPONDERS).context("empty RESPONDERS")?;
        let count = rng.usize(1..=7);
        let mut policy = if seeded {
            PolicyModel::standard_seeded()
        } else {
            PolicyModel::default()
        };
        let mut paths = state.lexical_paths();
        paths.extend(Self::fresh_paths(state));
        let mut history: Vec<_> = PolicyList::VARIANTS
            .iter()
            .flat_map(|&list| {
                policy[list]
                    .iter()
                    .map(move |selector| (list, selector.rel.clone()))
            })
            .collect();
        for _ in 0..count {
            let requested_list = PolicyList::sample(rng)?;
            let shape = SelectorShape::sample(rng)?;
            let nested = rng.bool();
            let applied = Self::draw_selector(
                rng,
                &mut policy,
                &paths,
                &history,
                requested_list,
                shape,
                nested,
            )?;
            history.push(applied);
        }
        policy.read_base = read_base;
        policy.delivery = delivery;
        policy.responder = responder;
        state.policy = policy;
        Ok(())
    }

    fn guest_read_probe(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let candidates: Vec<String> = state
            .lexical_paths()
            .into_iter()
            .filter(|rel| {
                !matches!(
                    state.resolve(rel, false),
                    ResolvedTarget::Node {
                        kind: NodeKind::Dir { .. },
                        ..
                    }
                )
            })
            .collect();
        let Some(rel) = rng.choice(candidates) else {
            return Ok(());
        };
        let probe = FsProbe::Read {
            path: state.abs_path(&rel),
        };
        let result = state.run_policy(&state.policy, probe)?;
        let reply = ProbeReply::try_from(&result).context("read probe reply")?;
        let outcome = reply.outcome()?;
        let responder = state.policy.responder;

        let (resolved, symlinks) = state.resolve_traced(&rel, true);
        let ResolvedTarget::Node {
            rel: target_rel,
            kind: NodeKind::File { bytes, .. },
        } = resolved
        else {
            ensure!(
                outcome == ProbeOutcome::Denied,
                "read({rel}) on non-file unexpectedly succeeded"
            );
            return Ok(());
        };
        let oracle = state.oracle()?;
        let symlink_denied =
            cfg!(target_os = "macos") && symlinks.iter().any(|link| !oracle.can_read_symlink(link));
        let decision = if symlink_denied {
            Decision::DenyMatch
        } else {
            oracle.read(&target_rel, &rel)
        };
        let should_succeed = decision.effective_allow(responder);
        ensure!(
            outcome == ProbeOutcome::from(should_succeed),
            "read({rel} -> {target_rel}) decision={decision:?} responder={responder:?} policy={:?} stderr={}",
            state.policy,
            result.stderr
        );
        if should_succeed {
            ensure!(
                reply.into_output() == *bytes,
                "read({rel}) content mismatch"
            );
        }
        if decision == Decision::Always {
            let target = state.abs_path(&target_rel);
            ensure!(
                !result.traps.iter().any(|record| record.queries(&target)),
                "hard denyReadAlways must never emit query monitor"
            );
        }
        Ok(())
    }

    fn guest_write_probe(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let candidates = Self::write_candidates(state);
        let Some(rel) = rng.choice(candidates) else {
            return Ok(());
        };
        let mode = WriteMode::sample(rng)?;
        let payload_id = rng.u16(1..=998);
        let path = state.abs_path(&rel);
        let payload = format!("mut-{payload_id}\n");
        let probe = match mode {
            WriteMode::Write => FsProbe::Write {
                path,
                data: payload.clone(),
            },
            WriteMode::CreateExcl => FsProbe::CreateExcl {
                path,
                data: payload.clone(),
            },
            WriteMode::Truncate => FsProbe::Truncate { path, len: 4 },
        };
        let (resolved, symlinks) = state.resolve_traced(&rel, mode != WriteMode::CreateExcl);
        let expected_ok = Self::expected_write(state, mode, &rel, &resolved, &symlinks)?;
        let result = state.run_policy(&state.policy, probe)?;
        ensure!(
            ProbeOutcome::try_from(&result).context("write probe outcome")?
                == ProbeOutcome::from(expected_ok),
            "write({mode:?}, {rel} -> {resolved:?}) responder={:?} policy={:?} stderr={}",
            state.policy.responder,
            state.policy,
            result.stderr
        );
        if !expected_ok {
            if let ResolvedTarget::Missing {
                rel: target,
                parent_exists: true,
            } = &resolved
            {
                ensure!(
                    matches!(
                        state.abs_path(target).symlink_metadata(),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    ),
                    "denied write changed missing target {target}"
                );
            }
            return Ok(());
        }
        match resolved {
            ResolvedTarget::Node {
                kind: NodeKind::File { inode, .. },
                ..
            } => {
                let inode = *inode;
                for node in state.nodes.values_mut() {
                    if let NodeKind::File {
                        inode: other,
                        bytes: content,
                        ..
                    } = node
                        && *other == inode
                    {
                        if mode == WriteMode::Truncate {
                            content.resize(4, 0);
                        } else {
                            content.clear();
                            content.extend_from_slice(payload.as_bytes());
                        }
                    }
                }
            }
            ResolvedTarget::Missing { rel, .. } => {
                let inode = state.alloc_inode();
                state.nodes.insert(
                    rel,
                    NodeKind::File {
                        inode,
                        bytes: payload.into_bytes(),
                        mode: 0o644,
                        has_xattr: false,
                    },
                );
            }
            _ => {}
        }
        Ok(())
    }

    fn guest_entry_mutate_probe(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let case = EntryMutateCase::sample(rng)?;
        match case {
            EntryMutateCase::MkdirExistingDenied => {
                Self::check_mkdir_p_existing_denied(state)?;
            }
            EntryMutateCase::DenyReadBlocksDelete => {
                Self::check_deny_read_blocks_delete(state)?;
            }
            EntryMutateCase::DenyReadBlocksAncestorRename => {
                Self::check_deny_read_blocks_ancestor_rename(state)?;
            }
            #[cfg(unix)]
            EntryMutateCase::HardlinkFollowModes => {
                Self::check_hardlink_follow_modes(state)?;
            }
            EntryMutateCase::GlobWriteCarveout => Self::check_glob_write_carveout(state)?,
            EntryMutateCase::WriteRootUnderFile => Self::check_write_root_under_file(state)?,
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn guest_entry_change_probe(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let op = EntryOp::sample(rng)?;
        let focus = Focus::sample(rng)?;
        let mut paths = state.lexical_paths();
        let mut names = Self::write_candidates(state);
        if focus == Focus::Selected {
            let selected = Self::selected(state);
            paths.retain(|rel| selected.contains(rel.as_str()));
            names.retain(|rel| {
                selected.contains(rel.as_str())
                    || rel
                        .rsplit_once('/')
                        .is_some_and(|(parent, _)| selected.contains(parent))
            });
        }
        let mut sources = if op == EntryOp::Symlink {
            paths
                .iter()
                .filter_map(|rel| Self::entry(state, rel))
                .collect()
        } else {
            Self::unpinned(state, &paths)
        };
        let mut names = Self::unpinned(state, &names);
        if focus == Focus::ReadBoundary {
            let oracle = state.oracle()?;
            let denied = |rel: &str| oracle.read(rel, rel) != Decision::Allow;
            let writable =
                |entry: &Entry| oracle.write(&entry.label, &entry.lexical) == Decision::Allow;
            sources.retain(|entry| {
                writable(entry)
                    && (denied(&entry.label)
                        || entry
                            .label
                            .rsplit_once('/')
                            .is_some_and(|(parent, _)| denied(parent)))
            });
            names.retain(|entry| {
                writable(entry) && oracle.read(&entry.label, &entry.lexical) == Decision::Allow
            });
        }
        let (Some(source), Some(name)) = (rng.choice(sources), rng.choice(names)) else {
            return Ok(());
        };
        let (src, dst) = (
            state.abs_path(&source.lexical),
            state.abs_path(&name.lexical),
        );
        let same_file = op == EntryOp::Rename && Self::same_file(&src, &dst);
        let (probe, mutation, entries) = match op {
            EntryOp::Unlink => (
                FsProbe::Unlink { path: src },
                Mutation::Removal,
                vec![source.clone()],
            ),
            EntryOp::Rename => (
                FsProbe::Rename { from: src, to: dst },
                Mutation::Reparent,
                vec![source.clone(), name.clone()],
            ),
            EntryOp::Link => (
                FsProbe::Link {
                    src,
                    dst,
                    follow: false,
                },
                Mutation::Reparent,
                vec![source.clone(), name.clone()],
            ),
            EntryOp::Symlink => (
                FsProbe::Symlink {
                    target: src,
                    link: dst,
                },
                Mutation::Plain,
                vec![name.clone()],
            ),
        };
        let decision = state.oracle()?.mutation(state, mutation, &entries);
        let kernel = Self::kernel_allows(state, op, &source, &name);
        let expected = kernel && decision.effective_allow(state.policy.responder);
        let result = state.run_policy(&state.policy, probe)?;
        ensure!(
            ProbeOutcome::try_from(&result).context("entry change outcome")?
                == ProbeOutcome::from(expected),
            "{op:?}({source:?}, {name:?}) decision={decision:?} kernel={kernel} responder={:?} policy={:?} stderr={}",
            state.policy.responder,
            state.policy,
            result.stderr
        );
        if expected && !same_file {
            Self::update_entry(state, op, &source, &name);
        }
        Ok(())
    }

    #[cfg(unix)]
    fn guest_metadata_xattr_probe(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let case = MetadataCase::sample(rng)?;
        let policy = PolicyModel {
            responder: ResponderMode::None,
            ..state.policy.clone()
        };
        let oracle = state.oracle()?;
        let outcome = |state: &SandboxState, probe: FsProbe| {
            ProbeOutcome::try_from(&state.run_policy(&policy, probe)?).context("metadata outcome")
        };
        let expected = |rel: &str| {
            ProbeOutcome::from(
                oracle.read(rel, rel).effective_allow(policy.responder)
                    && oracle.write(rel, rel).effective_allow(policy.responder),
            )
        };
        match case {
            MetadataCase::Utimens => {
                for rel in ["writable/note.txt", "open/readme.txt"] {
                    let probe = FsProbe::Utimens {
                        path: state.abs_path(rel),
                    };
                    ensure!(outcome(state, probe)? == expected(rel), "utimens({rel})");
                }
            }
            MetadataCase::ChmodFd => {
                for (rel, mode) in [("writable/note.txt", 0o644), ("open/readme.txt", 0o600)] {
                    let probe = FsProbe::Chmod {
                        path: state.abs_path(rel),
                        mode,
                        via: ChmodVia::Fd,
                    };
                    ensure!(outcome(state, probe)? == expected(rel), "chmod({rel})");
                }
            }
            #[cfg(target_os = "linux")]
            MetadataCase::Xattr => Self::check_xattr(state)?,
            #[cfg(target_os = "linux")]
            MetadataCase::ChmodNoFollow => {
                let nofollow = FsProbe::Chmod {
                    path: state.abs_path("links/to_open"),
                    mode: 0o600,
                    via: ChmodVia::NoFollow,
                };
                ensure!(outcome(state, nofollow)? == ProbeOutcome::Denied);
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn guest_openat2_io_probe(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        state.host_mkdir("writable/oa2")?;
        let dir = state.abs_path("writable/oa2");
        ensure!(
            state.probe(&pol, FsProbe::Openat2 { dir: dir.clone() })? == ProbeOutcome::Allowed,
            "openat2 RESOLVE_* probe failed"
        );
        ensure!(
            state.probe(&pol, FsProbe::IoSurface { dir })? == ProbeOutcome::Allowed,
            "preadv2/pwritev2/fsync/memfd probe failed"
        );
        let _ = std::fs::remove_dir_all(state.abs_path("writable/oa2"));
        state.nodes.remove("writable/oa2");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn interactive_grant_probe(state: &mut SandboxState, rng: &mut Rng) -> anyhow::Result<()> {
        let allow_grant = rng.bool();
        state.host_write_file("vault/grant_target.txt", b"granted-payload", false)?;
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "denyRead": [state.abs_path("vault/grant_target.txt")],
                "denyReadAlways": [state.abs_path("vault/hard.key")],
                "allowWrite": ["/dev/null", state.abs_path("vault/grant_target.txt")]
            },
            "network": { "allowNetwork": true }
        })];
        let read_soft = Probe::from(FsProbe::Read {
            path: state.abs_path("vault/grant_target.txt"),
        });
        let mut soft_spec = RunSpec::worker(state.root(), &pol, &read_soft, &state.ctx)?;
        soft_spec.responder = if allow_grant {
            ResponderMode::GrantAllow
        } else {
            ResponderMode::GrantDeny
        };
        let soft_res = state.ctx.execute(&soft_spec)?;
        ensure!(
            soft_res.has_query(),
            "expected interactive query monitor on soft denyRead"
        );
        let reply = ProbeReply::try_from(&soft_res).context("soft grant reply")?;
        ensure!(reply.outcome()? == ProbeOutcome::from(allow_grant));
        if allow_grant {
            ensure!(reply.into_output() == b"granted-payload");
        }

        let grant_target = state.abs_path("vault/grant_target.txt");
        ensure!(
            soft_res
                .traps
                .iter()
                .any(|record| record.reports(&grant_target))
                != allow_grant,
            "denied interactive query must emit state=info denial monitor"
        );
        Self::verify_memo_and_deferral(state, &mut soft_spec, &grant_target)?;

        soft_spec.args = Probe::from(FsProbe::Unlink { path: grant_target })
            .argv()
            .context("encode probe")?;
        let unlink_res = state.ctx.execute(&soft_spec)?;
        ensure!(
            unlink_res.has_query(),
            "expected interactive query monitor on removing a soft denyRead name"
        );
        ensure!(
            ProbeOutcome::try_from(&unlink_res).context("unlink grant outcome")?
                == ProbeOutcome::from(allow_grant)
        );
        let read_hard = Probe::from(FsProbe::Read {
            path: state.abs_path("vault/hard.key"),
        });
        soft_spec.args = read_hard.argv().context("encode probe")?;
        soft_spec.responder = ResponderMode::GrantAllow;
        let hard_res = state.ctx.execute(&soft_spec)?;
        if allow_grant {
            state.nodes.remove("vault/grant_target.txt");
        }
        ensure!(
            ProbeOutcome::try_from(&hard_res).context("hard deny outcome")? == ProbeOutcome::Denied,
            "denyReadAlways must reject even with GrantAllow"
        );
        ensure!(
            !hard_res.has_query(),
            "denyReadAlways must never emit query"
        );
        Ok(())
    }

    const SEED_TARGETS: &[&str] = &[
        "open/seeded.txt",
        "writable/seeded.txt",
        "writable/sub/cert.pem",
        "writable/sub/plain.log",
        "guarded/blocked/extra.txt",
        "vault/extra_secret.txt",
        "writable/[bracket].txt",
    ];

    const RESPONDERS: &[ResponderMode] = &[
        ResponderMode::ObserveFd,
        ResponderMode::ObserveSocket,
        ResponderMode::GrantDeny,
        ResponderMode::GrantAllow,
    ];

    #[cfg(unix)]
    const DYNAMIC_LINKS: &[&str] = &[
        "links/dyn_a",
        "links/dyn_b",
        "writable/sym_out",
        "writable/sym_ok",
    ];

    #[cfg(unix)]
    const SYMLINK_TARGETS: &[&str] = &[
        "../open/readme.txt",
        "../vault/secret.txt",
        "../vault/hard.key",
        "../writable/note.txt",
        "nonexistent_target",
        "../vault",
        "../writable",
        "../guarded/blocked",
    ];

    /// Paths the fixed scenarios rely on, never removed or replaced.
    #[cfg(target_os = "linux")]
    const PINNED: &[&str] = &[
        "open/readme.txt",
        "writable/note.txt",
        "links/to_open",
        "links/to_secret",
        "vault/secret.txt",
        "vault/hard.key",
    ];

    /// Adds a selector after the ones in `history` and returns its list and
    /// the path it was spelled from.
    fn draw_selector(
        rng: &mut Rng,
        policy: &mut PolicyModel,
        paths: &[String],
        history: &[(PolicyList, String)],
        requested_list: PolicyList,
        shape: SelectorShape,
        nested: bool,
    ) -> anyhow::Result<(PolicyList, String)> {
        let inside = |dir: &str| -> Vec<String> {
            paths
                .iter()
                .filter(|rel| rel.is_strictly_under(dir))
                .cloned()
                .collect()
        };
        let carve = history
            .iter()
            .rev()
            .find(|(list, _)| list.is_allow() != requested_list.is_allow())
            .map(|(_, rel)| (requested_list, rel))
            .or_else(|| {
                history
                    .last()
                    .map(|(_, rel)| (requested_list.opposite(), rel))
            })
            .filter(|_| nested);
        let list = carve.map_or(requested_list, |(list, _)| list);
        let nested_paths = match carve {
            Some((_, outer)) => {
                let below = inside(outer);
                if below.is_empty() {
                    inside(outer.rsplit_once('/').map_or("", |(parent, _)| parent))
                } else {
                    below
                }
            }
            None => Vec::new(),
        };
        let pool = if nested_paths.is_empty() {
            paths
        } else {
            &nested_paths
        };
        let rel = rng.choice(pool).context("empty selector pool")?.clone();
        let selector = shape.selector(list, &rel);
        policy[list].insert(selector);
        Ok((list, rel))
    }

    /// Splits the tree's paths into directories and everything else.
    fn split_dirs(state: &SandboxState) -> (Vec<String>, Vec<String>) {
        state.lexical_paths().into_iter().partition(|rel| {
            matches!(
                state.resolve(rel, true),
                ResolvedTarget::Node {
                    kind: NodeKind::Dir { .. },
                    ..
                }
            )
        })
    }

    /// A fresh `.txt` and `.pem` name in every directory, so selectors and
    /// writes can name paths that do not exist yet.
    fn fresh_paths(state: &SandboxState) -> Vec<String> {
        let (dirs, _) = Self::split_dirs(state);
        dirs.into_iter()
            .flat_map(|rel| [format!("{rel}/fresh.txt"), format!("{rel}/fresh.pem")])
            .collect()
    }

    /// Existing non-directories, plus the names from [`Self::fresh_paths`].
    fn write_candidates(state: &SandboxState) -> Vec<String> {
        let (_, mut candidates) = Self::split_dirs(state);
        candidates.extend(Self::fresh_paths(state));
        candidates
    }

    fn expected_write(
        state: &SandboxState,
        mode: WriteMode,
        rel: &str,
        resolved: &ResolvedTarget<'_>,
        symlinks: &[String],
    ) -> anyhow::Result<bool> {
        let ((
            ResolvedTarget::Node {
                rel: target,
                kind: NodeKind::File { .. },
            },
            WriteMode::Write | WriteMode::Truncate,
        )
        | (
            ResolvedTarget::Missing {
                rel: target,
                parent_exists: true,
            },
            WriteMode::Write | WriteMode::CreateExcl,
        )) = (resolved, mode)
        else {
            return Ok(false);
        };
        let oracle = state.oracle()?;
        if cfg!(target_os = "macos") && symlinks.iter().any(|link| !oracle.can_read_symlink(link)) {
            return Ok(false);
        }
        let decision = if cfg!(target_os = "linux") && mode == WriteMode::Truncate {
            let entry = Entry {
                label: target.clone(),
                lexical: rel.to_owned(),
            };
            oracle.mutation(state, Mutation::Plain, &[entry])
        } else {
            oracle.write(target, rel)
        };
        Ok(decision.effective_allow(state.policy.responder))
    }

    /// A write root below a regular file does not exist, like a missing one,
    /// and must not keep the sandbox from starting.
    fn check_write_root_under_file(state: &SandboxState) -> anyhow::Result<()> {
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("open/readme.txt/below")]
            },
            "network": { "allowNetwork": true }
        })];
        let read = FsProbe::Read {
            path: state.abs_path("open/readme.txt"),
        };
        ensure!(state.probe(&pol, read)? == ProbeOutcome::Allowed);
        Ok(())
    }

    fn check_mkdir_p_existing_denied(state: &SandboxState) -> anyhow::Result<()> {
        let pol = [json!({
            "filesystem": { "allowRead": ["/"], "allowWrite": ["/dev/null"] },
            "network": { "allowNetwork": true }
        })];
        let mkdir_dir = FsProbe::Mkdir {
            path: state.abs_path("open"),
            parents: true,
        };
        ensure!(
            state.probe(&pol, mkdir_dir)? == ProbeOutcome::Allowed,
            "mkdir -p on existing denied dir must succeed"
        );
        let mkdir_file = FsProbe::Mkdir {
            path: state.abs_path("open/readme.txt"),
            parents: true,
        };
        ensure!(
            state.probe(&pol, mkdir_file)? == ProbeOutcome::Denied,
            "mkdir -p on existing denied file must preserve EEXIST failure"
        );
        Ok(())
    }

    fn check_deny_read_blocks_delete(state: &mut SandboxState) -> anyhow::Result<()> {
        state.host_mkdir("writable/protect_dir")?;
        state.host_write_file("writable/protect_dir/secret.dat", b"keep", false)?;
        state.host_write_file("writable/protect_dir/sibling.dat", b"drop", false)?;
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")],
                "denyReadAlways": [state.abs_path("writable/protect_dir/secret.dat")]
            },
            "network": { "allowNetwork": true }
        })];
        let mut check_pm = state.policy.clone();
        check_pm[PolicyList::DenyReadAlways]
            .insert(Selector::literal("writable/protect_dir/secret.dat"));
        ensure!(FsOracle::new(&check_pm, state)?.read_denied_under(state, "writable/protect_dir"));

        let unlink_secret = FsProbe::Unlink {
            path: state.abs_path("writable/protect_dir/secret.dat"),
        };
        ensure!(
            state.probe(&pol, unlink_secret)? == ProbeOutcome::Denied,
            "denyReadAlways file must not be unlinked"
        );
        let unlink_sibling = FsProbe::Unlink {
            path: state.abs_path("writable/protect_dir/sibling.dat"),
        };
        ensure!(
            state.probe(&pol, unlink_sibling)? == ProbeOutcome::Allowed,
            "readable sibling in writable dir must unlink cleanly"
        );
        state.nodes.remove("writable/protect_dir/sibling.dat");

        let rmdir_tree = FsProbe::Rmdir {
            path: state.abs_path("writable/protect_dir"),
            recursive: true,
        };
        ensure!(
            state.probe(&pol, rmdir_tree)? == ProbeOutcome::Denied,
            "directory holding denyReadAlways descendant must not be removed"
        );
        ensure!(
            state.abs_path("writable/protect_dir/secret.dat").exists(),
            "denyReadAlways file must survive rm -r"
        );
        let removed: Vec<String> = state
            .nodes
            .keys()
            .filter(|rel| {
                rel.is_strictly_under("writable/protect_dir")
                    && state.abs_path(rel).symlink_metadata().is_err()
            })
            .cloned()
            .collect();
        for rel in removed {
            state.nodes.remove(&rel);
        }
        Ok(())
    }

    fn check_deny_read_blocks_ancestor_rename(state: &mut SandboxState) -> anyhow::Result<()> {
        state.host_mkdir("writable/locked_sub")?;
        state.host_write_file("writable/locked_sub/private.txt", b"secret", false)?;
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")],
                "denyRead": [state.abs_path("writable/locked_sub/private.txt")]
            },
            "network": { "allowNetwork": true }
        })];
        let rename = FsProbe::Rename {
            from: state.abs_path("writable/locked_sub"),
            to: state.abs_path("writable/moved_sub"),
        };
        ensure!(
            state.probe(&pol, rename)? == ProbeOutcome::Denied,
            "renaming ancestor of denyRead file must be denied"
        );
        Ok(())
    }

    #[cfg(unix)]
    fn check_hardlink_follow_modes(state: &mut SandboxState) -> anyhow::Result<()> {
        state.host_write_file("writable/hl_src.txt", b"hl-data", false)?;
        state.host_symlink("hl_src.txt", "writable/hl_sym")?;
        let _ = std::fs::remove_file(state.abs_path("writable/hl_followed"));
        let _ = std::fs::remove_file(state.abs_path("writable/hl_unfollowed"));
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")],
                "denyWrite": [state.abs_path("writable/blocked_hl")]
            },
            "network": { "allowNetwork": true }
        })];
        for (dst, follow) in [
            ("writable/hl_followed", true),
            ("writable/hl_unfollowed", false),
        ] {
            let link = FsProbe::Link {
                src: state.abs_path("writable/hl_sym"),
                dst: state.abs_path(dst),
                follow,
            };
            ensure!(
                state.probe(&pol, link)? == ProbeOutcome::Allowed,
                "hardlink to {dst} with follow={follow} must succeed"
            );
        }
        let meta_f = std::fs::symlink_metadata(state.abs_path("writable/hl_followed"))
            .context("followed link exists")?;
        let meta_u = std::fs::symlink_metadata(state.abs_path("writable/hl_unfollowed"))
            .context("unfollowed link exists")?;
        ensure!(meta_f.is_file());
        ensure!(meta_u.file_type().is_symlink());
        let _ = std::fs::remove_file(state.abs_path("writable/hl_followed"));
        let _ = std::fs::remove_file(state.abs_path("writable/hl_unfollowed"));
        Ok(())
    }

    fn check_glob_write_carveout(state: &mut SandboxState) -> anyhow::Result<()> {
        state.host_mkdir("cache/nested")?;
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [format!("{}/cache/**/*.pem", state.root().display())],
                "denyWrite": ["**/*.pem"]
            },
            "network": { "allowNetwork": true }
        })];
        let allow_pem = FsProbe::Write {
            path: state.abs_path("cache/nested/cert.pem"),
            data: "cert-body".to_owned(),
        };
        let deny_other = FsProbe::Write {
            path: state.abs_path("cache/nested/other.txt"),
            data: "blocked".to_owned(),
        };
        ensure!(state.probe(&pol, allow_pem)? == ProbeOutcome::Allowed);
        ensure!(state.probe(&pol, deny_other)? == ProbeOutcome::Denied);
        let ino = state.alloc_inode();
        state.nodes.insert(
            "cache/nested/cert.pem".to_owned(),
            NodeKind::File {
                inode: ino,
                bytes: b"cert-body".to_vec(),
                mode: 0o644,
                has_xattr: false,
            },
        );
        Ok(())
    }

    /// The paths of the policy's absolute selectors, up to the first glob,
    /// and their ancestors.
    #[cfg(target_os = "linux")]
    fn selected(state: &SandboxState) -> BTreeSet<&str> {
        state
            .policy
            .lists
            .iter()
            .flatten()
            .filter(|selector| selector.base != SelectorBase::Relative)
            .flat_map(|selector| {
                let end = selector
                    .rel
                    .split('/')
                    .take_while(|part| !Selector::has_glob_bytes(part))
                    .map(|part| part.len() + 1)
                    .sum::<usize>();
                selector.rel[..end.saturating_sub(1)].lineage()
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn entry(state: &SandboxState, rel: &str) -> Option<Entry> {
        match state.resolve(rel, false) {
            ResolvedTarget::Node { rel: label, .. }
            | ResolvedTarget::Missing { rel: label, .. } => Some(Entry {
                label,
                lexical: rel.to_owned(),
            }),
            ResolvedTarget::Escaped | ResolvedTarget::Loop => None,
        }
    }

    #[cfg(target_os = "linux")]
    fn unpinned(state: &SandboxState, paths: &[String]) -> Vec<Entry> {
        paths
            .iter()
            .filter_map(|rel| Self::entry(state, rel))
            .filter(|entry| {
                !entry.label.is_empty()
                    && !Self::PINNED
                        .iter()
                        .any(|pinned| pinned.is_under(&entry.label))
            })
            .collect()
    }

    /// `rename` between two names of one inode succeeds and changes nothing.
    #[cfg(target_os = "linux")]
    fn same_file(left: &Path, right: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        match (left.symlink_metadata(), right.symlink_metadata()) {
            (Ok(left), Ok(right)) => (left.dev(), left.ino()) == (right.dev(), right.ino()),
            _ => false,
        }
    }

    #[cfg(target_os = "linux")]
    fn kernel_allows(state: &SandboxState, op: EntryOp, source: &Entry, name: &Entry) -> bool {
        let is_dir = |node: &NodeKind| matches!(node, NodeKind::Dir { .. });
        let creatable = matches!(
            state.resolve(&name.lexical, false),
            ResolvedTarget::Missing {
                parent_exists: true,
                ..
            }
        );
        let source_node = state.nodes.get(&source.label);
        let name_node = state.nodes.get(&name.label);
        match op {
            EntryOp::Unlink => source_node.is_some_and(|node| !is_dir(node)),
            EntryOp::Link => source_node.is_some_and(|node| !is_dir(node)) && creatable,
            EntryOp::Symlink => creatable,
            EntryOp::Rename => match (source_node, name_node) {
                (None, _) => false,
                (Some(node), None) if is_dir(node) => {
                    creatable && !name.label.is_under(&source.label)
                }
                (Some(_), None) => creatable,
                (Some(node), Some(other)) => !is_dir(node) && !is_dir(other),
            },
        }
    }

    #[cfg(target_os = "linux")]
    fn update_entry(state: &mut SandboxState, op: EntryOp, source: &Entry, name: &Entry) {
        match op {
            EntryOp::Unlink => {
                state.nodes.remove(&source.label);
            }
            EntryOp::Link => {
                if let Some(node) = state.nodes.get(&source.label).cloned() {
                    state.nodes.insert(name.label.clone(), node);
                }
            }
            EntryOp::Symlink => {
                let target = state.abs_path(&source.lexical);
                state.nodes.insert(
                    name.label.clone(),
                    NodeKind::Symlink {
                        target: target.to_string_lossy().into_owned(),
                    },
                );
            }
            EntryOp::Rename => {
                let moved: Vec<String> = state
                    .nodes
                    .keys()
                    .filter(|rel| rel.is_under(&source.label))
                    .cloned()
                    .collect();
                for rel in moved {
                    if let Some(node) = state.nodes.remove(&rel) {
                        let rest = &rel[source.label.len()..];
                        state.nodes.insert(format!("{}{rest}", name.label), node);
                    }
                }
            }
        }
    }

    /// Runs under the seeded policy: xattr access is a syscall-surface
    /// check, not a policy decision.
    #[cfg(target_os = "linux")]
    fn check_xattr(state: &mut SandboxState) -> anyhow::Result<()> {
        state.host_write_file("writable/xattr_probe.txt", b"xa", true)?;
        let mut policy = PolicyModel {
            delivery: state.policy.delivery,
            ..PolicyModel::standard_seeded()
        };
        let path = state.abs_path("writable/xattr_probe.txt");
        for op in [XattrOp::List, XattrOp::LList, XattrOp::FList] {
            let probe = FsProbe::Xattr {
                path: path.clone(),
                op,
            };
            let res = state.run_policy(&policy, probe)?;
            ensure!(
                ProbeReply::try_from(&res).context("xattr list reply")?
                    == ProbeReply::Allowed {
                        output: b"found".into()
                    }
            );
        }
        let remove = FsProbe::Xattr {
            path,
            op: XattrOp::FRemove,
        };
        let res = state.run_policy(&policy, remove)?;
        ensure!(
            ProbeOutcome::try_from(&res).context("xattr remove outcome")? == ProbeOutcome::Allowed
        );

        let symlink_list = FsProbe::Xattr {
            path: state.abs_path("links/to_secret"),
            op: XattrOp::LList,
        };
        let res = state.run_policy(&policy, symlink_list)?;
        ensure!(
            ProbeReply::try_from(&res).context("xattr symlink reply")?
                == ProbeReply::Allowed {
                    output: b"absent".into()
                }
        );

        policy.responder = ResponderMode::GrantDeny;
        let denied_set = FsProbe::Xattr {
            path: state.abs_path("open/readme.txt"),
            op: XattrOp::Set,
        };
        let res = state.run_policy(&policy, denied_set)?;
        ensure!(ProbeOutcome::try_from(&res).context("xattr set outcome")? == ProbeOutcome::Denied);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_memo_and_deferral(
        state: &SandboxState,
        soft_spec: &mut RunSpec<'_>,
        grant_target: &Path,
    ) -> anyhow::Result<()> {
        let repeat_read = Probe::from(ExitProbe::ReadAttempts {
            path: grant_target.to_path_buf(),
            attempts: 3,
            exit_code: 0,
        });
        soft_spec.args = repeat_read.argv().context("encode probe")?;
        let repeat_res = state.ctx.execute(soft_spec)?;
        let query_count = repeat_res
            .traps
            .iter()
            .filter(|record| record.queries(grant_target))
            .count();
        ensure!(
            query_count == 1,
            "repeated accesses in one run must query once: {:?}",
            repeat_res.traps
        );

        let unlisted = state.abs_path("vault/unlisted.txt");
        std::fs::write(&unlisted, b"unlisted")?;
        let allow_miss_pol = [json!({
            "filesystem": {
                "denyRead": ["/"],
                "allowRead": [
                    "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev",
                    &state.ctx.exe
                ],
                "allowWrite": ["/dev/null"]
            },
            "network": { "allowNetwork": true }
        })];
        let mut miss_spec = RunSpec {
            policies: &allow_miss_pol,
            responder: ResponderMode::GrantDeny,
            args: Probe::from(ExitProbe::ReadAttempts {
                path: unlisted.clone(),
                attempts: 2,
                exit_code: 0,
            })
            .argv()
            .context("encode probe")?,
            ..*soft_spec
        };
        let miss_ok = state.ctx.execute(&miss_spec)?;
        ensure!(
            !miss_ok.traps.iter().any(|record| record.reports(&unlisted)),
            "AllowMiss query denied on a successful command must not flush state=info: {:?}",
            miss_ok.traps
        );
        miss_spec.args = Probe::from(ExitProbe::ReadAttempts {
            path: unlisted.clone(),
            attempts: 2,
            exit_code: 1,
        })
        .argv()
        .context("encode probe")?;
        let miss_fail = state.ctx.execute(&miss_spec)?;
        ensure!(
            miss_fail
                .traps
                .iter()
                .any(|record| record.reports(&unlisted)),
            "AllowMiss query denied on a failing command must flush state=info: {:?}",
            miss_fail.traps
        );
        Ok(())
    }
}
