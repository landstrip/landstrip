// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
use super::context::RunSpec;
use super::context::{PolicyDelivery, ResponderMode, SandboxContext};
use super::machine::{Require, ScenarioMachine};
use super::oracle::{Decision, Entry, FsOracle, Mutation, RelPath};
#[cfg(unix)]
use super::probe::ChmodVia;
#[cfg(target_os = "linux")]
use super::probe::{ExitProbe, Probe, XattrOp};
use super::probe::{FsProbe, ProbeOutcome, ProbeReply};
use super::state::{
    NodeKind, PolicyModel, ReadBase, ResolvedTarget, SandboxState, Selector, SelectorBase,
};
use hegel::{DefaultGenerator, TestCase, generators as gs};
use serde_json::json;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, DefaultGenerator)]
pub enum PolicyList {
    AllowRead,
    DenyRead,
    DenyReadAlways,
    AllowWrite,
    DenyWrite,
    DenyWriteAlways,
}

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, DefaultGenerator)]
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
        let leaf = extension.clone().unwrap_or_else(|| name.to_owned());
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, DefaultGenerator)]
pub enum WriteMode {
    Write,
    CreateExcl,
    Truncate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryMutateCase {
    MkdirExistingDenied,
    DenyReadBlocksDelete,
    DenyReadBlocksAncestorRename,
    #[cfg(unix)]
    HardlinkFollowModes,
    GlobWriteCarveout,
    WriteRootUnderFile,
}

impl EntryMutateCase {
    const ALL: &[Self] = &[
        Self::MkdirExistingDenied,
        Self::DenyReadBlocksDelete,
        Self::DenyReadBlocksAncestorRename,
        #[cfg(unix)]
        Self::HardlinkFollowModes,
        Self::GlobWriteCarveout,
        Self::WriteRootUnderFile,
    ];
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataCase {
    Utimens,
    ChmodFd,
    #[cfg(target_os = "linux")]
    Xattr,
    #[cfg(target_os = "linux")]
    ChmodNoFollow,
}

#[cfg(unix)]
impl MetadataCase {
    const ALL: &[Self] = &[
        Self::Utimens,
        Self::ChmodFd,
        #[cfg(target_os = "linux")]
        Self::Xattr,
        #[cfg(target_os = "linux")]
        Self::ChmodNoFollow,
    ];
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, DefaultGenerator)]
pub enum EntryOp {
    Unlink,
    Rename,
    Link,
    Symlink,
}

/// Where an entry change picks its names, beyond anywhere in the tree.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, DefaultGenerator)]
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

pub struct FsPolicy {
    state: SandboxState,
}

impl ScenarioMachine for FsPolicy {
    const STEPS: i64 = 14;

    fn new(ctx: SandboxContext) -> Self {
        Self {
            state: SandboxState::new(ctx),
        }
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    reason = "Hegel state machine rules and invariants take TestCase by value"
)]
impl FsPolicy {
    #[rule]
    fn host_seed_file(&mut self, tc: TestCase) {
        let rel = tc.draw(gs::sampled_from(Self::SEED_TARGETS));
        let tag = tc.draw(gs::integers::<u16>().min_value(1).max_value(999));
        let with_xattr = tc.draw(gs::booleans());
        let body = format!("seed-{tag}\n");
        self.state.host_write_file(rel, body.as_bytes(), with_xattr);
    }

    #[cfg(unix)]
    #[rule]
    fn host_make_symlink(&mut self, tc: TestCase) {
        let link_rel = tc.draw(gs::sampled_from(Self::DYNAMIC_LINKS));
        let target = tc.draw(gs::sampled_from(Self::SYMLINK_TARGETS));
        self.state.host_symlink(target, link_rel);
    }

    #[rule]
    fn host_configure_policy(&mut self, tc: TestCase) {
        let seeded = tc.draw(gs::booleans());
        let read_base = tc.draw(gs::default::<ReadBase>());
        let delivery = tc.draw(gs::default::<PolicyDelivery>());
        let responder = tc.draw(gs::sampled_from(Self::RESPONDERS));
        let count = tc.draw(gs::integers::<usize>().min_value(1).max_value(7));
        let mut policy = if seeded {
            PolicyModel::standard_seeded()
        } else {
            PolicyModel {
                network: self.state.policy.network,
                ..PolicyModel::default()
            }
        };
        let mut paths = self.state.lexical_paths();
        paths.extend(Self::fresh_paths(&self.state));
        tc.assume(!paths.is_empty());
        let mut history: Vec<(PolicyList, String)> = [
            (PolicyList::AllowRead, &policy.allow_read),
            (PolicyList::AllowWrite, &policy.allow_write),
            (PolicyList::DenyRead, &policy.deny_read),
            (PolicyList::DenyReadAlways, &policy.deny_read_always),
            (PolicyList::DenyWrite, &policy.deny_write),
            (PolicyList::DenyWriteAlways, &policy.deny_write_always),
        ]
        .into_iter()
        .flat_map(|(list, selectors)| {
            selectors
                .iter()
                .map(move |selector| (list, selector.rel.clone()))
        })
        .collect();
        for _ in 0..count {
            let requested_list = tc.draw(gs::default::<PolicyList>());
            let shape = tc.draw(gs::default::<SelectorShape>());
            let nested = tc.draw(gs::booleans());
            let applied = Self::draw_selector(
                &tc,
                &mut policy,
                &paths,
                &history,
                requested_list,
                shape,
                nested,
            );
            history.push(applied);
        }
        policy.read_base = read_base;
        policy.delivery = delivery;
        policy.responder = responder;
        self.state.policy = policy;
    }

    #[rule]
    fn guest_read_probe(&mut self, tc: TestCase) {
        let candidates: Vec<String> = self
            .state
            .lexical_paths()
            .into_iter()
            .filter(|rel| {
                !matches!(
                    self.state.resolve(rel, false),
                    ResolvedTarget::Node {
                        kind: NodeKind::Dir { .. },
                        ..
                    }
                )
            })
            .collect();
        tc.assume(!candidates.is_empty());
        let rel = tc.draw(gs::sampled_from(&candidates));
        let probe = FsProbe::Read {
            path: self.state.abs_path(&rel),
        };
        let result = self.state.run_policy(&self.state.policy, probe);
        let outcome = ProbeOutcome::try_from(&result).require("read probe outcome");
        let responder = self.state.policy.responder;

        let (resolved, symlinks) = self.state.resolve_traced(&rel, true);
        let ResolvedTarget::Node {
            rel: target_rel,
            kind: NodeKind::File { bytes, .. },
        } = resolved
        else {
            assert_eq!(
                outcome,
                ProbeOutcome::Denied,
                "read({rel}) on non-file unexpectedly succeeded"
            );
            return;
        };
        let oracle = self.state.oracle();
        let symlink_denied =
            cfg!(target_os = "macos") && symlinks.iter().any(|link| !oracle.can_read_symlink(link));
        let decision = if symlink_denied {
            Decision::DenyMatch
        } else {
            oracle.read(&target_rel, &rel)
        };
        let should_succeed = decision.effective_allow(responder);
        assert_eq!(
            outcome,
            ProbeOutcome::from(should_succeed),
            "read({rel} -> {target_rel}) decision={decision:?} responder={responder:?} policy={:?} stderr={}",
            self.state.policy,
            result.stderr
        );
        if should_succeed {
            assert_eq!(
                ProbeReply::try_from(&result)
                    .require("read probe reply")
                    .into_output(),
                bytes,
                "read({rel}) content mismatch"
            );
        }
        if decision == Decision::Always {
            let target = self.state.abs_path(&target_rel);
            assert!(
                !result.traps.iter().any(|t| {
                    t.get("state") == Some("query")
                        && t.get("path").map(Path::new) == Some(target.as_path())
                }),
                "hard denyReadAlways must never emit query monitor"
            );
        }
    }

    #[rule]
    fn guest_write_probe(&mut self, tc: TestCase) {
        let candidates = Self::write_candidates(&self.state);
        tc.assume(!candidates.is_empty());
        let rel = tc.draw(gs::sampled_from(&candidates));
        let mode = tc.draw(gs::default::<WriteMode>());
        let payload_id = tc.draw(gs::integers::<u16>().min_value(1).max_value(998));
        let path = self.state.abs_path(&rel);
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
        let (resolved, symlinks) = self
            .state
            .resolve_traced(&rel, mode != WriteMode::CreateExcl);
        let expected_ok = Self::expected_write(&self.state, mode, &rel, &resolved, &symlinks);
        let result = self.state.run_policy(&self.state.policy, probe);
        assert_eq!(
            ProbeOutcome::try_from(&result).require("write probe outcome"),
            ProbeOutcome::from(expected_ok),
            "write({mode:?}, {rel} -> {resolved:?}) responder={:?} policy={:?} stderr={}",
            self.state.policy.responder,
            self.state.policy,
            result.stderr
        );
        if !expected_ok {
            if let ResolvedTarget::Missing {
                rel: target,
                parent_exists: true,
            } = &resolved
            {
                assert!(
                    matches!(
                        self.state.abs_path(target).symlink_metadata(),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    ),
                    "denied write changed missing target {target}"
                );
            }
            return;
        }
        match resolved {
            ResolvedTarget::Node {
                kind: NodeKind::File {
                    inode, mut bytes, ..
                },
                ..
            } => {
                if mode == WriteMode::Truncate {
                    bytes.resize(4, 0);
                } else {
                    bytes = payload.into_bytes();
                }
                for node in self.state.nodes.values_mut() {
                    if let NodeKind::File {
                        inode: other,
                        bytes: content,
                        ..
                    } = node
                        && *other == inode
                    {
                        content.clone_from(&bytes);
                    }
                }
            }
            ResolvedTarget::Missing { rel, .. } => {
                let inode = self.state.alloc_inode();
                self.state.nodes.insert(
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
    }

    #[rule]
    fn guest_entry_mutate_probe(&mut self, tc: TestCase) {
        let case = tc.draw(gs::sampled_from(EntryMutateCase::ALL));
        match case {
            EntryMutateCase::MkdirExistingDenied => {
                Self::check_mkdir_p_existing_denied(&self.state);
            }
            EntryMutateCase::DenyReadBlocksDelete => {
                Self::check_deny_read_blocks_delete(&mut self.state);
            }
            EntryMutateCase::DenyReadBlocksAncestorRename => {
                Self::check_deny_read_blocks_ancestor_rename(&mut self.state);
            }
            #[cfg(unix)]
            EntryMutateCase::HardlinkFollowModes => {
                Self::check_hardlink_follow_modes(&mut self.state);
            }
            EntryMutateCase::GlobWriteCarveout => Self::check_glob_write_carveout(&mut self.state),
            EntryMutateCase::WriteRootUnderFile => Self::check_write_root_under_file(&self.state),
        }
    }

    #[cfg(target_os = "linux")]
    #[rule]
    fn guest_entry_change_probe(&mut self, tc: TestCase) {
        let op = tc.draw(gs::default::<EntryOp>());
        let focus = tc.draw(gs::default::<Focus>());
        let mut paths = self.state.lexical_paths();
        let mut names = Self::write_candidates(&self.state);
        if focus == Focus::Selected {
            let selected = Self::selected(&self.state);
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
                .filter_map(|rel| Self::entry(&self.state, rel))
                .collect()
        } else {
            Self::unpinned(&self.state, &paths)
        };
        let mut names = Self::unpinned(&self.state, &names);
        if focus == Focus::ReadBoundary {
            let oracle = self.state.oracle();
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
        tc.assume(!sources.is_empty() && !names.is_empty());
        let source = tc.draw(gs::sampled_from(&sources));
        let name = tc.draw(gs::sampled_from(&names));
        let (src, dst) = (
            self.state.abs_path(&source.lexical),
            self.state.abs_path(&name.lexical),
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
        let decision = self
            .state
            .oracle()
            .mutation(&self.state, mutation, &entries);
        let kernel = Self::kernel_allows(&self.state, op, &source, &name);
        let expected = kernel && decision.effective_allow(self.state.policy.responder);
        let result = self.state.run_policy(&self.state.policy, probe);
        assert_eq!(
            ProbeOutcome::try_from(&result).require("entry change outcome"),
            ProbeOutcome::from(expected),
            "{op:?}({source:?}, {name:?}) decision={decision:?} kernel={kernel} responder={:?} policy={:?} stderr={}",
            self.state.policy.responder,
            self.state.policy,
            result.stderr
        );
        if expected && !same_file {
            Self::update_entry(&mut self.state, op, &source, &name);
        }
    }

    #[cfg(unix)]
    #[rule]
    fn guest_metadata_xattr_probe(&mut self, tc: TestCase) {
        let case = tc.draw(gs::sampled_from(MetadataCase::ALL));
        let policy = PolicyModel {
            responder: ResponderMode::None,
            ..self.state.policy.clone()
        };
        let oracle = self.state.oracle();
        let outcome = |state: &SandboxState, probe: FsProbe| {
            ProbeOutcome::try_from(&state.run_policy(&policy, probe)).require("metadata outcome")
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
                        path: self.state.abs_path(rel),
                    };
                    assert_eq!(outcome(&self.state, probe), expected(rel), "utimens({rel})");
                }
            }
            MetadataCase::ChmodFd => {
                for (rel, mode) in [("writable/note.txt", 0o644), ("open/readme.txt", 0o600)] {
                    let probe = FsProbe::Chmod {
                        path: self.state.abs_path(rel),
                        mode,
                        via: ChmodVia::Fd,
                    };
                    assert_eq!(outcome(&self.state, probe), expected(rel), "chmod({rel})");
                }
            }
            #[cfg(target_os = "linux")]
            MetadataCase::Xattr => Self::check_xattr(&mut self.state),
            #[cfg(target_os = "linux")]
            MetadataCase::ChmodNoFollow => {
                let nofollow = FsProbe::Chmod {
                    path: self.state.abs_path("links/to_open"),
                    mode: 0o600,
                    via: ChmodVia::NoFollow,
                };
                assert_eq!(outcome(&self.state, nofollow), ProbeOutcome::Denied);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[rule]
    fn guest_openat2_io_probe(&mut self, _tc: TestCase) {
        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": { "allowNetwork": true }
        })];
        self.state.host_mkdir("writable/oa2");
        let dir = self.state.abs_path("writable/oa2");
        assert_eq!(
            self.state
                .probe(&pol, FsProbe::Openat2 { dir: dir.clone() }),
            ProbeOutcome::Allowed,
            "openat2 RESOLVE_* probe failed"
        );
        assert_eq!(
            self.state.probe(&pol, FsProbe::IoSurface { dir }),
            ProbeOutcome::Allowed,
            "preadv2/pwritev2/fsync/memfd probe failed"
        );
        let _ = std::fs::remove_dir_all(self.state.abs_path("writable/oa2"));
        self.state.nodes.remove("writable/oa2");
    }

    #[cfg(target_os = "linux")]
    #[rule]
    fn interactive_grant_probe(&mut self, tc: TestCase) {
        let allow_grant = tc.draw(gs::booleans());
        self.state
            .host_write_file("vault/grant_target.txt", b"granted-payload", false);
        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "denyRead": [self.state.abs_path("vault/grant_target.txt")],
                "denyReadAlways": [self.state.abs_path("vault/hard.key")],
                "allowWrite": ["/dev/null", self.state.abs_path("vault/grant_target.txt")]
            },
            "network": { "allowNetwork": true }
        })];
        let read_soft = Probe::from(FsProbe::Read {
            path: self.state.abs_path("vault/grant_target.txt"),
        });
        let mut soft_spec = RunSpec {
            workdir: &self.state.root,
            cwd: None,
            policies: &pol,
            delivery: PolicyDelivery::JsonSingle,
            responder: if allow_grant {
                ResponderMode::GrantAllow
            } else {
                ResponderMode::GrantDeny
            },
            rename_on_query: None,
            inherited_fds: &[],
            env_overrides: &[],
            tool: &self.state.ctx.exe,
            args: read_soft.argv().require("encode probe"),
            timeout: Duration::from_secs(15),
        };
        let soft_res = self.state.ctx.execute(&soft_spec);
        assert!(
            soft_res
                .traps
                .iter()
                .any(|t| t.get("state") == Some("query")),
            "expected interactive query monitor on soft denyRead"
        );
        assert_eq!(
            ProbeOutcome::try_from(&soft_res).require("soft grant outcome"),
            ProbeOutcome::from(allow_grant)
        );
        if allow_grant {
            assert_eq!(
                ProbeReply::try_from(&soft_res)
                    .require("soft grant reply")
                    .into_output(),
                b"granted-payload"
            );
        }

        let grant_target = self.state.abs_path("vault/grant_target.txt");
        assert_eq!(
            soft_res.traps.iter().any(|t| {
                t.get("state") == Some("info")
                    && t.get("path").map(Path::new) == Some(grant_target.as_path())
            }),
            !allow_grant,
            "denied interactive query must emit state=info denial monitor"
        );
        Self::verify_memo_and_deferral(&self.state, &mut soft_spec, &grant_target);

        soft_spec.args = Probe::from(FsProbe::Unlink { path: grant_target })
            .argv()
            .require("encode probe");
        let unlink_res = self.state.ctx.execute(&soft_spec);
        assert!(
            unlink_res
                .traps
                .iter()
                .any(|t| t.get("state") == Some("query")),
            "expected interactive query monitor on removing a soft denyRead name"
        );
        assert_eq!(
            ProbeOutcome::try_from(&unlink_res).require("unlink grant outcome"),
            ProbeOutcome::from(allow_grant)
        );
        if allow_grant {
            self.state.nodes.remove("vault/grant_target.txt");
        }

        let read_hard = Probe::from(FsProbe::Read {
            path: self.state.abs_path("vault/hard.key"),
        });
        soft_spec.args = read_hard.argv().require("encode probe");
        soft_spec.responder = ResponderMode::GrantAllow;
        let hard_res = self.state.ctx.execute(&soft_spec);
        assert_eq!(
            ProbeOutcome::try_from(&hard_res).require("hard deny outcome"),
            ProbeOutcome::Denied,
            "denyReadAlways must reject even with GrantAllow"
        );
        assert!(
            !hard_res
                .traps
                .iter()
                .any(|t| t.get("state") == Some("query")),
            "denyReadAlways must never emit query"
        );
    }

    #[invariant(always_run)]
    fn verify_invariants(&self, _tc: TestCase) {
        self.state.verify_invariants();
    }
}

impl FsPolicy {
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
        tc: &TestCase,
        policy: &mut PolicyModel,
        paths: &[String],
        history: &[(PolicyList, String)],
        requested_list: PolicyList,
        shape: SelectorShape,
        nested: bool,
    ) -> (PolicyList, String) {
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
        let rel = tc.draw(gs::sampled_from(pool));
        let selector = shape.selector(list, &rel);
        match list {
            PolicyList::AllowRead => policy.allow_read.insert(selector),
            PolicyList::DenyRead => policy.deny_read.insert(selector),
            PolicyList::DenyReadAlways => policy.deny_read_always.insert(selector),
            PolicyList::AllowWrite => policy.allow_write.insert(selector),
            PolicyList::DenyWrite => policy.deny_write.insert(selector),
            PolicyList::DenyWriteAlways => policy.deny_write_always.insert(selector),
        };
        (list, rel)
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
        resolved: &ResolvedTarget,
        symlinks: &[String],
    ) -> bool {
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
            return false;
        };
        let oracle = state.oracle();
        if cfg!(target_os = "macos") && symlinks.iter().any(|link| !oracle.can_read_symlink(link)) {
            return false;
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
        decision.effective_allow(state.policy.responder)
    }

    /// A write root below a regular file does not exist, like a missing one,
    /// and must not keep the sandbox from starting.
    fn check_write_root_under_file(state: &SandboxState) {
        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("open/readme.txt/below")]
            },
            "network": { "allowNetwork": true }
        })];
        let read = FsProbe::Read {
            path: state.abs_path("open/readme.txt"),
        };
        assert_eq!(state.probe(&pol, read), ProbeOutcome::Allowed);
    }

    fn check_mkdir_p_existing_denied(state: &SandboxState) {
        let pol = vec![json!({
            "filesystem": { "allowRead": ["/"], "allowWrite": ["/dev/null"] },
            "network": { "allowNetwork": true }
        })];
        let mkdir_dir = FsProbe::Mkdir {
            path: state.abs_path("open"),
            parents: true,
        };
        assert_eq!(
            state.probe(&pol, mkdir_dir),
            ProbeOutcome::Allowed,
            "mkdir -p on existing denied dir must succeed"
        );
        let mkdir_file = FsProbe::Mkdir {
            path: state.abs_path("open/readme.txt"),
            parents: true,
        };
        assert_eq!(
            state.probe(&pol, mkdir_file),
            ProbeOutcome::Denied,
            "mkdir -p on existing denied file must preserve EEXIST failure"
        );
    }

    fn check_deny_read_blocks_delete(state: &mut SandboxState) {
        state.host_mkdir("writable/protect_dir");
        state.host_write_file("writable/protect_dir/secret.dat", b"keep", false);
        state.host_write_file("writable/protect_dir/sibling.dat", b"drop", false);
        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")],
                "denyReadAlways": [state.abs_path("writable/protect_dir/secret.dat")]
            },
            "network": { "allowNetwork": true }
        })];
        let mut check_pm = state.policy.clone();
        check_pm
            .deny_read_always
            .insert(Selector::literal("writable/protect_dir/secret.dat"));
        assert!(FsOracle::new(&check_pm, state).read_denied_under(state, "writable/protect_dir"));

        let unlink_secret = FsProbe::Unlink {
            path: state.abs_path("writable/protect_dir/secret.dat"),
        };
        assert_eq!(
            state.probe(&pol, unlink_secret),
            ProbeOutcome::Denied,
            "denyReadAlways file must not be unlinked"
        );
        let unlink_sibling = FsProbe::Unlink {
            path: state.abs_path("writable/protect_dir/sibling.dat"),
        };
        assert_eq!(
            state.probe(&pol, unlink_sibling),
            ProbeOutcome::Allowed,
            "readable sibling in writable dir must unlink cleanly"
        );
        state.nodes.remove("writable/protect_dir/sibling.dat");

        let rmdir_tree = FsProbe::Rmdir {
            path: state.abs_path("writable/protect_dir"),
            recursive: true,
        };
        assert_eq!(
            state.probe(&pol, rmdir_tree),
            ProbeOutcome::Denied,
            "directory holding denyReadAlways descendant must not be removed"
        );
        assert!(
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
    }

    fn check_deny_read_blocks_ancestor_rename(state: &mut SandboxState) {
        state.host_mkdir("writable/locked_sub");
        state.host_write_file("writable/locked_sub/private.txt", b"secret", false);
        let pol = vec![json!({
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
        assert_eq!(
            state.probe(&pol, rename),
            ProbeOutcome::Denied,
            "renaming ancestor of denyRead file must be denied"
        );
    }

    #[cfg(unix)]
    fn check_hardlink_follow_modes(state: &mut SandboxState) {
        state.host_write_file("writable/hl_src.txt", b"hl-data", false);
        state.host_symlink("hl_src.txt", "writable/hl_sym");
        let _ = std::fs::remove_file(state.abs_path("writable/hl_followed"));
        let _ = std::fs::remove_file(state.abs_path("writable/hl_unfollowed"));
        let pol = vec![json!({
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
            assert_eq!(
                state.probe(&pol, link),
                ProbeOutcome::Allowed,
                "hardlink to {dst} with follow={follow} must succeed"
            );
        }
        let meta_f = std::fs::symlink_metadata(state.abs_path("writable/hl_followed"))
            .require("followed link exists");
        let meta_u = std::fs::symlink_metadata(state.abs_path("writable/hl_unfollowed"))
            .require("unfollowed link exists");
        assert!(meta_f.is_file());
        assert!(meta_u.file_type().is_symlink());
        let _ = std::fs::remove_file(state.abs_path("writable/hl_followed"));
        let _ = std::fs::remove_file(state.abs_path("writable/hl_unfollowed"));
    }

    fn check_glob_write_carveout(state: &mut SandboxState) {
        state.host_mkdir("cache/nested");
        let pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [format!("{}/cache/**/*.pem", state.root.display())],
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
        assert_eq!(state.probe(&pol, allow_pem), ProbeOutcome::Allowed);
        assert_eq!(state.probe(&pol, deny_other), ProbeOutcome::Denied);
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
    }

    /// The paths of the policy's absolute selectors, up to the first glob,
    /// and their ancestors.
    #[cfg(target_os = "linux")]
    fn selected(state: &SandboxState) -> BTreeSet<&str> {
        let policy = &state.policy;
        [
            &policy.allow_read,
            &policy.deny_read,
            &policy.deny_read_always,
            &policy.allow_write,
            &policy.deny_write,
            &policy.deny_write_always,
        ]
        .into_iter()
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
    fn check_xattr(state: &mut SandboxState) {
        state.host_write_file("writable/xattr_probe.txt", b"xa", true);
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
            let res = state.run_policy(&policy, probe);
            assert_eq!(
                ProbeReply::try_from(&res).require("xattr list reply"),
                ProbeReply::Allowed {
                    output: b"found".into()
                }
            );
        }
        let remove = FsProbe::Xattr {
            path,
            op: XattrOp::FRemove,
        };
        let res = state.run_policy(&policy, remove);
        assert_eq!(
            ProbeOutcome::try_from(&res).require("xattr remove outcome"),
            ProbeOutcome::Allowed
        );

        let symlink_list = FsProbe::Xattr {
            path: state.abs_path("links/to_secret"),
            op: XattrOp::LList,
        };
        let res = state.run_policy(&policy, symlink_list);
        assert_eq!(
            ProbeReply::try_from(&res).require("xattr symlink reply"),
            ProbeReply::Allowed {
                output: b"absent".into()
            }
        );

        policy.responder = ResponderMode::GrantDeny;
        let denied_set = FsProbe::Xattr {
            path: state.abs_path("open/readme.txt"),
            op: XattrOp::Set,
        };
        let res = state.run_policy(&policy, denied_set);
        assert_eq!(
            ProbeOutcome::try_from(&res).require("xattr set outcome"),
            ProbeOutcome::Denied
        );
    }

    #[cfg(target_os = "linux")]
    fn verify_memo_and_deferral(
        state: &SandboxState,
        soft_spec: &mut RunSpec<'_>,
        grant_target: &Path,
    ) {
        let repeat_read = Probe::from(ExitProbe::ReadAttempts {
            path: grant_target.to_path_buf(),
            attempts: 3,
            exit_code: 0,
        });
        soft_spec.args = repeat_read.argv().require("encode probe");
        let repeat_res = state.ctx.execute(soft_spec);
        let query_count = repeat_res
            .traps
            .iter()
            .filter(|t| {
                t.get("state") == Some("query")
                    && t.get("path").map(Path::new) == Some(grant_target)
            })
            .count();
        assert_eq!(
            query_count, 1,
            "repeated accesses in one run must query once: {:?}",
            repeat_res.traps
        );

        let unlisted = state.abs_path("vault/unlisted.txt");
        let _ = std::fs::write(&unlisted, b"unlisted");
        let allow_miss_pol = vec![json!({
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
            workdir: soft_spec.workdir,
            cwd: soft_spec.cwd,
            policies: &allow_miss_pol,
            delivery: soft_spec.delivery,
            responder: ResponderMode::GrantDeny,
            rename_on_query: None,
            inherited_fds: soft_spec.inherited_fds,
            env_overrides: soft_spec.env_overrides,
            tool: soft_spec.tool,
            args: Probe::from(ExitProbe::ReadAttempts {
                path: unlisted.clone(),
                attempts: 2,
                exit_code: 0,
            })
            .argv()
            .require("encode probe"),
            timeout: soft_spec.timeout,
        };
        let miss_ok = state.ctx.execute(&miss_spec);
        assert!(
            !miss_ok.traps.iter().any(|t| {
                t.get("state") == Some("info")
                    && t.get("path").map(Path::new) == Some(unlisted.as_path())
            }),
            "AllowMiss query denied on a successful command must not flush state=info: {:?}",
            miss_ok.traps
        );
        miss_spec.args = Probe::from(ExitProbe::ReadAttempts {
            path: unlisted.clone(),
            attempts: 2,
            exit_code: 1,
        })
        .argv()
        .require("encode probe");
        let miss_fail = state.ctx.execute(&miss_spec);
        assert!(
            miss_fail.traps.iter().any(|t| {
                t.get("state") == Some("info")
                    && t.get("path").map(Path::new) == Some(unlisted.as_path())
            }),
            "AllowMiss query denied on a failing command must flush state=info: {:?}",
            miss_fail.traps
        );
    }
}
