// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Policy lowering from JSON settings to platform access rules.
//!
//! Expand macOS-style globs (including character classes) during lowering.
//! Relative write-deny entries also anchor at each directory write root.
//! Hard links and renames cannot give a `denyRead` inode a readable name,
//! even when the destination is under `allowWrite`.

#[cfg(target_os = "linux")]
pub mod exec_state;
mod lowering;
pub mod settings;
#[cfg(target_os = "linux")]
#[path = "../host/linux/policy/sockets.rs"]
mod sockets;

use crate::paths::{GlobPattern, OverridesDeny, PathExt};
use serde::Serialize;
#[cfg(target_os = "macos")]
use settings::SandboxApple;
#[cfg(target_os = "windows")]
use settings::SandboxWindows;
#[cfg(target_os = "linux")]
pub use sockets::{SessionBus, SessionBusMode, SupervisorSocketSet, UnixPathAccess};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessPolicy {
    pub write_roots: Vec<PathBuf>,
    pub write_denials: DenialScope,
    pub write_denied_links: DeniedLinks,
    pub read_access: ReadAccess,
    pub read_denials: DenialScope,
    pub network_access: NetworkAccess,
    #[cfg(target_os = "linux")]
    pub supervisor_sockets: SupervisorSocketSet,
    #[cfg(target_os = "macos")]
    pub apple: ApplePolicy,
    #[cfg(target_os = "windows")]
    pub windows: SandboxWindows,
}

/// Seatbelt rules that only the macOS sandbox lowers.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplePolicy {
    /// Retain the empty `readSymlinks` array in serialized policies.
    pub read_symlinks: Vec<PathBuf>,
    #[serde(flatten)]
    pub seatbelt: SandboxApple,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Carveouts {
    pub roots: Vec<PathBuf>,
    pub patterns: Vec<GlobPattern>,
}

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DenialScope {
    pub roots: Vec<PathBuf>,
    #[cfg(not(target_os = "windows"))]
    pub patterns: Vec<GlobPattern>,
    pub carveouts: Carveouts,
    #[cfg(not(target_os = "windows"))]
    pub always_roots: Vec<PathBuf>,
    #[cfg(not(target_os = "windows"))]
    pub always_patterns: Vec<GlobPattern>,
}

#[cfg(target_os = "linux")]
impl DenialScope {
    #[must_use]
    pub fn denied(&self) -> DenyRuleSet<'_> {
        DenyRuleSet::with_carveouts(&self.roots, &self.patterns, &self.carveouts)
    }

    #[must_use]
    pub fn always(&self) -> DenyRuleSet<'_> {
        DenyRuleSet::new(&self.always_roots, &self.always_patterns)
    }

    #[must_use]
    pub fn is_denied(&self, path: &Path) -> bool {
        self.always().matches(path) || self.denied().matches(path)
    }

    #[must_use]
    pub fn is_denied_pair(&self, canonical: &Path, lexical: &Path) -> bool {
        self.is_denied(canonical) || (lexical != canonical && self.is_denied(lexical))
    }

    #[must_use]
    pub fn is_denied_always(&self, canonical: &Path, lexical: &Path) -> bool {
        let always = self.always();
        always.matches(canonical) || (lexical != canonical && always.matches(lexical))
    }

    #[must_use]
    pub fn has_denied_under(&self, dir: &Path) -> bool {
        self.has_denied_always_under(dir) || self.denied().has_denied_under(dir)
    }

    #[must_use]
    pub fn has_denied_always_under(&self, dir: &Path) -> bool {
        self.always().has_denied_under(dir)
    }
}

impl Carveouts {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[must_use]
    pub fn has_patterns(&self) -> bool {
        !self.patterns.is_empty()
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn matches_pattern(&self, path: &Path) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.matches_tree(path))
    }

    pub fn overrides<D: ?Sized>(&self, deny: &D, path: &Path) -> bool
    where
        PathBuf: OverridesDeny<D>,
        GlobPattern: OverridesDeny<D>,
    {
        self.roots
            .iter()
            .any(|carveout| carveout.overrides_deny(deny) && path.is_under(carveout))
            || self
                .patterns
                .iter()
                .any(|allow| allow.overrides_deny(deny) && allow.matches_tree(path))
    }
}

/// How strongly a denied link is protected: `always` links cannot be removed
/// even by broker approval.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DenialTier {
    Queryable,
    Always,
}

/// A symlink leading into a denied write subtree. Its own path is protected
/// from unlink and rename, otherwise the subtree could be re-pointed after the
/// sandbox started.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeniedLink {
    pub path: PathBuf,
    pub tier: DenialTier,
}

impl DeniedLink {
    #[must_use]
    pub fn new(path: PathBuf, tier: DenialTier) -> Self {
        Self { path, tier }
    }
}

/// Every protected link, sorted by path and collapsed to the strongest tier.
/// The ordering is an invariant of the type, so membership is a binary search.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DeniedLinks(Vec<DeniedLink>);

impl DeniedLinks {
    #[must_use]
    pub fn new(mut links: Vec<DeniedLink>) -> Self {
        links.sort_by(|left, right| {
            let strength = |link: &DeniedLink| u8::from(link.tier == DenialTier::Always);
            left.path
                .cmp(&right.path)
                .then_with(|| strength(right).cmp(&strength(left)))
        });
        links.dedup_by(|left, right| left.path == right.path);
        Self(links)
    }

    pub fn iter(&self) -> impl Iterator<Item = &DeniedLink> {
        self.0.iter()
    }

    #[cfg(target_os = "linux")]
    fn find(&self, path: &Path) -> Option<&DeniedLink> {
        self.0
            .binary_search_by(|link| link.path.as_path().cmp(path))
            .ok()
            .map(|index| &self.0[index])
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        self.find(path).is_some()
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn contains_always(&self, path: &Path) -> bool {
        self.find(path)
            .is_some_and(|link| link.tier == DenialTier::Always)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, strum::IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum DenialReason {
    DenyMatch,
    AllowMiss,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WriteTarget {
    Named,
    Unnamed,
}

// The write broker that consults these lives on Linux.
#[cfg(target_os = "linux")]
impl AccessPolicy {
    #[must_use]
    pub fn is_denied_link(&self, path: &Path) -> bool {
        self.write_denied_links.contains(path)
    }

    #[must_use]
    pub fn is_denied_link_always(&self, path: &Path) -> bool {
        self.write_denied_links.contains_always(path)
    }

    #[must_use]
    pub fn write_reason(&self, canonical: &Path, target: WriteTarget) -> Option<DenialReason> {
        if self.write_denials.is_denied(canonical) {
            Some(DenialReason::DenyMatch)
        } else if target == WriteTarget::Named
            && !canonical.is_under_any(&self.write_roots)
            && !self.write_denials.carveouts.matches_pattern(canonical)
        {
            Some(DenialReason::AllowMiss)
        } else {
            None
        }
    }

    #[must_use]
    pub fn read_reason(&self, path: &Path) -> Option<DenialReason> {
        let allow_roots = match &self.read_access {
            ReadAccess::Unrestricted => return None,
            _ if self.read_denials.is_denied(path) => return Some(DenialReason::DenyMatch),
            ReadAccess::AllowRoots(roots) => roots,
            ReadAccess::OutsideDenied {
                denied_roots,
                allow_roots,
            } => {
                if !path.is_under_any(denied_roots) {
                    return None;
                }
                allow_roots
            }
        };
        if path.is_under_any(allow_roots) || self.read_denials.carveouts.matches_pattern(path) {
            None
        } else {
            Some(DenialReason::AllowMiss)
        }
    }

    #[must_use]
    pub fn read_access_reason(&self, canonical: &Path, lexical: &Path) -> Option<DenialReason> {
        self.read_reason(canonical).or_else(|| {
            self.read_denials
                .is_denied_pair(canonical, lexical)
                .then_some(DenialReason::DenyMatch)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase", tag = "mode", content = "roots")]
pub enum ReadAccess {
    Unrestricted,
    AllowRoots(Vec<PathBuf>),
    #[cfg(target_os = "linux")]
    #[serde(rename_all = "camelCase")]
    OutsideDenied {
        denied_roots: Vec<PathBuf>,
        allow_roots: Vec<PathBuf>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase", tag = "mode")]
pub enum NetworkAccess {
    Unrestricted {
        unix_socket_access: UnixSocketAccess,
    },
    Restricted {
        connect_tcp_ports: Vec<u16>,
        #[serde(rename = "allowedDomains", skip_serializing_if = "Option::is_none")]
        allowed_domains: Option<Vec<String>>,
        #[serde(rename = "deniedDomains", skip_serializing_if = "Option::is_none")]
        denied_domains: Option<Vec<String>>,
        bind: IpBindAccess,
        unix_socket_access: UnixSocketAccess,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum IpBindAccess {
    Deny,
    Localhost,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl NetworkAccess {
    #[must_use]
    pub fn is_unrestricted(&self) -> bool {
        matches!(self, Self::Unrestricted { .. })
    }

    #[must_use]
    pub fn connect_tcp_ports(&self) -> &[u16] {
        match self {
            Self::Unrestricted { .. } => &[],
            Self::Restricted {
                connect_tcp_ports, ..
            } => connect_tcp_ports,
        }
    }

    #[must_use]
    pub fn unix_socket_access(&self) -> &UnixSocketAccess {
        match self {
            Self::Unrestricted { unix_socket_access }
            | Self::Restricted {
                unix_socket_access, ..
            } => unix_socket_access,
        }
    }

    #[must_use]
    pub fn allows_local_binding(&self) -> bool {
        matches!(
            self,
            Self::Restricted {
                bind: IpBindAccess::Localhost,
                ..
            }
        )
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn restricts_bind_ip(&self) -> bool {
        matches!(
            self,
            Self::Restricted {
                bind: IpBindAccess::Deny,
                ..
            }
        )
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn restricts_connect_tcp(&self) -> bool {
        matches!(self, Self::Restricted { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase", tag = "mode", content = "paths")]
pub enum UnixSocketAccess {
    Unrestricted,
    AllowPaths(Vec<PathBuf>),
    Denied,
}

#[cfg(target_os = "windows")]
impl UnixSocketAccess {
    #[must_use]
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied)
    }
}

#[derive(Clone, Copy)]
pub struct DenyRuleSet<'a> {
    roots: &'a [PathBuf],
    patterns: &'a [GlobPattern],
    carveouts: Option<&'a Carveouts>,
}

impl<'a> DenyRuleSet<'a> {
    #[must_use]
    pub fn new(roots: &'a [PathBuf], patterns: &'a [GlobPattern]) -> Self {
        Self {
            roots,
            patterns,
            carveouts: None,
        }
    }

    #[must_use]
    pub fn with_carveouts(
        roots: &'a [PathBuf],
        patterns: &'a [GlobPattern],
        carveouts: &'a Carveouts,
    ) -> Self {
        Self {
            roots,
            patterns,
            carveouts: Some(carveouts),
        }
    }

    #[must_use]
    pub fn matches(self, path: &Path) -> bool {
        self.roots.iter().any(|root| {
            path.is_under(root)
                && !self
                    .carveouts
                    .is_some_and(|carveouts| carveouts.overrides(root.as_path(), path))
        }) || self.matches_patterns(path)
    }

    #[must_use]
    pub fn matches_patterns(self, path: &Path) -> bool {
        self.patterns.iter().any(|pattern| {
            pattern.matches_tree(path)
                && !self
                    .carveouts
                    .is_some_and(|carveouts| carveouts.overrides(pattern, path))
        })
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn has_denied_under(self, dir: &Path) -> bool {
        let root_denied = self
            .roots
            .iter()
            .any(|root| root.is_under(dir) && (self.carveouts.is_none() || self.matches(root)));
        root_denied
            || self.patterns.iter().any(|pattern| match self.carveouts {
                None => pattern.matches_under(dir),
                Some(carveouts) => {
                    !carveouts.patterns.contains(pattern)
                        && pattern.has_unexcused_under(dir, |candidate| self.matches(candidate))
                }
            })
    }
}
