// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "macos")]
use super::MacosPolicy;
#[cfg(target_os = "linux")]
use super::SupervisorSocketSet;
use super::settings::{
    PathSelector, SandboxDarwin, SandboxFilesystem, SandboxNetwork, SelectorMode, SelectorPath,
    Settings,
};
use super::{
    AccessPolicy, Carveouts, DenialScope, DenialTier, DeniedLink, DeniedLinks, DenyRuleSet,
    IpBindAccess, NetworkAccess, ReadAccess, UnixSocketAccess,
};
#[cfg(target_os = "windows")]
use crate::error::PathIo;
use crate::error::{Error, PolicyViolation, Result};
use crate::paths::{GlobPattern, NormalizePatterns, NormalizeRoots, OverridesDeny, PathExt};
use std::cell::OnceCell;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

impl Settings {
    /// Lowers settings to rules, resolving relative paths against `cwd` and
    /// filesystem paths inside `filesystem_root` when given.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyViolation`] for rules the platform cannot express, or
    /// an I/O error when a policy path cannot be inspected.
    pub fn resolve(self, cwd: &Path, filesystem_root: Option<&Path>) -> Result<AccessPolicy> {
        #[cfg(target_os = "windows")]
        if !self.filesystem.deny_read_always.is_empty() {
            return Err(PolicyViolation::DenyReadAlwaysUnsupported.into());
        }
        #[cfg(target_os = "windows")]
        if !self.filesystem.deny_write_always.is_empty() {
            return Err(PolicyViolation::DenyWriteAlwaysUnsupported.into());
        }
        let resolver = PolicyResolver::new(cwd)?;
        let filesystem_resolver = filesystem_root.map(PolicyResolver::new).transpose()?;
        let filesystem_resolver = filesystem_resolver.as_ref().unwrap_or(&resolver);
        let write = filesystem_resolver.resolve_write_policy(&self.filesystem)?;
        let read = filesystem_resolver.resolve_read_policy(&self.filesystem)?;
        let unix_socket_paths = resolver.resolve_paths(&self.network.allow_unix_sockets)?;
        #[cfg(target_os = "linux")]
        let supervisor_sockets = resolver.resolve_supervisor_sockets(
            self.network.supervisor_sockets.as_deref(),
            &unix_socket_paths,
        )?;
        // A policy file is portable, so reject invalid macOS settings on
        // every host rather than only where Seatbelt lowers them.
        self.macos.validate()?;
        Ok(AccessPolicy {
            write_roots: write.roots,
            write_denials: write.denials,
            write_denied_links: write.denied_links,
            read_access: read.access,
            read_denials: read.denials,
            network_access: PolicyResolver::lower_network_policy(&self.network, unix_socket_paths)?,
            #[cfg(target_os = "linux")]
            supervisor_sockets,
            #[cfg(target_os = "macos")]
            macos: MacosPolicy {
                read_symlinks: Vec::new(),
                seatbelt: self.macos.normalize(),
            },
            #[cfg(target_os = "windows")]
            windows: self.windows,
        })
    }
}

struct ResolvedWritePolicy {
    roots: Vec<PathBuf>,
    denials: DenialScope,
    denied_links: DeniedLinks,
}

struct ResolvedReadPolicy {
    access: ReadAccess,
    denials: DenialScope,
}

#[derive(Clone, Copy)]
enum DenyKind {
    Read,
    Write(DenialTier),
}

struct ResolvedDenyPaths {
    concrete: Vec<PathBuf>,
    expanded: Vec<PathBuf>,
    patterns: Vec<GlobPattern>,
    check_paths: Vec<PathBuf>,
}

struct ResolvedAllowPaths {
    roots: Vec<PathBuf>,
    patterns: Vec<GlobPattern>,
}

enum ResolvedSelector {
    Concrete(PathBuf),
    Glob(GlobPattern),
}

impl ResolvedSelector {
    fn parse(mode: SelectorMode, raw: &str) -> Result<Self> {
        if mode != SelectorMode::Literal
            && let Some(glob) = GlobPattern::parse(raw)?
        {
            return Ok(Self::Glob(glob));
        }
        Ok(Self::Concrete(Path::new(raw).clean_lexically()))
    }

    fn under(mode: SelectorMode, root: &Path, relative: &str) -> Result<Self> {
        if mode != SelectorMode::Literal
            && let Some(glob) = GlobPattern::under(root, relative)?
        {
            return Ok(Self::Glob(glob));
        }
        Ok(Self::Concrete(root.join_clean(relative)))
    }

    fn matches(&self, name: &Path) -> bool {
        match self {
            Self::Concrete(expected) => expected == name,
            Self::Glob(pattern) => pattern.matches_path(name),
        }
    }
}

// Validate the full selector list before walking any trees. Keep literal paths
// separate so each one doesn't reserve space for a compiled glob.
#[derive(Default)]
struct DenySelectors {
    paths: Vec<PathBuf>,
    globs: Vec<GlobPattern>,
}

impl DenySelectors {
    fn push(&mut self, selector: ResolvedSelector) -> Result<()> {
        fn try_push<T>(items: &mut Vec<T>, item: T) -> Result<()> {
            items
                .try_reserve(1)
                .map_err(|error| Error::policy_io(io::Error::other(error)))?;
            items.push(item);
            Ok(())
        }

        match selector {
            ResolvedSelector::Concrete(path) => try_push(&mut self.paths, path),
            ResolvedSelector::Glob(glob) => try_push(&mut self.globs, glob),
        }
    }

    fn lower(self, kind: DenyKind) -> Result<ResolvedDenyPaths> {
        let mut concrete: Vec<_> = self
            .paths
            .iter()
            .flat_map(|path| path.spellings())
            .collect();
        let mut check_paths = match kind {
            DenyKind::Read => {
                drop(self.paths);
                Vec::new()
            }
            DenyKind::Write(_) => self.paths,
        };
        let mut expanded = Vec::new();
        let mut patterns = Vec::new();
        for glob in self.globs {
            if let DenyKind::Write(_) = kind {
                check_paths.push(glob.base().to_path_buf());
            }
            // Unix mediates queryable write globs dynamically. Windows
            // needs their matches separately until carveouts are applied.
            let roots = match kind {
                DenyKind::Read | DenyKind::Write(DenialTier::Always) => Some(&mut concrete),
                DenyKind::Write(DenialTier::Queryable) => cfg!(windows).then_some(&mut expanded),
            };
            if let Some(roots) = roots {
                glob.expand_into(roots)?;
            }
            patterns.extend(glob.into_spellings()?);
        }
        concrete.sort_and_dedup();
        expanded.sort_and_dedup();
        patterns.normalize_patterns();
        Ok(ResolvedDenyPaths {
            concrete,
            expanded,
            patterns,
            check_paths,
        })
    }
}

struct WriteAnchorRoot<'a> {
    path: &'a Path,
    is_dir: OnceCell<bool>,
}

impl<'a> WriteAnchorRoot<'a> {
    fn new(path: &'a Path) -> Self {
        Self {
            path,
            is_dir: OnceCell::new(),
        }
    }

    fn is_dir(&self) -> bool {
        *self.is_dir.get_or_init(|| self.path.is_dir())
    }
}

impl DeniedLinks {
    fn from_ancestors(always: &[PathBuf], queryable: &[PathBuf]) -> Self {
        let mut checked = HashSet::new();
        let mut links = Vec::new();
        // Visit the stronger tier first so a shared ancestor only needs one lookup.
        for (paths, tier) in [
            (always, DenialTier::Always),
            (queryable, DenialTier::Queryable),
        ] {
            for path in paths {
                for ancestor in path.ancestors() {
                    if !checked.insert(ancestor) {
                        break;
                    }
                    if ancestor.is_symlink() {
                        links.extend(
                            Self::link_spellings(ancestor).map(|path| DeniedLink::new(path, tier)),
                        );
                    }
                }
            }
        }
        Self::new(links)
    }

    fn link_spellings(link: &Path) -> impl Iterator<Item = PathBuf> {
        let lexical = link.clean_lexically();
        let canonical = match (lexical.parent(), lexical.file_name()) {
            (Some(parent), Some(name)) => fs::canonicalize(parent)
                .ok()
                .map(|parent| parent.join(name)),
            _ => None,
        };
        let alias = canonical.filter(|path| *path != lexical);
        alias.into_iter().chain(std::iter::once(lexical))
    }
}

impl ResolvedDenyPaths {
    fn as_rules(&self) -> DenyRuleSet<'_> {
        DenyRuleSet::new(&self.concrete, &self.patterns)
    }

    fn matches(&self, path: &Path) -> bool {
        self.as_rules().matches(path)
    }

    #[cfg(target_os = "windows")]
    fn uncarved_roots(&self, allow: &[PathBuf]) -> Vec<PathBuf> {
        // Filtering the normalized deny roots preserves their sort order.
        self.concrete
            .iter()
            .filter(|deny| !allow.iter().any(|allow| allow.is_under(deny)))
            .cloned()
            .collect()
    }

    fn read_carveouts(&self, always: &Self, allow: &[PathBuf], fs_root: &Path) -> Vec<PathBuf> {
        allow
            .iter()
            .filter(|path| {
                path.as_path() != fs_root
                    && !always.matches(path)
                    && (self.as_rules().matches_patterns(path)
                        || self
                            .concrete
                            .iter()
                            .any(|deny| deny.as_path() != fs_root && path.is_under(deny)))
            })
            .cloned()
            .collect()
    }

    fn carveout_patterns(&self, mut allow_patterns: Vec<GlobPattern>) -> Vec<GlobPattern> {
        if cfg!(target_os = "windows") {
            return Vec::new();
        }
        allow_patterns.retain(|allow| {
            self.concrete.iter().any(|root| allow.overrides_deny(root))
                || self
                    .patterns
                    .iter()
                    .any(|pattern| allow.overrides_deny(pattern))
        });
        allow_patterns
    }

    fn apply_write_carveouts(
        &mut self,
        always: &Self,
        allow: &[PathBuf],
        allow_patterns: Vec<GlobPattern>,
    ) -> Carveouts {
        let roots: Vec<PathBuf> = allow
            .iter()
            .filter(|path| !always.matches(path) && self.matches(path))
            .cloned()
            .collect();
        // Filtering the normalized allow roots preserves their sort order.
        self.concrete
            .retain(|deny| roots.binary_search(deny).is_err());
        let patterns = &self.patterns;
        let matches_pattern =
            |path: &Path| patterns.iter().any(|pattern| pattern.matches_tree(path));
        self.expanded.retain(|candidate| {
            !roots
                .iter()
                .any(|carveout| candidate.is_under(carveout) && matches_pattern(carveout))
        });
        if !self.expanded.is_empty() {
            self.concrete.append(&mut self.expanded);
            self.concrete.sort_and_dedup();
        }
        let patterns = self.carveout_patterns(allow_patterns);
        Carveouts { roots, patterns }
    }

    fn merge_always(&mut self, always: &Self, allow: &mut Vec<PathBuf>) {
        allow.retain(|path| !always.matches(path));
        if !always.concrete.is_empty() {
            self.concrete.extend(always.concrete.iter().cloned());
            self.concrete.sort_and_dedup();
        }
        if !always.patterns.is_empty() {
            self.patterns.extend(always.patterns.iter().cloned());
            self.patterns.normalize_patterns();
        }
    }
}

impl ReadAccess {
    #[cfg(not(target_os = "windows"))]
    fn lower(
        mut allow_roots: Vec<PathBuf>,
        #[cfg(target_os = "linux")] denied_roots: Vec<PathBuf>,
        #[cfg(target_os = "macos")] denied_roots: &[PathBuf],
        has_patterns: bool,
        fs_root: PathBuf,
    ) -> Self {
        if denied_roots.is_empty() && !has_patterns {
            return Self::Unrestricted;
        }
        // Seatbelt evaluates denials dynamically unless / itself is denied.
        if denied_roots.is_empty()
            || (cfg!(target_os = "macos") && !denied_roots.contains(&fs_root))
            || (allow_roots.contains(&fs_root)
                && !denied_roots.iter().any(|deny| {
                    allow_roots
                        .iter()
                        .any(|allow| allow.is_strictly_under(deny))
                }))
        {
            return Self::AllowRoots(vec![fs_root]);
        }

        // The resolver already normalized both sets. Keep explicit carveouts,
        // not a grant for the entire filesystem, when lowering nested denials.
        allow_roots.retain(|allow| *allow != fs_root);
        #[cfg(target_os = "linux")]
        {
            Self::OutsideDenied {
                denied_roots,
                allow_roots,
            }
        }
        #[cfg(target_os = "macos")]
        {
            Self::AllowRoots(allow_roots)
        }
    }

    #[cfg(target_os = "windows")]
    fn lower(
        read_allow: Vec<PathBuf>,
        read_deny: &[PathBuf],
        uncarved_roots: &[PathBuf],
        fs_root: &Path,
    ) -> Result<Self> {
        if read_allow.iter().any(|allow| allow == fs_root) {
            return Err(PolicyViolation::UnrestrictedRead.into());
        }
        if read_allow.is_empty() && read_deny.is_empty() {
            return Ok(Self::Unrestricted);
        }
        let carve_denials: Vec<&Path> = read_deny
            .iter()
            .filter(|deny| {
                deny.parent().is_some()
                    && uncarved_roots.binary_search(deny).is_err()
                    && read_allow.iter().any(|allow| allow.is_strictly_under(deny))
            })
            .map(PathBuf::as_path)
            .collect();

        if carve_denials.is_empty() {
            return Ok(Self::AllowRoots(read_allow));
        }
        let mut roots = Vec::new();
        let mut nested_denials = Vec::new();
        for allow in read_allow {
            nested_denials.clear();
            nested_denials.extend(
                carve_denials
                    .iter()
                    .copied()
                    .filter(|deny| deny.is_strictly_under(&allow)),
            );
            if nested_denials.is_empty() {
                roots.push(allow);
            } else {
                Self::scan(allow, &nested_denials, &mut roots)?;
            }
        }
        roots.normalize_roots();
        Ok(Self::AllowRoots(roots))
    }
}

impl SandboxDarwin {
    fn validate(&self) -> Result<()> {
        for service in &self.allow_mach_lookup {
            if service.strip_suffix('*').unwrap_or(service).is_empty() {
                return Err(PolicyViolation::InvalidMachLookup.into());
            }
        }

        if let Some(tag) = &self.log_tag
            && (tag.is_empty()
                || tag
                    .bytes()
                    .any(|byte| byte < 0x20 || byte == 0x7f || byte == b'"' || byte == b'\\'))
        {
            return Err(PolicyViolation::InvalidLogTag.into());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn normalize(mut self) -> Self {
        self.allow_mach_lookup.sort_unstable();
        self.allow_mach_lookup.dedup();
        self
    }
}

struct PolicyResolver {
    base: PathBuf,
    home: Option<PathBuf>,
}

impl PolicyResolver {
    fn new(policy_base: &Path) -> Result<Self> {
        let base = if policy_base.is_absolute() {
            policy_base.clean_lexically()
        } else {
            env::current_dir()
                .map_err(Error::policy_io)?
                .join(policy_base)
                .clean_lexically()
        };
        Ok(Self {
            base,
            home: dirs::home_dir(),
        })
    }

    fn resolve_write_policy(&self, filesystem: &SandboxFilesystem) -> Result<ResolvedWritePolicy> {
        let resolved_allow = self.resolve_allow_paths(&filesystem.allow_write)?;
        let mut allow = resolved_allow.roots;
        #[cfg(target_os = "windows")]
        allow.retain_windows_allow_roots();

        let mut anchor_roots = Vec::new();
        if !filesystem.deny_write.is_empty() || !filesystem.deny_write_always.is_empty() {
            anchor_roots.extend(
                allow
                    .iter()
                    .map(PathBuf::as_path)
                    .chain(resolved_allow.patterns.iter().map(GlobPattern::base))
                    .map(WriteAnchorRoot::new),
            );
            anchor_roots.sort_unstable_by_key(|root| root.path);
            anchor_roots.dedup_by_key(|root| root.path);
        }

        let resolved_always = self.resolve_write_denials(
            &filesystem.deny_write_always,
            &anchor_roots,
            DenialTier::Always,
        )?;
        anchor_roots.retain(|root| !resolved_always.matches(root.path));

        let mut resolved_deny = self.resolve_write_denials(
            &filesystem.deny_write,
            &anchor_roots,
            DenialTier::Queryable,
        )?;
        drop(anchor_roots);
        let carveouts =
            resolved_deny.apply_write_carveouts(&resolved_always, &allow, resolved_allow.patterns);
        let denied_links =
            DeniedLinks::from_ancestors(&resolved_always.check_paths, &resolved_deny.check_paths);

        resolved_deny.merge_always(&resolved_always, &mut allow);
        #[allow(unused_mut)]
        let mut denied_roots = resolved_deny.concrete;
        #[cfg(target_os = "windows")]
        denied_roots.retain_windows_deny_roots();
        Ok(ResolvedWritePolicy {
            roots: allow,
            denials: DenialScope {
                roots: denied_roots,
                #[cfg(not(target_os = "windows"))]
                patterns: resolved_deny.patterns,
                carveouts,
                #[cfg(not(target_os = "windows"))]
                always_roots: resolved_always.concrete,
                #[cfg(not(target_os = "windows"))]
                always_patterns: resolved_always.patterns,
            },
            denied_links,
        })
    }

    fn resolve_read_policy(&self, filesystem: &SandboxFilesystem) -> Result<ResolvedReadPolicy> {
        let fs_root = Path::new("/").normalize();
        let resolved_allow = self.resolve_allow_paths(&filesystem.allow_read)?;
        let mut allow = resolved_allow.roots;
        #[cfg(target_os = "windows")]
        allow.retain_windows_allow_roots();

        let mut resolved_deny = self.resolve_read_denials(&filesystem.deny_read)?;
        let resolved_always = self.resolve_read_denials(&filesystem.deny_read_always)?;
        let carveouts = Carveouts {
            roots: resolved_deny.read_carveouts(&resolved_always, &allow, &fs_root),
            patterns: resolved_deny.carveout_patterns(resolved_allow.patterns),
        };
        #[cfg(target_os = "windows")]
        let mut denied_roots = resolved_deny.uncarved_roots(&allow);
        // Carveouts are a sorted subset of the normalized allow roots.
        resolved_deny.concrete.retain(|deny| {
            deny.as_path() == fs_root || carveouts.roots.binary_search(deny).is_err()
        });
        #[cfg(not(target_os = "windows"))]
        let mut denied_roots: Vec<_> = resolved_deny
            .concrete
            .iter()
            .filter(|deny| {
                deny.as_path() != fs_root || !allow.iter().any(|grant| grant.is_under(deny))
            })
            .cloned()
            .collect();
        resolved_deny.merge_always(&resolved_always, &mut allow);

        #[cfg(not(target_os = "windows"))]
        let access = ReadAccess::lower(
            allow,
            #[cfg(target_os = "linux")]
            resolved_deny.concrete,
            #[cfg(target_os = "macos")]
            &resolved_deny.concrete,
            !resolved_deny.patterns.is_empty(),
            fs_root,
        );
        #[cfg(target_os = "windows")]
        let access = ReadAccess::lower(allow, &resolved_deny.concrete, &denied_roots, &fs_root)?;
        #[cfg(target_os = "windows")]
        denied_roots.retain_windows_deny_roots();
        if !resolved_always.concrete.is_empty() {
            denied_roots.extend(resolved_always.concrete.iter().cloned());
            denied_roots.sort_and_dedup();
        }

        Ok(ResolvedReadPolicy {
            access,
            denials: DenialScope {
                roots: denied_roots,
                #[cfg(not(target_os = "windows"))]
                patterns: resolved_deny.patterns,
                carveouts,
                #[cfg(not(target_os = "windows"))]
                always_roots: resolved_always.concrete,
                #[cfg(not(target_os = "windows"))]
                always_patterns: resolved_always.patterns,
            },
        })
    }

    fn resolve_selector(&self, selector: &PathSelector) -> Result<ResolvedSelector> {
        let (mode, path) = selector.parse()?;
        self.resolve_parsed_selector(mode, path)
    }

    fn resolve_parsed_selector(
        &self,
        mode: SelectorMode,
        path: SelectorPath<'_>,
    ) -> Result<ResolvedSelector> {
        match path {
            SelectorPath::Rooted(raw) => ResolvedSelector::parse(mode, raw),
            SelectorPath::Home(rest) => {
                let home = self
                    .home
                    .as_deref()
                    .ok_or(PolicyViolation::HomeUnavailable)?;
                match rest {
                    Some(rest) => ResolvedSelector::under(mode, home, rest),
                    None => Ok(ResolvedSelector::Concrete(home.clean_lexically())),
                }
            }
            SelectorPath::Relative(rel) => ResolvedSelector::under(mode, &self.base, rel),
        }
    }

    fn resolve_read_denials(&self, paths: &[PathSelector]) -> Result<ResolvedDenyPaths> {
        let mut selectors = DenySelectors::default();
        for selector in paths {
            selectors.push(self.resolve_selector(selector)?)?;
        }
        selectors.lower(DenyKind::Read)
    }

    #[cfg(target_os = "linux")]
    fn resolve_supervisor_sockets(
        &self,
        overrides: Option<&[PathSelector]>,
        allow_unix_sockets: &[PathBuf],
    ) -> Result<SupervisorSocketSet> {
        let resolved = match overrides {
            Some(paths) => Some(self.resolve_paths(paths)?),
            None => None,
        };
        Ok(SupervisorSocketSet::new(resolved, allow_unix_sockets))
    }

    fn resolve_paths(&self, paths: &[PathSelector]) -> Result<Vec<PathBuf>> {
        Ok(self.resolve_allow_paths(paths)?.roots)
    }

    fn resolve_allow_paths(&self, paths: &[PathSelector]) -> Result<ResolvedAllowPaths> {
        let mut roots = Vec::new();
        let mut glob_selectors = Vec::new();
        for selector in paths {
            let (mode, path) = selector.parse()?;
            match self.resolve_parsed_selector(mode, path)? {
                ResolvedSelector::Concrete(path) => roots.extend(path.spellings()),
                ResolvedSelector::Glob(glob) => {
                    glob_selectors.push((glob, (mode == SelectorMode::Bare).then_some(path)));
                }
            }
        }

        let mut patterns = Vec::new();
        for (glob, bare_fallback) in glob_selectors {
            // Recursive globs rooted under an already-granted concrete root only
            // act as dynamic carveouts on Unix; skipping their tree walk avoids
            // scanning large caches at startup.
            let covered_recursive = cfg!(not(target_os = "windows"))
                && glob.is_recursive()
                && glob.base().is_under_any(&roots);
            let matched = !covered_recursive && glob.expand_into(&mut roots)?;
            if !matched
                && let Some(raw) = bare_fallback
                && let ResolvedSelector::Concrete(path) =
                    self.resolve_parsed_selector(SelectorMode::Literal, raw)?
                && fs::symlink_metadata(&path).is_ok()
            {
                roots.extend(path.spellings());
                continue;
            }
            patterns.extend(glob.into_spellings()?);
        }
        roots.sort_and_dedup();
        patterns.normalize_patterns();

        Ok(ResolvedAllowPaths { roots, patterns })
    }

    fn resolve_write_denials(
        &self,
        paths: &[PathSelector],
        write_allow: &[WriteAnchorRoot<'_>],
        tier: DenialTier,
    ) -> Result<ResolvedDenyPaths> {
        let mut anchored = DenySelectors::default();
        let mut push = |selector| {
            const LIMIT: usize = 65_536;
            if anchored.paths.len() + anchored.globs.len() >= LIMIT {
                return Err(PolicyViolation::SelectorLimit.into());
            }
            anchored.push(selector)
        };
        for selector in paths {
            let (mode, path) = selector.parse()?;
            push(self.resolve_parsed_selector(mode, path)?)?;
            if let SelectorPath::Relative(rel) = path {
                let root_name_matcher = (tier == DenialTier::Always)
                    .then(|| ResolvedSelector::parse(mode, rel))
                    .transpose()?;
                for root in write_allow {
                    if let Some(matcher) = &root_name_matcher
                        && root
                            .path
                            .file_name()
                            .is_some_and(|name| matcher.matches(Path::new(name)))
                    {
                        push(ResolvedSelector::Concrete(root.path.to_path_buf()))?;
                    }
                    if root.path == self.base || !root.is_dir() {
                        continue;
                    }
                    push(ResolvedSelector::under(mode, root.path, rel)?)?;
                }
            }
        }
        anchored.lower(DenyKind::Write(tier))
    }

    fn lower_network_policy(
        network: &SandboxNetwork,
        unix_socket_paths: Vec<PathBuf>,
    ) -> Result<NetworkAccess> {
        let unix_socket_access = if network.allow_all_unix_sockets {
            UnixSocketAccess::Unrestricted
        } else if unix_socket_paths.is_empty() {
            UnixSocketAccess::Denied
        } else {
            UnixSocketAccess::AllowPaths(unix_socket_paths)
        };

        if network.allow_network {
            return Ok(NetworkAccess::Unrestricted { unix_socket_access });
        }

        let mut connect_tcp_ports = Vec::new();
        for port in [network.http_proxy_port, network.socks_proxy_port]
            .into_iter()
            .flatten()
        {
            if port == 0 {
                return Err(PolicyViolation::InvalidPort.into());
            }
            connect_tcp_ports.push(port);
        }
        connect_tcp_ports.sort_unstable();
        connect_tcp_ports.dedup();

        let bind = if network.allow_local_binding {
            IpBindAccess::Localhost
        } else {
            IpBindAccess::Deny
        };
        Ok(NetworkAccess::Restricted {
            connect_tcp_ports,
            bind,
            unix_socket_access,
        })
    }
}

#[cfg(target_os = "windows")]
impl ReadAccess {
    fn scan(root: PathBuf, denied: &[&Path], results: &mut Vec<PathBuf>) -> Result<()> {
        const MAX_TRAVERSAL_DEPTH: u32 = 40;
        let mut stack = vec![(root, true, 0u32)];

        while let Some((current, is_explicit, depth)) = stack.pop() {
            if depth >= MAX_TRAVERSAL_DEPTH {
                return Err(PolicyViolation::TraversalDepth.into());
            }

            if current.is_under_any(denied) {
                continue;
            }

            let has_denied_descendant = denied
                .iter()
                .any(|denied_root| denied_root.is_strictly_under(&current));

            let metadata = match fs::symlink_metadata(&current) {
                Ok(metadata) => metadata,
                Err(error) if error.is_opaque() => {
                    results.push(current);
                    continue;
                }
                Err(source) => return Err(Error::policy_io(source)),
            };
            let file_type = metadata.file_type();

            if file_type.is_symlink() && !is_explicit {
                continue;
            }
            if !has_denied_descendant || !file_type.is_dir() {
                results.push(current);
                continue;
            }

            let entries = match fs::read_dir(&current) {
                Ok(entries) => entries,
                Err(error)
                    if error.kind() == io::ErrorKind::PermissionDenied
                        || error.is_transport_failed() =>
                {
                    results.push(current);
                    continue;
                }
                Err(source) => return Err(Error::policy_io(source)),
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) if error.is_transport_failed() => {
                        continue;
                    }
                    Err(source) => return Err(Error::policy_io(source)),
                };
                stack.push((entry.path(), false, depth + 1));
            }
        }

        Ok(())
    }
}
