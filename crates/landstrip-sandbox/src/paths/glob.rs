// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::PathExt;
use crate::error::{Error, PathIo, PolicyViolation, Result};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Serialize;
use std::fmt;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Component, MAIN_SEPARATOR_STR, Path, PathBuf, is_separator};

const MAX_PATTERN_BYTES: usize = 4096;

fn is_glob_byte(byte: u8) -> bool {
    matches!(byte, b'*' | b'?' | b'[' | b']')
}

fn is_glob_component(component: Component<'_>) -> bool {
    matches!(
        component,
        Component::Normal(part) if part.as_encoded_bytes().iter().copied().any(is_glob_byte)
    )
}

#[derive(Clone, Debug)]
pub struct GlobPattern {
    pattern: String,
    base: PathBuf,
    suffix_offset: usize,
    matcher: GlobSet,
    #[cfg(target_os = "macos")]
    sbpl_regex: String,
}

impl Serialize for GlobPattern {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if self.base.to_str().is_none() {
            return Err(serde::ser::Error::custom("non-UTF-8 glob base"));
        }
        serializer.serialize_str(&self.pattern)
    }
}

impl PartialEq for GlobPattern {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for GlobPattern {}

impl Hash for GlobPattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.pattern.hash(state);
    }
}

impl GlobPattern {
    /// Parses `raw`, or returns `None` when it has no glob component.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyViolation::GlobTooLong`] for an oversized pattern or a
    /// parse error for invalid glob syntax.
    pub fn parse(raw: &str) -> Result<Option<Self>> {
        Self::parse_at(None, Path::new(raw))
    }

    /// Parses `relative` as a glob anchored at `root`.
    ///
    /// # Errors
    ///
    /// Fails under the same conditions as [`Self::parse`].
    pub fn under(root: &Path, relative: &str) -> Result<Option<Self>> {
        Self::parse_at(Some(root), Path::new(relative))
    }

    fn parse_at(root: Option<&Path>, path: &Path) -> Result<Option<Self>> {
        if !path.components().any(is_glob_component) {
            return Ok(None);
        }
        let cleaned = path.clean_lexically();
        let mut base = PathBuf::new();
        let mut components = cleaned.components();
        loop {
            let suffix = components.as_path();
            let Some(component) = components.next() else {
                return Ok(None);
            };
            if is_glob_component(component) {
                if let Some(root) = root {
                    base = root.join_clean(base);
                }
                let suffix = suffix.to_str().ok_or(PolicyViolation::NonUtf8Path)?;
                return Self::from_parts(base, suffix).map(Some);
            }
            base.push(component);
        }
    }

    // All callers supply a lexically clean base. Keep its allocation.
    fn from_parts(base: PathBuf, suffix: &str) -> Result<Self> {
        let base_str = base.to_str().ok_or(PolicyViolation::NonUtf8Path)?;
        let needs_sep = !base_str.is_empty()
            && !base_str
                .chars()
                .next_back()
                .is_some_and(|ch| is_separator(ch) || (cfg!(windows) && ch == ':'));
        let sep = if needs_sep { MAIN_SEPARATOR_STR } else { "" };
        let suffix_offset = base_str.len() + sep.len();
        if suffix_offset + suffix.len() > MAX_PATTERN_BYTES {
            return Err(PolicyViolation::GlobTooLong.into());
        }
        let pattern = format!("{base_str}{sep}{suffix}");
        let mut compiled = globset::escape(base_str);
        compiled.push_str(sep);
        compiled.push_str(suffix);
        let glob = GlobBuilder::new(&compiled)
            .literal_separator(true)
            .case_insensitive(cfg!(windows))
            .backslash_escape(false)
            .allow_unclosed_class(true)
            .build()
            .map_err(Error::parse_failed)?;
        #[cfg(target_os = "macos")]
        let sbpl_regex = {
            // Seatbelt uses capturing groups and has no Rust regex Unicode flag.
            let regex = glob.regex().strip_prefix("(?-u)").unwrap_or(glob.regex());
            let mut regex = regex.strip_suffix('$').unwrap_or(regex).replace("(?:", "(");
            if !pattern.ends_with('/') {
                regex.push_str("(/.*)?");
            }
            regex.push('$');
            regex
        };
        // Unlike compile_matcher(), the set builder returns resource limit errors.
        let matcher = GlobSetBuilder::new()
            .add(glob)
            .build()
            .map_err(Error::parse_failed)?;
        Ok(Self {
            pattern,
            base,
            suffix_offset,
            matcher,
            #[cfg(target_os = "macos")]
            sbpl_regex,
        })
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn exec_parts(&self) -> (std::ffi::OsString, String) {
        (self.base.clone().into_os_string(), self.suffix().to_owned())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_exec_parts(base: &Path, suffix: &str) -> Result<Self> {
        Self::from_parts(base.clean_lexically(), suffix)
    }

    fn suffix(&self) -> &str {
        &self.pattern[self.suffix_offset..]
    }

    #[must_use]
    pub fn base(&self) -> &Path {
        &self.base
    }

    #[must_use]
    pub fn is_recursive(&self) -> bool {
        self.suffix().contains("**")
    }

    #[must_use]
    pub fn matches_path(&self, path: &Path) -> bool {
        self.matcher.is_match(path)
    }

    #[must_use]
    pub fn matches_tree(&self, path: &Path) -> bool {
        path.ancestors().any(|ancestor| self.matches_path(ancestor))
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn matches_under(&self, root: &Path) -> bool {
        self.has_unexcused_under(root, |_| true)
    }

    #[cfg(target_os = "linux")]
    pub fn has_unexcused_under(&self, root: &Path, is_denied: impl FnMut(&Path) -> bool) -> bool {
        if self.base.is_under(root) {
            return true;
        }
        if !root.is_under(&self.base) {
            return false;
        }
        self.any_match(root, is_denied).unwrap_or(true)
    }

    /// Append match spellings directly, reporting whether the glob matched anything.
    ///
    /// # Errors
    ///
    /// Returns an error when the glob base or a directory below it cannot be
    /// read.
    pub fn expand_into(&self, roots: &mut Vec<PathBuf>) -> Result<bool> {
        let before = roots.len();
        match fs::symlink_metadata(&self.base) {
            Ok(_) => {
                self.any_match(&self.base, |candidate| {
                    roots.extend(candidate.spellings());
                    false
                })?;
            }
            Err(error) if error.is_opaque() => {}
            Err(source) => return Err(Error::policy_io(source)),
        }

        Ok(roots.len() != before)
    }

    /// Stop at the first matching path accepted by the visitor.
    fn any_match(&self, path: &Path, mut accept: impl FnMut(&Path) -> bool) -> Result<bool> {
        const LIMIT: usize = 40;
        // WalkDir appends normal file names. A clean starting path stays clean,
        // so expansion can borrow each entry instead of rebuilding its path.
        let clean_root = path.as_os_str() == self.base.as_os_str()
            || path.as_os_str() == path.clean_lexically().as_os_str();
        let mut walker = walkdir::WalkDir::new(path)
            .follow_links(false)
            .follow_root_links(false);
        if !self.is_recursive()
            && let Ok(relative) = path.strip_prefix(&self.base)
        {
            let pattern_depth = Path::new(self.suffix()).components().count();
            let Some(max_depth) = pattern_depth.checked_sub(relative.components().count()) else {
                return Ok(false);
            };
            walker = walker.max_depth(max_depth);
        }
        let mut walk = walker.into_iter();
        let mut directory = None;
        while let Some(result) = walk.next() {
            // Walkdir yields directories before reporting failures to open them.
            let previous_directory = directory.take();
            let entry = match result {
                Ok(entry) => entry,
                Err(error) => {
                    let opening_directory =
                        error.path().is_some() && error.path() == previous_directory.as_deref();
                    let metadata_failed = error.path().is_some() && !opening_directory;
                    if metadata_failed {
                        if error.depth() >= LIMIT {
                            return Err(PolicyViolation::TraversalDepth.into());
                        }
                        if let Some(path) = error.path() {
                            let candidate = path.clean_lexically();
                            if self.matches_path(&candidate) && accept(&candidate) {
                                return Ok(true);
                            }
                        }
                    }
                    if let Some(source) = error.io_error()
                        && (source.is_transport_failed()
                            || (opening_directory
                                && source.kind() == io::ErrorKind::PermissionDenied)
                            || (metadata_failed && source.is_opaque()))
                    {
                        continue;
                    }
                    return Err(Error::policy_io(error.into()));
                }
            };
            if entry.depth() >= LIMIT {
                return Err(PolicyViolation::TraversalDepth.into());
            }
            let cleaned;
            let candidate = if clean_root {
                entry.path()
            } else {
                cleaned = entry.path().clean_lexically();
                &cleaned
            };
            if self.matches_path(candidate) && accept(candidate) {
                return Ok(true);
            }

            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) if error.is_opaque() => {
                    if entry.file_type().is_dir() {
                        walk.skip_current_dir();
                    }
                    continue;
                }
                Err(source) => return Err(Error::policy_io(source)),
            };
            if entry.file_type().is_dir() {
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    walk.skip_current_dir();
                } else {
                    directory = Some(entry.into_path());
                }
            }
        }

        Ok(false)
    }

    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn sbpl_regex(&self) -> &str {
        &self.sbpl_regex
    }

    /// Yields the pattern and, when its base is a symlink, the canonical one.
    ///
    /// # Errors
    ///
    /// Returns an error when the canonical pattern is not a valid glob.
    pub fn into_spellings(self) -> Result<impl Iterator<Item = Self>> {
        let canonical = self.base.canonicalize_existing_prefix().clean_lexically();
        let alias = (canonical != self.base)
            .then(|| Self::from_parts(canonical, self.suffix()))
            .transpose()?;
        Ok(std::iter::once(self).chain(alias))
    }
}

impl AsRef<str> for GlobPattern {
    fn as_ref(&self) -> &str {
        &self.pattern
    }
}

impl fmt::Display for GlobPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.pattern)
    }
}

pub trait NormalizePatterns {
    fn normalize_patterns(&mut self);
}

impl NormalizePatterns for Vec<GlobPattern> {
    fn normalize_patterns(&mut self) {
        self.sort_unstable_by(|left, right| left.pattern.cmp(&right.pattern));
        self.dedup();
    }
}

pub trait OverridesDeny<Rhs: ?Sized> {
    fn overrides_deny(&self, deny: &Rhs) -> bool;
}

impl OverridesDeny<Path> for Path {
    fn overrides_deny(&self, deny: &Path) -> bool {
        self.is_under(deny)
    }
}

impl OverridesDeny<GlobPattern> for Path {
    fn overrides_deny(&self, deny: &GlobPattern) -> bool {
        deny.matches_tree(self)
    }
}

impl OverridesDeny<Path> for GlobPattern {
    fn overrides_deny(&self, deny: &Path) -> bool {
        self.base.is_under(deny)
    }
}

impl OverridesDeny<GlobPattern> for GlobPattern {
    fn overrides_deny(&self, deny: &GlobPattern) -> bool {
        if self.base.is_strictly_under(&deny.base) {
            return true;
        }
        if self.base != deny.base {
            return false;
        }
        let allow_tail = self.suffix();
        let deny_tail = deny.suffix();
        self.pattern == deny.pattern
            || (!allow_tail.contains("**") && deny_tail.contains("**"))
            || self.pattern.len() >= deny.pattern.len()
    }
}

impl OverridesDeny<PathBuf> for Path {
    fn overrides_deny(&self, deny: &PathBuf) -> bool {
        self.overrides_deny(deny.as_path())
    }
}

impl OverridesDeny<PathBuf> for GlobPattern {
    fn overrides_deny(&self, deny: &PathBuf) -> bool {
        self.overrides_deny(deny.as_path())
    }
}

impl<Rhs: ?Sized> OverridesDeny<Rhs> for PathBuf
where
    Path: OverridesDeny<Rhs>,
{
    fn overrides_deny(&self, deny: &Rhs) -> bool {
        self.as_path().overrides_deny(deny)
    }
}
