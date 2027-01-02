// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::ResolvedDenyPaths;
use crate::error::{Error, PathIo, PolicyViolation, Result};
use crate::paths::{NormalizeRoots, PathExt};
use crate::policy::ReadAccess;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

impl ResolvedDenyPaths {
    pub(super) fn uncarved_roots(&self, allow: &[PathBuf]) -> Vec<PathBuf> {
        // Filtering the normalized deny roots preserves their sort order.
        self.concrete
            .iter()
            .filter(|deny| !allow.iter().any(|allow| allow.is_under(deny)))
            .cloned()
            .collect()
    }
}

impl ReadAccess {
    pub(super) fn lower(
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
