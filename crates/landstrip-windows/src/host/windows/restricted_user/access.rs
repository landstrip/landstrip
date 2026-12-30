// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Temporary filesystem grants for a leased sandbox account.

use crate::host::windows::acl::{PathAccessEntry, Win32Call};
use crate::host::windows::win32::{LocalSid, OsStatus};
use anyhow::Result;
use landstrip_sandbox::error::Error as LandstripError;
use landstrip_sandbox::policy::AccessPolicy;
use serde::{Deserialize, Serialize};
use std::path::Path;
use windows_sys::Win32::Security::Authorization::{GRANT_ACCESS, REVOKE_ACCESS};
use windows_sys::Win32::Security::PSID;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GrantPlan {
    entries: Vec<PathAccessEntry>,
}

impl GrantPlan {
    pub(super) fn new(policy: &AccessPolicy, request_path: &Path) -> Result<Self> {
        let mut entries = PathAccessEntry::policy_entries(policy)?;
        PathAccessEntry::push_grant(&mut entries, request_path, FILE_GENERIC_READ, false);
        Ok(Self { entries })
    }

    pub(super) fn apply(&mut self, sid: &str) -> Result<()> {
        let sid = LocalSid::try_from(sid).map_err(LandstripError::sandbox_setup)?;
        // Keep the full plan intact until every propagating update succeeds.
        let mut applied = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            match Self::apply_restricted_entry(entry, sid.as_ptr()) {
                Ok(updated) => applied.push(updated),
                Err(error) => {
                    for (entry, updated) in self.entries.iter().zip(applied).rev() {
                        if updated {
                            let _ = Self::revoke_restricted_entry(entry, sid.as_ptr());
                        }
                    }
                    return Err(error);
                }
            }
        }
        let mut applied = applied.into_iter();
        self.entries.retain(|_| applied.next() == Some(true));
        Ok(())
    }

    pub(super) fn revoke(&self, sid: &str) -> Result<()> {
        let sid = LocalSid::try_from(sid).map_err(LandstripError::sandbox_setup)?;
        let mut first_error = None;
        for entry in self.entries.iter().rev() {
            let error = Self::revoke_restricted_entry(entry, sid.as_ptr()).err();
            if first_error.is_none() {
                first_error = error;
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl GrantPlan {
    fn apply_restricted_entry(entry: &PathAccessEntry, sid: PSID) -> Result<bool> {
        match entry.apply(sid) {
            Ok(()) => Ok(true),
            // A failed non-propagating grant did not alter descendants and leaves
            // the target inaccessible. Propagating failures may be partial, so they
            // remain hard errors and the full journal is retained for recovery.
            Err((api, error))
                if api != Win32Call::AclLock
                    && (api == Win32Call::GetSecurityInfo || !entry.propagate)
                    && entry.access_mode == GRANT_ACCESS
                    && OsStatus::is_locked(&error) =>
            {
                Ok(false)
            }
            Err((api, error)) => {
                Err(
                    PathAccessEntry::format_error(&entry.path, entry.access_mode, api, &error)
                        .into(),
                )
            }
        }
    }

    fn revoke_restricted_entry(entry: &PathAccessEntry, sid: PSID) -> Result<()> {
        match entry.revoke(sid) {
            Ok(()) => Ok(()),
            Err((api, error))
                if api != Win32Call::AclLock
                    && api != Win32Call::SetEntries
                    && OsStatus::is_missing(&error) =>
            {
                Ok(())
            }
            Err((api, error)) => {
                Err(PathAccessEntry::format_error(&entry.path, REVOKE_ACCESS, api, &error).into())
            }
        }
    }
}
