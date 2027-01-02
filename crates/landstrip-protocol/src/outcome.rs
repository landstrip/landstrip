// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! What a command prints and returns.

use crate::frame::Frame;
#[cfg(linux_supported)]
use landstrip_sandbox::placement::PlacementReport;
use landstrip_sandbox::shield::ShieldOrder;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::{self, Write};

/// Which sandbox features the host supports, and which it can use now.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    pub ok: bool,
    platform: Cow<'static, str>,
    shields: ShieldOrder,
    #[cfg(linux_supported)]
    #[serde(skip_serializing_if = "Option::is_none")]
    placement: Option<PlacementReport>,
    supported: FeatureCapabilities,
    available: FeatureCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DoctorReport {
    const PLATFORM: &'static str = if cfg!(target_os = "macos") {
        "apple"
    } else {
        std::env::consts::OS
    };
    pub(crate) fn validate(&self, shields: ShieldOrder) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.platform == Self::PLATFORM && self.shields == shields,
            "probe returned an unexpected platform or shield selection"
        );
        anyhow::ensure!(
            self.ok == self.error.is_none() && self.error.as_deref() != Some(""),
            "inconsistent probe health"
        );
        #[cfg(linux_supported)]
        anyhow::ensure!(
            !self.ok || self.placement.is_some(),
            "missing cgroup placement"
        );
        Ok(())
    }

    /// Describes the outcome of probing `shields`.
    #[must_use]
    pub fn new(
        shields: ShieldOrder,
        #[cfg(linux_supported)] placement: anyhow::Result<PlacementReport>,
        probe: anyhow::Result<()>,
    ) -> Self {
        let shielded = !shields.is_empty();
        let supported = FeatureCapabilities {
            filesystem_tiers: Cow::Borrowed(if shielded {
                <FilesystemTier as strum::VariantArray>::VARIANTS
            } else {
                &[]
            }),
            network_mediation: shielded,
            unix_socket_filtering: shielded && cfg!(unix),
            process_isolation: cfg!(linux_supported),
        };
        #[cfg(linux_supported)]
        let (placement, probe) = match placement {
            Ok(report) => (Some(report), probe),
            Err(error) => (None, probe.and(Err(error))),
        };
        let ok = probe.is_ok();
        Self {
            ok,
            platform: Cow::Borrowed(Self::PLATFORM),
            shields,
            #[cfg(linux_supported)]
            placement,
            supported: supported.clone(),
            available: if ok {
                supported
            } else {
                FeatureCapabilities::default()
            },
            error: probe.err().map(|error| format!("{error:#}")),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
struct FeatureCapabilities {
    filesystem_tiers: Cow<'static, [FilesystemTier]>,
    network_mediation: bool,
    unix_socket_filtering: bool,
    process_isolation: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, strum::VariantArray)]
#[serde(rename_all = "camelCase")]
enum FilesystemTier {
    AllowWrite,
    DenyWrite,
    AllowRead,
    DenyRead,
    #[cfg(unix)]
    DenyReadAlways,
    #[cfg(unix)]
    DenyWriteAlways,
}

/// The outcome of a command that did not fail.
#[derive(Debug)]
pub enum CommandOutcome {
    /// A command that prints nothing itself.
    Exit(i32),
    /// A command that prints one encoded reply.
    Report { exit_code: i32, frame: Vec<u8> },
}

impl CommandOutcome {
    /// Encodes a successful reply.
    ///
    /// # Errors
    ///
    /// Returns an error if `report` has no JSON representation.
    pub fn report(ok: bool, report: impl Serialize) -> serde_json::Result<Self> {
        // Encode the whole reply before writing anything.
        Ok(Self::Report {
            exit_code: i32::from(!ok),
            frame: Frame::success(report)?,
        })
    }

    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Exit(code) => *code,
            Self::Report { exit_code, .. } => *exit_code,
        }
    }

    /// Writes the reply, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if `output` does not accept the reply.
    pub fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        match self {
            Self::Exit(_) => Ok(()),
            Self::Report { frame, .. } => {
                output.write_all(frame)?;
                output.flush()
            }
        }
    }
}
