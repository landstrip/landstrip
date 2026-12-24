// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(linux_supported)]
use crate::host::linux::placement::PlacementReport;
use crate::host::{Shield, ShieldOrder};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::{self, Write};
#[cfg(target_os = "windows")]
use std::path::PathBuf;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DoctorReport {
    pub(crate) ok: bool,
    platform: Cow<'static, str>,
    shields: ShieldOrder,
    #[cfg(linux_supported)]
    placement: PlacementReport,
    supported: FeatureCapabilities,
    available: FeatureCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<String>,
}

impl DoctorReport {
    pub(super) fn validate(&self, shields: ShieldOrder) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.platform == std::env::consts::OS && self.shields == shields,
            "probe returned an unexpected platform or shield selection"
        );
        anyhow::ensure!(
            self.ok == self.error.is_none() && self.error.as_deref() != Some(""),
            "inconsistent probe health"
        );
        Ok(())
    }
}

#[cfg(any(linux_supported, target_os = "macos", windows))]
impl DoctorReport {
    pub(crate) fn new(
        shield: Option<Shield>,
        #[cfg(linux_supported)] placement: PlacementReport,
        probe: anyhow::Result<()>,
    ) -> Self {
        let supported = FeatureCapabilities {
            filesystem_tiers: Cow::Borrowed(<FilesystemTier as strum::VariantArray>::VARIANTS),
            network_mediation: true,
            unix_socket_filtering: cfg!(unix),
            process_isolation: cfg!(linux_supported),
        };
        let supported = if shield.is_some() {
            supported
        } else {
            FeatureCapabilities {
                process_isolation: supported.process_isolation,
                ..FeatureCapabilities::default()
            }
        };
        let ok = probe.is_ok();
        Self {
            ok,
            platform: Cow::Borrowed(std::env::consts::OS),
            shields: ShieldOrder(shield),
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

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
struct FeatureCapabilities {
    filesystem_tiers: Cow<'static, [FilesystemTier]>,
    network_mediation: bool,
    unix_socket_filtering: bool,
    process_isolation: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, strum::VariantArray)]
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

#[cfg(target_os = "windows")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WindowsStatusReport {
    pub(crate) active: Shield,
    pub(crate) installed: bool,
    pub(crate) healthy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) restricted_accounts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) unrestricted_accounts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) proxy_port_low: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) proxy_port_high: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) runner_healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) accounts_healthy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

#[cfg(target_os = "windows")]
impl WindowsStatusReport {
    pub(crate) fn app_container(error: Option<String>) -> Self {
        Self {
            active: Shield::AppContainer,
            installed: false,
            healthy: error.is_none(),
            version: None,
            complete: None,
            restricted_accounts: None,
            unrestricted_accounts: None,
            proxy_port_low: None,
            proxy_port_high: None,
            runner: None,
            runner_healthy: None,
            accounts_healthy: None,
            error,
        }
    }
}

#[derive(Debug)]
pub(crate) enum CommandOutcome {
    Exit(i32),
    Report { exit_code: i32, frame: Vec<u8> },
}

impl CommandOutcome {
    pub(crate) fn report(ok: bool, report: impl Serialize) -> serde_json::Result<Self> {
        // Encode the whole reply before writing anything.
        Ok(Self::Report {
            exit_code: i32::from(!ok),
            frame: super::success_frame(report)?,
        })
    }

    pub(crate) fn exit_code(&self) -> i32 {
        match self {
            Self::Exit(code) => *code,
            Self::Report { exit_code, .. } => *exit_code,
        }
    }

    pub(crate) fn write_to(&self, mut output: impl Write) -> io::Result<()> {
        match self {
            Self::Exit(_) => Ok(()),
            Self::Report { frame, .. } => output.write_all(frame),
        }
    }
}
