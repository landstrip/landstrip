// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::write_reply;
use serde::Serialize;
use std::io::{self, Write};
#[cfg(target_os = "windows")]
use std::path::PathBuf;
use varlink::Reply;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SandboxPlatform {
    #[cfg(linux_supported)]
    Linux,
    #[cfg(target_os = "macos")]
    Macos,
    #[cfg(target_os = "windows")]
    Windows,
}

#[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
impl SandboxPlatform {
    fn capabilities(self) -> FeatureCapabilities {
        let capabilities = FeatureCapabilities {
            filesystem_tiers: &[
                "allowWrite",
                "denyWrite",
                "allowRead",
                "denyRead",
                "denyReadAlways",
                "denyWriteAlways",
            ],
            network_mediation: true,
            unix_socket_filtering: false,
            process_isolation: false,
        };
        match self {
            #[cfg(linux_supported)]
            Self::Linux => FeatureCapabilities {
                unix_socket_filtering: true,
                process_isolation: true,
                ..capabilities
            },
            #[cfg(target_os = "macos")]
            Self::Macos => FeatureCapabilities {
                unix_socket_filtering: true,
                ..capabilities
            },
            #[cfg(target_os = "windows")]
            Self::Windows => FeatureCapabilities {
                filesystem_tiers: &["allowWrite", "denyWrite", "allowRead", "denyRead"],
                ..capabilities
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct DoctorReport {
    pub(crate) ok: bool,
    pub(crate) platform: SandboxPlatform,
    #[cfg(linux_supported)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) backend: Option<crate::platform::LinuxBackend>,
    #[cfg(linux_supported)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) placement: Option<crate::platform::linux::placement::PlacementReport>,
    pub(crate) supported: FeatureCapabilities,
    pub(crate) available: FeatureCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

#[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
impl DoctorReport {
    pub(crate) fn new(platform: SandboxPlatform, error: Option<String>) -> Self {
        let ok = error.is_none();
        let supported = platform.capabilities();
        let available = if ok {
            supported
        } else {
            FeatureCapabilities::default()
        };
        Self {
            ok,
            platform,
            #[cfg(linux_supported)]
            backend: None,
            #[cfg(linux_supported)]
            placement: None,
            supported,
            available,
            error,
        }
    }

    #[cfg(linux_supported)]
    pub(crate) fn with_backend(mut self, backend: crate::platform::LinuxBackend) -> Self {
        self.backend = Some(backend);
        self
    }

    #[cfg(linux_supported)]
    pub(crate) fn with_placement(
        mut self,
        placement: crate::platform::linux::placement::PlacementReport,
    ) -> Self {
        self.placement = Some(placement);
        self
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct FeatureCapabilities {
    pub(crate) filesystem_tiers: &'static [&'static str],
    pub(crate) network_mediation: bool,
    pub(crate) unix_socket_filtering: bool,
    pub(crate) process_isolation: bool,
}

#[cfg(target_os = "windows")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum WindowsBackend {
    AppContainer,
    RestrictedUser,
}

#[cfg(target_os = "windows")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WindowsStatusReport {
    pub(crate) active: WindowsBackend,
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
            active: WindowsBackend::AppContainer,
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
    Report { exit_code: i32, reply: Reply },
}

impl CommandOutcome {
    pub(crate) fn report(ok: bool, report: impl Serialize) -> serde_json::Result<Self> {
        Ok(Self::Report {
            exit_code: i32::from(!ok),
            reply: Reply::parameters(Some(serde_json::to_value(report)?)),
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
            Self::Report { reply, .. } => write_reply(&mut output, reply),
        }
    }
}
