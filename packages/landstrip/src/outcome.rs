// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::error::{Error, Result};
use serde::Serialize;
use std::fmt;
use std::io::{self, IsTerminal, Write};
#[cfg(target_os = "windows")]
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SandboxPlatform {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    Linux,
    #[cfg(target_os = "macos")]
    Macos,
    #[cfg(target_os = "windows")]
    Windows,
}

impl fmt::Display for SandboxPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match *self {
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Self::Linux => "linux",
            #[cfg(target_os = "macos")]
            Self::Macos => "macos",
            #[cfg(target_os = "windows")]
            Self::Windows => "windows",
        })
    }
}

#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos",
    target_os = "windows"
))]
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
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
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
pub(crate) struct PolicyValidationError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct PolicyValidationReport {
    pub(crate) valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<PolicyValidationError>,
}

impl TryFrom<Result<()>> for PolicyValidationReport {
    type Error = Error;

    fn try_from(result: Result<()>) -> Result<Self> {
        match result {
            Ok(()) => Ok(Self {
                valid: true,
                error: None,
            }),
            Err(error) => {
                let Some(message) = error.validation_message() else {
                    return Err(error);
                };
                Ok(Self {
                    valid: false,
                    error: Some(PolicyValidationError {
                        code: error.code(),
                        message,
                    }),
                })
            }
        }
    }
}

impl fmt::Display for PolicyValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut row = |label: &str, value: &dyn fmt::Display| writeln!(f, "{label:<12}{value}");
        row("status", &if self.valid { "valid" } else { "invalid" })?;
        if let Some(error) = &self.error {
            row("code", &error.code)?;
            row("error", &error.message)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct DoctorReport {
    pub(crate) ok: bool,
    pub(crate) platform: SandboxPlatform,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) backend: Option<crate::platform::ResolvedLinuxBackend>,
    pub(crate) supported: FeatureCapabilities,
    pub(crate) available: FeatureCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
}

#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos",
    target_os = "windows"
))]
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
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            backend: None,
            supported,
            available,
            error,
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn with_backend(mut self, backend: crate::platform::ResolvedLinuxBackend) -> Self {
        self.backend = Some(backend);
        self
    }
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut row = |label: &str, value: &dyn fmt::Display| writeln!(f, "{label:<12}{value}");
        row("status", &if self.ok { "ok" } else { "failed" })?;
        row("platform", &self.platform)?;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(backend) = self.backend {
            row("backend", &backend.as_str())?;
        }
        row(
            "filesystem",
            &format_args!(
                "{} ({})",
                Support::new(
                    !self.supported.filesystem_tiers.is_empty(),
                    !self.available.filesystem_tiers.is_empty(),
                ),
                self.supported.filesystem_tiers.join(", "),
            ),
        )?;
        row(
            "network",
            &Support::new(
                self.supported.network_mediation,
                self.available.network_mediation,
            ),
        )?;
        row(
            "unix socket",
            &Support::new(
                self.supported.unix_socket_filtering,
                self.available.unix_socket_filtering,
            ),
        )?;
        row(
            "process",
            &Support::new(
                self.supported.process_isolation,
                self.available.process_isolation,
            ),
        )?;
        if let Some(error) = &self.error {
            row("error", error)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Support {
    Available,
    Unavailable,
    Unsupported,
}

impl Support {
    const fn new(supported: bool, available: bool) -> Self {
        match (supported, available) {
            (true, true) => Self::Available,
            (true, false) => Self::Unavailable,
            (false, _) => Self::Unsupported,
        }
    }
}

impl fmt::Display for Support {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
            Self::Unsupported => "unsupported",
        })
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
impl fmt::Display for WindowsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AppContainer => "app-container",
            Self::RestrictedUser => "restricted-user",
        })
    }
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

#[cfg(target_os = "windows")]
impl fmt::Display for WindowsStatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let yes_no = |flag: bool| if flag { "yes" } else { "no" };
        let health = |healthy: Option<bool>| match healthy {
            Some(true) => ", healthy",
            Some(false) => ", unhealthy",
            None => "",
        };
        let mut row = |label: &str, value: &dyn fmt::Display| writeln!(f, "{label:<12}{value}");
        row("backend", &self.active)?;
        row("installed", &yes_no(self.installed))?;
        row("healthy", &yes_no(self.healthy))?;
        if let Some(version) = self.version {
            row("version", &version)?;
        }
        if let Some(complete) = self.complete {
            row("complete", &yes_no(complete))?;
        }
        if let (Some(restricted), Some(unrestricted)) =
            (self.restricted_accounts, self.unrestricted_accounts)
        {
            row(
                "accounts",
                &format_args!(
                    "{restricted} restricted, {unrestricted} unrestricted{}",
                    health(self.accounts_healthy)
                ),
            )?;
        }
        if let (Some(low), Some(high)) = (self.proxy_port_low, self.proxy_port_high) {
            row("proxy", &format_args!("{low}-{high}"))?;
        }
        if let Some(runner) = &self.runner {
            row(
                "runner",
                &format_args!("{}{}", runner.display(), health(self.runner_healthy)),
            )?;
        }
        if let Some(error) = &self.error {
            row("error", error)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum CommandOutcome {
    Exit(i32),
    Report {
        exit_code: i32,
        json: serde_json::Value,
        text: Option<String>,
    },
}

impl CommandOutcome {
    pub(crate) fn json(ok: bool, value: impl Serialize) -> serde_json::Result<Self> {
        Ok(Self::Report {
            exit_code: i32::from(!ok),
            json: serde_json::to_value(value)?,
            text: None,
        })
    }

    pub(crate) fn report(
        ok: bool,
        report: impl Serialize + fmt::Display,
    ) -> serde_json::Result<Self> {
        Ok(Self::Report {
            exit_code: i32::from(!ok),
            json: serde_json::to_value(&report)?,
            text: Some(report.to_string()),
        })
    }

    pub(crate) fn exit_code(&self) -> i32 {
        match self {
            Self::Exit(code) => *code,
            Self::Report { exit_code, .. } => *exit_code,
        }
    }

    pub(crate) fn write_to(&self, mut output: impl Write + IsTerminal) -> io::Result<()> {
        let Self::Report { json, text, .. } = self else {
            return Ok(());
        };
        if let Some(text) = text.as_deref().filter(|_| output.is_terminal()) {
            output.write_all(text.as_bytes())
        } else {
            serde_json::to_writer(&mut output, json)?;
            writeln!(output)
        }
    }
}
