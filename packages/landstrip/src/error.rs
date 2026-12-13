// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::error::Error as StdError;
use std::io;
use std::path::PathBuf;

/// What went wrong underneath a landstrip error: an [`io::Error`] from a
/// syscall, an OS sandbox library's own error, or a message where the platform
/// reports no structured cause. The Varlink boundary preserves typed causes.
pub(crate) type Cause = Box<dyn StdError + Send + Sync>;
pub(crate) type Result<T> = std::result::Result<T, Error>;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize, thiserror::Error,
)]
#[error("{}", self.message())]
#[serde(rename_all = "camelCase")]
pub(crate) enum PolicyViolation {
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    UnrestrictedRead,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    DenyReadAlwaysUnsupported,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    DenyWriteAlwaysUnsupported,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    LocalBindingUnsupported,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    AppContainerTcpPortsUnsupported,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    UnixSocketUnsupported,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    UnixSocketPath,
    InvalidPort,
    EmptyPath,
    InvalidMachLookup,
    InvalidLogTag,
    HomeUnavailable,
    TraversalDepth,
    GlobTooLong,
    SelectorLimit,
}

impl PolicyViolation {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::UnrestrictedRead => {
                "unrestricted reads are unsupported by the active Windows sandbox"
            }
            Self::DenyReadAlwaysUnsupported => "denyReadAlways is unsupported on Windows",
            Self::DenyWriteAlwaysUnsupported => "denyWriteAlways is unsupported on Windows",
            Self::LocalBindingUnsupported => {
                "local binding is unsupported by the active Windows sandbox"
            }
            Self::AppContainerTcpPortsUnsupported => {
                "per-port TCP policy is unsupported by AppContainer; use restricted-user isolation"
            }
            Self::UnixSocketUnsupported => {
                "Unix socket policy is unsupported by the active Windows sandbox"
            }
            Self::UnixSocketPath => "an allowed Unix socket path exists but is not a socket",
            Self::InvalidPort => "proxy ports must be between 1 and 65535",
            Self::EmptyPath => "policy paths must not be empty",
            Self::InvalidMachLookup => {
                "Mach service lookup names must not be empty or bare wildcards"
            }
            Self::InvalidLogTag => {
                "Darwin logTag must not be empty or contain quotes, backslashes, or control characters"
            }
            Self::HomeUnavailable => {
                "the home directory is unavailable for a tilde-prefixed policy path"
            }
            Self::TraversalDepth => "policy path traversal exceeded its maximum depth",
            Self::GlobTooLong => "glob patterns must not exceed 4096 bytes",
            Self::SelectorLimit => "write-deny anchoring must not exceed 65536 selectors",
        }
    }
}

/// A domain failure. Sources remain typed until the Varlink boundary.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{message}")]
    Usage { message: String },
    #[error("cannot parse {}", .context.as_deref().unwrap_or("policy"))]
    PolicyParseFailed {
        context: Option<String>,
        source: Cause,
    },
    #[error("cannot read {}", .context.as_deref().unwrap_or("policy"))]
    PolicyIoFailed {
        context: Option<String>,
        source: io::Error,
    },
    #[error(transparent)]
    Policy(#[from] PolicyViolation),
    #[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
    #[error("cannot set up sandbox")]
    SandboxSetupFailed { source: Cause },
    #[cfg_attr(not(any(linux_supported, target_os = "windows")), allow(dead_code))]
    #[error("cannot supervise sandbox")]
    SuperviseFailed { source: Cause },
    #[cfg_attr(
        not(any(linux_supported, target_os = "macos", target_os = "windows")),
        allow(dead_code)
    )]
    #[error("cannot launch {}", .tool.display())]
    LaunchFailed { tool: PathBuf, source: Cause },
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    #[error(
        "the host Job Object prevents creating the sandbox job; start the host outside the debugger or permit child-process breakaway"
    )]
    HostJobIncompatible { source: Cause },
    #[cfg(linux_supported)]
    #[error("cannot enforce the policy's resource limits")]
    ResourceLimitsUnavailable { source: Cause },
    #[cfg_attr(not(any(linux_supported, target_os = "windows")), allow(dead_code))]
    #[error("integer exceeds the supported range")]
    IntegerTooLarge,
    #[cfg_attr(
        any(linux_supported, target_os = "macos", target_os = "windows"),
        allow(dead_code)
    )]
    #[error("sandboxing is unsupported on this platform")]
    PlatformUnsupported,
}

impl Error {
    #[cfg(any(linux_supported, target_os = "macos", target_os = "windows"))]
    pub(crate) fn sandbox_setup(source: impl Into<Cause>) -> Self {
        Self::SandboxSetupFailed {
            source: source.into(),
        }
    }

    #[cfg_attr(not(any(linux_supported, target_os = "windows")), allow(dead_code))]
    pub(crate) fn supervise(source: impl Into<Cause>) -> Self {
        Self::SuperviseFailed {
            source: source.into(),
        }
    }

    #[cfg(linux_supported)]
    pub(crate) fn resource_limits(source: impl Into<Cause>) -> Self {
        Self::ResourceLimitsUnavailable {
            source: source.into(),
        }
    }

    #[cfg(linux_supported)]
    pub(crate) fn supervise_errno(errno: nix::errno::Errno) -> Self {
        Self::supervise(io::Error::from_raw_os_error(errno as i32))
    }

    #[cfg_attr(
        not(any(linux_supported, target_os = "macos", target_os = "windows")),
        allow(dead_code)
    )]
    pub(crate) fn launch(tool: impl Into<PathBuf>, source: impl Into<Cause>) -> Self {
        Self::LaunchFailed {
            tool: tool.into(),
            source: source.into(),
        }
    }

    pub(crate) fn parse_failed(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::PolicyParseFailed {
            context: None,
            source: Box::new(source),
        }
    }

    pub(crate) fn policy_io(source: io::Error) -> Self {
        Self::PolicyIoFailed {
            context: None,
            source,
        }
    }

    pub(crate) fn with_context(self, context: impl Into<String>) -> Self {
        match self {
            Self::PolicyParseFailed { source, .. } => Self::PolicyParseFailed {
                context: Some(context.into()),
                source,
            },
            Self::PolicyIoFailed { source, .. } => Self::PolicyIoFailed {
                context: Some(context.into()),
                source,
            },
            other => other,
        }
    }

    pub(crate) fn find_in(error: &anyhow::Error) -> Option<&Self> {
        error
            .chain()
            .find_map(<dyn StdError + 'static>::downcast_ref::<Self>)
    }
}

pub(crate) trait PathIo {
    fn is_opaque(&self) -> bool;
    fn is_transport_failed(&self) -> bool;
}

impl PathIo for io::Error {
    fn is_transport_failed(&self) -> bool {
        self.kind() == io::ErrorKind::NotConnected || self.raw_os_error() == Some(libc::EIO)
    }

    /// Whether the path cannot be looked at, as when a component is missing
    /// or is not a directory.
    fn is_opaque(&self) -> bool {
        matches!(
            self.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::NotADirectory
                | io::ErrorKind::PermissionDenied
        ) || self.is_transport_failed()
    }
}
