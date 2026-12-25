// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use std::error::Error as StdError;
use std::io;
use std::path::PathBuf;

/// What went wrong underneath a landstrip error: an [`io::Error`] from a
/// syscall, an OS sandbox library's own error, or a message where the platform
/// reports no structured cause. The Varlink boundary preserves typed causes.
pub type Cause = Box<dyn StdError + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize, thiserror::Error,
)]
#[serde(rename_all = "camelCase")]
pub enum PolicyViolation {
    #[error("unrestricted reads are unsupported by the active Windows sandbox")]
    UnrestrictedRead,
    #[error("denyReadAlways is unsupported on Windows")]
    DenyReadAlwaysUnsupported,
    #[error("denyWriteAlways is unsupported on Windows")]
    DenyWriteAlwaysUnsupported,
    #[error("local binding is unsupported by the active Windows sandbox")]
    LocalBindingUnsupported,
    #[error("per-port TCP policy is unsupported by AppContainer; use restricted-user isolation")]
    AppContainerTcpPortsUnsupported,
    #[error("Unix socket policy is unsupported by the active Windows sandbox")]
    UnixSocketUnsupported,
    #[error("an allowed Unix socket path exists but is not a socket")]
    UnixSocketPath,
    #[error("proxy ports must be between 1 and 65535")]
    InvalidPort,
    #[error("policy paths must not be empty")]
    EmptyPath,
    #[error("Mach service lookup names must not be empty or bare wildcards")]
    InvalidMachLookup,
    #[error(
        "Darwin logTag must not be empty or contain quotes, backslashes, or control characters"
    )]
    InvalidLogTag,
    #[error("the home directory is unavailable for a tilde-prefixed policy path")]
    HomeUnavailable,
    #[error("policy path traversal exceeded its maximum depth")]
    TraversalDepth,
    #[error("policy paths must be valid UTF-8 to build a glob")]
    NonUtf8Path,
    #[error("glob patterns must not exceed 4096 bytes")]
    GlobTooLong,
    #[error("write-deny anchoring must not exceed 65536 selectors")]
    SelectorLimit,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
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
    #[error("cannot set up sandbox")]
    SandboxSetupFailed { source: Cause },
    #[error("cannot supervise sandbox")]
    SuperviseFailed { source: Cause },
    #[error("cannot launch {}", .tool.display())]
    LaunchFailed { tool: PathBuf, source: Cause },
    #[error(
        "the host Job Object prevents creating the sandbox job; start the host outside the debugger or permit child-process breakaway"
    )]
    HostJobIncompatible { source: Cause },
    #[error("integer exceeds the supported range")]
    IntegerTooLarge,
    #[error("sandboxing is unsupported on this platform")]
    PlatformUnsupported,
}

impl Error {
    pub fn usage(message: impl Into<String>) -> Self {
        Self::Usage {
            message: message.into(),
        }
    }

    pub fn sandbox_setup(source: impl Into<Cause>) -> Self {
        Self::SandboxSetupFailed {
            source: source.into(),
        }
    }

    pub fn supervise(source: impl Into<Cause>) -> Self {
        Self::SuperviseFailed {
            source: source.into(),
        }
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn supervise_errno(errno: nix::errno::Errno) -> Self {
        Self::supervise(io::Error::from_raw_os_error(errno as i32))
    }

    pub fn launch(tool: impl Into<PathBuf>, source: impl Into<Cause>) -> Self {
        Self::LaunchFailed {
            tool: tool.into(),
            source: source.into(),
        }
    }

    pub fn parse_failed(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::PolicyParseFailed {
            context: None,
            source: Box::new(source),
        }
    }

    #[must_use]
    pub fn policy_io(source: io::Error) -> Self {
        Self::PolicyIoFailed {
            context: None,
            source,
        }
    }

    #[must_use]
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        if let Self::PolicyParseFailed { context: field, .. }
        | Self::PolicyIoFailed { context: field, .. } = &mut self
        {
            *field = Some(context.into());
        }
        self
    }

    pub fn find_in(error: &anyhow::Error) -> Option<&Self> {
        error
            .chain()
            .find_map(<dyn StdError + 'static>::downcast_ref::<Self>)
    }
}

pub trait PathIo {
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
