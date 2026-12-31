// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Typed requests that steps send to the sandboxed `__worker`, and the
//! typed reply it writes back on stdout.

mod fs;
#[cfg(windows)]
mod memory;
#[cfg(unix)]
mod net;
#[cfg(target_os = "linux")]
mod proc;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(unix)]
pub use self::fs::ChmodVia;
pub use self::fs::FsProbe;
#[cfg(target_os = "linux")]
pub use self::fs::XattrOp;
#[cfg(unix)]
pub use self::net::NetProbe;
#[cfg(target_os = "linux")]
pub use self::proc::{DaemonMode, ExitProbe, ProcProbe};
#[cfg(target_os = "linux")]
pub use self::sys::{SysCheck, SysProbe};

use super::WorkerArgs;
use super::context::RunResult;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::str::FromStr;

macro_rules! probe {
    ($($(#[cfg($guard:meta)])? $variant:ident => $ty:ty),+ $(,)?) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub enum Probe {
            Noop,
            $($(#[cfg($guard)])? $variant($ty),)+
        }

        impl Probe {
            /// Runs the probe and returns the worker's exit status. Only exit
            /// probes choose their status; everything else is in the reply.
            pub fn run(&self) -> i32 {
                match self {
                    Self::Noop => Completion::finish(Ok(())),
                    $($(#[cfg($guard)])? Self::$variant(probe) => Completion::finish(probe.run()),)+
                }
            }
        }

        $(
            $(#[cfg($guard)])?
            impl From<$ty> for Probe {
                fn from(probe: $ty) -> Self {
                    Self::$variant(probe)
                }
            }
        )+
    };
}

probe! {
    Fs => FsProbe,
    #[cfg(unix)]
    Net => NetProbe,
    #[cfg(target_os = "linux")]
    Proc => ProcProbe,
    #[cfg(target_os = "linux")]
    Exit => ExitProbe,
    #[cfg(target_os = "linux")]
    Sys => SysProbe,
    #[cfg(windows)]
    CommitMemory => memory::MemoryProbe,
}

impl Probe {
    pub fn argv(&self) -> serde_json::Result<Vec<String>> {
        let encoded = serde_json::to_string(self)?;
        Ok(vec![WorkerArgs::SUBCOMMAND.to_owned(), encoded])
    }
}

impl FromStr for Probe {
    type Err = serde_json::Error;

    fn from_str(encoded: &str) -> Result<Self, Self::Err> {
        serde_json::from_str(encoded)
    }
}

enum Completion {
    Reply(Vec<u8>),
    Exit(i32),
}

impl Completion {
    fn finish(result: ProbeResult<impl Into<Self>>) -> i32 {
        let output = match result.map(Into::into) {
            Ok(Self::Reply(output)) => Ok(output),
            Ok(Self::Exit(code)) => return code,
            Err(error) => Err(error),
        };
        ProbeReply::from(output).send()
    }
}

impl From<()> for Completion {
    fn from((): ()) -> Self {
        Self::Reply(Vec::new())
    }
}

impl From<Vec<u8>> for Completion {
    fn from(output: Vec<u8>) -> Self {
        Self::Reply(output)
    }
}

impl From<i32> for Completion {
    fn from(code: i32) -> Self {
        Self::Exit(code)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    Allowed,
    Denied,
}

impl From<bool> for ProbeOutcome {
    fn from(allowed: bool) -> Self {
        if allowed { Self::Allowed } else { Self::Denied }
    }
}

impl TryFrom<&RunResult> for ProbeOutcome {
    type Error = anyhow::Error;

    fn try_from(result: &RunResult) -> Result<Self, Self::Error> {
        ProbeReply::try_from(result)?.outcome()
    }
}

/// The worker's only output on stdout.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeReply {
    Allowed { output: Vec<u8> },
    Denied { errno: Option<i32> },
    Broken { reason: String },
}

impl ProbeReply {
    pub fn outcome(&self) -> anyhow::Result<ProbeOutcome> {
        match self {
            Self::Allowed { .. } => Ok(ProbeOutcome::Allowed),
            Self::Denied { .. } => Ok(ProbeOutcome::Denied),
            Self::Broken { reason } => anyhow::bail!("probe broken: {reason}"),
        }
    }

    /// What an allowed probe produced; empty for any other reply.
    pub fn into_output(self) -> Vec<u8> {
        match self {
            Self::Allowed { output } => output,
            Self::Denied { .. } | Self::Broken { .. } => Vec::new(),
        }
    }

    fn send(&self) -> i32 {
        match serde_json::to_writer(io::stdout().lock(), self) {
            Ok(()) => 0,
            Err(error) => {
                let _ = writeln!(io::stderr(), "cannot send probe reply: {error}");
                1
            }
        }
    }
}

impl From<ProbeResult<Vec<u8>>> for ProbeReply {
    fn from(result: ProbeResult<Vec<u8>>) -> Self {
        match result {
            Ok(output) => Self::Allowed { output },
            Err(ProbeError::Denied(error)) => Self::Denied {
                errno: error.raw_os_error(),
            },
            Err(ProbeError::Broken(error)) => Self::Broken {
                reason: error.to_string(),
            },
        }
    }
}

impl TryFrom<&[u8]> for ProbeReply {
    type Error = anyhow::Error;

    fn try_from(stdout: &[u8]) -> Result<Self, Self::Error> {
        use anyhow::Context;
        serde_json::from_slice(stdout).with_context(|| {
            format!(
                "invalid worker reply: stdout={}",
                String::from_utf8_lossy(stdout)
            )
        })
    }
}

impl TryFrom<&RunResult> for ProbeReply {
    type Error = anyhow::Error;

    /// A missing reply means the worker never finished, e.g. it panicked
    /// or was killed, so the exit status and stderr are reported instead.
    fn try_from(result: &RunResult) -> Result<Self, Self::Error> {
        use anyhow::Context;
        Self::try_from(result.stdout.as_slice())
            .with_context(|| format!("worker {} stderr={}", result.status, result.stderr))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    #[error(transparent)]
    Denied(io::Error),
    #[error(transparent)]
    Broken(#[from] io::Error),
}

impl ProbeError {
    #[cfg(unix)]
    fn broken(reason: &str) -> Self {
        Self::Broken(io::Error::other(reason.to_owned()))
    }

    #[cfg(unix)]
    fn denied_on(errnos: &'static [i32]) -> impl FnOnce(io::Error) -> Self {
        move |error| {
            if error
                .raw_os_error()
                .is_some_and(|errno| errnos.contains(&errno))
            {
                Self::Denied(error)
            } else {
                Self::Broken(error)
            }
        }
    }
}

type ProbeResult<T = ()> = Result<T, ProbeError>;

#[cfg(unix)]
trait OsResult: Sized {
    fn os_result(self) -> io::Result<Self>;
}

#[cfg(unix)]
macro_rules! impl_os_result {
    ($($ty:ty),*) => {$(
        impl OsResult for $ty {
            fn os_result(self) -> io::Result<Self> {
                if self < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(self)
                }
            }
        }
    )*};
}

#[cfg(unix)]
impl_os_result!(i32, i64, isize);

#[cfg(unix)]
trait CPath {
    fn c_path(&self) -> io::Result<std::ffi::CString>;
}

#[cfg(unix)]
impl CPath for std::path::Path {
    fn c_path(&self) -> io::Result<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        Ok(std::ffi::CString::new(self.as_os_str().as_bytes())?)
    }
}
