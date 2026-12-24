// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::resources::ResourceLimits;
use crate::error::{Error, PolicyViolation, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_INLINE_STDIN_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, strum::EnumString)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub(crate) enum PolicyFormat {
    #[default]
    Json,
    Yaml,
}

impl PolicyFormat {
    pub(crate) fn parse_document(self, document: &str) -> Result<Value> {
        let mut value: Value = match self {
            Self::Json => serde_json::from_str(document).map_err(Error::parse_failed)?,
            Self::Yaml => serde_norway::from_str(document).map_err(Error::parse_failed)?,
        };
        if !value.is_object()
            || value
                .get("filesystem")
                .is_some_and(|filesystem| !filesystem.is_object())
        {
            return Err(Error::parse_failed(io::Error::new(
                io::ErrorKind::InvalidData,
                "policy root and filesystem must be objects",
            )));
        }
        for pointer in [
            "/filesystem/allowWrite",
            "/filesystem/denyWrite",
            "/filesystem/allowRead",
            "/filesystem/denyRead",
            "/filesystem/denyReadAlways",
            "/filesystem/denyWriteAlways",
            "/network/allowUnixSockets",
        ] {
            if let Some(paths) = value.pointer_mut(pointer) {
                match paths {
                    Value::Null => *paths = Value::Array(Vec::new()),
                    Value::String(lines) => {
                        *paths = Value::Array(
                            lines
                                .lines()
                                .map(str::trim)
                                .filter(|line| !line.is_empty())
                                .map(Value::from)
                                .collect(),
                        );
                    }
                    _ => {}
                }
            }
        }
        if let Some(services) = value.pointer_mut("/macos/allowMachLookup")
            && services.is_null()
        {
            *services = Value::Array(Vec::new());
        }
        Settings::deserialize(&value).map_err(Error::parse_failed)?;
        Ok(value)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Source {
    File {
        path: PathBuf,
        format: PolicyFormat,
    },
    Inline {
        document: String,
        format: PolicyFormat,
    },
}

impl Source {
    pub(crate) fn stdin(format: PolicyFormat) -> Result<Self> {
        let document = read_stdin(MAX_INLINE_STDIN_BYTES)?;
        Ok(Self::Inline { document, format })
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) filesystem: SandboxFilesystem,
    pub(crate) network: SandboxNetwork,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resources: Option<ResourceLimits>,
    pub(crate) macos: SandboxDarwin,
    pub(crate) windows: SandboxWindows,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum PathSelector {
    Literal { literal: String },
    Glob { glob: String },
    Bare(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SelectorMode {
    Literal,
    Glob,
    Bare,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SelectorPath<'a> {
    Rooted(&'a str),
    Home(Option<&'a str>),
    Relative(&'a str),
}

impl PathSelector {
    pub(crate) fn parse(&self) -> Result<(SelectorMode, SelectorPath<'_>)> {
        let (mode, raw) = match self {
            Self::Literal { literal } => (SelectorMode::Literal, literal.as_str()),
            Self::Glob { glob } => (SelectorMode::Glob, glob.as_str()),
            Self::Bare(raw) => (SelectorMode::Bare, raw.as_str()),
        };
        if raw.is_empty() {
            return Err(PolicyViolation::EmptyPath.into());
        }
        let path = if has_root_or_prefix(Path::new(raw)) {
            SelectorPath::Rooted(raw)
        } else if raw == "~" {
            SelectorPath::Home(None)
        } else if let Some(rest) = raw.strip_prefix("~/") {
            SelectorPath::Home((!rest.is_empty()).then_some(rest))
        } else {
            SelectorPath::Relative(raw)
        };
        Ok((mode, path))
    }
}

fn has_root_or_prefix(path: &Path) -> bool {
    path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_)))
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct SandboxFilesystem {
    pub(crate) allow_write: Vec<PathSelector>,
    pub(crate) deny_write: Vec<PathSelector>,
    pub(crate) allow_read: Vec<PathSelector>,
    pub(crate) deny_read: Vec<PathSelector>,
    pub(crate) deny_read_always: Vec<PathSelector>,
    pub(crate) deny_write_always: Vec<PathSelector>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct SandboxNetwork {
    pub(crate) allow_network: bool,
    pub(crate) allow_local_binding: bool,
    pub(crate) allow_all_unix_sockets: bool,
    pub(crate) allow_unix_sockets: Vec<PathSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) supervisor_sockets: Option<Vec<PathSelector>>,
    pub(crate) http_proxy_port: Option<u16>,
    pub(crate) socks_proxy_port: Option<u16>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
#[allow(
    clippy::struct_field_names,
    reason = "field names match the JSON policy schema"
)]
pub(crate) struct SandboxDarwin {
    pub(crate) allow_trustd: bool,
    pub(crate) allow_mach_lookup: Vec<String>,
    pub(crate) allow_apple_events: bool,
    pub(crate) allow_pty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) log_tag: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum AppContainerMode {
    #[default]
    Lpac,
    Standard,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct SandboxWindows {
    pub(crate) app_container_mode: AppContainerMode,
    pub(crate) allow_loopback: bool,
    /// Accept the grants added to the sandbox account's own rights.
    /// Without this setting the restricted-user shield refuses to run
    /// an allowlist policy it cannot enforce.
    pub(crate) allow_additive_grants: bool,
}

impl Settings {
    pub(crate) fn resource_limits(&self) -> Option<ResourceLimits> {
        self.resources.filter(|limits| !limits.is_empty())
    }

    pub(crate) fn load(
        policy_paths: &[PathBuf],
        format: PolicyFormat,
        tool: Option<&OsStr>,
        cwd: &Path,
    ) -> Result<Self> {
        let mut loader = Loader::new();
        for path in policy_paths {
            if path.as_os_str() == "-" {
                let document = read_stdin(loader.remaining)?;
                loader
                    .merge(&document, format)
                    .map_err(|error| error.with_context("policy stdin"))?;
            } else {
                loader.file(path, format)?;
            }
        }
        loader.finish(format, tool, cwd)
    }

    pub(crate) fn load_sources(
        sources: &[Source],
        tool_format: PolicyFormat,
        tool: Option<&OsStr>,
        cwd: &Path,
    ) -> Result<Self> {
        let mut loader = Loader::new();
        for source in sources {
            match source {
                Source::File { path, format } => loader.file(path, *format)?,
                Source::Inline { document, format } => loader
                    .merge(document, *format)
                    .map_err(|error| error.with_context("inline policy"))?,
            }
        }
        loader.finish(tool_format, tool, cwd)
    }
}

struct Loader {
    remaining: usize,
    merged: Value,
}

impl Loader {
    fn new() -> Self {
        Self {
            remaining: MAX_POLICY_BYTES,
            merged: Value::Object(Map::new()),
        }
    }

    fn merge(&mut self, document: &str, format: PolicyFormat) -> Result<()> {
        self.remaining = self.remaining.checked_sub(document.len()).ok_or_else(|| {
            Error::parse_failed(io::Error::new(
                io::ErrorKind::InvalidData,
                "combined policy input exceeds 1 MiB",
            ))
        })?;
        merge_json(&mut self.merged, format.parse_document(document)?);
        Ok(())
    }

    fn file(&mut self, path: &Path, format: PolicyFormat) -> Result<()> {
        if path.as_os_str() == "-" {
            return Err(Error::Usage {
                message: "policy file path must not be '-'".to_owned(),
            });
        }
        tracing::debug!(path = %path.display(), "load configuration");
        let context = || format!("policy file {}", path.display());
        let document = open_policy_file(path)
            .and_then(|file| io::read_to_string(file.take(self.remaining as u64 + 1)))
            .map_err(|source| Error::policy_io(source).with_context(context()))?;
        self.merge(&document, format)
            .map_err(|error| error.with_context(context()))
    }

    fn executable(&mut self, exe: &Path, format: PolicyFormat) -> Result<()> {
        if let Some(bytes) = read_policy_bytes(exe, self.remaining)? {
            let document = str::from_utf8(&bytes).map_err(Error::parse_failed)?;
            self.merge(document, format)?;
        }
        Ok(())
    }

    fn finish(
        mut self,
        format: PolicyFormat,
        tool: Option<&OsStr>,
        cwd: &Path,
    ) -> Result<Settings> {
        if let Some(tool) = tool
            && let Some(exe) = resolve_executable(tool, cwd)?
        {
            self.executable(&exe, format).map_err(|error| {
                error.with_context(format!("executable policy {}", exe.display()))
            })?;
        }
        serde_json::from_value(self.merged)
            .map_err(|source| Error::parse_failed(source).with_context("policy"))
    }
}

fn read_stdin(limit: usize) -> Result<String> {
    let document = io::read_to_string(io::stdin().lock().take(limit as u64 + 1))
        .map_err(|source| Error::policy_io(source).with_context("policy stdin"))?;
    if document.len() > limit {
        return Err(Error::parse_failed(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("policy stdin exceeds {limit} bytes"),
        ))
        .with_context("policy stdin"));
    }
    Ok(document)
}

fn open_policy_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let not_regular = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular policy file",
        )
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(not_regular());
        }
    }
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

fn resolve_executable(tool: &OsStr, cwd: &Path) -> Result<Option<PathBuf>> {
    let cwd = if cfg!(unix) {
        cwd.to_path_buf()
    } else {
        std::env::current_dir().map_err(Error::policy_io)?
    };
    let candidate = match which::which_in(tool, std::env::var_os("PATH"), cwd) {
        Ok(candidate) => candidate,
        Err(which::Error::CannotFindBinaryPath) => return Ok(None),
        Err(source) => return Err(Error::policy_io(io::Error::other(source))),
    };
    #[cfg(unix)]
    return Ok(Some(candidate));
    #[cfg(not(unix))]
    candidate.canonicalize().map(Some).map_err(Error::policy_io)
}

/// The extended attribute carrying a supplementary policy, in the
/// unprivileged `user` namespace: unlike `trusted.*` or `security.*`, it
/// needs no capability to read, matching the portable file-based policy it
/// supplements. A sysadmin who wants it root-only protects the executable
/// itself, the same way they would protect a `sandbox.json`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const EXECUTABLE_POLICY_XATTR: &str = "user.landstrip.policy";

/// The alternate data stream carrying the same policy on Windows.
#[cfg(target_os = "windows")]
const EXECUTABLE_POLICY_STREAM: &str = "landstrip.policy";

#[cfg(target_os = "windows")]
fn read_policy_bytes(exe: &Path, remaining: usize) -> Result<Option<Vec<u8>>> {
    let mut stream = exe.as_os_str().to_os_string();
    stream.push(":");
    stream.push(EXECUTABLE_POLICY_STREAM);
    match open_policy_file(Path::new(&stream)) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(remaining as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(Error::policy_io)?;
            Ok(Some(bytes))
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::policy_io(source)),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_policy_bytes(_exe: &Path, _remaining: usize) -> Result<Option<Vec<u8>>> {
    Ok(None)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_policy_bytes(path: &Path, _remaining: usize) -> Result<Option<Vec<u8>>> {
    // Follow the executable's target, not the symlink's own attributes.
    // Only a missing attribute or file is optional; other failures must not
    // silently skip a policy that might have tightened access.
    match xattr::get_deref(path, EXECUTABLE_POLICY_XATTR) {
        Ok(bytes) => Ok(bytes),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::policy_io(source)),
    }
}

fn merge_array(base: &mut Vec<Value>, mut overlay: Vec<Value>) {
    if overlay.is_empty() {
        return;
    }
    // Decide which entries to keep while borrowing them, then move them in order.
    let mut seen = HashSet::with_capacity(base.len() + overlay.len());
    seen.extend(base.iter());
    let keep: Vec<_> = overlay.iter().map(|value| seen.insert(value)).collect();
    drop(seen);
    let mut keep = keep.into_iter();
    overlay.retain(|_| keep.next() == Some(true));
    if base.is_empty() {
        *base = overlay;
    } else {
        base.extend(overlay);
    }
}

fn merge_json(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (base, Value::Object(overlay)) => {
            if !base.is_object() {
                *base = Value::Object(Map::new());
            }
            if let Value::Object(base) = base {
                for (key, value) in overlay {
                    merge_json(base.entry(key).or_insert(Value::Null), value);
                }
            }
        }
        (base, Value::Array(overlay)) => {
            if !base.is_array() {
                *base = Value::Array(Vec::new());
            }
            if let Value::Array(base) = base {
                merge_array(base, overlay);
            }
        }
        (base, overlay) => {
            *base = overlay;
        }
    }
}
