// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::resources::ResourceLimits;
use crate::error::{Error, PolicyViolation, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, strum::EnumString)]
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
                let resolved = deserialize_paths(paths.take()).map_err(Error::parse_failed)?;
                *paths = serde_json::to_value(resolved).map_err(Error::parse_failed)?;
            }
        }
        if let Some(services) = value.pointer_mut("/macos/allowMachLookup") {
            let resolved = deserialize_strings(services.take()).map_err(Error::parse_failed)?;
            *services = serde_json::to_value(resolved).map_err(Error::parse_failed)?;
        }
        Settings::deserialize(&value).map_err(Error::parse_failed)?;
        Ok(value)
    }

    fn read_executable_policy(self, tool: &OsStr, cwd: &Path) -> Result<Option<Value>> {
        let Some(exe) = resolve_executable(tool, cwd)? else {
            return Ok(None);
        };
        let context = || format!("executable policy {}", exe.display());

        let Some(bytes) = read_policy_bytes(&exe).map_err(|error| error.with_context(context()))?
        else {
            return Ok(None);
        };

        let document = String::from_utf8(bytes)
            .map_err(|source| Error::parse_failed(source).with_context(context()))?;
        let value = self
            .parse_document(&document)
            .map_err(|error| error.with_context(context()))?;
        Ok(Some(value))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub(crate) filesystem: SandboxFilesystem,
    pub(crate) network: SandboxNetwork,
    pub(crate) linux: SandboxLinux,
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

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct SandboxLinux {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resources: Option<ResourceLimits>,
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
    /// Accept the additive grants the restricted-user backend applies on top of
    /// the sandbox account's own rights. Without this the backend refuses to run
    /// an allowlist policy it cannot enforce.
    pub(crate) allow_additive_grants: bool,
}

impl Settings {
    pub(crate) fn load(
        policy_paths: &[PathBuf],
        format: PolicyFormat,
        tool: Option<&OsStr>,
        cwd: &Path,
    ) -> Result<Self> {
        let mut merged = Value::Object(Map::new());

        for path in policy_paths {
            let is_stdin = path.as_path() == Path::new("-");
            let source_name = || {
                if is_stdin {
                    "policy stdin".to_owned()
                } else {
                    format!("policy file {}", path.display())
                }
            };
            let document = if is_stdin {
                let mut document = String::new();
                io::stdin()
                    .read_to_string(&mut document)
                    .map_err(|source| Error::policy_io(source).with_context(source_name()))?;
                document
            } else {
                log::debug!("config: {}", path.display());
                fs::read_to_string(path)
                    .map_err(|source| Error::policy_io(source).with_context(source_name()))?
            };
            let value = format
                .parse_document(&document)
                .map_err(|error| error.with_context(source_name()))?;
            merge_json(&mut merged, value);
        }

        if let Some(tool) = tool
            && let Some(value) = format.read_executable_policy(tool, cwd)?
        {
            merge_json(&mut merged, value);
        }

        serde_json::from_value(merged)
            .map_err(|source| Error::parse_failed(source).with_context("policy"))
    }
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
fn read_policy_bytes(exe: &Path) -> Result<Option<Vec<u8>>> {
    let mut stream = exe.as_os_str().to_os_string();
    stream.push(":");
    stream.push(EXECUTABLE_POLICY_STREAM);
    match fs::read(PathBuf::from(stream)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::policy_io(source)),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn read_policy_bytes(_exe: &Path) -> Result<Option<Vec<u8>>> {
    Ok(None)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_policy_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    // Follow the executable's target, not the symlink's own attributes.
    // Only a missing attribute or file is optional; other failures must not
    // silently skip a policy that might have tightened access.
    match xattr::get_deref(path, EXECUTABLE_POLICY_XATTR) {
        Ok(bytes) => Ok(bytes),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::policy_io(source)),
    }
}

fn deserialize_paths<'de, D>(deserializer: D) -> std::result::Result<Vec<PathSelector>, D::Error>
where
    D: Deserializer<'de>,
{
    let input = Option::<PathInput>::deserialize(deserializer)?;
    Ok(input.map_or_else(Vec::new, Vec::from))
}

fn deserialize_strings<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PathInput {
    List(Vec<PathSelector>),
    Lines(String),
}

impl From<PathInput> for Vec<PathSelector> {
    fn from(input: PathInput) -> Self {
        match input {
            PathInput::List(paths) => paths,
            PathInput::Lines(lines) => lines
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(|line| PathSelector::Bare(line.to_owned()))
                .collect(),
        }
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
                *base = Value::Array(Vec::with_capacity(overlay.len()));
            }
            if let Value::Array(base) = base {
                for value in overlay {
                    if !base.contains(&value) {
                        base.push(value);
                    }
                }
            }
        }
        (base, overlay) => {
            *base = overlay;
        }
    }
}
