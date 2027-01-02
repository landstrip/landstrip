// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::error::{Error, PolicyViolation, Result};
use crate::paths::PathExt;
use crate::resources::{CpuLimit, MemoryLimit, ResourceLimits, TaskLimit};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::io::{self, Read};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Component, Path, PathBuf};

const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_INLINE_STDIN_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, strum::EnumString)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum PolicyFormat {
    #[default]
    Json,
    Yaml,
}

impl PolicyFormat {
    fn parse(self, document: &str) -> Result<(Value, Limits)> {
        // Decode every platform before a JSON Value can discard duplicate
        // fields or turn non-finite YAML numbers into null.
        #[derive(Default, Deserialize)]
        struct Platform<L: Default> {
            #[serde(
                default,
                deserialize_with = "limits_map",
                bound(deserialize = "L: Deserialize<'de>")
            )]
            limits: L,
            #[serde(flatten)]
            access: Map<String, Value>,
        }

        #[derive(Default, Deserialize)]
        #[serde(default, expecting = "a policy object")]
        struct Document {
            linux: Platform<LinuxLimits>,
            apple: Platform<AppleLimits>,
            windows: Platform<WindowsLimits>,
            #[serde(flatten)]
            sections: Map<String, Value>,
        }

        let mut input: Document = match self {
            Self::Json => serde_json::from_str(document).map_err(Error::parse_failed)?,
            Self::Yaml => serde_norway::from_str(document).map_err(Error::parse_failed)?,
        };
        if let Some(key) = input.linux.access.keys().next() {
            return Err(Error::parse_failed(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown field linux.{key}"),
            )));
        }
        let linux = Limits::from(input.linux.limits).validate()?;
        let apple = Limits::from(input.apple.limits).validate()?;
        let windows = Limits::from(input.windows.limits).validate()?;
        let limits = if cfg!(target_os = "linux") {
            linux
        } else if cfg!(target_os = "macos") {
            apple
        } else if cfg!(windows) {
            windows
        } else {
            Limits::default()
        };
        input
            .sections
            .insert("apple".into(), Value::Object(input.apple.access));
        input
            .sections
            .insert("windows".into(), Value::Object(input.windows.access));
        let mut value = Value::Object(input.sections);
        for section in ["filesystem", "network"] {
            if value.get(section).is_some_and(|s| !s.is_object()) {
                return Err(Error::parse_failed(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{section} must be an object"),
                )));
            }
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
        if let Some(services) = value.pointer_mut("/apple/allowMachLookup")
            && services.is_null()
        {
            *services = Value::Array(Vec::new());
        }
        AccessSettings::deserialize(&value).map_err(Error::parse_failed)?;
        Ok((value, limits))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Source {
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
    /// Reads an inline policy document from standard input.
    ///
    /// # Errors
    ///
    /// Returns [`Error::PolicyIoFailed`] when the document cannot be read, or
    /// [`Error::PolicyParseFailed`] when it exceeds 64 KiB.
    pub fn stdin(format: PolicyFormat) -> Result<Self> {
        let document = read_stdin(MAX_INLINE_STDIN_BYTES)?;
        Ok(Self::Inline { document, format })
    }
}

/// Limits supervise the job even when no shield consumes its access rules.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Settings {
    pub access: AccessSettings,
    pub limits: Limits,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AccessSettings {
    pub filesystem: SandboxFilesystem,
    pub network: SandboxNetwork,
    pub apple: SandboxApple,
    pub windows: SandboxWindows,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids: Option<TaskLimit>,
}

impl Limits {
    #[must_use]
    pub fn resources(&self) -> Option<ResourceLimits> {
        let resources = ResourceLimits {
            memory: self.memory,
            cpu: self.cpu,
            pids: self.pids,
        };
        (!resources.is_empty()).then_some(resources)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.timeout_ms.is_none() && self.grace_ms.is_none() && self.resources().is_none()
    }

    fn merge(&mut self, other: Self) {
        fn minimum<T: Ord>(left: Option<T>, right: Option<T>) -> Option<T> {
            left.into_iter().chain(right).min()
        }

        self.timeout_ms = minimum(self.timeout_ms, other.timeout_ms);
        self.grace_ms = minimum(self.grace_ms, other.grace_ms);
        self.memory = minimum(self.memory, other.memory);
        self.cpu = minimum(self.cpu, other.cpu);
        self.pids = minimum(self.pids, other.pids);
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct LinuxLimits {
    #[serde(deserialize_with = "present")]
    timeout_ms: Option<NonZeroU64>,
    #[serde(deserialize_with = "present")]
    grace_ms: Option<u64>,
    #[serde(deserialize_with = "present")]
    memory: Option<MemoryLimit>,
    #[serde(deserialize_with = "present")]
    cpu: Option<CpuLimit>,
    #[serde(deserialize_with = "present")]
    pids: Option<TaskLimit>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct AppleLimits {
    #[serde(deserialize_with = "present")]
    timeout_ms: Option<NonZeroU64>,
    #[serde(deserialize_with = "present")]
    grace_ms: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct WindowsLimits {
    #[serde(deserialize_with = "present")]
    timeout_ms: Option<NonZeroU64>,
    #[serde(deserialize_with = "present")]
    memory: Option<MemoryLimit>,
    #[serde(deserialize_with = "present")]
    cpu: Option<CpuLimit>,
    #[serde(deserialize_with = "present")]
    pids: Option<NonZeroU32>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

fn limits_map<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> std::result::Result<T, D::Error> {
    struct LimitsVisitor<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for LimitsVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a limits object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> std::result::Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    input.deserialize_map(LimitsVisitor(std::marker::PhantomData))
}

impl From<LinuxLimits> for Limits {
    fn from(input: LinuxLimits) -> Self {
        Self {
            timeout_ms: input.timeout_ms,
            grace_ms: input.grace_ms,
            memory: input.memory,
            cpu: input.cpu,
            pids: input.pids,
        }
    }
}

impl From<AppleLimits> for Limits {
    fn from(input: AppleLimits) -> Self {
        Self {
            timeout_ms: input.timeout_ms,
            grace_ms: input.grace_ms,
            ..Self::default()
        }
    }
}

impl From<WindowsLimits> for Limits {
    fn from(input: WindowsLimits) -> Self {
        Self {
            timeout_ms: input.timeout_ms,
            memory: input.memory,
            cpu: input.cpu,
            pids: input.pids.map(TaskLimit::from),
            ..Self::default()
        }
    }
}

impl Limits {
    fn validate(self) -> Result<Self> {
        // Varlink integers are signed, including in Resolve replies.
        for (field, value) in [
            ("timeoutMs", self.timeout_ms.map(NonZeroU64::get)),
            ("graceMs", self.grace_ms),
            ("memory", self.memory.map(MemoryLimit::bytes)),
            ("pids", self.pids.map(TaskLimit::count)),
        ] {
            if value.is_some_and(|n| i64::try_from(n).is_err()) {
                return Err(Error::parse_failed(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("limits.{field} out of range"),
                )));
            }
        }
        Ok(self)
    }
}

impl<'de> Deserialize<'de> for Limits {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let fields: LinuxLimits = limits_map(input)?;
        Self::from(fields)
            .validate()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum PathSelector {
    Literal { literal: String },
    Glob { glob: String },
    Bare(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectorMode {
    Literal,
    Glob,
    Bare,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectorPath<'a> {
    Rooted(&'a str),
    Home(Option<&'a str>),
    Relative(&'a str),
}

impl PathSelector {
    /// Splits a selector into its mode and anchor.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyViolation::EmptyPath`] when the path is empty.
    pub fn parse(&self) -> Result<(SelectorMode, SelectorPath<'_>)> {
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
pub struct SandboxFilesystem {
    pub allow_write: Vec<PathSelector>,
    pub deny_write: Vec<PathSelector>,
    pub allow_read: Vec<PathSelector>,
    pub deny_read: Vec<PathSelector>,
    pub deny_read_always: Vec<PathSelector>,
    pub deny_write_always: Vec<PathSelector>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct SandboxNetwork {
    #[serde(deserialize_with = "domains", skip_serializing_if = "Option::is_none")]
    pub allowed_domains: Option<Vec<String>>,
    #[serde(deserialize_with = "domains", skip_serializing_if = "Option::is_none")]
    pub denied_domains: Option<Vec<String>>,
    pub allow_network: bool,
    pub allow_local_binding: bool,
    pub allow_all_unix_sockets: bool,
    pub allow_unix_sockets: Vec<PathSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supervisor_sockets: Option<Vec<PathSelector>>,
    pub http_proxy_port: Option<u16>,
    pub socks_proxy_port: Option<u16>,
}

fn domains<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    let mut names = Vec::<String>::deserialize(input)?;
    for name in &mut names {
        name.make_ascii_lowercase();
        if name == "*" {
            continue;
        }
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            *name = ip.to_canonical().to_string();
            continue;
        }
        let host = name.strip_prefix("*.").unwrap_or(name);
        if !SandboxNetwork::is_domain_name(host) {
            return Err(serde::de::Error::custom(format!(
                "invalid domain pattern {name:?}"
            )));
        }
    }
    Ok(Some(names))
}

impl SandboxNetwork {
    /// Accept ASCII DNS names, not IP literals or wildcard patterns.
    #[must_use]
    pub fn is_domain_name(host: &str) -> bool {
        // Resolvers also accept abbreviated, octal and hexadecimal IPv4 literals.
        let last = host.rsplit('.').next().unwrap_or_default();
        host.len() <= 253
            && !last.bytes().all(|b| b.is_ascii_digit())
            && !last
                .strip_prefix("0x")
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
            && host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }

    #[must_use]
    pub fn filters_domains(&self) -> bool {
        self.allowed_domains.is_some() || self.denied_domains.is_some()
    }

    pub(super) fn validate_domains(&self) -> Result<()> {
        if self.filters_domains()
            && (self.allow_network
                || self.allow_local_binding
                || self.http_proxy_port.is_some()
                || self.socks_proxy_port.is_some())
        {
            return Err(Error::parse_failed(io::Error::new(
                io::ErrorKind::InvalidData,
                "domain rules cannot be combined with unrestricted networking, local binding or external proxy ports",
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
#[allow(
    clippy::struct_field_names,
    reason = "field names match the JSON policy schema"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each Seatbelt permission can be granted independently"
)]
pub struct SandboxApple {
    pub allow_trustd: bool,
    pub allow_mach_lookup: Vec<String>,
    pub allow_apple_events: bool,
    pub allow_metal: bool,
    pub allow_pty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_tag: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AppContainerMode {
    #[default]
    Lpac,
    Standard,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct SandboxWindows {
    pub app_container_mode: AppContainerMode,
    pub allow_loopback: bool,
    /// Accept the grants added to the sandbox account's own rights.
    /// Without this setting the restricted-user shield refuses to run
    /// an allowlist policy it cannot enforce.
    pub allow_additive_grants: bool,
}

impl Settings {
    /// Loads and merges policy files; `-` reads standard input.
    ///
    /// # Errors
    ///
    /// Returns an error when a source cannot be read or is not a policy.
    pub fn load(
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

    /// Loads and merges policy files and inline documents.
    ///
    /// # Errors
    ///
    /// Returns an error when a source cannot be read or is not a policy.
    pub fn load_sources(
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
    limits: Limits,
}

impl Loader {
    fn new() -> Self {
        Self {
            remaining: MAX_POLICY_BYTES,
            merged: Value::Object(Map::new()),
            limits: Limits::default(),
        }
    }

    fn merge(&mut self, document: &str, format: PolicyFormat) -> Result<()> {
        self.remaining = self.remaining.checked_sub(document.len()).ok_or_else(|| {
            Error::parse_failed(io::Error::new(
                io::ErrorKind::InvalidData,
                "combined policy input exceeds 1 MiB",
            ))
        })?;
        let (sections, limits) = format.parse(document)?;
        self.limits.merge(limits);
        merge_json(&mut self.merged, sections);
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
        let document = path
            .open_regular("policy")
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
        let access: AccessSettings = serde_json::from_value(self.merged)
            .map_err(|source| Error::parse_failed(source).with_context("policy"))?;
        access.network.validate_domains()?;
        Ok(Settings {
            access,
            limits: self.limits,
        })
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
pub const EXECUTABLE_POLICY_XATTR: &str = "user.landstrip.policy";

/// The alternate data stream carrying the same policy on Windows.
#[cfg(target_os = "windows")]
const EXECUTABLE_POLICY_STREAM: &str = "landstrip.policy";

#[cfg(target_os = "windows")]
fn read_policy_bytes(exe: &Path, remaining: usize) -> Result<Option<Vec<u8>>> {
    let mut stream = exe.as_os_str().to_os_string();
    stream.push(":");
    stream.push(EXECUTABLE_POLICY_STREAM);
    match Path::new(&stream).open_regular("policy") {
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
