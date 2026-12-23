// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! macOS Seatbelt (SBPL) sandbox platform.

mod native;

use super::{NativeSandbox, Sandbox, Shield, posix::fd::close_inherited_fds};
use crate::error::{Error, PolicyViolation};
use crate::paths::{GlobPattern, OverridesDeny, PathExt};
use crate::policy::resources::ResourceLimits;
use crate::policy::settings::SandboxDarwin;
use crate::policy::{
    AccessPolicy, Carveouts, DenialScope, NetworkAccess, ReadAccess, UnixSocketAccess,
};
use crate::protocol::outcome::DoctorReport;
use crate::protocol::socket::Socket;
use anyhow::Result;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt::{self, Write};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;

const SBPL_PROFILE_FLAGS: u64 = 0;
const SANDBOX_FILTER_NONE: libc::c_int = 0;

impl ResourceLimits {
    fn apply_to_child(self) {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};

        if let Some(memory) = self.memory {
            let resource = Resource::RLIMIT_DATA;
            if let Err(error) = getrlimit(resource).and_then(|(soft, hard)| {
                let cap = memory.bytes().min(hard);
                setrlimit(resource, soft.min(cap), cap)
            }) {
                tracing::warn!(%error, "cannot set process data limit");
            }
        }
        if self.cpu.is_some() || self.pids.is_some() {
            tracing::warn!("macOS has no per-run CPU rate or process count limit");
        }
    }
}

impl Sandbox for NativeSandbox {
    fn validate(&self, policy: &AccessPolicy) -> crate::error::Result<()> {
        match self.shield {
            Shield::Seatbelt => SeatbeltProfile::validate_policy(policy),
        }
    }

    fn probe(&self) -> Result<()> {
        let operation = c"file-read-data";
        let result =
            unsafe { ffi::sandbox_check(libc::getpid(), operation.as_ptr(), SANDBOX_FILTER_NONE) };
        if result < 0 {
            return Err(Error::sandbox_setup(io::Error::last_os_error()).into());
        }
        Ok(())
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Ok(DoctorReport::new(Some(self.shield), self.probe()))
    }

    fn execute(
        &self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        monitor_socket: Option<&mut Socket>,
        inherited_fds: &[std::os::fd::RawFd],
    ) -> Result<i32> {
        if let Some(limits) = policy.resources {
            limits.apply_to_child();
        }
        SeatbeltProfile::try_from(policy)?.apply()?;
        close_inherited_fds(
            monitor_socket.map(|fd| fd.as_raw_fd()).as_slice(),
            inherited_fds,
        )
        .map_err(Error::sandbox_setup)?;
        let mut command = Command::new(tool);
        command.args(args).current_dir(cwd);
        let error = command.exec();
        Err(Error::launch(tool, error).into())
    }
}

struct SeatbeltProfile(CString);

impl TryFrom<&AccessPolicy> for SeatbeltProfile {
    type Error = Error;

    fn try_from(policy: &AccessPolicy) -> std::result::Result<Self, Self::Error> {
        let rendered = ProfileBuilder::render(policy).map_err(Error::sandbox_setup)?;
        tracing::debug!(profile = %rendered, "seatbelt profile");
        CString::new(rendered).map(Self).map_err(|source| {
            Error::sandbox_setup(format!(
                "profile: interior nul at offset {}",
                source.nul_position()
            ))
        })
    }
}

impl SeatbeltProfile {
    fn validate_policy(policy: &AccessPolicy) -> crate::error::Result<()> {
        if let UnixSocketAccess::AllowPaths(paths) = policy.network_access.unix_socket_access() {
            for path in paths {
                match fs::symlink_metadata(path) {
                    Ok(metadata) if metadata.file_type().is_socket() => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        tracing::debug!(path = %path.display(), "skipping absent allowUnixSockets path");
                    }
                    _ => return Err(PolicyViolation::UnixSocketPath.into()),
                }
            }
        }

        Ok(())
    }

    fn apply(&self) -> Result<()> {
        let mut errorbuf = ptr::null_mut();

        // SAFETY: profile is a live NULL-terminated C string and errorbuf points to writable
        // storage through a raw out pointer.
        let rc =
            unsafe { ffi::sandbox_init(self.0.as_ptr(), SBPL_PROFILE_FLAGS, &raw mut errorbuf) };
        if rc == 0 {
            return Ok(());
        }

        let message = if errorbuf.is_null() {
            "sandbox_init failed without an error message".to_owned()
        } else {
            // SAFETY: sandbox_init returned an owned C string on failure.
            // Copy it before releasing it with the matching sandbox allocator.
            let message = unsafe { CStr::from_ptr(errorbuf) }
                .to_string_lossy()
                .into_owned();
            unsafe { ffi::sandbox_free_error(errorbuf) };
            message
        };
        Err(Error::sandbox_setup(message).into())
    }
}

struct ProfileBuilder {
    sb: String,
    message: String,
}

// The setuid system ps binary needs to execute outside the sandbox.
const PROCESS_RULES: &str = concat!(
    "(allow process-exec)\n",
    "(allow process-exec (path \"/bin/ps\") (with no-sandbox))\n",
    "(allow process-fork)\n",
    "(allow process-info* (target same-sandbox))\n",
    "(allow signal (target same-sandbox))\n",
    "(allow sysctl-read)\n",
);

const APPLE_EVENT_SERVICES: &[&str] = &[
    "com.apple.coreservices.appleevents",
    "com.apple.CoreServices.coreservicesd",
    "com.apple.coreservices.quarantine-resolver",
];

const MACH_SERVICES: &[&str] = &[
    "com.apple.audio.systemsoundserver",
    "com.apple.bsd.dirhelper",
    "com.apple.coreservices.launchservicesd",
    "com.apple.distributed_notifications@Uv3",
    "com.apple.FontObjectsServer",
    "com.apple.fonts",
    "com.apple.logd",
    "com.apple.lsd.mapdb",
    "com.apple.PowerManagement.control",
    "com.apple.securityd.xpc",
    "com.apple.container.*",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
];

const SYSTEM_SOCKET_RULES: &str = concat!(
    "(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))\n",
    "(allow system-socket (socket-domain AF_ROUTE))\n",
);

#[derive(Clone, Copy)]
enum PathFilter<'a> {
    Literal(&'a Path),
    Subpath(&'a Path),
    Regex(&'a GlobPattern),
}

impl fmt::Display for PathFilter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Literal(path) => write!(
                f,
                "(literal \"{}\")",
                escape_sbpl_literal(path.to_string_lossy())
            ),
            Self::Subpath(path) => write!(
                f,
                "(subpath \"{}\")",
                escape_sbpl_literal(path.to_string_lossy())
            ),
            Self::Regex(pattern) => write!(
                f,
                "(regex #\"{}\")",
                escape_sbpl_regex_literal(pattern.sbpl_regex())
            ),
        }
    }
}

fn path_filters<'a>(
    roots: &'a [PathBuf],
    patterns: &'a [GlobPattern],
) -> impl Iterator<Item = PathFilter<'a>> {
    roots
        .iter()
        .map(|root| PathFilter::Subpath(root))
        .chain(patterns.iter().map(PathFilter::Regex))
}

impl ProfileBuilder {
    fn render(policy: &AccessPolicy) -> std::result::Result<String, fmt::Error> {
        let message = policy
            .macos
            .seatbelt
            .log_tag
            .as_deref()
            .map_or_else(String::new, |tag| {
                format!(
                    " (with message \"{}\")",
                    escape_sbpl_literal(Cow::Borrowed(tag))
                )
            });
        let mut builder = Self {
            sb: String::new(),
            message,
        };
        writeln!(builder.sb, "(version 1)")?;
        writeln!(builder.sb, "(deny default{})", builder.message)?;

        builder.sb.push_str(PROCESS_RULES);
        builder.mach_rules(&policy.macos.seatbelt)?;
        builder.write_rules(policy)?;
        builder.read_rules(policy)?;
        builder.network_rules(&policy.network_access)?;
        Ok(builder.sb)
    }

    fn mach_service(&mut self, service: &str) -> fmt::Result {
        let (kind, name) = match service.strip_suffix('*') {
            Some(prefix) => ("global-name-prefix", prefix),
            None => ("global-name", service),
        };
        let escaped = escape_sbpl_literal(Cow::Borrowed(name));
        writeln!(self.sb, "  ({kind} \"{escaped}\")")
    }

    fn mach_rules(&mut self, macos: &SandboxDarwin) -> fmt::Result {
        self.sb.push_str("(allow mach-lookup\n");
        self.mach_service("com.apple.SecurityServer")?;
        if macos.allow_trustd {
            self.mach_service("com.apple.trustd.agent")?;
        }
        if macos.allow_apple_events {
            for service in APPLE_EVENT_SERVICES {
                self.mach_service(service)?;
            }
        }
        for service in &macos.allow_mach_lookup {
            self.mach_service(service)?;
        }
        for service in MACH_SERVICES {
            self.mach_service(service)?;
        }
        self.sb.push_str(")\n");
        if macos.allow_apple_events {
            self.sb
                .push_str("(allow appleevent-send)\n(allow lsopen)\n");
        }
        self.sb.push_str(SYSTEM_SOCKET_RULES);
        Ok(())
    }

    fn deny(&mut self, action: &str, filter: PathFilter<'_>) -> fmt::Result {
        writeln!(self.sb, "(deny {action} {filter}{})", self.message)
    }

    fn soft_denial_rule<D>(
        &mut self,
        action: &str,
        deny: &D,
        filter: PathFilter<'_>,
        carveouts: &Carveouts,
    ) -> fmt::Result
    where
        PathBuf: OverridesDeny<D>,
        GlobPattern: OverridesDeny<D>,
    {
        let roots = carveouts
            .roots
            .iter()
            .filter(|root| root.overrides_deny(deny))
            .map(|root| PathFilter::Subpath(root));
        let patterns = carveouts
            .patterns
            .iter()
            .filter(|pattern| pattern.overrides_deny(deny))
            .map(PathFilter::Regex);
        let mut exceptions = roots.chain(patterns).peekable();
        if exceptions.peek().is_none() {
            return self.deny(action, filter);
        }

        write!(self.sb, "(deny {action} (require-all {filter}")?;
        for exception in exceptions {
            write!(self.sb, " (require-not {exception})")?;
        }
        writeln!(self.sb, "){})", self.message)
    }

    fn soft_denial_rules(&mut self, action: &str, scope: &DenialScope) -> fmt::Result {
        for root in &scope.roots {
            self.soft_denial_rule(action, root, PathFilter::Subpath(root), &scope.carveouts)?;
        }
        for pattern in &scope.patterns {
            self.soft_denial_rule(
                action,
                pattern,
                PathFilter::Regex(pattern),
                &scope.carveouts,
            )?;
        }
        Ok(())
    }

    fn hard_denial_rules(&mut self, action: &str, scope: &DenialScope) -> fmt::Result {
        for filter in path_filters(&scope.always_roots, &scope.always_patterns) {
            self.deny(action, filter)?;
        }
        Ok(())
    }

    fn denial_rules(&mut self, action: &str, scope: &DenialScope) -> fmt::Result {
        self.soft_denial_rules(action, scope)?;
        self.hard_denial_rules(action, scope)
    }

    fn write_rules(&mut self, policy: &AccessPolicy) -> fmt::Result {
        for filter in path_filters(
            &policy.write_roots,
            &policy.write_denials.carveouts.patterns,
        ) {
            writeln!(self.sb, "(allow file-write* {filter})")?;
        }
        if policy.macos.seatbelt.allow_pty {
            writeln!(self.sb, "(allow pseudo-tty)")?;
            writeln!(
                self.sb,
                "(allow file-ioctl file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys\"))"
            )?;
        }
        self.denial_rules("file-write*", &policy.write_denials)?;

        if !policy.write_roots.is_empty() || policy.write_denials.carveouts.has_patterns() {
            self.write_unlink_rules(policy)?;
        }

        Ok(())
    }

    fn write_unlink_rules(&mut self, policy: &AccessPolicy) -> fmt::Result {
        self.soft_denial_rules("file-write-unlink", &policy.read_denials)?;
        for link in policy.write_denied_links.iter() {
            self.deny("file-write-unlink", PathFilter::Literal(&link.path))?;
        }

        // Patterns also protect ancestors inside write carveouts. Visit them
        // first so a shared ancestor always gets the broader check.
        let patterns = policy
            .write_denials
            .patterns
            .iter()
            .chain(&policy.read_denials.patterns)
            .map(|pattern| (pattern.base(), true));
        let parents = policy
            .write_denials
            .roots
            .iter()
            .chain(&policy.read_denials.roots)
            .filter_map(|root| root.parent().map(|parent| (parent, false)));
        let mut ancestors = BTreeMap::new();
        for (base, pattern) in patterns.chain(parents) {
            for ancestor in base.ancestors() {
                if ancestor == Path::new("/") || ancestors.contains_key(ancestor) {
                    break;
                }
                ancestors.insert(ancestor, pattern);
            }
        }
        for (ancestor, pattern) in ancestors {
            // Granted roots must remain removable, e.g. lock directories.
            if policy.write_roots.iter().any(|root| root == ancestor) {
                continue;
            }
            let in_carveout = || {
                policy
                    .write_denials
                    .carveouts
                    .patterns
                    .iter()
                    .any(|allow| ancestor.is_under(allow.base()))
            };
            if !(ancestor.is_under_any(&policy.write_roots) || pattern && in_carveout()) {
                continue;
            }
            self.deny("file-write-unlink", PathFilter::Literal(ancestor))?;
        }

        Ok(())
    }

    fn read_rules(&mut self, policy: &AccessPolicy) -> fmt::Result {
        match &policy.read_access {
            ReadAccess::Unrestricted => self.sb.push_str("(allow file-read*)\n"),
            ReadAccess::AllowRoots(roots) => {
                writeln!(self.sb, "(deny file-read*{})", self.message)?;
                writeln!(self.sb, "(allow file-read* (literal \"/\"))")?;
                for filter in path_filters(roots, &policy.read_denials.carveouts.patterns) {
                    writeln!(self.sb, "(allow file-read* {filter})")?;
                }
                if policy.macos.seatbelt.allow_pty {
                    writeln!(
                        self.sb,
                        "(allow file-read* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys\"))"
                    )?;
                }
            }
        }
        self.soft_denial_rules("file-read*", &policy.read_denials)?;
        if let ReadAccess::AllowRoots(roots) = &policy.read_access {
            let carveouts = &policy.read_denials.carveouts;
            let parent_roots = roots
                .iter()
                .chain(&carveouts.roots)
                .map(PathBuf::as_path)
                .chain(carveouts.patterns.iter().map(GlobPattern::base));
            self.parent_dir_rules(parent_roots)?;
        }
        self.hard_denial_rules("file-read*", &policy.read_denials)?;
        Ok(())
    }

    fn parent_dir_rules<'a>(&mut self, roots: impl Iterator<Item = &'a Path>) -> fmt::Result {
        let mut ancestors = BTreeSet::new();
        for root in roots {
            for parent in root.ancestors().skip(1) {
                if parent.as_os_str().is_empty() || !ancestors.insert(parent) {
                    break;
                }
            }
        }
        for ancestor in ancestors {
            writeln!(
                self.sb,
                "(allow file-read-metadata {})",
                PathFilter::Literal(ancestor)
            )?;
        }
        Ok(())
    }

    fn network_rules(&mut self, network: &NetworkAccess) -> fmt::Result {
        if network.is_unrestricted() {
            self.sb.push_str("(allow network*)\n");
            if !matches!(network.unix_socket_access(), UnixSocketAccess::Unrestricted) {
                writeln!(
                    self.sb,
                    "(deny network-outbound (remote unix-socket){})",
                    self.message
                )?;
                writeln!(
                    self.sb,
                    "(deny network-bind (local unix-socket){})",
                    self.message
                )?;
            }
            if let UnixSocketAccess::AllowPaths(paths) = network.unix_socket_access() {
                self.unix_socket_path_rules(paths)?;
            }
            return Ok(());
        }

        // AF_UNIX socket creation stays allowed regardless of the socket policy.
        self.sb
            .push_str("(allow system-socket (socket-domain AF_UNIX))\n");

        // Seatbelt accepts only `*` or `localhost` as the host token in an IP
        // endpoint filter. `localhost` permits IPv4 and IPv6 loopback connections,
        // matching the macOS Anthropic Sandbox Runtime behavior. On some hosts it
        // also matches addresses assigned to other local interfaces; Seatbelt
        // cannot express a stricter loopback-only rule.
        writeln!(self.sb, "(deny network-outbound{})", self.message)?;
        for port in network.connect_tcp_ports() {
            writeln!(
                self.sb,
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            )?;
        }

        if network.allows_local_binding() {
            // allowLocalBinding also grants host-local UDP on Seatbelt. Match the
            // destination for outbound traffic: a local/source filter would allow
            // remote egress from a locally bound socket.
            for protocol in ["tcp", "udp"] {
                writeln!(
                    self.sb,
                    "(allow network-outbound (remote {protocol} \"localhost:*\"))"
                )?;
                writeln!(
                    self.sb,
                    "(allow network-bind (local {protocol} \"localhost:*\"))"
                )?;
                writeln!(
                    self.sb,
                    "(allow network-inbound (local {protocol} \"localhost:*\"))"
                )?;
            }
        }

        match network.unix_socket_access() {
            UnixSocketAccess::Unrestricted => {
                self.sb
                    .push_str("(allow network-outbound (remote unix-socket))\n");
                self.sb
                    .push_str("(allow network-bind (local unix-socket))\n");
            }
            UnixSocketAccess::AllowPaths(paths) => self.unix_socket_path_rules(paths)?,
            UnixSocketAccess::Denied => {}
        }

        Ok(())
    }

    fn unix_socket_path_rules(&mut self, paths: &[PathBuf]) -> fmt::Result {
        for path in paths {
            let filter = PathFilter::Subpath(path);
            writeln!(
                self.sb,
                "(allow network-outbound (remote unix-socket {filter}))"
            )?;
            writeln!(self.sb, "(allow network-bind (local unix-socket {filter}))")?;
        }
        Ok(())
    }
}

fn escape_sbpl_literal(path: Cow<'_, str>) -> Cow<'_, str> {
    let extra_bytes = path.matches(['"', '\\', '\n']).count();
    if extra_bytes == 0 {
        return path;
    }
    let mut escaped = String::with_capacity(path.len() + extra_bytes);
    for ch in path.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    Cow::Owned(escaped)
}

fn escape_sbpl_regex_literal(regex: &str) -> Cow<'_, str> {
    let extra_bytes = regex.matches(['"', '\n']).count();
    if extra_bytes == 0 {
        return Cow::Borrowed(regex);
    }
    let mut escaped = String::with_capacity(regex.len() + extra_bytes);
    for ch in regex.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            _ => escaped.push(ch),
        }
    }
    Cow::Owned(escaped)
}

mod ffi {
    use libc::{c_char, c_int};

    #[link(name = "sandbox")]
    unsafe extern "C" {
        pub(super) fn sandbox_init(
            profile: *const c_char,
            flags: u64,
            errorbuf: *mut *mut c_char,
        ) -> c_int;
        pub(super) fn sandbox_free_error(errorbuf: *mut c_char);
        pub(super) fn sandbox_check(
            pid: libc::pid_t,
            operation: *const c_char,
            filter_type: c_int,
            ...
        ) -> c_int;
    }
}
