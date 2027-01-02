// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::{AccessPolicy, UnixSocketAccess};
use crate::paths::{NormalizeRoots, PathExt};
use nix::sys::stat::fstat;
use serde::Serialize;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use walkdir::DirEntryExt as _;

/// Decision for a Unix socket `connect` or `bind` target.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum UnixPathAccess<'a> {
    Allowed,
    /// Denied by policy; the interactive supervisor may offer a grant.
    Denied,
    /// User D-Bus session socket filtered via `xdg-dbus-proxy` (`org.freedesktop.secrets`).
    SessionBus {
        label: &'a Path,
        allowed: bool,
    },
    /// Names a service manager socket. No grant can make this safe, so the
    /// denial is terminal and the broker only reports it at debug level.
    Supervisor,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SessionBus {
    pub path: PathBuf,
    pub allowed: bool,
}

/// Sockets a sandboxed child could use to ask an unsandboxed service manager to
/// start an unsandboxed process on the host.
///
/// The defaults are discovered from `DBUS_SYSTEM_BUS_ADDRESS`,
/// `DBUS_SESSION_BUS_ADDRESS`, and `XDG_RUNTIME_DIR`; `network.supervisorSockets`
/// replaces them.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct SupervisorSocketSet {
    pub all: Vec<PathBuf>,
    #[serde(skip)]
    pub system: Vec<PathBuf>,
    #[serde(skip)]
    pub session_buses: Vec<SessionBus>,
}

impl SupervisorSocketSet {
    /// `None` selects the discovered defaults; `Some` uses only the given paths.
    #[must_use]
    pub fn new(overrides: Option<Vec<PathBuf>>, allow_unix_sockets: &[PathBuf]) -> Self {
        match overrides {
            Some(mut paths) => {
                paths.normalize_roots();
                Self {
                    system: paths.clone(),
                    all: paths,
                    session_buses: Vec::new(),
                }
            }
            None => Self::discovered(allow_unix_sockets),
        }
    }

    #[must_use]
    pub fn access(
        &self,
        target: &Path,
        object: Option<BorrowedFd<'_>>,
        session_bus: SessionBusMode,
        unrestricted_unix: bool,
    ) -> Option<UnixPathAccess<'_>> {
        if self
            .system
            .iter()
            .any(|path| Self::matches(path, target, object))
        {
            return Some(UnixPathAccess::Supervisor);
        }
        let mut buses = self
            .session_buses
            .iter()
            .filter(|bus| Self::matches(&bus.path, target, object));
        let first = buses.next()?;
        if session_bus == SessionBusMode::Reject {
            return Some(UnixPathAccess::Supervisor);
        }
        if let Some(bus) = std::iter::once(first).chain(buses).find(|bus| bus.allowed) {
            return Some(UnixPathAccess::SessionBus {
                label: &bus.path,
                allowed: true,
            });
        }
        if unrestricted_unix {
            return Some(UnixPathAccess::Supervisor);
        }
        Some(UnixPathAccess::SessionBus {
            label: &first.path,
            allowed: false,
        })
    }

    fn matches(candidate: &Path, target: &Path, object: Option<BorrowedFd<'_>>) -> bool {
        target.is_under(candidate) || object.is_some_and(|fd| Self::same_inode(fd, candidate))
    }

    fn discovered(allow_unix_sockets: &[PathBuf]) -> Self {
        // SAFETY: getuid(2) is always defined and has no preconditions.
        let uid = unsafe { libc::getuid() };
        let uid_runtime = Path::new("/run/user").join(uid.to_string());
        let runtime = dirs::runtime_dir()
            .map(|path| path.normalize())
            .filter(|path| Self::is_valid_socket_path(path))
            .unwrap_or_else(|| uid_runtime.clone());

        let mut system = vec![
            PathBuf::from("/run/dbus/system_bus_socket"),
            PathBuf::from("/run/systemd"),
            runtime.join("systemd"),
            uid_runtime.join("systemd"),
        ];
        if let Some(addresses) = env::var_os("DBUS_SYSTEM_BUS_ADDRESS") {
            system.extend(Self::bus_paths(&addresses));
        }
        system = system
            .into_iter()
            .map(|path| path.normalize())
            .filter(|path| Self::is_valid_socket_path(path))
            .collect();
        system.normalize_roots();

        let mut bus_paths = vec![runtime.join("bus"), uid_runtime.join("bus")];
        if let Some(addresses) = env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            bus_paths.extend(Self::bus_paths(&addresses));
        }
        bus_paths = bus_paths
            .into_iter()
            .map(|path| path.normalize())
            .filter(|path| Self::is_valid_socket_path(path) && !path.is_under_any(&system))
            .collect();
        bus_paths.normalize_roots();

        let mut all: Vec<_> = system.iter().chain(&bus_paths).cloned().collect();
        all.sort_and_dedup();

        let session_buses = bus_paths
            .into_iter()
            .map(|path| {
                let allowed = path.is_under_any(allow_unix_sockets);
                SessionBus { path, allowed }
            })
            .collect();

        Self {
            all,
            system,
            session_buses,
        }
    }

    fn is_valid_socket_path(path: &Path) -> bool {
        path.is_absolute()
            && !path.as_os_str().as_bytes().contains(&0)
            && path.clean_lexically() != Path::new("/")
    }

    /// All valid pathname sockets in a `;`-separated D-Bus server address list.
    pub fn bus_paths(addresses: &OsStr) -> Vec<PathBuf> {
        addresses
            .as_bytes()
            .split(|byte| *byte == b';')
            .filter_map(|entry| entry.strip_prefix(b"unix:"))
            .filter_map(|params| {
                params
                    .split(|byte| *byte == b',')
                    .find_map(|param| param.strip_prefix(b"path="))
            })
            .filter_map(Self::unescape_bus_value)
            .map(|bytes| PathBuf::from(OsString::from_vec(bytes)))
            .filter(|path| Self::is_valid_socket_path(path))
            .collect()
    }

    fn unescape_bus_value(encoded: &[u8]) -> Option<Vec<u8>> {
        if encoded.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(encoded.len());
        let mut rest = encoded;
        while let Some((&first, tail)) = rest.split_first() {
            let decoded = if first == b'%' {
                let (pair, after) = tail.split_at_checked(2)?;
                let mut byte = [0_u8; 1];
                hex::decode_to_slice(pair, &mut byte).ok()?;
                rest = after;
                byte[0]
            } else {
                rest = tail;
                first
            };
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
        }
        Some(out)
    }

    fn same_inode(left: BorrowedFd<'_>, right: &Path) -> bool {
        let Ok(stat) = fstat(left) else {
            return true;
        };
        let Ok(right_meta) = fs::metadata(right) else {
            return false;
        };
        if stat.st_dev == right_meta.dev() && stat.st_ino == right_meta.ino() {
            return true;
        }
        right_meta.is_dir()
            && stat.st_dev == right_meta.dev()
            && walkdir::WalkDir::new(right)
                .max_depth(5)
                .follow_links(false)
                .follow_root_links(true)
                .same_file_system(true)
                .into_iter()
                .flatten()
                .any(|entry| {
                    !entry.file_type().is_symlink()
                        && entry.ino() == stat.st_ino
                        && entry.metadata().is_ok_and(|meta| {
                            meta.dev() == stat.st_dev && meta.ino() == stat.st_ino
                        })
                })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionBusMode {
    Proxy,
    Reject,
}

impl AccessPolicy {
    /// Service manager sockets stay denied whatever the unix socket policy
    /// says: raw access would start an unsandboxed process on the host.
    /// On `connect`, discovered user D-Bus
    /// session sockets are mediated through `xdg-dbus-proxy` instead.
    #[must_use]
    pub fn unix_path_access(
        &self,
        target: &Path,
        object: Option<BorrowedFd<'_>>,
        session_bus: SessionBusMode,
    ) -> UnixPathAccess<'_> {
        let unrestricted = matches!(
            self.network_access.unix_socket_access(),
            UnixSocketAccess::Unrestricted
        );
        if let Some(access) =
            self.supervisor_sockets
                .access(target, object, session_bus, unrestricted)
        {
            return access;
        }
        match self.network_access.unix_socket_access() {
            UnixSocketAccess::Unrestricted => UnixPathAccess::Allowed,
            UnixSocketAccess::AllowPaths(paths) if target.is_under_any(paths) => {
                UnixPathAccess::Allowed
            }
            UnixSocketAccess::AllowPaths(_) | UnixSocketAccess::Denied => UnixPathAccess::Denied,
        }
    }
}
