// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! A lossless encoding of lowered rules for a native KVM broker restart.
//!
//! The CLI's policy representation is for display. In particular, it does
//! not distinguish system sockets from session buses, and a printed glob
//! does not identify its literal base. A restart must not lower policy again.

use super::{
    AccessPolicy, Carveouts, DenialScope, DenialTier, DeniedLink, DeniedLinks, GlobPattern,
    IpBindAccess, NetworkAccess, ReadAccess, SessionBus, SupervisorSocketSet, UnixSocketAccess,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Serialize)]
pub struct Rules {
    write_roots: Vec<OsString>,
    write_denials: Denials,
    write_denied_links: Vec<(OsString, bool)>,
    read_access: SavedRead,
    read_denials: Denials,
    network: Network,
    supervisor_paths: Vec<OsString>,
    system_sockets: Vec<OsString>,
    session_buses: Vec<(OsString, bool)>,
}

#[derive(Deserialize, Serialize)]
enum SavedRead {
    Unrestricted,
    AllowRoots(Vec<OsString>),
    OutsideDenied {
        denied_roots: Vec<OsString>,
        allow_roots: Vec<OsString>,
    },
}

#[derive(Deserialize, Serialize)]
struct Denials {
    roots: Vec<OsString>,
    patterns: Vec<(OsString, String)>,
    carveout_roots: Vec<OsString>,
    carveout_patterns: Vec<(OsString, String)>,
    always_roots: Vec<OsString>,
    always_patterns: Vec<(OsString, String)>,
}

#[derive(Deserialize, Serialize)]
struct Network {
    ip: Option<Ip>,
    unix: Unix,
}

#[derive(Deserialize, Serialize)]
struct Ip {
    connect: Vec<u16>,
    allowed_domains: Option<Vec<String>>,
    denied_domains: Option<Vec<String>>,
    bind_localhost: bool,
}

#[derive(Deserialize, Serialize)]
enum Unix {
    Unrestricted,
    AllowPaths(Vec<OsString>),
    Denied,
}

fn save_paths(paths: &[PathBuf]) -> Vec<OsString> {
    paths
        .iter()
        .map(|path| path.as_os_str().to_owned())
        .collect()
}

fn load_paths(paths: Vec<OsString>) -> Vec<PathBuf> {
    paths.into_iter().map(PathBuf::from).collect()
}

fn save_patterns(patterns: &[GlobPattern]) -> Vec<(OsString, String)> {
    patterns.iter().map(GlobPattern::exec_parts).collect()
}

fn load_patterns(patterns: Vec<(OsString, String)>) -> Result<Vec<GlobPattern>> {
    patterns
        .into_iter()
        .map(|(base, suffix)| {
            GlobPattern::from_exec_parts(Path::new(&base), &suffix).map_err(Into::into)
        })
        .collect()
}

impl Denials {
    fn save(scope: &DenialScope) -> Self {
        Self {
            roots: save_paths(&scope.roots),
            patterns: save_patterns(&scope.patterns),
            carveout_roots: save_paths(&scope.carveouts.roots),
            carveout_patterns: save_patterns(&scope.carveouts.patterns),
            always_roots: save_paths(&scope.always_roots),
            always_patterns: save_patterns(&scope.always_patterns),
        }
    }

    fn restore(self) -> Result<DenialScope> {
        Ok(DenialScope {
            roots: load_paths(self.roots),
            patterns: load_patterns(self.patterns)?,
            carveouts: Carveouts {
                roots: load_paths(self.carveout_roots),
                patterns: load_patterns(self.carveout_patterns)?,
            },
            always_roots: load_paths(self.always_roots),
            always_patterns: load_patterns(self.always_patterns)?,
        })
    }
}

impl Network {
    fn save(access: &NetworkAccess) -> Self {
        let unix = match access.unix_socket_access() {
            UnixSocketAccess::Unrestricted => Unix::Unrestricted,
            UnixSocketAccess::AllowPaths(paths) => Unix::AllowPaths(save_paths(paths)),
            UnixSocketAccess::Denied => Unix::Denied,
        };
        let ip = match access {
            NetworkAccess::Unrestricted { .. } => None,
            NetworkAccess::Restricted {
                connect_tcp_ports,
                bind,
                allowed_domains,
                denied_domains,
                ..
            } => Some(Ip {
                connect: connect_tcp_ports.clone(),
                allowed_domains: allowed_domains.clone(),
                denied_domains: denied_domains.clone(),
                bind_localhost: *bind == IpBindAccess::Localhost,
            }),
        };
        Self { ip, unix }
    }

    fn restore(self) -> NetworkAccess {
        let unix_socket_access = match self.unix {
            Unix::Unrestricted => UnixSocketAccess::Unrestricted,
            Unix::AllowPaths(paths) => UnixSocketAccess::AllowPaths(load_paths(paths)),
            Unix::Denied => UnixSocketAccess::Denied,
        };
        match self.ip {
            None => NetworkAccess::Unrestricted { unix_socket_access },
            Some(ip) => NetworkAccess::Restricted {
                connect_tcp_ports: ip.connect,
                allowed_domains: ip.allowed_domains,
                denied_domains: ip.denied_domains,
                bind: if ip.bind_localhost {
                    IpBindAccess::Localhost
                } else {
                    IpBindAccess::Deny
                },
                unix_socket_access,
            },
        }
    }
}

impl Rules {
    #[must_use]
    pub fn save(policy: &AccessPolicy) -> Self {
        let sockets = &policy.supervisor_sockets;
        Self {
            write_roots: save_paths(&policy.write_roots),
            write_denials: Denials::save(&policy.write_denials),
            write_denied_links: policy
                .write_denied_links
                .iter()
                .map(|link| {
                    (
                        link.path.as_os_str().to_owned(),
                        link.tier == DenialTier::Always,
                    )
                })
                .collect(),
            read_access: match &policy.read_access {
                ReadAccess::Unrestricted => SavedRead::Unrestricted,
                ReadAccess::AllowRoots(roots) => SavedRead::AllowRoots(save_paths(roots)),
                ReadAccess::OutsideDenied {
                    denied_roots,
                    allow_roots,
                } => SavedRead::OutsideDenied {
                    denied_roots: save_paths(denied_roots),
                    allow_roots: save_paths(allow_roots),
                },
            },
            read_denials: Denials::save(&policy.read_denials),
            network: Network::save(&policy.network_access),
            supervisor_paths: save_paths(&sockets.all),
            system_sockets: save_paths(&sockets.system),
            session_buses: sockets
                .session_buses
                .iter()
                .map(|bus| (bus.path.as_os_str().to_owned(), bus.allowed))
                .collect(),
        }
    }

    /// Rebuilds the lowered policy without resolving any path again.
    ///
    /// # Errors
    ///
    /// Returns an error when a saved glob is not valid.
    pub fn restore(self) -> Result<AccessPolicy> {
        Ok(AccessPolicy {
            write_roots: load_paths(self.write_roots),
            write_denials: self.write_denials.restore()?,
            write_denied_links: DeniedLinks::new(
                self.write_denied_links
                    .into_iter()
                    .map(|(path, always)| {
                        DeniedLink::new(
                            path.into(),
                            if always {
                                DenialTier::Always
                            } else {
                                DenialTier::Queryable
                            },
                        )
                    })
                    .collect(),
            ),
            read_access: match self.read_access {
                SavedRead::Unrestricted => ReadAccess::Unrestricted,
                SavedRead::AllowRoots(roots) => ReadAccess::AllowRoots(load_paths(roots)),
                SavedRead::OutsideDenied {
                    denied_roots,
                    allow_roots,
                } => ReadAccess::OutsideDenied {
                    denied_roots: load_paths(denied_roots),
                    allow_roots: load_paths(allow_roots),
                },
            },
            read_denials: self.read_denials.restore()?,
            network_access: self.network.restore(),
            supervisor_sockets: SupervisorSocketSet {
                all: load_paths(self.supervisor_paths),
                system: load_paths(self.system_sockets),
                session_buses: self
                    .session_buses
                    .into_iter()
                    .map(|(path, allowed)| SessionBus {
                        path: path.into(),
                        allowed,
                    })
                    .collect(),
            },
        })
    }
}
