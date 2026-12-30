// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, Erratum, NetPort,
    PathBeneath, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError,
    RulesetStatus, Scope,
};
use landstrip_sandbox::error::{Error, PathIo};
use landstrip_sandbox::policy::AccessPolicy;
use nix::fcntl::{AT_FDCWD, OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::{Mode, SFlag, fstat};
use nix::sys::statvfs::{FsFlags, fstatvfs};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

const REQUIRED_ABI: ABI = ABI::V6;

pub(super) struct LandlockRuleset(RulesetCreated);

/// Additive grants in the private mount view, without denials or carveouts.
#[derive(Clone, Copy)]
pub(super) enum Grant<'a> {
    Read(&'a Path),
    Execute(&'a Path),
    Write(&'a Path),
}

impl<'a> Grant<'a> {
    fn write_access() -> BitFlags<AccessFs> {
        AccessFs::from_write(REQUIRED_ABI)
            & !(AccessFs::MakeBlock | AccessFs::MakeChar | AccessFs::IoctlDev)
    }

    fn path_and_access(self) -> (&'a Path, BitFlags<AccessFs>) {
        match self {
            Self::Read(path) => (path, AccessFs::ReadFile | AccessFs::ReadDir),
            Self::Execute(path) => (path, AccessFs::Execute.into()),
            Self::Write(path) => (path, Self::write_access()),
        }
    }
}

impl TryFrom<&AccessPolicy> for LandlockRuleset {
    type Error = Error;

    fn try_from(policy: &AccessPolicy) -> std::result::Result<Self, Self::Error> {
        let mut handled_access_net = BitFlags::<AccessNet>::empty();
        if policy.network_access.restricts_connect_tcp() {
            handled_access_net |= AccessNet::ConnectTcp;
        }
        if policy.network_access.restricts_bind_ip() {
            handled_access_net |= AccessNet::BindTcp;
        }

        let mut created = Self::create(AccessFs::from_write(REQUIRED_ABI), handled_access_net)?;
        created = Self::add_path_rules(created, &policy.write_roots)?;

        if !handled_access_net.is_empty() {
            created = Self::add_network_rules(created, policy)?;
        }

        Ok(Self(created))
    }
}

impl LandlockRuleset {
    pub(super) fn probe() -> Result<()> {
        Self(Self::create(
            AccessFs::from_all(REQUIRED_ABI),
            AccessNet::ConnectTcp | AccessNet::BindTcp,
        )?)
        .enforce()
    }

    pub(super) fn from_grants(grants: &[Grant<'_>]) -> Result<Self> {
        let mut roots = BTreeMap::<_, BitFlags<AccessFs>>::new();
        for &grant in grants {
            let (path, access) = grant.path_and_access();
            ensure!(
                path.is_absolute()
                    && path != Path::new("/")
                    && !path.components().any(|c| c == Component::ParentDir),
                "invalid filesystem grant: {}",
                path.display()
            );
            *roots.entry(path).or_default() |= access;
        }

        let mut ruleset = Self::create(
            AccessFs::from_all(REQUIRED_ABI),
            AccessNet::ConnectTcp | AccessNet::BindTcp,
        )?;
        let mut objects = HashSet::with_capacity(roots.len());
        for (path, mut access) in roots {
            let fd = openat2(
                AT_FDCWD,
                path,
                OpenHow::new()
                    .flags(OFlag::O_PATH | OFlag::O_CLOEXEC)
                    .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS),
            )
            .with_context(|| format!("open filesystem grant {}", path.display()))?;
            let stat = fstat(&fd).with_context(|| format!("stat grant {}", path.display()))?;
            match SFlag::from_bits_truncate(stat.st_mode) {
                SFlag::S_IFDIR => {}
                SFlag::S_IFREG if stat.st_nlink == 1 => {
                    access &= AccessFs::from_file(REQUIRED_ABI);
                }
                _ => anyhow::bail!(
                    "grant is not a directory or singly linked regular file: {}",
                    path.display()
                ),
            }
            ensure!(
                objects.insert((stat.st_dev, stat.st_ino)),
                "aliased filesystem grant: {}",
                path.display()
            );
            ensure!(
                !access.intersects(Grant::write_access())
                    || !fstatvfs(&fd)
                        .with_context(|| format!("inspect mount for {}", path.display()))?
                        .flags()
                        .contains(FsFlags::ST_RDONLY),
                "write grant on read-only mount: {}",
                path.display()
            );
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .with_context(|| format!("add filesystem grant {}", path.display()))?;
        }
        Ok(Self(ruleset))
    }

    fn create(
        handled_access_fs: BitFlags<AccessFs>,
        handled_access_net: BitFlags<AccessNet>,
    ) -> Result<RulesetCreated, Error> {
        let create = || -> Result<RulesetCreated, RulesetError> {
            let mut ruleset = Ruleset::default()
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(handled_access_fs)?
                .scope(Scope::AbstractUnixSocket | Scope::Signal)?;
            if !handled_access_net.is_empty() {
                ruleset = ruleset.handle_access(handled_access_net)?;
            }
            ruleset.create()
        };
        create()
            .context("create Landlock ruleset (requires Landlock ABI 6 or newer)")
            .map_err(|error| Error::sandbox_setup(error.into_boxed_dyn_error()))
    }

    pub(super) fn enforce(self) -> Result<()> {
        let status = self.0.restrict_self().map_err(Error::sandbox_setup)?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(Error::sandbox_setup("Landlock ruleset is not fully enforced").into());
        }
        if !Erratum::current().contains(Erratum::ScopedSignalHandling) {
            tracing::debug!(
                "landlock: kernel has not fixed scoped signal handling (erratum 2); threads that \
                 apply Landlock independently in one process may be unable to signal each other"
            );
        }

        Ok(())
    }

    fn add_path_rules(
        mut ruleset: RulesetCreated,
        paths: &[PathBuf],
    ) -> std::result::Result<RulesetCreated, Error> {
        let access = AccessFs::from_write(REQUIRED_ABI);
        for path in paths {
            let fd = match open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
                .map_err(io::Error::from)
            {
                Ok(fd) => fd,
                Err(error) if error.is_opaque() => {
                    tracing::debug!(
                        path = %path.display(), %error,
                        "landlock: write path unreachable, skipping parent grant"
                    );
                    continue;
                }
                Err(error) => return Err(Error::sandbox_setup(error)),
            };

            let path_access = if Self::fd_is_dir(&fd)? {
                access
            } else {
                access & AccessFs::from_file(REQUIRED_ABI)
            };
            if path_access.is_empty() {
                continue;
            }

            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, path_access))
                .map_err(Error::sandbox_setup)?;
        }

        Ok(ruleset)
    }

    fn add_network_rules(
        mut ruleset: RulesetCreated,
        policy: &AccessPolicy,
    ) -> std::result::Result<RulesetCreated, Error> {
        if !policy.network_access.restricts_connect_tcp() {
            return Ok(ruleset);
        }

        for port in policy.network_access.connect_tcp_ports() {
            ruleset = ruleset
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(Error::sandbox_setup)?;
        }

        Ok(ruleset)
    }

    fn fd_is_dir(fd: &OwnedFd) -> std::result::Result<bool, Error> {
        let stat = match fstat(fd).map_err(io::Error::from) {
            Ok(stat) => stat,
            Err(error) if error.is_transport_failed() => {
                return Ok(false);
            }
            Err(error) => return Err(Error::sandbox_setup(error)),
        };

        Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFDIR)
    }
}
