// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use crate::error::{Error, PathIo};
use crate::policy::AccessPolicy;
use anyhow::{Context, Result};
use landlock::{
    ABI, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, Erratum, NetPort, PathBeneath,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
};
use nix::fcntl::{OFlag, open};
use nix::sys::stat::{Mode, fstat};
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

const REQUIRED_ABI: ABI = ABI::V6;

pub(super) struct LandlockRuleset(RulesetCreated);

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

        let mut created = Self::create(handled_access_net)?;
        created = Self::add_path_rules(created, &policy.write_roots)?;

        if !handled_access_net.is_empty() {
            created = Self::add_network_rules(created, policy)?;
        }

        Ok(Self(created))
    }
}

impl LandlockRuleset {
    pub(super) fn probe() -> crate::error::Result<()> {
        Self::create(AccessNet::ConnectTcp | AccessNet::BindTcp)?;
        Ok(())
    }

    fn create(handled_access_net: BitFlags<AccessNet>) -> Result<RulesetCreated, Error> {
        let create = || -> Result<RulesetCreated, RulesetError> {
            let mut ruleset = Ruleset::default()
                .set_compatibility(CompatLevel::HardRequirement)
                .handle_access(AccessFs::from_write(REQUIRED_ABI))?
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
            log::debug!(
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
                    log::debug!(
                        "landlock: write {} unreachable, skipping parent grant: {error}",
                        path.display()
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
