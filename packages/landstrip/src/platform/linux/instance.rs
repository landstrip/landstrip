// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Running sandboxes. Each launcher publishes a record of its sandbox in a
//! sealed memfd that only the launcher holds, so the record lives exactly as
//! long as the launcher, and no process in the sandbox can reach or rewrite
//! it. The service finds records through `/proc/PID/fd` of launchers.

mod registry;

pub(crate) use self::registry::{LookupError, Registry, Running};
use super::Backend;
use super::namespace::{ForkResult, Launch, NamespaceChild, NamespaceParent, kill_and_reap};
pub(crate) use super::placement::cgroup::Usage;
use super::placement::{Placement, Tier};
use crate::error::Error;
use crate::policy::resources::ResourceLimits;
use anyhow::{Context, Result, ensure};
use nix::fcntl::{FcntlArg, SealFlag, fcntl};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::unistd::{Pid, getpid};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// A name unique to one sandbox, for its record, scope, or cgroup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct InstanceName(String);

impl InstanceName {
    fn generate() -> Result<Self> {
        let mut bytes = [0_u8; 8];
        openssl::rand::rand_bytes(&mut bytes).context("generate sandbox name")?;
        let mut name = String::from("landstrip-");
        for byte in bytes {
            write!(name, "{byte:02x}")?;
        }
        Ok(Self(name))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn scope(&self) -> String {
        format!("{}.scope", self.0)
    }
}

/// The root a sandbox sees.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Layout {
    /// The host root under the policy.
    Host,
    /// A private root built from a runtime and an app.
    Private,
}

/// How a sandbox was launched, as its launcher knows before forking.
#[derive(Clone, Copy)]
pub(super) enum LaunchMode<'a> {
    Host {
        backend: Backend,
        limits: Option<&'a ResourceLimits>,
    },
    PrivateContainer,
}

pub(super) trait HostBackend {
    const BACKEND: Backend;

    fn exec(self, child: NamespaceChild) -> !;
    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32>;
}

pub(super) struct HostLaunch<'a> {
    mode: LaunchMode<'a>,
    program: &'a OsStr,
    init: NamespaceParent,
}

impl<'a> HostLaunch<'a> {
    pub(super) fn run<B: HostBackend>(
        program: &'a OsStr,
        limits: Option<&'a ResourceLimits>,
        backend: B,
    ) -> Result<i32> {
        let mode = LaunchMode::Host {
            backend: B::BACKEND,
            limits,
        };
        let setup_error = |error: anyhow::Error| Error::sandbox_setup(error.into_boxed_dyn_error());
        let launch = Launch::new().map_err(setup_error)?;
        match unsafe { launch.fork() }.map_err(setup_error)? {
            ForkResult::Child(child) => backend.exec(child),
            ForkResult::Parent(init) => backend.supervise(Self {
                mode,
                program,
                init,
            }),
        }
    }

    pub(super) fn pid(&self) -> Pid {
        self.init.pid()
    }

    pub(super) fn admit<T>(self, supervise: impl FnOnce(Pid) -> Result<T>) -> Result<T> {
        Instance::admit(self.mode, self.program, self.init, supervise)
    }
}

/// What a launcher publishes about its sandbox.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct InstanceRecord {
    pub(crate) id: InstanceName,
    pub(crate) backend: Backend,
    pub(crate) layout: Layout,
    pub(crate) program: String,
    pub(crate) launcher_pid: i32,
    pub(crate) init_pid: i32,
    pub(crate) started_usec: u64,
    pub(crate) tier: Tier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cgroup: Option<PathBuf>,
}

impl InstanceRecord {
    /// The memfd name that marks a published record.
    const MEMFD_NAME: &str = "landstrip-instance";
    /// Seals that make a published record immutable.
    const SEALS: SealFlag = SealFlag::F_SEAL_SEAL
        .union(SealFlag::F_SEAL_SHRINK)
        .union(SealFlag::F_SEAL_GROW)
        .union(SealFlag::F_SEAL_WRITE);
    /// Longest record a reader accepts.
    const MAX_BYTES: u64 = 64 * 1024;

    /// The link target of a published record in `/proc/PID/fd`.
    fn is_published_link(target: &OsStr) -> bool {
        target.as_encoded_bytes() == format!("/memfd:{} (deleted)", Self::MEMFD_NAME).as_bytes()
    }

    fn publish(&self) -> Result<Publication> {
        let fd = memfd_create(
            Self::MEMFD_NAME,
            MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
        )
        .context("create instance record")?;
        let mut file = File::from(fd);
        serde_json::to_writer(&mut file, self).context("write instance record")?;
        file.flush().context("write instance record")?;
        fcntl(&file, FcntlArg::F_ADD_SEALS(Self::SEALS)).context("seal instance record")?;
        Ok(Publication(file.into()))
    }

    /// Read a record that a launcher published, refusing one it could still
    /// change.
    fn read_published(file: File) -> Result<Self> {
        let seals = fcntl(&file, FcntlArg::F_GET_SEALS).context("read record seals")?;
        ensure!(
            SealFlag::from_bits_truncate(seals).contains(Self::SEALS),
            "instance record is not sealed"
        );
        let mut json = Vec::new();
        file.take(Self::MAX_BYTES + 1)
            .read_to_end(&mut json)
            .context("read instance record")?;
        ensure!(
            u64::try_from(json.len()).is_ok_and(|len| len <= Self::MAX_BYTES),
            "instance record is too large"
        );
        serde_json::from_slice(&json).context("parse instance record")
    }
}

/// A published record, withdrawn when dropped.
struct Publication(#[expect(dead_code, reason = "held to keep the record published")] OwnedFd);

/// A sandbox its launcher has placed and published. Dropping it withdraws
/// the record, then removes a cgroup Landstrip created.
pub(super) struct Instance {
    _publication: Publication,
    _placement: Placement,
}

impl Instance {
    pub(super) fn admit<T>(
        mode: LaunchMode<'_>,
        program: &OsStr,
        init: NamespaceParent,
        supervise: impl FnOnce(Pid) -> Result<T>,
    ) -> Result<T> {
        let pid = init.pid();
        let result = match Self::establish(mode, program, pid) {
            Ok(_instance) => supervise(init.open()),
            Err(error) => Err(error.into()),
        };
        result.inspect_err(|_| {
            if let Err(error) = kill_and_reap(pid) {
                tracing::error!(init_pid = pid.as_raw(), %error, "clean up namespace init");
            }
        })
    }

    fn establish(mode: LaunchMode<'_>, program: &OsStr, init: Pid) -> crate::error::Result<Self> {
        let id = InstanceName::generate().map_err(Error::supervise)?;
        let (backend, layout, placement) = match mode {
            LaunchMode::Host { backend, limits } => {
                (backend, Layout::Host, Placement::new(&id, init, limits)?)
            }
            LaunchMode::PrivateContainer => (Backend::Container, Layout::Private, Placement::Pid),
        };
        let started_usec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("read the clock")
            .and_then(|elapsed| Ok(u64::try_from(elapsed.as_micros())?))
            .map_err(Error::supervise)?;
        let record = InstanceRecord {
            id,
            backend,
            layout,
            program: program.to_string_lossy().into_owned(),
            launcher_pid: getpid().as_raw(),
            init_pid: init.as_raw(),
            started_usec,
            tier: Tier::from(&placement),
            cgroup: placement.cgroup().map(|cgroup| cgroup.name().to_owned()),
        };
        tracing::debug!(
            instance_id = record.id.as_str(),
            init_pid = record.init_pid,
            backend = backend.as_str(),
            "publish sandbox instance"
        );
        let publication = record.publish().map_err(Error::supervise)?;
        Ok(Self {
            _publication: publication,
            _placement: placement,
        })
    }
}
