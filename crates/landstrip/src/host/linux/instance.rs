// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Running sandboxes. Each launcher publishes a record of its sandbox in a
//! sealed memfd that only the launcher holds, so the record lives exactly as
//! long as the launcher, and no process in the sandbox can reach or rewrite
//! it. The service finds records through `/proc/PID/fd` of launchers.

mod registry;

pub(crate) use self::registry::{LookupError, Registry};
use super::namespace::{ForkResult, Launch, NamespaceChild, NamespaceParent, kill_and_reap};
pub(crate) use super::placement::cgroup::Usage;
use super::placement::{Placement, PlacementRecord};
use super::supervision::HostSupervisor;
use anyhow::{Context, Result, ensure};
use landstrip_sandbox::control::Control;
use landstrip_sandbox::error::Error;
use landstrip_sandbox::launch::LaunchRequest;
use landstrip_sandbox::resources::ResourceLimits;
use landstrip_sandbox::shield::{Shield, ShieldOrder};
use nix::fcntl::{FcntlArg, SealFlag, fcntl};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::unistd::{Pid, getpid};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufWriter, Read};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{SystemTime, UNIX_EPOCH};

/// A name unique to one sandbox, for its record, scope, or cgroup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct InstanceName(String);

impl InstanceName {
    fn generate() -> Result<Self> {
        let mut bytes = [0_u8; 8];
        getrandom::fill(&mut bytes).context("generate sandbox name")?;
        Ok(Self(format!(
            "landstrip-{:016x}",
            u64::from_be_bytes(bytes)
        )))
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
pub(super) enum LaunchMode<'a> {
    Host(HostRequest<'a>),
    PrivateContainer(&'a OsStr),
}

pub(super) trait HostPayload {
    fn exec(self, child: NamespaceChild, startup: io::PipeWriter, inherited_fds: &[RawFd]) -> !;
    fn supervise(self, launch: HostLaunch<'_>) -> Result<i32>;
}

pub(super) struct HostRequest<'a> {
    pub(super) shields: ShieldOrder,
    pub(super) program: &'a OsStr,
    pub(super) limits: Option<&'a ResourceLimits>,
    pub(super) control: &'a dyn Control,
}

impl HostRequest<'_> {
    pub(super) fn run(self, inherited_fds: Vec<OwnedFd>, payload: impl HostPayload) -> Result<i32> {
        let setup_error = |error: anyhow::Error| Error::sandbox_setup(error.into_boxed_dyn_error());
        let launch = Launch::new().map_err(setup_error)?;
        let isolate_ipc = !self.shields.is_empty();
        let control = self.control;
        let (reader, writer) = io::pipe().map_err(Error::supervise)?;
        let raw_fds: Vec<_> = inherited_fds.iter().map(AsRawFd::as_raw_fd).collect();
        match unsafe { launch.fork_with_ipc(isolate_ipc) }.map_err(setup_error)? {
            ForkResult::Child(child) => {
                drop(reader);
                payload.exec(child, writer, &raw_fds)
            }
            ForkResult::Parent(init) => {
                drop(writer);
                drop(inherited_fds);
                let code = payload.supervise(HostLaunch {
                    request: self,
                    init,
                })?;
                LaunchRequest::check_startup(control, reader).map_err(Error::supervise)?;
                Ok(code)
            }
        }
    }
}

pub(super) struct HostLaunch<'a> {
    request: HostRequest<'a>,
    init: NamespaceParent,
}

impl<'a> HostLaunch<'a> {
    pub(super) fn pid(&self) -> Pid {
        self.init.pid()
    }

    pub(super) fn admit<T>(
        self,
        supervise: impl FnOnce(HostSupervisor<'a>) -> Result<T>,
    ) -> Result<T> {
        let control = self.request.control;
        Instance::admit(LaunchMode::Host(self.request), self.init, |init| {
            supervise(HostSupervisor::new(init, control)?)
        })
    }
}

/// What a launcher publishes about its sandbox.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InstanceRecord {
    pub(crate) id: InstanceName,
    shields: ShieldOrder,
    pub(crate) layout: Layout,
    pub(crate) program: String,
    pub(crate) launcher_pid: i32,
    pub(crate) init_pid: i32,
    pub(crate) started_usec: u64,
    #[serde(flatten)]
    placement: PlacementRecord,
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
        target
            .as_encoded_bytes()
            .strip_prefix(b"/memfd:")
            .and_then(|name| name.strip_suffix(b" (deleted)"))
            == Some(Self::MEMFD_NAME.as_bytes())
    }

    fn publish(&self) -> Result<Publication> {
        let fd = memfd_create(
            Self::MEMFD_NAME,
            MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING,
        )
        .context("create instance record")?;
        let mut writer = BufWriter::new(File::from(fd));
        serde_json::to_writer(&mut writer, self).context("write instance record")?;
        let file = writer.into_inner().context("flush instance record")?;
        fcntl(&file, FcntlArg::F_ADD_SEALS(Self::SEALS)).context("seal instance record")?;
        Ok(Publication(file.into()))
    }

    /// Read a record that a launcher published, refusing one it could still
    /// change.
    fn read_published(mut file: File) -> Result<Self> {
        let seals = fcntl(&file, FcntlArg::F_GET_SEALS).context("read record seals")?;
        ensure!(
            SealFlag::from_bits_truncate(seals).contains(Self::SEALS),
            "instance record is not sealed"
        );
        // The size cannot change after F_SEAL_GROW and F_SEAL_SHRINK.
        let len = file.metadata().context("stat instance record")?.len();
        ensure!(len <= Self::MAX_BYTES, "instance record is too large");
        let mut json = vec![0; usize::try_from(len)?];
        file.read_exact(&mut json).context("read instance record")?;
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
        init: NamespaceParent,
        supervise: impl FnOnce(NamespaceParent) -> Result<T>,
    ) -> Result<T> {
        let pid = init.pid();
        let cleanup = |_: &anyhow::Error| {
            if let Err(error) = kill_and_reap(pid) {
                tracing::error!(init_pid = pid.as_raw(), %error, "clean up namespace init");
            }
        };
        let _instance = Self::establish(mode, pid)
            .map_err(anyhow::Error::from)
            .inspect_err(cleanup)?;
        supervise(init).inspect_err(cleanup)
    }

    fn establish(mode: LaunchMode<'_>, init: Pid) -> landstrip_sandbox::error::Result<Self> {
        let id = InstanceName::generate().map_err(Error::supervise)?;
        let (program, shields, layout, placement) = match mode {
            LaunchMode::Host(request) => (
                request.program,
                request.shields,
                Layout::Host,
                Placement::new(&id, init, request.limits),
            ),
            LaunchMode::PrivateContainer(program) => (
                program,
                ShieldOrder::from_layers(&[Shield::Container])?,
                Layout::Private,
                Placement::pid(),
            ),
        };
        let started_usec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("read the clock")
            .and_then(|elapsed| Ok(u64::try_from(elapsed.as_micros())?))
            .map_err(Error::supervise)?;
        let record = InstanceRecord {
            id,
            shields,
            layout,
            program: program.to_string_lossy().into_owned(),
            launcher_pid: getpid().as_raw(),
            init_pid: init.as_raw(),
            started_usec,
            placement: placement.record(),
        };
        tracing::debug!(
            instance_id = record.id.as_str(),
            init_pid = record.init_pid,
            shields = ?shields.layers(),
            "publish sandbox instance"
        );
        let publication = record.publish().map_err(Error::supervise)?;
        Ok(Self {
            _publication: publication,
            _placement: placement,
        })
    }
}
