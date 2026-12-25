// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! cgroup v2 directories under the unified hierarchy.

use anyhow::{Context, Result, bail, ensure};
use landstrip_sandbox::resources::{CpuLimit, ResourceLimits};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::statfs::{CGROUP2_SUPER_MAGIC, statfs};
use nix::unistd::{AccessFlags, Pid, access, geteuid, getpid};
use serde::{Deserialize, Deserializer, Serialize};
use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::iter;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const MOUNT: &str = "/sys/fs/cgroup";

/// The cgroup controllers behind a set of resource limits.
pub(crate) trait CgroupLimits: Sized {
    /// Drops every limit whose controller is not in `available`.
    fn supported_by(self, available: Controllers) -> Self;
    fn controllers(&self) -> Controllers;
}

macro_rules! controller {
    ($($name:ident => $field:ident),+ $(,)?) => {
        #[enumflags2::bitflags]
        #[repr(u8)]
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
        #[serde(rename_all = "lowercase")]
        pub(crate) enum Controller {
            $($name,)+
        }

        impl Controller {
            fn parse(list: &str) -> Controllers {
                list.split_whitespace().filter_map(|field| match field {
                    $(stringify!($field) => Some(Self::$name),)+
                    _ => None,
                }).collect()
            }

            const fn name(self) -> &'static str {
                match self {
                    $(Self::$name => stringify!($field),)+
                }
            }

            const fn file(self) -> &'static str {
                match self {
                    $(Self::$name => concat!(stringify!($field), ".max"),)+
                }
            }
        }

        impl CgroupLimits for ResourceLimits {
            fn supported_by(mut self, available: Controllers) -> Self {
                for controller in self.controllers() & !available {
                    tracing::warn!(controller = controller.name(), "unavailable cgroup controller");
                    match controller {
                        $(Controller::$name => self.$field = None,)+
                    }
                }
                self
            }

            fn controllers(&self) -> Controllers {
                [$(self.$field.map(|_| Controller::$name),)+].into_iter().flatten().collect()
            }
        }
    };
}

controller! {
    Cpu => cpu,
    Memory => memory,
    Pids => pids,
}

pub(crate) type Controllers = enumflags2::BitFlags<Controller>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct ControllerNames(pub(super) Controllers);

impl Serialize for ControllerNames {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Controller::name))
    }
}

impl<'de> Deserialize<'de> for ControllerNames {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let names = Vec::<Controller>::deserialize(deserializer)?;
        let controllers: Controllers = names.iter().copied().collect();
        if names.len() != controllers.len() {
            return Err(serde::de::Error::custom("duplicate controller"));
        }
        Ok(Self(controllers))
    }
}

impl Controller {
    fn settings(limits: &ResourceLimits) -> impl Iterator<Item = (Self, String)> {
        [
            limits.memory.map(|m| (Self::Memory, m.bytes().to_string())),
            limits.pids.map(|p| (Self::Pids, p.count().to_string())),
            limits.cpu.map(|c| (Self::Cpu, Self::cpu_max(c))),
        ]
        .into_iter()
        .flatten()
    }

    /// The `cpu.max` line: the default 100 ms period, or one second when a
    /// shorter period would put the quota below the kernel's 1 ms minimum.
    fn cpu_max(limit: CpuLimit) -> String {
        const MIN_QUOTA_US: u64 = 1_000;
        let per_second = limit.quota_per_second_us();
        let period = if per_second / 10 >= MIN_QUOTA_US {
            100_000
        } else {
            1_000_000
        };
        format!("{} {period}", per_second * period / 1_000_000)
    }
}

/// The processes a cgroup holds directly, as they bear on giving its
/// children controllers.
enum Occupancy {
    /// The root cgroup, which may hold processes and enable controllers.
    Exempt,
    Empty,
    /// The launcher alone, which can step aside into a leaf.
    Launcher(Pid),
    Shared,
}

/// Resource use of one cgroup subtree. A counter is absent when its
/// controller is not enabled there.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Usage {
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_current: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_peak: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_usec: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pids_current: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pids_peak: Option<u64>,
}

/// One cgroup directory in the unified hierarchy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct Cgroup {
    /// The path relative to the cgroup root, as `/proc/PID/cgroup` names it.
    name: PathBuf,
}

impl<'de> Deserialize<'de> for Cgroup {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = PathBuf::deserialize(deserializer)?;
        if !name.has_root()
            || name
                .components()
                .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        {
            return Err(serde::de::Error::custom(format_args!(
                "{} is not a cgroup name",
                name.display()
            )));
        }
        Ok(Self { name })
    }
}

impl Cgroup {
    /// The cgroup the calling process belongs to.
    pub(crate) fn current() -> Result<Self> {
        Self::of_file(Path::new("/proc/self/cgroup"))
    }

    /// The cgroup a process belongs to.
    pub(crate) fn of_process(pid: Pid) -> Result<Self> {
        Self::of_file(&Path::new("/proc").join(pid.to_string()).join("cgroup"))
    }

    fn of_file(file: &Path) -> Result<Self> {
        ensure!(
            statfs(MOUNT)
                .with_context(|| format!("inspect {MOUNT}"))?
                .filesystem_type()
                == CGROUP2_SUPER_MAGIC,
            "{MOUNT} is not the unified cgroup v2 hierarchy"
        );
        let membership =
            fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?;
        let name = membership
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .with_context(|| format!("{} names no cgroup v2 membership", file.display()))?;
        ensure!(
            name.starts_with('/') && !name.ends_with(" (deleted)"),
            "process cgroup {name} is not reachable"
        );
        Ok(Self { name: name.into() })
    }

    pub(crate) fn name(&self) -> &Path {
        &self.name
    }

    /// Whether `other` is this cgroup or one below it.
    pub(crate) fn encloses(&self, other: &Self) -> bool {
        other.name.starts_with(&self.name)
    }

    /// What the subtree has used, as far as its controllers account for it.
    pub(crate) fn usage(&self) -> Usage {
        Usage {
            memory_current: self.counter("memory.current"),
            memory_peak: self.counter("memory.peak"),
            cpu_usec: self.read("cpu.stat").ok().and_then(|stat| {
                stat.lines()
                    .find_map(|line| line.strip_prefix("usage_usec "))
                    .and_then(|value| value.parse().ok())
            }),
            pids_current: self.counter("pids.current"),
            pids_peak: self.counter("pids.peak"),
        }
    }

    fn counter(&self, name: &str) -> Option<u64> {
        self.read(name).ok()?.trim().parse().ok()
    }

    fn dir(&self) -> PathBuf {
        Path::new(MOUNT).join(self.name.strip_prefix("/").unwrap_or(&self.name))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir().join(name)
    }

    fn read(&self, name: &str) -> Result<String> {
        let path = self.file(name);
        fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))
    }

    fn write(&self, name: &str, value: &str) -> io::Result<()> {
        fs::write(self.file(name), value)
    }

    pub(crate) fn parent(&self) -> Option<Self> {
        self.name.parent().map(|name| Self { name: name.into() })
    }

    /// The controllers this cgroup may hand to its children.
    pub(crate) fn controllers(&self) -> Result<Controllers> {
        self.read("cgroup.controllers")
            .map(|list| Controller::parse(&list))
    }

    /// The controllers this cgroup can give a new child without changes
    /// elsewhere: those it already enables, and the rest it may delegate if
    /// it can be emptied of processes once `sandbox` has moved out.
    pub(crate) fn offers(&self, sandbox: Option<Pid>) -> Result<Controllers> {
        let enabled = self.subtree_control()?;
        Ok(if matches!(self.occupancy(sandbox)?, Occupancy::Shared) {
            enabled
        } else {
            enabled | self.controllers()?
        })
    }

    fn subtree_control(&self) -> Result<Controllers> {
        self.read("cgroup.subtree_control")
            .map(|list| Controller::parse(&list))
    }

    /// Whether this process may manage the cgroup's subtree. Under systemd,
    /// that takes explicit delegation; ownership alone also covers cgroups
    /// the service manager keeps for itself. Elsewhere, ownership of the
    /// files that create children and move processes is the delegation.
    pub(crate) fn is_delegated(&self) -> bool {
        let dir = self.dir();
        if Path::new("/run/systemd/system").is_dir() {
            return ["trusted.delegate", "user.delegate"]
                .into_iter()
                .any(|name| matches!(xattr::get(&dir, name), Ok(Some(value)) if value == b"1"));
        }
        let euid = geteuid().as_raw();
        [
            dir.clone(),
            dir.join("cgroup.procs"),
            dir.join("cgroup.subtree_control"),
        ]
        .iter()
        .all(|path| {
            fs::metadata(path).is_ok_and(|meta| meta.uid() == euid)
                && access(path.as_path(), AccessFlags::W_OK).is_ok()
        })
    }

    /// This cgroup and its parent, where this process may manage the subtree.
    pub(crate) fn delegation_candidates(self) -> impl Iterator<Item = Self> {
        let parent = self.parent();
        iter::once(self).chain(parent).filter(Self::is_delegated)
    }

    /// Prefer the delegated cgroup offering the most requested controllers.
    pub(crate) fn delegation_point(self, wanted: Controllers, sandbox: Pid) -> Result<Self> {
        let name = self.name.clone();
        self.delegation_candidates()
            .filter_map(|candidate| {
                let offered = candidate.offers(Some(sandbox)).ok()?;
                Some((candidate, (wanted & !offered).len()))
            })
            .min_by_key(|(_, missing)| *missing)
            .map(|(candidate, _)| candidate)
            .with_context(|| format!("no delegation at {} or its parent", name.display()))
    }

    /// Enable controllers for this cgroup's children, which must not
    /// include a process other than the launcher.
    pub(crate) fn enable(&self, wanted: Controllers) -> Result<()> {
        let missing = wanted & !self.subtree_control()?;
        if missing.is_empty() {
            return Ok(());
        }
        let available = self.controllers()?;
        ensure!(
            available.contains(missing),
            "cgroup {} does not delegate the {} controller",
            self.name.display(),
            (missing & !available)
                .iter()
                .map(Controller::name)
                .collect::<Vec<_>>()
                .join(", ")
        );
        self.vacate()?;
        let mut request = String::new();
        for controller in missing {
            if !request.is_empty() {
                request.push(' ');
            }
            request.push('+');
            request.push_str(controller.name());
        }
        self.write("cgroup.subtree_control", &request)
            .with_context(|| format!("enable {request} in cgroup {}", self.name.display()))
    }

    /// Empty this cgroup of processes before it hands controllers to its
    /// children. The kernel refuses domain controllers otherwise, and turns
    /// the cgroup into a threaded root on threaded ones, which leaves its
    /// new children unable to hold processes. A launcher that is the only
    /// member moves into a `launcher` leaf. The root cgroup is exempt.
    fn vacate(&self) -> Result<()> {
        match self.occupancy(None)? {
            Occupancy::Exempt | Occupancy::Empty => Ok(()),
            Occupancy::Launcher(me) => self.child("launcher")?.admit(me),
            Occupancy::Shared => bail!(
                "cgroup {} has other processes, so it cannot enable controllers",
                self.name.display()
            ),
        }
    }

    /// The occupancy once `leaving` has moved out.
    fn occupancy(&self, leaving: Option<Pid>) -> Result<Occupancy> {
        if self.is_root() {
            return Ok(Occupancy::Exempt);
        }
        let me = getpid();
        let mut members = self.members()?;
        members.retain(|pid| Some(*pid) != leaving);
        Ok(match members.as_slice() {
            [] => Occupancy::Empty,
            [only] if *only == me => Occupancy::Launcher(me),
            _ => Occupancy::Shared,
        })
    }

    /// Whether this is the root of the hierarchy rather than of a cgroup
    /// namespace, which alone lacks `cgroup.type`.
    fn is_root(&self) -> bool {
        !self.file("cgroup.type").exists()
    }

    fn members(&self) -> Result<Vec<Pid>> {
        self.read("cgroup.procs")?
            .lines()
            .map(|line| {
                line.parse()
                    .map(Pid::from_raw)
                    .context("parse cgroup.procs")
            })
            .collect()
    }

    /// Create a child cgroup, or open it if it already exists.
    pub(crate) fn child(&self, name: &str) -> Result<Self> {
        let child = Self {
            name: self.name.join(name),
        };
        match fs::create_dir(child.dir()) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                Err(error).with_context(|| format!("create cgroup {}", child.name.display()))
            }
            _ => Ok(child),
        }
    }

    /// Move a process, but not threads it has already started elsewhere.
    pub(crate) fn admit(&self, pid: Pid) -> Result<()> {
        self.write("cgroup.procs", &pid.to_string())
            .with_context(|| format!("move {pid} into cgroup {}", self.name.display()))
    }

    pub(super) fn apply(&self, parent: &Self, limits: &ResourceLimits) {
        for (controller, value) in Controller::settings(limits) {
            let file = controller.file();
            if let Err(error) = parent
                .enable(controller.into())
                .and_then(|()| self.write(file, &value).map_err(Into::into))
            {
                tracing::warn!(%error, file, %value, "cannot set cgroup limit");
            }
        }
    }

    /// Confirm the kernel enforces each limit here, as a cgroup a service
    /// manager created may lack a controller it was asked to configure.
    pub(crate) fn verify(&self, limits: &ResourceLimits) -> Result<()> {
        // A service manager picks its own CPU period, so only check that a
        // quota exists there.
        for (controller, value) in Controller::settings(limits) {
            let file = controller.file();
            let actual = self.read(file)?;
            let actual = actual.trim_end();
            let enforced = match controller {
                Controller::Cpu => !actual.starts_with("max"),
                Controller::Memory | Controller::Pids => actual == value,
            };
            ensure!(
                enforced,
                "cgroup {} has {file} {actual}",
                self.name.display()
            );
        }
        Ok(())
    }

    /// Kill every process left in the cgroup and remove it, waiting at most
    /// `timeout` for the processes to exit.
    pub(crate) fn dispose(&self, timeout: Duration) -> Result<()> {
        match self.write("cgroup.kill", "1") {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(error).context("kill cgroup processes");
            }
            _ => {}
        }
        self.wait_until_empty(timeout)?;
        fs::remove_dir(self.dir()).with_context(|| format!("remove cgroup {}", self.name.display()))
    }

    fn wait_until_empty(&self, timeout: Duration) -> Result<()> {
        let mut events = File::open(self.file("cgroup.events")).context("open cgroup.events")?;
        let deadline = Instant::now() + timeout;
        loop {
            let mut text = String::new();
            events.rewind().context("rewind cgroup.events")?;
            events
                .read_to_string(&mut text)
                .context("read cgroup.events")?;
            if text.lines().any(|line| line == "populated 0") {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("cgroup {} still has processes", self.name.display());
            }
            let wait = PollTimeout::try_from(left).unwrap_or(PollTimeout::MAX);
            let mut fds = [PollFd::new(events.as_fd(), PollFlags::POLLPRI)];
            match poll(&mut fds, wait) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(error) => return Err(error).context("wait on cgroup.events"),
            }
        }
    }
}
