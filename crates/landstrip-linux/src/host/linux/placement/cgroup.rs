// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! cgroup v2 directories under the unified hierarchy.

use anyhow::{Context, Result, bail, ensure};
use landstrip_sandbox::placement::{Controller, ControllerNames, Controllers};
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

/// Resource limits mapped onto cgroup controllers.
pub trait CgroupLimits {
    /// Returns the controllers required by the configured limits.
    fn controllers(&self) -> Controllers;
}

impl CgroupLimits for ResourceLimits {
    fn controllers(&self) -> Controllers {
        [
            self.cpu.map(|_| Controller::Cpu),
            self.memory.map(|_| Controller::Memory),
            self.pids.map(|_| Controller::Pids),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// The names and files of a controller in the cgroup file system.
trait ControllerFiles: Sized {
    fn parse(list: &str) -> Controllers;
    fn name(self) -> &'static str;
    fn file(self) -> &'static str;
    fn settings(limits: &ResourceLimits) -> impl Iterator<Item = (Self, String)>;
    fn cpu_max(limit: CpuLimit) -> String;
}

impl ControllerFiles for Controller {
    fn parse(list: &str) -> Controllers {
        list.split_whitespace()
            .filter_map(|name| name.parse::<Self>().ok())
            .collect()
    }

    fn name(self) -> &'static str {
        self.into()
    }

    fn file(self) -> &'static str {
        match self {
            Self::Cpu => "cpu.max",
            Self::Memory => "memory.max",
            Self::Pids => "pids.max",
        }
    }

    fn settings(limits: &ResourceLimits) -> impl Iterator<Item = (Self, String)> {
        [
            limits.memory.map(|m| (Self::Memory, m.bytes().to_string())),
            limits.pids.map(|p| (Self::Pids, p.count().to_string())),
            limits.cpu.map(|c| (Self::Cpu, Self::cpu_max(c))),
        ]
        .into_iter()
        .flatten()
    }

    fn cpu_max(limit: CpuLimit) -> String {
        let period = cpu_period_us(limit);
        let quota = limit.quota_per_second_us() / (1_000_000 / period);
        format!("{quota} {period}")
    }
}

/// Use the default 100 ms period only if the quota is exact and at least 1 ms.
pub(super) fn cpu_period_us(limit: CpuLimit) -> u64 {
    let quota = limit.quota_per_second_us();
    if quota >= 10_000 && quota.is_multiple_of(10) {
        100_000
    } else {
        1_000_000
    }
}

fn matches_cpu_max(actual: &str, limit: CpuLimit) -> bool {
    let Some((quota, period)) = actual.split_once(' ') else {
        return false;
    };
    let (Ok(quota), Ok(period)) = (quota.parse::<u64>(), period.parse::<u64>()) else {
        return false;
    };
    period != 0
        && u128::from(quota) * 1_000_000
            == u128::from(limit.quota_per_second_us()) * u128::from(period)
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
pub struct Usage {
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
pub struct Cgroup {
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
    ///
    /// # Errors
    ///
    /// Returns an error when the unified hierarchy is absent or the process
    /// membership cannot be read.
    pub fn current() -> Result<Self> {
        Self::of_file(Path::new("/proc/self/cgroup"))
    }

    /// The cgroup a process belongs to.
    ///
    /// # Errors
    ///
    /// Returns an error when the unified hierarchy is absent or the process
    /// membership cannot be read.
    pub fn of_process(pid: Pid) -> Result<Self> {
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
            name.starts_with('/')
                && !name.ends_with(" (deleted)")
                && !Path::new(name)
                    .components()
                    .any(|part| part == Component::ParentDir),
            "process cgroup {name} is not reachable"
        );
        Ok(Self { name: name.into() })
    }

    /// Returns the path relative to the cgroup root.
    #[must_use]
    pub fn name(&self) -> &Path {
        &self.name
    }

    /// Whether `other` is this cgroup or one below it.
    #[must_use]
    pub fn encloses(&self, other: &Self) -> bool {
        other.name.starts_with(&self.name)
    }

    /// What the subtree has used, as far as its controllers account for it.
    #[must_use]
    pub fn usage(&self) -> Usage {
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

    /// Returns the parent cgroup, if this is not the hierarchy root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.name.parent().map(|name| Self { name: name.into() })
    }

    /// The controllers this cgroup may hand to its children.
    ///
    /// # Errors
    ///
    /// Returns an error when `cgroup.controllers` cannot be read.
    pub fn controllers(&self) -> Result<Controllers> {
        self.read("cgroup.controllers")
            .map(|list| Controller::parse(&list))
    }

    /// The controllers this cgroup can give a new child without changes
    /// elsewhere: those it already enables, and the rest it may delegate if
    /// it can be emptied of processes once `sandbox` has moved out.
    ///
    /// # Errors
    ///
    /// Returns an error when the cgroup's subtree control or occupancy cannot
    /// be read.
    pub fn offers(&self, sandbox: Option<Pid>) -> Result<Controllers> {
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
    #[must_use]
    pub fn is_delegated(&self) -> bool {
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
    pub fn delegation_candidates(self) -> impl Iterator<Item = Self> {
        let parent = self.parent();
        iter::once(self).chain(parent).filter(Self::is_delegated)
    }

    /// Selects a delegated subtree offering every requested controller.
    ///
    /// # Errors
    ///
    /// Returns an error if neither candidate can enforce all limits.
    pub fn delegation_point(
        self,
        wanted: Controllers,
        sandbox: Pid,
    ) -> Result<(Self, Controllers)> {
        let mut reason = format!(
            "no cgroup v2 delegation at {} or its parent",
            self.name.display()
        );
        for candidate in self.delegation_candidates() {
            let offered = candidate.offers(Some(sandbox))?;
            if offered.contains(wanted) {
                return Ok((candidate, offered));
            }
            reason = format!(
                "cgroup {} lacks required controllers: {}",
                candidate.name.display(),
                ControllerNames(wanted & !offered)
            );
        }
        bail!(reason)
    }

    /// Enables controllers for this cgroup's children, which must not include
    /// a process other than the launcher.
    ///
    /// # Errors
    ///
    /// Returns an error when the controllers are unavailable, other processes
    /// prevent enabling them, or writing `cgroup.subtree_control` fails.
    pub fn enable(&self, wanted: Controllers) -> Result<()> {
        let missing = wanted & !self.subtree_control()?;
        if missing.is_empty() {
            return Ok(());
        }
        let available = self.controllers()?;
        ensure!(
            available.contains(missing),
            "cgroup {} lacks required controllers: {}",
            self.name.display(),
            ControllerNames(missing & !available)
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
            Occupancy::Launcher(me) => {
                let launcher = Self {
                    name: self.name.join("launcher"),
                };
                match fs::create_dir(launcher.dir()) {
                    Ok(()) => launcher.admit(me).inspect_err(|_| {
                        if let Err(error) = fs::remove_dir(launcher.dir()) {
                            tracing::warn!(%error, "remove launcher cgroup");
                        }
                    }),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        launcher.admit(me)
                    }
                    Err(error) => Err(error).context("create launcher cgroup"),
                }
            }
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

    /// Before the launch gate opens, only init may occupy the job cgroup.
    pub(super) fn verify_init(&self, init: Pid) -> Result<()> {
        ensure!(
            self.members()? == [init],
            "expected only init {init} in cgroup {}",
            self.name.display()
        );
        Ok(())
    }

    /// Creates a new child cgroup without taking ownership of an existing one.
    ///
    /// # Errors
    ///
    /// Returns an error when the child directory cannot be created.
    pub fn child(&self, name: &str) -> Result<Self> {
        let child = Self {
            name: self.name.join(name),
        };
        fs::create_dir(child.dir())
            .with_context(|| format!("create cgroup {}", child.name.display()))?;
        Ok(child)
    }

    /// Moves a process and confirms its cgroup v2 membership.
    ///
    /// # Errors
    ///
    /// Returns an error when the move or membership check fails.
    pub fn admit(&self, pid: Pid) -> Result<()> {
        self.write("cgroup.procs", &pid.to_string())
            .with_context(|| format!("move {pid} into cgroup {}", self.name.display()))?;
        ensure!(
            Self::of_process(pid)? == *self,
            "process {pid} did not enter cgroup {}",
            self.name.display()
        );
        Ok(())
    }

    /// Enables and applies all configured limits.
    ///
    /// # Errors
    ///
    /// Returns an error if a controller cannot be enabled or a write fails.
    pub fn apply(&self, parent: &Self, limits: &ResourceLimits) -> Result<()> {
        parent.enable(limits.controllers())?;
        for (controller, value) in Controller::settings(limits) {
            let file = controller.file();
            self.write(file, &value)
                .with_context(|| format!("set {} to {value}", self.file(file).display()))?;
        }
        Ok(())
    }

    /// Confirms the kernel enforces each limit here, as a cgroup a service
    /// manager created may lack a controller it was asked to configure.
    ///
    /// # Errors
    ///
    /// Returns an error when a limit file cannot be read or a configured limit
    /// is not enforced.
    pub fn verify(&self, limits: &ResourceLimits) -> Result<()> {
        for (controller, value) in Controller::settings(limits) {
            let file = controller.file();
            let actual = self.read(file)?;
            let actual = actual.trim_end();
            let enforced = match controller {
                Controller::Cpu => limits.cpu.is_some_and(|cpu| matches_cpu_max(actual, cpu)),
                Controller::Memory | Controller::Pids => actual == value,
            };
            ensure!(
                enforced,
                "cgroup {} has {file} {actual}, expected {value}",
                self.name.display()
            );
        }
        Ok(())
    }

    /// Kills every process left in the cgroup and removes it, waiting at most
    /// `timeout` for the processes to exit.
    ///
    /// # Errors
    ///
    /// Returns an error when killing processes, waiting for emptiness, or
    /// removing the directory fails.
    pub fn dispose(&self, timeout: Duration) -> Result<()> {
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
