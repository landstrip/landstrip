// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Transient scopes through the systemd service manager on the message
//! bus.

use super::super::instance::InstanceName;
use super::cgroup::{Cgroup, Controllers};
use crate::policy::resources::ResourceLimits;
use anyhow::{Context, Result, bail, ensure};
use futures_core::Stream;
use nix::unistd::{Pid, Uid, geteuid};
use std::future::poll_fn;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;
use zbus::conn::Builder;
use zbus::message::Type as MessageType;
use zbus::{Connection, MatchRule, MessageStream, OwnedObjectPath, Variant};

const DESTINATION: &str = "org.freedesktop.systemd1";
const PATH: &str = "/org/freedesktop/systemd1";
const INTERFACE: &str = "org.freedesktop.systemd1.Manager";
/// How long the manager may take to start a scope.
const JOB_TIMEOUT: Duration = Duration::from_secs(5);

/// The service manager of the calling user: the system instance on the
/// system bus for root, the user instance on the session bus otherwise.
///
/// The private socket of the manager needs no bus daemon, but the manager
/// stamps its messages there with a well-known sender name, which zbus
/// rejects because it accepts only unique names as senders.
pub(super) struct ServiceManager {
    connection: Connection,
    /// The cgroup whose subtree the manager hands out to its units.
    root: Cgroup,
}

impl ServiceManager {
    pub(super) fn connect() -> Result<Self> {
        ensure!(
            Path::new("/run/systemd/system").is_dir(),
            "systemd is not the init system"
        );
        let euid = geteuid();
        let (bus, builder) = if euid.is_root() {
            ("system bus", Builder::system())
        } else {
            ("session bus", Builder::session())
        };
        let (connection, owner) = zbus::block_on(async {
            let connection = builder
                .build()
                .await
                .with_context(|| format!("connect to the {bus}"))?;
            let owner = BusOwner::query(&connection)
                .await
                .with_context(|| format!("find {DESTINATION} on the {bus}"))?;
            anyhow::Ok((connection, owner))
        })?;
        ensure!(
            owner.uid == euid,
            "{DESTINATION} on the {bus} belongs to UID {}",
            owner.uid
        );
        // The manager runs in the init.scope leaf of the subtree it manages.
        let process = Cgroup::of_process(owner.pid)?;
        let root = match process.name().file_name() {
            Some(leaf) if leaf == "init.scope" => process.parent().unwrap_or(process),
            _ => process,
        };
        Ok(Self { connection, root })
    }

    /// The controllers the manager can enable for its units.
    pub(super) fn controllers(&self) -> Result<Controllers> {
        self.root.controllers()
    }

    /// Start a transient scope holding `init` and confirm that the kernel
    /// enforces `limits` there.
    pub(super) fn start_scope(
        self,
        name: &InstanceName,
        init: Pid,
        limits: Option<&ResourceLimits>,
    ) -> Result<Cgroup> {
        let unit = name.scope();
        zbus::block_on(async {
            let job = ScopeRequest {
                unit: &unit,
                init,
                limits,
            }
            .submit(&self.connection)
            .await?;
            let runtime = zruntime::SharedRuntime::current().context("open D-Bus runtime")?;
            runtime
                .timeout(JOB_TIMEOUT, job.finish())
                .await
                .with_context(|| format!("wait for systemd to start {unit}"))?
        })?;

        let cgroup = Cgroup::of_process(init)?;
        ensure!(
            cgroup
                .name()
                .file_name()
                .is_some_and(|leaf| leaf == unit.as_str()),
            "systemd placed the sandbox in {}, not {unit}",
            cgroup.name().display()
        );
        if let Some(limits) = limits
            && let Err(error) = cgroup.verify(limits)
        {
            tracing::warn!(%error, "cannot verify systemd resource limits");
        }
        Ok(cgroup)
    }
}

/// The process that owns the manager's name on the bus.
struct BusOwner {
    uid: Uid,
    pid: Pid,
}

impl BusOwner {
    async fn query(connection: &Connection) -> Result<Self> {
        let uid = Self::credential(connection, "GetConnectionUnixUser").await?;
        let pid = Self::credential(connection, "GetConnectionUnixProcessID").await?;
        Ok(Self {
            uid: Uid::from_raw(uid),
            pid: Pid::from_raw(i32::try_from(pid).context("manager PID is out of range")?),
        })
    }

    async fn credential(connection: &Connection, method: &str) -> Result<u32> {
        connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                method,
                &(DESTINATION,),
            )
            .await
            .with_context(|| format!("call {method}"))?
            .body()
            .deserialize()
            .with_context(|| format!("parse {method} reply"))
    }
}

/// A `StartTransientUnit` call for one scope.
struct ScopeRequest<'a> {
    unit: &'a str,
    init: Pid,
    limits: Option<&'a ResourceLimits>,
}

impl ScopeRequest<'_> {
    fn properties(&self) -> Result<Vec<(&'static str, Variant<'_>)>> {
        let pid = u32::try_from(self.init.as_raw()).context("sandbox PID is negative")?;
        let mut properties = vec![
            ("Description", Variant::from("landstrip sandbox")),
            ("CollectMode", Variant::from("inactive-or-failed")),
            ("PIDs", Variant::from(vec![pid])),
        ];
        if let Some(limits) = self.limits {
            let settings = [
                limits.memory.map(|m| ("MemoryMax", m.bytes())),
                limits
                    .cpu
                    .map(|c| ("CPUQuotaPerSecUSec", c.quota_per_second_us())),
                limits.pids.map(|p| ("TasksMax", p.count())),
            ];
            properties.extend(
                settings
                    .into_iter()
                    .flatten()
                    .map(|(name, value)| (name, Variant::from(value))),
            );
        }
        Ok(properties)
    }

    /// Ask for the scope and return its job, subscribing to job signals
    /// first so the completion cannot be missed.
    async fn submit(self, connection: &Connection) -> Result<PendingJob> {
        let rule = MatchRule::builder()
            .msg_type(MessageType::Signal)
            .sender(DESTINATION)
            .path(PATH)
            .interface(INTERFACE)
            .member("JobRemoved")
            .build()
            .context("build JobRemoved match rule")?;
        let messages = MessageStream::for_match_rule(rule, connection, None)
            .await
            .context("match JobRemoved signals")?;
        connection
            .call_method(Some(DESTINATION), PATH, Some(INTERFACE), "Subscribe", &())
            .await
            .context("subscribe to service manager signals")?;
        let auxiliary: Vec<(&str, Vec<(&str, Variant<'_>)>)> = Vec::new();
        let reply = connection
            .call_method(
                Some(DESTINATION),
                PATH,
                Some(INTERFACE),
                "StartTransientUnit",
                &(self.unit, "fail", self.properties()?, auxiliary),
            )
            .await
            .with_context(|| format!("start {}", self.unit))?;
        let job = reply
            .body()
            .deserialize::<OwnedObjectPath>()
            .context("parse StartTransientUnit reply")?;
        Ok(PendingJob { job, messages })
    }
}

/// A queued job whose `JobRemoved` signal reports its result.
struct PendingJob {
    job: OwnedObjectPath,
    messages: MessageStream,
}

impl PendingJob {
    async fn finish(mut self) -> Result<()> {
        loop {
            let message = poll_fn(|cx| Pin::new(&mut self.messages).poll_next(cx))
                .await
                .context("service manager closed the connection")?
                .context("receive service manager signal")?;
            let (_, job, unit, result): (u32, OwnedObjectPath, String, String) =
                message.body().deserialize().context("parse JobRemoved")?;
            if job != self.job {
                continue;
            }
            if result != "done" {
                bail!("systemd job for {unit} ended with {result}");
            }
            return Ok(());
        }
    }
}
