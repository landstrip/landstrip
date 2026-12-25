// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Transient scopes through the systemd service manager on the message bus.

use super::super::instance::InstanceName;
use super::cgroup::Cgroup;
use anyhow::{Context, Result, bail, ensure};
use debus::address::{Address, parse_address_list};
use debus::{Connection, Message, MessageType, Value};
use landstrip_sandbox::placement::Controllers;
use landstrip_sandbox::resources::ResourceLimits;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
use nix::unistd::{Pid, Uid, geteuid, getuid};
use std::cell::Cell;
use std::env;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

const DESTINATION: &str = "org.freedesktop.systemd1";
const PATH: &str = "/org/freedesktop/systemd1";
const INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const BUS_TIMEOUT: Duration = Duration::from_secs(5);
const JOB_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MESSAGE_SIZE: usize = 16 * 1024;

/// The system instance for root, or the calling user's service manager.
pub(super) struct ServiceManager {
    bus: Bus,
    owner: String,
    root: Cgroup,
}

impl ServiceManager {
    pub(super) fn connect() -> Result<Self> {
        ensure!(
            Path::new("/run/systemd/system").is_dir(),
            "systemd is not the init system"
        );
        let euid = geteuid();
        let mut bus = Bus::connect(euid).context("connect to the D-Bus broker")?;
        let reply = bus.daemon_call("GetNameOwner", DESTINATION)?;
        let [Value::String(owner)] = reply.body.as_slice() else {
            bail!("invalid GetNameOwner reply");
        };
        ensure!(
            owner.strip_prefix(':').is_some_and(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            }),
            "manager has no unique bus name"
        );
        let uid = bus.credential("GetConnectionUnixUser", owner)?;
        ensure!(uid == euid.as_raw(), "{DESTINATION} belongs to UID {uid}");
        let pid = bus.credential("GetConnectionUnixProcessID", owner)?;
        ensure!(pid != 0, "{DESTINATION} has no visible PID");
        ensure!(!euid.is_root() || pid == 1, "system manager has PID {pid}");
        let pid = Pid::from_raw(i32::try_from(pid).context("manager PID is out of range")?);

        // The manager runs in the init.scope leaf of the subtree it manages.
        let process = Cgroup::of_process(pid)?;
        let root = match process.name().file_name() {
            Some(leaf) if leaf == "init.scope" => process.parent().unwrap_or(process),
            _ => process,
        };
        Ok(Self {
            bus,
            owner: owner.to_owned(),
            root,
        })
    }

    /// The controllers the manager can enable for its units.
    pub(super) fn controllers(&self) -> Result<Controllers> {
        self.root.controllers()
    }

    /// Start a transient scope holding `init` and check its cgroup limits.
    pub(super) fn start_scope(
        mut self,
        name: &InstanceName,
        init: Pid,
        limits: Option<&ResourceLimits>,
    ) -> Result<Cgroup> {
        let unit = name.scope();
        self.start_job(&unit, init, limits)
            .with_context(|| format!("start systemd scope {unit}"))?;

        let cgroup = Cgroup::of_process(init)?;
        ensure!(
            self.root.encloses(&cgroup)
                && cgroup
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

    fn start_job(&mut self, unit: &str, init: Pid, limits: Option<&ResourceLimits>) -> Result<()> {
        let args = scope_args(unit, init, limits)?;
        self.bus.deadline.set(Instant::now() + BUS_TIMEOUT);
        let rule = format!(
            "type='signal',sender='{}',path='{PATH}',interface='{INTERFACE}',member='JobRemoved',arg2='{unit}'",
            self.owner
        );
        self.bus.daemon_call("AddMatch", &rule)?;
        self.bus
            .call(&self.owner, PATH, INTERFACE, "Subscribe", vec![])?;
        // Blocking calls queue signals received before the method reply.
        let reply = self
            .bus
            .call(&self.owner, PATH, INTERFACE, "StartTransientUnit", args)?;
        let [Value::ObjectPath(job)] = reply.body.as_slice() else {
            bail!("invalid StartTransientUnit reply");
        };

        self.bus.deadline.set(Instant::now() + JOB_TIMEOUT);
        loop {
            time_left(self.bus.deadline.get()).context("wait for JobRemoved")?;
            let message = self
                .bus
                .connection
                .receive()
                .context("receive JobRemoved")?;
            let header = &message.header;
            if header.message_type != Some(MessageType::Signal)
                || header.sender.as_deref() != Some(&self.owner)
                || header.path.as_deref() != Some(PATH)
                || header.interface.as_deref() != Some(INTERFACE)
                || header.member.as_deref() != Some("JobRemoved")
            {
                continue;
            }
            let [
                Value::U32(_),
                Value::ObjectPath(path),
                Value::String(name),
                Value::String(result),
            ] = message.body.as_slice()
            else {
                bail!("invalid JobRemoved signal");
            };
            if path == job && name == unit {
                ensure!(
                    result == "done",
                    "systemd job for {unit} ended with {result}"
                );
                return Ok(());
            }
        }
    }
}

fn scope_args(unit: &str, init: Pid, limits: Option<&ResourceLimits>) -> Result<Vec<Value>> {
    let pid = u32::try_from(init.as_raw()).context("sandbox PID is negative")?;
    ensure!(pid != 0, "sandbox PID is zero");
    let property = |name: &str, value| {
        Value::Struct(vec![
            Value::String(name.into()),
            Value::Variant(Box::new(value)),
        ])
    };
    let mut properties = vec![
        property("Description", Value::String("landstrip sandbox".into())),
        property("CollectMode", Value::String("inactive-or-failed".into())),
        property("PIDs", Value::array("au", vec![Value::U32(pid)])?),
    ];
    if let Some(limits) = limits {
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
                .map(|(name, value)| property(name, Value::U64(value))),
        );
    }
    Ok(vec![
        Value::String(unit.into()),
        Value::String("fail".into()),
        Value::array("a(sv)", properties)?,
        Value::array("a(sa(sv))", vec![])?,
    ])
}

struct Bus {
    connection: Connection<DeadlineStream>,
    deadline: Rc<Cell<Instant>>,
}

impl Bus {
    fn connect(euid: Uid) -> Result<Self> {
        let deadline = Rc::new(Cell::new(Instant::now() + BUS_TIMEOUT));
        let (socket, guid) = bus_socket(euid, deadline.get())?;
        let mut stream = DeadlineStream {
            socket,
            deadline: Rc::clone(&deadline),
        };
        // This local transport uses EXTERNAL only and does not pass descriptors.
        let uid = hex::encode(getuid().to_string());
        write!(stream, "\0AUTH EXTERNAL {uid}\r\n")?;
        let mut reply = [0; 37];
        stream
            .read_exact(&mut reply)
            .context("read EXTERNAL reply")?;
        ensure!(
            reply.starts_with(b"OK ")
                && reply.ends_with(b"\r\n")
                && reply[3..35].iter().all(u8::is_ascii_hexdigit),
            "D-Bus EXTERNAL authentication failed"
        );
        ensure!(
            guid.is_none_or(|guid| guid.as_bytes() == &reply[3..35]),
            "D-Bus server GUID does not match the address"
        );
        stream.write_all(b"BEGIN\r\n")?;

        let mut bus = Self {
            connection: Connection::new(stream),
            deadline,
        };
        bus.connection.set_max_message_size(MAX_MESSAGE_SIZE);
        bus.call(BUS_NAME, BUS_PATH, BUS_NAME, "Hello", vec![])?;
        Ok(bus)
    }

    fn call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        method: &str,
        args: Vec<Value>,
    ) -> Result<Message> {
        let reply = self
            .connection
            .call(Some(destination), path, Some(interface), method, args)
            .with_context(|| format!("call {method}"))?;
        ensure!(
            reply.header.sender.as_deref() == Some(destination),
            "unexpected sender of {method} reply"
        );
        Ok(reply)
    }

    fn daemon_call(&mut self, method: &str, arg: &str) -> Result<Message> {
        self.call(
            BUS_NAME,
            BUS_PATH,
            BUS_NAME,
            method,
            vec![Value::String(arg.into())],
        )
    }

    fn credential(&mut self, method: &str, owner: &str) -> Result<u32> {
        match self.daemon_call(method, owner)?.body.as_slice() {
            [Value::U32(value)] => Ok(*value),
            _ => bail!("invalid {method} reply"),
        }
    }
}

fn bus_socket(euid: Uid, deadline: Instant) -> Result<(UnixStream, Option<String>)> {
    let (var, default) = if euid.is_root() {
        (
            "DBUS_SYSTEM_BUS_ADDRESS",
            "/var/run/dbus/system_bus_socket".into(),
        )
    } else {
        let dir = env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{euid}"));
        ("DBUS_SESSION_BUS_ADDRESS", format!("{dir}/bus"))
    };
    let value = match env::var(var) {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => {
            return Ok((connect_socket(UnixAddr::new(default.as_str())?)?, None));
        }
        Err(error) => return Err(error).with_context(|| format!("read {var}")),
    };
    let mut last_error = None;
    for entry in value.split(';').filter(|entry| !entry.is_empty()) {
        time_left(deadline)?;
        let addresses = parse_address_list(entry).with_context(|| format!("parse {var}"))?;
        let addr = match addresses.as_slice() {
            [Address::UnixPath(path)] => UnixAddr::new(path.as_str()),
            [Address::UnixAbstract(name)] => UnixAddr::new_abstract(name.as_bytes()),
            _ => continue,
        };
        match addr.map_err(io::Error::from).and_then(connect_socket) {
            Ok(socket) => {
                let guid = entry.split_once(':').and_then(|(_, fields)| {
                    fields
                        .split(',')
                        .find_map(|field| field.strip_prefix("guid="))
                });
                return Ok((socket, guid.map(str::to_owned)));
            }
            Err(cause) => last_error = Some((entry, cause)),
        }
    }
    match last_error {
        Some((entry, cause)) => Err(cause).with_context(|| format!("connect to {entry}")),
        None => bail!("{var} has no local Unix socket address"),
    }
}

fn connect_socket(addr: UnixAddr) -> io::Result<UnixStream> {
    // A nonblocking connect fails immediately if the listener's queue is full.
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    connect(fd.as_raw_fd(), &addr)?;
    let socket = UnixStream::from(fd);
    socket.set_nonblocking(false)?;
    Ok(socket)
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

/// Apply one deadline across all partial reads and writes in a bus operation.
struct DeadlineStream {
    socket: UnixStream,
    deadline: Rc<Cell<Instant>>,
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(time_left(self.deadline.get())?))?;
        self.socket.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(time_left(self.deadline.get())?))?;
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
