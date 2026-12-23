// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
use super::context::PolicyDelivery;
use super::context::{ResponderMode, RunSpec, SandboxContext};
use super::machine::sandbox;
use super::probe::{NetProbe, Probe, ProbeOutcome};
use super::state::SandboxState;
use anyhow::{Context, ensure};
use fastrand::Rng;
use serde_json::{Value, json};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::Path;
use std::time::Duration;

sandbox! {
    Network, 6,
    tcp_mediation,
    udp_and_msghdr,
    unix_and_abstract_socket,
    #[cfg(target_os = "linux")]
    supervisor_and_dbus,
}

impl Network {
    fn tcp_mediation(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").context("bind proxy listener")?;
        let other_listener = TcpListener::bind("127.0.0.1:0").context("bind other listener")?;
        let proxy_addr = proxy_listener.local_addr().context("proxy addr")?;
        let other_addr = other_listener.local_addr().context("other addr")?;
        Self::tcp_denied(state, &other_listener)?;
        let conn_other = Probe::from(NetProbe::TcpConnect { addr: other_addr });

        let proxy_pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "httpProxyPort": proxy_addr.port() }
        })];
        ensure!(
            state.probe(&proxy_pol, NetProbe::TcpConnect { addr: proxy_addr })?
                == ProbeOutcome::Allowed,
            "httpProxyPort must allow connecting to configured loopback port"
        );
        proxy_listener.set_nonblocking(true)?;
        let (mut stream, _) = proxy_listener.accept().context("accept proxy connection")?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut buf = [0; 4];
        stream.read_exact(&mut buf)?;
        ensure!(&buf == b"ping");

        ensure!(
            state.probe(&proxy_pol, conn_other)? == ProbeOutcome::Denied,
            "httpProxyPort must reject unconfigured loopback port"
        );

        let local_pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowLocalBinding": true }
        })];
        ensure!(
            state.probe(&local_pol, NetProbe::TcpBind)? == ProbeOutcome::Allowed,
            "allowLocalBinding must permit loopback TCP bind"
        );
        drop(other_listener);
        Ok(())
    }

    fn udp_and_msghdr(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        let deny_pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": {}
        })];
        ensure!(
            state.probe(&deny_pol, NetProbe::UdpBind)? == ProbeOutcome::Denied,
            "UDP bind should be denied with EACCES/EPERM/EAFNOSUPPORT under default policy"
        );

        #[cfg(target_os = "linux")]
        {
            let allow_pol = [json!({
                "filesystem": { "allowRead": ["/"] },
                "network": { "allowNetwork": true }
            })];
            for (policy, expected) in [
                (&deny_pol, ProbeOutcome::Denied),
                (&allow_pol, ProbeOutcome::Allowed),
            ] {
                ensure!(
                    state.probe(policy, NetProbe::Netlink)? == expected,
                    "netlink socket creation"
                );
            }
        }

        let local_pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowLocalBinding": true }
        })];
        ensure!(
            state.probe(&local_pol, NetProbe::UdpLoopbackEcho)? == ProbeOutcome::Allowed,
            "loopback UDP must succeed under allowLocalBinding"
        );
        ensure!(
            state.probe(&local_pol, NetProbe::UdpMsghdr)? == ProbeOutcome::Allowed,
            "vectored sendmsg/recvmsg header semantics failed"
        );
        let remote = NetProbe::UdpSend {
            addr: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9),
        };
        ensure!(
            state.probe(&local_pol, remote)? == ProbeOutcome::Denied,
            "remote UDP send must fail under allowLocalBinding"
        );
        Ok(())
    }

    fn unix_and_abstract_socket(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        use std::os::unix::net::UnixListener;

        let sock_dir = state.root().join("writable/s");
        std::fs::create_dir_all(&sock_dir)?;
        let sock_path = sock_dir.join("a.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).context("bind unix sock")?;

        let deny_pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": {}
        })];
        let connect = Probe::from(NetProbe::UnixConnect {
            path: sock_path.clone(),
        });
        let mut deny_spec = RunSpec::worker(state.root(), &deny_pol, &connect, &state.ctx)?;
        deny_spec.responder = ResponderMode::ObserveFd;
        ensure!(
            ProbeOutcome::try_from(&state.ctx.execute(&deny_spec)?).context("deny unix connect")?
                == ProbeOutcome::Denied,
            "Unix connect must fail without allowUnixSockets"
        );

        let allow_pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": {
                "allowUnixSockets": [sock_path]
            }
        })];
        ensure!(
            state.probe(&allow_pol, connect)? == ProbeOutcome::Allowed,
            "Unix connect must succeed when listed in allowUnixSockets"
        );
        listener
            .set_nonblocking(true)
            .context("nonblocking Unix listener")?;
        let (mut stream, _) = listener.accept().context("accept Unix connection")?;
        stream
            .set_nonblocking(true)
            .context("nonblocking Unix stream")?;
        let mut buf = [0; 7];
        stream.read_exact(&mut buf).context("read Unix stream")?;
        ensure!(&buf == b"unix-hi");

        let bind_sock = sock_dir.join("b.sock");
        let bind_allow = if cfg!(target_os = "macos") {
            &bind_sock
        } else {
            &sock_dir
        };
        let bind_pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": {
                "allowUnixSockets": [bind_allow]
            }
        })];
        ensure!(
            state.probe(&bind_pol, NetProbe::UnixBind { path: bind_sock })?
                == ProbeOutcome::Allowed,
            "Unix bind must succeed inside an allowed Unix socket path"
        );

        Self::unix_datagram(state, &sock_dir, &deny_pol).context("Unix datagram")?;
        #[cfg(target_os = "linux")]
        Self::abstract_socket_unreachable(state)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn supervisor_and_dbus(state: &mut SandboxState, _rng: &mut Rng) -> anyhow::Result<()> {
        use std::os::unix::net::UnixListener;

        let rt_dir = state.root().join("rt");
        let systemd_dir = rt_dir.join("systemd");
        let app_dir = rt_dir.join("app");
        std::fs::create_dir_all(&systemd_dir)?;
        std::fs::create_dir_all(&app_dir)?;

        let priv_sock = systemd_dir.join("private");
        let sneaky_link = app_dir.join("sneaky_private");
        let _ = std::fs::remove_file(&priv_sock);
        let _ = std::fs::remove_file(&sneaky_link);
        let _srv = UnixListener::bind(&priv_sock).context("bind systemd private")?;
        std::fs::hard_link(&priv_sock, &sneaky_link)?;

        let rt_s = rt_dir.to_string_lossy();
        for target_sock in [&priv_sock, &sneaky_link] {
            let pol = [json!({
                "filesystem": { "allowRead": ["/"] },
                "network": { "allowUnixSockets": [priv_sock, app_dir] }
            })];
            let connect = Probe::from(NetProbe::UnixConnect {
                path: target_sock.clone(),
            });
            let env_vars = [("XDG_RUNTIME_DIR", rt_s.as_ref())];
            let mut spec = RunSpec::worker(state.root(), &pol, &connect, &state.ctx)?;
            spec.responder = ResponderMode::GrantAllow;
            spec.env_overrides = &env_vars;
            spec.timeout = Duration::from_secs(10);
            let res = state.ctx.execute(&spec)?;
            ensure!(
                ProbeOutcome::try_from(&res).context("systemd private connect")?
                    == ProbeOutcome::Denied,
                "systemd private socket must remain terminal even via hardlink"
            );
            ensure!(
                !res.has_query(),
                "systemd private socket must never emit interactive query"
            );
        }
        Self::verify_dbus_proxy_if_available(state, &rt_dir)?;
        Ok(())
    }

    /// Unix datagrams reach a host socket only when its path is allowed.
    fn unix_datagram(
        state: &SandboxState,
        sock_dir: &Path,
        deny_pol: &[Value],
    ) -> anyhow::Result<()> {
        use std::os::unix::net::UnixDatagram;

        let dgram_path = sock_dir.join("d.sock");
        let _ = std::fs::remove_file(&dgram_path);
        let dgram = UnixDatagram::bind(&dgram_path).context("bind dgram")?;
        dgram.set_nonblocking(true).context("nonblocking dgram")?;
        let sendto = Probe::from(NetProbe::UnixSendTo {
            path: dgram_path.clone(),
        });
        let mut dgram_deny = RunSpec::worker(state.root(), deny_pol, &sendto, &state.ctx)?;
        dgram_deny.responder = ResponderMode::ObserveFd;
        ensure!(
            ProbeOutcome::try_from(&state.ctx.execute(&dgram_deny)?).context("deny unix sendto")?
                == ProbeOutcome::Denied,
            "Unix datagram sendto must fail without allowUnixSockets"
        );
        let mut buf = [0_u8; 7];
        ensure!(
            dgram.recv(&mut buf).is_err(),
            "refused Unix datagram must not reach the host socket"
        );
        let dgram_pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": {
                "allowUnixSockets": [dgram_path]
            }
        })];
        ensure!(
            state.probe(&dgram_pol, sendto)? == ProbeOutcome::Allowed,
            "Unix datagram sendto must succeed when listed in allowUnixSockets"
        );
        ensure!(dgram.recv(&mut buf).context("receive Unix datagram")? == 7);
        ensure!(&buf == b"unix-dg");
        Ok(())
    }

    /// A host abstract Unix socket stays unreachable from the sandbox.
    #[cfg(target_os = "linux")]
    fn abstract_socket_unreachable(state: &SandboxState) -> anyhow::Result<()> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};

        let abs_name = format!("ls-abs-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(abs_name.as_bytes()).context("abstract addr")?;
        let _abs_listener = UnixListener::bind_addr(&addr).context("bind abstract")?;
        let unrestricted_unix = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowAllUnixSockets": true }
        })];
        ensure!(
            state.probe(
                &unrestricted_unix,
                NetProbe::AbstractConnect { name: abs_name }
            )? == ProbeOutcome::Denied,
            "host abstract Unix socket must stay unreachable inside sandbox"
        );
        Ok(())
    }

    /// TCP bind, connect and Fast Open fail under the default network policy.
    fn tcp_denied(state: &SandboxState, other_listener: &TcpListener) -> anyhow::Result<()> {
        let other_addr = other_listener.local_addr().context("other addr")?;
        let deny_pol = [json!({
            "filesystem": { "allowRead": ["/"] },
            "network": {}
        })];
        ensure!(
            state.probe(&deny_pol, NetProbe::TcpBind)? == ProbeOutcome::Denied,
            "TCP bind should fail under default network policy"
        );

        let conn_other = Probe::from(NetProbe::TcpConnect { addr: other_addr });
        let mut deny_conn_spec = RunSpec::worker(state.root(), &deny_pol, &conn_other, &state.ctx)?;
        deny_conn_spec.responder = ResponderMode::ObserveFd;
        let deny_conn_res = state.ctx.execute(&deny_conn_spec)?;
        ensure!(
            ProbeOutcome::try_from(&deny_conn_res).context("deny tcp connect")?
                == ProbeOutcome::Denied,
            "TCP connect must fail under DenyAll"
        );
        if cfg!(target_os = "linux") {
            ensure!(
                deny_conn_res.has_network_event(),
                "expected NETWORK_DENIED monitor on Linux TCP denial: traps={:?}",
                deny_conn_res.traps
            );
            ensure!(deny_conn_res.stderr.is_empty());
        }
        #[cfg(target_os = "linux")]
        {
            let fastopen = Probe::from(NetProbe::TcpFastOpen { addr: other_addr });
            let mut spec = RunSpec::worker(state.root(), &deny_pol, &fastopen, &state.ctx)?;
            spec.responder = ResponderMode::ObserveFd;
            let res = state.ctx.execute(&spec)?;
            ensure!(
                ProbeOutcome::try_from(&res).context("tcp fastopen")? == ProbeOutcome::Denied,
                "TCP Fast Open send must fail under DenyAll"
            );
            ensure!(
                res.has_network_event(),
                "expected NETWORK_DENIED monitor on TCP Fast Open denial: traps={:?}",
                res.traps
            );
            ensure!(res.stderr.is_empty());
            other_listener
                .set_nonblocking(true)
                .context("nonblocking listener")?;
            ensure!(
                other_listener.accept().is_err(),
                "refused TCP Fast Open must not reach the host listener"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_dbus_proxy_if_available(state: &SandboxState, rt_dir: &Path) -> anyhow::Result<()> {
        let Ok(dbus_daemon) = which::which("dbus-daemon") else {
            return Ok(());
        };
        let Ok(gdbus) = which::which("gdbus") else {
            return Ok(());
        };
        if which::which("xdg-dbus-proxy").is_err() {
            return Ok(());
        }
        let marker = rt_dir.join("systemd-activated");
        let bus_path = rt_dir.join("bus");
        let conf_path = rt_dir.join("dbus.conf");
        Self::write_dbus_config(rt_dir, &marker, &bus_path, &conf_path)?;
        let daemon = std::process::Command::new(dbus_daemon)
            .arg(format!("--config-file={}", conf_path.display()))
            .args(["--nofork", "--nopidfile"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("start test D-Bus")?;
        let _bus = super::process::TestChild(daemon);
        for _ in 0..50 {
            if bus_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        ensure!(bus_path.exists(), "test D-Bus did not start");
        let pol = [json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": ["/dev/null"]
            },
            "network": {
                "allowUnixSockets": [bus_path]
            }
        })];
        let rt_s = rt_dir.to_string_lossy();
        let bus_env = format!("unix:path={}", bus_path.display());
        let env_vars = [
            ("XDG_RUNTIME_DIR", rt_s.as_ref()),
            ("DBUS_SESSION_BUS_ADDRESS", bus_env.as_str()),
        ];
        let list_args = vec![
            "call".to_owned(),
            "--session".to_owned(),
            "--dest".to_owned(),
            "org.freedesktop.DBus".to_owned(),
            "--object-path".to_owned(),
            "/org/freedesktop/DBus".to_owned(),
            "--method".to_owned(),
            "org.freedesktop.DBus.ListActivatableNames".to_owned(),
        ];
        let spec = RunSpec {
            workdir: state.root(),
            cwd: None,
            policies: &pol,
            delivery: PolicyDelivery::JsonSingle,
            responder: ResponderMode::GrantDeny,
            inherited_fds: &[],
            env_overrides: &env_vars,
            tool: &gdbus,
            args: list_args,
            timeout: Duration::from_secs(10),
        };
        let res = state.ctx.execute(&spec)?;
        ensure!(
            res.status.success(),
            "proxied D-Bus ListActivatableNames failed: {}",
            res.stderr
        );
        let out = res.stdout_str();
        ensure!(
            out.contains("org.freedesktop.secrets"),
            "secrets missing: {out}"
        );
        ensure!(
            !out.contains("org.freedesktop.systemd1"),
            "systemd1 leaked through D-Bus proxy: {out}"
        );
        ensure!(!marker.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn write_dbus_config(
        rt_dir: &Path,
        marker: &Path,
        bus_path: &Path,
        conf_path: &Path,
    ) -> anyhow::Result<()> {
        let services = rt_dir.join("services");
        std::fs::create_dir_all(&services)?;
        std::fs::write(
            services.join("org.freedesktop.secrets.service"),
            "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/bin/true\n",
        )?;
        std::fs::write(
            services.join("org.freedesktop.systemd1.service"),
            format!(
                "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/usr/bin/touch {}\n",
                marker.display()
            ),
        )?;
        let conf = format!(
            "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n<busconfig>\n  <type>session</type>\n  <listen>unix:path={}</listen>\n  <servicedir>{}</servicedir>\n  <policy context=\"default\">\n    <allow send_destination=\"*\" eavesdrop=\"true\"/>\n    <allow eavesdrop=\"true\"/>\n    <allow own=\"*\"/>\n  </policy>\n</busconfig>\n",
            bus_path.display(),
            services.display()
        );
        std::fs::write(conf_path, conf)?;
        Ok(())
    }
}
