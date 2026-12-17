// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
use super::context::PolicyDelivery;
use super::context::{ResponderMode, RunSpec, SandboxContext};
use super::machine::{Require, ScenarioMachine};
use super::probe::{NetProbe, Probe, ProbeOutcome};
use super::state::{NetworkMode, SandboxState};
use hegel::{TestCase, generators as gs};
use serde_json::{Value, json};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::time::Duration;

pub struct Network {
    state: SandboxState,
}

#[cfg(target_os = "linux")]
struct TestBus(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for TestBus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl ScenarioMachine for Network {
    const STEPS: i64 = 6;

    fn new(ctx: SandboxContext) -> Self {
        Self {
            state: SandboxState::new(ctx),
        }
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    reason = "Hegel state machine rules and invariants take TestCase by value"
)]
impl Network {
    #[rule]
    fn configure_network_mode(&mut self, tc: TestCase) {
        self.state.policy.network = tc.draw(gs::sampled_from(Self::NETWORK_MODES));
    }

    #[rule]
    fn tcp_mediation(&mut self, _tc: TestCase) {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").require("bind proxy listener");
        let other_listener = TcpListener::bind("127.0.0.1:0").require("bind other listener");
        let proxy_addr = proxy_listener.local_addr().require("proxy addr");
        let other_addr = other_listener.local_addr().require("other addr");
        Self::tcp_denied(&self.state, &other_listener);
        let conn_other = Probe::from(NetProbe::TcpConnect { addr: other_addr });

        let proxy_pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "httpProxyPort": proxy_addr.port() }
        })];
        let accept_thread = std::thread::spawn(move || {
            let mut buf = [0_u8; 4];
            if let Ok((mut s, _)) = proxy_listener.accept() {
                let _ = s.read(&mut buf);
            }
            buf
        });
        assert_eq!(
            self.state
                .probe(&proxy_pol, NetProbe::TcpConnect { addr: proxy_addr }),
            ProbeOutcome::Allowed,
            "httpProxyPort must allow connecting to configured loopback port"
        );
        assert_eq!(&accept_thread.join().unwrap_or([0; 4]), b"ping");

        assert_eq!(
            self.state.probe(&proxy_pol, conn_other),
            ProbeOutcome::Denied,
            "httpProxyPort must reject unconfigured loopback port"
        );

        let local_pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowLocalBinding": true }
        })];
        assert_eq!(
            self.state.probe(&local_pol, NetProbe::TcpBind),
            ProbeOutcome::Allowed,
            "allowLocalBinding must permit loopback TCP bind"
        );
        drop(other_listener);
    }

    #[rule]
    fn udp_and_msghdr(&mut self, _tc: TestCase) {
        let deny_pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": {}
        })];
        assert_eq!(
            self.state.probe(&deny_pol, NetProbe::UdpBind),
            ProbeOutcome::Denied,
            "UDP bind should be denied with EACCES/EPERM/EAFNOSUPPORT under default policy"
        );

        #[cfg(target_os = "linux")]
        {
            let allow_pol = vec![json!({
                "filesystem": { "allowRead": ["/"] },
                "network": { "allowNetwork": true }
            })];
            for (policy, expected) in [
                (&deny_pol, ProbeOutcome::Denied),
                (&allow_pol, ProbeOutcome::Allowed),
            ] {
                assert_eq!(
                    self.state.probe(policy, NetProbe::Netlink),
                    expected,
                    "netlink socket creation"
                );
            }
        }

        let local_pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowLocalBinding": true }
        })];
        assert_eq!(
            self.state.probe(&local_pol, NetProbe::UdpLoopbackEcho),
            ProbeOutcome::Allowed,
            "loopback UDP must succeed under allowLocalBinding"
        );
        assert_eq!(
            self.state.probe(&local_pol, NetProbe::UdpMsghdr),
            ProbeOutcome::Allowed,
            "vectored sendmsg/recvmsg header semantics failed"
        );
        let remote = NetProbe::UdpSend {
            addr: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9),
        };
        assert_eq!(
            self.state.probe(&local_pol, remote),
            ProbeOutcome::Denied,
            "remote UDP send must fail under allowLocalBinding"
        );
    }

    #[rule]
    fn unix_and_abstract_socket(&mut self, _tc: TestCase) {
        use std::os::unix::net::UnixListener;

        let sock_dir = self.state.root.join("writable/s");
        let _ = std::fs::create_dir_all(&sock_dir);
        let sock_path = sock_dir.join("a.sock");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).require("bind unix sock");

        let deny_pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": {}
        })];
        let connect = Probe::from(NetProbe::UnixConnect {
            path: sock_path.clone(),
        });
        let mut deny_spec = RunSpec::worker(&self.state.root, &deny_pol, &connect, &self.state.ctx);
        deny_spec.responder = ResponderMode::ObserveFd;
        assert_eq!(
            ProbeOutcome::try_from(&self.state.ctx.execute(&deny_spec))
                .require("deny unix connect"),
            ProbeOutcome::Denied,
            "Unix connect must fail without allowUnixSockets"
        );

        let allow_pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": {
                "allowUnixSockets": [sock_path]
            }
        })];
        let srv_handle = std::thread::spawn(move || {
            let mut buf = [0_u8; 7];
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.read(&mut buf);
            }
            buf
        });
        assert_eq!(
            self.state.probe(&allow_pol, connect),
            ProbeOutcome::Allowed,
            "Unix connect must succeed when listed in allowUnixSockets"
        );
        assert_eq!(&srv_handle.join().unwrap_or([0; 7]), b"unix-hi");

        let bind_sock = sock_dir.join("b.sock");
        let bind_allow = if cfg!(target_os = "macos") {
            &bind_sock
        } else {
            &sock_dir
        };
        let bind_pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [self.state.abs_path("writable")]
            },
            "network": {
                "allowUnixSockets": [bind_allow]
            }
        })];
        assert_eq!(
            self.state
                .probe(&bind_pol, NetProbe::UnixBind { path: bind_sock }),
            ProbeOutcome::Allowed,
            "Unix bind must succeed inside an allowed Unix socket path"
        );

        Self::unix_datagram(&self.state, &sock_dir, &deny_pol);
        #[cfg(target_os = "linux")]
        Self::abstract_socket_unreachable(&self.state);
    }

    #[cfg(target_os = "linux")]
    #[rule]
    fn supervisor_and_dbus(&mut self, _tc: TestCase) {
        use std::os::unix::net::UnixListener;

        let rt_dir = self.state.root.join("rt");
        let systemd_dir = rt_dir.join("systemd");
        let app_dir = rt_dir.join("app");
        let _ = std::fs::create_dir_all(&systemd_dir);
        let _ = std::fs::create_dir_all(&app_dir);

        let priv_sock = systemd_dir.join("private");
        let sneaky_link = app_dir.join("sneaky_private");
        let _ = std::fs::remove_file(&priv_sock);
        let _ = std::fs::remove_file(&sneaky_link);
        let _srv = UnixListener::bind(&priv_sock).require("bind systemd private");
        let _ = std::fs::hard_link(&priv_sock, &sneaky_link);

        let rt_s = rt_dir.to_string_lossy().into_owned();
        for target_sock in [&priv_sock, &sneaky_link] {
            let pol = vec![json!({
                "filesystem": { "allowRead": ["/"] },
                "network": { "allowUnixSockets": [priv_sock, app_dir] }
            })];
            let connect = Probe::from(NetProbe::UnixConnect {
                path: target_sock.clone(),
            });
            let env_vars = [("XDG_RUNTIME_DIR", rt_s.as_str())];
            let spec = RunSpec {
                workdir: &self.state.root,
                cwd: None,
                policies: &pol,
                delivery: PolicyDelivery::JsonSingle,
                responder: ResponderMode::GrantAllow,
                rename_on_query: None,
                inherited_fds: &[],
                env_overrides: &env_vars,
                tool: &self.state.ctx.exe,
                args: connect.argv().require("encode probe"),
                timeout: Duration::from_secs(10),
            };
            let res = self.state.ctx.execute(&spec);
            assert_eq!(
                ProbeOutcome::try_from(&res).require("systemd private connect"),
                ProbeOutcome::Denied,
                "systemd private socket must remain terminal even via hardlink"
            );
            assert!(
                !res.traps.iter().any(|t| t.get("state") == Some("query")),
                "systemd private socket must never emit interactive query"
            );
        }
        Self::verify_dbus_proxy_if_available(&self.state, &rt_dir);
    }

    #[invariant(always_run)]
    fn verify_invariants(&self, _tc: TestCase) {
        self.state.verify_invariants();
    }
}

impl Network {
    const NETWORK_MODES: &[NetworkMode] = &[
        NetworkMode::DenyAll,
        NetworkMode::LocalBindingOnly,
        NetworkMode::ProxyPort(8080),
        NetworkMode::AllowAll,
    ];

    /// Unix datagrams reach a host socket only when its path is allowed.
    fn unix_datagram(state: &SandboxState, sock_dir: &Path, deny_pol: &[Value]) {
        use std::os::unix::net::UnixDatagram;

        let dgram_path = sock_dir.join("d.sock");
        let _ = std::fs::remove_file(&dgram_path);
        let dgram = UnixDatagram::bind(&dgram_path).require("bind dgram");
        dgram.set_nonblocking(true).require("nonblocking dgram");
        let sendto = Probe::from(NetProbe::UnixSendTo {
            path: dgram_path.clone(),
        });
        let mut dgram_deny = RunSpec::worker(&state.root, deny_pol, &sendto, &state.ctx);
        dgram_deny.responder = ResponderMode::ObserveFd;
        assert_eq!(
            ProbeOutcome::try_from(&state.ctx.execute(&dgram_deny)).require("deny unix sendto"),
            ProbeOutcome::Denied,
            "Unix datagram sendto must fail without allowUnixSockets"
        );
        let mut buf = [0_u8; 7];
        assert!(
            dgram.recv(&mut buf).is_err(),
            "refused Unix datagram must not reach the host socket"
        );
        let dgram_pol = vec![json!({
            "filesystem": {
                "allowRead": ["/"],
                "allowWrite": [state.abs_path("writable")]
            },
            "network": {
                "allowUnixSockets": [dgram_path]
            }
        })];
        assert_eq!(
            state.probe(&dgram_pol, sendto),
            ProbeOutcome::Allowed,
            "Unix datagram sendto must succeed when listed in allowUnixSockets"
        );
        assert_eq!(dgram.recv(&mut buf).ok(), Some(7));
        assert_eq!(&buf, b"unix-dg");
    }

    /// A host abstract Unix socket stays unreachable from the sandbox.
    #[cfg(target_os = "linux")]
    fn abstract_socket_unreachable(state: &SandboxState) {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};

        let abs_name = format!(
            "ls-abs-{}-{}",
            std::process::id(),
            SandboxContext::next_id()
        );
        let addr = SocketAddr::from_abstract_name(abs_name.as_bytes()).require("abstract addr");
        let _abs_listener = UnixListener::bind_addr(&addr).require("bind abstract");
        let unrestricted_unix = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": { "allowAllUnixSockets": true }
        })];
        assert_eq!(
            state.probe(
                &unrestricted_unix,
                NetProbe::AbstractConnect { name: abs_name }
            ),
            ProbeOutcome::Denied,
            "host abstract Unix socket must stay unreachable inside sandbox"
        );
    }

    /// TCP bind, connect and Fast Open fail under the default network policy.
    fn tcp_denied(state: &SandboxState, other_listener: &TcpListener) {
        let other_addr = other_listener.local_addr().require("other addr");
        let deny_pol = vec![json!({
            "filesystem": { "allowRead": ["/"] },
            "network": {}
        })];
        assert_eq!(
            state.probe(&deny_pol, NetProbe::TcpBind),
            ProbeOutcome::Denied,
            "TCP bind should fail under default network policy"
        );

        let conn_other = Probe::from(NetProbe::TcpConnect { addr: other_addr });
        let mut deny_conn_spec = RunSpec::worker(&state.root, &deny_pol, &conn_other, &state.ctx);
        deny_conn_spec.responder = ResponderMode::ObserveFd;
        let deny_conn_res = state.ctx.execute(&deny_conn_spec);
        assert_eq!(
            ProbeOutcome::try_from(&deny_conn_res).require("deny tcp connect"),
            ProbeOutcome::Denied,
            "TCP connect must fail under DenyAll"
        );
        if cfg!(target_os = "linux") {
            assert!(
                deny_conn_res
                    .traps
                    .iter()
                    .any(|t| { t.get("kind") == Some("network") }),
                "expected NETWORK_DENIED monitor on Linux TCP denial: traps={:?}",
                deny_conn_res.traps
            );
            assert_eq!(&deny_conn_res.stderr, "");
        }
        #[cfg(target_os = "linux")]
        {
            let fastopen = Probe::from(NetProbe::TcpFastOpen { addr: other_addr });
            let mut spec = RunSpec::worker(&state.root, &deny_pol, &fastopen, &state.ctx);
            spec.responder = ResponderMode::ObserveFd;
            let res = state.ctx.execute(&spec);
            assert_eq!(
                ProbeOutcome::try_from(&res).require("tcp fastopen"),
                ProbeOutcome::Denied,
                "TCP Fast Open send must fail under DenyAll"
            );
            assert!(
                res.traps.iter().any(|t| t.get("kind") == Some("network")),
                "expected NETWORK_DENIED monitor on TCP Fast Open denial: traps={:?}",
                res.traps
            );
            assert_eq!(&res.stderr, "");
            other_listener
                .set_nonblocking(true)
                .require("nonblocking listener");
            assert!(
                other_listener.accept().is_err(),
                "refused TCP Fast Open must not reach the host listener"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn verify_dbus_proxy_if_available(state: &SandboxState, rt_dir: &Path) {
        let Some(dbus_daemon) = which::which("dbus-daemon").ok() else {
            return;
        };
        let Some(gdbus) = which::which("gdbus").ok() else {
            return;
        };
        if which::which("xdg-dbus-proxy").is_err() {
            return;
        }
        let marker = rt_dir.join("systemd-activated");
        let bus_path = rt_dir.join("bus");
        let conf_path = rt_dir.join("dbus.conf");
        Self::write_dbus_config(rt_dir, &marker, &bus_path, &conf_path);
        let Ok(daemon) = std::process::Command::new(dbus_daemon)
            .arg(format!("--config-file={}", conf_path.display()))
            .args(["--nofork", "--nopidfile"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return;
        };
        let _bus = TestBus(daemon);
        for _ in 0..50 {
            if bus_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if bus_path.exists() {
            let pol = vec![json!({
                "filesystem": {
                    "allowRead": ["/"],
                    "allowWrite": ["/dev/null"]
                },
                "network": {
                    "allowUnixSockets": [bus_path]
                }
            })];
            let rt_s = rt_dir.to_string_lossy().into_owned();
            let bus_env = format!("unix:path={}", bus_path.display());
            let env_vars = [
                ("XDG_RUNTIME_DIR", rt_s.as_str()),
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
                workdir: &state.root,
                cwd: None,
                policies: &pol,
                delivery: PolicyDelivery::JsonSingle,
                responder: ResponderMode::GrantDeny,
                rename_on_query: None,
                inherited_fds: &[],
                env_overrides: &env_vars,
                tool: &gdbus,
                args: list_args,
                timeout: Duration::from_secs(10),
            };
            let res = state.ctx.execute(&spec);
            assert!(
                res.success(),
                "proxied D-Bus ListActivatableNames failed: {}",
                res.stderr
            );
            let out = res.stdout_str();
            assert!(
                out.contains("org.freedesktop.secrets"),
                "secrets missing: {out}"
            );
            assert!(
                !out.contains("org.freedesktop.systemd1"),
                "systemd1 leaked through D-Bus proxy: {out}"
            );
            assert!(!marker.exists());
        }
    }

    #[cfg(target_os = "linux")]
    fn write_dbus_config(rt_dir: &Path, marker: &Path, bus_path: &Path, conf_path: &Path) {
        let services = rt_dir.join("services");
        let _ = std::fs::create_dir_all(&services);
        let _ = std::fs::write(
            services.join("org.freedesktop.secrets.service"),
            "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/bin/true\n",
        );
        let _ = std::fs::write(
            services.join("org.freedesktop.systemd1.service"),
            format!(
                "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/usr/bin/touch {}\n",
                marker.display()
            ),
        );
        let conf = format!(
            "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n<busconfig>\n  <type>session</type>\n  <listen>unix:path={}</listen>\n  <servicedir>{}</servicedir>\n  <policy context=\"default\">\n    <allow send_destination=\"*\" eavesdrop=\"true\"/>\n    <allow eavesdrop=\"true\"/>\n    <allow own=\"*\"/>\n  </policy>\n</busconfig>\n",
            bus_path.display(),
            services.display()
        );
        let _ = std::fs::write(conf_path, conf);
    }
}
