// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::SandboxContext;
use super::machine::ScenarioMachine;
use super::machine::draw_ascii;
use anyhow::{Context, Result, bail, ensure};
use fastrand::Rng;
use landstrip_protocol::monitor::Varlink;
use landstrip_sandbox::error::{Error, PolicyViolation};
use landstrip_sandbox::monitor::{Event, Monitor};
#[cfg(linux_supported)]
use landstrip_sandbox::monitor::{
    FilesystemDenial, FilesystemOperation, NetworkDenial, NetworkOperation, ProcessContext, Query,
    QueryId, QuerySubject, Reply, ReplyAction,
};
use landstrip_sandbox::paths::{
    GlobPattern, NormalizePatterns, NormalizeRoots, OverridesDeny, PathExt,
};
#[cfg(linux_supported)]
use landstrip_sandbox::policy::exec_state::Rules;
use landstrip_sandbox::policy::settings::{
    AppContainerMode, PathSelector, PolicyFormat, SandboxDarwin, SandboxFilesystem, SandboxNetwork,
    SandboxWindows, SelectorMode, SelectorPath, Settings,
};
#[cfg(linux_supported)]
use landstrip_sandbox::policy::{
    AccessPolicy, DenialReason, DenialScope, ReadAccess, SessionBus, UnixPathAccess,
};
use landstrip_sandbox::policy::{
    Carveouts, DenialTier, DeniedLink, DeniedLinks, DenyRuleSet, IpBindAccess, NetworkAccess,
    UnixSocketAccess,
};
#[cfg(target_os = "linux")]
use landstrip_sandbox::policy::{SessionBusMode, SupervisorSocketSet};
use serde_json::json;
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::fmt::Write;
use std::fs;
use std::ops::RangeInclusive;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const MAX_GLOB_PATTERN_BYTES: usize = 4096;
const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const COMPONENT: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";

fn draw_name(rng: &mut Rng, len: RangeInclusive<usize>) -> String {
    (0..rng.usize(len)).map(|_| rng.lowercase()).collect()
}

fn draw_path(
    rng: &mut Rng,
    prefix: &str,
    alphabet: &[u8],
    max_len: usize,
    depth: usize,
) -> Result<String> {
    let mut path = prefix.to_owned();
    for i in 0..rng.usize(1..=depth) {
        if i != 0 {
            path.push('/');
        }
        path.push_str(&draw_ascii(rng, alphabet, 1..=max_len)?);
    }
    Ok(path)
}

fn draw_services(rng: &mut Rng, prefix: &str, max_len: usize) -> Vec<String> {
    (0..rng.usize(0..=4))
        .map(|_| {
            let name = draw_name(rng, 2..=max_len);
            let wildcard = if rng.bool() { "*" } else { "" };
            format!("{prefix}{name}{wildcard}")
        })
        .collect()
}

fn draw_tier(rng: &mut Rng) -> DenialTier {
    if rng.bool() {
        DenialTier::Always
    } else {
        DenialTier::Queryable
    }
}

fn test_glob(base: &Path, suffix: &str) -> Result<GlobPattern> {
    GlobPattern::under(base, suffix)
        .with_context(|| format!("compile {suffix} under {}", base.display()))?
        .with_context(|| format!("expected a glob for {suffix}"))
}

fn draw_selector(rng: &mut Rng) -> Result<PathSelector> {
    let prefix = rng
        .choice(["/", "~", "~/", "rel/"])
        .context("choose selector prefix")?;
    let mut raw = format!("{prefix}{}", draw_ascii(rng, COMPONENT, 1..=8)?);
    for _ in 0..rng.usize(0..=2) {
        raw.push('/');
        raw.push_str(&draw_ascii(
            rng,
            b"abcdefghijklmnopqrstuvwxyz0123456789_*?-",
            1..=8,
        )?);
    }
    Ok(match rng.u8(0..=2) {
        0 => PathSelector::Bare(raw),
        1 => PathSelector::Literal { literal: raw },
        _ => PathSelector::Glob { glob: raw },
    })
}

fn draw_selector_vec(rng: &mut Rng) -> Result<Vec<PathSelector>> {
    (0..rng.usize(0..=4)).map(|_| draw_selector(rng)).collect()
}

fn draw_settings(rng: &mut Rng) -> Result<Settings> {
    const LOG_TAG: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-";
    Ok(Settings {
        filesystem: SandboxFilesystem {
            allow_write: draw_selector_vec(rng)?,
            deny_write: draw_selector_vec(rng)?,
            allow_read: draw_selector_vec(rng)?,
            deny_read: draw_selector_vec(rng)?,
            deny_read_always: draw_selector_vec(rng)?,
            deny_write_always: draw_selector_vec(rng)?,
        },
        network: SandboxNetwork {
            allow_network: rng.bool(),
            allow_local_binding: rng.bool(),
            allow_all_unix_sockets: rng.bool(),
            allow_unix_sockets: draw_selector_vec(rng)?,
            supervisor_sockets: rng.bool().then(|| draw_selector_vec(rng)).transpose()?,
            http_proxy_port: rng.bool().then(|| rng.u16(1..)),
            socks_proxy_port: rng.bool().then(|| rng.u16(1..)),
        },
        macos: SandboxDarwin {
            allow_trustd: rng.bool(),
            allow_mach_lookup: draw_services(rng, "com.example.", 8),
            allow_apple_events: rng.bool(),
            allow_pty: rng.bool(),
            log_tag: rng
                .bool()
                .then(|| draw_ascii(rng, LOG_TAG, 1..=12))
                .transpose()?,
        },
        windows: SandboxWindows {
            app_container_mode: if rng.bool() {
                AppContainerMode::Lpac
            } else {
                AppContainerMode::Standard
            },
            allow_loopback: rng.bool(),
            allow_additive_grants: rng.bool(),
        },
    })
}

fn verify_first_document_dedup() -> Result<()> {
    let scratch = tempfile::TempDir::with_prefix("dedup")?;
    let empty = scratch.path().join("empty.json");
    let policy = scratch.path().join("policy.json");
    fs::write(&empty, "{}").context("write empty policy")?;
    fs::write(
        &policy,
        serde_json::to_vec(&json!({
            "filesystem": {
                "allowWrite": ["/0", "/0", "/1", "/0"]
            },
            "network": {
                "supervisorSockets": ["/sock", "/sock"]
            },
            "macos": {
                "allowMachLookup": ["com.example.svc", "com.example.svc"]
            }
        }))
        .context("encode policy")?,
    )
    .context("write policy")?;

    let single = Settings::load(
        std::slice::from_ref(&policy),
        PolicyFormat::Json,
        None,
        scratch.path(),
    )
    .context("load single policy")?;
    let after_empty = Settings::load(&[empty, policy], PolicyFormat::Json, None, scratch.path())
        .context("load empty + policy")?;

    ensure!(
        single == after_empty,
        "leading empty policy changed settings"
    );
    ensure!(
        single.filesystem.allow_write
            == [
                PathSelector::Bare("/0".to_owned()),
                PathSelector::Bare("/1".to_owned())
            ],
        "wrong deduplicated write selectors"
    );
    ensure!(
        single.network.supervisor_sockets == Some(vec![PathSelector::Bare("/sock".to_owned())]),
        "wrong deduplicated supervisor sockets"
    );
    ensure!(
        single.macos.allow_mach_lookup == ["com.example.svc"],
        "wrong deduplicated Mach services"
    );
    Ok(())
}

fn verify_monitor_framing(frame: &str) -> Result<serde_json::Value> {
    let body = frame
        .strip_suffix('\0')
        .context("missing Varlink terminator")?;
    ensure!(!body.contains('\0'), "embedded Varlink terminator");
    let call: serde_json::Value = serde_json::from_str(body).context("parse Varlink call")?;
    ensure!(
        call["method"]
            .as_str()
            .is_some_and(|method| method.starts_with("io.github.landstrip.Monitor.")),
        "invalid monitor method"
    );
    ensure!(call["parameters"].is_object(), "invalid monitor parameters");
    Ok(call)
}

#[cfg(linux_supported)]
fn draw_exec_paths(rng: &mut Rng) -> Result<Vec<PathBuf>> {
    (0..rng.usize(0..=4))
        .map(|_| draw_path(rng, "/sandbox/", COMPONENT, 8, 3).map(PathBuf::from))
        .collect()
}

#[cfg(linux_supported)]
fn draw_exec_patterns(rng: &mut Rng) -> Result<Vec<GlobPattern>> {
    let count = rng.usize(0..=3);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = draw_ascii(rng, ALNUM, 1..=5)?;
        let base = if rng.bool() {
            Path::new("/work").join_clean(format!("dir-[ab]-{tag}"))
        } else {
            Path::new("/work").join_clean(format!("plain-{tag}"))
        };
        let suffix = if rng.bool() { "*.log" } else { "**/*.rs" };
        out.push(test_glob(&base, suffix)?);
    }
    Ok(out)
}

#[cfg(linux_supported)]
fn draw_exec_denial_scope(rng: &mut Rng) -> Result<DenialScope> {
    Ok(DenialScope {
        roots: draw_exec_paths(rng)?,
        patterns: draw_exec_patterns(rng)?,
        carveouts: Carveouts {
            roots: draw_exec_paths(rng)?,
            patterns: draw_exec_patterns(rng)?,
        },
        always_roots: draw_exec_paths(rng)?,
        always_patterns: draw_exec_patterns(rng)?,
    })
}

#[cfg(linux_supported)]
fn check_exec_state_roundtrip(rng: &mut Rng) -> Result<()> {
    let bracket_base = Path::new("/isolated").join_clean("pkg-[ab]");
    let mut write_denials = draw_exec_denial_scope(rng)?;
    write_denials
        .patterns
        .push(test_glob(&bracket_base, "*.txt")?);

    let read_access = match rng.u8(0..=2) {
        0 => ReadAccess::Unrestricted,
        1 => ReadAccess::AllowRoots(draw_exec_paths(rng)?),
        _ => ReadAccess::OutsideDenied {
            denied_roots: draw_exec_paths(rng)?,
            allow_roots: draw_exec_paths(rng)?,
        },
    };
    let unix_socket_access = match rng.u8(0..=2) {
        0 => UnixSocketAccess::Unrestricted,
        1 => UnixSocketAccess::AllowPaths(draw_exec_paths(rng)?),
        _ => UnixSocketAccess::Denied,
    };
    let network_access = if rng.bool() {
        NetworkAccess::Unrestricted { unix_socket_access }
    } else {
        let mut ports: Vec<_> = (0..rng.usize(0..=3)).map(|_| rng.u16(1..)).collect();
        ports.sort_unstable();
        ports.dedup();
        NetworkAccess::Restricted {
            connect_tcp_ports: ports,
            bind: if rng.bool() {
                IpBindAccess::Localhost
            } else {
                IpBindAccess::Deny
            },
            unix_socket_access,
        }
    };
    let raw_links = (0..rng.usize(0..=6))
        .map(|_| {
            DeniedLink::new(
                Path::new("/links").join(draw_name(rng, 1..=4)),
                draw_tier(rng),
            )
        })
        .collect();
    let system = draw_exec_paths(rng)?;
    let buses: Vec<SessionBus> = (0..rng.usize(0..=3))
        .map(|_| SessionBus {
            path: PathBuf::from(format!("/run/user/1000/bus_{}", draw_name(rng, 1..=4))),
            allowed: rng.bool(),
        })
        .collect();
    let mut all = system.clone();
    all.extend(buses.iter().map(|b| b.path.clone()));

    let policy = AccessPolicy {
        write_roots: draw_exec_paths(rng)?,
        write_denials,
        write_denied_links: DeniedLinks::new(raw_links),
        read_access,
        read_denials: draw_exec_denial_scope(rng)?,
        network_access,
        supervisor_sockets: SupervisorSocketSet {
            all,
            system,
            session_buses: buses,
        },
    };
    let encoded = serde_json::to_string(&Rules::save(&policy)).context("serialize exec rules")?;
    let decoded: Rules = serde_json::from_str(&encoded).context("deserialize exec rules")?;
    let restored = decoded.restore().context("restore exec rules")?;
    ensure!(restored == policy, "exec policy changed during roundtrip");
    ensure!(
        restored
            .write_denials
            .is_denied(&bracket_base.join("note.txt")),
        "lost literal bracket denial"
    );
    ensure!(
        !restored
            .write_denials
            .is_denied(Path::new("/isolated/pkg-a/note.txt")),
        "bracket denial expanded as glob"
    );
    Ok(())
}

#[cfg(linux_supported)]
fn check_linux_monitor(rng: &mut Rng, program: &str, message: &str) -> Result<()> {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789=\n\r\\_-";
    let path_text = format!("/work/{}", draw_ascii(rng, CHARS, 1..=16)?);
    let same_req = rng.bool();
    let req_text = if same_req {
        path_text.clone()
    } else {
        format!("rel/{}", draw_ascii(rng, CHARS, 1..=16)?)
    };
    let query_id = if rng.bool() {
        Some(QueryId::new(rng.u64(1..)).context("nonzero query ID")?)
    } else {
        None
    };
    let pid = rng.u32(1..);
    let denial = FilesystemDenial {
        operation: if rng.bool() {
            FilesystemOperation::Read
        } else {
            FilesystemOperation::Write
        },
        path: PathBuf::from(&path_text),
        requested_path: PathBuf::from(&req_text),
        syscall: "openat",
        flags: vec!["O_RDONLY", "O_CLOEXEC"],
        reason: if rng.bool() {
            DenialReason::DenyMatch
        } else {
            DenialReason::AllowMiss
        },
        process: ProcessContext {
            pid,
            exe: Some(program.to_owned()),
            cwd: Some(message.to_owned()),
        },
    };
    let record = Varlink
        .encode(&Event::Filesystem(&denial, query_id))
        .context("encode denial")?;
    let query = query_id.map(|id| Query {
        id,
        subject: QuerySubject::filesystem(denial.operation, &denial.path),
    });
    ensure!(
        Varlink.decode_query(&record).context("decode denial")? == query,
        "denial changed in transit"
    );
    let call = verify_monitor_framing(&record)?;
    let parameters = &call["parameters"];
    ensure!(
        parameters["id"] == json!(query_id.map(|id| id.to_string())),
        "wrong query ID"
    );
    ensure!(
        call["oneway"] == json!(query_id.is_none().then_some(true)),
        "wrong query direction"
    );
    ensure!(
        parameters["path"] == json!({"encoding": "utf8", "value": path_text}),
        "wrong denial path"
    );
    let requested = json!({"encoding": "utf8", "value": req_text});
    ensure!(
        parameters["requestedPath"] == json!((!same_req).then_some(&requested)),
        "wrong requested path"
    );
    ensure!(
        parameters["flags"] == json!(["O_RDONLY", "O_CLOEXEC"]),
        "wrong denial flags"
    );
    ensure!(
        parameters["process"]["exe"] == program,
        "wrong process executable"
    );
    ensure!(
        parameters["process"]["cwd"] == message,
        "wrong process working directory"
    );

    let net = NetworkDenial {
        operation: NetworkOperation::Connect,
        target: req_text.into(),
        process: ProcessContext {
            pid,
            exe: None,
            cwd: None,
        },
    };
    let net = Varlink
        .encode(&Event::Network(&net, query_id))
        .context("encode network call")?;
    let parsed_net = verify_monitor_framing(&net)?;
    ensure!(
        parsed_net["parameters"]["target"] == requested,
        "wrong network target"
    );
    ensure!(
        parsed_net["parameters"]["process"].get("exe").is_none(),
        "unexpected network executable"
    );
    check_monitor_reply(rng)
}

#[cfg(linux_supported)]
fn check_monitor_reply(rng: &mut Rng) -> Result<()> {
    let reply_qid = rng.u64(1..);
    let allow = rng.bool();
    let reply = json!({"parameters": {
        "id": reply_qid.to_string(),
        "verdict": if allow { "allow" } else { "deny" },
    }});
    let expected = Reply {
        query_id: QueryId::new(reply_qid).context("nonzero reply ID")?,
        action: if allow {
            ReplyAction::Allow
        } else {
            ReplyAction::Deny
        },
    };
    ensure!(
        Varlink::decode_reply(&reply.to_string()).context("parse decision")? == expected,
        "wrong decision for {reply}"
    );
    for invalid in [
        r#"{"parameters":{"id":"0","verdict":"allow"}}"#,
        r#"{"parameters":{"id":"+1","verdict":"allow"}}"#,
        r#"{"parameters":{"id":"01","verdict":"allow"}}"#,
        r#"{"parameters":{"id":"abc","verdict":"allow"}}"#,
        r#"{"parameters":{"id":"1","id":"2","verdict":"allow"}}"#,
        r#"{"parameters":{"id":"1","verdict":"allow","verdict":"deny"}}"#,
        r#"{"parameters":{"verdict":"allow"}}"#,
        r#"{"parameters":{"id":"1"}}"#,
        r#"{"parameters":{"id":"1","verdict":"unknown"}}"#,
        r#"{"error":"org.varlink.service.InvalidParameter","parameters":{"id":"1","verdict":"allow"}}"#,
        r#"{"continues":true,"parameters":{"id":"1","verdict":"allow"}}"#,
    ] {
        ensure!(
            Varlink::decode_reply(invalid).is_err(),
            "accepted invalid monitor reply {invalid}"
        );
    }
    Ok(())
}

#[cfg(linux_supported)]
fn check_supervisor_socket_mediation(rng: &mut Rng) -> Result<()> {
    let unrestricted_unix = rng.bool();
    let allow_other = rng.bool();
    let sys_sock = PathBuf::from("/run/dbus/system_bus_socket");
    let bus_allowed = PathBuf::from("/run/user/1000/bus");
    let bus_blocked = PathBuf::from("/run/user/1000/custom-bus");
    let app_sock = PathBuf::from("/tmp/app.sock");

    let unix_socket_access = if unrestricted_unix {
        UnixSocketAccess::Unrestricted
    } else if allow_other {
        UnixSocketAccess::AllowPaths(vec![app_sock.clone(), bus_allowed.clone()])
    } else {
        UnixSocketAccess::Denied
    };
    let policy = AccessPolicy {
        write_roots: Vec::new(),
        write_denials: DenialScope::default(),
        write_denied_links: DeniedLinks::default(),
        read_access: ReadAccess::Unrestricted,
        read_denials: DenialScope::default(),
        network_access: NetworkAccess::Unrestricted { unix_socket_access },
        supervisor_sockets: SupervisorSocketSet {
            all: vec![sys_sock.clone(), bus_allowed.clone(), bus_blocked.clone()],
            system: vec![sys_sock.clone()],
            session_buses: vec![
                SessionBus {
                    path: bus_allowed.clone(),
                    allowed: true,
                },
                SessionBus {
                    path: bus_blocked.clone(),
                    allowed: false,
                },
            ],
        },
    };

    for (path, mode) in [
        (&sys_sock, SessionBusMode::Proxy),
        (&sys_sock, SessionBusMode::Reject),
        (&bus_allowed, SessionBusMode::Reject),
    ] {
        ensure!(
            policy.unix_path_access(path, None, mode) == UnixPathAccess::Supervisor,
            "expected supervisor mediation for {}",
            path.display()
        );
    }
    let allowed = UnixPathAccess::SessionBus {
        label: &bus_allowed,
        allowed: true,
    };
    ensure!(
        policy.unix_path_access(&bus_allowed, None, SessionBusMode::Proxy) == allowed,
        "allowed bus not proxied"
    );
    let blocked = if unrestricted_unix {
        UnixPathAccess::Supervisor
    } else {
        UnixPathAccess::SessionBus {
            label: &bus_blocked,
            allowed: false,
        }
    };
    ensure!(
        policy.unix_path_access(&bus_blocked, None, SessionBusMode::Proxy) == blocked,
        "wrong blocked bus mediation"
    );
    let app = if unrestricted_unix || allow_other {
        UnixPathAccess::Allowed
    } else {
        UnixPathAccess::Denied
    };
    ensure!(
        policy.unix_path_access(&app_sock, None, SessionBusMode::Proxy) == app,
        "wrong application socket access"
    );
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn check_always_dominance_and_symlink_tiers(rng: &mut Rng) -> Result<()> {
    let scratch = tempfile::TempDir::with_prefix("dom")?;
    let work = scratch.path().join("work");
    let secret_dir = work.join("secrets");
    let real_vault = scratch.path().join("real_vault");
    fs::create_dir_all(&secret_dir).context("create secrets")?;
    fs::create_dir_all(&real_vault).context("create vault")?;

    let link_vault = work.join("vault_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_vault, &link_vault).context("symlink vault")?;

    let sub_name = draw_name(rng, 2..=6);
    let soft_under_link = link_vault.join(&sub_name);
    let always_under_link = link_vault.join("immutable");

    let settings = Settings {
        filesystem: SandboxFilesystem {
            allow_write: vec![
                PathSelector::Literal {
                    literal: work.to_string_lossy().into_owned(),
                },
                PathSelector::Literal {
                    literal: secret_dir.to_string_lossy().into_owned(),
                },
            ],
            deny_write: vec![PathSelector::Literal {
                literal: soft_under_link.to_string_lossy().into_owned(),
            }],
            deny_write_always: vec![
                PathSelector::Literal {
                    literal: secret_dir.to_string_lossy().into_owned(),
                },
                PathSelector::Literal {
                    literal: always_under_link.to_string_lossy().into_owned(),
                },
            ],
            allow_read: vec![PathSelector::Literal {
                literal: secret_dir.to_string_lossy().into_owned(),
            }],
            deny_read_always: vec![PathSelector::Literal {
                literal: secret_dir.to_string_lossy().into_owned(),
            }],
            ..SandboxFilesystem::default()
        },
        ..Settings::default()
    };

    let policy = settings
        .resolve(&work, None)
        .context("resolve dominance policy")?;
    let norm_secret = secret_dir.normalize();
    ensure!(
        !policy.write_roots.contains(&norm_secret),
        "secret retained as write root"
    );
    for (access, scope) in [
        ("write", &policy.write_denials),
        ("read", &policy.read_denials),
    ] {
        ensure!(
            !scope.carveouts.roots.contains(&norm_secret),
            "secret retained as {access} carveout"
        );
        ensure!(
            scope.always_roots.contains(&norm_secret),
            "missing always-deny {access} root"
        );
    }

    #[cfg(unix)]
    {
        let canonical_link = fs::canonicalize(&work)
            .context("canonicalize work")?
            .join("vault_link");
        ensure!(
            policy
                .write_denied_links
                .iter()
                .any(|item| item.path == canonical_link && item.tier == DenialTier::Always),
            "vault symlink missing always-deny tier"
        );
    }
    Ok(())
}

pub struct Policy;

impl ScenarioMachine for Policy {
    const STEPS: u32 = 12;

    fn new(_ctx: SandboxContext) -> Result<Self> {
        verify_first_document_dedup().context("first policy document deduplication")?;
        Ok(Self)
    }

    fn step(&mut self, rng: &mut Rng) -> Result<()> {
        let action = rng
            .choice([
                Self::config_json_yaml_roundtrip,
                Self::config_newline_path_lists,
                Self::config_selectors_and_merge,
                Self::paths_cleaning_containment_and_symlinks,
                Self::glob_parsing_escaping_and_precedence,
                Self::policy_links_carveouts_and_dbus,
                Self::resolver_validation_anchoring_and_exec_state,
                Self::monitor_calls_and_replies,
            ])
            .context("choose policy action")?;
        action(rng).context("run policy action")
    }
}

impl Policy {
    fn config_json_yaml_roundtrip(rng: &mut Rng) -> Result<()> {
        let settings = draw_settings(rng)?;
        let json_doc = serde_json::to_string(&settings).context("serialize JSON settings")?;
        let yaml_doc = serde_norway::to_string(&settings).context("serialize YAML settings")?;
        let from_json = PolicyFormat::Json
            .parse_document(&json_doc)
            .context("parse JSON settings")?;
        let from_yaml = PolicyFormat::Yaml
            .parse_document(&yaml_doc)
            .context("parse YAML settings")?;
        ensure!(from_json == from_yaml, "JSON and YAML settings differ");
        let decoded: Settings = serde_json::from_value(from_json).context("decode settings")?;
        ensure!(decoded == settings, "settings changed during roundtrip");
        Ok(())
    }

    fn config_newline_path_lists(rng: &mut Rng) -> Result<()> {
        let items = (0..rng.usize(0..=6))
            .map(|_| draw_path(rng, "/", COMPONENT, 8, 3))
            .collect::<Result<Vec<_>>>()?;
        let mut lines = String::new();
        for item in &items {
            if rng.bool() {
                lines.push_str("  \n");
            }
            let lead = draw_ascii(rng, b" \t", 0..=3)?;
            let trail = draw_ascii(rng, b" \t", 0..=3)?;
            let nl = if rng.bool() { "\r\n" } else { "\n" };
            lines.push_str(&lead);
            lines.push_str(item);
            lines.push_str(&trail);
            lines.push_str(nl);
        }
        let line_doc = json!({
            "filesystem": {
                "allowWrite": lines,
                "denyWrite": lines,
                "allowRead": lines,
                "denyRead": lines,
                "denyReadAlways": lines,
                "denyWriteAlways": lines
            },
            "network": { "allowUnixSockets": lines }
        });
        let list_doc = json!({
            "filesystem": {
                "allowWrite": items,
                "denyWrite": items,
                "allowRead": items,
                "denyRead": items,
                "denyReadAlways": items,
                "denyWriteAlways": items
            },
            "network": { "allowUnixSockets": items }
        });
        let line_doc = line_doc.to_string();
        let parsed_lines = PolicyFormat::Json
            .parse_document(&line_doc)
            .context("parse JSON path lines")?;
        let parsed_list = PolicyFormat::Json
            .parse_document(&list_doc.to_string())
            .context("parse JSON path list")?;
        let parsed_yaml = PolicyFormat::Yaml
            .parse_document(&line_doc)
            .context("parse YAML path lines")?;
        let mut yaml_block = String::from("filesystem:\n  allowWrite: |\n");
        for item in &items {
            yaml_block.push_str("    ");
            yaml_block.push_str(item);
            yaml_block.push_str("\n\n");
        }
        let parsed_block = PolicyFormat::Yaml
            .parse_document(&yaml_block)
            .context("parse YAML block scalar")?;
        ensure!(
            parsed_lines == parsed_list,
            "JSON path lines differ from list"
        );
        ensure!(
            parsed_yaml == parsed_list,
            "YAML path lines differ from list"
        );
        ensure!(
            parsed_block.pointer("/filesystem/allowWrite")
                == parsed_list.pointer("/filesystem/allowWrite"),
            "YAML block differs from path list"
        );
        Ok(())
    }

    fn config_selectors_and_merge(rng: &mut Rng) -> Result<()> {
        for empty in [
            PathSelector::Bare(String::new()),
            PathSelector::Literal {
                literal: String::new(),
            },
            PathSelector::Glob {
                glob: String::new(),
            },
        ] {
            ensure!(
                matches!(
                    empty.parse(),
                    Err(Error::Policy(PolicyViolation::EmptyPath))
                ),
                "expected empty path error for {empty:?}"
            );
        }
        ensure!(
            PathSelector::Bare("~".to_owned())
                .parse()
                .context("parse tilde")?
                == (SelectorMode::Bare, SelectorPath::Home(None)),
            "tilde did not resolve to home"
        );
        let sub = draw_path(rng, "", COMPONENT, 10, 3)?;
        let home_sel = PathSelector::Glob {
            glob: format!("~/{sub}"),
        };
        ensure!(
            home_sel.parse().context("parse home glob")?
                == (SelectorMode::Glob, SelectorPath::Home(Some(sub.as_str()))),
            "wrong home glob: {sub}"
        );
        #[cfg(unix)]
        {
            let rooted_raw = format!("/{sub}");
            let rooted_sel = PathSelector::Bare(rooted_raw.clone());
            ensure!(
                rooted_sel.parse().context("parse rooted path")?
                    == (
                        SelectorMode::Bare,
                        SelectorPath::Rooted(rooted_raw.as_str())
                    ),
                "wrong rooted path: {rooted_raw}"
            );
        }
        let rel_sel = PathSelector::Literal {
            literal: sub.clone(),
        };
        ensure!(
            rel_sel.parse().context("parse relative path")?
                == (SelectorMode::Literal, SelectorPath::Relative(sub.as_str())),
            "wrong relative path: {sub}"
        );

        Self::config_merge(rng).context("merge policy documents")
    }

    fn config_merge(rng: &mut Rng) -> Result<()> {
        let base = draw_settings(rng)?;
        let overlay = draw_settings(rng)?;
        let scratch = tempfile::TempDir::with_prefix("cfg")?;
        let first = scratch.path().join("base.json");
        let second = scratch.path().join("overlay.json");
        fs::write(&first, serde_json::to_vec(&base).context("encode base")?)
            .context("write base")?;
        fs::write(
            &second,
            serde_json::to_vec(&overlay).context("encode overlay")?,
        )
        .context("write overlay")?;
        let loaded = Settings::load(&[first, second], PolicyFormat::Json, None, scratch.path())
            .context("load merged settings")?;
        ensure!(
            loaded.network.allow_network == overlay.network.allow_network,
            "network overlay ignored"
        );
        let mut dedup_expected = Vec::new();
        for selector in base
            .filesystem
            .allow_write
            .iter()
            .chain(&overlay.filesystem.allow_write)
        {
            if !dedup_expected.contains(selector) {
                dedup_expected.push(selector.clone());
            }
        }
        ensure!(
            loaded.filesystem.allow_write == dedup_expected,
            "wrong merged write selectors"
        );
        for invalid in [
            "[]",
            "42",
            r#"{"filesystem": []}"#,
            r#"{"unknownField": true}"#,
            r#"{"filesystem": {"extra": []}}"#,
        ] {
            ensure!(
                PolicyFormat::Json.parse_document(invalid).is_err(),
                "accepted invalid JSON policy {invalid}"
            );
            ensure!(
                PolicyFormat::Yaml.parse_document(invalid).is_err(),
                "accepted invalid YAML policy {invalid}"
            );
        }
        Ok(())
    }

    fn paths_cleaning_containment_and_symlinks(rng: &mut Rng) -> Result<()> {
        ensure!(
            Path::new(".").clean_lexically().as_os_str().is_empty(),
            "dot did not clean to empty"
        );
        let mut raw = if rng.bool() {
            PathBuf::from("/")
        } else {
            PathBuf::new()
        };
        for _ in 0..rng.usize(1..=8) {
            let seg = rng
                .choice(["alpha", "beta", "gamma", ".", "..", "sub_1"])
                .context("choose path segment")?;
            raw.push(seg);
        }
        let once = raw.clean_lexically();
        ensure!(
            once == once.clean_lexically(),
            "cleaning {} not idempotent",
            raw.display()
        );
        ensure!(
            raw.join_clean(".") == once,
            "joining dot changed {}",
            raw.display()
        );

        let mut roots = Vec::new();
        for _ in 0..rng.usize(0..=10) {
            let mut root = format!("/{}", draw_name(rng, 1..=5));
            for _ in 0..rng.usize(0..=3) {
                root.push_str(if rng.bool() { "./" } else { "/" });
                root.push_str(&draw_name(rng, 1..=5));
            }
            roots.push(PathBuf::from(root));
        }
        roots.normalize_roots();
        let snapshot = roots.clone();
        roots.normalize_roots();
        ensure!(roots == snapshot, "normalizing roots not idempotent");
        ensure!(
            roots.is_sorted_by(|a, b| a < b),
            "roots not strictly sorted: {roots:?}"
        );

        let top = Path::new("/").join_clean(draw_name(rng, 1..=6));
        let mid = top.join_clean(draw_name(rng, 1..=6));
        let leaf = mid.join_clean(draw_name(rng, 1..=6));
        let sibling = top.join_clean(draw_name(rng, 1..=6).to_ascii_uppercase());
        ensure!(
            top.is_under(&top) && mid.is_under(&top) && leaf.is_under(&top),
            "invalid containment under {}",
            top.display()
        );
        ensure!(
            !top.is_strictly_under(&top) && mid.is_strictly_under(&top),
            "invalid strict containment under {}",
            top.display()
        );
        ensure!(!leaf.is_under(&sibling), "leaf under sibling");
        ensure!(
            leaf.is_under_any([sibling.as_path(), mid.as_path()]),
            "missing ancestor"
        );

        #[cfg(unix)]
        {
            let scratch = tempfile::TempDir::with_prefix("paths")?;
            let real_dir = scratch
                .path()
                .join(format!("real_{}", draw_ascii(rng, ALNUM, 1..=6)?));
            fs::create_dir_all(&real_dir).context("create real dir")?;
            let link_dir = scratch.path().join("alias");
            std::os::unix::fs::symlink(&real_dir, &link_dir).context("create symlink")?;
            let canonical_real = fs::canonicalize(&real_dir).context("canonicalize real dir")?;
            let miss = format!("miss_{}", draw_ascii(rng, ALNUM, 1..=6)?);
            ensure!(
                link_dir.join(&miss).canonicalize_existing_prefix() == canonical_real.join(&miss),
                "symlink prefix not canonicalized"
            );
        }
        Ok(())
    }

    fn glob_parsing_escaping_and_precedence(rng: &mut Rng) -> Result<()> {
        let plain = draw_path(rng, "/", b"abcdefghijklmnopqrstuvwxyz0123456789._-", 10, 4)?;
        ensure!(
            GlobPattern::parse(&plain)
                .context("parse plain path")?
                .is_none(),
            "plain path parsed as glob: {plain}"
        );
        let parsed = GlobPattern::parse(&format!("{plain}/*.log"))
            .context("parse wildcard")?
            .context("wildcard not recognized as glob")?;
        ensure!(
            parsed.base() == Path::new(&plain).clean_lexically(),
            "wrong glob base: {plain}"
        );
        ensure!(
            !parsed.is_recursive(),
            "shallow wildcard parsed as recursive"
        );

        let extra = rng.usize(1..=64);
        let long_base = format!("/{}", "a".repeat(MAX_GLOB_PATTERN_BYTES + extra));
        match GlobPattern::under(Path::new(&long_base), "*.txt") {
            Err(Error::Policy(PolicyViolation::GlobTooLong)) => (),
            Err(err) => return Err(err).context("unexpected oversized glob error"),
            Ok(_) => bail!("accepted oversized glob"),
        }

        let tag = draw_ascii(rng, ALNUM, 1..=6)?;
        let file = format!("{}.txt", draw_ascii(rng, ALNUM, 1..=6)?);
        let bracket_root = Path::new("/work").join_clean(format!("pkg-[ab]-{tag}"));
        let unescaped = Path::new("/work").join_clean(format!("pkg-a-{tag}"));
        let glob = test_glob(&bracket_root, "*.txt")?;
        ensure!(
            glob.matches_path(&bracket_root.join(&file)),
            "literal brackets did not match"
        );
        ensure!(
            !glob.matches_path(&unescaped.join(&file)),
            "literal brackets treated as character class"
        );

        let parent = Path::new("/").join_clean(draw_name(rng, 2..=6));
        let child = parent.join_clean(draw_name(rng, 2..=6));
        let disjoint = Path::new("/").join_clean(draw_name(rng, 2..=6).to_ascii_uppercase());
        let deny_all = test_glob(&parent, "**")?;
        let allow_shallow = test_glob(&parent, "*.toml")?;
        let allow_sub = test_glob(&child, "**")?;
        ensure!(
            child.overrides_deny(&deny_all),
            "child did not override deny"
        );
        ensure!(
            !disjoint.overrides_deny(&deny_all),
            "disjoint path overrode deny"
        );
        ensure!(
            allow_shallow.overrides_deny(&deny_all),
            "shallow glob did not override deny"
        );
        ensure!(
            allow_sub.overrides_deny(&deny_all),
            "nested glob did not override deny"
        );
        let mut patterns = vec![allow_sub.clone(), deny_all, allow_shallow, allow_sub];
        patterns.normalize_patterns();
        ensure!(
            patterns.len() == 3,
            "wrong normalized glob count: {}",
            patterns.len()
        );
        Ok(())
    }

    fn policy_links_carveouts_and_dbus(rng: &mut Rng) -> Result<()> {
        let mut expected = BTreeMap::new();
        let mut raw_links = Vec::new();
        for _ in 0..rng.usize(0..=16) {
            let raw = rng
                .choice(["/a/link", "/b/link", "/c/link", "/a/sub/link"])
                .context("choose denied link")?;
            let path = PathBuf::from(raw);
            let tier = draw_tier(rng);
            let entry = expected.entry(path.clone()).or_insert(tier);
            if tier == DenialTier::Always {
                *entry = tier;
            }
            raw_links.push(DeniedLink::new(path, tier));
        }
        let links = DeniedLinks::new(raw_links);
        let collected: Vec<(PathBuf, DenialTier)> =
            links.iter().map(|l| (l.path.clone(), l.tier)).collect();
        let expected_vec: Vec<(PathBuf, DenialTier)> =
            expected.iter().map(|(k, v)| (k.clone(), *v)).collect();
        ensure!(
            collected == expected_vec,
            "wrong denied links: {collected:?} vs {expected_vec:?}"
        );
        #[cfg(linux_supported)]
        for probe in ["/a/link", "/b/link", "/c/link", "/missing"] {
            let p = Path::new(probe);
            ensure!(
                links.contains(p) == expected.contains_key(p),
                "wrong link membership: {probe}"
            );
            ensure!(
                links.contains_always(p) == (expected.get(p) == Some(&DenialTier::Always)),
                "wrong link tier: {probe}"
            );
        }

        let deny_root = Path::new("/work").join_clean(draw_name(rng, 2..=6));
        let carved_dir = deny_root.join_clean(draw_name(rng, 2..=6));
        let leaf = format!("{}.txt", draw_name(rng, 2..=6));
        let glob_deny = test_glob(&deny_root, "**/*.secret")?;
        let glob_carve = test_glob(&carved_dir, "*.secret")?;
        let carveouts = Carveouts {
            roots: vec![carved_dir.clone()],
            patterns: vec![glob_carve],
        };
        let deny_globs = [glob_deny];
        let soft =
            DenyRuleSet::with_carveouts(std::slice::from_ref(&deny_root), &deny_globs, &carveouts);
        ensure!(
            soft.matches(&deny_root.join(&leaf)),
            "deny root did not match"
        );
        ensure!(
            !soft.matches(&carved_dir.join(&leaf)),
            "directory carveout ignored"
        );
        ensure!(
            !soft.matches(&carved_dir.join("ok.secret")),
            "glob carveout ignored"
        );

        #[cfg(target_os = "linux")]
        {
            let seg_a = draw_ascii(
                rng,
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._ -",
                1..=8,
            )?;
            let seg_b = draw_ascii(
                rng,
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,;=%_-",
                1..=8,
            )?;
            let expected_path = PathBuf::from(format!("/run/{seg_a}/{seg_b}"));
            let mut encoded = String::new();
            for &byte in expected_path.as_os_str().as_bytes() {
                if matches!(byte, b'%' | b',' | b';' | b'=') || rng.bool() {
                    write!(encoded, "%{byte:02X}").context("encode bus path")?;
                } else {
                    encoded.push(char::from(byte));
                }
            }
            let list = format!(
                "tcp:host=127.0.0.1,port=1;unix:path={encoded};unix:path=rel;unix:path=/;unix:path=/run/bad%00x;unix:path=/run/bad%ZZ"
            );
            ensure!(
                SupervisorSocketSet::bus_paths(OsStr::new(&list)) == [expected_path],
                "wrong bus path decoded from {list:?}"
            );
        }
        #[cfg(linux_supported)]
        check_supervisor_socket_mediation(rng).context("supervisor socket mediation")?;
        Ok(())
    }

    fn resolver_validation_anchoring_and_exec_state(rng: &mut Rng) -> Result<()> {
        let scratch = tempfile::TempDir::with_prefix("res")?;
        let p1 = rng.u16(1..);
        let p2 = rng.u16(1..);
        let local_bind = rng.bool();
        let services = draw_services(rng, "com.test.", 6);
        let settings = Settings {
            network: SandboxNetwork {
                allow_network: false,
                allow_local_binding: local_bind,
                http_proxy_port: Some(p1),
                socks_proxy_port: Some(p2),
                ..SandboxNetwork::default()
            },
            macos: SandboxDarwin {
                allow_mach_lookup: services,
                ..SandboxDarwin::default()
            },
            ..Settings::default()
        };
        let policy = settings
            .resolve(scratch.path(), None)
            .context("resolve valid policy")?;
        let mut expected_ports = vec![p1, p2];
        expected_ports.sort_unstable();
        expected_ports.dedup();
        let expected = NetworkAccess::Restricted {
            connect_tcp_ports: expected_ports,
            bind: if local_bind {
                IpBindAccess::Localhost
            } else {
                IpBindAccess::Deny
            },
            unix_socket_access: UnixSocketAccess::Denied,
        };
        ensure!(
            policy.network_access == expected,
            "wrong resolved network access"
        );

        let base_dir = scratch.path().join("base");
        let extra_dir = scratch.path().join("extra_root");
        let file_root = scratch.path().join("single_file.txt");
        fs::create_dir_all(&base_dir).context("create base")?;
        fs::create_dir_all(&extra_dir).context("create extra")?;
        fs::write(&file_root, b"x").context("create file root")?;
        let mut rel_deny = format!(".{}", draw_name(rng, 2..=6));
        if rng.bool() {
            rel_deny.push('/');
            rel_deny.push_str(&draw_name(rng, 2..=6));
        }
        let anchored = Settings {
            filesystem: SandboxFilesystem {
                allow_write: vec![
                    PathSelector::Literal {
                        literal: base_dir.to_string_lossy().into_owned(),
                    },
                    PathSelector::Literal {
                        literal: extra_dir.to_string_lossy().into_owned(),
                    },
                    PathSelector::Literal {
                        literal: file_root.to_string_lossy().into_owned(),
                    },
                ],
                deny_write: vec![PathSelector::Literal {
                    literal: rel_deny.clone(),
                }],
                ..SandboxFilesystem::default()
            },
            ..Settings::default()
        }
        .resolve(&base_dir, None)
        .context("resolve anchored write policy")?;
        for dir in [&base_dir, &extra_dir] {
            ensure!(
                anchored
                    .write_denials
                    .roots
                    .contains(&dir.normalize().join_clean(&rel_deny)),
                "missing {rel_deny} under {}",
                dir.display()
            );
        }
        ensure!(
            !anchored
                .write_denials
                .roots
                .contains(&file_root.normalize().join_clean(&rel_deny)),
            "relative denial anchored under a file"
        );

        #[cfg(not(target_os = "windows"))]
        check_always_dominance_and_symlink_tiers(rng).context("always-deny precedence")?;
        #[cfg(linux_supported)]
        check_exec_state_roundtrip(rng).context("exec state roundtrip")?;
        Ok(())
    }

    fn monitor_calls_and_replies(rng: &mut Rng) -> Result<()> {
        let mut noisy = || -> String {
            (0..rng.usize(0..=32))
                .map(|_| {
                    if rng.bool() {
                        rng.char('\0'..='\x7f')
                    } else {
                        rng.char(..)
                    }
                })
                .collect()
        };
        let program = noisy();
        let message = noisy();
        let has_errno = rng.bool();
        let source = if has_errno {
            std::io::Error::from_raw_os_error(2)
        } else {
            std::io::Error::other(message.clone())
        };
        let launch = Error::LaunchFailed {
            tool: PathBuf::from(&program),
            source: Box::new(source),
        };
        let launch = Varlink
            .encode(&Event::Failure(&launch.into()))
            .context("encode launch failure")?;
        let parsed = verify_monitor_framing(&launch)?;
        ensure!(
            parsed["method"] == "io.github.landstrip.Monitor.Fail",
            "wrong launch method"
        );
        ensure!(parsed["oneway"] == true, "launch failure is not one-way");
        ensure!(
            parsed["parameters"]["error"] == "io.github.landstrip.Sandbox.LaunchFailed",
            "wrong launch error"
        );
        let params = &parsed["parameters"]["parameters"];
        ensure!(params["program"] == program, "launch program changed");
        ensure!(
            params["diagnostic"]["system"].is_object() == has_errno,
            "wrong launch errno presence"
        );

        let usage = Error::Usage {
            message: message.clone(),
        };
        let usage = Varlink
            .encode(&Event::Failure(&usage.into()))
            .context("encode usage failure")?;
        let parsed = verify_monitor_framing(&usage)?;
        ensure!(
            parsed["parameters"]["error"] == "io.github.landstrip.Sandbox.InvalidArgument",
            "wrong usage error"
        );
        ensure!(
            parsed["parameters"]["parameters"]["message"] == message,
            "usage message changed"
        );

        let error = anyhow::anyhow!(message.clone());
        let internal = Varlink
            .encode(&Event::Failure(&error))
            .context("encode internal failure")?;
        let parsed = verify_monitor_framing(&internal)?;
        ensure!(
            parsed["parameters"]["error"] == "io.github.landstrip.Sandbox.InternalError",
            "wrong internal error"
        );
        ensure!(
            parsed["parameters"]["parameters"]["diagnostic"]["message"] == message,
            "internal diagnostic changed"
        );

        #[cfg(linux_supported)]
        check_linux_monitor(rng, &program, &message).context("Linux monitor calls and replies")?;
        Ok(())
    }
}
