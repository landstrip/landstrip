// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::{SandboxContext, TrapRecord};
use super::machine::{Require, ScenarioMachine};
use super::state::robust_remove;
use crate::config::{
    AppContainerMode, PathSelector, PolicyFormat, SandboxDarwin, SandboxFilesystem, SandboxNetwork,
    SandboxWindows, SelectorMode, SelectorPath, Settings,
};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use crate::error::Mechanism;
use crate::error::{Error, PolicyViolation};
use crate::paths::{GlobPattern, NormalizePatterns, NormalizeRoots, OverridesDeny, PathExt};
#[cfg(target_os = "linux")]
use crate::policy::SupervisorSocketSet;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use crate::policy::exec_state::Rules;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use crate::policy::{
    AccessPolicy, DenialReason, DenialScope, ReadAccess, SessionBus, UnixPathAccess,
};
use crate::policy::{
    Carveouts, DenialTier, DeniedLink, DeniedLinks, DenyRuleSet, IpBindAccess, NetworkAccess,
    UnixSocketAccess,
};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use crate::trap::{
    FilesystemDenial, NetworkOperation, ProcessContext, Reply, ReplyAction, TrapOperation,
};
use crate::trap::{LaunchTrap, Trap, UsageTrap};
use hegel::{TestCase, generators as gs};
use serde_json::json;
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::fmt::Write;
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::str::FromStr;

const MAX_GLOB_PATTERN_BYTES: usize = 4096;

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let dir =
            SandboxContext::scratch_root().join(format!("{prefix}-{}", SandboxContext::next_id()));
        fs::create_dir_all(&dir).require("create policy scratch dir");
        Self(dir)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = robust_remove(&self.0);
    }
}

fn draw_selector(tc: &TestCase) -> PathSelector {
    let raw = tc.draw(gs::from_regex(
        r"(/|~|~/|rel/)[a-z0-9_-]{1,8}(/[a-z0-9_*?-]{1,8}){0,2}",
    ));
    match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => PathSelector::Bare(raw),
        1 => PathSelector::Literal { literal: raw },
        _ => PathSelector::Glob { glob: raw },
    }
}

fn draw_selector_vec(tc: &TestCase) -> Vec<PathSelector> {
    let len = tc.draw(gs::integers::<usize>().min_value(0).max_value(4));
    (0..len).map(|_| draw_selector(tc)).collect()
}

fn draw_settings(tc: &TestCase) -> Settings {
    let services = tc.draw(gs::vecs(gs::from_regex(r"com\.example\.[a-z]{2,8}\*?")).max_size(4));
    let log_tag = tc
        .draw(gs::booleans())
        .then(|| tc.draw(gs::from_regex(r"[A-Za-z0-9._:-]{1,12}")));
    let has_supervisor = tc.draw(gs::booleans());
    Settings {
        filesystem: SandboxFilesystem {
            allow_write: draw_selector_vec(tc),
            deny_write: draw_selector_vec(tc),
            allow_read: draw_selector_vec(tc),
            deny_read: draw_selector_vec(tc),
            deny_read_always: draw_selector_vec(tc),
            deny_write_always: draw_selector_vec(tc),
        },
        network: SandboxNetwork {
            allow_network: tc.draw(gs::booleans()),
            allow_local_binding: tc.draw(gs::booleans()),
            allow_all_unix_sockets: tc.draw(gs::booleans()),
            allow_unix_sockets: draw_selector_vec(tc),
            supervisor_sockets: has_supervisor.then(|| draw_selector_vec(tc)),
            http_proxy_port: tc
                .draw(gs::booleans())
                .then(|| tc.draw(gs::integers::<u16>().min_value(1))),
            socks_proxy_port: tc
                .draw(gs::booleans())
                .then(|| tc.draw(gs::integers::<u16>().min_value(1))),
        },
        macos: SandboxDarwin {
            allow_trustd: tc.draw(gs::booleans()),
            allow_mach_lookup: services,
            allow_apple_events: tc.draw(gs::booleans()),
            allow_pty: tc.draw(gs::booleans()),
            log_tag,
        },
        windows: SandboxWindows {
            app_container_mode: if tc.draw(gs::booleans()) {
                AppContainerMode::Lpac
            } else {
                AppContainerMode::Standard
            },
            allow_loopback: tc.draw(gs::booleans()),
            allow_additive_grants: tc.draw(gs::booleans()),
        },
    }
}

fn verify_first_document_dedup() {
    let scratch = ScratchDir::new("dedup");
    let empty = scratch.0.join("empty.json");
    let policy = scratch.0.join("policy.json");
    fs::write(&empty, "{}").require("write empty policy");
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
        .require("encode policy"),
    )
    .require("write policy");

    let single = Settings::load(
        std::slice::from_ref(&policy),
        PolicyFormat::Json,
        None,
        &scratch.0,
    )
    .require("load single policy");
    let after_empty = Settings::load(&[empty, policy], PolicyFormat::Json, None, &scratch.0)
        .require("load empty + policy");

    assert_eq!(single, after_empty);
    assert_eq!(
        single.filesystem.allow_write,
        vec![
            PathSelector::Bare("/0".to_owned()),
            PathSelector::Bare("/1".to_owned()),
        ]
    );
    assert_eq!(
        single.network.supervisor_sockets,
        Some(vec![PathSelector::Bare("/sock".to_owned())])
    );
    assert_eq!(
        single.macos.allow_mach_lookup,
        vec!["com.example.svc".to_owned()]
    );
}

fn verify_stanza_framing(stanza: &str) -> TrapRecord {
    assert!(stanza.ends_with("\n\n"));
    assert!(!stanza.contains('\r'));
    let body = stanza.strip_suffix("\n\n").require("stanza suffix");
    assert!(!body.is_empty());
    for line in body.split('\n') {
        assert!(!line.is_empty());
        assert!(line.contains('='));
    }
    let mut records = TrapRecord::parse_stream(stanza);
    assert_eq!(records.len(), 1);
    records.remove(0)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn draw_exec_paths(tc: &TestCase) -> Vec<PathBuf> {
    tc.draw(gs::vecs(gs::from_regex(r"/sandbox(/[a-z0-9_-]{1,8}){1,3}")).max_size(4))
        .into_iter()
        .map(PathBuf::from)
        .collect()
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn draw_exec_patterns(tc: &TestCase) -> Vec<GlobPattern> {
    let count = tc.draw(gs::integers::<usize>().min_value(0).max_value(3));
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = tc.draw(gs::from_regex(r"[a-z0-9]{1,5}"));
        let base = if tc.draw(gs::booleans()) {
            Path::new("/work").join_clean(format!("dir-[ab]-{tag}"))
        } else {
            Path::new("/work").join_clean(format!("plain-{tag}"))
        };
        let suffix = if tc.draw(gs::booleans()) {
            "*.log"
        } else {
            "**/*.rs"
        };
        out.push(
            GlobPattern::under(&base, suffix)
                .require("compile exec test glob")
                .require("must be glob"),
        );
    }
    out
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn draw_exec_denial_scope(tc: &TestCase) -> DenialScope {
    DenialScope {
        roots: draw_exec_paths(tc),
        patterns: draw_exec_patterns(tc),
        carveouts: Carveouts {
            roots: draw_exec_paths(tc),
            patterns: draw_exec_patterns(tc),
        },
        always_roots: draw_exec_paths(tc),
        always_patterns: draw_exec_patterns(tc),
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn check_exec_state_roundtrip(tc: &TestCase) {
    let bracket_base = Path::new("/isolated").join_clean("pkg-[ab]");
    let bracket_glob = GlobPattern::under(&bracket_base, "*.txt")
        .require("bracket glob")
        .require("some");

    let mut write_denials = draw_exec_denial_scope(tc);
    write_denials.patterns.push(bracket_glob);

    let read_access = match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => ReadAccess::Unrestricted,
        1 => ReadAccess::AllowRoots(draw_exec_paths(tc)),
        _ => ReadAccess::OutsideDenied {
            denied_roots: draw_exec_paths(tc),
            allow_roots: draw_exec_paths(tc),
        },
    };
    let unix_socket_access = match tc.draw(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => UnixSocketAccess::Unrestricted,
        1 => UnixSocketAccess::AllowPaths(draw_exec_paths(tc)),
        _ => UnixSocketAccess::Denied,
    };
    let network_access = if tc.draw(gs::booleans()) {
        NetworkAccess::Unrestricted { unix_socket_access }
    } else {
        let mut ports = tc.draw(gs::vecs(gs::integers::<u16>().min_value(1)).max_size(3));
        ports.sort_unstable();
        ports.dedup();
        NetworkAccess::Restricted {
            connect_tcp_ports: ports,
            bind: if tc.draw(gs::booleans()) {
                IpBindAccess::Localhost
            } else {
                IpBindAccess::Deny
            },
            unix_socket_access,
        }
    };
    let raw_links = tc
        .draw(
            gs::vecs(gs::tuples!(
                gs::from_regex(r"/links/[a-z]{1,4}"),
                gs::booleans()
            ))
            .max_size(6),
        )
        .into_iter()
        .map(|(p, always)| {
            DeniedLink::new(
                PathBuf::from(p),
                if always {
                    DenialTier::Always
                } else {
                    DenialTier::Queryable
                },
            )
        })
        .collect();
    let system = draw_exec_paths(tc);
    let buses: Vec<SessionBus> = tc
        .draw(
            gs::vecs(gs::tuples!(
                gs::from_regex(r"/run/user/1000/bus_[a-z]{1,4}"),
                gs::booleans(),
            ))
            .max_size(3),
        )
        .into_iter()
        .map(|(p, allowed)| SessionBus {
            path: PathBuf::from(p),
            allowed,
        })
        .collect();
    let mut all = system.clone();
    all.extend(buses.iter().map(|b| b.path.clone()));

    let policy = build_exec_policy(
        tc,
        write_denials,
        raw_links,
        read_access,
        network_access,
        SupervisorSocketSet {
            all,
            system,
            session_buses: buses,
        },
    );
    let encoded = serde_json::to_string(&Rules::save(&policy)).require("serialize exec rules");
    let decoded: Rules = serde_json::from_str(&encoded).require("deserialize exec rules");
    let restored = decoded.restore().require("restore exec rules");
    assert_eq!(restored, policy);
    assert!(
        restored
            .write_denials
            .is_denied(&bracket_base.join("note.txt"))
    );
    assert!(
        !restored
            .write_denials
            .is_denied(&Path::new("/isolated").join_clean("pkg-a").join("note.txt"))
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn build_exec_policy(
    tc: &TestCase,
    write_denials: DenialScope,
    raw_links: Vec<DeniedLink>,
    read_access: ReadAccess,
    network_access: NetworkAccess,
    supervisor_sockets: SupervisorSocketSet,
) -> AccessPolicy {
    AccessPolicy {
        write_roots: draw_exec_paths(tc),
        write_denials,
        write_denied_links: DeniedLinks::new(raw_links),
        read_access,
        read_denials: draw_exec_denial_scope(tc),
        read_symlinks: draw_exec_paths(tc),
        network_access,
        supervisor_sockets,
        macos: SandboxDarwin {
            allow_trustd: tc.draw(gs::booleans()),
            allow_mach_lookup: tc
                .draw(gs::vecs(gs::from_regex(r"com\.svc\.[a-z]{2,5}")).max_size(3)),
            allow_apple_events: tc.draw(gs::booleans()),
            allow_pty: tc.draw(gs::booleans()),
            log_tag: tc
                .draw(gs::booleans())
                .then(|| tc.draw(gs::from_regex(r"[a-z0-9_-]{1,8}"))),
        },
        app_container_mode: if tc.draw(gs::booleans()) {
            AppContainerMode::Lpac
        } else {
            AppContainerMode::Standard
        },
        allow_windows_loopback: tc.draw(gs::booleans()),
        allow_windows_additive_grants: tc.draw(gs::booleans()),
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn check_linux_trap_and_reply(tc: &TestCase, program: &str, message: &str) {
    let path_text = format!(
        "/work/{}",
        tc.draw(gs::from_regex(r"[a-z0-9=\n\r\\_-]{1,16}"))
    );
    let same_req = tc.draw(gs::booleans());
    let req_text = if same_req {
        path_text.clone()
    } else {
        format!(
            "rel/{}",
            tc.draw(gs::from_regex(r"[a-z0-9=\n\r\\_-]{1,16}"))
        )
    };
    let query_id = tc
        .draw(gs::booleans())
        .then(|| tc.draw(gs::integers::<u64>().min_value(1)));
    let pid = tc.draw(gs::integers::<u32>().min_value(1));
    let denial = FilesystemDenial {
        operation: if tc.draw(gs::booleans()) {
            TrapOperation::Read
        } else {
            TrapOperation::Write
        },
        path: PathBuf::from(&path_text),
        requested_path: PathBuf::from(&req_text),
        syscall: "openat",
        flags: vec!["O_RDONLY", "O_CLOEXEC"],
        reason: if tc.draw(gs::booleans()) {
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
    let borrowed = denial.to_trap(query_id, Mechanism::Seccomp).to_string();
    let owned = denial.into_trap(query_id, Mechanism::Seccomp).to_string();
    assert_eq!(borrowed, owned);
    let parsed_fs = verify_stanza_framing(&borrowed);
    assert_eq!(parsed_fs.get("kind"), Some("filesystem"));
    assert_eq!(parsed_fs.get("path"), Some(path_text.as_str()));
    assert_eq!(
        parsed_fs.get("requested_path"),
        (!same_req).then_some(req_text.as_str())
    );
    assert_eq!(parsed_fs.get("flags"), Some("O_RDONLY,O_CLOEXEC"));
    assert_eq!(parsed_fs.get("exe"), Some(program));
    assert_eq!(parsed_fs.get("cwd"), Some(message));

    let net = Trap::network(
        NetworkOperation::Connect,
        req_text.clone(),
        ProcessContext {
            pid,
            exe: None,
            cwd: None,
        },
        query_id,
        Mechanism::Kvm,
    );
    let parsed_net = verify_stanza_framing(&net.to_string());
    assert_eq!(parsed_net.get("kind"), Some("network"));
    assert_eq!(parsed_net.get("target"), Some(req_text.as_str()));
    assert_eq!(parsed_net.get("exe"), None);

    let reply_qid = tc.draw(gs::integers::<u64>().min_value(1));
    let allow = tc.draw(gs::booleans());
    let extra = tc
        .draw(gs::from_regex(r"[a-z0-9]{0,8}"))
        .replace('\\', r"\\");
    let action_str = if allow { "allow" } else { "deny" };
    let stanza =
        format!("\nfuture_field={extra}\\nline2\nquery_id={reply_qid}\naction={action_str}\n\n");
    let reply = Reply::from_str(&stanza).require("parse valid reply");
    assert_eq!(
        reply,
        Reply {
            query_id: reply_qid,
            action: if allow {
                ReplyAction::Allow
            } else {
                ReplyAction::Deny
            },
        }
    );
    for invalid in [
        "query_id=0\naction=allow\n\n",
        "query_id=abc\naction=allow\n\n",
        "query_id=1\nquery_id=2\naction=allow\n\n",
        "query_id=1\naction=allow\naction=deny\n\n",
        "action=allow\n\n",
        "query_id=1\n\n",
        "query_id=1\nbroken_line\naction=allow\n\n",
        "query_id=1\naction=allow\\x\n\n",
        "query_id=1\naction=allow\\",
    ] {
        assert!(Reply::from_str(invalid).is_err());
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn check_supervisor_socket_mediation(tc: &TestCase) {
    let unrestricted_unix = tc.draw(gs::booleans());
    let allow_other = tc.draw(gs::booleans());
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
        read_symlinks: Vec::new(),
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
        macos: SandboxDarwin::default(),
        app_container_mode: AppContainerMode::Lpac,
        allow_windows_loopback: false,
        allow_windows_additive_grants: false,
    };

    assert_eq!(
        policy.unix_path_access(&sys_sock, None, true),
        UnixPathAccess::Supervisor
    );
    assert_eq!(
        policy.unix_path_access(&sys_sock, None, false),
        UnixPathAccess::Supervisor
    );
    assert_eq!(
        policy.unix_path_access(&bus_allowed, None, false),
        UnixPathAccess::Supervisor
    );
    assert_eq!(
        policy.unix_path_access(&bus_allowed, None, true),
        UnixPathAccess::SessionBus {
            label: &bus_allowed,
            allowed: true,
        }
    );
    assert_eq!(
        policy.unix_path_access(&bus_blocked, None, true),
        if unrestricted_unix {
            UnixPathAccess::Supervisor
        } else {
            UnixPathAccess::SessionBus {
                label: &bus_blocked,
                allowed: false,
            }
        }
    );
    assert_eq!(
        policy.unix_path_access(&app_sock, None, true),
        if unrestricted_unix || allow_other {
            UnixPathAccess::Allowed
        } else {
            UnixPathAccess::Denied
        }
    );
}

#[cfg(not(target_os = "windows"))]
fn check_always_dominance_and_symlink_tiers(tc: &TestCase) {
    let scratch = ScratchDir::new("dom");
    let work = scratch.0.join("work");
    let secret_dir = work.join("secrets");
    let real_vault = scratch.0.join("real_vault");
    fs::create_dir_all(&secret_dir).require("create secrets");
    fs::create_dir_all(&real_vault).require("create vault");

    let link_vault = work.join("vault_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_vault, &link_vault).require("symlink vault");

    let sub_name = tc.draw(gs::from_regex(r"[a-z]{2,6}"));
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

    let policy = settings.resolve(&work).require("resolve dominance policy");
    let norm_secret = secret_dir.normalize();
    assert!(!policy.write_roots.contains(&norm_secret));
    assert!(!policy.write_denials.carveouts.roots.contains(&norm_secret));
    assert!(policy.write_denials.always_roots.contains(&norm_secret));
    assert!(!policy.read_denials.carveouts.roots.contains(&norm_secret));
    assert!(policy.read_denials.always_roots.contains(&norm_secret));

    #[cfg(unix)]
    {
        let canonical_link = fs::canonicalize(&work)
            .require("canonicalize work")
            .join("vault_link");
        assert!(
            policy
                .write_denied_links
                .iter()
                .any(|item| item.path == canonical_link && item.tier == DenialTier::Always)
        );
    }
}

pub struct Policy;

impl ScenarioMachine for Policy {
    const STEPS: i64 = 12;

    fn new(_ctx: SandboxContext) -> Self {
        verify_first_document_dedup();
        Self
    }
}

#[hegel::state_machine]
#[allow(
    clippy::needless_pass_by_value,
    clippy::unused_self,
    reason = "Hegel state machine rules take &mut self and TestCase by value"
)]
impl Policy {
    #[rule]
    fn config_json_yaml_roundtrip(&mut self, tc: TestCase) {
        let settings = draw_settings(&tc);
        let json_doc = serde_json::to_string(&settings).require("serialize json");
        let yaml_doc = serde_yml::to_string(&settings).require("serialize yaml");
        let from_json = PolicyFormat::Json
            .parse_document(&json_doc)
            .require("parse json");
        let from_yaml = PolicyFormat::Yaml
            .parse_document(&yaml_doc)
            .require("parse yaml");
        assert_eq!(from_json, from_yaml);
        let decoded: Settings = serde_json::from_value(from_json).require("decode settings");
        assert_eq!(decoded, settings);
    }

    #[rule]
    fn config_newline_path_lists(&mut self, tc: TestCase) {
        let items = tc.draw(
            gs::vecs(gs::from_regex(r"(/[a-z0-9_-]{1,8}){1,3}"))
                .min_size(0)
                .max_size(6),
        );
        let mut lines = String::new();
        for item in &items {
            if tc.draw(gs::booleans()) {
                lines.push_str("  \n");
            }
            let lead = tc.draw(gs::from_regex(r"[ \t]{0,3}"));
            let trail = tc.draw(gs::from_regex(r"[ \t]{0,3}"));
            let nl = if tc.draw(gs::booleans()) {
                "\r\n"
            } else {
                "\n"
            };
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
        let parsed_lines = PolicyFormat::Json
            .parse_document(&line_doc.to_string())
            .require("parse lines json");
        let parsed_list = PolicyFormat::Json
            .parse_document(&list_doc.to_string())
            .require("parse list json");
        let parsed_yaml = PolicyFormat::Yaml
            .parse_document(&line_doc.to_string())
            .require("parse lines yaml");
        let mut yaml_block = String::from("filesystem:\n  allowWrite: |\n");
        for item in &items {
            yaml_block.push_str("    ");
            yaml_block.push_str(item);
            yaml_block.push_str("\n\n");
        }
        let parsed_block = PolicyFormat::Yaml
            .parse_document(&yaml_block)
            .require("parse yaml block scalar");
        assert_eq!(parsed_lines, parsed_list);
        assert_eq!(parsed_yaml, parsed_list);
        assert_eq!(
            parsed_block.pointer("/filesystem/allowWrite"),
            parsed_list.pointer("/filesystem/allowWrite")
        );
    }

    #[rule]
    fn config_selectors_and_merge(&mut self, tc: TestCase) {
        for empty in [
            PathSelector::Bare(String::new()),
            PathSelector::Literal {
                literal: String::new(),
            },
            PathSelector::Glob {
                glob: String::new(),
            },
        ] {
            let err = empty.parse().err().require("empty path must fail");
            assert!(matches!(err, Error::Policy(PolicyViolation::EmptyPath)));
        }
        assert_eq!(
            PathSelector::Bare("~".to_owned()).parse().require("tilde"),
            (SelectorMode::Bare, SelectorPath::Home(None))
        );
        let sub = tc.draw(gs::from_regex(r"[a-z0-9_-]{1,10}(/[a-z0-9_-]{1,10}){0,2}"));
        let home_sel = PathSelector::Glob {
            glob: format!("~/{sub}"),
        };
        assert_eq!(
            home_sel.parse().require("home sub"),
            (SelectorMode::Glob, SelectorPath::Home(Some(sub.as_str())))
        );
        #[cfg(unix)]
        {
            let rooted_raw = format!("/{sub}");
            let rooted_sel = PathSelector::Bare(rooted_raw.clone());
            assert_eq!(
                rooted_sel.parse().require("rooted"),
                (
                    SelectorMode::Bare,
                    SelectorPath::Rooted(rooted_raw.as_str())
                )
            );
        }
        let rel_sel = PathSelector::Literal {
            literal: sub.clone(),
        };
        assert_eq!(
            rel_sel.parse().require("relative"),
            (SelectorMode::Literal, SelectorPath::Relative(sub.as_str()))
        );

        let base = draw_settings(&tc);
        let overlay = draw_settings(&tc);
        let scratch = ScratchDir::new("cfg");
        let first = scratch.0.join("base.json");
        let second = scratch.0.join("overlay.json");
        fs::write(&first, serde_json::to_vec(&base).require("encode base")).require("write base");
        fs::write(
            &second,
            serde_json::to_vec(&overlay).require("encode overlay"),
        )
        .require("write overlay");
        let loaded = Settings::load(&[first, second], PolicyFormat::Json, None, &scratch.0)
            .require("load merged settings");
        assert_eq!(loaded.network.allow_network, overlay.network.allow_network);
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
        assert_eq!(loaded.filesystem.allow_write, dedup_expected);
        for invalid in [
            "[]",
            "42",
            r#"{"filesystem": []}"#,
            r#"{"unknownField": true}"#,
            r#"{"filesystem": {"extra": []}}"#,
        ] {
            assert!(PolicyFormat::Json.parse_document(invalid).is_err());
            assert!(PolicyFormat::Yaml.parse_document(invalid).is_err());
        }
    }

    #[rule]
    fn paths_cleaning_containment_and_symlinks(&mut self, tc: TestCase) {
        assert!(Path::new(".").clean_lexically().as_os_str().is_empty());
        let segments = tc.draw(
            gs::vecs(gs::sampled_from(vec![
                "alpha", "beta", "gamma", ".", "..", "sub_1",
            ]))
            .min_size(1)
            .max_size(8),
        );
        let mut raw = if tc.draw(gs::booleans()) {
            PathBuf::from("/")
        } else {
            PathBuf::new()
        };
        for seg in &segments {
            raw.push(seg);
        }
        let once = raw.clean_lexically();
        assert_eq!(once, once.clean_lexically());
        assert_eq!(raw.join_clean("."), once);

        let mut roots = tc
            .draw(
                gs::vecs(gs::from_regex(
                    r"(/[a-z]{1,5})(\./[a-z]{1,5}|/[a-z]{1,5}){0,3}",
                ))
                .max_size(10),
            )
            .into_iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        roots.normalize_roots();
        let snapshot = roots.clone();
        roots.normalize_roots();
        assert_eq!(roots, snapshot);
        for pair in roots.windows(2) {
            assert!(pair[0] < pair[1]);
        }

        let top = Path::new("/").join_clean(tc.draw(gs::from_regex(r"[a-z]{1,6}")));
        let mid = top.join_clean(tc.draw(gs::from_regex(r"[a-z]{1,6}")));
        let leaf = mid.join_clean(tc.draw(gs::from_regex(r"[a-z]{1,6}")));
        let sibling = top.join_clean(tc.draw(gs::from_regex(r"[A-Z]{1,6}")));
        assert!(top.is_under(&top) && mid.is_under(&top) && leaf.is_under(&top));
        assert!(!top.is_strictly_under(&top) && mid.is_strictly_under(&top));
        assert!(!leaf.is_under(&sibling));
        assert!(leaf.is_under_any([sibling.as_path(), mid.as_path()]));

        #[cfg(unix)]
        {
            let scratch = ScratchDir::new("paths");
            let real_dir = scratch
                .0
                .join(tc.draw(gs::from_regex(r"real_[a-z0-9]{1,6}")));
            fs::create_dir_all(&real_dir).require("create real dir");
            let link_dir = scratch.0.join("alias");
            std::os::unix::fs::symlink(&real_dir, &link_dir).require("create symlink");
            let canonical_real = fs::canonicalize(&real_dir).require("canonicalize real dir");
            let miss = tc.draw(gs::from_regex(r"miss_[a-z0-9]{1,6}"));
            assert_eq!(
                link_dir.join(&miss).canonicalize_existing_prefix(),
                canonical_real.join(&miss)
            );
        }
    }

    #[rule]
    fn glob_parsing_escaping_and_precedence(&mut self, tc: TestCase) {
        let plain = tc.draw(gs::from_regex(r"(/[a-z0-9._-]{1,10}){1,4}"));
        assert_eq!(GlobPattern::parse(&plain).require("parse plain"), None);
        let parsed = GlobPattern::parse(&format!("{plain}/*.log"))
            .require("parse wildcard")
            .require("wildcard must be glob");
        assert_eq!(parsed.base(), Path::new(&plain).clean_lexically());
        assert!(!parsed.is_recursive());

        let extra = tc.draw(gs::integers::<usize>().min_value(1).max_value(64));
        let long_base = format!("/{}", "a".repeat(MAX_GLOB_PATTERN_BYTES + extra));
        let err = GlobPattern::under(Path::new(&long_base), "*.txt")
            .err()
            .require("oversized glob must fail");
        assert!(matches!(err, Error::Policy(PolicyViolation::GlobTooLong)));

        let tag = tc.draw(gs::from_regex(r"[a-z0-9]{1,6}"));
        let file = tc.draw(gs::from_regex(r"[a-z0-9]{1,6}\.txt"));
        let bracket_root = Path::new("/work").join_clean(format!("pkg-[ab]-{tag}"));
        let unescaped = Path::new("/work").join_clean(format!("pkg-a-{tag}"));
        let glob = GlobPattern::under(&bracket_root, "*.txt")
            .require("compile bracket glob")
            .require("must produce glob");
        assert!(glob.matches_path(&bracket_root.join(&file)));
        assert!(!glob.matches_path(&unescaped.join(&file)));

        let parent = Path::new("/").join_clean(tc.draw(gs::from_regex(r"[a-z]{2,6}")));
        let child = parent.join_clean(tc.draw(gs::from_regex(r"[a-z]{2,6}")));
        let disjoint = Path::new("/").join_clean(tc.draw(gs::from_regex(r"[A-Z]{2,6}")));
        let deny_all = GlobPattern::under(&parent, "**")
            .require("deny all")
            .require("some");
        let allow_shallow = GlobPattern::under(&parent, "*.toml")
            .require("allow shallow")
            .require("some");
        let allow_sub = GlobPattern::under(&child, "**")
            .require("allow sub")
            .require("some");
        assert!(child.overrides_deny(&deny_all));
        assert!(!disjoint.overrides_deny(&deny_all));
        assert!(allow_shallow.overrides_deny(&deny_all));
        assert!(allow_sub.overrides_deny(&deny_all));
        let mut patterns = vec![allow_sub.clone(), deny_all, allow_shallow, allow_sub];
        patterns.normalize_patterns();
        assert_eq!(patterns.len(), 3);
    }

    #[rule]
    fn policy_links_carveouts_and_dbus(&mut self, tc: TestCase) {
        let entries = tc.draw(
            gs::vecs(gs::tuples!(
                gs::sampled_from(vec!["/a/link", "/b/link", "/c/link", "/a/sub/link"]),
                gs::booleans(),
            ))
            .max_size(16),
        );
        let mut expected: BTreeMap<PathBuf, DenialTier> = BTreeMap::new();
        let raw_links = entries
            .into_iter()
            .map(|(raw, always)| {
                let path = PathBuf::from(raw);
                let tier = if always {
                    DenialTier::Always
                } else {
                    DenialTier::Queryable
                };
                expected
                    .entry(path.clone())
                    .and_modify(|prev| {
                        if tier == DenialTier::Always {
                            *prev = DenialTier::Always;
                        }
                    })
                    .or_insert(tier);
                DeniedLink::new(path, tier)
            })
            .collect();
        let links = DeniedLinks::new(raw_links);
        let collected: Vec<(PathBuf, DenialTier)> =
            links.iter().map(|l| (l.path.clone(), l.tier)).collect();
        let expected_vec: Vec<(PathBuf, DenialTier)> =
            expected.iter().map(|(k, v)| (k.clone(), *v)).collect();
        assert_eq!(collected, expected_vec);
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        for probe in ["/a/link", "/b/link", "/c/link", "/missing"] {
            let p = Path::new(probe);
            assert_eq!(links.contains(p), expected.contains_key(p));
            assert_eq!(
                links.contains_always(p),
                expected.get(p) == Some(&DenialTier::Always)
            );
        }

        let deny_root = Path::new("/work").join_clean(tc.draw(gs::from_regex(r"[a-z]{2,6}")));
        let carved_dir = deny_root.join_clean(tc.draw(gs::from_regex(r"[a-z]{2,6}")));
        let leaf = tc.draw(gs::from_regex(r"[a-z]{2,6}\.txt"));
        let glob_deny = GlobPattern::under(&deny_root, "**/*.secret")
            .require("secret glob")
            .require("some");
        let glob_carve = GlobPattern::under(&carved_dir, "*.secret")
            .require("carve glob")
            .require("some");
        let carveouts = Carveouts {
            roots: vec![carved_dir.clone()],
            patterns: vec![glob_carve],
        };
        let deny_globs = [glob_deny];
        let soft =
            DenyRuleSet::with_carveouts(std::slice::from_ref(&deny_root), &deny_globs, &carveouts);
        assert!(soft.matches(&deny_root.join(&leaf)));
        assert!(!soft.matches(&carved_dir.join(&leaf)));
        assert!(!soft.matches(&carved_dir.join("ok.secret")));

        #[cfg(target_os = "linux")]
        {
            let seg_a = tc.draw(gs::from_regex(r"[a-zA-Z0-9._ -]{1,8}"));
            let seg_b = tc.draw(gs::from_regex(r"[a-zA-Z0-9,;=%_-]{1,8}"));
            let expected_path = PathBuf::from(format!("/run/{seg_a}/{seg_b}"));
            let mut encoded = String::new();
            for &byte in expected_path.as_os_str().as_bytes() {
                if matches!(byte, b'%' | b',' | b';' | b'=') || tc.draw(gs::booleans()) {
                    let _ = write!(encoded, "%{byte:02X}");
                } else {
                    encoded.push(char::from(byte));
                }
            }
            let list = format!(
                "tcp:host=127.0.0.1,port=1;unix:path={encoded};unix:path=rel;unix:path=/;unix:path=/run/bad%00x;unix:path=/run/bad%ZZ"
            );
            assert_eq!(
                SupervisorSocketSet::bus_paths(OsStr::new(&list)),
                vec![expected_path]
            );
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        check_supervisor_socket_mediation(&tc);
    }

    #[rule]
    fn resolver_validation_anchoring_and_exec_state(&mut self, tc: TestCase) {
        let scratch = ScratchDir::new("res");
        let p1 = tc.draw(gs::integers::<u16>().min_value(1));
        let p2 = tc.draw(gs::integers::<u16>().min_value(1));
        let local_bind = tc.draw(gs::booleans());
        let services = tc.draw(gs::vecs(gs::from_regex(r"com\.test\.[a-z]{2,6}\*?")).max_size(4));
        let settings = Settings {
            network: SandboxNetwork {
                allow_network: false,
                allow_local_binding: local_bind,
                http_proxy_port: Some(p1),
                socks_proxy_port: Some(p2),
                ..SandboxNetwork::default()
            },
            macos: SandboxDarwin {
                allow_mach_lookup: services.clone(),
                ..SandboxDarwin::default()
            },
            ..Settings::default()
        };
        let policy = settings.resolve(&scratch.0).require("resolve valid policy");
        let mut expected_ports = vec![p1, p2];
        expected_ports.sort_unstable();
        expected_ports.dedup();
        assert_eq!(
            policy.network_access,
            NetworkAccess::Restricted {
                connect_tcp_ports: expected_ports,
                bind: if local_bind {
                    IpBindAccess::Localhost
                } else {
                    IpBindAccess::Deny
                },
                unix_socket_access: UnixSocketAccess::Denied,
            }
        );

        let base_dir = scratch.0.join("base");
        let extra_dir = scratch.0.join("extra_root");
        let file_root = scratch.0.join("single_file.txt");
        fs::create_dir_all(&base_dir).require("create base");
        fs::create_dir_all(&extra_dir).require("create extra");
        fs::write(&file_root, b"x").require("create file root");
        let rel_deny = tc.draw(gs::from_regex(r"\.[a-z]{2,6}(/[a-z]{2,6})?"));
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
        .resolve(&base_dir)
        .require("resolve anchored write policy");
        assert!(
            anchored
                .write_denials
                .roots
                .contains(&base_dir.normalize().join_clean(&rel_deny))
        );
        assert!(
            anchored
                .write_denials
                .roots
                .contains(&extra_dir.normalize().join_clean(&rel_deny))
        );
        assert!(
            !anchored
                .write_denials
                .roots
                .contains(&file_root.normalize().join_clean(&rel_deny))
        );

        #[cfg(not(target_os = "windows"))]
        check_always_dominance_and_symlink_tiers(&tc);
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        check_exec_state_roundtrip(&tc);
    }

    #[rule]
    fn trap_and_reply_wire_stanzas(&mut self, tc: TestCase) {
        let noisy = gs::text().max_size(32);
        let program = tc.draw(&noisy);
        let message = tc.draw(&noisy);
        let has_errno = tc.draw(gs::booleans());

        let launch = Trap::Launch(LaunchTrap {
            code: "LAUNCH_FAILED",
            program: program.clone(),
            errno: has_errno.then(|| "ENOENT".to_owned()),
            message: message.clone(),
        });
        let parsed_launch = verify_stanza_framing(&launch.to_string());
        assert_eq!(parsed_launch.get("kind"), Some("launch"));
        assert_eq!(parsed_launch.get("program"), Some(program.as_str()));
        assert_eq!(parsed_launch.get("message"), Some(message.as_str()));
        assert_eq!(parsed_launch.get("errno"), has_errno.then_some("ENOENT"));

        let usage = Trap::Usage(UsageTrap {
            code: "USAGE_ERROR",
            message: message.clone(),
        });
        let parsed_usage = verify_stanza_framing(&usage.to_string());
        assert_eq!(parsed_usage.get("kind"), Some("usage"));
        assert_eq!(parsed_usage.get("message"), Some(message.as_str()));

        let internal = Trap::internal(message.clone());
        let parsed_internal = verify_stanza_framing(&internal.to_string());
        assert_eq!(parsed_internal.get("kind"), Some("internal"));
        assert_eq!(parsed_internal.get("code"), Some("INTERNAL_ERROR"));
        assert_eq!(parsed_internal.get("message"), Some(message.as_str()));

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        check_linux_trap_and_reply(&tc, &program, &message);
    }
}
