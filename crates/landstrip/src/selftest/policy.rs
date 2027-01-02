// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

#[cfg(target_os = "linux")]
use super::context::ResponderMode;
#[cfg(unix)]
use super::context::RunSpec;
use super::context::SandboxContext;
use super::machine::{ScenarioMachine, draw_ascii};
#[cfg(unix)]
use super::probe::{FsProbe, Probe, ProbeOutcome, ProbeReply};
use anyhow::{Context, Result, ensure};
use fastrand::Rng;
use serde_json::{Value, json};
use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

const MAX_GLOB_PATTERN_BYTES: usize = 4096;

fn draw_name(rng: &mut Rng, len: RangeInclusive<usize>) -> String {
    (0..rng.usize(len)).map(|_| rng.lowercase()).collect()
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

fn resolve_documents(
    ctx: &SandboxContext,
    cwd: &Path,
    format: &str,
    files: &[&str],
) -> Result<Value> {
    resolve_with_env(ctx, cwd, format, files, &[])
}

fn resolve_with_env(
    ctx: &SandboxContext,
    cwd: &Path,
    format: &str,
    files: &[&str],
    env: &[(&str, &str)],
) -> Result<Value> {
    let mut args = vec!["resolve", "--policy-format", format];
    for &file in files {
        args.extend(["--policy", file]);
    }
    let result = ctx.run_subcommand(&args, Some(cwd), env)?;
    ensure!(
        result.status.success(),
        "landstrip resolve {format} {files:?} exited {}: {} {}",
        result.status,
        result.stderr,
        String::from_utf8_lossy(&result.stdout)
    );
    let mut reply = single_reply(&result.stdout)?;
    ensure!(
        reply.get("error").is_none(),
        "unexpected resolve error: {reply}"
    );
    let policy = reply
        .pointer_mut("/parameters/policy")
        .filter(|value| value.is_object())
        .context("missing resolved policy in reply")?;
    Ok(policy.take())
}

fn single_reply(bytes: &[u8]) -> Result<Value> {
    let body = bytes
        .strip_suffix(&[0])
        .context("NUL-terminated Varlink frame")?;
    ensure!(!body.contains(&0), "expected exactly one Varlink frame");
    serde_json::from_slice(body).context("decode Varlink JSON")
}

fn write_policy(cwd: &Path, file: &str, doc: &Value) -> Result<()> {
    fs::write(cwd.join(file), doc.to_string()).with_context(|| format!("write {file}"))
}

fn check_rejection(
    ctx: &SandboxContext,
    cwd: &Path,
    format: &str,
    error: &str,
    violation: Option<&str>,
) -> Result<()> {
    let subcommand = if violation.is_some() {
        "check"
    } else {
        "resolve"
    };
    let result = ctx.run_subcommand(
        &[
            subcommand,
            "--policy-format",
            format,
            "--policy",
            "invalid.json",
        ],
        Some(cwd),
        &[],
    )?;
    ensure!(
        !result.status.success(),
        "{subcommand} accepted invalid {format} policy"
    );
    let reply = single_reply(&result.stdout).with_context(|| result.stderr.clone())?;
    ensure!(
        reply["error"] == error && reply["parameters"]["violation"].as_str() == violation,
        "unexpected {subcommand} {format} rejection: {reply}"
    );
    Ok(())
}

fn fixture_file(cwd: &Path, name: &str) -> Result<PathBuf> {
    let path = cwd.join(name);
    fs::write(&path, b"fixture\n").with_context(|| format!("create {}", path.display()))?;
    Ok(fs::canonicalize(path)?)
}

fn verify_first_document_dedup(ctx: &SandboxContext) -> Result<()> {
    let scratch = tempfile::TempDir::with_prefix("dedup")?;
    let cwd = fs::canonicalize(scratch.path())?;
    let root_a = fixture_file(&cwd, "a.txt")?;
    let root_b = fixture_file(&cwd, "b.txt")?;
    #[cfg(target_os = "linux")]
    let socket = fixture_file(&cwd, "supervisor.sock")?;
    fs::write(cwd.join("empty.json"), "{}").context("write empty policy")?;
    let doc = json!({
        "filesystem": {"allowWrite": ["a.txt", "a.txt", "b.txt", "a.txt"]},
        "network": {"supervisorSockets": ["supervisor.sock", "supervisor.sock"]},
        "apple": {"allowMachLookup": ["com.example.svc", "com.example.svc"]}
    });
    fs::write(cwd.join("policy.json"), doc.to_string()).context("write policy")?;

    let single = resolve_documents(ctx, &cwd, "json", &["policy.json"])?;
    let after_empty = resolve_documents(ctx, &cwd, "json", &["empty.json", "policy.json"])?;
    ensure!(
        single == after_empty,
        "leading empty document changed resolved policy"
    );
    // Resolve exposes lowered roots, not the raw selector order or dedup stage.
    ensure!(
        single["writeRoots"] == json!([root_a, root_b]),
        "wrong deduplicated write roots"
    );
    #[cfg(target_os = "linux")]
    ensure!(
        single["supervisorSockets"] == json!([socket]),
        "wrong deduplicated supervisor sockets"
    );
    #[cfg(target_os = "macos")]
    ensure!(
        single["apple"]["allowMachLookup"] == json!(["com.example.svc"]),
        "wrong deduplicated Mach services"
    );
    Ok(())
}

#[cfg(unix)]
fn check_always_dominance_and_symlink_tiers(ctx: &SandboxContext, rng: &mut Rng) -> Result<()> {
    let scratch = SandboxContext::scratch("dom")?;
    let cwd = scratch.path();
    let work = cwd.join("work");
    let secret = work.join("secrets");
    let vault = cwd.join("real_vault");
    let link = work.join("vault_link");
    fs::create_dir_all(&secret)?;
    fs::create_dir(&vault)?;
    std::os::unix::fs::symlink(&vault, &link).context("symlink vault")?;
    let soft = link.join(draw_name(rng, 2..=6));
    write_policy(
        cwd,
        "policy.json",
        &json!({"filesystem": {
            "allowWrite": [work, secret],
            "denyWrite": [soft, soft],
            "denyWriteAlways": [secret, link.join("immutable")],
            "allowRead": [secret],
            "denyReadAlways": [secret]
        }}),
    )?;
    let policy = resolve_documents(ctx, cwd, "json", &["policy.json"])?;
    ensure!(
        policy["writeRoots"] == json!([work]),
        "always-denied write root retained"
    );
    for scope in ["writeDenials", "readDenials"] {
        ensure!(
            policy[scope]["alwaysRoots"]
                .as_array()
                .context("missing always roots")?
                .contains(&json!(secret)),
            "missing always-denied {scope} root: {}",
            policy[scope]
        );
        ensure!(
            policy[scope]["carveouts"]["roots"] == json!([]),
            "unexpected {scope} carveout"
        );
    }
    ensure!(
        policy["writeDeniedLinks"] == json!([{"path": link, "tier": "always"}]),
        "shared symlink was not deduplicated to the always-deny tier: {}",
        policy["writeDeniedLinks"]
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_dbus_discovery(ctx: &SandboxContext, cwd: &Path, rng: &mut Rng) -> Result<()> {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;

    let socket = cwd.join(format!("bus,{};=%.sock", draw_name(rng, 2..=6)));
    let mut encoded = String::new();
    for &byte in socket.as_os_str().as_bytes() {
        if matches!(byte, b'%' | b',' | b';' | b'=') || !byte.is_ascii() || rng.bool() {
            write!(encoded, "%{byte:02X}")?;
        } else {
            encoded.push(char::from(byte));
        }
    }
    let invalid = cwd.join("invalid-bus%ZZ");
    let address = format!(
        "tcp:host=127.0.0.1,port=1;unix:path=rel;unix:path={encoded};unix:path={}",
        invalid.display()
    );
    let policy = resolve_with_env(
        ctx,
        cwd,
        "json",
        &["policy.json"],
        &[("DBUS_SESSION_BUS_ADDRESS", &address)],
    )?;
    let sockets = policy["supervisorSockets"]
        .as_array()
        .context("missing supervisor sockets")?;
    ensure!(
        sockets.contains(&json!(socket)),
        "encoded session bus missing: {sockets:?}"
    );
    ensure!(
        !sockets.contains(&json!(invalid)),
        "invalid session bus escape was accepted: {sockets:?}"
    );
    Ok(())
}

pub struct Policy {
    ctx: SandboxContext,
}

impl ScenarioMachine for Policy {
    const STEPS: u32 = 12;

    fn new(ctx: SandboxContext) -> Result<Self> {
        verify_first_document_dedup(&ctx).context("first policy document deduplication")?;
        Ok(Self { ctx })
    }

    fn step(&mut self, rng: &mut Rng) -> Result<()> {
        match rng.usize(0..8) {
            0 => self.config_json_yaml_roundtrip(rng),
            1 => self.config_newline_path_lists(rng),
            2 => self.config_selectors_and_merge(rng),
            3 => self.paths_cleaning_and_symlinks(rng),
            4 => self.glob_expansion_and_limits(rng),
            5 => self.policy_carveouts_and_dbus(rng),
            6 => self.resolver_validation_and_anchoring(rng),
            _ => self.monitor_calls_and_replies(rng),
        }
        .context("run policy action")
    }
}

impl Policy {
    fn config_json_yaml_roundtrip(&self, rng: &mut Rng) -> Result<()> {
        let scratch = tempfile::TempDir::with_prefix("cfg")?;
        let cwd = fs::canonicalize(scratch.path())?;
        let tag = draw_name(rng, 2..=8);
        let bare = format!("bare-{tag}.txt");
        let literal = format!("literal-{tag}.txt");
        fs::create_dir(cwd.join("glob"))?;
        let mut roots = [
            fixture_file(&cwd, &bare)?,
            fixture_file(&cwd, &literal)?,
            fixture_file(&cwd, &format!("glob/{tag}.txt"))?,
        ];
        roots.sort_unstable();
        let socket = fixture_file(&cwd, "supervisor.sock")?;
        let use_socket = rng.bool();
        let services = draw_services(rng, "com.example.", 8);
        let mut doc = json!({
            "filesystem": {"allowWrite": [{"glob": "glob/*.txt"}, bare, {"literal": literal}]},
            "network": {
                "allowNetwork": rng.bool(),
                "allowLocalBinding": rng.bool(),
                "allowAllUnixSockets": rng.bool(),
                "allowUnixSockets": ["supervisor.sock"],
                "supervisorSockets": use_socket.then_some("supervisor.sock").as_slice(),
                // Resolve combines the proxy ports rather than retaining their roles.
                "httpProxyPort": rng.bool().then(|| rng.u16(1..)),
                "socksProxyPort": rng.bool().then(|| rng.u16(1..)),
            },
            "apple": {
                "allowMachLookup": services,
                "allowAppleEvents": rng.bool(),
                "allowMetal": rng.bool(),
                "allowTrustd": rng.bool(),
                "allowPty": rng.bool(),
            },
            "windows": {
                "appContainerMode": if rng.bool() { "lpac" } else { "standard" },
                "allowLoopback": rng.bool(),
                "allowAdditiveGrants": rng.bool(),
            },
        });
        if rng.bool() {
            doc["apple"]["logTag"] = tag.into();
        }
        fs::write(cwd.join("policy.json"), doc.to_string()).context("write JSON policy")?;
        fs::write(cwd.join("policy.yaml"), serde_norway::to_string(&doc)?)
            .context("write YAML policy")?;
        let from_json = resolve_documents(&self.ctx, &cwd, "json", &["policy.json"])?;
        let from_yaml = resolve_documents(&self.ctx, &cwd, "yaml", &["policy.yaml"])?;
        ensure!(
            from_json == from_yaml,
            "resolved JSON and YAML policies differ"
        );
        ensure!(
            from_json["writeRoots"] == json!(roots),
            "wrong resolved write roots"
        );
        let unix_access = if doc["network"]["allowAllUnixSockets"] == true {
            json!({"mode": "unrestricted"})
        } else {
            json!({"mode": "allowPaths", "paths": [socket]})
        };
        ensure!(
            from_json["networkAccess"]["unix_socket_access"] == unix_access,
            "wrong resolved Unix socket access"
        );
        // Resolve reports host-specific settings only on the relevant host.
        #[cfg(target_os = "linux")]
        ensure!(
            from_json["supervisorSockets"] == json!(use_socket.then_some(socket).as_slice()),
            "wrong resolved supervisor sockets"
        );
        #[cfg(target_os = "macos")]
        {
            let mut services = services;
            services.sort_unstable();
            services.dedup();
            doc["apple"]["allowMachLookup"] = services.into();
            let mut resolved = from_json;
            resolved["apple"]
                .as_object_mut()
                .context("missing Apple policy")?
                .remove("readSymlinks");
            ensure!(
                resolved["apple"] == doc["apple"],
                "wrong resolved Apple policy"
            );
        }
        #[cfg(target_os = "windows")]
        ensure!(
            from_json["windows"] == doc["windows"],
            "wrong resolved Windows policy"
        );
        Ok(())
    }

    fn config_newline_path_lists(&self, rng: &mut Rng) -> Result<()> {
        let scratch = tempfile::TempDir::with_prefix("cfg-lines")?;
        let cwd = fs::canonicalize(scratch.path())?;
        let items: Vec<_> = (0..rng.usize(0..=6))
            .map(|index| format!("item-{index}-{}", draw_name(rng, 1..=8)))
            .collect();
        let mut list_doc = json!({"filesystem": {}, "network": {"supervisorSockets": []}});
        let mut line_doc = list_doc.clone();
        let mut yaml_block =
            String::from("network:\n  supervisorSockets: []\nfilesystem:\n  allowWrite: |\n");
        let mut write_roots = Vec::new();
        for (section, field, prefix, suffix) in [
            ("filesystem", "allowWrite", "writable", ""),
            ("filesystem", "denyWrite", "deny-write", ""),
            // Nest the read grant so lowering retains it as a carveout.
            ("filesystem", "allowRead", "read", "/leaf"),
            ("filesystem", "denyRead", "read", ""),
            // Resolve cannot lower always-deny tiers on Windows.
            #[cfg(not(target_os = "windows"))]
            ("filesystem", "denyReadAlways", "deny-read-always", ""),
            #[cfg(not(target_os = "windows"))]
            ("filesystem", "denyWriteAlways", "deny-write-always", ""),
            ("network", "allowUnixSockets", "socket", ""),
        ] {
            let mut selectors = Vec::new();
            let mut lines = String::new();
            for item in &items {
                let selector = format!("{prefix}/{item}{suffix}");
                let path = cwd.join(&selector);
                fs::create_dir_all(&path)?;
                if field == "allowWrite" {
                    write_roots.push(fs::canonicalize(path)?);
                    yaml_block.push_str("    ");
                    yaml_block.push_str(&selector);
                    yaml_block.push_str("\n\n");
                }
                if rng.bool() {
                    lines.push_str("  \n");
                }
                lines.push_str(&draw_ascii(rng, b" \t", 0..=3)?);
                lines.push_str(&selector);
                lines.push_str(&draw_ascii(rng, b" \t", 0..=3)?);
                lines.push_str(if rng.bool() { "\r\n" } else { "\n" });
                selectors.push(selector);
            }
            list_doc[section][field] = json!(selectors);
            line_doc[section][field] = json!(lines);
        }
        write_roots.sort_unstable();
        fs::write(cwd.join("list.json"), list_doc.to_string()).context("write path arrays")?;
        fs::write(cwd.join("lines.json"), line_doc.to_string()).context("write path lines")?;
        fs::write(cwd.join("block.yaml"), yaml_block).context("write YAML block")?;
        let list = resolve_documents(&self.ctx, &cwd, "json", &["list.json"])?;
        ensure!(
            list["writeRoots"] == json!(write_roots),
            "wrong resolved write roots"
        );
        // The JSON string fixture also exercises YAML's flow syntax.
        for format in ["json", "yaml"] {
            let lines = resolve_documents(&self.ctx, &cwd, format, &["lines.json"])?;
            ensure!(
                lines == list,
                "resolved {format} path lines differ from path arrays"
            );
        }
        let block = resolve_documents(&self.ctx, &cwd, "yaml", &["block.yaml"])?;
        ensure!(
            block["writeRoots"] == list["writeRoots"],
            "resolved YAML block differs from path array"
        );
        Ok(())
    }

    fn config_selectors_and_merge(&self, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("selectors")?;
        let cwd = scratch.path();
        let tag = draw_name(rng, 2..=6);
        let relative = format!("relative-{tag}.txt");
        let mut roots = [
            fixture_file(cwd, &relative)?,
            fixture_file(cwd, "absolute.txt")?,
        ];
        let overlay_network = rng.bool();
        write_policy(
            cwd,
            "base.json",
            &json!({
                "filesystem": {"allowWrite": [{"literal": relative}]},
                "network": {"allowNetwork": !overlay_network}
            }),
        )?;
        write_policy(
            cwd,
            "overlay.json",
            &json!({
                "filesystem": {"allowWrite": [roots[1], {"literal": relative}]},
                "network": {"allowNetwork": overlay_network}
            }),
        )?;
        let policy = resolve_documents(&self.ctx, cwd, "json", &["base.json", "overlay.json"])?;
        roots.sort_unstable();
        ensure!(
            policy["writeRoots"] == json!(roots),
            "wrong merged write roots: {policy}"
        );
        let mode = if overlay_network {
            "unrestricted"
        } else {
            "restricted"
        };
        ensure!(
            policy["networkAccess"]["mode"] == mode,
            "network overlay ignored: {policy}"
        );

        #[cfg(unix)]
        {
            let home = cwd.join("home");
            fs::create_dir(&home)?;
            let leaf = fixture_file(&home, "leaf.txt")?;
            write_policy(
                cwd,
                "home.json",
                &json!({"filesystem": {
                    "allowWrite": ["~", {"glob": "~/*.txt"}]
                }}),
            )?;
            let policy = resolve_with_env(
                &self.ctx,
                cwd,
                "json",
                &["home.json"],
                &[("HOME", home.to_str().context("UTF-8 home")?)],
            )?;
            ensure!(
                policy["writeRoots"] == json!([home, leaf]),
                "wrong home selector roots: {policy}"
            );
        }

        for empty in [json!(""), json!({"literal": ""}), json!({"glob": ""})] {
            write_policy(
                cwd,
                "invalid.json",
                &json!({"filesystem": {"allowWrite": [empty]}}),
            )?;
            check_rejection(
                &self.ctx,
                cwd,
                "json",
                "io.github.landstrip.Policy.InvalidPolicy",
                Some("emptyPath"),
            )?;
        }
        let invalid = rng
            .choice([
                "[]",
                "42",
                r#"{"filesystem": []}"#,
                r#"{"unknownField": true}"#,
                r#"{"filesystem": {"extra": []}}"#,
            ])
            .context("choose invalid document")?;
        fs::write(cwd.join("invalid.json"), invalid)?;
        for format in ["json", "yaml"] {
            check_rejection(
                &self.ctx,
                cwd,
                format,
                "io.github.landstrip.Policy.ParseFailed",
                None,
            )?;
        }
        Ok(())
    }

    fn paths_cleaning_and_symlinks(&self, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("paths")?;
        let cwd = scratch.path();
        let tag = draw_name(rng, 1..=6);
        let sub = format!("sub-{tag}");
        fs::create_dir(cwd.join(&sub))?;
        let mut roots = [
            fixture_file(cwd, &format!("{sub}/leaf.txt"))?,
            fixture_file(cwd, "root.txt")?,
        ];
        roots.sort_unstable();
        write_policy(
            cwd,
            "dirty.json",
            &json!({"filesystem": {
                "allowWrite": [format!("{sub}/../root.txt"), format!("./{sub}/./leaf.txt"), "root.txt"]
            }}),
        )?;
        write_policy(
            cwd,
            "clean.json",
            &json!({"filesystem": {"allowWrite": roots}}),
        )?;
        let dirty = resolve_documents(&self.ctx, cwd, "json", &["dirty.json"])?;
        let clean = resolve_documents(&self.ctx, cwd, "json", &["clean.json"])?;
        ensure!(
            dirty == clean && clean["writeRoots"] == json!(roots),
            "wrong normalized write roots: {dirty}"
        );

        #[cfg(unix)]
        {
            let actual = cwd.join(&sub);
            let alias = cwd.join("alias");
            std::os::unix::fs::symlink(&actual, alias)?;
            let missing = format!("missing-{tag}");
            write_policy(
                cwd,
                "alias.json",
                &json!({"filesystem": {"denyWrite": [format!("alias/{missing}")]}}),
            )?;
            let policy = resolve_documents(&self.ctx, cwd, "json", &["alias.json"])?;
            let roots = policy["writeDenials"]["roots"]
                .as_array()
                .context("missing denial roots")?;
            ensure!(
                roots.contains(&json!(actual.join(missing))),
                "symlink prefix not resolved: {roots:?}"
            );
        }
        Ok(())
    }

    fn glob_expansion_and_limits(&self, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("globs")?;
        let cwd = scratch.path();
        let tag = draw_name(rng, 2..=6);
        let bracket_dir = format!("pkg-[ab]-{tag}");
        let other_dir = format!("pkg-a-{tag}");
        fs::create_dir_all(cwd.join(&bracket_dir).join("nested"))?;
        fs::create_dir(cwd.join(&other_dir))?;
        let shallow = fixture_file(cwd, &format!("{bracket_dir}/shallow.txt"))?;
        fixture_file(cwd, &format!("{bracket_dir}/nested/deep.txt"))?;
        fixture_file(cwd, &format!("{other_dir}/shallow.txt"))?;
        write_policy(
            cwd,
            "policy.json",
            &json!({"filesystem": {
                "allowWrite": [{"glob": format!("pkg-[[]ab[]]-{tag}/*.txt")}]
            }}),
        )?;
        let policy = resolve_documents(&self.ctx, cwd, "json", &["policy.json"])?;
        ensure!(
            policy["writeRoots"] == json!([shallow]),
            "shallow glob matched wrong files: {policy}"
        );

        let extra = rng.usize(1..=64);
        let oversized = format!("{}/*.txt", "a".repeat(MAX_GLOB_PATTERN_BYTES + extra));
        write_policy(
            cwd,
            "invalid.json",
            &json!({"filesystem": {"allowWrite": [{"glob": oversized}]}}),
        )?;
        check_rejection(
            &self.ctx,
            cwd,
            "json",
            "io.github.landstrip.Policy.InvalidPolicy",
            Some("globTooLong"),
        )
    }

    fn policy_carveouts_and_dbus(&self, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("carveouts")?;
        let cwd = scratch.path();
        let denied_dir = format!("closed-{}", draw_name(rng, 2..=6));
        let carved_dir = format!("{denied_dir}/open");
        fs::create_dir_all(cwd.join(&carved_dir))?;
        let deny = fs::canonicalize(cwd.join(&denied_dir))?;
        let carveout = fs::canonicalize(cwd.join(&carved_dir))?;
        let pol = [json!({"filesystem": {"denyRead": [deny], "allowRead": [carveout]}})];
        write_policy(cwd, "policy.json", &pol[0])?;
        let policy = resolve_documents(&self.ctx, cwd, "json", &["policy.json"])?;
        ensure!(
            policy["readDenials"]["carveouts"]["roots"] == json!([carveout]),
            "missing read carveout: {policy}"
        );
        #[cfg(windows)]
        ensure!(
            policy["readAccess"] == json!({"mode": "allowRoots", "roots": [carveout]})
                && policy["readDenials"]["roots"] == json!([]),
            "Windows did not lower the read carveout to an allowlist: {policy}"
        );
        #[cfg(unix)]
        ensure!(
            policy["readDenials"]["roots"] == json!([deny]),
            "missing read denial: {policy}"
        );
        #[cfg(unix)]
        for (file, allowed) in [
            (format!("{denied_dir}/closed.txt"), false),
            (format!("{carved_dir}/open.txt"), true),
        ] {
            let path = fixture_file(cwd, &file)?;
            let probe = Probe::from(FsProbe::Read { path });
            let spec = RunSpec::worker(cwd, &pol, &probe, &self.ctx)?;
            let result = self.ctx.execute(&spec)?;
            let reply = ProbeReply::try_from(&result)?;
            ensure!(
                reply.outcome()? == ProbeOutcome::from(allowed),
                "wrong carveout result for {file}: {reply:?}"
            );
            if allowed {
                ensure!(
                    reply.into_output() == b"fixture\n",
                    "wrong bytes for {file}"
                );
            }
        }
        #[cfg(target_os = "linux")]
        check_dbus_discovery(&self.ctx, cwd, rng).context("session bus discovery")?;
        Ok(())
    }

    fn resolver_validation_and_anchoring(&self, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("res")?;
        let cwd = scratch.path();
        let p1 = rng.u16(1..);
        let p2 = rng.u16(1..);
        let local_bind = rng.bool();
        let services = draw_services(rng, "com.test.", 6);
        let base = cwd.join("base");
        let extra = cwd.join("extra_root");
        let file = fixture_file(cwd, "single_file.txt")?;
        let mut rel_deny = format!(".{}", draw_name(rng, 2..=6));
        if rng.bool() {
            rel_deny.push('/');
            rel_deny.push_str(&draw_name(rng, 2..=6));
        }
        let anchored = [base.join(&rel_deny), extra.join(&rel_deny)];
        let mut expected = Vec::new();
        for denied in &anchored {
            fs::create_dir_all(denied)?;
            expected.push(fs::canonicalize(denied)?);
        }
        expected.sort_unstable();
        write_policy(
            &base,
            "policy.json",
            &json!({
                "network": {"allowLocalBinding": local_bind, "httpProxyPort": p1, "socksProxyPort": p2},
                "apple": {"allowMachLookup": services},
                "filesystem": {"allowWrite": [base, extra, file], "denyWrite": [{"literal": rel_deny}]}
            }),
        )?;
        let policy = resolve_documents(&self.ctx, &base, "json", &["policy.json"])?;
        let mut ports = vec![p1, p2];
        ports.sort_unstable();
        ports.dedup();
        ensure!(
            policy["networkAccess"]
                == json!({
                    "mode": "restricted", "connect_tcp_ports": ports,
                    "bind": if local_bind { "localhost" } else { "deny" },
                    "unix_socket_access": {"mode": "denied"}
                }),
            "wrong resolved network policy: {policy}"
        );
        ensure!(
            policy["writeDenials"]["roots"] == json!(expected),
            "relative denial did not anchor only under directory roots: {policy}"
        );

        #[cfg(unix)]
        check_always_dominance_and_symlink_tiers(&self.ctx, rng)
            .context("always-deny precedence")?;
        Ok(())
    }

    fn monitor_calls_and_replies(&self, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("monitor")?;
        let cwd = scratch.path();
        let tag = draw_name(rng, 2..=8);
        let program = cwd.join(format!("missing café {tag}"));
        write_policy(
            cwd,
            "policy.json",
            &json!({"windows": {"allowAdditiveGrants": true}}),
        )?;
        let result = self.ctx.run_subcommand(
            &[
                "run",
                "--policy",
                "policy.json",
                "--",
                program.to_str().context("UTF-8 program")?,
            ],
            Some(cwd),
            &[],
        )?;
        ensure!(
            !result.status.success() && result.stdout.is_empty(),
            "missing program launched"
        );
        let failure = single_reply(result.stderr.as_bytes()).context("launch failure monitor")?;
        ensure!(
            failure["method"] == "io.github.landstrip.Monitor.Fail" && failure["oneway"] == true,
            "wrong monitor failure frame: {failure}"
        );
        ensure!(
            failure["parameters"]["error"] == "io.github.landstrip.Sandbox.LaunchFailed",
            "wrong launch error: {failure}"
        );
        let params = &failure["parameters"]["parameters"];
        ensure!(
            params["program"] == json!(program)
                && params["diagnostic"]["system"]["code"].is_number(),
            "wrong launch diagnostic: {params}"
        );

        #[cfg(target_os = "linux")]
        {
            let target = fixture_file(cwd, &format!("fixture {tag}.txt"))?;
            let pol = [json!({"filesystem": {"allowRead": ["/"], "denyRead": [target]}})];
            let probe = Probe::from(FsProbe::Read {
                path: target.clone(),
            });
            let mut spec = RunSpec::worker(cwd, &pol, &probe, &self.ctx)?;
            spec.responder = ResponderMode::GrantDeny;
            let result = self.ctx.execute(&spec)?;
            ensure!(
                ProbeOutcome::try_from(&result)? == ProbeOutcome::Denied,
                "read ignored monitor denial"
            );
            ensure!(
                result.traps.iter().any(|record| record.queries(&target)),
                "missing filesystem query: {:?}",
                result.traps
            );
            ensure!(
                result.traps.iter().any(|record| record.reports(&target)),
                "missing filesystem denial report: {:?}",
                result.traps
            );
        }
        Ok(())
    }
}
