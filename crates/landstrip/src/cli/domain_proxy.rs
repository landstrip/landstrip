// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2027 Jarkko Sakkinen

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use landstrip_sandbox::policy::NetworkAccess;
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub(super) const WORKER: &str = "--internal-domain-proxy";

// Keep the listener reserved even if the proxy exits unexpectedly. The
// sandbox must never be able to connect to a replacement on the same port.
pub(super) struct Proxy {
    child: Child,
    _listener: TcpListener,
    control: UnixStream,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        if let Err(error) = self.child.wait() {
            tracing::error!(%error, "reap domain proxy");
        }
    }
}

impl Proxy {
    pub(super) fn start(
        access: &mut NetworkAccess,
        environment: &mut Option<BTreeMap<String, String>>,
    ) -> Result<Option<Self>> {
        let NetworkAccess::Restricted {
            allowed_domains,
            denied_domains,
            connect_tcp_ports,
            ..
        } = access
        else {
            return Ok(None);
        };
        if allowed_domains.is_none() && denied_domains.is_none() {
            return Ok(None);
        }
        ensure!(
            connect_tcp_ports.is_empty(),
            "unexpected external proxy port"
        );
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes)?;
        let credentials = format!("landstrip:{}", hex::encode(bytes));
        let auth = STANDARD.encode(&credentials);
        let (control, worker) = UnixStream::pair()?;
        let timeout = Some(Duration::from_secs(5));
        control.set_read_timeout(timeout)?;
        control.set_write_timeout(timeout)?;

        // The sandbox forks from a single-threaded supervisor. Run the HTTP
        // runtime in a separate process, with no secrets in argv or env.
        let child = Command::new(std::env::current_exe()?)
            .arg(WORKER)
            .env_clear()
            .process_group(0)
            .stdin(Stdio::from(OwnedFd::from(listener.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(worker)))
            .spawn()
            .context("start domain proxy")?;
        let mut proxy = Self {
            child,
            _listener: listener,
            control,
        };
        let request = serde_json::to_vec(&(
            allowed_domains.as_deref().unwrap_or_default(),
            denied_domains.as_deref().unwrap_or_default(),
            auth,
        ))?;
        proxy.control.write_all(&request)?;
        proxy.control.write_all(b"\n")?;
        let mut ready = String::new();
        BufReader::new((&proxy.control).take(8)).read_line(&mut ready)?;
        ensure!(ready == format!("{port}\n"), "domain proxy did not start");
        connect_tcp_ports.push(port);

        let vars = if let Some(vars) = environment {
            vars
        } else {
            let mut vars = BTreeMap::new();
            for (key, value) in std::env::vars_os() {
                let key = key
                    .into_string()
                    .ok()
                    .context("non-UTF-8 environment name")?;
                let value = value
                    .into_string()
                    .ok()
                    .context("non-UTF-8 environment value")?;
                vars.insert(key, value);
            }
            environment.insert(vars)
        };
        for key in ["no_proxy", "NO_PROXY", "ALL_PROXY", "all_proxy"] {
            vars.remove(key);
        }
        for key in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"] {
            vars.insert(
                key.to_owned(),
                format!("http://{credentials}@127.0.0.1:{port}"),
            );
        }
        Ok(Some(proxy))
    }
}

pub(super) fn worker() -> Result<()> {
    // The listener occupies stdin. Stdout is a duplex control socket:
    // receive configuration, acknowledge startup, then watch for EOF.
    let listener = TcpListener::from(io::stdin().as_fd().try_clone_to_owned()?);
    ensure!(
        listener.local_addr()?.ip().is_loopback(),
        "expected a local listener"
    );
    let mut lifetime = UnixStream::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut request = Vec::new();
    BufReader::new((&mut lifetime).take(2 * 1024 * 1024)).read_until(b'\n', &mut request)?;
    ensure!(request.last() == Some(&b'\n'), "invalid proxy request");
    let (allowed, denied, token) = serde_json::from_slice(&request)?;
    crate::proxy::serve(allowed, denied, token, listener, lifetime)
}
