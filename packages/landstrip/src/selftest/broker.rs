// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

use super::context::{RunSpec, SandboxContext};
use super::probe::{FsProbe, Probe, ProbeReply};
use anyhow::{Context, Result, ensure};
use fastrand::Rng;
use serde_json::json;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

pub(super) struct Broker;

impl Broker {
    #[expect(
        clippy::needless_pass_by_value,
        reason = "scenario dispatch takes ownership"
    )]
    pub(super) fn run_case(ctx: SandboxContext, rng: &mut Rng) -> Result<()> {
        let scratch = SandboxContext::scratch("ls-broker-")?;
        let root = scratch.path();
        let first = root.join("first.txt");
        let second = root.join("second.txt");
        let first_body = format!("first-{:016x}\n", rng.u64(..));
        let second_body = format!("second-{:016x}\n", rng.u64(..));
        std::fs::write(&first, &first_body).context("write first broker fixture")?;
        std::fs::write(&second, &second_body).context("write second broker fixture")?;

        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("bind broker fixture")?;
        let port = listener.local_addr()?.port();
        let tag = rng.u64(..);
        let probe = Probe::from(FsProbe::RecycleFd {
            first,
            second,
            prefix: rng.u8(1..=16),
            port,
            tag,
        });
        // Keep container filesystem notifications active with unrestricted reads.
        let policy = [json!({
            "filesystem": { "allowRead": ["/"], "allowWrite": ["/dev/null"] },
            "network": { "httpProxyPort": port }
        })];
        let spec = RunSpec::worker(root, &policy, &probe, &ctx)?;
        let result = ctx.execute(&spec).context("run broker fd lifecycle")?;
        let reply = ProbeReply::try_from(&result)?;
        ensure!(
            result.status.success(),
            "worker exited with {}: {reply:?}",
            result.status
        );
        let ProbeReply::Allowed { output } = reply else {
            anyhow::bail!("broker fd lifecycle failed: {reply:?}");
        };
        let expected = [
            first_body.as_bytes(),
            second_body.as_bytes(),
            second_body.as_bytes(),
        ];
        ensure!(
            output == expected.concat(),
            "wrong file contents or retained read position: {:?}",
            String::from_utf8_lossy(&output)
        );

        listener.set_nonblocking(true)?;
        let (mut peer, _) = listener.accept().context("accept broker connection")?;
        peer.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut bytes = [0; 8];
        peer.read_exact(&mut bytes)
            .context("read broker connection")?;
        ensure!(bytes == tag.to_be_bytes(), "wrong broker socket payload");
        ensure!(peer.read(&mut [0])? == 0, "unexpected trailing socket data");
        Ok(())
    }
}
