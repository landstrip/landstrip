// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

//! Loopback HTTP proxy for one sandbox invocation.

use std::convert::Infallible;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{Either, Empty};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use subtle::ConstantTimeEq;
use tokio::io;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

const MAX_CONNECTIONS: usize = 64;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

type Reply = Response<Either<Empty<Bytes>, Incoming>>;

struct Proxy {
    domains: Vec<String>,
    denied: Vec<String>,
    token: String,
}

pub(crate) fn serve(
    domains: Vec<String>,
    denied: Vec<String>,
    token: String,
    listener: std::net::TcpListener,
    lifetime: std::os::unix::net::UnixStream,
) -> anyhow::Result<()> {
    anyhow::ensure!(!token.is_empty(), "missing proxy credentials");
    let address = listener.local_addr()?;
    anyhow::ensure!(
        address.ip() == Ipv4Addr::LOCALHOST,
        "expected a loopback proxy listener"
    );
    listener.set_nonblocking(true)?;
    lifetime.set_nonblocking(true)?;
    let proxy = Arc::new(Proxy {
        domains,
        denied,
        token,
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let listener = TcpListener::from_std(listener)?;
        let mut lifetime = tokio::net::UnixStream::from_std(lifetime)?;
        writeln!(std::io::stdout(), "{}", address.port())?;
        std::io::stdout().flush()?;
        let mut sink = io::sink();
        tokio::select! {
            result = io::copy(&mut lifetime, &mut sink) => result.map(|_| ()).map_err(Into::into),
            result = proxy.listen(listener) => result,
        }
    });
    // A blocking DNS lookup must not keep the subprocess alive after EOF.
    runtime.shutdown_background();
    result
}

impl Proxy {
    async fn listen(self: Arc<Self>, listener: TcpListener) -> anyhow::Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let slot = Arc::new(slots.clone().acquire_owned().await?);
            let (stream, _) = listener.accept().await?;
            let proxy = self.clone();
            tokio::spawn(async move {
                let service = service_fn(|request| async {
                    let reply = proxy.handle(request, &slot).await.unwrap_or_else(empty);
                    Ok::<_, Infallible>(reply)
                });
                if let Err(error) = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .max_header_size(MAX_HEADER_BYTES)
                    .max_buf_size(MAX_HEADER_BYTES)
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await
                {
                    tracing::debug!(%error, "proxy client disconnected");
                }
            });
        }
    }

    fn authenticated(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
        let Some((scheme, credentials)) = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
        else {
            return false;
        };
        values.next().is_none()
            && scheme.eq_ignore_ascii_case("Basic")
            && bool::from(
                self.token
                    .as_bytes()
                    .ct_eq(credentials.trim_start_matches(' ').as_bytes()),
            )
    }

    fn allows(&self, target: &Target) -> bool {
        if target.matches(&self.denied) {
            return false;
        }
        // A wildcard must not grant access to literal IP addresses.
        if target.ip {
            return self.domains.contains(&target.host);
        }
        target.matches(&self.domains)
    }

    async fn handle(
        &self,
        mut request: Request<Incoming>,
        slot: &Arc<OwnedSemaphorePermit>,
    ) -> Result<Reply, StatusCode> {
        if !self.authenticated(request.headers()) {
            return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
        let target = Target::parse(&request).ok_or(StatusCode::BAD_REQUEST)?;
        if !self.allows(&target) {
            return Err(StatusCode::FORBIDDEN);
        }
        let tunnel = request.method() == Method::CONNECT;
        if !tunnel {
            let path = request
                .uri()
                .path_and_query()
                .ok_or(StatusCode::BAD_REQUEST)?
                .clone();
            *request.uri_mut() = path.into();
            strip_headers(request.headers_mut()).ok_or(StatusCode::BAD_REQUEST)?;
            request.headers_mut().insert(header::HOST, target.authority);
            // Hyper assumes an unframed GET or HEAD has no body.
            if request.body().size_hint().exact().is_none() {
                request.headers_mut().insert(
                    header::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                );
            }
        }
        let mut upstream = timeout(
            Duration::from_secs(10),
            TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
        if tunnel {
            let upgrade = hyper::upgrade::on(request);
            let slot = slot.clone();
            tokio::spawn(async move {
                // The HTTP connection ends on upgrade; the tunnel still occupies its slot.
                let _slot = slot;
                if let Ok(client) = upgrade.await
                    && let Err(error) =
                        io::copy_bidirectional(&mut TokioIo::new(client), &mut upstream).await
                {
                    tracing::debug!(%error, "proxy tunnel disconnected");
                }
            });
            return Ok(empty(StatusCode::OK));
        }
        forward(request, upstream).await
    }
}

fn empty(status: StatusCode) -> Reply {
    let mut reply = Response::new(Either::Left(Empty::new()));
    *reply.status_mut() = status;
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        reply.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"landstrip\""),
        );
    }
    reply
}

struct Target {
    host: String,
    port: u16,
    authority: HeaderValue,
    ip: bool,
}

impl Target {
    fn parse(request: &Request<Incoming>) -> Option<Self> {
        if request.headers().get_all(header::HOST).iter().count() > 1 {
            return None;
        }
        let uri = request.uri();
        let tunnel = request.method() == Method::CONNECT;
        if tunnel {
            if uri.scheme().is_some() || !request.body().is_end_stream() {
                return None;
            }
        } else if uri.scheme_str() != Some("http") || uri.path().starts_with("//") {
            return None;
        }
        let authority = uri.authority()?;
        let name = authority.host();
        // A missing port and a malformed one both yield None. Require the entire
        // authority to round-trip, excluding userinfo and non-decimal ports.
        let port = match authority.port_u16() {
            Some(port) if port != 0 && authority.as_str() == format!("{name}:{port}") => port,
            None if !tunnel && authority.as_str() == name => 80,
            _ => return None,
        };
        let (host, ip) =
            if let Some(addr) = name.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                (
                    std::net::IpAddr::V6(addr.parse::<Ipv6Addr>().ok()?)
                        .to_canonical()
                        .to_string(),
                    true,
                )
            } else if let Ok(addr) = name.parse::<Ipv4Addr>() {
                (addr.to_string(), true)
            } else {
                let host = name.to_ascii_lowercase();
                if !landstrip_sandbox::policy::settings::SandboxNetwork::is_domain_name(&host) {
                    return None;
                }
                (host, false)
            };
        let authority = HeaderValue::from_str(&authority.as_str().to_ascii_lowercase()).ok()?;
        Some(Self {
            host,
            port,
            authority,
            ip,
        })
    }

    fn matches(&self, rules: &[String]) -> bool {
        rules.iter().any(|rule| {
            if rule == "*" || rule == &self.host {
                return true;
            }
            let Some(suffix) = rule.strip_prefix("*.") else {
                return false;
            };
            self.host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        })
    }
}

fn strip_headers(headers: &mut HeaderMap) -> Option<()> {
    let mut encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(encoding) = encodings.next() {
        if !encoding.as_bytes().eq_ignore_ascii_case(b"chunked") || encodings.next().is_some() {
            return None;
        }
        headers.remove(header::CONTENT_LENGTH);
    }
    let mut nominated = Vec::new();
    for value in headers
        .get_all(header::CONNECTION)
        .iter()
        .chain(headers.get_all("proxy-connection"))
    {
        for field in value.to_str().ok()?.split(',').map(str::trim) {
            if !field.is_empty() {
                nominated.push(HeaderName::from_bytes(field.as_bytes()).ok()?);
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-authentication-info",
        "authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Some(())
}

async fn forward(request: Request<Incoming>, upstream: TcpStream) -> Result<Reply, StatusCode> {
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_header_size(MAX_HEADER_BYTES)
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(upstream))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "proxy upstream disconnected");
        }
    });
    let mut response = timeout(HEADER_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        return Err(StatusCode::BAD_GATEWAY);
    }
    strip_headers(response.headers_mut()).ok_or(StatusCode::BAD_GATEWAY)?;
    Ok(response.map(Either::Right))
}
