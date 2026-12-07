// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! The one way `nora serve` reaches an upstream.
//!
//! An upstream may move a file to another host, and NORA follows; it may not send NORA to an
//! address on the inside of the network NORA runs in, by a redirect or by a link it lists, since
//! what NORA fetches is stored and served to readers. [`UpstreamClient`] holds two
//! `reqwest::Client`s and hands neither out:
//!
//! - `strict` connects to globally reachable addresses only: an IP literal is classified before
//!   the request is sent ([`nora_registry::address_class`]), and a name is resolved by
//!   [`GuardedResolver`], which keeps the global answers and refuses when none is left;
//! - `named` connects anywhere, and is used only for a request whose full origin (scheme, host,
//!   port) the operator named, or whose IP literal is inside a CIDR the operator listed.
//!
//! Every request and every hop of a redirect picks its client again by its own destination; the
//! hops are walked here (`reqwest` follows none), so a permission never carries over a redirect.
//! A refusal is [`UpstreamError::Refused`]; inside a request of `nora serve` it also trips the
//! request's latch ([`refusal_latch`]): no further upstream request is made for it, and the
//! client gets 502 whatever the handler made of the error.
//!
//! `NORA_UPSTREAM_INSIDE=allow` switches the guard off: the clients are the ones before it.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use nora_registry::address_class::{self, Nat64Prefix, Verdict};
use reqwest::header::{self, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Url};

/// How a client treats a redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Redirects {
    /// Follow up to ten hops, as `reqwest` did.
    Follow,
    /// Follow none: the 3xx is the answer.
    None,
    /// Follow a hop on the origin asked only; one off it is the answer, past the tenth an error
    /// ([`nora_registry::npm_links::next_hop`]).
    SameOrigin,
}

/// Why a destination was refused.
#[derive(Debug, Clone)]
pub(crate) struct Refusal {
    /// The host asked, as written in the URL.
    pub(crate) host: String,
    /// The registry entry or rule that refused it.
    pub(crate) reason: &'static str,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "upstream refused: {} is not globally reachable ({})",
            self.host, self.reason
        )
    }
}

impl std::error::Error for Refusal {}

/// What a request through [`UpstreamClient`] failed with.
#[derive(Debug)]
pub(crate) enum UpstreamError {
    /// The destination is not one an upstream may send NORA to.
    Refused(Refusal),
    /// The transport failed.
    Http(reqwest::Error),
    /// A redirect could not be followed (past the limit, a scheme other than http(s)).
    Redirect(String),
}

impl UpstreamError {
    /// True for a refusal of the guard.
    pub(crate) fn is_refused(&self) -> bool {
        matches!(self, UpstreamError::Refused(_))
    }

    /// True when the transport timed out.
    pub(crate) fn is_timeout(&self) -> bool {
        matches!(self, UpstreamError::Http(e) if e.is_timeout())
    }

    /// The error of a transport that failed: a refusal raised inside the resolver comes back
    /// wrapped by `reqwest`, and is found in its source chain.
    fn from_transport(e: reqwest::Error) -> Self {
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&e);
        while let Some(s) = source {
            if let Some(refusal) = s.downcast_ref::<Refusal>() {
                return UpstreamError::Refused(refusal.clone());
            }
            source = s.source();
        }
        UpstreamError::Http(e)
    }
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamError::Refused(r) => r.fmt(f),
            UpstreamError::Http(e) => e.fmt(f),
            UpstreamError::Redirect(why) => write!(f, "redirect not followed: {why}"),
        }
    }
}

impl std::error::Error for UpstreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UpstreamError::Http(e) => Some(e),
            UpstreamError::Refused(r) => Some(r),
            UpstreamError::Redirect(_) => None,
        }
    }
}

/// Why the upstream clients cannot be built from a configuration: `nora serve` does not start
/// (exit code 78) and says what to change.
#[derive(Debug, thiserror::Error)]
pub(crate) enum EgressConfigError {
    /// An origin is not a URL.
    #[error("{entry:?} is not a URL: {source}")]
    NotAUrl {
        entry: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// An origin has no host.
    #[error("{0:?} has no host")]
    NoHost(String),
    /// An `upstream_inside_hosts` entry is neither form.
    #[error(
        "upstream_inside_hosts entry {0:?} is neither an origin (scheme://host:port) nor a CIDR (address/length)"
    )]
    NotAnEntry(String),
    /// A CIDR with a length past its family's.
    #[error("upstream_inside_hosts entry {0:?}: the length is not one of this address family")]
    Length(String),
    /// A NAT64 prefix.
    #[error(transparent)]
    Nat64(#[from] address_class::Nat64Error),
    /// A proxy scheme NORA cannot place the resolution of.
    #[error(
        "{var}: proxy scheme {scheme}:// is not one NORA can tell the resolution place of; use http://, socks5:// or socks5h://, or set NORA_UPSTREAM_INSIDE=allow"
    )]
    ProxyScheme { var: String, scheme: String },
    /// An https:// proxy named by name.
    #[error(
        "{var} names an https:// proxy by name ({name}): under NORA_UPSTREAM_INSIDE=refuse each proxy is pinned to the address it has at start, and an https:// proxy needs its name for TLS. Use an http:// proxy, write the proxy's address as a literal, or set NORA_UPSTREAM_INSIDE=allow"
    )]
    HttpsProxyByName { var: String, name: String },
    /// The proxy's name does not resolve at start.
    #[error("{var}: the proxy {name} does not resolve at start: {source}")]
    ProxyUnresolved {
        var: String,
        name: String,
        #[source]
        source: std::io::Error,
    },
    /// The proxy's name resolves to nothing.
    #[error("{var}: the proxy {name} has no address")]
    ProxyNoAddress { var: String, name: String },
    /// `reqwest` refuses a proxy URL or a client.
    #[error("{what}: {source}")]
    Transport {
        what: String,
        #[source]
        source: reqwest::Error,
    },
    /// The mode is neither value.
    #[error(
        "NORA_UPSTREAM_INSIDE / [server] upstream_inside is {0:?}: it must be \"refuse\" or \"allow\""
    )]
    Mode(String),
}

/// A full origin: scheme and host in lower case, the port always written.
type Origin = (String, String, u16);

fn origin_of(url: &Url) -> Option<Origin> {
    Some((
        url.scheme().to_ascii_lowercase(),
        url.host_str()?.to_ascii_lowercase(),
        url.port_or_known_default()?,
    ))
}

/// The IP address a URL names by a literal, if it does (`url` has canonicalised it already:
/// `2130706433`, `127.1` and `[::ffff:127.0.0.1]` arrive as their plain forms).
fn literal_of(url: &Url) -> Option<IpAddr> {
    let host = url.host_str()?;
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .parse()
        .ok()
}

/// What the operator named as its own: full origins, and CIDRs that admit literals only. Built
/// once from explicit configuration, before anything is discovered, and never extended.
#[derive(Debug, Default)]
pub(crate) struct Exceptions {
    origins: HashSet<Origin>,
    cidrs: Vec<(IpAddr, u8)>,
    nat64: Vec<Nat64Prefix>,
}

impl Exceptions {
    /// Whether `url` is the operator's: its origin is named, or its host is an IP literal inside
    /// a listed CIDR. A name is never inside a CIDR.
    fn admits(&self, url: &Url) -> bool {
        if origin_of(url).is_some_and(|o| self.origins.contains(&o)) {
            return true;
        }
        literal_of(url).is_some_and(|ip| self.cidrs.iter().any(|(net, len)| within(ip, *net, *len)))
    }

    /// Add an origin written as a URL.
    fn add_origin(&mut self, url: &str) -> Result<(), EgressConfigError> {
        let parsed = match Url::parse(url.trim()) {
            Ok(u) => u,
            Err(source) => {
                return Err(EgressConfigError::NotAUrl {
                    entry: url.to_string(),
                    source: Box::new(source),
                })
            }
        };
        let origin =
            origin_of(&parsed).ok_or_else(|| EgressConfigError::NoHost(url.to_string()))?;
        self.origins.insert(origin);
        Ok(())
    }

    /// Add one `upstream_inside_hosts` entry: a full origin (`scheme://host[:port]`) or a CIDR
    /// (`addr/len`, or a bare address for one host).
    fn add_entry(&mut self, entry: &str) -> Result<(), EgressConfigError> {
        let entry = entry.trim();
        if entry.contains("://") {
            return self.add_origin(entry);
        }
        let (addr, len) = match entry.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (entry, None),
        };
        let Ok(ip) = addr.parse::<IpAddr>() else {
            return Err(EgressConfigError::NotAnEntry(entry.to_string()));
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let len = match len {
            Some(l) => match l.parse::<u8>() {
                Ok(l) if l <= max => l,
                _ => return Err(EgressConfigError::Length(entry.to_string())),
            },
            None => max,
        };
        self.cidrs.push((ip, len));
        Ok(())
    }

    /// The verdict on an address, with the configured NAT64 prefixes.
    fn classify(&self, ip: IpAddr) -> Verdict {
        address_class::classify(ip, &self.nat64)
    }
}

/// Whether `ip` is inside `net/len` (same family only).
fn within(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            len == 0 || (u32::from(a) ^ u32::from(n)) >> (32 - u32::from(len)) == 0
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            len == 0 || (u128::from(a) ^ u128::from(n)) >> (128 - u32::from(len)) == 0
        }
        _ => false,
    }
}

/// The exceptions of a configuration: every upstream URL that is not a shipped default (a default
/// is public and needs none, and its owner must not be trusted with its DNS), the explicit OIDC
/// issuers and JWKS URIs, and `upstream_inside_hosts`. Called before any discovery writes into
/// the configuration.
pub(crate) fn exceptions_of(
    config: &crate::config::Config,
) -> Result<Exceptions, EgressConfigError> {
    let mut ex = Exceptions::default();
    let defaults: HashSet<String> = crate::config::Config::default()
        .every_upstream_url()
        .into_iter()
        .collect();
    for url in config.every_upstream_url() {
        if url.trim().is_empty() || defaults.contains(&url) {
            continue;
        }
        let plain = crate::url_userinfo::without_userinfo(&url);
        // A value that is no URL names no origin NORA could fetch from: it gives no exception,
        // and the start goes on as it did before the guard.
        if ex.add_origin(plain.as_deref().unwrap_or(&url)).is_err() {
            tracing::warn!(
                "an upstream URL in the configuration is not a URL; it names no inside origin"
            );
        }
    }
    for provider in &config.auth.oidc.providers {
        if !provider.issuer.is_empty() {
            ex.add_origin(&provider.issuer)?;
        }
        if let Some(jwks) = &provider.jwks_uri {
            ex.add_origin(jwks)?;
        }
    }
    for entry in &config.server.upstream_inside_hosts {
        ex.add_entry(entry)?;
    }
    for prefix in &config.server.nat64_prefixes {
        ex.nat64.push(Nat64Prefix::parse(prefix)?);
    }
    Ok(ex)
}

/// The resolver of `strict`: every answer is classified before Happy Eyeballs sees it; only the
/// global ones are returned, and none left is a refusal.
#[derive(Clone)]
pub(crate) struct GuardedResolver {
    exceptions: Arc<Exceptions>,
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let ex = Arc::clone(&self.exceptions);
        Box::pin(async move {
            let host = name.as_str().to_string();
            let all: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let mut refused: Option<&'static str> = None;
            let kept: Vec<SocketAddr> = all
                .iter()
                .copied()
                .filter(|a| match ex.classify(a.ip()) {
                    Verdict::Global => true,
                    Verdict::NotGlobal(why) => {
                        refused.get_or_insert(why);
                        false
                    }
                })
                .collect();
            if kept.is_empty() {
                let reason = refused.unwrap_or("the name has no address");
                tracing::warn!(host = %host, reason, "upstream destination refused: not globally reachable");
                return Err(
                    Box::new(Refusal { host, reason }) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            if kept.len() < all.len() {
                tracing::warn!(host = %host, "an upstream name answered both global and inside addresses; only the global ones are used");
            }
            Ok(Box::new(kept.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

struct Guarded {
    strict: reqwest::Client,
    named: reqwest::Client,
    exceptions: Arc<Exceptions>,
}

enum Transport {
    Guarded(Arc<Guarded>),
    /// The transport before the guard: `allow`, the CLI profiles, the tests that build their own.
    Unguarded(reqwest::Client),
}

struct Inner {
    redirects: Redirects,
    transport: Transport,
}

/// The client of the upstreams of `nora serve`. Cheap to clone.
#[derive(Clone)]
pub struct UpstreamClient {
    inner: Arc<Inner>,
}

impl UpstreamClient {
    /// A client without the guard around `client`, whose own redirect policy applies: for the
    /// CLI profiles (`nora mirror`) and for `allow`.
    pub(crate) fn unguarded(client: reqwest::Client) -> Self {
        Self {
            inner: Arc::new(Inner {
                redirects: Redirects::Follow,
                transport: Transport::Unguarded(client),
            }),
        }
    }

    fn guarded(guarded: Arc<Guarded>, redirects: Redirects) -> Self {
        Self {
            inner: Arc::new(Inner {
                redirects,
                transport: Transport::Guarded(guarded),
            }),
        }
    }

    /// A GET request.
    pub(crate) fn get<U: reqwest::IntoUrl>(&self, url: U) -> UpstreamRequestBuilder {
        self.request(Method::GET, url)
    }

    /// A HEAD request.
    pub(crate) fn head<U: reqwest::IntoUrl>(&self, url: U) -> UpstreamRequestBuilder {
        self.request(Method::HEAD, url)
    }

    /// A POST request.
    pub(crate) fn post<U: reqwest::IntoUrl>(&self, url: U) -> UpstreamRequestBuilder {
        self.request(Method::POST, url)
    }

    /// A request of any method.
    pub(crate) fn request<U: reqwest::IntoUrl>(
        &self,
        method: Method,
        url: U,
    ) -> UpstreamRequestBuilder {
        let builder = match &self.inner.transport {
            Transport::Guarded(g) => &g.strict,
            Transport::Unguarded(c) => c,
        };
        UpstreamRequestBuilder {
            client: self.clone(),
            rb: builder.request(method, url),
        }
    }

    async fn execute(
        &self,
        rb: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, UpstreamError> {
        let guarded = match &self.inner.transport {
            Transport::Unguarded(_) => return rb.send().await.map_err(UpstreamError::Http),
            Transport::Guarded(g) => Arc::clone(g),
        };
        let mut req = rb.build().map_err(UpstreamError::Http)?;
        let deadline = req.timeout().map(|t| Instant::now() + *t);
        let asked = req.url().clone();
        let mut hops: Vec<Url> = Vec::new();
        let mut left_origin = false;
        loop {
            if latched() {
                return Err(UpstreamError::Refused(Refusal {
                    host: req.url().host_str().unwrap_or("").to_string(),
                    reason: "an earlier request of this one was refused",
                }));
            }
            let url = req.url().clone();
            let client = if guarded.exceptions.admits(&url) {
                &guarded.named
            } else {
                if let Some(ip) = literal_of(&url) {
                    if let Verdict::NotGlobal(reason) = guarded.exceptions.classify(ip) {
                        tracing::warn!(host = %url.host_str().unwrap_or(""), reason, "upstream destination refused: not globally reachable");
                        trip();
                        return Err(UpstreamError::Refused(Refusal {
                            host: url.host_str().unwrap_or("").to_string(),
                            reason,
                        }));
                    }
                }
                &guarded.strict
            };
            if let Some(deadline) = deadline {
                *req.timeout_mut() = Some(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                );
            }
            let next = if self.inner.redirects == Redirects::None {
                None
            } else {
                req.try_clone()
            };
            let method = req.method().clone();
            let response = match client.execute(req).await {
                Ok(r) => r,
                Err(e) => {
                    let e = UpstreamError::from_transport(e);
                    if e.is_refused() {
                        trip();
                    }
                    return Err(e);
                }
            };
            let status = response.status().as_u16();
            if self.inner.redirects == Redirects::None
                || !matches!(status, 301 | 302 | 303 | 307 | 308)
            {
                return Ok(response);
            }
            let Some(next_url) = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| url.join(v).ok())
            else {
                return Ok(response);
            };
            hops.push(url.clone());
            match self.inner.redirects {
                Redirects::Follow => {
                    if hops.len() > 10 {
                        return Err(UpstreamError::Redirect("too many redirects".into()));
                    }
                    if !matches!(next_url.scheme(), "http" | "https") {
                        return Err(UpstreamError::Redirect(format!(
                            "scheme {} is not http(s)",
                            next_url.scheme()
                        )));
                    }
                }
                Redirects::SameOrigin => {
                    use nora_registry::npm_links::{self, Hop};
                    left_origin = left_origin || !npm_links::same_origin(&asked, &url);
                    match npm_links::next_hop(hops.len(), &asked, left_origin, &next_url) {
                        Hop::WithCredential => {}
                        Hop::WithoutCredential => return Ok(response),
                        Hop::Refuse => {
                            return Err(UpstreamError::Redirect("redirect not followed".into()))
                        }
                    }
                }
                Redirects::None => unreachable!("answered above"),
            }
            let Some(mut next) = next else {
                return Ok(response);
            };
            // The method and payload of the next hop, as tower-http follow_redirect has them.
            let to_get = match status {
                301 | 302 => method == Method::POST,
                303 => method != Method::HEAD,
                _ => false,
            };
            if to_get {
                if status != 303 || method != Method::HEAD {
                    *next.method_mut() = Method::GET;
                }
                *next.body_mut() = None;
                for h in [
                    header::CONTENT_TYPE,
                    header::CONTENT_LENGTH,
                    header::CONTENT_ENCODING,
                    header::TRANSFER_ENCODING,
                ] {
                    next.headers_mut().remove(h);
                }
            }
            // Off the previous hop's full origin — scheme, host or port — the credentials go,
            // and do not come back: https to http on the same host and port would carry them
            // in clear.
            // An origin that cannot be told counts as another.
            let same = matches!(
                (origin_of(&next_url), origin_of(&url)),
                (Some(to), Some(from)) if to == from
            );
            if !same {
                remove_sensitive(next.headers_mut());
            }
            if let Some(referer) = referer_of(&next_url, &url) {
                next.headers_mut().insert(header::REFERER, referer);
            }
            *next.url_mut() = next_url;
            req = next;
        }
    }
}

fn remove_sensitive(headers: &mut HeaderMap) {
    headers.remove(header::AUTHORIZATION);
    headers.remove(header::COOKIE);
    headers.remove(HeaderName::from_static("cookie2"));
    headers.remove(header::PROXY_AUTHORIZATION);
    headers.remove(header::WWW_AUTHENTICATE);
}

/// The `Referer` `reqwest` sets on a hop: the previous URL without its userinfo and fragment,
/// none from https to http.
fn referer_of(next: &Url, previous: &Url) -> Option<HeaderValue> {
    if next.scheme() == "http" && previous.scheme() == "https" {
        return None;
    }
    let plain = crate::url_userinfo::without_userinfo(previous.as_str());
    let mut referer = Url::parse(plain.as_deref().unwrap_or(previous.as_str())).ok()?;
    referer.set_fragment(None);
    referer.as_str().parse().ok()
}

/// A request being built: the subset of `reqwest::RequestBuilder` NORA uses, without its
/// `send` or its client.
pub struct UpstreamRequestBuilder {
    client: UpstreamClient,
    rb: reqwest::RequestBuilder,
}

impl UpstreamRequestBuilder {
    /// Add a header.
    pub(crate) fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<axum::http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<axum::http::Error>,
    {
        self.rb = self.rb.header(key, value);
        self
    }

    /// The deadline of the whole request, every hop included.
    pub(crate) fn timeout(mut self, timeout: Duration) -> Self {
        self.rb = self.rb.timeout(timeout);
        self
    }

    /// The body.
    pub(crate) fn body<T: Into<reqwest::Body>>(mut self, body: T) -> Self {
        self.rb = self.rb.body(body);
        self
    }

    /// Send it, through the guard.
    pub(crate) async fn send(self) -> Result<reqwest::Response, UpstreamError> {
        self.client.execute(self.rb).await
    }
}

tokio::task_local! {
    static LATCH: Arc<AtomicBool>;
}

/// Whether a request of `nora serve` already had an upstream request refused.
fn latched() -> bool {
    LATCH
        .try_with(|l| l.load(Ordering::SeqCst))
        .unwrap_or(false)
}

/// Mark the request of `nora serve` this runs in as refused.
fn trip() {
    let _ = LATCH.try_with(|l| l.store(true, Ordering::SeqCst));
}

/// The layer around the registry routes: a request whose upstream request was refused makes no
/// further upstream request and answers 502, whatever its handler made of the error — a stale
/// copy, the next upstream, a 404. Work the handler spawns runs outside it (best effort, its own
/// outcome). It names no upstream.
pub(crate) async fn refusal_latch(request: Request, next: Next) -> Response {
    let flag = Arc::new(AtomicBool::new(false));
    let response = LATCH.scope(Arc::clone(&flag), next.run(request)).await;
    if flag.load(Ordering::SeqCst) {
        return refused_response();
    }
    response
}

/// The answer to a request the guard refused: 502, naming no upstream. Also the answer of
/// a single-flight waiter that takes its leader's refusal.
pub(crate) fn refused_response() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        "upstream refused: an upstream pointed NORA at an address it does not reach\n",
    )
        .into_response()
}

/// Where the proxies of `nora serve` come from.
pub(crate) enum ProxySource {
    /// The process environment (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, either case).
    Env,
    /// One proxy for every request (the test context's egress recorder).
    #[cfg_attr(not(test), allow(dead_code))]
    All(String),
}

/// The proxy URL written with the address its host has now, instead of its name; an https://
/// proxy keeps its name for TLS and cannot be pinned, so it is refused. A SOCKS URL whose scheme
/// `reqwest` does not resolve one way or the other is refused too.
fn pinned_proxy(var: &str, raw: &str) -> Result<String, EgressConfigError> {
    let mut url = match Url::parse(raw.trim()) {
        Ok(u) => u,
        Err(source) => {
            return Err(EgressConfigError::NotAUrl {
                entry: format!("{var}={raw}"),
                source: Box::new(source),
            })
        }
    };
    let scheme = url.scheme().to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return Err(EgressConfigError::ProxyScheme {
            var: var.to_string(),
            scheme,
        });
    }
    if literal_of(&url).is_some() {
        return Ok(url.to_string());
    }
    let Some(name) = url.host_str().map(str::to_string) else {
        return Ok(url.to_string());
    };
    if scheme == "https" {
        return Err(EgressConfigError::HttpsProxyByName {
            var: var.to_string(),
            name,
        });
    }
    let port = url.port().unwrap_or(match scheme.as_str() {
        "http" => 80,
        _ => 1080,
    });
    let addrs: Vec<SocketAddr> =
        match std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), port)) {
            Ok(a) => a.collect(),
            Err(source) => {
                return Err(EgressConfigError::ProxyUnresolved {
                    var: var.to_string(),
                    name,
                    source,
                })
            }
        };
    let Some(ip) = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| a.ip())
    else {
        return Err(EgressConfigError::ProxyNoAddress {
            var: var.to_string(),
            name,
        });
    };
    // A URL with a host takes an IP host; the `Err` of `set_ip_host` is for host-less URLs.
    let _ = url.set_ip_host(ip);
    tracing::info!(var, proxy = %name, address = %ip, "outbound proxy pinned to its address at start");
    Ok(url.to_string())
}

/// The proxies of a source, pinned.
fn proxies(source: &ProxySource) -> Result<Vec<reqwest::Proxy>, EgressConfigError> {
    let env = |a: &str, b: &str| {
        std::env::var(a)
            .ok()
            .or_else(|| std::env::var(b).ok())
            .filter(|v| !v.trim().is_empty())
            .map(|v| (a.to_string(), v))
    };
    let no_proxy = env("NO_PROXY", "no_proxy").and_then(|(_, v)| reqwest::NoProxy::from_string(&v));
    let mut out = Vec::new();
    let build = |kind: &str, url: &str| -> Result<reqwest::Proxy, EgressConfigError> {
        let made = match kind {
            "http" => reqwest::Proxy::http(url),
            "https" => reqwest::Proxy::https(url),
            _ => reqwest::Proxy::all(url),
        };
        match made {
            Ok(p) => Ok(p.no_proxy(no_proxy.clone())),
            Err(source) => Err(EgressConfigError::Transport {
                what: format!("proxy {}", crate::url_userinfo::masked(url)),
                source,
            }),
        }
    };
    match source {
        ProxySource::All(url) => out.push(build("all", &pinned_proxy("egress proxy", url)?)?),
        ProxySource::Env => {
            if let Some((var, v)) = env("HTTP_PROXY", "http_proxy") {
                out.push(build("http", &pinned_proxy(&var, &v)?)?);
            }
            if let Some((var, v)) = env("HTTPS_PROXY", "https_proxy") {
                out.push(build("https", &pinned_proxy(&var, &v)?)?);
            }
            if let Some((var, v)) = env("ALL_PROXY", "all_proxy") {
                out.push(build("all", &pinned_proxy(&var, &v)?)?);
            }
        }
    }
    Ok(out)
}

/// The three clients of `nora serve` (follow, no redirect, same origin).
pub(crate) struct UpstreamClients {
    /// Follows redirects.
    pub(crate) follow: UpstreamClient,
    /// Follows none.
    pub(crate) no_redirect: UpstreamClient,
    /// Follows a redirect on the origin asked only.
    pub(crate) same_origin: UpstreamClient,
}

/// Build the clients: under `refuse`, the two guarded transports sharing the exceptions; under
/// `allow`, the clients before the guard, as `build` makes them for a redirect policy.
pub(crate) fn upstream_clients(
    config: &crate::config::Config,
    source: ProxySource,
    extra: &[&str],
    build: impl Fn(Option<reqwest::redirect::Policy>) -> reqwest::ClientBuilder,
) -> Result<UpstreamClients, EgressConfigError> {
    match config.server.upstream_inside.as_str() {
        "allow" => {
            tracing::warn!(
                "NORA_UPSTREAM_INSIDE=allow: upstreams may send NORA to inside addresses"
            );
            let transport = |what: &str| {
                let what = what.to_string();
                move |source| EgressConfigError::Transport { what, source }
            };
            let make = |p: reqwest::redirect::Policy,
                        r: Redirects|
             -> Result<UpstreamClient, EgressConfigError> {
                let mut b = build(Some(p));
                if let ProxySource::All(url) = &source {
                    b = b.proxy(reqwest::Proxy::all(url).map_err(transport("egress proxy"))?);
                }
                let mut c = UpstreamClient::unguarded(b.build().map_err(transport("client"))?);
                Arc::get_mut(&mut c.inner).expect("fresh").redirects = r;
                Ok(c)
            };
            Ok(UpstreamClients {
                follow: make(reqwest::redirect::Policy::default(), Redirects::Follow)?,
                no_redirect: make(reqwest::redirect::Policy::none(), Redirects::None)?,
                same_origin: make(crate::same_origin_redirects(), Redirects::SameOrigin)?,
            })
        }
        "refuse" => {
            let mut ex = exceptions_of(config)?;
            for entry in extra {
                ex.add_entry(entry)?;
            }
            let exceptions = Arc::new(ex);
            let proxies = proxies(&source)?;
            let finish = |guard: bool| -> Result<reqwest::Client, EgressConfigError> {
                let mut b = build(Some(reqwest::redirect::Policy::none())).no_proxy();
                for p in &proxies {
                    b = b.proxy(p.clone());
                }
                if guard {
                    b = b.dns_resolver(Arc::new(GuardedResolver {
                        exceptions: Arc::clone(&exceptions),
                    }));
                }
                b.build().map_err(|source| EgressConfigError::Transport {
                    what: "client".to_string(),
                    source,
                })
            };
            let guarded = Arc::new(Guarded {
                strict: finish(true)?,
                named: finish(false)?,
                exceptions: Arc::clone(&exceptions),
            });
            Ok(UpstreamClients {
                follow: UpstreamClient::guarded(Arc::clone(&guarded), Redirects::Follow),
                no_redirect: UpstreamClient::guarded(Arc::clone(&guarded), Redirects::None),
                same_origin: UpstreamClient::guarded(guarded, Redirects::SameOrigin),
            })
        }
        other => Err(EgressConfigError::Mode(other.to_string())),
    }
}
