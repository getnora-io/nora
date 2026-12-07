// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Hugging Face Hub pull-through proxy (#579).
//!
//!   GET       /hf/api/models/{...}                  — metadata: model info, revision, tree
//!                                                     listing, passed through without Xet
//!   HEAD, GET /hf/{repo}/resolve/{rev}/{file}        — one file, streamed through every
//!                                                     redirect the Hub gives, and cached
//! Datasets answer 501: only models are in scope for the first release.
//!
//! Xet is never proxied and never advertised. `huggingface_hub` takes the Xet path only when
//! a response hands it a Xet hash: `X-Xet-Hash` beside `Link rel="xet-auth"` on `resolve`, or
//! `xetHash` on a tree-listing entry it has cached — with that, it skips the HEAD call and
//! asks for a Xet read token, which would send it to the Xet storage around NORA. Metadata
//! therefore loses those keys at any depth, and only listed headers reach the client.
//!
//! Files are cached per repo by the digest the Hub names them by (`X-Linked-Etag`: the sha256
//! of an LFS file, the git blob sha1 of a regular one), so a weight file unchanged across
//! commits is one object. The first hop of every GET still goes upstream — it names the commit
//! and the digest — and the bytes come from the cache when they are there. On the way in they
//! are checked against that digest, with the last chunk held back until it matches.
//!
//! The client's own credentials are never sent upstream: the first release serves public
//! repositories only.
//!
//! Client:
//!   HF_ENDPOINT=http://nora:4000/hf hf download org/model

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::circuit_breaker::BreakerScope;
use crate::curation::RequestVersion;
use crate::registry::{circuit_open_response, nora_base_url, ProxyError, TempFileGuard};
use crate::registry_type::RegistryType;
use crate::storage::Storage;
use crate::validation::validate_storage_key;
use crate::AppState;
use axum::body::Bytes;
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use futures::StreamExt;
use nora_registry::annotations::Annotations;
use nora_registry::verified::{stream_body, verify_while_streaming};
use serde_json::Value;
use sha2::Digest as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

/// `huggingface_hub` reads the reason for a failed request from this header when the
/// response has no body, which is the case for the HEAD it sends first for every file.
const ERROR_MESSAGE_HEADER: HeaderName = HeaderName::from_static("x-error-message");
const REPO_COMMIT_HEADER: HeaderName = HeaderName::from_static("x-repo-commit");
const LINKED_ETAG_HEADER: HeaderName = HeaderName::from_static("x-linked-etag");
const LINKED_SIZE_HEADER: HeaderName = HeaderName::from_static("x-linked-size");
const ERROR_CODE_HEADER: HeaderName = HeaderName::from_static("x-error-code");

const NOT_A_FILE_PATH: &str = "Not a Hugging Face file path NORA forwards.";
const FILE_UPSTREAM_FAILED: &str = "The Hugging Face upstream did not deliver the file.";
const DATASETS_NOT_IMPLEMENTED: &str =
    "Hugging Face datasets are not implemented in this NORA build: only models are in scope.";
const XET_NOT_SERVED: &str = "NORA does not serve Xet; files come over plain HTTP.";
const BAD_PATH: &str = "Not a Hugging Face metadata path NORA forwards.";
const NO_UPSTREAM: &str = "No Hugging Face upstream is configured.";
const NOT_ON_UPSTREAM: &str = "Not found on the Hugging Face upstream, or not a public repository.";
const RATE_LIMITED: &str =
    "The Hugging Face upstream limits the rate of requests from this proxy; retry later.";
const REFUSED_UPSTREAM: &str = "Refused by the Hugging Face upstream.";
const UPSTREAM_FAILED: &str = "The Hugging Face upstream did not answer.";
const UNREADABLE: &str = "The Hugging Face upstream answered with metadata NORA cannot read.";
const LINK_LEAVES_NORA: &str =
    "The Hugging Face upstream pointed the next page outside itself; NORA does not follow it.";
const LINK_UNREADABLE: &str = "The Hugging Face upstream sent a Link header NORA cannot hand on.";

/// The relations a client follows to page through a listing: the only `Link` entries handed
/// on (`huggingface_hub` follows `next`).
const PAGINATION_RELS: &[&str] = &["next", "prev", "first", "last"];

/// The Xet token routes: `api/{type}s/{repo}/xet-{read|write}-token/{rev}` in
/// `huggingface_hub` (`utils/_xet.py`), and the `xet-auth` link of the live Hub points at
/// `xet-read-token`. Matched whole, after the first segment, so a repo whose id merely starts
/// with `xet-` (`xet-team/...`, `celinah/xet-experiments` on the live Hub) is served.
const XET_TOKEN_ROUTES: &[&str] = &["xet-read-token", "xet-write-token"];

/// The key removed from metadata at any depth. Without it no client takes the Xet path:
/// the shortcut that skips the HEAD call needs the Xet hash beside the LFS block, and
/// `HfFileSystem` reads only the hash. The LFS block stays: it carries the sha256 other
/// consumers verify with.
const XET_BODY_KEY: &str = "xetHash";

const MAX_PATH: usize = 2048;
const MAX_QUERY: usize = 2048;

/// Cached files live under `hf/models/{repo}/blobs/{digest}`.
const CACHE_PREFIX: &str = "hf/models";
/// Fills in progress, under the storage path as docker's proxy temp files are.
const FILL_TEMP_DIR: &str = "tmp/hf-proxy";
/// A temp file untouched this long belongs to a fill that will not finish.
const FILL_TEMP_MAX_AGE: Duration = Duration::from_secs(4 * 60 * 60);
/// The content type of every file answer, cached or not: the label an upstream gave a file
/// never reaches a browser.
const FILE_CONTENT_TYPE: &str = "application/octet-stream";

/// How long the canonical id the Hub named for an id is trusted; renames are rare.
const CANONICAL_TTL: Duration = Duration::from_secs(60 * 60);
/// Bound on remembered ids; past it the memory starts over.
const CANONICAL_MAX: usize = 4096;
const CANONICAL_UNKNOWN: &str =
    "NORA could not learn this repository's canonical id from the Hugging Face upstream, which curation needs.";

/// Canonical ids the Hub named, per id as the client spelled it (lower case), with when they
/// were learned. Held by the application state, one per instance and so one upstream.
#[derive(Default)]
pub struct CanonicalIds(
    tokio::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>>,
);

impl CanonicalIds {
    /// The canonical id learned for `asked`, while it is fresh.
    async fn get(&self, asked: &str) -> Option<String> {
        let ids = self.0.lock().await;
        ids.get(asked)
            .filter(|(_, learned)| learned.elapsed() < CANONICAL_TTL)
            .map(|(id, _)| id.clone())
    }

    async fn remember(&self, asked: String, id: String) {
        let mut ids = self.0.lock().await;
        if ids.len() >= CANONICAL_MAX {
            ids.clear();
        }
        ids.insert(asked, (id, std::time::Instant::now()));
    }
}

pub fn routes() -> Router<AppState> {
    // `get` answers HEAD as well; anything else is 405.
    Router::new()
        .route("/hf/api/models/{*rest}", get(models_api))
        .route("/hf/{*path}", get(files))
        .route("/hf/api/datasets/{*rest}", get(datasets))
        .route("/hf/datasets/{*rest}", get(datasets))
}

/// `GET /hf/api/models/{...}`: forwarded as the client encoded it, answered without Xet.
async fn models_api(State(state): State<AppState>, uri: Uri) -> Response {
    let Some(upstream) = upstream_base(&state) else {
        return error_response(StatusCode::NOT_FOUND, NO_UPSTREAM);
    };
    let rest = uri
        .path()
        .strip_prefix("/hf/api/models/")
        .unwrap_or_default();
    let url = match models_api_upstream(upstream, rest, uri.query()) {
        Ok(url) => url,
        Err(Refusal::XetRoute) => {
            // NORA never advertises Xet, so a token request means Xet metadata reached the
            // client some other way (a cached listing from the Hub itself, or a leak).
            tracing::warn!(
                registry = "hf",
                path = uri.path(),
                "client asked for a Xet token; refused"
            );
            return error_response(StatusCode::NOT_FOUND, XET_NOT_SERVED);
        }
        Err(Refusal::BadPath) => return error_response(StatusCode::BAD_REQUEST, BAD_PATH),
    };
    // The same walk as a file's: redirects followed inside (a legacy id's relative 307), and a
    // Hub refusal handed on with its status, code and rate-limit headers.
    let timeout = Duration::from_secs(state.config.hf.proxy_timeout);
    match fetch_file(&state, &Method::GET, &url, None, |_| None, None).await {
        FileFetch::File {
            body: Some(response),
            ..
        } => {
            let headers = response.headers().clone();
            // CANCEL-SAFETY: a timed-out read drops its own response and nothing else.
            match tokio::time::timeout(timeout, response.bytes()).await {
                Ok(Ok(body)) => metadata_response(upstream, &nora_hf_base(&state), &headers, &body),
                Ok(Err(_)) | Err(_) => {
                    tracing::warn!(registry = "hf", "metadata body did not arrive");
                    error_response(StatusCode::BAD_GATEWAY, UPSTREAM_FAILED)
                }
            }
        }
        FileFetch::UpstreamRefused {
            status,
            code,
            message,
            limits,
        } => upstream_refusal(status, code, message, limits),
        FileFetch::CircuitOpen(registry) => circuit_open_response(&registry),
        FileFetch::Refused(response) => response,
        FileFetch::Failed(why) => {
            tracing::warn!(registry = "hf", why, "metadata request failed upstream");
            error_response(StatusCode::BAD_GATEWAY, UPSTREAM_FAILED)
        }
        // A GET answers with a body, and metadata is never looked up in the cache.
        FileFetch::File { body: None, .. } | FileFetch::Cached { .. } => {
            error_response(StatusCode::BAD_GATEWAY, UPSTREAM_FAILED)
        }
    }
}

/// Redirects one file request may take: the resolve answer, the resolve cache or the CDN,
/// and slack for a renamed repo.
/// The outcome of a request whose hop the guard refused.
const REFUSED: &str = "upstream refused";

const MAX_HOPS: usize = 5;

/// `HEAD|GET /hf/{repo}/resolve/{revision}/{file}`. The request goes upstream as the client
/// encoded it, and NORA follows the Hub's redirects itself — a relative 307 to the resolve
/// cache, a 302 to the CDN for an LFS file — so no `Location` reaches the client and the
/// bytes come through NORA. The commit, etag and size come from the hop that carries them
/// (on a 302 to the CDN they ride on the redirect only). Curation holds the repo before
/// anything is fetched and the commit as soon as a hop names it.
///
/// A GET looks for the file in the cache at the first hop that names its digest, after that
/// hop's commit has passed curation and before the next hop is asked; a full GET that misses
/// fills it. A HEAD is answered from the hops and neither reads nor fills the cache.
async fn files(
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let rest = uri.path().strip_prefix("/hf/").unwrap_or_default();
    let file = match parse_file_request(rest) {
        Ok(file) => file,
        // A byte the upstream URL drops or cuts at, or a repo id outside the Hub's name bytes: a
        // bad path, refused before curation and the upstream.
        Err(FileRefusal::BadName) => return error_response(StatusCode::BAD_REQUEST, BAD_PATH),
        Err(FileRefusal::NotAFile) => {
            return error_response(StatusCode::NOT_FOUND, NOT_A_FILE_PATH)
        }
    };
    let Some(upstream) = upstream_base(&state) else {
        return error_response(StatusCode::NOT_FOUND, NO_UPSTREAM);
    };
    let repo = percent_encoding::percent_decode_str(file.repo)
        .decode_utf8_lossy()
        .into_owned();
    if let Some(refused) = curation_check(&state, &headers, &repo, RequestVersion::Unspecified) {
        return refused;
    }
    // An alias — a legacy one-segment id, a renamed repo — is answered by the Hub as its
    // canonical repo, so a rule on the canonical id must hold for it too: when curation reads
    // names, both are checked, on the repo and on the commit. Without the canonical id a
    // download is refused only where curation could refuse it; audit logs and goes on.
    let mut names = vec![repo.clone()];
    let (reads_names, can_refuse) = {
        let engine = &state.curation().curation_engine;
        (engine.reads_names(), engine.can_refuse_names())
    };
    if reads_names {
        match canonical_id(&state, upstream, file.repo).await {
            Canonical::Id(id) => {
                if !id.eq_ignore_ascii_case(&repo) {
                    if let Some(refused) =
                        curation_check(&state, &headers, &id, RequestVersion::Unspecified)
                    {
                        return refused;
                    }
                    names.push(id);
                }
            }
            Canonical::Refused {
                status,
                code,
                message,
                limits,
            } => return upstream_refusal(status, code, message, limits),
            Canonical::CircuitOpen(registry) => return circuit_open_response(&registry),
            Canonical::Failed(why) if can_refuse => {
                tracing::warn!(registry = "hf", why, repo = %repo, "canonical repo id unknown; refused for curation");
                return error_response(StatusCode::BAD_GATEWAY, CANONICAL_UNKNOWN);
            }
            Canonical::Failed(why) => {
                tracing::warn!(registry = "hf", why, repo = %repo, "canonical repo id unknown; audited under the requested id only");
            }
        }
    }
    let url = format!(
        "{upstream}/{}/resolve/{}/{}",
        file.repo, file.revision, file.file
    );
    let range = headers.get(header::RANGE).cloned();
    let curation = FileCuration {
        state: &state,
        headers: &headers,
        names: &names,
    };
    // Commits this request's curation has let through: the check at serving does not
    // decide one twice (each decision is counted, and audit logs each).
    let mut admitted = Vec::new();
    let cache_repo = (method == Method::GET).then_some(repo.as_str());
    let mut fetched = fetch_file(
        &state,
        &method,
        &url,
        range.clone(),
        |commit| curation.check(commit, &mut admitted),
        cache_repo,
    )
    .await;
    if let Some(refused) = curation.admit(&fetched, &mut admitted) {
        return refused;
    }
    if let FileFetch::Cached { meta, key, size } = &fetched {
        if let Some(response) = cached_response(&state, &headers, meta, key, *size).await {
            state.metrics.record_download("hf");
            state.metrics.record_cache_hit("hf");
            state.activity.push(ActivityEntry::new(
                ActionType::CacheHit,
                format!("{repo}/{}", file.file),
                RegistryType::HuggingFace,
                "CACHE",
            ));
            return response;
        }
        // The stored copy cannot be read: fetch the file again, as on a miss; its fill
        // replaces the copy.
        fetched = fetch_file(
            &state,
            &method,
            &url,
            range.clone(),
            |commit| curation.check(commit, &mut admitted),
            None,
        )
        .await;
        if let Some(refused) = curation.admit(&fetched, &mut admitted) {
            return refused;
        }
    }
    let stall = Duration::from_secs(state.config.hf.proxy_timeout);
    match fetched {
        FileFetch::File { status, meta, body } => {
            let mut fill = None;
            if method == Method::GET && status.is_success() {
                state.metrics.record_download("hf");
                state.metrics.record_cache_miss("hf");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    format!("{repo}/{}", file.file),
                    RegistryType::HuggingFace,
                    "PROXY",
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "hf", ""));
                // A range is part of a file: passed through, never stored.
                if status == StatusCode::OK && range.is_none() {
                    fill = plan_fill(&state, &repo, &meta, body.as_ref()).await;
                }
            }
            file_response(status, &meta, body, stall, fill)
        }
        FileFetch::Refused(response) => response,
        FileFetch::UpstreamRefused {
            status,
            code,
            message,
            limits,
        } => upstream_refusal(status, code, message, limits),
        FileFetch::CircuitOpen(registry) => circuit_open_response(&registry),
        FileFetch::Failed(why) => {
            tracing::warn!(registry = "hf", why, "file request failed upstream");
            error_response(StatusCode::BAD_GATEWAY, FILE_UPSTREAM_FAILED)
        }
        // A fetch without a cache lookup never answers from the cache; reaching this means
        // the stored copy went unreadable twice in one request.
        FileFetch::Cached { .. } => error_response(StatusCode::BAD_GATEWAY, FILE_UPSTREAM_FAILED),
    }
}

/// A Hub refusal handed on: its status, its error code, its message (or ours, by its status),
/// and on a rate limit the headers the client waits by.
fn upstream_refusal(
    status: StatusCode,
    code: Option<HeaderValue>,
    message: Option<HeaderValue>,
    limits: RateLimit,
) -> Response {
    let reason = refusal_reason(status);
    let mut response = (
        status,
        Json(serde_json::json!({ "error": message.as_ref().and_then(|m| m.to_str().ok()).unwrap_or(reason) })),
    )
        .into_response();
    let h = response.headers_mut();
    if let Some(code) = code {
        h.insert(ERROR_CODE_HEADER, code);
    }
    h.insert(
        ERROR_MESSAGE_HEADER,
        message.unwrap_or_else(|| HeaderValue::from_static(reason)),
    );
    limits.apply(h);
    response
}

/// Our reason for a Hub refusal that names none, by its status: the Hub answers a missing or
/// private repository with 401 or 404, a rate limit with 429.
fn refusal_reason(status: StatusCode) -> &'static str {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND => NOT_ON_UPSTREAM,
        StatusCode::TOO_MANY_REQUESTS => RATE_LIMITED,
        _ => REFUSED_UPSTREAM,
    }
}

/// What a client waits by when the Hub limits its rate: `Retry-After`, and `RateLimit` /
/// `RateLimit-Policy`, which huggingface_hub reads to sleep until the window resets
/// (`utils/_http.py`). A white list by type: these three fields are all a refusal can hand
/// on of the Hub's headers.
#[derive(Debug, Default, Clone)]
struct RateLimit {
    retry_after: Option<HeaderValue>,
    ratelimit: Option<HeaderValue>,
    policy: Option<HeaderValue>,
}

const RATELIMIT: HeaderName = HeaderName::from_static("ratelimit");
const RATELIMIT_POLICY: HeaderName = HeaderName::from_static("ratelimit-policy");

impl From<&HeaderMap> for RateLimit {
    fn from(headers: &HeaderMap) -> Self {
        Self {
            retry_after: headers.get(header::RETRY_AFTER).cloned(),
            ratelimit: headers.get(RATELIMIT).cloned(),
            policy: headers.get(RATELIMIT_POLICY).cloned(),
        }
    }
}

impl RateLimit {
    fn apply(self, headers: &mut HeaderMap) {
        for (name, value) in [
            (header::RETRY_AFTER, self.retry_after),
            (RATELIMIT, self.ratelimit),
            (RATELIMIT_POLICY, self.policy),
        ] {
            if let Some(value) = value {
                headers.insert(name, value);
            }
        }
    }
}

/// What a commit a hop names is to curation: a known version, or — when no hop names one —
/// an unrecognised one, which an allowlist of commits does not let through. Never "any".
fn commit_version(commit: Option<&str>) -> RequestVersion {
    commit.map_or(RequestVersion::Unrecognised, |c| {
        RequestVersion::Known(c.to_string())
    })
}

/// Curation of one file request: every name it goes by (as requested, and the canonical id),
/// checked on a commit.
struct FileCuration<'a> {
    state: &'a AppState,
    headers: &'a HeaderMap,
    names: &'a [String],
}

impl FileCuration<'_> {
    /// Checks a commit under every name; one let through is noted in `admitted`. A commit
    /// already let through is not decided again (a walk repeated past an unreadable copy).
    fn check(&self, commit: Option<&str>, admitted: &mut Vec<Option<String>>) -> Option<Response> {
        if admitted.iter().any(|done| done.as_deref() == commit) {
            return None;
        }
        let version = commit_version(commit);
        let refused = self
            .names
            .iter()
            .find_map(|name| curation_check(self.state, self.headers, name, version.clone()));
        if refused.is_none() {
            admitted.push(commit.map(str::to_string));
        }
        refused
    }

    /// The last word before an answer that serves a file goes out, whichever walk produced
    /// it: the commit that answer carries must have been let through by this curation. The
    /// walks check it as soon as a hop names it, so a refused commit never reaches the CDN;
    /// a commit no walk checked here is checked now.
    fn admit(&self, fetched: &FileFetch, admitted: &mut Vec<Option<String>>) -> Option<Response> {
        let meta = match fetched {
            FileFetch::File { meta, .. } | FileFetch::Cached { meta, .. } => meta,
            _ => return None,
        };
        let commit = meta.commit.as_ref().and_then(|c| c.to_str().ok());
        self.check(commit, admitted)
    }
}

fn curation_check(
    state: &AppState,
    headers: &HeaderMap,
    repo: &str,
    version: RequestVersion,
) -> Option<Response> {
    crate::curation::check_download(
        &state.curation().curation_engine,
        state.bypass_token().as_deref(),
        headers,
        RegistryType::HuggingFace,
        repo,
        version,
        None,
    )
}

/// What the Hub calls a repo id.
enum Canonical {
    Id(String),
    /// The Hub refused the id (4xx): handed on, as a file refusal is.
    Refused {
        status: StatusCode,
        code: Option<HeaderValue>,
        message: Option<HeaderValue>,
        limits: RateLimit,
    },
    CircuitOpen(String),
    Failed(&'static str),
}

/// Counts a refusal that is a CDN or WAF policy block — an outage, not the Hub's answer
/// (#881) — on any walk upstream.
fn note_policy_block(status: StatusCode, headers: &HeaderMap) {
    if let Some(reason) = super::policy_block_reason(headers) {
        crate::metrics::UPSTREAM_POLICY_BLOCKED_TOTAL
            .with_label_values(&["hf", reason])
            .inc();
        tracing::warn!(
            registry = "hf",
            status = status.as_u16(),
            reason,
            "upstream answered with a policy/geo block, handed on as its status — check egress/region"
        );
    }
}

/// Times one walk upstream by how it ended: an answer (`Ok(refused)`) or a failure.
fn time_walk(started: std::time::Instant, ended: Result<bool, &str>) {
    let class = match ended {
        Ok(true) => "4xx",
        Ok(false) => "2xx",
        Err("upstream error") => "5xx",
        Err("upstream timed out") => "timeout",
        Err(_) => "error",
    };
    crate::metrics::UPSTREAM_REQUEST_DURATION
        .with_label_values(&["hf", class])
        .observe(started.elapsed().as_secs_f64());
}

/// The canonical id of `encoded` (the id as the client encoded it), for curation. The Hub
/// answers an alias on `api/models` — a legacy one-segment id, another case, a renamed repo —
/// with a relative redirect to the canonical id, and the canonical id with 200 (measured on
/// the live Hub); a HEAD asks without the model-info body. Only a redirect within the
/// upstream's origin to another `api/models` path is followed. Remembered for
/// [`CANONICAL_TTL`].
async fn canonical_id(state: &AppState, upstream: &str, encoded: &str) -> Canonical {
    let remembered = encoded.to_ascii_lowercase();
    if let Some(id) = state.hf_canonical_ids.get(&remembered).await {
        return Canonical::Id(id);
    }
    let scope = BreakerScope::from(RegistryType::HuggingFace);
    let key = scope.key();
    let probe = match state.circuit_breaker.check(&key) {
        Ok(probe) => probe,
        Err(ProxyError::CircuitOpen(registry)) => return Canonical::CircuitOpen(registry),
        Err(_) => return Canonical::Failed("breaker"),
    };
    let timeout = Duration::from_secs(state.config.hf.proxy_timeout);
    let Ok(mut url) = reqwest::Url::parse(&format!("{upstream}/api/models/{encoded}")) else {
        state.circuit_breaker.record_alive(&key, probe);
        return Canonical::Failed("bad upstream url");
    };
    let start = origin(&url);
    // The upstream's own api/models path, the only one a redirect may name an id under.
    let api_models = match url.path().split_once("/api/models/") {
        Some((base, _)) => format!("{base}/api/models/"),
        None => {
            state.circuit_breaker.record_alive(&key, probe);
            return Canonical::Failed("bad upstream url");
        }
    };
    let mut hops = 0;
    let started = std::time::Instant::now();
    let outcome = loop {
        if hops > MAX_HOPS {
            break Err("too many redirects");
        }
        // CANCEL-SAFETY: a timed-out send drops its own connection and nothing else; no
        // state outlives it.
        let response = match tokio::time::timeout(
            timeout,
            state.http_client_no_redirect.head(url.clone()).send(),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(e)) if e.is_refused() => break Err(REFUSED),
            Ok(Err(e)) if !e.is_timeout() => break Err("upstream unreachable"),
            Ok(Err(_)) | Err(_) => break Err("upstream timed out"),
        };
        let status = response.status();
        if status.is_success() {
            let id = url.path().strip_prefix(api_models.as_str()).map(|id| {
                percent_encoding::percent_decode_str(id)
                    .decode_utf8_lossy()
                    .into_owned()
            });
            break id
                .filter(|id| !id.is_empty())
                .map(Canonical::Id)
                .ok_or("no id in the path");
        }
        if status.is_redirection() {
            let next = response
                .headers()
                .get(header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .and_then(|l| url.join(l).ok())
                .filter(|next| {
                    origin(next) == start && next.path().starts_with(api_models.as_str())
                });
            let Some(next) = next else {
                break Err("redirect away from the upstream's api/models");
            };
            url = next;
            hops += 1;
            continue;
        }
        if status.is_client_error() {
            note_policy_block(status, response.headers());
            break Ok(Canonical::Refused {
                status,
                code: response.headers().get(&ERROR_CODE_HEADER).cloned(),
                message: response.headers().get(&ERROR_MESSAGE_HEADER).cloned(),
                limits: RateLimit::from(response.headers()),
            });
        }
        break Err("upstream error");
    };
    time_walk(
        started,
        match &outcome {
            Ok(Canonical::Refused { .. }) => Ok(true),
            Ok(_) => Ok(false),
            Err(why) => Err(*why),
        },
    );
    match outcome {
        Ok(Canonical::Refused { .. })
        | Err("too many redirects")
        | Err("redirect away from the upstream's api/models")
        | Err("no id in the path") => state.circuit_breaker.record_alive(&key, probe),
        Ok(_) => state.circuit_breaker.record_success(&key, probe),
        // The guard's refusal is NORA's, not the Hub failing: the probe goes back as it was.
        Err(REFUSED) => state.circuit_breaker.release_probe(&key, probe),
        Err(_) => state.circuit_breaker.record_failure(&key, probe),
    }
    if let Ok(Canonical::Id(id)) = &outcome {
        state
            .hf_canonical_ids
            .remember(remembered, id.clone())
            .await;
    }
    outcome.unwrap_or_else(Canonical::Failed)
}

/// What the Hub said about a file across the hops of one request.
#[derive(Debug, Default, PartialEq)]
struct FileMeta {
    commit: Option<HeaderValue>,
    etag: Option<HeaderValue>,
    size: Option<HeaderValue>,
}

/// The first hop that names each field wins: the commit, the linked etag and the linked size
/// are on the resolve answer, and a CDN answer carries none of them. Without a linked etag
/// or size, the final answer's `ETag` and `Content-Length` stand in (a regular file).
fn file_meta(hops: &[HeaderMap], last: Option<&HeaderMap>) -> FileMeta {
    let all = || hops.iter().chain(last);
    let first = |name: &HeaderName| all().find_map(|h| h.get(name).cloned());
    FileMeta {
        commit: first(&REPO_COMMIT_HEADER),
        etag: first(&LINKED_ETAG_HEADER)
            .or_else(|| last.and_then(|h| h.get(header::ETAG).cloned())),
        size: first(&LINKED_SIZE_HEADER)
            .or_else(|| last.and_then(|h| h.get(header::CONTENT_LENGTH).cloned())),
    }
}

/// The outcome of one file request upstream.
enum FileFetch {
    /// The file: its status (200, or 206 for a range), what the hops said, and the body to
    /// stream — `None` for a HEAD, answered from its headers.
    File {
        status: StatusCode,
        meta: FileMeta,
        body: Option<reqwest::Response>,
    },
    /// The cache holds the file a hop named by its digest: what the hops said, its key and its
    /// stored size. The hops after that one were not asked.
    Cached {
        meta: FileMeta,
        key: String,
        size: u64,
    },
    /// Curation refused the commit a hop named, before the bytes were asked for.
    Refused(Response),
    /// The Hub refused (4xx): its status, error code and message are handed on, and on a rate
    /// limit what the client waits by ([`RateLimit`]).
    UpstreamRefused {
        status: StatusCode,
        code: Option<HeaderValue>,
        message: Option<HeaderValue>,
        limits: RateLimit,
    },
    CircuitOpen(String),
    Failed(&'static str),
}

/// Whether a file request's walk, at `current` after starting at the upstream `start`, may
/// follow a redirect to `next`: the upstream's own origin, or a host of `cdn_hosts` — the
/// entry itself or a name under it, an IP address as that address — over https, or over http
/// only along a walk that has been http from an http upstream on (a test or a LAN mirror):
/// never down from an https hop. The Hub sends LFS files to its CDN; anything else a redirect
/// names (another site, a metadata or loopback address) is not asked.
fn hop_allowed(
    start: &reqwest::Url,
    current: &reqwest::Url,
    next: &reqwest::Url,
    cdn_hosts: &[String],
) -> bool {
    if origin(next) == origin(start) {
        return true;
    }
    let scheme_ok = next.scheme() == "https"
        || (next.scheme() == "http" && start.scheme() == "http" && current.scheme() == "http");
    let Some(host) = next.host_str() else {
        return false;
    };
    scheme_ok && host_listed(host, cdn_hosts)
}

/// Whether a URL's host is listed in `cdn_hosts`. An address — IPv6 read without its brackets —
/// is listed when an entry is that address, however either is written; a name when its labels
/// end with every label of an entry (`us.aws.cdn.hf.co` under `hf.co`, `cdn.evilhf.co` not).
/// Labels, not string suffixes, so no form of a look-alike passes by where a dot falls.
fn host_listed(host: &str, cdn_hosts: &[String]) -> bool {
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return cdn_hosts
            .iter()
            .any(|entry| entry.parse::<std::net::IpAddr>().ok() == Some(ip));
    }
    let labels: Vec<&str> = host.split('.').collect();
    cdn_hosts
        .iter()
        .filter(|entry| entry.parse::<std::net::IpAddr>().is_err())
        .any(|entry| {
            let tail: Vec<&str> = entry.split('.').collect();
            labels.len() >= tail.len() && labels[labels.len() - tail.len()..] == tail[..]
        })
}

/// Scheme, host and port: a redirect within one origin is the Hub's own, one to another
/// origin leaves it (the CDN).
fn origin(url: &reqwest::Url) -> (String, Option<String>, Option<u16>) {
    (
        url.scheme().to_string(),
        url.host_str().map(str::to_string),
        url.port_or_known_default(),
    )
}

/// Requests `url` and follows its redirects by hand, up to [`MAX_HOPS`]. A GET follows them
/// all; a HEAD stops at a redirect to another origin, as `huggingface_hub` does, and is
/// answered from that hop — a signed CDN link is issued for GET. `check_commit` runs once,
/// on the first hop that names a commit (or, when none does, on the final answer).
///
/// With `cache_repo`, the first hop that names an etag — `X-Linked-Etag` on any hop, or the
/// final answer's `ETag` when none does, the same one [`file_meta`] reports — is looked up in
/// the cache of that repo; a stored copy ends the walk there.
async fn fetch_file<F>(
    state: &AppState,
    method: &Method,
    url: &str,
    range: Option<HeaderValue>,
    mut check_commit: F,
    cache_repo: Option<&str>,
) -> FileFetch
where
    F: FnMut(Option<&str>) -> Option<Response>,
{
    let scope = BreakerScope::from(RegistryType::HuggingFace);
    let key = scope.key();
    let probe = match state.circuit_breaker.check(&key) {
        Ok(probe) => probe,
        Err(ProxyError::CircuitOpen(registry)) => return FileFetch::CircuitOpen(registry),
        Err(_) => return FileFetch::Failed("breaker"),
    };
    let timeout = Duration::from_secs(state.config.hf.proxy_timeout);
    let Ok(mut url) = reqwest::Url::parse(url) else {
        state.circuit_breaker.record_alive(&key, probe);
        return FileFetch::Failed("bad upstream url");
    };
    let start = url.clone();
    let mut hops: Vec<HeaderMap> = Vec::new();
    let mut commit_checked = false;
    let mut looked_up = false;
    let started = std::time::Instant::now();
    let outcome = loop {
        if hops.len() > MAX_HOPS {
            break Err("too many redirects");
        }
        let mut request = state
            .http_client_no_redirect
            .request(method.clone(), url.clone())
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(range) = &range {
            request = request.header(header::RANGE, range.clone());
        }
        // CANCEL-SAFETY: a timed-out send drops its own connection and nothing else; no
        // state outlives it.
        let response = match tokio::time::timeout(timeout, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(e)) if e.is_refused() => break Err(REFUSED),
            Ok(Err(e)) if !e.is_timeout() => break Err("upstream unreachable"),
            Ok(Err(_)) | Err(_) => break Err("upstream timed out"),
        };
        if !commit_checked {
            if let Some(commit) = response
                .headers()
                .get(&REPO_COMMIT_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                commit_checked = true;
                if let Some(refused) = check_commit(Some(commit)) {
                    break Ok(FileFetch::Refused(refused));
                }
            }
        }
        let status = response.status();
        if let Some(repo) = cache_repo.filter(|_| !looked_up) {
            let named = response.headers().get(&LINKED_ETAG_HEADER).or_else(|| {
                status
                    .is_success()
                    .then(|| response.headers().get(header::ETAG))
                    .flatten()
            });
            if let Some(named) = named {
                looked_up = true;
                let key = hub_digest(named).and_then(|digest| cache_key(repo, &digest));
                let stored = match &key {
                    Some(key) => state.storage.stat(key).await,
                    None => None,
                };
                // A hit asks nothing more upstream; its commit — named or not — is checked by
                // the caller before it is served (`FileCuration::admit`).
                if let (Some(key), Some(stored)) = (key, stored) {
                    let meta = if status.is_success() {
                        file_meta(&hops, Some(response.headers()))
                    } else {
                        hops.push(response.headers().clone());
                        file_meta(&hops, None)
                    };
                    break Ok(FileFetch::Cached {
                        meta,
                        key,
                        size: stored.size,
                    });
                }
            }
        }
        if status.is_redirection() {
            let next = response
                .headers()
                .get(header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .and_then(|l| url.join(l).ok());
            let Some(next) = next.filter(|n| matches!(n.scheme(), "http" | "https")) else {
                break Err("redirect without a usable location");
            };
            hops.push(response.headers().clone());
            // Before the HEAD stop below: a HEAD answers only for a walk a GET would follow, so
            // the metadata request of a client is refused where its download would be. The log
            // names hosts only: a CDN link carries a signature in its query.
            if !hop_allowed(&start, &url, &next, &state.config.hf.cdn_hosts) {
                tracing::debug!(
                    registry = "hf",
                    from = url.host_str().unwrap_or(""),
                    to = next.host_str().unwrap_or(""),
                    "hf redirect refused"
                );
                break Err("redirect to a host outside the upstream and its CDN");
            }
            tracing::debug!(
                registry = "hf",
                from = url.host_str().unwrap_or(""),
                to = next.host_str().unwrap_or(""),
                "hf redirect followed"
            );
            if *method == Method::HEAD && origin(&next) != origin(&url) {
                if !commit_checked {
                    if let Some(refused) = check_commit(None) {
                        break Ok(FileFetch::Refused(refused));
                    }
                }
                break Ok(FileFetch::File {
                    status: StatusCode::OK,
                    meta: file_meta(&hops, None),
                    body: None,
                });
            }
            url = next;
            continue;
        }
        if status.is_success() {
            if !commit_checked {
                if let Some(refused) = check_commit(None) {
                    break Ok(FileFetch::Refused(refused));
                }
            }
            let meta = file_meta(&hops, Some(response.headers()));
            let body = (*method != Method::HEAD).then_some(response);
            break Ok(FileFetch::File { status, meta, body });
        }
        if status.is_client_error() {
            note_policy_block(status, response.headers());
            break Ok(FileFetch::UpstreamRefused {
                status,
                code: response.headers().get(&ERROR_CODE_HEADER).cloned(),
                message: response.headers().get(&ERROR_MESSAGE_HEADER).cloned(),
                limits: RateLimit::from(response.headers()),
            });
        }
        break Err("upstream error");
    };
    time_walk(
        started,
        match &outcome {
            Ok(FileFetch::UpstreamRefused { .. }) => Ok(true),
            Ok(_) => Ok(false),
            Err(why) => Err(*why),
        },
    );
    match outcome {
        Ok(FileFetch::UpstreamRefused { .. })
        | Err("too many redirects")
        | Err("redirect without a usable location")
        | Err("redirect to a host outside the upstream and its CDN") => {
            state.circuit_breaker.record_alive(&key, probe)
        }
        Ok(_) => state.circuit_breaker.record_success(&key, probe),
        // The guard's refusal is NORA's, not the Hub failing: the probe goes back as it was.
        Err(REFUSED) => state.circuit_breaker.release_probe(&key, probe),
        Err(_) => state.circuit_breaker.record_failure(&key, probe),
    }
    outcome.unwrap_or_else(FileFetch::Failed)
}

/// Headers every file answer carries, cached or not, full or ranged: a repository file is
/// bytes anyone can push to a public repo, served at NORA's own origin. The browser saves it
/// instead of rendering it, and a forced render runs nothing — the Hub marks its own answers
/// `sandbox` too, and NORA hands on no upstream header but the listed ones. Raw downloads carry
/// the same pair (#1120).
fn inert_file_headers() -> [(HeaderName, &'static str); 2] {
    [
        (header::CONTENT_DISPOSITION, "attachment"),
        (header::CONTENT_SECURITY_POLICY, "sandbox"),
    ]
}

/// The answer to a file request: only listed headers, and the body streamed with a stall
/// limit per read. With a [`Fill`] the body is checked against the digest the Hub named the
/// file by on its way through (and stored when it matches); without one it goes through the
/// open-world sink (`verified.rs`) — a range, or an etag NORA cannot check.
fn file_response(
    status: StatusCode,
    meta: &FileMeta,
    body: Option<reqwest::Response>,
    stall: Duration,
    fill: Option<Fill>,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(FILE_CONTENT_TYPE),
    );
    for (name, value) in inert_file_headers() {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if let Some(commit) = &meta.commit {
        headers.insert(REPO_COMMIT_HEADER, commit.clone());
    }
    if let Some(etag) = &meta.etag {
        headers.insert(header::ETAG, etag.clone());
        headers.insert(LINKED_ETAG_HEADER, etag.clone());
    }
    if let Some(size) = &meta.size {
        headers.insert(LINKED_SIZE_HEADER, size.clone());
    }
    let Some(upstream) = body else {
        if let Some(size) = &meta.size {
            headers.insert(header::CONTENT_LENGTH, size.clone());
        }
        return (status, headers, Body::empty()).into_response();
    };
    for name in [
        header::CONTENT_LENGTH,
        header::CONTENT_RANGE,
        header::ACCEPT_RANGES,
    ] {
        if let Some(v) = upstream.headers().get(&name) {
            headers.insert(name, v.clone());
        }
    }
    let chunks = upstream_chunks(upstream, stall);
    let body = match fill {
        Some(fill) => stream_body(checked::fill_stream(chunks, fill)),
        // Open world, and said so: upstream bytes passed through with no digest to check
        // them against.
        None => nora_registry::verified::open_world_stream_body(chunks),
    };
    (status, headers, body).into_response()
}

type Chunks = Pin<Box<dyn futures::Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

/// The upstream body, a stalled read ending it with an error.
fn upstream_chunks(upstream: reqwest::Response, stall: Duration) -> Chunks {
    Box::pin(futures::stream::unfold(
        Some(Box::pin(upstream.bytes_stream())),
        move |chunks| async move {
            let mut chunks = chunks?;
            // CANCEL-SAFETY: a stalled read is dropped and the stream ends with an error; the
            // client sees a short body, which it resumes with a range request.
            match tokio::time::timeout(stall, chunks.next()).await {
                Ok(Some(Ok(chunk))) => Some((Ok(chunk), Some(chunks))),
                Ok(None) => None,
                Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), None)),
                Err(_) => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream stalled",
                    )),
                    None,
                )),
            }
        },
    ))
}

/// The digest the Hub names a file by in its etag (measured on the live Hub: `X-Linked-Etag`
/// on the resolve answer, quoted lower-case hex): the sha256 of an LFS file's bytes, or the git
/// blob sha1 of a regular file's.
#[derive(Debug, Clone, PartialEq)]
enum HubDigest {
    Sha256(String),
    GitBlob(String),
}

impl HubDigest {
    fn hex(&self) -> &str {
        match self {
            Self::Sha256(hex) | Self::GitBlob(hex) => hex,
        }
    }
}

/// A strong etag of 64 hex digits is a sha256, of 40 a git blob sha1; anything else — a weak
/// etag, an unquoted one, another length — names nothing NORA can check.
fn hub_digest(etag: &HeaderValue) -> Option<HubDigest> {
    let hex = etag.to_str().ok()?.strip_prefix('"')?.strip_suffix('"')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let hex = hex.to_ascii_lowercase();
    match hex.len() {
        64 => Some(HubDigest::Sha256(hex)),
        40 => Some(HubDigest::GitBlob(hex)),
        len => {
            tracing::debug!(
                registry = "hf",
                len,
                "etag names no digest NORA checks; the file is passed through uncached"
            );
            None
        }
    }
}

/// The storage key of a file: per repo, by its digest, so a file unchanged across commits is
/// one object. The id is compared in lower case, as the Hub routes it; only an id the Hub could
/// serve makes a key — one or two segments of ASCII letters, digits, `-`, `_` and `.`, each
/// starting with a letter or digit, no `..`. The digest is the last segment and `blobs` the one
/// before it, so a one-segment (legacy) id and a two-segment one never share a key.
fn cache_key(repo: &str, digest: &HubDigest) -> Option<String> {
    let segments: Vec<&str> = repo.split('/').collect();
    let id_ok = (1..=2).contains(&segments.len())
        && segments.iter().all(|segment| {
            segment
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && !segment.contains("..")
        });
    id_ok
        .then(|| {
            format!(
                "{CACHE_PREFIX}/{}/blobs/{}",
                repo.to_ascii_lowercase(),
                digest.hex()
            )
        })
        .filter(|key| validate_storage_key(key).is_ok())
}

/// A file's bytes on their way to the client: hashed against the digest the Hub named it by
/// and, when there is somewhere to keep them, written to a temp file that a verified end
/// commits to the cache.
struct Fill {
    expected: HubDigest,
    sha256: sha2::Sha256,
    /// Running only for a regular file: its git blob digest, primed with the blob header.
    git: Option<sha1::Sha1>,
    /// `None` when there is nowhere to keep the bytes, or a write failed: the client is
    /// served and checked all the same, the cache is not filled.
    store: Option<FillStore>,
}

struct FillStore {
    storage: Storage,
    /// Marked stale once the fill is committed, so the dashboard counts the new file.
    index: std::sync::Arc<crate::repo_index::RepoIndex>,
    key: String,
    file: tokio::fs::File,
    path: PathBuf,
    /// Removes the temp file on every path but a committed fill.
    guard: TempFileGuard,
    /// The commit runs after the response; a graceful stop waits for it.
    writes: crate::cache_writes::CacheWrites,
}

/// Plans the check (and the fill) of a full GET. `None` — the file is passed through unchecked
/// — when the etag names no digest NORA can check, or a regular file came without its length
/// (the git blob digest needs it up front). The cache is left out, the check kept, when the
/// repo id makes no key or the temp file cannot be created.
async fn plan_fill(
    state: &AppState,
    repo: &str,
    meta: &FileMeta,
    body: Option<&reqwest::Response>,
) -> Option<Fill> {
    let body = body?;
    let expected = hub_digest(meta.etag.as_ref()?)?;
    let git = match expected {
        HubDigest::Sha256(_) => None,
        HubDigest::GitBlob(_) => {
            let len: u64 = body
                .headers()
                .get(header::CONTENT_LENGTH)?
                .to_str()
                .ok()?
                .parse()
                .ok()?;
            let mut git = sha1::Sha1::new();
            git.update(format!("blob {len}\0").as_bytes());
            Some(git)
        }
    };
    let store = match cache_key(repo, &expected) {
        Some(key) => fill_store(state, key).await,
        None => None,
    };
    Some(Fill {
        expected,
        sha256: sha2::Sha256::new(),
        git,
        store,
    })
}

async fn fill_store(state: &AppState, key: String) -> Option<FillStore> {
    let dir = std::path::Path::new(&state.config.storage.path).join(FILL_TEMP_DIR);
    let path = dir.join(format!("{}.part", uuid::Uuid::new_v4()));
    let created = async {
        tokio::fs::create_dir_all(&dir).await?;
        tokio::fs::File::create(&path).await
    }
    .await;
    match created {
        Ok(file) => Some(FillStore {
            storage: state.storage.clone(),
            index: std::sync::Arc::clone(&state.repo_index),
            key,
            file,
            guard: TempFileGuard::new(path.clone()),
            path,
            writes: state.cache_writes.clone(),
        }),
        Err(e) => {
            tracing::warn!(registry = "hf", path = %path.display(), error = %e, "no temp file for the cache fill; serving uncached");
            None
        }
    }
}

impl Fill {
    async fn take(&mut self, chunk: &Bytes) {
        self.sha256.update(chunk);
        if let Some(git) = self.git.as_mut() {
            git.update(chunk);
        }
        if let Some(store) = self.store.as_mut() {
            use tokio::io::AsyncWriteExt;
            if let Err(e) = store.file.write_all(chunk).await {
                tracing::warn!(registry = "hf", key = %store.key, error = %e, "cache fill write failed; serving uncached");
                self.store = None;
            }
        }
    }

    /// At the end of the body: the digest the Hub named, or an error that ends the body before
    /// its last chunk. A match commits the fill in the background.
    fn finish(&mut self) -> Result<(), std::io::Error> {
        let sha256 = hex::encode(std::mem::take(&mut self.sha256).finalize());
        let computed = match (&self.expected, self.git.take()) {
            (HubDigest::GitBlob(_), Some(git)) => hex::encode(git.finalize()),
            _ => sha256.clone(),
        };
        if computed != self.expected.hex() {
            tracing::error!(
                registry = "hf",
                expected = %self.expected.hex(),
                computed = %computed,
                "upstream file does not match the digest the Hub named it by; body aborted, not cached"
            );
            self.store = None;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "hf file integrity verification failed",
            ));
        }
        if let Some(store) = self.store.take() {
            commit_fill(store, sha256);
        }
        Ok(())
    }
}

/// The two streams hf serves through the verified sink, behind constructors of their own: a
/// tuple field outside this module cannot be filled in, so a raw stream cannot be passed off
/// as either.
mod checked {
    use super::{Chunks, Fill};
    use axum::body::Bytes;
    use futures::StreamExt;
    use nora_registry::verified::{stream_sealed, VerifiedByteStream, VerifyingStream};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// The upstream body through a [`Fill`]: every chunk is hashed (and written) before it is
    /// sent, and the last one is held back until the digest matches — a file that does not
    /// match ends one chunk short, so it never arrives as a complete download and is never
    /// stored. Built only by [`fill_stream`].
    pub(super) struct FillStream(Chunks);

    impl futures::Stream for FillStream {
        type Item = Result<Bytes, std::io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.as_mut().poll_next(cx)
        }
    }

    // EOF-verifying streams like raw's `VerifyingStream`, so they may be served through the
    // `stream_body` sole sink.
    impl stream_sealed::Sealed for FillStream {}
    impl VerifiedByteStream for FillStream {}

    /// A cached copy read through its pin check. A copy that fails the check — tampered, or
    /// torn by a power cut after it was committed — is dropped, so the next download fetches
    /// the file again instead of failing the same way forever. A read error is not a failed
    /// check and drops nothing. Built only by [`healing`].
    pub(super) struct Healing {
        inner: VerifyingStream,
        drop_on_mismatch: Option<(
            crate::storage::Storage,
            std::sync::Arc<crate::repo_index::RepoIndex>,
            String,
            crate::cache_writes::CacheWrites,
        )>,
    }

    pub(super) fn healing(
        inner: VerifyingStream,
        storage: crate::storage::Storage,
        index: std::sync::Arc<crate::repo_index::RepoIndex>,
        key: String,
        writes: crate::cache_writes::CacheWrites,
    ) -> Healing {
        Healing {
            inner,
            drop_on_mismatch: Some((storage, index, key, writes)),
        }
    }

    impl futures::Stream for Healing {
        type Item = Result<Bytes, std::io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let next = Pin::new(&mut self.inner).poll_next(cx);
            if let Poll::Ready(Some(Err(e))) = &next {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    if let Some((storage, index, key, writes)) = self.drop_on_mismatch.take() {
                        super::drop_bad_copy(storage, index, key, &writes);
                    }
                }
            }
            next
        }
    }

    impl stream_sealed::Sealed for Healing {}
    impl VerifiedByteStream for Healing {}

    pub(super) fn fill_stream(chunks: Chunks, fill: Fill) -> FillStream {
        struct Through {
            chunks: Chunks,
            fill: Fill,
            held: Option<Bytes>,
            done: bool,
        }
        let through = Through {
            chunks,
            fill,
            held: None,
            done: false,
        };
        FillStream(Box::pin(futures::stream::unfold(
            through,
            |mut t| async move {
                if t.done {
                    return None;
                }
                loop {
                    match t.chunks.next().await {
                        // An empty chunk (an HTTP/2 body can end with an empty DATA frame) is
                        // neither held nor sent: holding it would let the last real chunk out
                        // before the digest is checked.
                        Some(Ok(chunk)) if chunk.is_empty() => {}
                        Some(Ok(chunk)) => {
                            t.fill.take(&chunk).await;
                            if let Some(previous) = t.held.replace(chunk) {
                                return Some((Ok(previous), t));
                            }
                        }
                        Some(Err(e)) => {
                            t.done = true;
                            return Some((Err(e), t));
                        }
                        None => {
                            t.done = true;
                            if let Err(e) = t.fill.finish() {
                                return Some((Err(e), t));
                            }
                            let last = t.held.take();
                            return last.map(|last| (Ok(last), t));
                        }
                    }
                }
            },
        )))
    }
}

/// Deletes a cached copy that failed its pin, in a task of its own.
fn drop_bad_copy(
    storage: Storage,
    index: std::sync::Arc<crate::repo_index::RepoIndex>,
    key: String,
    writes: &crate::cache_writes::CacheWrites,
) {
    writes.spawn("hf", async move {
        match storage.delete(&key).await {
            Ok(()) => {
                index.invalidate("hf");
                tracing::warn!(registry = "hf", key = %key, "cached copy failed its pin; dropped")
            }
            Err(e) => {
                tracing::warn!(registry = "hf", key = %key, error = %e, "cached copy failed its pin; drop failed")
            }
        }
    });
}

/// Commits a verified fill under its key, pinned to its sha256, in a task of its own: the
/// client already has its bytes, and a client gone at the last moment must not cancel the
/// commit halfway. A failure leaves the file uncached (the guard removes the temp file).
fn commit_fill(store: FillStore, sha256: String) {
    let writes = store.writes.clone();
    writes.spawn("hf", async move {
        let FillStore {
            storage,
            index,
            key,
            file,
            path,
            mut guard,
            writes: _,
        } = store;
        match sync_and_commit(&storage, &key, file, &path, &sha256).await {
            Ok(()) => {
                guard.disarm();
                index.invalidate("hf");
            }
            Err(e) => {
                tracing::warn!(registry = "hf", key = %key, error = %e, "cache fill not committed")
            }
        }
    });
}

/// Why a verified fill was not committed.
#[derive(Debug)]
enum CommitFailed {
    /// The temp file's bytes could not be put on disk.
    Sync(std::io::Error),
    Store(crate::storage::StorageError),
}

impl std::fmt::Display for CommitFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sync(e) => write!(f, "temp file not synced: {e}"),
            Self::Store(e) => write!(f, "storage refused it: {e}"),
        }
    }
}

/// Puts the temp file's bytes on disk, then commits it under `key` pinned to `sha256`.
/// put_from_path renames the file into place, so a sync that fails is an error and nothing
/// is committed whose bytes may not be on disk (#846); each step's error ends the commit.
async fn sync_and_commit(
    storage: &Storage,
    key: &str,
    mut file: tokio::fs::File,
    path: &std::path::Path,
    sha256: &str,
) -> Result<(), CommitFailed> {
    use tokio::io::AsyncWriteExt;
    file.flush().await.map_err(CommitFailed::Sync)?;
    file.sync_all().await.map_err(CommitFailed::Sync)?;
    drop(file);
    storage
        .put_from_path(key, path, Some(sha256), &Annotations::default())
        .await
        .map_err(CommitFailed::Store)
}

/// A file served from the cache, with the commit and digest the hops named. A range is read
/// straight from storage — open world, as every ranged serve: a part cannot be rehashed — and a
/// full read goes through `verify_while_streaming`, which checks the pin before the last frame.
/// `None` when the stored copy cannot be read or carries no pin: the caller fetches the file
/// again.
async fn cached_response(
    state: &AppState,
    headers: &HeaderMap,
    meta: &FileMeta,
    key: &str,
    size: u64,
) -> Option<Response> {
    let mut extra: Vec<(HeaderName, String)> = inert_file_headers()
        .into_iter()
        .map(|(name, value)| (name, value.to_string()))
        .collect();
    let text = |v: &HeaderValue| v.to_str().ok().map(str::to_string);
    if let Some(commit) = meta.commit.as_ref().and_then(text) {
        extra.push((REPO_COMMIT_HEADER, commit));
    }
    if let Some(etag) = meta.etag.as_ref().and_then(text) {
        extra.push((header::ETAG, etag.clone()));
        extra.push((LINKED_ETAG_HEADER, etag));
    }
    let linked_size = meta
        .size
        .as_ref()
        .and_then(text)
        .unwrap_or_else(|| size.to_string());
    extra.push((LINKED_SIZE_HEADER, linked_size));
    if headers.contains_key(header::RANGE) {
        if let Some(response) = crate::registry::range::range_response(
            &state.storage,
            &[key],
            headers,
            size,
            FILE_CONTENT_TYPE,
            &extra,
        )
        .await
        {
            return Some(response);
        }
    }
    let (len, recorded, reader) = match state.storage.get_reader(key).await {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(registry = "hf", key = %key, error = %e, "cached file unreadable; fetching it again");
            return None;
        }
    };
    let Some(pin) = recorded.sha256 else {
        tracing::warn!(registry = "hf", key = %key, "cached file has no pin; fetching it again");
        return None;
    };
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, FILE_CONTENT_TYPE)
        .header(header::CONTENT_LENGTH, len)
        .header(header::ACCEPT_RANGES, "bytes");
    for (name, value) in &extra {
        response = response.header(name, value.as_str());
    }
    let verified = verify_while_streaming(reader, Some(pin), key.to_string());
    response
        .body(stream_body(checked::healing(
            verified,
            state.storage.clone(),
            std::sync::Arc::clone(&state.repo_index),
            key.to_string(),
            state.cache_writes.clone(),
        )))
        .ok()
}

/// Removes temp files of cache fills that will not finish (a crash, a kill), at start and
/// on the periodic sweep, as docker does for its proxy temp files.
pub fn cleanup_fill_temp_dir(data_dir: &str) {
    let dir = std::path::Path::new(data_dir).join(FILL_TEMP_DIR);
    let removed = super::remove_stale_temp_files(&dir, FILL_TEMP_MAX_AGE);
    if removed > 0 {
        tracing::info!(removed, dir = %dir.display(), "Cleaned up stale hf cache fill temp files");
    }
}

async fn datasets() -> Response {
    error_response(StatusCode::NOT_IMPLEMENTED, DATASETS_NOT_IMPLEMENTED)
}

/// The configured upstream without a trailing slash; `None` when the operator configured
/// none, and then NORA contacts no one.
fn upstream_base(state: &AppState) -> Option<&str> {
    state
        .config
        .hf
        .proxy
        .as_deref()
        .map(|u| u.trim_end_matches('/'))
        .filter(|u| !u.is_empty())
}

fn nora_hf_base(state: &AppState) -> String {
    format!("{}/hf", nora_base_url(state).trim_end_matches('/'))
}

/// The answer to a metadata request: the upstream's JSON without Xet, with only
/// `Content-Type`, `X-Repo-Commit` and a rewritten `Link` beside it. A body NORA cannot
/// parse as JSON is refused rather than handed on unfiltered.
fn metadata_response(upstream: &str, nora_hf: &str, headers: &HeaderMap, body: &[u8]) -> Response {
    let Ok(mut value) = serde_json::from_slice::<Value>(body) else {
        return error_response(StatusCode::BAD_GATEWAY, UNREADABLE);
    };
    strip_xet_metadata(&mut value);

    // Every `Link` line, not the first: one line could carry the pagination and another
    // the Xet relations.
    let mut lines = Vec::new();
    for v in headers.get_all(header::LINK) {
        match v.to_str() {
            Ok(line) => lines.push(line),
            Err(_) => return error_response(StatusCode::BAD_GATEWAY, LINK_UNREADABLE),
        }
    }
    let link = if lines.is_empty() {
        None
    } else {
        match rewrite_link(&lines.join(", "), upstream, nora_hf) {
            Ok(link) => link,
            Err(LinkRefusal::Foreign) => {
                return error_response(StatusCode::BAD_GATEWAY, LINK_LEAVES_NORA)
            }
            Err(LinkRefusal::Unreadable) => {
                return error_response(StatusCode::BAD_GATEWAY, LINK_UNREADABLE)
            }
        }
    };

    let mut response = Json(value).into_response();
    if let Some(commit) = headers.get(&REPO_COMMIT_HEADER) {
        response
            .headers_mut()
            .insert(REPO_COMMIT_HEADER, commit.clone());
    }
    if let Some(link) = link {
        match HeaderValue::from_str(&link) {
            Ok(v) => {
                response.headers_mut().insert(header::LINK, v);
            }
            Err(_) => return error_response(StatusCode::BAD_GATEWAY, LINK_UNREADABLE),
        }
    }
    response
}

/// A file request, every part exactly as the client encoded it.
#[derive(Debug, PartialEq)]
struct FileRequest<'a> {
    repo: &'a str,
    revision: &'a str,
    file: &'a str,
}

/// Reads `{repo}/resolve/{revision}/{file}` the way the Hub routes it: `org/name` when
/// `resolve` is the third segment (five or more), else a legacy one-segment id when it is the
/// second (four or more) — so a repo named `resolve` under an org stays canonical. Every
/// segment is a plain path segment; parts keep the client's encoding.
fn parse_file_request(rest: &str) -> Result<FileRequest<'_>, FileRefusal> {
    if rest.is_empty() || rest.len() > MAX_PATH {
        return Err(FileRefusal::NotAFile);
    }
    let segments: Vec<&str> = rest.split('/').collect();
    let mut decoded_segments = Vec::with_capacity(segments.len());
    for segment in &segments {
        let decoded = decode_segment(segment).ok_or(FileRefusal::NotAFile)?;
        if !plain_segment(&decoded) {
            return Err(FileRefusal::NotAFile);
        }
        decoded_segments.push(decoded);
    }
    // A control byte in any part is refused as a name, whatever its place in the route.
    if decoded_segments.iter().any(|d| !control_free(d)) {
        return Err(FileRefusal::BadName);
    }
    let start = |i: usize| -> usize { segments[..i].iter().map(|s| s.len() + 1).sum() };
    let (repo_end, revision) = if segments.len() >= 5 && segments[2] == "resolve" {
        (2, 3)
    } else if segments.len() >= 4 && segments[1] == "resolve" {
        (1, 2)
    } else {
        return Err(FileRefusal::NotAFile);
    };
    // The repo id segments hold the Hub's name bytes.
    if decoded_segments[..repo_end]
        .iter()
        .any(|d| !hf_name_segment(d))
    {
        return Err(FileRefusal::BadName);
    }
    Ok(FileRequest {
        repo: &rest[..start(repo_end) - 1],
        revision: segments[revision],
        file: &rest[start(revision + 1)..],
    })
}

/// Why a file request is not forwarded: a name with a byte the upstream URL drops or cuts at, or a
/// repo id outside the Hub's name bytes (`BadName`, a 400); anything else that is not a file path
/// (`NotAFile`, a 404, as before).
#[derive(Debug, PartialEq)]
enum FileRefusal {
    NotAFile,
    BadName,
}

/// Why a metadata path is not forwarded.
#[derive(Debug, PartialEq)]
enum Refusal {
    /// A Xet token route: answering it would hand the client the way around NORA.
    XetRoute,
    /// Not a plain path: an empty or dot segment, a byte outside RFC 3986, a broken
    /// percent-escape, or longer than any metadata path.
    BadPath,
}

/// The upstream URL for `GET /hf/api/models/{rest}?{query}`. The path goes exactly as the
/// client encoded it, so a revision like `refs/pr/1`, sent as `refs%2Fpr%2F1`, stays one
/// segment — decoded and joined, it would name a path the Hub does not serve.
fn models_api_upstream(base: &str, rest: &str, query: Option<&str>) -> Result<String, Refusal> {
    if rest.is_empty() || rest.len() > MAX_PATH {
        return Err(Refusal::BadPath);
    }
    for (i, segment) in rest.split('/').enumerate() {
        let decoded = decode_segment(segment).ok_or(Refusal::BadPath)?;
        if !plain_segment(&decoded) {
            return Err(Refusal::BadPath);
        }
        // The repo id is the first one or two segments, and holds the Hub's name bytes; no part may
        // hold a control byte.
        if !control_free(&decoded) || (i < 2 && !hf_name_segment(&decoded)) {
            return Err(Refusal::BadPath);
        }
        if i > 0
            && XET_TOKEN_ROUTES
                .iter()
                .any(|route| decoded.eq_ignore_ascii_case(route))
        {
            return Err(Refusal::XetRoute);
        }
    }
    let mut url = format!("{}/api/models/{rest}", base.trim_end_matches('/'));
    if let Some(query) = query {
        if query.len() > MAX_QUERY
            || !query.bytes().all(|b| is_pchar(b) || b == b'/' || b == b'?')
            || !escapes_are_whole(query)
        {
            return Err(Refusal::BadPath);
        }
        if !query.is_empty() {
            url.push('?');
            url.push_str(query);
        }
    }
    Ok(url)
}

/// RFC 3986 `pchar` bytes, with `%` standing for the start of an escape.
fn is_pchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%".contains(&b)
}

/// Whether every `%` in `s` starts a two-hex-digit escape.
fn escapes_are_whole(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.iter().enumerate().all(|(i, &b)| {
        b != b'%'
            || bytes
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    })
}

/// A decoded segment the upstream may be handed: not empty, and no `.` or `..` component
/// once its encoded separators are read as separators. A revision travels as one segment
/// (`refs%2Fpr%2F1`), but `main%2F..%2F..%2Fother-org%2Fother` decodes to a walk out of the
/// repository, which a git ref name cannot be either; `\` counts as a separator too.
fn plain_segment(decoded: &str) -> bool {
    !decoded.is_empty()
        && decoded
            .split(['/', '\\'])
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// A repo id segment as the Hub names it: ASCII letters, digits, `-`, `_`, `.` (the ASCII part of
/// `huggingface_hub`'s `[\w\-.]`, `utils/_validators.py`). Any other byte is dropped or cut by the
/// upstream URL, which would then name another repo than the one curation checked.
fn hf_name_segment(decoded: &str) -> bool {
    !decoded.is_empty()
        && decoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Whether a decoded part of a file or metadata request holds no control byte. The URL parser
/// drops them (`\t\n\r` and the rest), and no client has a reason to send one. `?` and `#` are not
/// refused here: the upstream URL keeps the client's escape for every part past the repo id
/// (`files`
/// and `models_api_upstream` forward the path as encoded), so the Hub resolves them, and the URL
/// parser never cuts at an escaped `?` or `#`.
fn control_free(decoded: &str) -> bool {
    decoded.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

/// A path segment decoded, or `None` when it holds a byte outside RFC 3986, a broken
/// percent-escape, or bytes that are not UTF-8.
fn decode_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !is_pchar(bytes[i]) {
            return None;
        }
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .ok()
        .map(|s| s.into_owned())
}

/// Removes [`XET_BODY_KEY`] from every object at any depth. Shape-independent on purpose:
/// the key is dropped wherever the Hub puts it, today or after a change of shape.
fn strip_xet_metadata(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove(XET_BODY_KEY);
            for v in map.values_mut() {
                strip_xet_metadata(v);
            }
        }
        Value::Array(items) => {
            for v in items {
                strip_xet_metadata(v);
            }
        }
        _ => {}
    }
}

/// Why a `Link` header is not handed on.
#[derive(Debug, PartialEq)]
enum LinkRefusal {
    /// A page outside the upstream: handed on, it sends the client around NORA; dropped, it
    /// leaves the client with part of a listing.
    Foreign,
    /// An entry NORA cannot read, or one that mixes a page with another relation — it can be
    /// neither handed on nor dropped whole.
    Unreadable,
}

/// Rewrites a `Link` header value for the client, by a white list of relations. An entry
/// whose relations are all [`PAGINATION_RELS`] moves under NORA's mount when its target is on
/// the upstream (absolute, or relative to its root); the Hub pages a tree listing with an
/// absolute `rel="next"` that the client requests as it is, so a page anywhere else is
/// refused rather than handed on or dropped. An entry with no pagination relation — Xet's
/// `xet-auth` and `xet-reconstruction-info`, or anything else — is dropped: a client of the
/// proxy needs none of them. Relations are read the way the most liberal reader does: every
/// `rel` parameter (RFC 8288 takes the first, requests and httpx keep the last), every
/// space-separated type, whitespace and quotes around the value removed. `None` when no
/// entry remains.
fn rewrite_link(value: &str, upstream: &str, nora_hf: &str) -> Result<Option<String>, LinkRefusal> {
    let upstream = upstream.trim_end_matches('/');
    let mut kept = Vec::new();
    for entry in split_link_entries(value) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (target, params) = entry
            .strip_prefix('<')
            .and_then(|e| e.split_once('>'))
            .ok_or(LinkRefusal::Unreadable)?;
        let rels: Vec<String> = link_rels(params).map(str::to_ascii_lowercase).collect();
        let pages = rels
            .iter()
            .filter(|rel| PAGINATION_RELS.contains(&rel.as_str()))
            .count();
        if pages == 0 {
            continue;
        }
        if pages != rels.len() {
            return Err(LinkRefusal::Unreadable);
        }
        let path = match target.strip_prefix(upstream) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') => rest,
            Some(_) => return Err(LinkRefusal::Foreign),
            None if target.starts_with('/') && !target.starts_with("//") => target,
            None => return Err(LinkRefusal::Foreign),
        };
        kept.push(format!("<{nora_hf}{path}>{params}"));
    }
    Ok((!kept.is_empty()).then(|| kept.join(", ")))
}

/// The entries of a `Link` value: split on commas outside `<…>` and outside quotes.
fn split_link_entries(value: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let (mut start, mut in_target, mut in_quotes) = (0, false, false);
    for (i, c) in value.char_indices() {
        match c {
            '<' if !in_quotes => in_target = true,
            '>' if !in_quotes => in_target = false,
            '"' if !in_target => in_quotes = !in_quotes,
            ',' if !in_target && !in_quotes => {
                entries.push(&value[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    entries.push(&value[start..]);
    entries
}

/// The relation types named by the `rel` parameters of one `Link` entry.
fn link_rels(params: &str) -> impl Iterator<Item = &str> {
    params
        .split(';')
        .filter_map(|p| p.split_once('='))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("rel"))
        .flat_map(|(_, v)| {
            v.trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .split_ascii_whitespace()
        })
}

fn error_response(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        [(ERROR_MESSAGE_HEADER, HeaderValue::from_static(message))],
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{
        body_bytes, create_test_context_with_config, send, send_with_headers, upstream_paths,
        TestContext,
    };
    use axum::http::Method;
    use serde_json::{json, Value};
    use wiremock::matchers::{any, method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn hf_enabled() -> TestContext {
        create_test_context_with_config(|cfg| cfg.hf.enabled = true)
    }

    fn hf_with_upstream(up: &MockServer) -> TestContext {
        let uri = up.uri();
        create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            // The mock CDN listens on another port of the same address.
            cfg.hf.cdn_hosts = vec!["127.0.0.1".to_string()];
        })
    }

    fn header(resp: &Response, name: &str) -> String {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    }

    /// The reason a 501 gives in `X-Error-Message`, and in the JSON body for a GET (HEAD has
    /// no body; the header alone is checked twice then).
    async fn reason_of(resp: Response, m: &str) -> (String, String) {
        let h = header(&resp, "x-error-message");
        if m == "HEAD" {
            return (h.clone(), h);
        }
        let body: Value = serde_json::from_slice(&body_bytes(resp).await).unwrap_or_default();
        (h, body["error"].as_str().unwrap_or_default().to_string())
    }

    /// The reason a client reads, as text: compared with the constant, an aliased or
    /// swapped constant would pass.
    const DATASETS_REASON: &str =
        "Hugging Face datasets are not implemented in this NORA build: only models are in scope.";

    async fn json_of(resp: Response) -> Value {
        serde_json::from_slice(&body_bytes(resp).await).expect("JSON body")
    }

    /// The metadata requests a model download makes, in the shapes the real client sends.
    const METADATA_REQUESTS: &[&str] = &[
        "/hf/api/models/org/model",
        "/hf/api/models/org/model/revision/main",
        "/hf/api/models/org/model/tree/0123456789abcdef0123456789abcdef01234567?recursive=true&expand=false",
        "/hf/api/models/org/model/tree/main/sub/dir",
        "/hf/api/models/org/model/revision/refs%2Fconvert%2Fparquet",
    ];

    /// The file requests, still unimplemented in this slice.
    const RESOLVE_REQUESTS: &[(&str, &str)] = &[
        ("HEAD", "/hf/org/model/resolve/main/config.json"),
        ("GET", "/hf/org/model/resolve/main/config.json"),
        (
            "GET",
            "/hf/org/model/resolve/main/sub/dir/model.safetensors",
        ),
        ("HEAD", "/hf/org/model/resolve/refs%2Fpr%2F1/config.json"),
    ];

    fn verb(m: &str) -> Method {
        Method::from_bytes(m.as_bytes()).unwrap()
    }

    /// A listing in the live Hub's shape: a regular file, and an LFS file of a Xet-backed
    /// repo carrying both `lfs` and `xetHash`; only the Xet hash is removed on the way through.
    fn live_tree() -> Value {
        json!([
            {"type": "file", "oid": "cce185ba30383db0a5a2a2483cd3dedfb1abe46d", "size": 44, "path": "config.json"},
            {"type": "file", "oid": "44b36d6e32d13c8fb28b0feab0ac8bfefa7efeda", "size": 4112, "path": "model.safetensors",
             "lfs": {"oid": "248dfc3911869ec493c76e65bf2fcf7f615828b0254c12b473182f0f81d3a707", "size": 4112, "pointerSize": 134},
             "xetHash": "63bed80836ee0758c8fd4f8975d59bb0b864263ee2753547c358e8a37cde8758"}
        ])
    }

    /// A moved `main` is never served from a cache: the same metadata request asked twice
    /// reaches the upstream twice.
    #[tokio::test]
    async fn metadata_is_fetched_on_every_request() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"sha": "a"})))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for _ in 0..2 {
            let resp = send(
                &ctx.app,
                Method::GET,
                "/hf/api/models/org/model/revision/main",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(upstream_paths(&up).await.len(), 2);
    }

    #[tokio::test]
    async fn datasets_answer_501_with_their_own_reason() {
        let ctx = hf_enabled();
        for (m, uri) in [
            ("GET", "/hf/api/datasets/org/data/revision/main"),
            ("HEAD", "/hf/datasets/org/data/resolve/main/train.parquet"),
            ("GET", "/hf/datasets/org/data/resolve/main/train.parquet"),
        ] {
            let resp = send(&ctx.app, verb(m), uri, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED, "{m} {uri}");
            assert_eq!(
                reason_of(resp, m).await,
                (DATASETS_REASON.to_string(), DATASETS_REASON.to_string()),
                "{m} {uri}"
            );
        }
    }

    #[tokio::test]
    async fn disabled_by_default_and_then_not_mounted() {
        let ctx = create_test_context_with_config(|_| {});
        assert!(!ctx.state.config.hf.enabled, "hf must be opt-in");
        let all = METADATA_REQUESTS
            .iter()
            .map(|u| ("GET", *u))
            .chain(RESOLVE_REQUESTS.iter().copied());
        for (m, uri) in all {
            let resp = send(&ctx.app, verb(m), uri, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{m} {uri}");
        }
    }

    #[tokio::test]
    async fn health_lists_hf_only_when_enabled() {
        let registries = |ctx: TestContext| async move {
            let resp = send(&ctx.app, Method::GET, "/health", "").await;
            json_of(resp).await["registries"]
                .as_object()
                .cloned()
                .unwrap_or_default()
        };
        assert!(registries(hf_enabled()).await.contains_key("hf"));
        assert!(!registries(create_test_context_with_config(|_| {}))
            .await
            .contains_key("hf"));
    }

    // ── metadata ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn every_metadata_request_reaches_the_upstream_as_the_client_encoded_it() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for uri in METADATA_REQUESTS {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        }
        let sent: Vec<String> = up
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| match r.url.query() {
                Some(q) => format!("{}?{q}", r.url.path()),
                None => r.url.path().to_string(),
            })
            .collect();
        let expected: Vec<String> = METADATA_REQUESTS
            .iter()
            .map(|u| u.strip_prefix("/hf").unwrap().to_string())
            .collect();
        // `refs%2Fconvert%2Fparquet` stays one segment: decoded, it names a path the Hub
        // does not serve.
        assert_eq!(sent, expected);
    }

    #[tokio::test]
    async fn the_tree_listing_reaches_the_client_without_xet() {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/model/tree/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(live_tree()))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/tree/main",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            json_of(resp).await,
            json!([
                {"type": "file", "oid": "cce185ba30383db0a5a2a2483cd3dedfb1abe46d", "size": 44, "path": "config.json"},
                {"type": "file", "oid": "44b36d6e32d13c8fb28b0feab0ac8bfefa7efeda", "size": 4112, "path": "model.safetensors",
                 "lfs": {"oid": "248dfc3911869ec493c76e65bf2fcf7f615828b0254c12b473182f0f81d3a707", "size": 4112, "pointerSize": 134}}
            ])
        );
    }

    #[tokio::test]
    async fn model_info_loses_xet_and_keeps_the_rest() {
        let up = MockServer::start().await;
        let info = json!({
            "id": "org/model", "sha": "0123456789abcdef0123456789abcdef01234567", "private": false,
            "siblings": [
                {"rfilename": "config.json", "blobId": "cce1", "size": 44},
                {"rfilename": "model.safetensors", "blobId": "44b3", "size": 4112,
                 "lfs": {"sha256": "248d", "size": 4112, "pointerSize": 134}, "xetHash": "63be"}
            ],
            "cardData": {"nested": [{"xetHash": "63be", "license": "mit"}]}
        });
        Mock::given(path("/api/models/org/model/revision/main"))
            .respond_with(ResponseTemplate::new(200).set_body_json(info))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/revision/main?blobs=true",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            json_of(resp).await,
            json!({
                "id": "org/model", "sha": "0123456789abcdef0123456789abcdef01234567", "private": false,
                "siblings": [
                    {"rfilename": "config.json", "blobId": "cce1", "size": 44},
                    {"rfilename": "model.safetensors", "blobId": "44b3", "size": 4112,
                     "lfs": {"sha256": "248d", "size": 4112, "pointerSize": 134}}
                ],
                "cardData": {"nested": [{"license": "mit"}]}
            })
        );
    }

    #[tokio::test]
    async fn the_next_page_points_back_at_nora_and_xet_relations_are_gone() {
        let up = MockServer::start().await;
        let link = format!(
            "<{u}/api/models/org/model/tree/main?recursive=true&cursor=1>; rel=\"next\", \
             <{u}/api/models/org/model/xet-read-token/main>; rel=\"xet-auth\"",
            u = up.uri()
        );
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!([]))
                    .insert_header("link", link.as_str()),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let nora = crate::registry::nora_base_url(&ctx.state);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/tree/main?recursive=true",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            header(&resp, "link"),
            format!(
                "<{nora}/hf/api/models/org/model/tree/main?recursive=true&cursor=1>; rel=\"next\""
            )
        );
    }

    #[tokio::test]
    async fn every_link_line_is_read_not_only_the_first() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!([]))
                    .append_header(
                        "link",
                        format!(
                            "<{}/api/models/org/model/xet-read-token/main>; rel=xet-auth",
                            up.uri()
                        )
                        .as_str(),
                    )
                    .append_header(
                        "link",
                        format!(
                            "<{}/api/models/org/model/tree/main?cursor=1>; rel=\"next\"",
                            up.uri()
                        )
                        .as_str(),
                    ),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let nora = crate::registry::nora_base_url(&ctx.state);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/tree/main",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let lines: Vec<String> = resp
            .headers()
            .get_all("link")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(
            lines,
            vec![format!(
                "<{nora}/hf/api/models/org/model/tree/main?cursor=1>; rel=\"next\""
            )]
        );
    }

    #[tokio::test]
    async fn a_next_page_on_another_host_is_a_gateway_error_not_a_short_listing() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!([]))
                    .insert_header("link", "<http://elsewhere.example/api/models/org/model/tree/main?cursor=1>; rel=\"next\""),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/tree/main",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn only_listed_headers_reach_the_client() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "org/model"}))
                    .insert_header("x-repo-commit", "0123456789abcdef0123456789abcdef01234567")
                    .insert_header(
                        "x-xet-hash",
                        "63bed80836ee0758c8fd4f8975d59bb0b864263ee2753547c358e8a37cde8758",
                    )
                    .insert_header(
                        "x-xet-refresh-route",
                        "/api/models/org/model/xet-read-token/main",
                    )
                    .insert_header(
                        "link",
                        "</api/models/org/model/xet-read-token/main>; rel=\"xet-auth\"",
                    )
                    .insert_header("etag", "\"abc\"")
                    .insert_header("set-cookie", "token=upstream")
                    .insert_header("x-repo-commit-signature", "upstream")
                    .insert_header("x-repo-type", "model")
                    .insert_header("x-request-id", "upstream"),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(&ctx.app, Method::GET, "/hf/api/models/org/model", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            header(&resp, "x-repo-commit"),
            "0123456789abcdef0123456789abcdef01234567"
        );
        // A white list, by exact name: whatever else the upstream sent stays with NORA.
        // `x-request-id` and `content-security-policy` are NORA's own (its request-id
        // middleware, the sandbox every registry answer carries), never the upstream's.
        for name in resp.headers().keys() {
            assert!(
                [
                    "content-type",
                    "content-length",
                    "x-repo-commit",
                    "link",
                    "x-request-id",
                    "content-security-policy"
                ]
                .contains(&name.as_str()),
                "{name} reached the client"
            );
        }
        assert_ne!(header(&resp, "x-request-id"), "upstream");
        assert_eq!(header(&resp, "content-security-policy"), "sandbox");
        assert!(
            !resp.headers().contains_key("link"),
            "a Xet-only Link reached the client"
        );
        assert!(header(&resp, "content-type").starts_with("application/json"));
    }

    #[tokio::test]
    async fn a_xet_token_request_never_reaches_the_upstream() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"accessToken": "t"})))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for uri in [
            "/hf/api/models/org/model/xet-read-token/main",
            "/hf/api/models/org/model/xet%2Dread-token/main",
            "/hf/api/models/org/model/XET-READ-TOKEN/main",
            "/hf/api/models/org/model/xet-write-token/main",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
            assert!(header(&resp, "x-error-message").contains("Xet"), "{uri}");
        }
        assert!(upstream_paths(&up).await.is_empty());
    }

    #[tokio::test]
    async fn a_path_that_is_not_plain_metadata_never_reaches_the_upstream() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for uri in [
            "/hf/api/models/org/%2e%2e/secret",
            // First position: the HTTP client folds `%2e%2e`, so this would reach
            // /api/datasets/... through the models route.
            "/hf/api/models/%2e%2e/datasets/org/data/revision/main",
            "/hf/api/models/./org/model",
            "/hf/api/models/org/model/..",
            "/hf/api/models/org//model",
            "/hf/api/models/org/model/",
            "/hf/api/models/org/model%",
            "/hf/api/models/org/model%zz",
            "/hf/api/models/org/model%4z",
            "/hf/api/models/org/model%z4",
            "/hf/api/models/org/model?recursive=%zz",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
        assert!(upstream_paths(&up).await.is_empty());
    }

    #[tokio::test]
    async fn the_clients_credentials_stay_with_nora() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/revision/main",
            vec![
                ("authorization", "Bearer hf_clienttoken"),
                ("cookie", "token=client"),
            ],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let received = up.received_requests().await.unwrap();
        assert_eq!(received.len(), 1);
        let h = &received[0].headers;
        assert!(
            h.get("authorization").is_none() && h.get("cookie").is_none(),
            "{h:?}"
        );
    }

    #[tokio::test]
    async fn with_no_upstream_configured_nothing_is_contacted() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = None;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/revision/main",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(header(&resp, "x-error-message").contains("No Hugging Face upstream"));
    }

    #[tokio::test]
    async fn a_legacy_repo_id_is_followed_inside() {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/gpt2/revision/main"))
            .respond_with(ResponseTemplate::new(307).insert_header(
                "location",
                "/api/models/openai-community/gpt2/revision/main",
            ))
            .mount(&up)
            .await;
        Mock::given(path("/api/models/openai-community/gpt2/revision/main"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"id": "openai-community/gpt2"})),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/gpt2/revision/main",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(header(&resp, "location").is_empty());
        assert_eq!(json_of(resp).await["id"], "openai-community/gpt2");
    }

    #[tokio::test]
    async fn upstream_failures_are_answered_with_their_kind() {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/missing"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"error": "Repository not found"})),
            )
            .mount(&up)
            .await;
        Mock::given(path("/api/models/org/broken"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&up)
            .await;
        Mock::given(path("/api/models/org/html"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("<html>login</html>")
                    .insert_header("content-type", "text/html"),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        // Each kind says its own reason, compared with the text a client reads.
        for (uri, status, reason) in [
            (
                "/hf/api/models/org/missing",
                StatusCode::NOT_FOUND,
                "Not found on the Hugging Face upstream, or not a public repository.",
            ),
            (
                "/hf/api/models/org/broken",
                StatusCode::BAD_GATEWAY,
                "The Hugging Face upstream did not answer.",
            ),
            // A metadata answer NORA cannot read is not handed on unfiltered.
            (
                "/hf/api/models/org/html",
                StatusCode::BAD_GATEWAY,
                "The Hugging Face upstream answered with metadata NORA cannot read.",
            ),
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), status, "{uri}");
            assert_eq!(
                reason_of(resp, "GET").await,
                (reason.into(), reason.into()),
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn metadata_is_read_only() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for m in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            let resp = send(
                &ctx.app,
                m.clone(),
                "/hf/api/models/org/model/paths-info/main",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{m}");
        }
        assert!(upstream_paths(&up).await.is_empty());
    }

    /// A Link line NORA cannot read is refused, not skipped: skipped, its `next` would go
    /// missing and the client would keep page one only.
    #[tokio::test]
    async fn an_unreadable_link_line_is_a_gateway_error() {
        let up = MockServer::start().await;
        let mut line = format!(
            "<{}/api/models/org/model/tree/main?cursor=1>; rel=\"next\"; title=\"",
            up.uri()
        )
        .into_bytes();
        line.extend_from_slice(b"\xe9\"");
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!([]))
                    .insert_header("link", HeaderValue::from_bytes(&line).unwrap()),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/api/models/org/model/tree/main",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let reason = "The Hugging Face upstream sent a Link header NORA cannot hand on.";
        assert_eq!(reason_of(resp, "GET").await, (reason.into(), reason.into()));
    }

    /// Metadata leaves nothing behind in storage — no cache anywhere on its path, called
    /// directly or from a helper — so a moved `main` cannot be served from one.
    #[tokio::test]
    async fn metadata_leaves_nothing_in_storage() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(live_tree()))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let before = ctx.state.storage.list("").await.unwrap();
        for uri in METADATA_REQUESTS {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        }
        assert_eq!(ctx.state.storage.list("").await.unwrap(), before);
    }

    // ── files (resolve) ────────────────────────────────────────────────────────

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    /// The sha256 of [`weights`]: the digest the fixture Hub names the LFS file by.
    const SHA256: &str = "140ce67f4f40ccd0e877eab619ca490a5dd700411b23b4bb19ea5952c7b6d603";
    /// The git blob sha1 of [`CONFIG`]: the etag of the regular file, as on the live Hub.
    const CONFIG_BLOB: &str = "302193440cfbfa05b83201c696ca7f96b95dbf75";
    const CONFIG: &[u8] = b"{\"model_type\": \"fixture\"}\n";

    /// An upstream in the live Hub's shape: a regular file answers a relative 307 to the
    /// resolve cache; an LFS file answers a 302 to `cdn` — another host — with the commit,
    /// etag and size on that hop only and Xet advertised beside them.
    async fn live_hub(cdn: &MockServer) -> MockServer {
        let up = MockServer::start().await;
        // The canonical id answers its own `api/models` with 200, as on the live Hub.
        Mock::given(path("/api/models/org/model"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        Mock::given(path("/org/model/resolve/main/config.json"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header(
                        "location",
                        format!("/api/resolve-cache/models/org/model/{COMMIT}/config.json?x=1")
                            .as_str(),
                    )
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{CONFIG_BLOB}\"").as_str()),
            )
            .mount(&up)
            .await;
        Mock::given(path(
            format!("/api/resolve-cache/models/org/model/{COMMIT}/config.json").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(CONFIG.to_vec())
                .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str())
                .insert_header("x-repo-commit", COMMIT)
                .insert_header("set-cookie", "hub=1"),
        )
        .mount(&up)
        .await;
        Mock::given(path("/org/model/resolve/main/model.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/xet-bridge/model.safetensors?sig=1", cdn.uri()).as_str())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str())
                    .insert_header("x-linked-size", "4112")
                    .insert_header("x-xet-hash", "63bed80836ee0758c8fd4f8975d59bb0b864263ee2753547c358e8a37cde8758")
                    .insert_header("link", "<https://huggingface.co/api/models/org/model/xet-read-token/main>; rel=\"xet-auth\""),
            )
            .mount(&up)
            .await;
        up
    }

    /// A hop the guard refuses is no failure of the Hub. With the breaker on at one
    /// failure, an LFS file whose CDN hop goes to a listed CDN name that resolves inside answers
    /// 502 without a connection, and the Hub's next file still comes through: no open breaker.
    #[tokio::test]
    async fn a_refused_hop_does_not_open_the_hub_breaker() {
        let inside = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = inside.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in inside.incoming() {
                if stream.is_ok() {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });
        let cdn = MockServer::start().await;
        let up = live_hub(&cdn).await;
        Mock::given(path("/org/model/resolve/main/other.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("http://localhost:{port}/x").as_str())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str())
                    .insert_header("x-linked-size", "4112"),
            )
            .mount(&up)
            .await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            // A CDN name HF follows to, whose DNS answers an inside address: the Hub's own
            // checks let the hop through, the guard does not.
            cfg.hf.cdn_hosts = vec!["localhost".to_string()];
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.failure_threshold = 1;
        });
        let refused = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/other.safetensors",
            "",
        )
        .await;
        assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "NORA connected inside"
        );
        let next = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(
            next.status(),
            StatusCode::OK,
            "the refusal opened the Hub's breaker"
        );
    }

    async fn cdn_with_weights() -> MockServer {
        let cdn = MockServer::start().await;
        Mock::given(path("/xet-bridge/model.safetensors"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(weights())
                    .insert_header("etag", "\"cdn-etag\"")
                    .insert_header("x-amz-request-id", "abc")
                    .insert_header("cache-control", "public, max-age=31536000, immutable")
                    .insert_header("x-request-id", "upstream")
                    .insert_header(
                        "content-disposition",
                        "inline; filename=\"model.safetensors\"",
                    ),
            )
            .mount(&cdn)
            .await;
        cdn
    }

    fn weights() -> Vec<u8> {
        let mut w = b"FIXTURE-WEIGHTS-".to_vec();
        w.resize(4112, 0);
        w
    }

    /// Only listed headers reach the client — a white list by exact name, so nothing the
    /// upstream sends beside them (Xet, `Link`, `Location`, cookies, storage or cache headers)
    /// gets through. `x-request-id` is NORA's own (its request-id middleware), and so are the
    /// two that make a file inert: allowed with NORA's value only, so the CDN's
    /// `content-disposition` cannot pass under their name.
    fn assert_no_leaked_headers(resp: &Response) {
        const LISTED: &[&str] = &[
            "x-repo-commit",
            "etag",
            "x-linked-etag",
            "x-linked-size",
            "content-length",
            "content-range",
            "accept-ranges",
            "content-type",
            "x-request-id",
        ];
        const OWN: &[(&str, &str)] = &[
            ("content-disposition", "attachment"),
            ("content-security-policy", "sandbox"),
        ];
        for (name, value) in resp.headers() {
            if let Some((_, own)) = OWN.iter().find(|(n, _)| *n == name.as_str()) {
                assert_eq!(value, own, "{name} is NORA's own");
                continue;
            }
            assert!(LISTED.contains(&name.as_str()), "{name} reached the client");
            assert_ne!(value, "upstream", "{name} carries the upstream's value");
        }
    }

    #[tokio::test]
    async fn a_regular_file_comes_through_the_relative_redirect() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{CONFIG_BLOB}\""));
        assert_no_leaked_headers(&resp);
        assert_eq!(&body_bytes(resp).await[..], CONFIG);
    }

    #[tokio::test]
    async fn an_lfs_file_comes_through_the_cdn_with_the_commit_of_the_redirect() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/model.safetensors",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        // The CDN's answer has no commit: it comes from the redirect hop.
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{SHA256}\""));
        assert_eq!(header(&resp, "x-linked-size"), "4112");
        assert_no_leaked_headers(&resp);
        assert_eq!(body_bytes(resp).await.to_vec(), weights());
    }

    #[tokio::test]
    async fn head_stops_at_the_cdn_like_the_client_does() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::HEAD,
            "/hf/org/model/resolve/main/model.safetensors",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{SHA256}\""));
        assert_eq!(header(&resp, "content-length"), "4112");
        assert_no_leaked_headers(&resp);
        // A signed CDN link is for GET; HEAD answers from the redirect hop.
        assert!(upstream_paths(&cdn).await.is_empty());
    }

    #[tokio::test]
    async fn head_on_a_regular_file_follows_the_same_host_redirect() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::HEAD,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{CONFIG_BLOB}\""));
        assert_eq!(header(&resp, "content-length"), "26");
        assert_no_leaked_headers(&resp);
    }

    #[tokio::test]
    async fn a_range_request_resumes_at_the_cdn() {
        let up = MockServer::start().await;
        let cdn = MockServer::start().await;
        Mock::given(path("/org/model/resolve/main/model.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/w", cdn.uri()).as_str())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str())
                    .insert_header("x-linked-size", "4112"),
            )
            .mount(&up)
            .await;
        Mock::given(path("/w"))
            .and(wiremock::matchers::header("range", "bytes=4100-"))
            .respond_with(
                ResponseTemplate::new(206)
                    .set_body_bytes(weights()[4100..].to_vec())
                    .insert_header("content-range", "bytes 4100-4111/4112"),
            )
            .mount(&cdn)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/model.safetensors",
            vec![("range", "bytes=4100-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&resp, "content-range"), "bytes 4100-4111/4112");
        assert_eq!(body_bytes(resp).await.to_vec(), weights()[4100..].to_vec());
    }

    /// Every hop asks for the bytes as stored: a compressed answer would be decompressed by
    /// the HTTP client while its Content-Length still counted the compressed size.
    #[tokio::test]
    async fn every_hop_asks_for_identity_encoding() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/model.safetensors",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        for server in [&up, &cdn] {
            for r in server.received_requests().await.unwrap() {
                let ae = r
                    .headers
                    .get("accept-encoding")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                assert_eq!(ae, "identity", "{}", r.url.path());
            }
        }
    }

    #[tokio::test]
    async fn files_go_upstream_as_the_client_encoded_them() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"x".to_vec())
                    .insert_header("x-repo-commit", COMMIT),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for uri in [
            "/hf/org/model/resolve/refs%2Fpr%2F1/config.json",
            "/hf/org/model/resolve/main/sub/dir/model.safetensors",
            "/hf/gpt2/resolve/main/config.json",
            "/hf/org/resolve/resolve/main/config.json",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        }
        assert_eq!(
            upstream_paths(&up).await,
            vec![
                "/org/model/resolve/refs%2Fpr%2F1/config.json",
                "/org/model/resolve/main/sub/dir/model.safetensors",
                "/gpt2/resolve/main/config.json",
                "/org/resolve/resolve/main/config.json",
            ]
        );
    }

    #[tokio::test]
    async fn a_path_that_is_not_a_file_request_never_reaches_the_upstream() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for uri in [
            "/hf/org/model/blob/main/config.json",
            "/hf/org/model/resolve/main",
            "/hf/org/model/resolve/main/../x",
            "/hf/org//model/resolve/main/x",
            "/hf/org/model/resolve/main/x%zz",
            "/hf/api/spaces/org/space",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert!(resp.status().is_client_error(), "{uri}: {}", resp.status());
        }
        assert!(upstream_paths(&up).await.is_empty());
    }

    #[tokio::test]
    async fn file_refusals_keep_their_code_and_failures_are_a_gateway_error() {
        let up = MockServer::start().await;
        Mock::given(path("/org/model/resolve/main/missing.bin"))
            .respond_with(
                ResponseTemplate::new(404)
                    .insert_header("x-error-code", "EntryNotFound")
                    .insert_header("x-error-message", "Entry not found"),
            )
            .mount(&up)
            .await;
        Mock::given(path("/org/gated/resolve/main/config.json"))
            .respond_with(ResponseTemplate::new(401).insert_header("x-error-code", "GatedRepo"))
            .mount(&up)
            .await;
        Mock::given(path("/org/model/resolve/main/broken.bin"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&up)
            .await;
        Mock::given(path("/org/model/resolve/main/loop.bin"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "/org/model/resolve/main/loop.bin"),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/missing.bin",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(header(&resp, "x-error-code"), "EntryNotFound");
        assert_eq!(header(&resp, "x-error-message"), "Entry not found");
        let resp = send(
            &ctx.app,
            Method::HEAD,
            "/hf/org/gated/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(header(&resp, "x-error-code"), "GatedRepo");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/broken.bin",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/loop.bin",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// A Hub refusal under its rate limit keeps what the client waits by — the status, the
    /// reason, and `Retry-After`, `RateLimit`, `RateLimit-Policy` (huggingface_hub waits by
    /// them; without them it gives up after a few short retries, while the Hub's window is
    /// minutes long) — on metadata and on files alike, and nothing else of its headers.
    #[tokio::test]
    async fn a_rate_limited_answer_keeps_what_the_client_waits_by() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("x-error-message", "Too many requests")
                    .insert_header("retry-after", "55")
                    .insert_header("ratelimit", "\"api\";r=0;t=55")
                    .insert_header("ratelimit-policy", "\"fixed window\";\"api\";q=500;w=300")
                    .insert_header("set-cookie", "hub=1"),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        for (m, uri) in [
            (Method::GET, "/hf/api/models/org/model"),
            (Method::GET, "/hf/api/models/org/model/tree/main"),
            (Method::HEAD, "/hf/org/model/resolve/main/config.json"),
            (Method::GET, "/hf/org/model/resolve/main/config.json"),
        ] {
            let resp = send(&ctx.app, m.clone(), uri, "").await;
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "{m} {uri}");
            assert_eq!(
                header(&resp, "x-error-message"),
                "Too many requests",
                "{m} {uri}"
            );
            assert_eq!(header(&resp, "retry-after"), "55", "{m} {uri}");
            assert_eq!(header(&resp, "ratelimit"), "\"api\";r=0;t=55", "{m} {uri}");
            assert_eq!(
                header(&resp, "ratelimit-policy"),
                "\"fixed window\";\"api\";q=500;w=300",
                "{m} {uri}"
            );
            assert!(!resp.headers().contains_key("set-cookie"), "{m} {uri}");
        }
    }

    /// A metadata refusal keeps its kind as a file refusal does: a repository the Hub does not
    /// show answers with the Hub's status and code, not a 404 of NORA's own.
    #[tokio::test]
    async fn a_metadata_refusal_keeps_its_status_and_code() {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/private"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("x-error-code", "RepoNotFound")
                    .insert_header("x-error-message", "Repository not found"),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(&ctx.app, Method::GET, "/hf/api/models/org/private", "").await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(header(&resp, "x-error-code"), "RepoNotFound");
        assert_eq!(header(&resp, "x-error-message"), "Repository not found");
    }

    /// Every walk upstream is timed under its outcome: an answer, a refusal, a timeout.
    #[tokio::test]
    async fn upstream_requests_are_timed_by_outcome() {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/model"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&up)
            .await;
        Mock::given(path("/api/models/org/missing"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&up)
            .await;
        Mock::given(path("/api/models/org/slow"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3)))
            .mount(&up)
            .await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            // The mock CDN listens on another port of the same address.
            cfg.hf.cdn_hosts = vec!["127.0.0.1".to_string()];
            cfg.hf.proxy_timeout = 1;
        });
        let timed = |class: &str| {
            crate::metrics::UPSTREAM_REQUEST_DURATION
                .with_label_values(&["hf", class])
                .get_sample_count()
        };
        let before: Vec<u64> = ["2xx", "4xx", "timeout"].iter().map(|c| timed(c)).collect();
        for (route, status) in [
            ("/hf/api/models/org/model", StatusCode::OK),
            ("/hf/api/models/org/missing", StatusCode::NOT_FOUND),
            ("/hf/api/models/org/slow", StatusCode::BAD_GATEWAY),
        ] {
            assert_eq!(
                send(&ctx.app, Method::GET, route, "").await.status(),
                status,
                "{route}"
            );
        }
        let after: Vec<u64> = ["2xx", "4xx", "timeout"].iter().map(|c| timed(c)).collect();
        for (i, class) in ["2xx", "4xx", "timeout"].iter().enumerate() {
            assert!(after[i] > before[i], "{class} not timed");
        }
    }

    /// A refusal that is the CDN's or WAF's policy block, not the Hub's answer, is counted as
    /// one, so an operator can tell a geo block from a missing file.
    #[tokio::test]
    async fn a_policy_block_is_counted() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(403).insert_header("x-amzn-waf-reason", "geo"))
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let blocked = || {
            crate::metrics::UPSTREAM_POLICY_BLOCKED_TOTAL
                .with_label_values(&["hf", "geo"])
                .get()
        };
        let before = blocked();
        for uri in [
            "/hf/api/models/org/model",
            "/hf/org/model/resolve/main/config.json",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
        }
        assert!(blocked() >= before + 2, "geo blocks not counted");
    }

    /// The canonical-id lookup is a walk upstream like any other: timed, its policy blocks
    /// counted, and of its refusal's headers only what the client waits by is handed on.
    #[tokio::test]
    async fn the_canonical_lookup_is_timed_and_hands_on_only_what_a_client_waits_by() {
        let unrelated = r#"{"version": 1, "rules": [{"registry": "hf", "name": "other/x", "version": "*", "reason": "r"}]}"#;
        let up = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/api/models/org/limited"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "55")
                    .insert_header("ratelimit", "\"api\";r=0;t=55")
                    .insert_header("set-cookie", "hub=1"),
            )
            .mount(&up)
            .await;
        Mock::given(method("HEAD"))
            .and(path("/api/models/org/geo"))
            .respond_with(ResponseTemplate::new(403).insert_header("x-amzn-waf-reason", "geo"))
            .mount(&up)
            .await;
        Mock::given(path_regex("/resolve/"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&up)
            .await;
        let (ctx, _dir) = curated(&up, unrelated, "block");
        let timed = || {
            crate::metrics::UPSTREAM_REQUEST_DURATION
                .with_label_values(&["hf", "4xx"])
                .get_sample_count()
        };
        let blocked = || {
            crate::metrics::UPSTREAM_POLICY_BLOCKED_TOTAL
                .with_label_values(&["hf", "geo"])
                .get()
        };
        let (timed_before, blocked_before) = (timed(), blocked());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/limited/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(header(&resp, "retry-after"), "55");
        assert_eq!(header(&resp, "ratelimit"), "\"api\";r=0;t=55");
        assert_eq!(header(&resp, "x-error-message"), RATE_LIMITED);
        assert!(
            !resp.headers().contains_key("set-cookie"),
            "a refusal header leaked"
        );
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/geo/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(
            timed() >= timed_before + 2,
            "the canonical lookup is not timed"
        );
        assert!(
            blocked() > blocked_before,
            "a geo block on the lookup is not counted"
        );
    }

    /// Each curation decision of a download is made once: on the repository, then on the
    /// commit the hop names; serving that answer does not decide its commit again.
    #[tokio::test]
    async fn a_download_decides_each_curation_question_once() {
        let unrelated = r#"{"version": 1, "rules": [{"registry": "hf", "name": "other/x", "version": "*", "reason": "r"}]}"#;
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let (ctx, _dir) = curated(&up, unrelated, "block");
        let allowed = || {
            ctx.state
                .curation()
                .curation_engine
                .metrics()
                .allowed
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        for (round, uri) in [
            "/hf/org/model/resolve/main/config.json",
            "/hf/org/model/resolve/main/config.json",
            WEIGHTS_PATH,
        ]
        .into_iter()
        .enumerate()
        {
            let before = allowed();
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            let _ = body_bytes(resp).await;
            assert_eq!(allowed() - before, 2, "round {round}: {uri}");
            let key = if uri == WEIGHTS_PATH {
                weights_key()
            } else {
                config_key()
            };
            wait_stored(&ctx, &key).await;
        }
    }

    /// A copy whose pin is not yet recorded (a fill between its rename and its pin) is fetched
    /// again; the commit the first walk let through is not decided a second time.
    #[tokio::test]
    async fn a_download_refetched_past_an_unpinned_copy_decides_its_commit_once() {
        let unrelated = r#"{"version": 1, "rules": [{"registry": "hf", "name": "other/x", "version": "*", "reason": "r"}]}"#;
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let (ctx, _dir) = curated(&up, unrelated, "block");
        let unpinned = std::path::Path::new(&ctx.state.config.storage.path).join(config_key());
        std::fs::create_dir_all(unpinned.parent().unwrap()).unwrap();
        std::fs::write(&unpinned, b"{}").unwrap();
        let allowed = || {
            ctx.state
                .curation()
                .curation_engine
                .metrics()
                .allowed
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = allowed();
        let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = body_bytes(resp).await;
        assert_eq!(
            allowed() - before,
            2,
            "the repository, then the commit, once each"
        );
        wait_stored(&ctx, &config_key()).await;
    }

    /// Our reason for a refusal that names none tells its kind by the status.
    #[test]
    fn a_refusal_without_a_reason_gets_ours_by_its_status() {
        for (status, reason) in [
            (StatusCode::UNAUTHORIZED, NOT_ON_UPSTREAM),
            (StatusCode::NOT_FOUND, NOT_ON_UPSTREAM),
            (StatusCode::TOO_MANY_REQUESTS, RATE_LIMITED),
            (StatusCode::FORBIDDEN, REFUSED_UPSTREAM),
            (StatusCode::GONE, REFUSED_UPSTREAM),
        ] {
            assert_eq!(refusal_reason(status), reason, "{status}");
        }
    }

    /// A commit no hop names is unrecognised — an allowlist of commits does not let it
    /// through — never "any version".
    #[test]
    fn a_commit_no_hop_names_is_unrecognised() {
        assert_eq!(commit_version(None), RequestVersion::Unrecognised);
        assert_eq!(
            commit_version(Some(COMMIT)),
            RequestVersion::Known(COMMIT.to_string())
        );
    }

    /// An upstream that names no commit on any hop — a mirror, say — gets nothing past an
    /// allowlist of commits.
    #[tokio::test]
    async fn an_allowlist_of_commits_refuses_a_file_no_hop_names_a_commit_for() {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/model"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        Mock::given(path("/org/model/resolve/main/config.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(CONFIG.to_vec())
                    .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str()),
            )
            .mount(&up)
            .await;
        let allowed = format!(
            r#"{{"version": 1, "entries": [{{"registry": "hf", "name": "org/model", "version": "{COMMIT}"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &allowed, "allow");
        for m in [Method::GET, Method::HEAD] {
            let resp = send(
                &ctx.app,
                m.clone(),
                "/hf/org/model/resolve/main/config.json",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{m}");
        }
    }

    /// Audit never refuses: when the canonical id cannot be learned, an audited download goes
    /// on under the requested id, and only enforcing curation answers 502.
    #[tokio::test]
    async fn without_the_canonical_id_only_enforcing_curation_refuses() {
        let cdn = cdn_with_weights().await;
        let hub = live_hub(&cdn).await;
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/model"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&up)
            .await;
        Mock::given(path_regex("/resolve/"))
            .respond_with(ResponseTemplate::new(307).insert_header(
                "location",
                format!("{}/org/model/resolve/main/config.json", hub.uri()).as_str(),
            ))
            .mount(&up)
            .await;
        let unrelated = r#"{"version": 1, "rules": [{"registry": "hf", "name": "other/x", "version": "*", "reason": "r"}]}"#;
        let (enforcing, _d1) = curated(&up, unrelated, "block");
        let resp = send(
            &enforcing.app,
            Method::GET,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let (ctx, _d2) = curated_in(&up, unrelated, "block", crate::config::CurationMode::Audit);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "audit refused a download");
    }

    /// A file redirect leaves the upstream only for its CDN: with the default `cdn_hosts`
    /// the mock CDN (another port of 127.0.0.1) is not one, so the download is a 502 and the
    /// mock never sees a request (a redirect to any http host used to be followed).
    /// A redirect NORA refuses is the upstream answering: it does not count toward opening
    /// the breaker, which would shut every hf request out after a few refusals.
    #[tokio::test]
    async fn refused_redirects_do_not_open_the_breaker() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let uri = up.uri();
        // The mock CDN is not listed: every LFS download is a refused redirect.
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.failure_threshold = 2;
            cfg.circuit_breaker.reset_timeout = 3600;
        });
        for _ in 0..4 {
            let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        }
        let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the breaker opened on refusals"
        );
        assert_eq!(body_bytes(resp).await.to_vec(), CONFIG);
    }

    /// The walk is judged against where it started: a CDN hop that sends the request back to
    /// the upstream's own origin is followed, though the upstream's host is not a CDN host.
    #[tokio::test]
    async fn a_walk_back_to_the_upstream_origin_through_the_cdn_is_followed() {
        let up = MockServer::start().await;
        let cdn = MockServer::start().await;
        // The upstream as `localhost`, the CDN as `127.0.0.1`: only the CDN is listed.
        let upstream = up.uri().replace("127.0.0.1", "localhost");
        Mock::given(path("/org/model/resolve/main/f.bin"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/x", cdn.uri()).as_str()),
            )
            .mount(&up)
            .await;
        Mock::given(path("/x"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{upstream}/final").as_str()),
            )
            .mount(&cdn)
            .await;
        Mock::given(path("/final"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ok".to_vec()))
            .mount(&up)
            .await;
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(upstream);
            cfg.hf.cdn_hosts = vec!["127.0.0.1".to_string()];
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/f.bin",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.to_vec(), b"ok".to_vec());
    }

    #[tokio::test]
    async fn a_redirect_off_the_upstream_and_its_cdn_is_not_followed() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
        });
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(
            upstream_paths(&cdn).await.is_empty(),
            "the unlisted host was asked"
        );
        // The same-origin walk of a regular file (the relative 307) is unchanged.
        let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.to_vec(), CONFIG);
    }

    /// Every form a `Location` can name another host in is judged as the address it joins to:
    /// absolute, without a scheme, with a backslash. Each is a 502 and the host is not asked.
    #[tokio::test]
    async fn every_form_of_a_redirect_to_an_unlisted_host_is_refused() {
        let up = MockServer::start().await;
        let other = MockServer::start().await;
        let port = other.address().port();
        let forms = [
            format!("http://localhost:{port}/x"),
            format!("//localhost:{port}/x"),
            format!("/\\localhost:{port}/x"),
            format!("\\\\localhost:{port}\\x"),
            format!("http:\\\\localhost:{port}/x"),
        ];
        // Each form names the other host once joined to the hop it came from, as NORA joins it.
        let hop =
            reqwest::Url::parse(&format!("{}/org/model/resolve/main/f.bin", up.uri())).unwrap();
        for location in &forms {
            let next = hop.join(location).unwrap();
            assert_eq!(
                (next.host_str(), next.port()),
                (Some("localhost"), Some(port)),
                "{location}"
            );
        }
        for (n, location) in forms.iter().enumerate() {
            Mock::given(path(format!("/org/model/resolve/main/f{n}.bin")))
                .respond_with(
                    ResponseTemplate::new(302).insert_header("location", location.as_str()),
                )
                .mount(&up)
                .await;
        }
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            cfg.hf.cdn_hosts = vec!["cdn.example".to_string()];
        });
        // A HEAD stops at a redirect to another origin without asking it, but it answers only
        // where a GET would go: the client's metadata request must not succeed for a file the
        // download is refused.
        for method in [Method::GET, Method::HEAD] {
            for (n, location) in forms.iter().enumerate() {
                let resp = send(
                    &ctx.app,
                    method.clone(),
                    &format!("/hf/org/model/resolve/main/f{n}.bin"),
                    "",
                )
                .await;
                assert_eq!(
                    resp.status(),
                    StatusCode::BAD_GATEWAY,
                    "{method} {location}"
                );
            }
        }
        assert!(
            upstream_paths(&other).await.is_empty(),
            "the unlisted host was asked"
        );
    }

    /// `host_listed` on a grid of hosts and lists, against the rule written another way: an
    /// address is listed when a listed address equals it; a name when it is an entry, or ends
    /// with a dot and the entry. The empty list lists nothing.
    #[test]
    fn host_listed_agrees_with_the_rule_on_every_host_and_list() {
        fn rule(host: &str, list: &[&str]) -> bool {
            let bare = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            match bare.parse::<std::net::IpAddr>() {
                Ok(ip) => list.iter().any(|e| e.parse::<std::net::IpAddr>() == Ok(ip)),
                Err(_) => list
                    .iter()
                    .filter(|e| e.parse::<std::net::IpAddr>().is_err())
                    .any(|e| bare == *e || bare.ends_with(&format!(".{e}"))),
            }
        }
        let lists: [&[&str]; 9] = [
            &[],
            &["hf.co"],
            &["hf.co", "huggingface.co"],
            &["co"],
            &["a.b.c"],
            &["127.0.0.1"],
            &["::1"],
            &["0:0:0:0:0:0:0:1"],
            &["0.0.1", "1"],
        ];
        let hosts = [
            "hf.co",
            "HF.CO",
            "us.aws.cdn.hf.co",
            "cdn.evilhf.co",
            "evilhf.co",
            "xhf.co",
            "hf.co.evil.example",
            "hf.com",
            "co",
            "huggingface.co",
            "cdn-lfs.huggingface.co",
            "a.b.c",
            "x.a.b.c",
            "b.c",
            "xa.b.c",
            "127.0.0.1",
            "127.0.0.2",
            "[::1]",
            "[0:0:0:0:0:0:0:1]",
            "[::2]",
            "169.254.169.254",
            "0.0.0.1",
            "10.0.0.1",
        ];
        let mut listed = 0;
        for list in lists {
            let entries: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            for host in hosts {
                let want = rule(host, list);
                listed += usize::from(want);
                assert_eq!(host_listed(host, &entries), want, "{host} in {list:?}");
            }
        }
        // The grid holds both answers, and names that only resemble a listed one are not listed.
        assert_eq!(listed, 24);
        assert!(!host_listed("cdn.evilhf.co", &["hf.co".to_string()]));
        assert!(!host_listed("169.254.169.254", &[]));
    }

    /// `hop_allowed` on every start, current hop and next address of a grid, against its rule:
    /// the upstream's own origin from any hop; else a listed host, over https, or over http only
    /// when neither the start nor the current hop is https.
    #[test]
    fn hop_allowed_follows_its_rule_on_every_walk() {
        let url = |u: &str| reqwest::Url::parse(u).unwrap();
        let list = vec!["hf.co".to_string(), "127.0.0.5".to_string()];
        let starts = [
            "https://huggingface.co/o/m/resolve/main/f",
            "http://127.0.0.1:7000/f",
        ];
        let currents = ["", "https://us.aws.cdn.hf.co/x", "http://lan.hf.co/x"];
        let nexts = [
            "https://huggingface.co/api/resolve-cache/x",
            "http://huggingface.co/x",
            "https://huggingface.co:8443/x",
            "http://127.0.0.1:7000/final",
            "http://127.0.0.1:7001/x",
            "https://us.aws.cdn.hf.co/x",
            "http://us.aws.cdn.hf.co/x",
            "https://cdn.evilhf.co/x",
            "http://evil.example/x",
            "https://127.0.0.5/x",
            "http://127.0.0.5:9000/x",
            "https://169.254.169.254/x",
        ];
        let mut allowed = 0;
        for start in starts.map(url) {
            for current in currents {
                let current = if current.is_empty() {
                    start.clone()
                } else {
                    url(current)
                };
                for next in nexts.map(url) {
                    let home = (next.scheme(), next.host_str(), next.port_or_known_default())
                        == (
                            start.scheme(),
                            start.host_str(),
                            start.port_or_known_default(),
                        );
                    let named = host_listed(next.host_str().unwrap(), &list);
                    let plain_walk = start.scheme() == "http" && current.scheme() == "http";
                    let want = home || (named && (next.scheme() == "https" || plain_walk));
                    allowed += usize::from(want);
                    assert_eq!(
                        hop_allowed(&start, &current, &next, &list),
                        want,
                        "{start} via {current} to {next}"
                    );
                }
            }
        }
        assert_eq!(allowed, 22);
    }

    /// `plain_segment` on every segment of up to four components, each joined by `/` or `\`,
    /// against its rule: not empty, and no component empty, `.` or `..`.
    #[test]
    fn plain_segment_agrees_with_the_rule_on_every_segment() {
        fn rule(segment: &str) -> bool {
            let mut ok = !segment.is_empty();
            let mut part = String::new();
            for c in segment.chars().chain(std::iter::once('/')) {
                if c == '/' || c == '\\' {
                    ok &= !(part.is_empty() || part == "." || part == "..");
                    part.clear();
                } else {
                    part.push(c);
                }
            }
            ok
        }
        let parts = ["a", "", ".", "..", "x.y", "...", "a..b"];
        // Every sequence of one to four parts, each gap a `/` or a `\`.
        let mut segments: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
        let mut last = segments.clone();
        for _ in 1..4 {
            last = last
                .iter()
                .flat_map(|base| {
                    parts
                        .iter()
                        .flat_map(move |p| [format!("{base}/{p}"), format!("{base}\\{p}")])
                })
                .collect();
            segments.extend(last.iter().cloned());
        }
        let mut plain = 0;
        for segment in &segments {
            let want = rule(segment);
            plain += usize::from(want);
            assert_eq!(plain_segment(segment), want, "{segment:?}");
        }
        assert_eq!(segments.len(), 7 + 98 + 1372 + 19208);
        assert!(plain > 0 && plain < segments.len());
    }

    #[test]
    fn a_hop_is_allowed_to_the_upstream_origin_and_its_cdn_hosts_only() {
        let url = |u: &str| reqwest::Url::parse(u).unwrap();
        let hub = url("https://huggingface.co/org/m/resolve/main/f");
        let cdn = vec!["hf.co".to_string(), "huggingface.co".to_string()];
        for (next, allowed) in [
            ("https://huggingface.co/api/resolve-cache/x", true),
            ("https://us.aws.cdn.hf.co/xet-bridge-us/x", true),
            ("https://cas-bridge.xethub.hf.co/x", true),
            ("https://hf.co/x", true),
            ("https://US.AWS.CDN.HF.CO/x", true),
            ("http://us.aws.cdn.hf.co/x", false),
            ("https://evilhf.co/x", false),
            ("https://hf.co.evil.example/x", false),
            ("https://evil.example/x", false),
            ("http://169.254.169.254/latest/meta-data/", false),
            ("https://169.254.169.254/", false),
            ("http://127.0.0.1:8080/secret", false),
            ("https://[::1]/x", false),
            ("http://huggingface.co/x", false),
        ] {
            assert_eq!(hop_allowed(&hub, &hub, &url(next), &cdn), allowed, "{next}");
        }
        // An http upstream (a test or a LAN mirror) may go to a listed http host; an IP
        // address counts only as written.
        let lan = url("http://127.0.0.1:7000/org/m/resolve/main/f");
        let listed = vec!["127.0.0.1".to_string()];
        assert!(hop_allowed(
            &lan,
            &lan,
            &url("http://127.0.0.1:7001/cdn/f"),
            &listed
        ));
        assert!(!hop_allowed(
            &lan,
            &lan,
            &url("http://127.0.0.2:7001/cdn/f"),
            &listed
        ));
        assert!(!hop_allowed(
            &lan,
            &lan,
            &url("http://127.0.0.1:7001/cdn/f"),
            &cdn
        ));
        assert!(hop_allowed(
            &lan,
            &lan,
            &url("http://127.0.0.1:7000/other"),
            &[]
        ));
        // An address is no name: a listed `0.0.1` holds no `127.0.0.1` under it.
        let suffix = vec!["0.0.1".to_string()];
        assert!(!hop_allowed(
            &lan,
            &lan,
            &url("http://127.0.0.1:7001/cdn/f"),
            &suffix
        ));
        // An address is one address however it is written, and an IPv6 host is read without
        // its brackets.
        let v6 =
            |listed: &str, next: &str| hop_allowed(&hub, &hub, &url(next), &[listed.to_string()]);
        assert!(v6("::1", "https://[::1]/x"));
        assert!(v6("0:0:0:0:0:0:0:1", "https://[::1]/x"));
        assert!(v6("::1", "https://[0:0:0:0:0:0:0:1]/x"));
        assert!(!v6("::1", "https://[::2]/x"));
        // http to a CDN host only along an http walk: never down from an https hop, not even
        // from an http upstream through an https CDN.
        let https_hop = url("https://us.aws.cdn.hf.co/x");
        let plain = url("http://lan.hf.co/x");
        assert!(hop_allowed(&lan, &lan, &plain, &cdn));
        assert!(!hop_allowed(&lan, &https_hop, &plain, &cdn));
        assert!(hop_allowed(
            &lan,
            &https_hop,
            &url("https://other.hf.co/x"),
            &cdn
        ));
        // Back to the upstream's own origin is the upstream: allowed from any hop.
        assert!(hop_allowed(
            &lan,
            &https_hop,
            &url("http://127.0.0.1:7000/final"),
            &[]
        ));
    }

    #[tokio::test]
    async fn the_clients_credentials_stay_with_nora_on_every_hop() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/model.safetensors",
            vec![
                ("authorization", "Bearer hf_clienttoken"),
                ("cookie", "token=client"),
            ],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        for server in [&up, &cdn] {
            for r in server.received_requests().await.unwrap() {
                assert!(
                    r.headers.get("authorization").is_none() && r.headers.get("cookie").is_none()
                );
            }
        }
    }

    fn curated(up: &MockServer, rules: &str, mode: &str) -> (TestContext, tempfile::TempDir) {
        curated_in(up, rules, mode, crate::config::CurationMode::Enforce)
    }

    fn curated_in(
        up: &MockServer,
        rules: &str,
        mode: &str,
        curation: crate::config::CurationMode,
    ) -> (TestContext, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list.json");
        std::fs::write(&file, rules).unwrap();
        let uri = up.uri();
        let file = file.to_string_lossy().into_owned();
        let mode = mode.to_string();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            // The mock CDN listens on another port of the same address.
            cfg.hf.cdn_hosts = vec!["127.0.0.1".to_string()];
            cfg.curation.mode = curation;
            if mode == "allow" {
                cfg.curation.allowlist_path = Some(file);
            } else {
                cfg.curation.blocklist_path = Some(file);
            }
        });
        (ctx, dir)
    }

    #[tokio::test]
    async fn a_repo_rule_refuses_before_the_upstream_in_any_spelling() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        for rule_name in ["org/model", "ORG/Model"] {
            let rules = format!(
                r#"{{"version": 1, "rules": [{{"registry": "hf", "name": "{rule_name}", "version": "*", "reason": "r"}}]}}"#
            );
            let (ctx, _dir) = curated(&up, &rules, "block");
            for uri in [
                "/hf/org/model/resolve/main/config.json",
                "/hf/Org/MODEL/resolve/main/config.json",
            ] {
                let resp = send(&ctx.app, Method::GET, uri, "").await;
                assert_eq!(
                    resp.status(),
                    StatusCode::FORBIDDEN,
                    "rule {rule_name}, {uri}"
                );
            }
        }
        assert!(
            upstream_paths(&up).await.is_empty(),
            "a refused repo was fetched"
        );
    }

    #[tokio::test]
    async fn a_commit_rule_holds_for_the_branch_that_resolves_to_it() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        // The rule names the commit in upper case; the Hub names it in lower case.
        let rules = format!(
            r#"{{"version": 1, "rules": [{{"registry": "hf", "name": "org/model", "version": "{}", "reason": "r"}}]}}"#,
            COMMIT.to_uppercase()
        );
        let (ctx, _dir) = curated(&up, &rules, "block");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/model.safetensors",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // Refused on the hop that names the commit, before the bytes are asked for.
        assert!(
            upstream_paths(&cdn).await.is_empty(),
            "bytes fetched for a refused commit"
        );
    }

    const ALIAS_PATH: &str = "/hf/gpt2/resolve/main/config.json";

    /// The Hub in the live shape for an alias: `api/models/gpt2` answers a relative redirect
    /// to the canonical id, which answers 200; the alias's file is answered directly.
    async fn hub_with_alias() -> MockServer {
        let up = MockServer::start().await;
        Mock::given(path("/api/models/gpt2"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", "/api/models/openai-community/gpt2"),
            )
            .mount(&up)
            .await;
        Mock::given(path("/api/models/openai-community/gpt2"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        Mock::given(path("/gpt2/resolve/main/config.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(CONFIG.to_vec())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str()),
            )
            .mount(&up)
            .await;
        up
    }

    /// The methods of the canonical-id requests the upstream saw.
    async fn canonical_asks(up: &MockServer) -> Vec<String> {
        up.received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().starts_with("/api/models/"))
            .map(|r| r.method.to_string())
            .collect()
    }

    #[tokio::test]
    async fn a_rule_on_the_canonical_id_holds_for_an_alias() {
        let up = hub_with_alias().await;
        let rules = r#"{"version": 1, "rules": [{"registry": "hf", "name": "openai-community/gpt2", "version": "*", "reason": "r"}]}"#;
        let (ctx, _dir) = curated(&up, rules, "block");
        let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            hits(&up, "/resolve/main/config.json").await,
            0,
            "file asked for a refused repo"
        );
        let asks = canonical_asks(&up).await;
        assert!(
            !asks.is_empty() && asks.iter().all(|m| m == "HEAD"),
            "{asks:?}"
        );
    }

    /// Audit shows what enforce would refuse, so it reads an alias under its canonical id
    /// too: the lookup is made, the download goes on, and the rule on the canonical id is
    /// decided (audited) for the repository and the commit.
    #[tokio::test]
    async fn audit_decides_an_alias_under_its_canonical_id() {
        let up = hub_with_alias().await;
        let rules = r#"{"version": 1, "rules": [{"registry": "hf", "name": "openai-community/gpt2", "version": "*", "reason": "r"}]}"#;
        let (ctx, _dir) = curated_in(&up, rules, "block", crate::config::CurationMode::Audit);
        let allowed = || {
            ctx.state
                .curation()
                .curation_engine
                .metrics()
                .allowed
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = allowed();
        let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK, "audit refused");
        let asks = canonical_asks(&up).await;
        assert!(!asks.is_empty(), "audit did not learn the canonical id");
        // gpt2 and openai-community/gpt2, each on the repository and on the commit.
        assert_eq!(allowed() - before, 4);
    }

    #[tokio::test]
    async fn a_commit_rule_on_the_canonical_id_holds_for_an_alias() {
        let up = hub_with_alias().await;
        let rules = format!(
            r#"{{"version": 1, "rules": [{{"registry": "hf", "name": "openai-community/gpt2", "version": "{COMMIT}", "reason": "r"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &rules, "block");
        let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        settle().await;
        assert!(hf_keys(&ctx).await.is_empty());
    }

    /// Both names are checked on the commit: a rule on the alias as requested holds as well as
    /// one on its canonical id.
    #[tokio::test]
    async fn a_commit_rule_on_the_alias_itself_holds() {
        let up = hub_with_alias().await;
        let rules = format!(
            r#"{{"version": 1, "rules": [{{"registry": "hf", "name": "gpt2", "version": "{COMMIT}", "reason": "r"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &rules, "block");
        let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        settle().await;
        assert!(hf_keys(&ctx).await.is_empty());
    }

    /// An internal namespace refuses even with curation off, so the canonical id is asked then
    /// too.
    #[tokio::test]
    async fn an_internal_namespace_holds_for_an_alias_with_curation_off() {
        let up = hub_with_alias().await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.hf.enabled = true;
            cfg.hf.proxy = Some(uri);
            // The mock CDN listens on another port of the same address.
            cfg.hf.cdn_hosts = vec!["127.0.0.1".to_string()];
            cfg.curation.internal_namespaces = vec!["openai-community/gpt2".to_string()];
        });
        assert!(!ctx.state.curation().curation_engine.is_active());
        let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(hits(&up, "/resolve/main/config.json").await, 0);
    }

    /// With no rule that could refuse a name, no request is spent on the canonical id.
    #[tokio::test]
    async fn without_a_rule_to_read_no_canonical_id_is_asked() {
        let up = hub_with_alias().await;
        let ctx = hf_with_upstream(&up);
        let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
        assert_eq!(received(resp).await, (CONFIG.to_vec(), true));
        assert!(canonical_asks(&up).await.is_empty());
    }

    #[tokio::test]
    async fn the_canonical_id_is_remembered() {
        let up = hub_with_alias().await;
        let rules = r#"{"version": 1, "rules": [{"registry": "hf", "name": "org/other", "version": "*", "reason": "r"}]}"#;
        let (ctx, _dir) = curated(&up, rules, "block");
        for _ in 0..2 {
            let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
            assert_eq!(received(resp).await, (CONFIG.to_vec(), true));
        }
        assert_eq!(
            canonical_asks(&up).await.len(),
            2,
            "the alias and its target, once"
        );
    }

    /// Only a redirect to another `api/models` path names the canonical id: one through any
    /// other path is not followed, even if it would come back to `api/models`.
    #[tokio::test]
    async fn a_redirect_through_another_path_names_no_canonical_id() {
        // Through a path outside api/models, and through one that merely holds /api/models/
        // further in: either way the chain would come back to an api/models answer.
        for detour in ["/login", "/x/api/models/a"] {
            let up = MockServer::start().await;
            Mock::given(path("/api/models/gpt2"))
                .respond_with(ResponseTemplate::new(307).insert_header("location", detour))
                .mount(&up)
                .await;
            Mock::given(path(detour))
                .respond_with(
                    ResponseTemplate::new(307)
                        .insert_header("location", "/api/models/someone/else"),
                )
                .mount(&up)
                .await;
            Mock::given(path("/api/models/someone/else"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&up)
                .await;
            let rules = r#"{"version": 1, "rules": [{"registry": "hf", "name": "org/other", "version": "*", "reason": "r"}]}"#;
            let (ctx, _dir) = curated(&up, rules, "block");
            let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{detour}");
            assert_eq!(
                header(&resp, "x-error-message"),
                CANONICAL_UNKNOWN,
                "{detour}"
            );
            assert_eq!(hits(&up, detour).await, 0, "{detour} was followed");
        }
    }

    /// Curation fails closed: without the canonical id the alias is refused, and a Hub refusal
    /// of the id is handed on; the file is never asked for.
    #[tokio::test]
    async fn without_the_canonical_id_the_alias_is_refused() {
        let other = MockServer::start().await;
        let cases: Vec<(ResponseTemplate, StatusCode)> = vec![
            (ResponseTemplate::new(500), StatusCode::BAD_GATEWAY),
            (
                ResponseTemplate::new(307).insert_header(
                    "location",
                    format!("{}/api/models/openai-community/gpt2", other.uri()).as_str(),
                ),
                StatusCode::BAD_GATEWAY,
            ),
            (
                ResponseTemplate::new(307).insert_header("location", "/elsewhere/gpt2"),
                StatusCode::BAD_GATEWAY,
            ),
            (
                ResponseTemplate::new(307)
                    .insert_header("location", "/x/api/models/openai-community/gpt2"),
                StatusCode::BAD_GATEWAY,
            ),
            (
                ResponseTemplate::new(401)
                    .insert_header("x-error-code", "RepoNotFound")
                    .insert_header("x-error-message", "Repository not found"),
                StatusCode::UNAUTHORIZED,
            ),
            (
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "55")
                    .insert_header("set-cookie", "hub=1")
                    .insert_header("x-request-id", "upstream"),
                StatusCode::TOO_MANY_REQUESTS,
            ),
        ];
        for (answer, expected) in cases {
            let up = MockServer::start().await;
            Mock::given(path("/api/models/gpt2"))
                .respond_with(answer)
                .mount(&up)
                .await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200).set_body_bytes(CONFIG.to_vec()))
                .mount(&up)
                .await;
            let rules = r#"{"version": 1, "rules": [{"registry": "hf", "name": "org/other", "version": "*", "reason": "r"}]}"#;
            let (ctx, _dir) = curated(&up, rules, "block");
            let resp = send(&ctx.app, Method::GET, ALIAS_PATH, "").await;
            assert_eq!(resp.status(), expected);
            if expected == StatusCode::UNAUTHORIZED {
                assert_eq!(header(&resp, "x-error-code"), "RepoNotFound");
            } else if expected == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(header(&resp, "retry-after"), "55");
                // Only what the client waits by: nothing else of the refusal's headers.
                assert!(!resp.headers().contains_key("set-cookie"));
                assert_ne!(header(&resp, "x-request-id"), "upstream");
            } else {
                assert_eq!(header(&resp, "x-error-message"), CANONICAL_UNKNOWN);
            }
            assert_eq!(hits(&up, "/resolve/main/config.json").await, 0);
            assert!(upstream_paths(&other).await.is_empty());
        }
    }

    #[tokio::test]
    async fn an_allowlist_lets_through_only_the_listed_commit() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let allowed = format!(
            r#"{{"version": 1, "entries": [{{"registry": "hf", "name": "org/model", "version": "{COMMIT}"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &allowed, "allow");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let other = r#"{"version": 1, "entries": [{"registry": "hf", "name": "org/model", "version": "ffffffffffffffffffffffffffffffffffffffff"}]}"#;
        let (ctx, _dir) = curated(&up, other, "allow");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/config.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// Nothing is cached in this slice: the same file asked twice is fetched twice, so a
    /// moved `main` is never served stale.
    const WEIGHTS_PATH: &str = "/hf/org/model/resolve/main/model.safetensors";
    const CONFIG_PATH: &str = "/hf/org/model/resolve/main/config.json";

    fn weights_key() -> String {
        format!("hf/models/org/model/blobs/{SHA256}")
    }

    fn config_key() -> String {
        format!("hf/models/org/model/blobs/{CONFIG_BLOB}")
    }

    /// A fill is committed by a task of its own once the body ends, a counted cache write: wait
    /// for the cache writes to finish. Committed means pinned — the object is visible a moment
    /// before its pin is recorded, and a copy without a pin is not served.
    async fn wait_stored(ctx: &TestContext, key: &str) {
        ctx.state.cache_writes.settled().await;
        assert!(
            matches!(
                ctx.state.storage.get_reader(key).await,
                Ok((
                    _,
                    crate::storage::Recorded {
                        sha256: Some(_),
                        ..
                    },
                    _
                ))
            ),
            "{key} never stored"
        );
    }

    /// A failed commit removes its temp file from its own task, a counted cache write: wait for
    /// the cache writes to finish.
    async fn wait_no_fill_temps(ctx: &TestContext) {
        ctx.state.cache_writes.settled().await;
        assert_eq!(fill_temps(ctx), 0, "a fill temp file stayed behind");
    }

    /// Long enough for a fill task that should not exist to have run.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    /// What reached the client, and whether the body ended cleanly.
    async fn received(resp: Response) -> (Vec<u8>, bool) {
        let mut frames = resp.into_body().into_data_stream();
        let mut got = Vec::new();
        while let Some(frame) = frames.next().await {
            match frame {
                Ok(bytes) => got.extend_from_slice(&bytes),
                Err(_) => return (got, false),
            }
        }
        (got, true)
    }

    async fn hf_keys(ctx: &TestContext) -> Vec<String> {
        ctx.state.storage.list("hf/").await.unwrap_or_default()
    }

    /// Temp files of fills, finished or not.
    fn fill_temps(ctx: &TestContext) -> usize {
        std::fs::read_dir(std::path::Path::new(&ctx.state.config.storage.path).join(FILL_TEMP_DIR))
            .map(|dir| dir.count())
            .unwrap_or(0)
    }

    async fn hits(server: &MockServer, suffix: &str) -> usize {
        upstream_paths(server)
            .await
            .iter()
            .filter(|p| p.ends_with(suffix))
            .count()
    }

    /// The resolve answer goes upstream on every request — it names the commit and the digest,
    /// and curation reads the commit there — while the bytes of a cached file do not.
    #[tokio::test]
    async fn the_resolve_answer_is_asked_on_every_request() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        for round in 0..2 {
            let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body_bytes(resp).await.to_vec(), CONFIG);
            if round == 0 {
                wait_stored(&ctx, &config_key()).await;
            }
        }
        assert_eq!(hits(&up, "/resolve/main/config.json").await, 2);
        assert_eq!(hits(&up, &format!("/{COMMIT}/config.json")).await, 1);
    }

    #[tokio::test]
    async fn a_second_download_of_weights_comes_from_the_cache_not_the_cdn() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let first = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(body_bytes(first).await.to_vec(), weights());
        wait_stored(&ctx, &weights_key()).await;

        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{SHA256}\""));
        assert_eq!(header(&resp, "x-linked-etag"), format!("\"{SHA256}\""));
        assert_eq!(header(&resp, "x-linked-size"), "4112");
        assert_eq!(header(&resp, "content-length"), "4112");
        assert_no_leaked_headers(&resp);
        assert_eq!(received(resp).await, (weights(), true));
        assert_eq!(upstream_paths(&cdn).await.len(), 1, "the CDN is asked once");
        assert_eq!(hits(&up, "/resolve/main/model.safetensors").await, 2);
        assert_eq!(fill_temps(&ctx), 0);
    }

    /// A cached file shows on the dashboard: the index counts it per repository, and the UI
    /// stats and the dashboard's storage total include it (hf used to be missing from all
    /// three: the index was a placeholder and a fill never marked it stale).
    #[tokio::test]
    async fn a_cached_file_is_counted_on_the_dashboard() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        // Built, empty, before the download: only the fill's invalidation can show the file.
        let before = ctx.state.repo_index.get("hf", &ctx.state.storage).await;
        assert!(before.is_empty(), "{before:?}");
        let first = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(body_bytes(first).await.to_vec(), weights());
        wait_stored(&ctx, &weights_key()).await;
        // A second file of the same repository: one repository, two files.
        let second = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(body_bytes(second).await.to_vec(), CONFIG);
        wait_stored(&ctx, &config_key()).await;
        let size = (weights().len() + CONFIG.len()) as u64;
        // Both commits have finished (wait_stored), and each marked the index stale on its way
        // out: it is rebuilt on this read.
        let idx = ctx.state.repo_index.get("hf", &ctx.state.storage).await;
        assert!(
            idx.first().is_some_and(|r| r.versions == 2),
            "the index did not see both cached files: {idx:?}"
        );
        assert_eq!(idx.len(), 1, "{idx:?}");
        assert_eq!(idx[0].name, "org/model");
        assert_eq!(idx[0].size, size);
        let stats: Value = serde_json::from_slice(
            &body_bytes(send(&ctx.app, Method::GET, "/api/ui/stats", "").await).await,
        )
        .unwrap();
        // The stats count repositories, as for every registry; the dashboard card counts files.
        assert_eq!(stats["hf"], 1, "{stats}");
        let dash: Value = serde_json::from_slice(
            &body_bytes(send(&ctx.app, Method::GET, "/api/ui/dashboard", "").await).await,
        )
        .unwrap();
        let card = dash["registry_stats"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "hf")
            .unwrap_or_else(|| panic!("no hf card: {dash}"));
        assert_eq!(card["artifact_count"], 2, "{card}");
        assert_eq!(card["size_bytes"], size, "{card}");
        assert!(
            dash["global_stats"]["storage_bytes"].as_u64().unwrap() >= size,
            "{dash}"
        );
    }

    #[tokio::test]
    async fn a_second_download_of_a_regular_file_comes_from_the_cache() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let first = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(body_bytes(first).await.to_vec(), CONFIG);
        wait_stored(&ctx, &config_key()).await;

        let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{CONFIG_BLOB}\""));
        assert_eq!(header(&resp, "x-linked-size"), CONFIG.len().to_string());
        assert_eq!(received(resp).await, (CONFIG.to_vec(), true));
        assert_eq!(hits(&up, &format!("/{COMMIT}/config.json")).await, 1);
    }

    /// A repository file is served at NORA's origin as an inert attachment, whatever the
    /// upstream labelled it: here a page. HEAD, a range passed through, the fill, the cached
    /// copy and a range read from it carry one content type, `attachment` and `sandbox`.
    #[tokio::test]
    async fn a_file_is_served_as_an_inert_attachment() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        Mock::given(path(
            format!("/api/resolve-cache/models/org/model/{COMMIT}/config.json").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(CONFIG.to_vec())
                .insert_header("content-type", "text/html")
                .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str())
                .insert_header("x-repo-commit", COMMIT),
        )
        .with_priority(1)
        .mount(&up)
        .await;
        let ctx = hf_with_upstream(&up);
        let ranged = || {
            send_with_headers(
                &ctx.app,
                Method::GET,
                CONFIG_PATH,
                vec![("range", "bytes=0-3")],
                "",
            )
        };
        let inert = |label: &str, resp: &Response| {
            assert_eq!(
                (
                    header(resp, "content-type"),
                    header(resp, "content-disposition"),
                    header(resp, "content-security-policy"),
                ),
                (
                    "application/octet-stream".to_string(),
                    "attachment".to_string(),
                    "sandbox".to_string(),
                ),
                "{label}"
            );
        };
        inert("head", &send(&ctx.app, Method::HEAD, CONFIG_PATH, "").await);
        inert("range, upstream", &ranged().await);
        assert!(hf_keys(&ctx).await.is_empty(), "a range fills nothing");
        let fill = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        inert("fill", &fill);
        assert_eq!(received(fill).await, (CONFIG.to_vec(), true));
        wait_stored(&ctx, &config_key()).await;
        let cached = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        inert("cached", &cached);
        assert_eq!(received(cached).await, (CONFIG.to_vec(), true));
        let cached_range = ranged().await;
        assert_eq!(cached_range.status(), StatusCode::PARTIAL_CONTENT);
        inert("range, cached", &cached_range);
    }

    /// An upstream that answers the resolve request like the live Hub but sends `body` for
    /// the bytes: through the CDN for an LFS file, through the resolve cache for a regular one.
    async fn hub_sending(body: Vec<u8>) -> (MockServer, MockServer) {
        let cdn = MockServer::start().await;
        Mock::given(path("/xet-bridge/model.safetensors"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&cdn)
            .await;
        let up = live_hub(&cdn).await;
        Mock::given(path(
            format!("/api/resolve-cache/models/org/model/{COMMIT}/config.json").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(body[..CONFIG.len()].to_vec())
                .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str()),
        )
        .with_priority(1)
        .mount(&up)
        .await;
        (up, cdn)
    }

    /// One byte off, same length: the digest the Hub named does not match. The client gets
    /// the body one chunk short — never a complete download — and nothing is stored.
    #[tokio::test]
    async fn a_file_that_does_not_match_its_digest_ends_short_and_is_not_stored() {
        let mut corrupt = weights();
        corrupt[1] ^= 0x01;
        let (up, cdn) = hub_sending(corrupt).await;
        let ctx = hf_with_upstream(&up);
        for (route, len) in [(WEIGHTS_PATH, weights().len()), (CONFIG_PATH, CONFIG.len())] {
            let resp = send(&ctx.app, Method::GET, route, "").await;
            assert_eq!(resp.status(), StatusCode::OK);
            let (got, clean) = received(resp).await;
            assert!(!clean, "{route}: a corrupt file ended cleanly");
            assert!(
                got.len() < len,
                "{route}: all {len} bytes reached the client"
            );
        }
        settle().await;
        assert!(hf_keys(&ctx).await.is_empty(), "{:?}", hf_keys(&ctx).await);
        assert_eq!(fill_temps(&ctx), 0);
        // Nothing was kept, so the next download asks the CDN again.
        let _ = received(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
        assert_eq!(upstream_paths(&cdn).await.len(), 2);
    }

    /// An HTTP/2 upstream can end a body with an empty DATA frame (the live Hub's resolve
    /// cache does, behind its CDN). Held back, that empty chunk would let the last real one
    /// out before the digest is checked, and the client, its Content-Length met, would stop
    /// reading there: a corrupt file would arrive whole, and a good one would never be stored.
    #[tokio::test]
    async fn an_empty_last_chunk_lets_nothing_out_unchecked() {
        let ctx = hf_enabled();
        let key = "hf/models/org/model/blobs/x";
        let body = weights();
        let run = |expected: HubDigest| {
            let state = ctx.state.clone();
            let body = body.clone();
            async move {
                let fill = Fill {
                    expected,
                    sha256: sha2::Sha256::new(),
                    git: None,
                    store: fill_store(&state, key.to_string()).await,
                };
                let chunks: Chunks = Box::pin(futures::stream::iter(vec![
                    Ok(Bytes::from(body[..100].to_vec())),
                    Ok(Bytes::from(body[100..].to_vec())),
                    Ok(Bytes::new()),
                ]));
                let mut frames = checked::fill_stream(chunks, fill);
                let (mut got, mut clean) = (Vec::new(), true);
                while let Some(frame) = frames.next().await {
                    match frame {
                        Ok(b) => got.extend_from_slice(&b),
                        Err(_) => {
                            clean = false;
                            break;
                        }
                    }
                    // The client stops once its Content-Length is met, as hyper does.
                    if got.len() == body.len() {
                        break;
                    }
                }
                (got, clean)
            }
        };
        let (got, clean) = run(HubDigest::Sha256("0".repeat(64))).await;
        assert!(
            got.len() < body.len() || !clean,
            "a corrupt file arrived whole"
        );
        settle().await;
        assert!(hf_keys(&ctx).await.is_empty());
        let (got, clean) = run(HubDigest::Sha256(SHA256.into())).await;
        assert_eq!((got, clean), (body.clone(), true));
        wait_stored(&ctx, key).await;
    }

    fn git_blob(bytes: &[u8]) -> String {
        let mut h = sha1::Sha1::new();
        h.update(format!("blob {}\0", bytes.len()).as_bytes());
        h.update(bytes);
        hex::encode(h.finalize())
    }

    /// The commit served with a file comes from the same answer as its bytes: when `main`
    /// moves between two downloads, the second gets the new commit with the new bytes — not
    /// the first one's copy from the cache under the new commit, nor the old commit.
    #[tokio::test]
    async fn a_moving_main_serves_the_new_commit_with_its_own_bytes() {
        let moved = b"{\"model_type\": \"moved\"}\n";
        let new_commit = "fedcba9876543210fedcba9876543210fedcba98";
        let up = MockServer::start().await;
        for (commit, bytes, cache, priority, times) in [
            (COMMIT, CONFIG, "/cache/old", 1u8, Some(1u64)),
            (new_commit, &moved[..], "/cache/new", 2, None),
        ] {
            let mut first = Mock::given(path("/org/model/resolve/main/config.json"))
                .respond_with(
                    ResponseTemplate::new(307)
                        .insert_header("location", cache)
                        .insert_header("x-repo-commit", commit)
                        .insert_header(
                            "x-linked-etag",
                            format!("\"{}\"", git_blob(bytes)).as_str(),
                        ),
                )
                .with_priority(priority);
            if let Some(n) = times {
                first = first.up_to_n_times(n);
            }
            first.mount(&up).await;
            Mock::given(path(cache))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(bytes.to_vec())
                        .insert_header("etag", format!("\"{}\"", git_blob(bytes)).as_str()),
                )
                .mount(&up)
                .await;
        }
        let ctx = hf_with_upstream(&up);
        for (commit, bytes) in [(COMMIT, CONFIG), (new_commit, &moved[..])] {
            let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
            assert_eq!(header(&resp, "x-repo-commit"), commit);
            assert_eq!(header(&resp, "etag"), format!("\"{}\"", git_blob(bytes)));
            assert_eq!(received(resp).await, (bytes.to_vec(), true));
            wait_stored(
                &ctx,
                &format!("hf/models/org/model/blobs/{}", git_blob(bytes)),
            )
            .await;
        }
        assert_eq!(
            git_blob(CONFIG),
            CONFIG_BLOB,
            "the helper agrees with the fixture"
        );
    }

    /// A write that fails mid-fill stops the fill for good: what reached the temp file is no
    /// longer the whole file, so nothing is committed, while the client is served and checked.
    #[tokio::test]
    async fn a_failed_write_stops_the_fill() {
        let ctx = hf_enabled();
        let key = "hf/models/org/model/blobs/w";
        let dir = std::path::Path::new(&ctx.state.config.storage.path).join(FILL_TEMP_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("read-only.part");
        std::fs::write(&path, b"").unwrap();
        // Opened for reading only: every write to it fails.
        let file = tokio::fs::File::open(&path).await.unwrap();
        let fill = Fill {
            expected: HubDigest::Sha256(SHA256.into()),
            sha256: sha2::Sha256::new(),
            git: None,
            store: Some(FillStore {
                storage: ctx.state.storage.clone(),
                index: std::sync::Arc::clone(&ctx.state.repo_index),
                key: key.to_string(),
                file,
                guard: TempFileGuard::new(path.clone()),
                path,
                writes: ctx.state.cache_writes.clone(),
            }),
        };
        let body = weights();
        let chunks: Chunks = Box::pin(futures::stream::iter(vec![
            Ok(Bytes::from(body[..100].to_vec())),
            Ok(Bytes::from(body[100..].to_vec())),
        ]));
        let mut frames = checked::fill_stream(chunks, fill);
        let mut got = Vec::new();
        while let Some(frame) = frames.next().await {
            got.extend_from_slice(&frame.expect("served despite the failed write"));
        }
        assert_eq!(got, body);
        settle().await;
        assert!(
            ctx.state.storage.stat(key).await.is_none(),
            "a fill that lost a write was committed"
        );
        assert_eq!(fill_temps(&ctx), 0);
    }

    /// A stored copy changed on disk under its pin ends one frame short, like raw's.
    #[tokio::test]
    async fn a_tampered_cached_copy_ends_short() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let _ = body_bytes(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
        wait_stored(&ctx, &weights_key()).await;
        let mut tampered = weights();
        tampered[1] ^= 0x01;
        std::fs::write(
            std::path::Path::new(&ctx.state.config.storage.path).join(weights_key()),
            &tampered,
        )
        .unwrap();
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        let (got, clean) = received(resp).await;
        assert!(!clean, "a tampered copy ended cleanly");
        assert!(got.len() < weights().len());
        assert_eq!(upstream_paths(&cdn).await.len(), 1);
        // A copy that fails its pin is dropped, so the next download heals the cache instead
        // of failing the same way forever (a torn write after a power cut ends here too).
        ctx.state.cache_writes.settled().await;
        assert!(
            ctx.state.storage.stat(&weights_key()).await.is_none(),
            "the bad copy stayed"
        );
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(received(resp).await, (weights(), true));
        assert_eq!(upstream_paths(&cdn).await.len(), 2);
        wait_stored(&ctx, &weights_key()).await;
    }

    /// A client gone halfway leaves no stored copy and no temp file.
    #[tokio::test]
    async fn a_client_gone_mid_download_leaves_nothing_behind() {
        let mut big = b"FIXTURE-WEIGHTS-".to_vec();
        big.resize(8 << 20, 7);
        let digest = hex::encode(sha2::Sha256::digest(&big));
        let up = MockServer::start().await;
        let cdn = MockServer::start().await;
        Mock::given(path("/org/model/resolve/main/big.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/big", cdn.uri()).as_str())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{digest}\"").as_str()),
            )
            .mount(&up)
            .await;
        Mock::given(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(big))
            .mount(&cdn)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/model/resolve/main/big.safetensors",
            "",
        )
        .await;
        let mut frames = resp.into_body().into_data_stream();
        assert!(matches!(frames.next().await, Some(Ok(_))));
        assert_eq!(fill_temps(&ctx), 1, "the fill was under way");
        drop(frames);
        settle().await;
        assert!(hf_keys(&ctx).await.is_empty());
        assert_eq!(fill_temps(&ctx), 0);
    }

    #[tokio::test]
    async fn a_range_on_a_cached_file_is_read_from_storage() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let _ = body_bytes(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
        wait_stored(&ctx, &weights_key()).await;
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            WEIGHTS_PATH,
            vec![("range", "bytes=4100-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(header(&resp, "content-range"), "bytes 4100-4111/4112");
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "etag"), format!("\"{SHA256}\""));
        assert_eq!(body_bytes(resp).await.to_vec(), weights()[4100..].to_vec());
        assert_eq!(upstream_paths(&cdn).await.len(), 1);
    }

    /// A HEAD is answered from the hops and never reads the cache, even for a file it holds.
    #[tokio::test]
    async fn a_head_never_reads_the_cache() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let _ = body_bytes(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
        wait_stored(&ctx, &weights_key()).await;
        let hits = |ctx: &TestContext| {
            ctx.state
                .activity
                .all()
                .iter()
                .filter(|e| matches!(e.action, ActionType::CacheHit))
                .count()
        };
        let before = hits(&ctx);
        let resp = send(&ctx.app, Method::HEAD, WEIGHTS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(hits(&ctx), before, "a HEAD read the cache");
        let _ = body_bytes(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
        assert_eq!(hits(&ctx), before + 1, "the control: a GET reads it");
    }

    /// A range is part of a file, and a HEAD has no body: neither is stored.
    #[tokio::test]
    async fn a_range_or_a_head_never_fills_the_cache() {
        let up = MockServer::start().await;
        let cdn = MockServer::start().await;
        Mock::given(path("/org/model/resolve/main/model.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/w", cdn.uri()).as_str())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str())
                    .insert_header("x-linked-size", "4112"),
            )
            .mount(&up)
            .await;
        // A CDN that ignores the range and sends the whole file, as a 200: still not stored,
        // since the client asked for a part.
        Mock::given(path("/w"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(weights()))
            .mount(&cdn)
            .await;
        let ctx = hf_with_upstream(&up);
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            WEIGHTS_PATH,
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        let _ = body_bytes(resp).await;
        let resp = send(&ctx.app, Method::HEAD, WEIGHTS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        settle().await;
        assert!(hf_keys(&ctx).await.is_empty());
        assert_eq!(fill_temps(&ctx), 0);
    }

    /// An etag that names no digest NORA can check: the file is passed through, unstored.
    #[tokio::test]
    async fn an_etag_that_names_no_digest_is_passed_through_unstored() {
        for etag in [
            "\"cce1\"",
            "W/\"302193440cfbfa05b83201c696ca7f96b95dbf75\"",
            "302193440cfbfa05b83201c696ca7f96b95dbf75",
        ] {
            let up = MockServer::start().await;
            Mock::given(path("/org/model/resolve/main/config.json"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(CONFIG.to_vec())
                        .insert_header("x-repo-commit", COMMIT)
                        .insert_header("etag", etag),
                )
                .mount(&up)
                .await;
            let ctx = hf_with_upstream(&up);
            for _ in 0..2 {
                let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
                assert_eq!(received(resp).await, (CONFIG.to_vec(), true), "{etag}");
            }
            settle().await;
            assert!(hf_keys(&ctx).await.is_empty(), "{etag}");
            assert_eq!(hits(&up, "/config.json").await, 2, "{etag}");
        }
    }

    /// With nowhere to put a temp file the client is served all the same — checked, not stored.
    #[tokio::test]
    async fn no_room_for_the_fill_still_serves_the_client() {
        let mut corrupt = weights();
        corrupt[1] ^= 0x01;
        let (bad_up, _bad_cdn) = hub_sending(corrupt).await;
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        for (hub, good) in [(&up, true), (&bad_up, false)] {
            let ctx = hf_with_upstream(hub);
            // A file where the temp directory would go: no fill can start.
            let tmp = std::path::Path::new(&ctx.state.config.storage.path).join("tmp");
            std::fs::create_dir_all(&tmp).unwrap();
            std::fs::write(tmp.join("hf-proxy"), b"in the way").unwrap();
            let (got, clean) = received(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
            if good {
                assert_eq!((got, clean), (weights(), true));
            } else {
                assert!(
                    !clean && got.len() < weights().len(),
                    "unchecked without a fill"
                );
            }
            settle().await;
            assert!(hf_keys(&ctx).await.is_empty());
        }
    }

    /// Storage that refuses the fill does not cost the client its file.
    #[tokio::test]
    async fn a_failed_store_still_serves_the_client() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        // A file where the key's directory would go: the commit fails.
        let blocked =
            std::path::Path::new(&ctx.state.config.storage.path).join("hf/models/org/model");
        std::fs::create_dir_all(&blocked).unwrap();
        std::fs::write(blocked.join("blobs"), b"in the way").unwrap();
        for _ in 0..2 {
            let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
            assert_eq!(received(resp).await, (weights(), true));
        }
        wait_no_fill_temps(&ctx).await;
        assert_eq!(upstream_paths(&cdn).await.len(), 2);
    }

    /// The cache is per repo: the same digest in another repo is fetched for that repo.
    #[tokio::test]
    async fn the_cache_is_per_repo() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        Mock::given(path("/org/other/resolve/main/model.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header(
                        "location",
                        format!("{}/xet-bridge/model.safetensors", cdn.uri()).as_str(),
                    )
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str()),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let _ = body_bytes(send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await).await;
        wait_stored(&ctx, &weights_key()).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/hf/org/other/resolve/main/model.safetensors",
            "",
        )
        .await;
        assert_eq!(body_bytes(resp).await.to_vec(), weights());
        assert_eq!(upstream_paths(&cdn).await.len(), 2);
        wait_stored(&ctx, &format!("hf/models/org/other/blobs/{SHA256}")).await;
    }

    /// Curation reads the commit on the resolve answer before the cache is looked at: a rule
    /// on the commit refuses a file NORA already holds.
    #[tokio::test]
    async fn a_commit_rule_holds_for_a_cached_file() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let rules = format!(
            r#"{{"version": 1, "rules": [{{"registry": "hf", "name": "org/model", "version": "{COMMIT}", "reason": "r"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &rules, "block");
        let staged = std::path::Path::new(&ctx.state.config.storage.path).join("staged");
        std::fs::write(&staged, weights()).unwrap();
        ctx.state
            .storage
            .put_from_path(
                &weights_key(),
                &staged,
                Some(SHA256),
                &Annotations::default(),
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(upstream_paths(&cdn).await.is_empty());
    }

    /// Curation holds on every path to bytes, not only on the first walk: a file already in the
    /// cache whose hops name no commit is refused by an allowlist that does not know an
    /// unnamed commit, and the walk that refetches past an unusable copy checks the commit too.
    #[tokio::test]
    async fn curation_holds_on_every_path_to_the_bytes() {
        let stage = |ctx: &TestContext, pinned: bool| {
            let storage = ctx.state.storage.clone();
            let path = std::path::Path::new(&ctx.state.config.storage.path).join("staged");
            async move {
                std::fs::write(&path, weights()).unwrap();
                storage
                    .put_from_path(
                        &weights_key(),
                        &path,
                        pinned.then_some(SHA256),
                        &Annotations::default(),
                    )
                    .await
                    .unwrap();
            }
        };
        // A cached file whose resolve answer names no commit: the allowlist lists one commit,
        // and an unnamed one is not it.
        let cdn = cdn_with_weights().await;
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/model"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        Mock::given(path("/org/model/resolve/main/model.safetensors"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header(
                        "location",
                        format!("{}/xet-bridge/model.safetensors", cdn.uri()).as_str(),
                    )
                    .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str()),
            )
            .mount(&up)
            .await;
        let allowed = format!(
            r#"{{"version": 1, "entries": [{{"registry": "hf", "name": "org/model", "version": "{COMMIT}"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &allowed, "allow");
        stage(&ctx, true).await;
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a cached file passed an unnamed commit"
        );
        // An unpinned copy sends the request on a second walk; main moves between the two, and
        // the second walk's commit is blocked: it is checked too.
        let moved = "fedcba9876543210fedcba9876543210fedcba98";
        let cdn = cdn_with_weights().await;
        let up = MockServer::start().await;
        Mock::given(path("/api/models/org/model"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&up)
            .await;
        for (commit, priority, times) in [(COMMIT, 1u8, Some(1u64)), (moved, 2, None)] {
            let mut answer = Mock::given(path("/org/model/resolve/main/model.safetensors"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header(
                            "location",
                            format!("{}/xet-bridge/model.safetensors", cdn.uri()).as_str(),
                        )
                        .insert_header("x-repo-commit", commit)
                        .insert_header("x-linked-etag", format!("\"{SHA256}\"").as_str()),
                )
                .with_priority(priority);
            if let Some(n) = times {
                answer = answer.up_to_n_times(n);
            }
            answer.mount(&up).await;
        }
        let blocked = format!(
            r#"{{"version": 1, "rules": [{{"registry": "hf", "name": "org/model", "version": "{moved}", "reason": "r"}}]}}"#
        );
        let (ctx, _dir) = curated(&up, &blocked, "block");
        stage(&ctx, false).await;
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "the refetch walk skipped the commit"
        );
        assert!(upstream_paths(&cdn).await.is_empty());
    }

    /// The Hub answers a legacy id's file directly, without a redirect; its etag names the
    /// file all the same, and the second download comes from the cache.
    #[tokio::test]
    async fn a_file_answered_without_a_redirect_is_cached_too() {
        let up = MockServer::start().await;
        Mock::given(path("/gpt2/resolve/main/config.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(CONFIG.to_vec())
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str()),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let route = "/hf/gpt2/resolve/main/config.json";
        let _ = body_bytes(send(&ctx.app, Method::GET, route, "").await).await;
        wait_stored(&ctx, &format!("hf/models/gpt2/blobs/{CONFIG_BLOB}")).await;
        let resp = send(&ctx.app, Method::GET, route, "").await;
        assert_eq!(header(&resp, "x-repo-commit"), COMMIT);
        assert_eq!(header(&resp, "accept-ranges"), "bytes");
        assert_eq!(received(resp).await, (CONFIG.to_vec(), true));
    }

    /// A stored copy without a pin cannot be checked, so it is not served: the file is fetched
    /// again and its fill replaces the copy with a pinned one.
    #[tokio::test]
    async fn an_unpinned_stored_copy_is_fetched_again_and_replaced() {
        let cdn = cdn_with_weights().await;
        let up = live_hub(&cdn).await;
        let ctx = hf_with_upstream(&up);
        let staged = std::path::Path::new(&ctx.state.config.storage.path).join("staged");
        std::fs::write(&staged, b"unpinned, unchecked").unwrap();
        ctx.state
            .storage
            .put_from_path(&weights_key(), &staged, None, &Annotations::default())
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, WEIGHTS_PATH, "").await;
        assert_eq!(received(resp).await, (weights(), true));
        assert_eq!(upstream_paths(&cdn).await.len(), 1);
        wait_stored(&ctx, &weights_key()).await;
        let (_, recorded, _) = ctx.state.storage.get_reader(&weights_key()).await.unwrap();
        assert_eq!(recorded.sha256.as_deref(), Some(SHA256));
    }

    /// The lookup settles on the first hop that names an etag, the one the response reports:
    /// an etag NORA cannot check there means no lookup, even if a later answer names a digest
    /// the cache holds.
    #[tokio::test]
    async fn the_first_named_etag_settles_the_lookup() {
        let up = MockServer::start().await;
        Mock::given(path("/org/model/resolve/main/config.json"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", "/cache/config.json")
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("x-linked-etag", "\"cce1\""),
            )
            .mount(&up)
            .await;
        Mock::given(path("/cache/config.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(CONFIG.to_vec())
                    .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str()),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        // Other bytes under the key the final answer names, pinned to themselves: served,
        // they would show that the lookup went past the hop that settled it.
        let other = b"not what the upstream sends";
        let staged = std::path::Path::new(&ctx.state.config.storage.path).join("staged");
        std::fs::write(&staged, other).unwrap();
        ctx.state
            .storage
            .put_from_path(
                &config_key(),
                &staged,
                Some(&hex::encode(sha2::Sha256::digest(other))),
                &Annotations::default(),
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(header(&resp, "etag"), "\"cce1\"");
        assert_eq!(
            received(resp).await,
            (CONFIG.to_vec(), true),
            "served from a key the response does not name"
        );
    }

    /// A redirect's own `ETag` names the redirect, not the file: only `X-Linked-Etag` on a hop,
    /// or the final answer's `ETag`, names what the cache is looked up by.
    #[tokio::test]
    async fn a_redirects_own_etag_names_nothing() {
        let other = b"another file NORA holds";
        let other_digest = hex::encode(sha2::Sha256::digest(other));
        let up = MockServer::start().await;
        Mock::given(path("/org/model/resolve/main/config.json"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", "/cache/config.json")
                    .insert_header("x-repo-commit", COMMIT)
                    .insert_header("etag", format!("\"{other_digest}\"").as_str()),
            )
            .mount(&up)
            .await;
        Mock::given(path("/cache/config.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(CONFIG.to_vec())
                    .insert_header("etag", format!("\"{CONFIG_BLOB}\"").as_str()),
            )
            .mount(&up)
            .await;
        let ctx = hf_with_upstream(&up);
        let staged = std::path::Path::new(&ctx.state.config.storage.path).join("staged");
        std::fs::write(&staged, other).unwrap();
        ctx.state
            .storage
            .put_from_path(
                &format!("hf/models/org/model/blobs/{other_digest}"),
                &staged,
                Some(&other_digest),
                &Annotations::default(),
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, CONFIG_PATH, "").await;
        assert_eq!(
            received(resp).await,
            (CONFIG.to_vec(), true),
            "served by the redirect's etag"
        );
    }

    /// The periodic sweep and the start remove fills that will not finish, and only those: a
    /// temp file quiet for four hours is a fill that died, one quiet for less may be a slow one.
    #[test]
    fn stale_fill_temp_files_are_removed_and_fresh_ones_kept() {
        let dir = tempfile::tempdir().unwrap();
        let temps = dir.path().join(FILL_TEMP_DIR);
        std::fs::create_dir_all(&temps).unwrap();
        let aged = |name: &str, quiet: Duration| {
            let path = temps.join(name);
            std::fs::write(&path, b"part").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - quiet)
                .unwrap();
            path
        };
        let dead = aged("dead.part", Duration::from_secs(4 * 3600 + 60));
        let slow = aged("slow.part", Duration::from_secs(4 * 3600 - 60));
        let live = aged("live.part", Duration::ZERO);
        cleanup_fill_temp_dir(dir.path().to_str().unwrap());
        assert!(!dead.exists());
        assert!(
            slow.exists(),
            "a fill quiet for less than four hours was removed"
        );
        assert!(live.exists());
    }

    /// The memory of canonical ids is bounded: past the limit it starts over.
    #[tokio::test]
    async fn canonical_ids_are_bounded() {
        let ids = CanonicalIds::default();
        for n in 0..=4096 {
            ids.remember(format!("id{n}"), format!("org/id{n}")).await;
        }
        assert!(
            ids.0.lock().await.len() <= 4096,
            "more than 4096 ids remembered"
        );
        assert_eq!(ids.get("id4096").await.as_deref(), Some("org/id4096"));
    }

    /// A canonical id is trusted for an hour, and then asked again.
    #[tokio::test]
    async fn canonical_ids_expire_after_an_hour() {
        let ids = CanonicalIds::default();
        let ago = |secs| {
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(secs))
                .unwrap()
        };
        {
            let mut map = ids.0.lock().await;
            map.insert("fresh".into(), ("org/fresh".into(), ago(3599)));
            map.insert("stale".into(), ("org/stale".into(), ago(3601)));
        }
        assert_eq!(ids.get("fresh").await.as_deref(), Some("org/fresh"));
        assert_eq!(
            ids.get("stale").await,
            None,
            "an id learned over an hour ago was trusted"
        );
    }

    #[test]
    fn hub_digests_are_strong_hex_of_a_known_length() {
        let digest = |s: &str| hub_digest(&HeaderValue::from_str(s).unwrap());
        assert_eq!(
            digest(&format!("\"{SHA256}\"")),
            Some(HubDigest::Sha256(SHA256.into()))
        );
        assert_eq!(
            digest(&format!("\"{}\"", SHA256.to_uppercase())),
            Some(HubDigest::Sha256(SHA256.into()))
        );
        assert_eq!(
            digest(&format!("\"{CONFIG_BLOB}\"")),
            Some(HubDigest::GitBlob(CONFIG_BLOB.into()))
        );
        for refused in [
            SHA256.to_string(),
            format!("W/\"{SHA256}\""),
            format!("\"{}\"", &SHA256[..63]),
            format!("\"{}g\"", &SHA256[..63]),
            format!("\"{CONFIG_BLOB}0\""),
            "\"\"".to_string(),
            "\"cce1\"".to_string(),
        ] {
            assert_eq!(digest(&refused), None, "{refused}");
        }
    }

    #[test]
    fn cache_keys_take_only_ids_the_hub_serves() {
        let d = HubDigest::Sha256(SHA256.into());
        assert_eq!(
            cache_key("org/model", &d),
            Some(format!("hf/models/org/model/blobs/{SHA256}"))
        );
        assert_eq!(
            cache_key("Org/Model", &d),
            Some(format!("hf/models/org/model/blobs/{SHA256}"))
        );
        assert_eq!(
            cache_key("gpt2", &d),
            Some(format!("hf/models/gpt2/blobs/{SHA256}"))
        );
        assert_eq!(
            cache_key("o-r_g.1/m-o_d.2", &d),
            Some(format!("hf/models/o-r_g.1/m-o_d.2/blobs/{SHA256}"))
        );
        for refused in [
            "",
            "a/b/c",
            "/model",
            "org/",
            "org/.model",
            "org/-model",
            "org/mo..del",
            "org/mo del",
            "org/mödel",
            "org/mo%2Fdel",
            ".nora-meta/x",
        ] {
            assert_eq!(cache_key(refused, &d), None, "{refused:?}");
        }
    }

    /// The git blob digest of a regular file, as git and the Hub compute it.
    #[tokio::test]
    async fn a_regular_file_is_checked_by_its_git_blob_digest() {
        let ctx = hf_enabled();
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"hello\n".to_vec()))
            .mount(&up)
            .await;
        let body = reqwest::get(up.uri()).await.unwrap();
        let meta = FileMeta {
            etag: Some(HeaderValue::from_static(
                "\"ce013625030ba8dba906f756967f9e9ca394464a\"",
            )),
            ..FileMeta::default()
        };
        let fill = plan_fill(&ctx.state, "org/model", &meta, Some(&body))
            .await
            .unwrap();
        let resp = file_response(
            StatusCode::OK,
            &meta,
            Some(body),
            Duration::from_secs(5),
            Some(fill),
        );
        assert_eq!(received(resp).await, (b"hello\n".to_vec(), true));
        wait_stored(
            &ctx,
            "hf/models/org/model/blobs/ce013625030ba8dba906f756967f9e9ca394464a",
        )
        .await;
    }

    #[test]
    fn file_requests_are_read_as_the_hub_routes_them() {
        fn ok(rest: &str) -> Option<(&str, &str, &str)> {
            parse_file_request(rest)
                .ok()
                .map(|r| (r.repo, r.revision, r.file))
        }
        assert_eq!(
            ok("org/model/resolve/main/config.json"),
            Some(("org/model", "main", "config.json"))
        );
        assert_eq!(
            ok("org/model/resolve/refs%2Fpr%2F1/a/b.bin"),
            Some(("org/model", "refs%2Fpr%2F1", "a/b.bin"))
        );
        assert_eq!(
            ok("gpt2/resolve/main/config.json"),
            Some(("gpt2", "main", "config.json"))
        );
        // A repo named `resolve` under an org is the canonical form, not a legacy id.
        assert_eq!(
            ok("org/resolve/resolve/main/f"),
            Some(("org/resolve", "main", "f"))
        );
        assert_eq!(ok("gpt2/resolve/resolve/f"), Some(("gpt2", "resolve", "f")));
        for bad in [
            "org/model/blob/main/f",
            "org/model/resolve/main",
            "org/model/resolve/main/",
            "org//model/resolve/main/f",
            "org/model/resolve/main/../f",
            "org/model/resolve/main/%2e%2e/f",
            "org/model/resolve/main/f%zz",
            "",
            "org/model/resolve/main/f g",
            // A revision or file that decodes to a walk out of the repository.
            "org/model/resolve/main%2F..%2F..%2F..%2Fother-org%2Fother/config.json",
            "org/model/resolve/main%5C..%5C..%5Cother/config.json",
            "org/model/resolve/refs%2F..%2Fx/f",
            "org/model/resolve/main/a%2F..%2Fb",
            "org/model/resolve/refs%2Fpr%2F/f",
            "org/model/resolve/.%2Fmain/f",
        ] {
            assert_eq!(ok(bad), None, "{bad:?}");
        }
        // Dots inside a name are no component of their own.
        assert_eq!(
            ok("org/model/resolve/v1.0..2/a..b.bin"),
            Some(("org/model", "v1.0..2", "a..b.bin"))
        );
    }

    #[test]
    fn a_metadata_path_that_decodes_to_a_walk_is_not_forwarded() {
        for bad in [
            "org/model/tree/main/..%2F..%2F..%2Fother",
            "org/model/tree/main%2F..%2Fx",
            "org/model/revision/refs%2F..%2F..%2Fother",
            "org/model/tree/main/%5C..%5Cother",
        ] {
            assert_eq!(
                models_api_upstream("https://up", bad, None),
                Err(Refusal::BadPath),
                "{bad:?}"
            );
        }
        assert_eq!(
            models_api_upstream("https://up", "org/model/revision/refs%2Fpr%2F1", None),
            Ok("https://up/api/models/org/model/revision/refs%2Fpr%2F1".to_string())
        );
    }

    // ── the pure rules ─────────────────────────────────────────────────────────

    #[test]
    fn xet_keys_go_at_any_depth_and_nothing_else_does() {
        let mut v = json!({"a": 1, "xetHash": "h", "xetEnabled": true, "lfs": {}, "b": [{"xetHash": "h", "c": {"lfs": 1, "d": 2, "xetSize": 3}}], "e": "xetHash"});
        strip_xet_metadata(&mut v);
        assert_eq!(
            v,
            json!({"a": 1, "xetEnabled": true, "lfs": {}, "b": [{"c": {"lfs": 1, "d": 2, "xetSize": 3}}], "e": "xetHash"})
        );
        let mut nested = json!([[{"xetHash": "h", "k": 1}], [[[{"xetHash": "h"}]]], {"a": [[{"xetHash": "h"}]]}]);
        strip_xet_metadata(&mut nested);
        assert_eq!(nested, json!([[{"k": 1}], [[[{}]]], {"a": [[{}]]}]));
    }

    /// Every shape up to depth five, objects and arrays in every order: no `xetHash` is left
    /// anywhere, and everything else is kept.
    #[test]
    fn xet_keys_go_from_every_shape() {
        fn build(depth: u32, seed: u32) -> Value {
            if depth == 0 {
                return json!(seed);
            }
            let child = |n: u32| build(depth - 1, seed.wrapping_mul(31).wrapping_add(n));
            if seed.is_multiple_of(2) {
                json!([child(1), child(2), {"xetHash": "h", "inner": child(3)}])
            } else {
                json!({"xetHash": "h", "keep": child(1), "list": [child(2), [child(3)]]})
            }
        }
        fn has_xet(v: &Value) -> bool {
            match v {
                Value::Object(m) => m.contains_key(XET_BODY_KEY) || m.values().any(has_xet),
                Value::Array(a) => a.iter().any(has_xet),
                _ => false,
            }
        }
        fn without_xet(v: &Value) -> Value {
            match v {
                Value::Object(m) => Value::Object(
                    m.iter()
                        .filter(|(k, _)| k.as_str() != XET_BODY_KEY)
                        .map(|(k, v)| (k.clone(), without_xet(v)))
                        .collect(),
                ),
                Value::Array(a) => Value::Array(a.iter().map(without_xet).collect()),
                other => other.clone(),
            }
        }
        for depth in 1..=5 {
            for seed in 0..8 {
                let original = build(depth, seed);
                let mut stripped = original.clone();
                strip_xet_metadata(&mut stripped);
                assert!(!has_xet(&stripped), "depth {depth} seed {seed}");
                assert_eq!(
                    stripped,
                    without_xet(&original),
                    "depth {depth} seed {seed}"
                );
            }
        }
    }

    const UP: &str = "https://huggingface.co";
    const NORA_HF: &str = "http://nora:4000/hf";

    #[test]
    fn links_are_moved_under_the_mount_by_relation() {
        let cases: &[(&str, Option<&str>)] = &[
            ("<https://huggingface.co/api/x?c=1>; rel=\"next\"", Some("<http://nora:4000/hf/api/x?c=1>; rel=\"next\"")),
            ("</api/x?c=1>; rel=\"next\"", Some("<http://nora:4000/hf/api/x?c=1>; rel=\"next\"")),
            ("<https://huggingface.co/api/x>; rel=next", Some("<http://nora:4000/hf/api/x>; rel=next")),
            ("<https://huggingface.co/api/t>; rel=\"xet-auth\"", None),
            ("<https://huggingface.co/api/t>; rel=xet-auth", None),
            ("<https://huggingface.co/api/t>; rel='xet-auth'", None),
            ("<https://huggingface.co/api/t>; REL=\"Xet-Auth\"", None),
            ("<https://cas.example/r>; rel=\"xet-reconstruction-info\"", None),
            // White list: only pages are handed on, everything else is dropped.
            ("<https://huggingface.co/api/x>", None),
            ("<https://huggingface.co/api/x>; rel=\"alternate\"", None),
            ("<https://elsewhere.example/x>; rel=\"describedby\"", None),
            ("<https://huggingface.co/api/x>; rel = \"next\"", Some("<http://nora:4000/hf/api/x>; rel = \"next\"")),
            ("<https://huggingface.co/api/x>; rel=\" next \"", Some("<http://nora:4000/hf/api/x>; rel=\" next \"")),
            ("<https://huggingface.co/api/x>; rel=\"NEXT\"", Some("<http://nora:4000/hf/api/x>; rel=\"NEXT\"")),
            ("<https://huggingface.co/api/x>; rel=\"next prev\"", Some("<http://nora:4000/hf/api/x>; rel=\"next prev\"")),
            ("<https://huggingface.co/api/x>; type=\"a\"; rel=\"last\"", Some("<http://nora:4000/hf/api/x>; type=\"a\"; rel=\"last\"")),
            (
                "<https://huggingface.co/api/t>; rel=\"xet-auth\", <https://huggingface.co/api/x?a=1,2>; rel=\"next\"",
                Some("<http://nora:4000/hf/api/x?a=1,2>; rel=\"next\""),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(
                rewrite_link(input, UP, NORA_HF),
                Ok(want.map(str::to_string)),
                "{input}"
            );
        }
        assert_eq!(
            rewrite_link(
                "<https://huggingface.co/api/x>; rel=\"next\"",
                "https://huggingface.co/",
                NORA_HF
            ),
            Ok(Some("<http://nora:4000/hf/api/x>; rel=\"next\"".into()))
        );
    }

    /// A page beside another relation in one entry can be neither handed on (an RFC reader
    /// sees the other relation; requests and httpx keep the last `rel`) nor dropped (the
    /// listing would stop short).
    #[test]
    fn a_page_mixed_with_another_relation_is_refused() {
        for input in [
            "<https://huggingface.co/api/x>; rel=\"next xet-auth\"",
            "<https://huggingface.co/api/x>; rel=\"next\"; rel=\"xet-auth\"",
            "<https://huggingface.co/api/x>; rel=\"xet-auth\"; rel=\"next\"",
            "<https://huggingface.co/api/x>; rel=next; REL = 'alternate'",
            "garbage",
            "<https://huggingface.co/api/x; rel=\"next\"",
        ] {
            assert_eq!(
                rewrite_link(input, UP, NORA_HF),
                Err(LinkRefusal::Unreadable),
                "{input}"
            );
        }
    }

    #[test]
    fn a_link_that_would_leave_nora_is_refused() {
        for input in [
            "<https://elsewhere.example/api/x>; rel=\"next\"",
            "<//elsewhere.example/api/x>; rel=\"next\"",
            "<https://huggingface.co.evil.example/api/x>; rel=\"next\"",
            "<https://huggingface.coffee/api/x>; rel=\"next\"",
            "<http://huggingface.co/api/x>; rel=\"next\"",
            "<https://elsewhere.example/api/x>; rel=\"prev\"",
        ] {
            assert_eq!(
                rewrite_link(input, UP, NORA_HF),
                Err(LinkRefusal::Foreign),
                "{input}"
            );
        }
    }

    #[test]
    fn metadata_paths_go_upstream_verbatim_or_not_at_all() {
        let ok = |rest: &str, q: Option<&str>| models_api_upstream(UP, rest, q);
        assert_eq!(
            ok("org/m/revision/refs%2Fpr%2F1", None),
            Ok(format!("{UP}/api/models/org/m/revision/refs%2Fpr%2F1"))
        );
        assert_eq!(
            ok("org/m/tree/main", Some("recursive=true&expand=false")),
            Ok(format!(
                "{UP}/api/models/org/m/tree/main?recursive=true&expand=false"
            ))
        );
        assert_eq!(ok("gpt2", None), Ok(format!("{UP}/api/models/gpt2")));
        for rest in [
            "org/m/xet-read-token/main",
            "org/m/Xet-Read-Token/main",
            "org/m/xet%2dread-token/main",
            "org/m/%78et-read-token/main",
            "org/m/xet-write-token/main",
            "org/m/xet-write-token",
            "gpt2/xet-read-token/main",
        ] {
            assert_eq!(ok(rest, None), Err(Refusal::XetRoute), "{rest}");
        }
        // Repos on the live Hub whose id starts with or holds `xet-` are plain repos.
        for rest in [
            "xet-team/SmolVLM-256M-Instruct-test",
            "xet-team/SmolVLM-256M-Instruct-test/tree/main",
            "celinah/xet-experiments/revision/main",
            "julien-c/xet-feb14",
            "org/pixet-model",
            "org/m/tree/main/xet-notes",
            "xet-read-token",
        ] {
            assert_eq!(
                ok(rest, None),
                Ok(format!("{UP}/api/models/{rest}")),
                "{rest}"
            );
        }
        for rest in [
            "",
            "org//m",
            "org/m/",
            "org/./m",
            "org/%2E%2E/m",
            "org/m%",
            "org/m%4",
            "org/m%zz",
            "org/m n",
            "org/m\\x",
            "org/m\"x",
            &"a".repeat(3000),
        ] {
            assert_eq!(ok(rest, None), Err(Refusal::BadPath), "{rest:?}");
        }
        assert_eq!(ok("org/m", Some("a=b c")), Err(Refusal::BadPath));
        for q in ["a=%zz", "a=%4", "a=%"] {
            assert_eq!(ok("org/m", Some(q)), Err(Refusal::BadPath), "{q}");
        }
        assert_eq!(
            ok("org/m", Some("a=%41")),
            Ok(format!("{UP}/api/models/org/m?a=%41"))
        );
        assert_eq!(ok("org/m", Some(&"a".repeat(3000))), Err(Refusal::BadPath));
    }

    /// Every ASCII byte, in a segment and in a query, against RFC 3986 written out here rather
    /// than read from the code under test: `pchar` in a segment, `pchar` and `/` `?` in a
    /// query, `%` only as the start of an escape. Non-ASCII is refused too.
    #[test]
    fn every_byte_is_judged_by_rfc_3986() {
        const PCHAR: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@";
        for b in 0u8..128 {
            let c = (b as char).to_string();
            if b == b'/' || b == b'%' {
                continue;
            }
            let segment_ok = PCHAR.contains(&b);
            // Past the repo id, a segment is judged by RFC 3986 alone.
            assert_eq!(
                models_api_upstream(UP, &format!("org/m/a{c}b"), None).is_ok(),
                segment_ok,
                "segment byte {b:#04x}"
            );
            // The repo id segments hold the Hub's name bytes only (`[A-Za-z0-9._-]`).
            let name_ok = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
            assert_eq!(
                models_api_upstream(UP, &format!("org/a{c}b"), None).is_ok(),
                name_ok,
                "repo name byte {b:#04x}"
            );
            let query_ok = segment_ok || b == b'?';
            assert_eq!(
                models_api_upstream(UP, "org/m", Some(&format!("a=x{c}y"))).is_ok(),
                query_ok,
                "query byte {b:#04x}"
            );
        }
        assert!(models_api_upstream(UP, "org/m", Some("a=x/y")).is_ok());
        for bad in [
            "a=%", "a=%4", "a=%4z", "a=%z4", "a=%zz", "a=%%41", "a=é", "a=%41%",
        ] {
            assert_eq!(
                models_api_upstream(UP, "org/m", Some(bad)),
                Err(Refusal::BadPath),
                "{bad}"
            );
        }
        for bad in ["org/%", "org/%4", "org/%4z", "org/%z4", "org/é"] {
            assert_eq!(
                models_api_upstream(UP, bad, None),
                Err(Refusal::BadPath),
                "{bad}"
            );
        }
        for good in ["a=%41", "a=%4a%4A", "a=x&b=%2F"] {
            assert!(
                models_api_upstream(UP, "org/m", Some(good)).is_ok(),
                "{good}"
            );
        }
    }
}

#[cfg(test)]
mod url_fold {
    //! A file or metadata request holding a byte the upstream URL drops or cuts at (`%09`, `%0A`,
    //! `%0D`, `%3F`, `%23`) in a part of the repo id, the revision or the file name is refused with
    //! a 400 before curation and the upstream. The Hub's own name rule (`huggingface_hub` 1.15.0,
    //! `utils/_validators.py`) is `[\w\-.]`; the ASCII part of it is what a repo id may hold.
    use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};

    fn hf_proxy(cfg: &mut crate::config::Config, up: &str) {
        cfg.hf.enabled = true;
        cfg.hf.proxy = Some(up.to_string());
    }

    /// The control bytes the URL parser drops: refused in every part of a request. `?` and `#` in a
    /// file name or a revision are not here: the upstream URL keeps the client's escape (see
    /// `number_sign_and_question_mark_in_a_file_or_revision_go_upstream_escaped`).
    const CONTROLS: [&str; 3] = ["%09", "%0A", "%0D"];

    #[tokio::test]
    async fn file_request_with_a_smuggled_byte_is_refused() {
        let mut uris = Vec::new();
        for s in SMUGGLED {
            uris.push(format!("/hf/ev{s}il/repo/resolve/main/model.bin"));
            uris.push(format!("/hf/org/rep{s}o/resolve/main/model.bin"));
            uris.push(format!("/hf/gpt{s}2/resolve/main/model.bin"));
        }
        for s in CONTROLS {
            uris.push(format!("/hf/org/repo/resolve/ma{s}in/model.bin"));
            uris.push(format!("/hf/org/repo/resolve/main/mo{s}del.bin"));
        }
        // Not control bytes: only the repo id's name bytes refuse them.
        uris.push("/hf/org/re!po/resolve/main/model.bin".to_string());
        uris.push("/hf/org/re+po/resolve/main/model.bin".to_string());
        uris.push("/hf/org/re%25po/resolve/main/model.bin".to_string());
        assert_refused("hf file", &uris, hf_proxy).await;
    }

    #[tokio::test]
    async fn metadata_request_with_a_smuggled_byte_is_refused() {
        let mut uris = Vec::new();
        for s in SMUGGLED {
            uris.push(format!("/hf/api/models/ev{s}il/repo"));
            uris.push(format!("/hf/api/models/org/rep{s}o"));
        }
        for s in CONTROLS {
            uris.push(format!("/hf/api/models/org/repo/tree/ma{s}in/dir"));
            uris.push(format!("/hf/api/models/org/repo/revision/mai{s}n"));
        }
        assert_refused("hf metadata", &uris, hf_proxy).await;
    }

    /// `#` and `?` in a file name or a revision are sent as the client encoded them, so the Hub
    /// gets the same escape and resolves the file the client asked for: the URL parser never cuts
    /// there.
    #[tokio::test]
    async fn number_sign_and_question_mark_in_a_file_or_revision_go_upstream_escaped() {
        use crate::test_helpers::{
            answering_upstream, create_test_context_with_config, send, upstream_paths,
        };
        use axum::http::{Method, StatusCode};
        for (uri, escaped) in [
            (
                "/hf/org/repo/resolve/main/model%231.bin",
                "/org/repo/resolve/main/model%231.bin",
            ),
            (
                "/hf/org/repo/resolve/main/model%3F1.bin",
                "/org/repo/resolve/main/model%3F1.bin",
            ),
            (
                "/hf/org/repo/resolve/release%231/model.bin",
                "/org/repo/resolve/release%231/model.bin",
            ),
        ] {
            let up = answering_upstream().await;
            let ctx = create_test_context_with_config(|cfg| hf_proxy(cfg, &up.uri()));
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_ne!(resp.status(), StatusCode::BAD_REQUEST, "{uri} refused");
            let asked = upstream_paths(&up).await;
            assert_eq!(asked.first().map(String::as_str), Some(escaped), "{uri}");
        }
    }

    #[tokio::test]
    async fn legitimate_file_request_still_reaches_upstream() {
        assert_served_upstream("hf", "/hf/org/my-repo_2.x/resolve/main/model.bin", hf_proxy).await;
    }
}
