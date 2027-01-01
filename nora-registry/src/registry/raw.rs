// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::auth::{enforce_namespace_scope, NamespaceAuthority};
use crate::circuit_breaker::BreakerScope;
use crate::config::{RepoProxyEntry, UpstreamAuth};
use crate::proxy_coalesce::{Flight, Lease};
use crate::registry::spool::{spool_follower, write_spool, SpoolFile, SpoolStatus, Unspooled};
use crate::registry::{
    content_length, method_not_allowed, proxied_repo_conflict, proxy_fetch_response,
    sha256_of_file, stream_body_to_file, stream_temp_dir, On429, ProxyError, StreamOutcome,
    TempFileGuard, UpstreamMiss,
};
use crate::validation::validate_storage_key;
use crate::AppState;
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Router,
};
use futures::future::{FutureExt, Shared};
use nora_registry::verified::verify_while_streaming;
use tokio::sync::{oneshot, watch};

/// Build the storage key for a Raw artifact at request-relative `path`.
///
/// Single source of truth for the `raw/<path>` layout so the handlers here and
/// `nora import` (review R7, contract `import-key-format-equals-handler-key-format`)
/// produce byte-identical keys that GC/retention/UI browse walk as strings.
pub(crate) fn storage_key(path: &str) -> String {
    format!("raw/{path}")
}

/// Internal prefix holding the sha-256 each proxied path had at its first download.
pub(crate) const PIN_RECORD_PREFIX: &str = ".nora-proxy-pins/raw/";

/// The record of `path`, named by the sha-256 of the path: one flat folder, so on local storage
/// the record of `a` (a file) cannot block the record of `a/b` (a folder).
pub(crate) fn pin_record_key(path: &str) -> String {
    use sha2::Digest;
    format!(
        "{PIN_RECORD_PREFIX}{}",
        hex::encode(sha2::Sha256::digest(path.as_bytes()))
    )
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/raw/-/reindex", post(reindex)).route(
        "/raw/{*path}",
        get(download)
            .put(upload)
            .delete(delete_file)
            .head(check_exists)
            .fallback(|| async { method_not_allowed("GET, PUT, DELETE, HEAD") }),
    )
}

/// Invalidate the raw index so it rebuilds on next read.
/// Useful after uploading files directly to S3/storage bypassing the API.
async fn reindex(State(state): State<AppState>) -> Response {
    if !state.config.raw.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    state.repo_index.invalidate("raw");
    tracing::info!("raw index invalidated via API");
    StatusCode::OK.into_response()
}

/// The upstream of a path under a `[raw.proxies]` prefix, and the path below that prefix.
pub(crate) fn proxied<'a>(
    state: &'a AppState,
    path: &'a str,
) -> Option<(&'a RepoProxyEntry, &'a str)> {
    let (prefix, rest) = path.split_once('/')?;
    let entry = state.config.raw.proxies.get(prefix)?;
    (!rest.is_empty()).then_some((entry, rest))
}

/// The upstream URL of `rest`: `base` with each segment of `rest` appended, so a `?`, `#` or `%`
/// in the request path is a byte of a segment and cannot end or change the URL. The URL parser
/// drops a tab or line break from a segment rather than encode it, so a control byte is refused.
/// The path of `base` is kept; no query is sent.
fn upstream_url(base: &str, rest: &str) -> Option<reqwest::Url> {
    if rest.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let mut url = reqwest::Url::parse(base).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .extend(rest.split('/'));
    Some(url)
}

/// How a served download is counted.
#[derive(Clone, Copy)]
enum Pull {
    /// A hosted file.
    Local,
    /// A file under a proxied prefix, already stored.
    CacheHit,
    /// A file under a proxied prefix, fetched from the upstream for this request.
    ProxyFetch,
}

impl Pull {
    fn record(self, state: &AppState, path: String) {
        let (action, source, audit) = match self {
            Pull::Local => (ActionType::Pull, "LOCAL", "pull"),
            Pull::CacheHit => {
                state.metrics.record_cache_hit("raw");
                (ActionType::CacheHit, "CACHE", "cache_hit")
            }
            Pull::ProxyFetch => {
                state.metrics.record_cache_miss("raw");
                (ActionType::ProxyFetch, "PROXY", "proxy_fetch")
            }
        };
        state.metrics.record_download("raw");
        state.activity.push(ActivityEntry::new(
            action,
            path,
            crate::registry_type::RegistryType::Raw,
            source,
        ));
        state
            .audit
            .log(AuditEntry::new(audit, "proxy", "", "raw", ""));
    }
}

/// What [`raw_gate`] learned about the stored file while deciding.
enum RawSnapshot {
    /// The file is in an internal namespace: storage was not asked, and no upstream may be.
    Internal,
    /// The decision needed no release date: storage was not asked.
    NotRead,
    /// The decision read the file's date, and `stat` found nothing — absent, or the call failed.
    /// The file is not opened in this request: the decision was made without its date.
    Missing,
    /// The decision read this metadata; a HEAD describes the file by it.
    Meta(crate::storage::FileMeta),
}

/// The curation decision for the raw file at `path` (storage key `key`), made once for GET
/// (`download`) and HEAD (`check_exists`), so HEAD never tells more about a file than GET would
/// serve (#1368). `Err(refusal)` when curation refuses it.
///
/// One version of the curation config decides, and storage is asked at most once: not at all
/// when the decision needs no release date (a refusal by name reads nothing), else one `stat`,
/// whose metadata is the file's description for HEAD.
///
/// Raw files are treated as name=path, no version, publish date = the stored mtime. #733: an
/// internal-namespace file is operator-owned — curation is skipped and the local copy served; a
/// missing one 404s, and the upstream of a proxied prefix is never asked for it.
async fn raw_gate(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    path: &str,
    key: &str,
) -> Result<RawSnapshot, Response> {
    use crate::curation::{RegistryType, RequestVersion};
    let rc = state.curation_snapshot();
    let engine = &rc.curation_engine;
    if crate::curation::is_internal_namespace(engine, RegistryType::Raw, path) {
        return Ok(RawSnapshot::Internal);
    }
    let needs_date = crate::curation::download_needs_release_date(
        engine,
        rc.bypass(),
        headers,
        RegistryType::Raw,
        path,
        RequestVersion::Unspecified,
    );
    let snapshot = if needs_date {
        match state.storage.stat(key).await {
            Some(meta) => RawSnapshot::Meta(meta),
            None => RawSnapshot::Missing,
        }
    } else {
        RawSnapshot::NotRead
    };
    let publish_date = match &snapshot {
        RawSnapshot::Meta(meta) => Some(crate::curation::publish_date_of(meta)),
        RawSnapshot::Internal | RawSnapshot::NotRead | RawSnapshot::Missing => None,
    };
    match crate::curation::check_download(
        engine,
        rc.bypass(),
        headers,
        RegistryType::Raw,
        path,
        RequestVersion::Unspecified,
        publish_date,
    ) {
        Some(refusal) => Err(refusal),
        None => Ok(snapshot),
    }
}

async fn download(
    State(state): State<AppState>,
    Path(path): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !state.config.raw.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }

    let key = storage_key(&path);
    if validate_storage_key(&key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Curation check — the same decision as HEAD (#1368), in `raw_gate`. #733: an
    // internal-namespace file is operator-owned — curation is skipped and the local copy served;
    // the upstream of a proxied prefix is never asked for one, so a missing one 404s.
    let upstream = proxied(&state, &path);
    let internal = match raw_gate(&state, &headers, &path, &key).await {
        Err(refusal) => return refusal,
        Ok(RawSnapshot::Internal) => true,
        // A hosted file decided without its date because none could be read: not opened now
        // (#1368). Under a proxied prefix the file is fetched below, as a first download is.
        Ok(RawSnapshot::Missing) if upstream.is_none() => {
            return StatusCode::NOT_FOUND.into_response()
        }
        Ok(RawSnapshot::Missing | RawSnapshot::NotRead | RawSnapshot::Meta(_)) => false,
    };

    let pull = match upstream {
        Some(_) => Pull::CacheHit,
        None => Pull::Local,
    };
    match state.storage.get_reader(&key).await {
        Ok(stored) => serve(&state, &key, path, &headers, stored, pull).await,
        Err(crate::storage::StorageError::NotFound) => match upstream {
            Some((entry, rest)) if !internal => {
                pull_through(&state, &key, &path, &headers, (entry, rest)).await
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        },
        Err(e) => {
            tracing::error!(error = %e, key = %key, "Failed to read raw artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// What a request on a running download needs of it.
#[derive(Clone)]
pub(crate) struct RawFill {
    spool: std::path::PathBuf,
    progress: watch::Receiver<SpoolStatus>,
    content_length: Option<u64>,
    release: Release,
    stored: Shared<oneshot::Receiver<Result<(), Refusal>>>,
}

/// When a byte of a download may go out.
#[derive(Clone, Copy)]
enum Release {
    /// The path has no recorded sha-256: as it comes.
    AsItComes,
    /// The path has one, and a streamed 200 cannot become the refusal of a file that differs from
    /// it: once the file is stored.
    OnceStored,
}

/// The part of a download that only the request that opened it has.
struct Download {
    response: reqwest::Response,
    spool: SpoolFile,
    follower: tokio::fs::File,
    progress: watch::Sender<SpoolStatus>,
    stored: oneshot::Sender<Result<(), Refusal>>,
}

/// What parallel first requests for one file share.
#[derive(Clone)]
pub(crate) enum RawAnswer {
    Fill(RawFill),
    Stored,
    Refused(Refusal),
}

/// Answer a file under a proxied prefix that is not stored. Parallel requests share one download
/// while `server.proxy_coalesce` is on, its refusal included. The body follows the download; a
/// `Range`, or a path with a recorded sha-256, waits until the file is stored.
async fn pull_through(
    state: &AppState,
    key: &str,
    path: &str,
    headers: &axum::http::HeaderMap,
    upstream: (&RepoProxyEntry, &str),
) -> Response {
    let asked = ask(state, key, path, upstream);
    let flight = if state.config.server.proxy_coalesce {
        let budget = crate::proxy_coalesce::follower_budget(state.config.raw.proxy_timeout);
        state
            .raw_fills
            .leased(key, "raw", budget, || async { Some(asked.await) })
            .await
    } else {
        let (value, own) = asked.await;
        Some(Flight::Alone { value, own })
    };
    let (answer, follower) = match flight {
        Some(Flight::Leader { value, own, lease }) => {
            let follower = own.map(|own| spawn_fill(state, key, path, own, Some(lease)));
            (value, follower)
        }
        Some(Flight::Alone { value, own }) => {
            let follower = own.map(|own| spawn_fill(state, key, path, own, None));
            (value, follower)
        }
        Some(Flight::Follower(RawAnswer::Fill(fill))) => {
            // An open handle survives the spool's later move into storage or its removal.
            let follower = tokio::fs::File::open(&fill.spool).await.ok();
            (RawAnswer::Fill(fill), follower)
        }
        Some(Flight::Follower(answer)) => (answer, None),
        None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let whole = !headers.contains_key(header::RANGE);
    let stored = match (answer, follower) {
        (RawAnswer::Refused(refusal), _) => Err(refusal),
        (RawAnswer::Stored, _) => Ok(Pull::CacheHit),
        (RawAnswer::Fill(fill), Some(follower))
            if whole && matches!(fill.release, Release::AsItComes) =>
        {
            Pull::ProxyFetch.record(state, path.to_string());
            return streamed(state, key, follower, fill);
        }
        (RawAnswer::Fill(fill), _) => fill
            .stored
            .await
            .unwrap_or(Err(Refusal::Store))
            .map(|()| Pull::ProxyFetch),
    };
    let pull = match stored {
        Ok(pull) => pull,
        Err(refusal) => return refusal.response(path),
    };
    match state.storage.get_reader(key).await {
        Ok(stored) => serve(state, key, path.to_string(), headers, stored, pull).await,
        Err(e) => {
            tracing::error!(error = %e, key = %key, "Failed to read fetched raw artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Open the download of the file at `key`, unless one that ended after this request looked in
/// storage left the file there.
async fn ask(
    state: &AppState,
    key: &str,
    path: &str,
    upstream: (&RepoProxyEntry, &str),
) -> (RawAnswer, Option<Download>) {
    if state.storage.stat(key).await.is_some() {
        return (RawAnswer::Stored, None);
    }
    match open_download(state, key, path, upstream).await {
        Ok((fill, download)) => (RawAnswer::Fill(fill), Some(download)),
        Err(refusal) => (RawAnswer::Refused(refusal), None),
    }
}

/// Why a download stored nothing: shared with the requests that waited for it, each of which
/// builds its own response.
#[derive(Clone)]
pub(crate) enum Refusal {
    BadUrl,
    TooLarge { limit: u64 },
    Upstream(UpstreamMiss),
    TempFile,
    HashDiffers { recorded: String, upstream: String },
    NameTaken,
    Store,
    Record,
}

impl Refusal {
    fn response(&self, path: &str) -> Response {
        match self {
            Refusal::BadUrl => StatusCode::BAD_REQUEST.into_response(),
            Refusal::TooLarge { limit } => (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("Upstream file is larger than raw.max_file_size ({limit} bytes)"),
            )
                .into_response(),
            Refusal::Upstream(miss) => miss.response("raw", path),
            Refusal::HashDiffers { recorded, upstream } => (
                StatusCode::BAD_GATEWAY,
                format!(
                    "The upstream file {path} differs from the recorded sha-256 {recorded} (upstream: {upstream}); nothing was stored. An administrator clears the record with POST /api/v1/admin/raw/unpin?path={path}"
                ),
            )
                .into_response(),
            Refusal::NameTaken => (
                StatusCode::CONFLICT,
                format!("Other files already use the name {path}"),
            )
                .into_response(),
            Refusal::TempFile | Refusal::Store | Refusal::Record => {
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}

/// Ask the upstream for the file at `path` and create the spool its body goes into. Nothing is
/// opened when the upstream fails or declares a file above `raw.max_file_size`.
async fn open_download(
    state: &AppState,
    key: &str,
    path: &str,
    upstream: (&RepoProxyEntry, &str),
) -> Result<(RawFill, Download), Refusal> {
    let release = match recorded_sha256(state, path).await? {
        Some(_) => Release::OnceStored,
        None => Release::AsItComes,
    };
    let response = ask_upstream(state, &reqwest::Method::GET, path, upstream).await?;
    let content_length = response.content_length();
    hold_to_size_limit(state, key, content_length)?;
    let spool = SpoolFile::create(&stream_temp_dir(&state.config.storage.path))
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "Failed to write raw upstream temp file");
            Refusal::TempFile
        })?;
    let follower = spool.follower().await.map_err(|e| {
        tracing::error!(error = %e, "Failed to open raw upstream temp file");
        Refusal::TempFile
    })?;
    let (progress, status) = watch::channel(SpoolStatus::default());
    let (stored, outcome) = oneshot::channel();
    let fill = RawFill {
        spool: spool.path.clone(),
        progress: status,
        content_length,
        release,
        stored: outcome.shared(),
    };
    let download = Download {
        response,
        spool,
        follower,
        progress,
        stored,
    };
    Ok((fill, download))
}

/// The upstream's response to a `method` request of the file at `path`, which is `rest` there.
async fn ask_upstream(
    state: &AppState,
    method: &reqwest::Method,
    path: &str,
    (entry, rest): (&RepoProxyEntry, &str),
) -> Result<reqwest::Response, Refusal> {
    let url = upstream_url(entry.url(), rest).ok_or(Refusal::BadUrl)?;
    // The breaker is the prefix's own, named by the prefix: its key is a `/metrics` label.
    let prefix = path.split_once('/').map_or(path, |(prefix, _)| prefix);
    proxy_fetch_response(
        &state.http_client,
        (method, url.as_str()),
        (
            std::time::Duration::from_secs(state.config.raw.proxy_timeout),
            On429::RateLimited,
        ),
        entry.auth().map(UpstreamAuth::Basic),
        (
            &state.circuit_breaker,
            BreakerScope::named(crate::registry_type::RegistryType::Raw, prefix),
        ),
    )
    .await
    .map_err(|e| Refusal::Upstream(UpstreamMiss::of(&e)))
}

/// Refuse an upstream file whose declared length is above `raw.max_file_size`.
fn hold_to_size_limit(state: &AppState, key: &str, declared: Option<u64>) -> Result<(), Refusal> {
    let limit = state.config.raw.max_file_size;
    match declared {
        Some(len) if len > limit => Err(too_large(key, limit)),
        Some(_) | None => Ok(()),
    }
}

fn too_large(key: &str, limit: u64) -> Refusal {
    tracing::warn!(registry = "raw", key = %key, limit, "upstream file exceeds raw.max_file_size, not stored");
    Refusal::TooLarge { limit }
}

/// Start the task that downloads and stores the file, and hand back the read handle of the
/// request that opened the download. The task is detached, so a client that goes away does not
/// stop it, and counted as a cache write, so a stop of the server waits for it. It holds `lease`,
/// so a request that comes before the file is stored joins it.
fn spawn_fill(
    state: &AppState,
    key: &str,
    path: &str,
    download: Download,
    lease: Option<Lease<RawAnswer>>,
) -> tokio::fs::File {
    let Download {
        response,
        spool,
        follower,
        progress,
        stored,
    } = download;
    let writes = state.cache_writes.clone();
    let (state, key, path) = (state.clone(), key.to_string(), path.to_string());
    writes.spawn("raw", async move {
        let filled = fill(&state, &key, &path, (response, spool), &progress).await;
        // Released before the responses on a failed download end, which they do when `progress`
        // is dropped: a client that asks again then opens a new download.
        drop(lease);
        let _ = stored.send(filled);
    });
    follower
}

/// Write the upstream file into its spool, then store it at `key`, unless another request stored
/// it first. Nothing is stored when the body breaks off, the file is above `raw.max_file_size`,
/// or its sha-256 differs from the one recorded at the first download of `path`.
async fn fill(
    state: &AppState,
    key: &str,
    path: &str,
    (response, spool): (reqwest::Response, SpoolFile),
    progress: &watch::Sender<SpoolStatus>,
) -> Result<(), Refusal> {
    let SpoolFile {
        path: temp_path,
        file,
        mut guard,
    } = spool;
    let limit = state.config.raw.max_file_size;
    let sha256 = match write_spool(response, file, limit, Some(progress)).await {
        Ok(sha256) => sha256,
        Err(Unspooled::TooLarge) => return Err(too_large(key, limit)),
        Err(Unspooled::Upstream(e)) => {
            tracing::warn!(error = %e, key = %key, "Raw upstream download broke off, not stored");
            return Err(Refusal::Upstream(UpstreamMiss::of(&ProxyError::Network(
                e.to_string(),
            ))));
        }
        Err(Unspooled::Disk(e)) => {
            tracing::error!(error = %e, "Failed to write raw upstream temp file");
            return Err(Refusal::TempFile);
        }
    };
    progress.send_modify(|s| s.done = Some(Ok(())));

    let lock = state.publish_lock(key);
    let _guard = lock.lock().await;
    if state.storage.stat(key).await.is_some() {
        return Ok(());
    }
    hold_to_recorded_sha256(state, path, &sha256).await?;
    match state
        .storage
        .put_from_path(key, &temp_path, Some(&sha256))
        .await
    {
        Ok(()) => {
            guard.disarm();
            state.repo_index.invalidate("raw");
            Ok(())
        }
        Err(e) if name_taken(&e) => {
            tracing::warn!(key = %key, "other files already use the name, raw upstream file not stored");
            Err(Refusal::NameTaken)
        }
        Err(e) => {
            tracing::error!(error = %e, key = %key, "Failed to store raw upstream file");
            Err(Refusal::Store)
        }
    }
}

/// The response whose body follows a running download from its first byte. The sha-256 is not
/// known yet, so there is no `ETag`.
fn streamed(state: &AppState, key: &str, follower: tokio::fs::File, fill: RawFill) -> Response {
    // Past `raw.proxy_timeout`, which ends the download itself.
    let stall = std::time::Duration::from_secs(state.config.raw.proxy_timeout + 30);
    let mut builder = whole_file(state, key);
    if let Some(len) = fill.content_length {
        builder = builder.header(header::CONTENT_LENGTH, len);
    }
    builder
        .body(nora_registry::verified::open_world_stream_body(
            spool_follower(follower, fill.progress, 0, stall),
        ))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Refuse an upstream file of `path` whose sha-256 is not the one recorded at its first
/// download; record `sha256` when there is no record.
async fn hold_to_recorded_sha256(
    state: &AppState,
    path: &str,
    sha256: &str,
) -> Result<(), Refusal> {
    match recorded_sha256(state, path).await? {
        Some(recorded) if recorded == sha256.as_bytes() => Ok(()),
        Some(recorded) => {
            let recorded = String::from_utf8_lossy(&recorded).into_owned();
            tracing::error!(path = %path, recorded = %recorded, upstream = %sha256, "upstream raw file differs from the recorded sha-256, not stored");
            Err(Refusal::HashDiffers {
                recorded,
                upstream: sha256.to_string(),
            })
        }
        None => {
            let record = pin_record_key(path);
            state
                .storage
                .put(&record, sha256.as_bytes())
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, key = %record, "Failed to record the sha-256 of a raw upstream file");
                    Refusal::Record
                })
        }
    }
}

/// The sha-256 `path` had at its first download; `None` before that download.
async fn recorded_sha256(
    state: &AppState,
    path: &str,
) -> Result<Option<axum::body::Bytes>, Refusal> {
    let record = pin_record_key(path);
    match state.storage.get(&record).await {
        Ok(recorded) => Ok(Some(recorded)),
        Err(crate::storage::StorageError::NotFound) => Ok(None),
        Err(e) => {
            tracing::error!(error = %e, key = %record, "Failed to read the recorded sha-256 of a raw upstream file");
            Err(Refusal::Record)
        }
    }
}

/// Serve a stored file: `If-None-Match`, `Range` / `If-Range`, the streamed pin check and the
/// download safety headers, counted as `pull`.
async fn serve(
    state: &AppState,
    key: &str,
    path: String,
    headers: &axum::http::HeaderMap,
    (len, pin, reader): (
        u64,
        Option<String>,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    ),
    pull: Pull,
) -> Response {
    // Streamed serve with STREAMING integrity verification. The buffered
    // `get_verified` gate would hold the whole object in memory — unusable for
    // multi-GB artifacts — so raw hashes the stream as it is served and
    // compares against the recorded pin at EOF. On a mismatch the body is
    // aborted BEFORE its final frame: the client observes a connection error /
    // Content-Length shortfall instead of a completed corrupt download —
    // fail-closed, in streaming form. A key with no pin is served without a
    // cryptographic check, exactly like the buffered gate's `Unpinned` arm.
    //
    // The pin comes back with the reader, so bytes and pin are one object
    // version and one backend round-trip.

    // Conditional GET — If-None-Match
    if let (Some(inm), Some(stored_hash)) = (
        headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok()),
        pin.as_deref(),
    ) {
        let etag_val = format!("\"{}\"", stored_hash);
        if inm.trim() == etag_val || inm.trim() == "*" {
            return (StatusCode::NOT_MODIFIED, [(header::ETAG, etag_val)]).into_response();
        }
    }

    let content_type = guess_content_type(key);
    let etag = pin.as_ref().map(|h| format!("\"{}\"", h));

    // Range request: 206 Partial Content, or 416 when the client asks past
    // the end. A partial body cannot be hashed, so a ranged serve skips the
    // streaming pin check below and relies on the client's own checksum —
    // the precedent docker set in #657.
    //
    // Raw objects are overwritable, so a resumed range against a replaced
    // object would splice two versions together: an `If-Range` that no
    // longer matches the current ETag falls through to the full 200.
    let if_range_matches = match headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) {
        Some(v) => etag.as_deref() == Some(v.trim()),
        None => true,
    };
    if if_range_matches {
        let mut extra = vec![(
            header::CACHE_CONTROL,
            state.config.raw.cache_control.clone(),
        )];
        for (name, value) in download_safety_headers() {
            extra.push((name, value.to_string()));
        }
        if let Some(tag) = etag {
            extra.push((header::ETAG, tag));
        }
        // A raw client checks no digest of its own, so a range of a pinned file is sent only
        // once the whole file passed its pin (GHSA-x5jx-6r5j-hjj9).
        let ranged = match pin.as_deref() {
            Some(pin) => {
                crate::registry::range::verified_range_response(
                    &state.storage,
                    "raw",
                    (key, &stream_temp_dir(&state.config.storage.path)),
                    headers,
                    (len, pin),
                    content_type,
                    &extra,
                )
                .await
            }
            None => {
                crate::registry::range::range_response_of(
                    &state.storage,
                    &[key],
                    headers,
                    len,
                    None,
                    content_type,
                    &extra,
                )
                .await
            }
        };
        if let Some(response) = ranged {
            if response.status() == StatusCode::PARTIAL_CONTENT {
                state.metrics.record_download("raw");
            }
            return response;
        }
    }

    pull.record(state, path);

    let mut builder = whole_file(state, key).header(header::CONTENT_LENGTH, len.to_string());
    if let Some(ref hash) = pin {
        builder = builder.header(header::ETAG, format!("\"{}\"", hash));
    }
    builder
        .body(nora_registry::verified::stream_body(
            verify_while_streaming(reader, pin, key.to_string()),
        ))
        .expect("valid response")
        .into_response()
}

/// A 200 with the headers each whole file under `key` is served with.
fn whole_file(state: &AppState, key: &str) -> axum::http::response::Builder {
    let mut builder = axum::http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, guess_content_type(key))
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, &state.config.raw.cache_control);
    for (name, value) in download_safety_headers() {
        builder = builder.header(name, value);
    }
    builder
}

/// Verify an RFC 9530 `Repr-Digest` header against the server-computed sha-256.
///
/// The header gates the commit but never sets the pin, so the stored pin is
/// always the hash of the bytes the server received. A header without a
/// sha-256 entry is rejected rather than ignored: a client that asked for
/// verification must not get a silent skip.
fn verify_repr_digest(headers: &axum::http::HeaderMap, computed: &str) -> Option<Response> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let value = headers.get("repr-digest").and_then(|v| v.to_str().ok())?;
    // Last sha-256 entry wins, per structured-field dictionary semantics.
    let Some(b64) = value
        .split(',')
        .filter_map(|e| e.trim().strip_prefix("sha-256=:")?.strip_suffix(':'))
        .next_back()
    else {
        return Some(
            (
                StatusCode::BAD_REQUEST,
                "Repr-Digest must carry a sha-256 entry: sha-256=:BASE64:",
            )
                .into_response(),
        );
    };
    let declared = match STANDARD.decode(b64) {
        Ok(bytes) => hex::encode(bytes),
        Err(_) => {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    "Repr-Digest sha-256 value is not valid base64",
                )
                    .into_response(),
            )
        }
    };
    if declared != computed {
        return Some(
            (
                StatusCode::BAD_REQUEST,
                format!(
                    "Repr-Digest mismatch: declared sha-256 {declared}, body hashes to {computed}"
                ),
            )
                .into_response(),
        );
    }
    None
}

async fn upload(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Response {
    if !state.config.raw.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if proxied(&state, &path).is_some() {
        return proxied_repo_conflict();
    }

    let key = storage_key(&path);
    if validate_storage_key(&key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Enforce OIDC namespace_scope on the artifact coordinate (#583).
    if enforce_namespace_scope(&authority, &path).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }

    if !path.is_ascii() {
        return (
            StatusCode::BAD_REQUEST,
            "Path must contain only ASCII characters",
        )
            .into_response();
    }

    let too_large = || {
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "File too large. Max size: {} bytes",
                state.config.raw.max_file_size
            ),
        )
            .into_response()
    };
    // Fast-reject an oversized declared length before reading any body bytes.
    if content_length(&headers).is_some_and(|len| len > state.config.raw.max_file_size) {
        return too_large();
    }

    // Stream the body to a temp file on the storage filesystem — the body is
    // never held in memory, so uploads are bounded by disk, not RAM, and the
    // local backend's put_from_path commits by rename (no copy). The size cap
    // is enforced incrementally as frames arrive. Streamed BEFORE taking the
    // publish lock so a slow client cannot hold the key's lock for the
    // duration of a multi-GB transfer.
    let temp_dir = stream_temp_dir(&state.config.storage.path);
    let temp_path = temp_dir.join(uuid::Uuid::new_v4().to_string());
    let mut temp_guard = TempFileGuard::new(temp_path.clone());
    let mut file = match tokio::fs::File::create(&temp_path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "Failed to create raw upload temp file");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match stream_body_to_file(body, &mut file, state.config.raw.max_file_size).await {
        StreamOutcome::Ok(_) => {}
        StreamOutcome::TooLarge => return too_large(),
        StreamOutcome::ClientGone => {
            return (StatusCode::BAD_REQUEST, "Request body stream ended early").into_response()
        }
        StreamOutcome::Io(e) => {
            tracing::error!(error = %e, "Failed to write raw upload temp file");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    drop(file);
    // Hash the streamed file for the integrity pin (drives the ETag flows).
    let sha256 = match sha256_of_file(&temp_path).await {
        Ok(h) => h,
        Err(e) => {
            tracing::error!(error = %e, "Failed to hash raw upload temp file");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    if let Some(resp) = verify_repr_digest(&headers, &sha256) {
        return resp;
    }

    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());
    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;

    let file_exists = state.storage.stat(&key).await.is_some();

    match (file_exists, if_none_match.as_deref(), if_match.as_deref()) {
        // No conditional headers, file exists → idempotent success if the
        // uploaded bytes match what's stored (#1036: object-storage clients
        // retry uploads after a partial transfer, and a retry of identical
        // bytes must not be a hard failure); 409 otherwise (backward compat,
        // immutability preserved for genuinely different content).
        (true, None, None) => {
            if let Some(hash) = state.storage.pin(&key).await {
                if hash == sha256 {
                    return do_overwrite(
                        &state,
                        &key,
                        &path,
                        &temp_path,
                        &sha256,
                        &mut temp_guard,
                        crate::auth::audit_actor(&user),
                    )
                    .await;
                }
            }
            return (
                StatusCode::CONFLICT,
                format!("File already exists: {}", path),
            )
                .into_response();
        }

        // No conditional headers, file doesn't exist → create
        (false, None, None) => {
            // fall through to create
        }

        // If-None-Match: * → create only if not exists
        (true, Some("*"), _) => {
            return (StatusCode::PRECONDITION_FAILED, "Resource already exists").into_response();
        }
        (false, Some("*"), _) => {
            // fall through to create
        }

        // If-None-Match with a specific ETag value (not useful for PUT, but handle gracefully)
        (_, Some(_), None) => {
            // Non-* If-None-Match on PUT: not meaningful per RFC 9110, reject
            return (
                StatusCode::BAD_REQUEST,
                "If-None-Match on PUT only supports * value",
            )
                .into_response();
        }

        // If-Match: * → update only if resource exists
        (true, _, Some("*")) => {
            return do_overwrite(
                &state,
                &key,
                &path,
                &temp_path,
                &sha256,
                &mut temp_guard,
                crate::auth::audit_actor(&user),
            )
            .await;
        }
        (false, _, Some("*")) => {
            return (StatusCode::PRECONDITION_FAILED, "Resource does not exist").into_response();
        }

        // If-Match: "<etag>" → update only if ETag matches
        (true, _, Some(etag)) => {
            match state.storage.pin(&key).await {
                Some(hash) => {
                    let expected = format!("\"{}\"", hash);
                    if etag == expected {
                        return do_overwrite(
                            &state,
                            &key,
                            &path,
                            &temp_path,
                            &sha256,
                            &mut temp_guard,
                            crate::auth::audit_actor(&user),
                        )
                        .await;
                    }
                    return (StatusCode::PRECONDITION_FAILED, "ETag mismatch").into_response();
                }
                None => {
                    // Stored before pins existed — nothing to compare against.
                    return (
                        StatusCode::PRECONDITION_FAILED,
                        "ETag not available for this resource",
                    )
                        .into_response();
                }
            }
        }
        (false, _, Some(_)) => {
            return (StatusCode::PRECONDITION_FAILED, "Resource does not exist").into_response();
        }
    }

    // Create new file — commit the streamed temp (rename on the local backend).
    //
    // Answers 200, not 201 (#1039): `raw` is the surface object-storage clients reach
    // for, and they read anything but 200 as a failure. Lake 5.0.0 aborts an upload with
    // `error: failed to upload artifact, error 201` while the object is in fact stored —
    // the worst shape of a failure. S3's own PutObject answers 200, so one success code
    // for every raw PUT (create, If-Match overwrite, re-PUT of identical bytes) is both
    // what such a client expects and simpler to document.
    match state
        .storage
        .put_from_path(&key, &temp_path, Some(&sha256))
        .await
    {
        Ok(()) => {
            temp_guard.disarm();
            state.metrics.record_upload("raw");
            state.audit.log(AuditEntry::new(
                "push",
                crate::auth::audit_actor(&user),
                &path,
                "raw",
                "",
            ));
            state.activity.push(ActivityEntry::new(
                ActionType::Push,
                path,
                crate::registry_type::RegistryType::Raw,
                "LOCAL",
            ));
            state.repo_index.invalidate("raw");
            StatusCode::OK.into_response()
        }
        Err(e) => {
            if name_taken(&e) {
                return (
                    StatusCode::CONFLICT,
                    format!("Other files already use the name {path}"),
                )
                    .into_response();
            }
            tracing::error!(error = %e, key = %key, "Failed to store raw artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Whether a raw write failed because the local store already uses the name the other way
/// round — a directory at the key, or a file at a parent name: that is a taken name (409),
/// any other failure stays 500. Only the local backend reports it; an object store holds
/// both names.
fn name_taken(err: &crate::storage::StorageError) -> bool {
    matches!(err, crate::storage::StorageError::Io(e)
        if e.get_ref().is_some_and(|inner| inner.is::<crate::storage::NameTaken>()))
}

/// Overwrite an existing file (conditional PUT with `If-Match`).
async fn do_overwrite(
    state: &AppState,
    key: &str,
    path: &str,
    temp_path: &std::path::Path,
    sha256: &str,
    temp_guard: &mut TempFileGuard,
    actor: &str,
) -> Response {
    // put_from_path overwrites in place on both backends, avoiding the 404
    // window that delete-then-put created for concurrent readers.
    match state
        .storage
        .put_from_path(key, temp_path, Some(sha256))
        .await
    {
        Ok(()) => {
            temp_guard.disarm();
            state.metrics.record_upload("raw");
            state.activity.push(ActivityEntry::new(
                ActionType::Push,
                path.to_string(),
                crate::registry_type::RegistryType::Raw,
                "LOCAL",
            ));
            state
                .audit
                .log(AuditEntry::new("overwrite", actor, path, "raw", ""));
            state.repo_index.invalidate("raw");
            StatusCode::OK.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, key = %key, "Failed to store raw artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn delete_file(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
) -> Response {
    if !state.config.raw.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }

    let key = storage_key(&path);
    if validate_storage_key(&key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Enforce OIDC namespace_scope on the artifact coordinate (#583).
    if enforce_namespace_scope(&authority, &path).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    match state.storage.delete(&key).await {
        Ok(()) => {
            state.audit.log(AuditEntry::new(
                "delete",
                crate::auth::audit_actor(&user),
                &path,
                "raw",
                "",
            ));
            state.repo_index.invalidate("raw");
            StatusCode::NO_CONTENT.into_response()
        }
        Err(crate::storage::StorageError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, key = %key, "Failed to delete raw artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn check_exists(
    State(state): State<AppState>,
    Path(path): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !state.config.raw.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }

    let key = storage_key(&path);
    if validate_storage_key(&key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Same decision as GET, before the file is described (#1368): a refused HEAD is GET's
    // refusal - axum drops the body of a HEAD response and keeps its headers - and says nothing
    // about the file's size, pin or mtime. The file is described by the one `stat` the decision
    // read, or by one `stat` now when it read none. The upstream of a proxied prefix is asked for
    // a file that is not stored, and never for one in an internal namespace.
    let upstream = proxied(&state, &path);
    let (meta, upstream) = match raw_gate(&state, &headers, &path, &key).await {
        Err(refusal) => return refusal,
        Ok(RawSnapshot::Missing) => (None, upstream),
        Ok(RawSnapshot::Meta(meta)) => (Some(meta), upstream),
        Ok(RawSnapshot::NotRead) => (state.storage.stat(&key).await, upstream),
        Ok(RawSnapshot::Internal) => (state.storage.stat(&key).await, None),
    };
    match (meta, upstream) {
        (Some(meta), _) => {
            let mut builder = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, meta.size.to_string())
                .header(header::CONTENT_TYPE, guess_content_type(&key))
                .header(header::CACHE_CONTROL, &state.config.raw.cache_control);
            if let Some(hash) = state.storage.pin(&key).await {
                builder = builder.header(header::ETAG, format!("\"{}\"", hash));
            }
            if meta.modified > 0 {
                builder = builder.header(header::LAST_MODIFIED, format_http_date(meta.modified));
            }
            builder
                .body(axum::body::Body::empty())
                .expect("valid response")
                .into_response()
        }
        (None, Some(upstream)) => upstream_head(&state, &key, &path, upstream)
            .await
            .unwrap_or_else(|refusal| refusal.response(&path)),
        (None, None) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Describe a file under a proxied prefix that is not stored by a `HEAD` of its upstream file.
/// Nothing is stored or recorded.
async fn upstream_head(
    state: &AppState,
    key: &str,
    path: &str,
    upstream: (&RepoProxyEntry, &str),
) -> Result<Response, Refusal> {
    let response = ask_upstream(state, &reqwest::Method::HEAD, path, upstream).await?;
    // `reqwest::Response::content_length` is the size of the body, and a `HEAD` answer has none.
    let declared = content_length(response.headers());
    hold_to_size_limit(state, key, declared)?;
    let mut builder = axum::http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, guess_content_type(key))
        .header(header::CACHE_CONTROL, &state.config.raw.cache_control);
    if let Some(len) = declared {
        builder = builder.header(header::CONTENT_LENGTH, len);
    }
    // A body of no known size: for an empty one the router would declare a length of 0.
    let body = nora_registry::verified::open_world_stream_body(futures::stream::empty());
    Ok(builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()))
}

/// Format a Unix timestamp as an HTTP-date (RFC 7231 §7.1.1.1).
fn format_http_date(timestamp: u64) -> String {
    crate::datetime::UtcTime::from_unix(timestamp as i64, 0)
        .map(crate::datetime::UtcTime::http_date)
        .unwrap_or_default()
}

/// Headers that make a raw download safe to serve: the browser saves the file
/// instead of rendering it, and even a forced render runs nothing.
///
/// Raw stores arbitrary user-uploaded bytes, and `guess_content_type` labels
/// `.html`/`.svg`/`.js` with their active types. Without these a stored file
/// would execute as a page at NORA's own origin, with the viewer's session.
/// `Content-Disposition: attachment` makes the browser download rather than
/// render it (RFC 6266; no filename, so there is no header-injection surface —
/// the browser names it from the URL). `Content-Security-Policy: sandbox` with
/// no tokens is the strongest fallback for anything a client renders anyway:
/// no scripts, no forms, no same-origin. Both paths (full and ranged) carry
/// them, so they cannot drift apart.
fn download_safety_headers() -> [(header::HeaderName, &'static str); 2] {
    [
        (header::CONTENT_DISPOSITION, "attachment"),
        (header::CONTENT_SECURITY_POLICY, "sandbox"),
    ]
}

fn guess_content_type(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext.to_lowercase().as_str() {
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "application/javascript",
        "txt" => "text/plain",
        "md" => "text/markdown",
        "yaml" | "yml" => "application/x-yaml",
        "toml" => "application/toml",
        "tar" => "application/x-tar",
        "gz" | "gzip" => "application/gzip",
        "zip" => "application/zip",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "apk" => "application/vnd.android.package-archive",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Last-Modified` of a raw file, as NORA 1.4.5 wrote it (#1282); no header value for a
    /// date past the calendar.
    #[test]
    fn last_modified_is_the_http_date_it_was() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(1_700_000_000),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
        assert_eq!(
            format_http_date(253_402_300_800),
            "Sat, 01 Jan +10000 00:00:00 GMT"
        );
        assert_eq!(format_http_date(8_210_266_876_800), "");
        assert_eq!(format_http_date(u64::MAX), "Wed, 31 Dec 1969 23:59:59 GMT");
    }

    #[test]
    fn test_guess_content_type_json() {
        assert_eq!(guess_content_type("config.json"), "application/json");
    }

    #[test]
    fn test_guess_content_type_xml() {
        assert_eq!(guess_content_type("data.xml"), "application/xml");
    }

    #[test]
    fn test_guess_content_type_html() {
        assert_eq!(guess_content_type("index.html"), "text/html");
        assert_eq!(guess_content_type("page.htm"), "text/html");
    }

    #[test]
    fn test_guess_content_type_css() {
        assert_eq!(guess_content_type("style.css"), "text/css");
    }

    #[test]
    fn test_guess_content_type_js() {
        assert_eq!(guess_content_type("app.js"), "application/javascript");
    }

    #[test]
    fn test_guess_content_type_text() {
        assert_eq!(guess_content_type("readme.txt"), "text/plain");
    }

    #[test]
    fn test_guess_content_type_markdown() {
        assert_eq!(guess_content_type("README.md"), "text/markdown");
    }

    #[test]
    fn test_guess_content_type_yaml() {
        assert_eq!(guess_content_type("config.yaml"), "application/x-yaml");
        assert_eq!(guess_content_type("config.yml"), "application/x-yaml");
    }

    #[test]
    fn test_guess_content_type_toml() {
        assert_eq!(guess_content_type("Cargo.toml"), "application/toml");
    }

    #[test]
    fn test_guess_content_type_archives() {
        assert_eq!(guess_content_type("data.tar"), "application/x-tar");
        assert_eq!(guess_content_type("data.gz"), "application/gzip");
        assert_eq!(guess_content_type("data.gzip"), "application/gzip");
        assert_eq!(guess_content_type("data.zip"), "application/zip");
    }

    #[test]
    fn test_guess_content_type_images() {
        assert_eq!(guess_content_type("logo.png"), "image/png");
        assert_eq!(guess_content_type("photo.jpg"), "image/jpeg");
        assert_eq!(guess_content_type("photo.jpeg"), "image/jpeg");
        assert_eq!(guess_content_type("anim.gif"), "image/gif");
        assert_eq!(guess_content_type("icon.svg"), "image/svg+xml");
    }

    #[test]
    fn test_guess_content_type_special() {
        assert_eq!(guess_content_type("doc.pdf"), "application/pdf");
        assert_eq!(guess_content_type("module.wasm"), "application/wasm");
        assert_eq!(
            guess_content_type("release.apk"),
            "application/vnd.android.package-archive"
        );
        assert_eq!(
            guess_content_type("release.aab"),
            "application/octet-stream"
        );
    }

    #[test]
    fn test_guess_content_type_unknown() {
        assert_eq!(guess_content_type("binary.bin"), "application/octet-stream");
        assert_eq!(guess_content_type("noext"), "application/octet-stream");
    }

    #[test]
    fn test_guess_content_type_case_insensitive() {
        assert_eq!(guess_content_type("FILE.JSON"), "application/json");
        assert_eq!(guess_content_type("IMAGE.PNG"), "image/png");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::storage::{Storage, StorageError};
    use crate::test_helpers::{
        body_bytes, create_test_context, create_test_context_with_raw_disabled, send,
        send_with_headers,
    };
    use axum::http::{Method, StatusCode};

    #[tokio::test]
    async fn a_name_with_a_number_sign_or_question_mark_round_trips() {
        let ctx = create_test_context();
        for path in ["/raw/report%232026.txt", "/raw/why%3F.txt"] {
            let put = send(&ctx.app, Method::PUT, path, "hello").await;
            assert_eq!(put.status(), StatusCode::OK, "PUT {path}");
            let get = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(get.status(), StatusCode::OK, "GET {path}");
            assert_eq!(&body_bytes(get).await[..], b"hello", "GET {path}");
            let del = send(&ctx.app, Method::DELETE, path, "").await;
            assert_eq!(del.status(), StatusCode::NO_CONTENT, "DELETE {path}");
        }
        // A control byte in a name stays refused: no client writes one, and a stored one is
        // unreadable.
        let put = send(&ctx.app, Method::PUT, "/raw/report%092026.txt", "hello").await;
        assert_eq!(put.status(), StatusCode::BAD_REQUEST, "control byte stored");
    }

    fn scoped(mode: crate::config::ScopeEnforcement) -> crate::auth::NamespaceAuthority {
        crate::auth::NamespaceAuthority::from_oidc_scope("ci", &["myorg/**".to_string()], mode)
    }

    #[tokio::test]
    async fn test_raw_namespace_scope_enforced() {
        use crate::config::ScopeEnforcement;
        use axum::body::Body;
        use axum::extract::{Path, State};
        use axum::Extension;

        let ctx = create_test_context();

        // Out of scope -> 403, and nothing is written.
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("other/secret.txt".to_string()),
            Extension(scoped(ScopeEnforcement::Enforce)),
            None,
            axum::http::HeaderMap::new(),
            Body::from(&b"x"[..]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(ctx.state.storage.get("raw/other/secret.txt").await.is_err());

        // In scope -> created.
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("myorg/app/file.txt".to_string()),
            Extension(scoped(ScopeEnforcement::Enforce)),
            None,
            axum::http::HeaderMap::new(),
            Body::from(&b"x"[..]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // DELETE out of scope -> 403.
        let resp = super::delete_file(
            State(ctx.state.clone()),
            Path("other/secret.txt".to_string()),
            Extension(scoped(ScopeEnforcement::Enforce)),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Audit mode allows an out-of-scope write (only logs/counts).
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("elsewhere/a.txt".to_string()),
            Extension(scoped(ScopeEnforcement::Audit)),
            None,
            axum::http::HeaderMap::new(),
            Body::from(&b"x"[..]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_raw_put_get_roundtrip() {
        let ctx = create_test_context();
        let put_resp = send(&ctx.app, Method::PUT, "/raw/test.txt", b"hello".to_vec()).await;
        assert_eq!(put_resp.status(), StatusCode::OK);

        let get_resp = send(&ctx.app, Method::GET, "/raw/test.txt", "").await;
        assert_eq!(get_resp.status(), StatusCode::OK);
        let body = body_bytes(get_resp).await;
        assert_eq!(&body[..], b"hello");
    }

    // Raw holds arbitrary user bytes, and a file named `.html`/`.svg` is served with an active
    // content-type. Every raw download — full, ranged, and whatever the extension — must carry
    // `Content-Disposition: attachment` (the browser saves it, does not render it) and
    // `Content-Security-Policy: sandbox` (a forced render runs nothing).
    #[tokio::test]
    async fn test_raw_download_is_served_as_an_inert_attachment() {
        use crate::test_helpers::send_with_headers;
        let ctx = create_test_context();
        for (name, body) in [
            ("page.html", b"<script>alert(1)</script>".to_vec()),
            (
                "drawing.svg",
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
            ),
            ("app.js", b"globalThis.x = 1".to_vec()),
            ("notes.txt", b"plain".to_vec()),
        ] {
            let path = format!("/raw/xss/{name}");
            assert_eq!(
                send(&ctx.app, Method::PUT, &path, body).await.status(),
                StatusCode::OK
            );
            for (label, resp) in [
                ("full", send(&ctx.app, Method::GET, &path, "").await),
                (
                    "ranged",
                    send_with_headers(
                        &ctx.app,
                        Method::GET,
                        &path,
                        vec![("range", "bytes=0-1")],
                        "",
                    )
                    .await,
                ),
            ] {
                let h = resp.headers();
                assert_eq!(
                    h.get("content-disposition").map(|v| v.as_bytes()),
                    Some(b"attachment".as_ref()),
                    "{name} {label}: not an attachment"
                );
                assert_eq!(
                    h.get("content-security-policy").map(|v| v.as_bytes()),
                    Some(b"sandbox".as_ref()),
                    "{name} {label}: not sandboxed"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_raw_head() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/raw/test.txt",
            b"hello world".to_vec(),
        )
        .await;

        let head_resp = send(&ctx.app, Method::HEAD, "/raw/test.txt", "").await;
        assert_eq!(head_resp.status(), StatusCode::OK);
        let cl = head_resp.headers().get("content-length").unwrap();
        assert_eq!(cl.to_str().unwrap(), "11");
    }

    #[tokio::test]
    async fn test_raw_delete() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/test.txt", b"data".to_vec()).await;

        let del = send(&ctx.app, Method::DELETE, "/raw/test.txt", "").await;
        assert_eq!(del.status(), StatusCode::NO_CONTENT);

        let get = send(&ctx.app, Method::GET, "/raw/test.txt", "").await;
        assert_eq!(get.status(), StatusCode::NOT_FOUND);
    }

    /// Uploads stream to disk: a multi-megabyte body (many frames) round-trips,
    /// records an integrity pin (ETag present), and leaves no temp file behind.
    #[tokio::test]
    async fn test_raw_streamed_upload_roundtrip_and_temp_hygiene() {
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.raw.max_file_size = 16 * 1024 * 1024
        });
        // ~3.2MB of non-repeating bytes — crosses many body frames.
        let body: Vec<u8> = (0..800_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let put = send(&ctx.app, Method::PUT, "/raw/big.bin", body.clone()).await;
        assert_eq!(put.status(), StatusCode::OK);

        let get = send(&ctx.app, Method::GET, "/raw/big.bin", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert!(
            get.headers().get("etag").is_some(),
            "pin must survive streaming"
        );
        let got = body_bytes(get).await;
        assert_eq!(got.len(), body.len());
        assert_eq!(&got[..], &body[..]);

        let tmp = crate::registry::stream_temp_dir(&ctx.state.config.storage.path);
        let leftovers = std::fs::read_dir(&tmp).map(|d| d.count()).unwrap_or(0);
        assert_eq!(
            leftovers, 0,
            "temp file must be consumed by the commit rename"
        );
    }

    /// The size cap rejects mid-stream (413), stores nothing, leaks no temp.
    #[tokio::test]
    async fn test_raw_streamed_upload_too_large_rejected_midstream() {
        let ctx = create_test_context(); // 1 MB cap
        let body = vec![0u8; 2 * 1024 * 1024];
        let put = send(&ctx.app, Method::PUT, "/raw/big.bin", body).await;
        assert_eq!(put.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(ctx.state.storage.stat("raw/big.bin").await.is_none());
        let tmp = crate::registry::stream_temp_dir(&ctx.state.config.storage.path);
        let leftovers = std::fs::read_dir(&tmp).map(|d| d.count()).unwrap_or(0);
        assert_eq!(leftovers, 0, "aborted stream must not leak its temp file");
    }

    /// A tampered object must never arrive complete: the streamed read hashes
    /// while serving and aborts the body before its final frame on a pin
    /// mismatch — the client sees a broken transfer, not a corrupt file.
    #[tokio::test]
    async fn test_raw_streamed_read_aborts_on_tamper() {
        let ctx = create_test_context();
        let body = vec![7u8; 300_000];
        let put = send(&ctx.app, Method::PUT, "/raw/pinned.bin", body.clone()).await;
        assert_eq!(put.status(), StatusCode::OK);

        // Corrupt the object behind the pin store's back.
        let on_disk = std::path::Path::new(&ctx.state.config.storage.path).join("raw/pinned.bin");
        let mut tampered = std::fs::read(&on_disk).unwrap();
        tampered[150_000] ^= 0xFF;
        std::fs::write(&on_disk, &tampered).unwrap();

        let resp = send(&ctx.app, Method::GET, "/raw/pinned.bin", "").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "status is already committed when streaming"
        );
        let collected = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        match collected {
            Err(_) => {} // body errored mid-stream — the fail-closed signal
            Ok(bytes) => assert!(
                bytes.len() < body.len(),
                "tampered object must not arrive complete ({} of {} bytes)",
                bytes.len(),
                body.len()
            ),
        }
    }

    /// An oversized declared Content-Length is rejected before the body is read.
    #[tokio::test]
    async fn test_raw_content_length_fast_reject() {
        let ctx = create_test_context();
        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/big.bin",
            vec![("content-length", "99999999")],
            vec![0u8; 8],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_raw_not_found() {
        let ctx = create_test_context();
        let resp = send(&ctx.app, Method::GET, "/raw/missing.txt", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_raw_immutable_overwrite_rejected() {
        let ctx = create_test_context();
        let put1 = send(
            &ctx.app,
            Method::PUT,
            "/raw/immutable.txt",
            b"first".to_vec(),
        )
        .await;
        assert_eq!(put1.status(), StatusCode::OK);

        let put2 = send(
            &ctx.app,
            Method::PUT,
            "/raw/immutable.txt",
            b"second".to_vec(),
        )
        .await;
        assert_eq!(put2.status(), StatusCode::CONFLICT);

        // Verify original content preserved
        let get = send(&ctx.app, Method::GET, "/raw/immutable.txt", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        let body = body_bytes(get).await;
        assert_eq!(&body[..], b"first");
    }

    /// #1036: a re-PUT of the exact same bytes, with no conditional headers,
    /// must succeed instead of 409 — object-storage clients retry uploads
    /// after a partial transfer and treat a retry of identical content as
    /// routine, not a conflict. Different bytes under the same key must
    /// still be rejected (test_raw_immutable_overwrite_rejected above).
    #[tokio::test]
    async fn test_raw_reput_identical_bytes_is_idempotent() {
        let ctx = create_test_context();
        let put1 = send(
            &ctx.app,
            Method::PUT,
            "/raw/idempotent.txt",
            b"same bytes".to_vec(),
        )
        .await;
        assert_eq!(put1.status(), StatusCode::OK);

        let put2 = send(
            &ctx.app,
            Method::PUT,
            "/raw/idempotent.txt",
            b"same bytes".to_vec(),
        )
        .await;
        assert_eq!(put2.status(), StatusCode::OK);

        // Content is unchanged and still readable.
        let get = send(&ctx.app, Method::GET, "/raw/idempotent.txt", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        let body = body_bytes(get).await;
        assert_eq!(&body[..], b"same bytes");
    }

    #[tokio::test]
    async fn test_raw_content_type_json() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/file.json", b"{}".to_vec()).await;

        let resp = send(&ctx.app, Method::GET, "/raw/file.json", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp.headers().get("content-type").unwrap();
        assert_eq!(ct.to_str().unwrap(), "application/json");
    }

    #[tokio::test]
    async fn test_raw_payload_too_large() {
        let ctx = create_test_context();
        let big = vec![0u8; 2 * 1024 * 1024]; // 2 MB > 1 MB limit
        let resp = send(&ctx.app, Method::PUT, "/raw/large.bin", big).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_raw_disabled() {
        let ctx = create_test_context_with_raw_disabled();
        let get = send(&ctx.app, Method::GET, "/raw/test.txt", "").await;
        assert_eq!(get.status(), StatusCode::NOT_FOUND);
        let put = send(&ctx.app, Method::PUT, "/raw/test.txt", b"data".to_vec()).await;
        assert_eq!(put.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_raw_reindex_endpoint() {
        let ctx = create_test_context();
        let resp = send(&ctx.app, Method::POST, "/raw/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_raw_reindex_disabled() {
        let ctx = create_test_context_with_raw_disabled();
        let resp = send(&ctx.app, Method::POST, "/raw/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_raw_curation_blocks_download() {
        use crate::config::CurationMode;

        // Create a blocklist file
        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist_path,
            r#"{"version": 1, "rules": [{"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked"}]}"#,
        ).unwrap();

        let bp = blocklist_path.to_str().unwrap().to_string();
        let ctx = crate::test_helpers::create_test_context_with_config(move |cfg| {
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bp);
        });

        // Upload a file first (upload is not curated)
        let put = send(&ctx.app, Method::PUT, "/raw/secret.txt", b"data".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);

        // Download should be blocked by curation
        let get = send(&ctx.app, Method::GET, "/raw/secret.txt", "").await;
        assert_eq!(get.status(), StatusCode::FORBIDDEN);

        // Non-matching file should pass
        let put2 = send(&ctx.app, Method::PUT, "/raw/public.txt", b"ok".to_vec()).await;
        assert_eq!(put2.status(), StatusCode::OK);
        let get2 = send(&ctx.app, Method::GET, "/raw/public.txt", "").await;
        assert_eq!(get2.status(), StatusCode::OK);
    }

    /// Enforce mode with `secret*` and `internal*` blocklisted for raw, `internal*` an
    /// internal namespace, and an optional bypass token.
    fn curated_context(
        bypass: Option<&str>,
    ) -> (crate::test_helpers::TestContext, tempfile::TempDir) {
        use crate::config::CurationMode;
        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist_path,
            r#"{"version": 1, "rules": [
                {"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked"},
                {"registry": "raw", "name": "internal*", "version": "*", "reason": "blocked"}
            ]}"#,
        )
        .unwrap();
        let bp = blocklist_path.to_str().unwrap().to_string();
        let bypass = bypass.map(crate::secrets::ProtectedString::from);
        let ctx = crate::test_helpers::create_test_context_with_config(move |cfg| {
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bp);
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
            cfg.curation.bypass_token = bypass;
        });
        (ctx, blocklist_dir)
    }

    // #1368: HEAD on a path curation blocks answers exactly what GET answers - same status,
    // and none of the file's own metadata (size, pin, mtime).
    #[tokio::test]
    async fn head_on_a_curation_blocked_path_refuses_like_get() {
        let (ctx, _dir) = curated_context(None);
        let content = b"thirty-seven bytes of a blocked file!".to_vec();
        let put = send(&ctx.app, Method::PUT, "/raw/secret.bin", content.clone()).await;
        assert_eq!(put.status(), StatusCode::OK);

        let get = send(&ctx.app, Method::GET, "/raw/secret.bin", "").await;
        let head = send(&ctx.app, Method::HEAD, "/raw/secret.bin", "").await;
        assert_eq!(get.status(), StatusCode::FORBIDDEN, "GET must be refused");
        assert_eq!(head.status(), get.status(), "HEAD must answer as GET does");
        for name in ["content-type", "content-length"] {
            assert_eq!(
                head.headers().get(name),
                get.headers().get(name),
                "a refused HEAD carries GET's {name}"
            );
        }
        for name in ["etag", "last-modified"] {
            assert!(
                head.headers().get(name).is_none(),
                "a refused HEAD must not carry the file's {name}"
            );
        }
        let len = content.len().to_string();
        assert_ne!(
            head.headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(len.as_str()),
            "a refused HEAD must not carry the file's size"
        );
        assert!(body_bytes(head).await.is_empty(), "HEAD has no body");

        // A nested blocked path and a missing blocked path are refused the same way:
        // HEAD tells nothing about whether the file exists.
        let missing = send(&ctx.app, Method::HEAD, "/raw/secret-never-uploaded.bin", "").await;
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);
    }

    // #1368: the internal-namespace exception is the same for HEAD as for GET (#733): an
    // operator-owned file is served locally, even when a blocklist rule names it.
    #[tokio::test]
    async fn head_on_an_internal_namespace_path_is_served_like_get() {
        let (ctx, _dir) = curated_context(None);
        let put = send(&ctx.app, Method::PUT, "/raw/internal.bin", b"ours".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);

        let get = send(&ctx.app, Method::GET, "/raw/internal.bin", "").await;
        let head = send(&ctx.app, Method::HEAD, "/raw/internal.bin", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(head.status(), StatusCode::OK);
        assert!(head.headers().get("etag").is_some());
        assert_eq!(head.headers().get("content-length").unwrap(), "4");
    }

    // #1368: a path curation lets through answers HEAD as before.
    #[tokio::test]
    async fn head_on_an_allowed_path_is_unchanged_under_curation() {
        let (ctx, _dir) = curated_context(None);
        let put = send(&ctx.app, Method::PUT, "/raw/public.bin", b"hello".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);

        let head = send(&ctx.app, Method::HEAD, "/raw/public.bin", "").await;
        assert_eq!(head.status(), StatusCode::OK);
        assert!(head.headers().get("etag").is_some());
        assert!(head.headers().get("last-modified").is_some());
        assert_eq!(head.headers().get("content-length").unwrap(), "5");
        let missing = send(&ctx.app, Method::HEAD, "/raw/public-missing.bin", "").await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    // #1368: audit mode logs and serves - for HEAD as for GET.
    #[tokio::test]
    async fn head_in_audit_mode_is_served_like_get() {
        use crate::config::CurationMode;
        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist_path,
            r#"{"version": 1, "rules": [{"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked"}]}"#,
        )
        .unwrap();
        let bp = blocklist_path.to_str().unwrap().to_string();
        let ctx = crate::test_helpers::create_test_context_with_config(move |cfg| {
            cfg.curation.mode = CurationMode::Audit;
            cfg.curation.blocklist_path = Some(bp);
        });
        let put = send(&ctx.app, Method::PUT, "/raw/secret.bin", b"hello".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let get = send(&ctx.app, Method::GET, "/raw/secret.bin", "").await;
        let head = send(&ctx.app, Method::HEAD, "/raw/secret.bin", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(head.status(), StatusCode::OK);
        assert!(head.headers().get("etag").is_some());
    }

    // #1368: the bypass token opens HEAD exactly as it opens GET.
    #[tokio::test]
    async fn head_with_the_bypass_token_is_served_like_get() {
        let (ctx, _dir) = curated_context(Some("let-me-in"));
        let put = send(&ctx.app, Method::PUT, "/raw/secret.bin", b"hello".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);

        let token = vec![("x-nora-bypass-token", "let-me-in")];
        let get =
            send_with_headers(&ctx.app, Method::GET, "/raw/secret.bin", token.clone(), "").await;
        let head = send_with_headers(&ctx.app, Method::HEAD, "/raw/secret.bin", token, "").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(head.status(), StatusCode::OK);
        assert!(head.headers().get("etag").is_some());

        let wrong = vec![("x-nora-bypass-token", "wrong")];
        let head = send_with_headers(&ctx.app, Method::HEAD, "/raw/secret.bin", wrong, "").await;
        assert_eq!(head.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_upload_path_traversal_rejected() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::new_local(temp_dir.path().to_str().unwrap());

        let result = storage.put("raw/../../../etc/passwd", b"pwned").await;
        assert!(result.is_err(), "path traversal key must be rejected");
        match result {
            Err(StorageError::Validation(v)) => {
                assert_eq!(format!("{}", v), "Path traversal detected");
            }
            other => panic!("expected Validation(PathTraversal), got {:?}", other),
        }
    }

    // --- RFC 9110 conditional request tests ---

    #[tokio::test]
    async fn test_raw_head_returns_etag() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/etag.txt", b"hello".to_vec()).await;

        let head = send(&ctx.app, Method::HEAD, "/raw/etag.txt", "").await;
        assert_eq!(head.status(), StatusCode::OK);
        let etag = head.headers().get("etag").expect("HEAD must return ETag");
        let val = etag.to_str().unwrap();
        assert!(
            val.starts_with('"') && val.ends_with('"'),
            "ETag must be quoted"
        );
        assert!(val.len() > 2, "ETag must contain a hash");
    }

    #[tokio::test]
    async fn test_raw_head_returns_last_modified() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/lm.txt", b"hello".to_vec()).await;

        let head = send(&ctx.app, Method::HEAD, "/raw/lm.txt", "").await;
        assert_eq!(head.status(), StatusCode::OK);
        let lm = head
            .headers()
            .get("last-modified")
            .expect("HEAD must return Last-Modified");
        let val = lm.to_str().unwrap();
        assert!(val.contains("GMT"), "Last-Modified must be HTTP-date");
    }

    #[tokio::test]
    async fn test_raw_put_if_none_match_star_creates() {
        let ctx = create_test_context();
        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/new.txt",
            vec![("if-none-match", "*")],
            b"content".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_raw_put_if_none_match_star_rejects_existing() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/exists.txt", b"v1".to_vec()).await;

        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/exists.txt",
            vec![("if-none-match", "*")],
            b"v2".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    }

    #[tokio::test]
    async fn test_raw_put_if_match_etag_overwrites() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/up.txt", b"v1".to_vec()).await;

        // Get the ETag
        let head = send(&ctx.app, Method::HEAD, "/raw/up.txt", "").await;
        let etag = head
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/up.txt",
            vec![("if-match", &etag)],
            b"v2".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_raw_put_if_match_etag_wrong_rejects() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/wrong.txt", b"v1".to_vec()).await;

        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/wrong.txt",
            vec![(
                "if-match",
                "\"0000000000000000000000000000000000000000000000000000000000000000\"",
            )],
            b"v2".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    }

    #[tokio::test]
    async fn test_raw_put_if_match_star_overwrites_existing() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/star.txt", b"v1".to_vec()).await;

        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/star.txt",
            vec![("if-match", "*")],
            b"v2".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_raw_put_if_match_star_rejects_missing() {
        let ctx = create_test_context();
        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/ghost.txt",
            vec![("if-match", "*")],
            b"data".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    }

    #[tokio::test]
    async fn test_raw_put_no_headers_still_409() {
        let ctx = create_test_context();
        let put1 = send(&ctx.app, Method::PUT, "/raw/compat.txt", b"v1".to_vec()).await;
        assert_eq!(put1.status(), StatusCode::OK);

        let put2 = send(&ctx.app, Method::PUT, "/raw/compat.txt", b"v2".to_vec()).await;
        assert_eq!(put2.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn test_raw_get_if_none_match_returns_304() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/cached.txt", b"hello".to_vec()).await;

        // Get the ETag
        let head = send(&ctx.app, Method::HEAD, "/raw/cached.txt", "").await;
        let etag = head
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/cached.txt",
            vec![("if-none-match", &etag)],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn test_raw_overwrite_updates_content() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/raw/update.txt",
            b"original".to_vec(),
        )
        .await;

        // Get ETag for conditional overwrite
        let head = send(&ctx.app, Method::HEAD, "/raw/update.txt", "").await;
        let etag = head
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        // Overwrite
        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/update.txt",
            vec![("if-match", &etag)],
            b"updated".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Verify new content
        let get = send(&ctx.app, Method::GET, "/raw/update.txt", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        let body = body_bytes(get).await;
        assert_eq!(&body[..], b"updated");
    }

    /// Resume support: a byte range is served as 206 from the backend's ranged
    /// read, a range past the end is a 416, and the full 200 advertises it.
    #[tokio::test]
    async fn test_raw_range_request() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/raw/range.bin",
            b"0123456789".to_vec(),
        )
        .await;

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/range.bin",
            vec![("range", "bytes=2-5")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(&body_bytes(resp).await[..], b"2345");

        // A client holding the whole file resumes with `bytes=<size>-`: 416.
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/range.bin",
            vec![("range", "bytes=10-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes */10"
        );

        let resp = send(&ctx.app, Method::GET, "/raw/range.bin", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
    }

    /// Raw objects are overwritable: a stale `If-Range` validator must serve the
    /// whole current object, never splice a range of it onto the client's copy
    /// of the previous one.
    #[tokio::test]
    async fn test_raw_range_honors_if_range() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/raw/ifr.bin",
            b"0123456789".to_vec(),
        )
        .await;
        let head = send(&ctx.app, Method::HEAD, "/raw/ifr.bin", "").await;
        let etag = head
            .headers()
            .get("etag")
            .expect("pin must be recorded")
            .to_str()
            .unwrap()
            .to_string();

        let stale = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/ifr.bin",
            vec![
                ("range", "bytes=2-5"),
                (
                    "if-range",
                    "\"0000000000000000000000000000000000000000000000000000000000000000\"",
                ),
            ],
            "",
        )
        .await;
        assert_eq!(stale.status(), StatusCode::OK);
        assert_eq!(&body_bytes(stale).await[..], b"0123456789");

        let fresh = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/ifr.bin",
            vec![("range", "bytes=2-5"), ("if-range", &etag)],
            "",
        )
        .await;
        assert_eq!(fresh.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(fresh.headers().get("etag").unwrap().to_str().unwrap(), etag);
        assert_eq!(&body_bytes(fresh).await[..], b"2345");
    }

    /// With `dir/f.txt` stored, `/raw/dir` names no file: HEAD, GET, a ranged GET and DELETE
    /// answer as for a path never stored, on the local store as on an object store. On the
    /// local store `raw/dir` is a directory, which was answered 200 with the directory's size
    /// and a body that broke off.
    #[tokio::test]
    async fn a_path_that_is_only_a_directory_is_answered_as_missing() {
        use crate::storage::ObjectStorage;

        let local = create_test_context();
        let object = crate::test_helpers::create_test_context_with_storage(Storage::from_backend(
            std::sync::Arc::new(ObjectStorage::in_memory()),
        ));
        for (backend, ctx) in [("local", &local), ("object", &object)] {
            for (uri, body) in [("/raw/dir/f.txt", "hello"), ("/raw/file.txt", "x")] {
                let put = send(&ctx.app, Method::PUT, uri, body.as_bytes().to_vec()).await;
                assert_eq!(put.status(), StatusCode::OK, "{backend} {uri}");
            }
            for uri in ["/raw/dir", "/raw/file.txt/x"] {
                for method in [Method::HEAD, Method::GET, Method::DELETE] {
                    let named = send(&ctx.app, method.clone(), uri, "").await;
                    let none = send(&ctx.app, method.clone(), "/raw/none", "").await;
                    assert_eq!(named.status(), none.status(), "{backend} {method} {uri}");
                }
            }
            let ranged = |uri: &'static str| {
                send_with_headers(&ctx.app, Method::GET, uri, vec![("range", "bytes=0-9")], "")
            };
            assert_eq!(
                ranged("/raw/dir").await.status(),
                ranged("/raw/none").await.status(),
                "{backend} ranged GET"
            );
            let get = send(&ctx.app, Method::GET, "/raw/dir/f.txt", "").await;
            assert_eq!(&body_bytes(get).await[..], b"hello", "{backend}");
        }
        // Only an object store can hold a file named like a directory of other files; the
        // local store refuses it as a taken name, never as a server fault.
        for uri in ["/raw/dir", "/raw/dir/f.txt/x", "/raw/dir/f.txt/sub/x"] {
            let put = send(&local.app, Method::PUT, uri, b"x".to_vec()).await;
            assert_eq!(put.status(), StatusCode::CONFLICT, "local PUT {uri}");
            let put = send(&object.app, Method::PUT, uri, b"x".to_vec()).await;
            assert_eq!(put.status(), StatusCode::OK, "object PUT {uri}");
        }
        // Deleting a directory's last file leaves the directory on a local store: the name
        // stays taken there (409, plain or `If-None-Match: *`), and is free on an object store.
        for (backend, ctx, want) in [
            ("local", &local, StatusCode::CONFLICT),
            ("object", &object, StatusCode::OK),
        ] {
            for (n, headers) in [("e1", vec![]), ("e2", vec![("if-none-match", "*")])] {
                let inner = format!("/raw/{n}/f.txt");
                let put = send(&ctx.app, Method::PUT, &inner, b"x".to_vec()).await;
                assert_eq!(put.status(), StatusCode::OK, "{backend} {inner}");
                let del = send(&ctx.app, Method::DELETE, &inner, "").await;
                assert_eq!(del.status(), StatusCode::NO_CONTENT, "{backend} {inner}");
                let uri = format!("/raw/{n}");
                for method in [Method::HEAD, Method::GET] {
                    let emptied = send(&ctx.app, method.clone(), &uri, "").await;
                    let none = send(&ctx.app, method.clone(), "/raw/none", "").await;
                    assert_eq!(emptied.status(), none.status(), "{backend} {method} {uri}");
                }
                let put =
                    send_with_headers(&ctx.app, Method::PUT, &uri, headers, b"x".to_vec()).await;
                assert_eq!(put.status(), want, "{backend} PUT {uri}");
            }
        }
    }

    /// Makes a directory read-only for a test and gives it back on drop. `None` when this
    /// user can still write into it (root, CAP_DAC_OVERRIDE): the failure the test needs
    /// cannot be made here, and the test says so instead of passing on a write that worked.
    struct ReadOnly(std::path::PathBuf);

    impl ReadOnly {
        fn new(dir: std::path::PathBuf) -> Option<Self> {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let guard = Self(dir);
            let probe = guard.0.join(".write-probe");
            if std::fs::write(&probe, b"").is_ok() {
                let _ = std::fs::remove_file(&probe);
                eprintln!("skipped: this user writes into a read-only directory");
                return None;
            }
            Some(guard)
        }
    }

    impl Drop for ReadOnly {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    /// Only a taken name is 409: a raw write that fails for any other reason (here the
    /// directory refuses writes) stays a server fault.
    #[tokio::test]
    async fn a_write_that_fails_for_another_reason_stays_500() {
        let ctx = create_test_context();
        let put = send(&ctx.app, Method::PUT, "/raw/ro/a.txt", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let Some(_ro) = ReadOnly::new(ctx._tempdir.path().join("raw/ro")) else {
            return;
        };
        let put = send(&ctx.app, Method::PUT, "/raw/ro/b.txt", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A delete that fails on a stored file is a fault, not "not found" while the file is
    /// still there and still served.
    #[tokio::test]
    async fn a_delete_that_fails_on_a_stored_file_stays_a_fault() {
        let ctx = create_test_context();
        let put = send(&ctx.app, Method::PUT, "/raw/ro/a.txt", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let Some(ro) = ReadOnly::new(ctx._tempdir.path().join("raw/ro")) else {
            return;
        };
        let del = send(&ctx.app, Method::DELETE, "/raw/ro/a.txt", "").await;
        drop(ro);
        let get = send(&ctx.app, Method::GET, "/raw/ro/a.txt", "").await;
        assert_eq!(get.status(), StatusCode::OK, "the file is still there");
        assert_eq!(del.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// a key whose path is a directory is a missing key on delete even when
    /// unlink(2) refuses it with an errno other than EISDIR (EACCES under a read-only
    /// parent on Linux; EPERM for any directory on macOS).
    #[tokio::test]
    async fn deleting_a_directory_under_a_read_only_parent_is_not_found() {
        let ctx = create_test_context();
        let put = send(&ctx.app, Method::PUT, "/raw/ro/sub/f.txt", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let Some(ro) = ReadOnly::new(ctx._tempdir.path().join("raw/ro")) else {
            return;
        };
        let dir = send(&ctx.app, Method::DELETE, "/raw/ro/sub", "").await;
        let none = send(&ctx.app, Method::DELETE, "/raw/ro/none", "").await;
        drop(ro);
        assert_eq!(none.status(), StatusCode::NOT_FOUND);
        assert_eq!(dir.status(), none.status(), "DELETE of a directory key");
    }

    /// a file at any parent name takes the name, however deep the key below it.
    #[tokio::test]
    async fn a_file_any_level_up_takes_the_name() {
        let ctx = create_test_context();
        let put = send(&ctx.app, Method::PUT, "/raw/d/f.txt", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let put = send(&ctx.app, Method::PUT, "/raw/d/f.txt/a/b/x", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::CONFLICT);
    }

    /// #1153: a ranged GET answers from the version its headers describe. An object replaced
    /// between the read that set the ETag and the ranged read is served whole from the first
    /// read, under that read's ETag — never one version's ETag over another's bytes; an object
    /// rewritten with the same bytes, and an unchanged one, are served as a 206. An object
    /// replaced after the ranged read opened its reader sends the 206 of the version read, or
    /// no byte.
    #[tokio::test]
    async fn a_range_is_served_only_from_the_version_its_etag_names() {
        use crate::storage::{FileMeta, ObjectStorage, Result as SResult, StorageBackend};
        use axum::body::Bytes;
        use sha2::Digest;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncRead;

        /// Writes `next` under the key just before, or just after, the n-th `get_reader` from
        /// when it is armed.
        struct Replaced(ObjectStorage, AtomicUsize, Mutex<Vec<u8>>, AtomicUsize);
        impl Replaced {
            async fn on(&self, countdown: &AtomicUsize, k: &str) -> SResult<()> {
                if countdown.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    == Ok(1)
                {
                    let next = self.2.lock().unwrap().clone();
                    let sha = hex::encode(sha2::Sha256::digest(&next));
                    self.0.put(k, &next, &sha).await?;
                }
                Ok(())
            }
        }
        #[async_trait::async_trait]
        impl StorageBackend for Replaced {
            async fn put(&self, k: &str, d: &[u8], s: &str) -> SResult<()> {
                self.0.put(k, d, s).await
            }
            async fn get(&self, k: &str) -> SResult<(Bytes, Option<String>)> {
                self.0.get(k).await
            }
            async fn pin(&self, k: &str) -> Option<String> {
                self.0.pin(k).await
            }
            async fn delete(&self, k: &str) -> SResult<()> {
                self.0.delete(k).await
            }
            async fn list(&self, p: &str) -> SResult<Vec<String>> {
                self.0.list(p).await
            }
            async fn stat(&self, k: &str) -> Option<FileMeta> {
                self.0.stat(k).await
            }
            async fn health_check(&self) -> bool {
                true
            }
            async fn total_size(&self) -> u64 {
                0
            }
            fn backend_name(&self) -> &'static str {
                "s3"
            }
            async fn put_from_path(&self, k: &str, src: &Path, s: Option<&str>) -> SResult<()> {
                self.0.put_from_path(k, src, s).await
            }
            async fn copy(&self, a: &str, b: &str, s: Option<&str>) -> SResult<()> {
                self.0.copy(a, b, s).await
            }
            async fn get_reader(
                &self,
                k: &str,
            ) -> SResult<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)>
            {
                self.on(&self.1, k).await?;
                let opened = self.0.get_reader(k).await?;
                self.on(&self.3, k).await?;
                Ok(opened)
            }
        }
        let backend = Arc::new(Replaced(
            ObjectStorage::in_memory(),
            AtomicUsize::new(0),
            Mutex::new(Vec::new()),
            AtomicUsize::new(0),
        ));
        let ctx = crate::test_helpers::create_test_context_with_storage(Storage::from_backend(
            backend.clone(),
        ));
        let etag = |b: &[u8]| format!("\"{}\"", hex::encode(sha2::Sha256::digest(b)));
        let ranged = || async {
            let resp = send_with_headers(
                &ctx.app,
                Method::GET,
                "/raw/f.bin",
                vec![("range", "bytes=0-6")],
                Vec::new(),
            )
            .await;
            let status = resp.status();
            let tag = resp.headers()["etag"].to_str().unwrap().to_string();
            (status, tag, body_bytes(resp).await)
        };
        let v1: &[u8] = b"version one bytes";
        let v2: &[u8] = b"VERSION TWO BYTES"; // same size: only the pin tells them apart
        let put = send(&ctx.app, Method::PUT, "/raw/f.bin", v1.to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);

        // Replaced by other bytes between the two reads: the first read is served whole.
        *backend.2.lock().unwrap() = v2.to_vec();
        backend.1.store(2, Ordering::SeqCst);
        let (status, tag, body) = ranged().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tag, etag(v1));
        assert_eq!(&body[..], v1);

        // Rewritten with the same bytes: the same version, a 206.
        backend.1.store(2, Ordering::SeqCst);
        let (status, tag, body) = ranged().await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(tag, etag(v2));
        assert_eq!(&body[..], &v2[..7]);

        // Unchanged: a 206 of the version the ETag names.
        let (status, tag, body) = ranged().await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(tag, etag(v2));
        assert_eq!(&body[..], &v2[..7]);

        // Replaced after the ranged read opened its reader: the 206 of the version read, or no
        // byte. Never a byte of the new object.
        let v3: &[u8] = b"third version !!!";
        *backend.2.lock().unwrap() = v3.to_vec();
        backend.3.store(2, Ordering::SeqCst);
        let (status, tag, body) = ranged().await;
        assert_eq!(
            backend.3.load(Ordering::SeqCst),
            0,
            "the object was replaced"
        );
        if status == StatusCode::PARTIAL_CONTENT {
            assert_eq!(tag, etag(v2));
            assert_eq!(&body[..], &v2[..7]);
        } else {
            assert!(!body.windows(7).any(|w| w == &v3[..7]), "{body:?}");
            assert!(!body.windows(7).any(|w| w == &v2[..7]), "{body:?}");
        }
    }

    /// on an object store a name is never taken, so a write that fails for
    /// another reason stays 500 even when an object sits at a parent name.
    #[tokio::test]
    async fn an_object_store_write_failure_stays_500_under_a_stored_name() {
        use crate::storage::{FileMeta, ObjectStorage, Result as SResult, StorageBackend};
        use axum::body::Bytes;
        use std::path::Path;
        use std::pin::Pin;
        use tokio::io::AsyncRead;

        struct FailsUnder(ObjectStorage);
        #[async_trait::async_trait]
        impl StorageBackend for FailsUnder {
            async fn put(&self, k: &str, d: &[u8], s: &str) -> SResult<()> {
                self.0.put(k, d, s).await
            }
            async fn get(&self, k: &str) -> SResult<(Bytes, Option<String>)> {
                self.0.get(k).await
            }
            async fn pin(&self, k: &str) -> Option<String> {
                self.0.pin(k).await
            }
            async fn delete(&self, k: &str) -> SResult<()> {
                self.0.delete(k).await
            }
            async fn list(&self, p: &str) -> SResult<Vec<String>> {
                self.0.list(p).await
            }
            async fn stat(&self, k: &str) -> Option<FileMeta> {
                self.0.stat(k).await
            }
            async fn health_check(&self) -> bool {
                true
            }
            async fn total_size(&self) -> u64 {
                0
            }
            fn backend_name(&self) -> &'static str {
                "s3"
            }
            async fn put_from_path(&self, k: &str, src: &Path, s: Option<&str>) -> SResult<()> {
                if k.ends_with("/x") {
                    return Err(StorageError::Io(std::io::Error::other("upstream 503")));
                }
                self.0.put_from_path(k, src, s).await
            }
            async fn copy(&self, a: &str, b: &str, s: Option<&str>) -> SResult<()> {
                self.0.copy(a, b, s).await
            }
            async fn get_reader(
                &self,
                k: &str,
            ) -> SResult<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)>
            {
                self.0.get_reader(k).await
            }
        }
        let ctx = crate::test_helpers::create_test_context_with_storage(Storage::from_backend(
            std::sync::Arc::new(FailsUnder(ObjectStorage::in_memory())),
        ));
        let put = send(&ctx.app, Method::PUT, "/raw/f.txt", b"x".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let put = send(&ctx.app, Method::PUT, "/raw/f.txt/x", b"x".to_vec()).await;
        assert_eq!(
            put.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "object store fault"
        );
    }

    /// The ETag flows are backend-agnostic since the pin became object
    /// metadata: HEAD advertises it, a matching `If-None-Match` is a 304, and a
    /// conditional overwrite matches on it — all on an object store.
    #[tokio::test]
    async fn test_raw_conditional_requests_on_object_backend() {
        use crate::storage::ObjectStorage;
        use sha2::{Digest, Sha256};

        let ctx = crate::test_helpers::create_test_context_with_storage(Storage::from_backend(
            std::sync::Arc::new(ObjectStorage::in_memory()),
        ));

        let put = send(&ctx.app, Method::PUT, "/raw/obj.txt", b"v1".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);

        let head = send(&ctx.app, Method::HEAD, "/raw/obj.txt", "").await;
        assert_eq!(head.status(), StatusCode::OK);
        let etag = head
            .headers()
            .get("etag")
            .expect("object metadata must carry the pin")
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(etag, format!("\"{}\"", hex::encode(Sha256::digest(b"v1"))));

        let cached = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/obj.txt",
            vec![("if-none-match", &etag)],
            "",
        )
        .await;
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);

        let stale = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/obj.txt",
            vec![(
                "if-match",
                "\"0000000000000000000000000000000000000000000000000000000000000000\"",
            )],
            b"v2".to_vec(),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);

        let overwrite = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/obj.txt",
            vec![("if-match", &etag)],
            b"v2".to_vec(),
        )
        .await;
        assert_eq!(overwrite.status(), StatusCode::OK);

        let head = send(&ctx.app, Method::HEAD, "/raw/obj.txt", "").await;
        assert_eq!(
            head.headers().get("etag").unwrap().to_str().unwrap(),
            format!("\"{}\"", hex::encode(Sha256::digest(b"v2")))
        );
        assert_eq!(
            &body_bytes(send(&ctx.app, Method::GET, "/raw/obj.txt", "").await).await[..],
            b"v2"
        );
    }

    #[tokio::test]
    async fn test_raw_put_repr_digest() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use sha2::{Digest, Sha256};
        let ctx = create_test_context();
        let good = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(b"hello")));
        let wrong = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(b"other")));

        // Matching digest commits.
        let ok = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/rd-ok.txt",
            vec![("repr-digest", good.as_str())],
            b"hello".to_vec(),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);

        // Mismatch is rejected before anything is stored.
        let bad = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/rd-bad.txt",
            vec![("repr-digest", wrong.as_str())],
            b"hello".to_vec(),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        assert!(ctx.state.storage.get("raw/rd-bad.txt").await.is_err());

        // Unsupported-algorithm-only header fails closed.
        let sha512_only = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/rd-512.txt",
            vec![("repr-digest", "sha-512=:AAAA:")],
            b"hello".to_vec(),
        )
        .await;
        assert_eq!(sha512_only.status(), StatusCode::BAD_REQUEST);

        // Malformed base64 is rejected.
        let malformed = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/rd-mal.txt",
            vec![("repr-digest", "sha-256=:not base64!:")],
            b"hello".to_vec(),
        )
        .await;
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

        // Multi-algorithm dictionary: the sha-256 member is the one verified.
        let multi = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/rd-multi.txt",
            vec![("repr-digest", format!("sha-512=:AAAA:, {good}").as_str())],
            b"hello".to_vec(),
        )
        .await;
        assert_eq!(multi.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_raw_cache_control_default() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/raw/cc.txt", b"data".to_vec()).await;

        let get = send(&ctx.app, Method::GET, "/raw/cc.txt", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        let cc = get
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "no-cache");
    }

    // ── A name with an empty segment never names another key's file ─────────

    /// `GET /raw//secret.txt` names the file of `raw/secret.txt` under the name `/secret.txt`,
    /// which the rule `secret*` does not cover — refused before curation and storage.
    #[tokio::test]
    async fn a_read_under_an_empty_segment_is_refused_before_curation() {
        use crate::config::CurationMode;
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked"}]}"#,
        )
        .unwrap();
        let bp = blocklist.to_str().unwrap().to_string();
        let ctx = crate::test_helpers::create_test_context_with_config(move |cfg| {
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bp);
        });
        let put = send(&ctx.app, Method::PUT, "/raw/secret.txt", b"data".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let canonical = send(&ctx.app, Method::GET, "/raw/secret.txt", "").await;
        assert_eq!(canonical.status(), StatusCode::FORBIDDEN, "control");

        let mut served = Vec::new();
        for alias in ["/raw//secret.txt", "/raw/%2Fsecret.txt"] {
            let resp = send(&ctx.app, Method::GET, alias, "").await;
            if resp.status() == StatusCode::OK {
                served.push(format!("{alias} -> {:?}", body_bytes(resp).await));
            }
        }
        assert!(served.is_empty(), "blocklisted file served: {served:?}");
    }

    /// A read at `raw//...` is refused: pins are kept by the key string, so it would find no
    /// pin and stream tampered bytes the canonical read refuses (the control).
    #[tokio::test]
    async fn a_read_under_an_empty_segment_never_skips_the_pin() {
        let ctx = create_test_context();
        let body = vec![7u8; 300_000];
        let put = send(&ctx.app, Method::PUT, "/raw/dir/pinned.bin", body.clone()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let on_disk =
            std::path::Path::new(&ctx.state.config.storage.path).join("raw/dir/pinned.bin");
        let mut tampered = std::fs::read(&on_disk).unwrap();
        tampered[150_000] ^= 0xFF;
        std::fs::write(&on_disk, &tampered).unwrap();

        let canonical = send(&ctx.app, Method::GET, "/raw/dir/pinned.bin", "").await;
        let canonical = axum::body::to_bytes(canonical.into_body(), usize::MAX).await;
        assert!(
            canonical.map(|b| b.len() < body.len()).unwrap_or(true),
            "control: the canonical read must not arrive complete"
        );

        let alias = send(&ctx.app, Method::GET, "/raw/dir//pinned.bin", "").await;
        let alias = axum::body::to_bytes(alias.into_body(), usize::MAX).await;
        assert!(
            alias.map(|b| b != tampered).unwrap_or(true),
            "the alias read served the tampered bytes in full"
        );
    }

    /// An `If-Match: *` write to `raw/dir//f.bin` is refused: it would replace the canonical
    /// file's bytes and pin them under another string, so the canonical read would abort.
    #[tokio::test]
    async fn a_write_under_an_empty_segment_never_breaks_the_canonical_read() {
        let ctx = create_test_context();
        let v1 = vec![1u8; 300_000];
        let v2 = vec![2u8; 300_000];
        let put = send(&ctx.app, Method::PUT, "/raw/dir/f.bin", v1.clone()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let _ = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/dir//f.bin",
            vec![("if-match", "*")],
            v2.clone(),
        )
        .await;

        let resp = send(&ctx.app, Method::GET, "/raw/dir/f.bin", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let got = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        assert!(
            matches!(&got, Ok(b) if b[..] == v1[..] || b[..] == v2[..]),
            "canonical object no longer servable after a PUT to its alias ({} bytes)",
            got.as_ref().map(|b| b.len()).unwrap_or(0)
        );
    }

    /// A create-only write under `raw/dir//f.bin` never replaces the existing `raw/dir/f.bin`.
    #[tokio::test]
    async fn a_create_only_write_under_an_empty_segment_never_overwrites() {
        let ctx = create_test_context();
        let put = send(&ctx.app, Method::PUT, "/raw/dir/g.bin", b"v1".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let alias = send(&ctx.app, Method::PUT, "/raw/dir//g.bin", b"v2".to_vec()).await;
        assert!(!alias.status().is_success(), "{}", alias.status());
        let get = send(&ctx.app, Method::GET, "/raw/dir/g.bin", "").await;
        assert_eq!(&body_bytes(get).await[..], b"v1");
    }

    /// A `*` segment of a token scope never matches an empty segment: `PUT /raw//releases/x.bin`
    /// does not pass the scope `*/releases/**` and land on `raw/releases/x.bin`, whose own
    /// coordinate `releases/x.bin` is outside that scope.
    #[tokio::test]
    async fn a_scope_star_never_grants_a_write_through_an_empty_segment() {
        use crate::config::ScopeEnforcement;
        use axum::body::Body;
        use axum::extract::{Path, State};
        use axum::Extension;

        let ctx = create_test_context();
        let scope = || {
            crate::auth::NamespaceAuthority::from_oidc_scope(
                "ci",
                &["*/releases/**".to_string()],
                ScopeEnforcement::Enforce,
            )
        };
        // Control: the canonical coordinate is out of scope.
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("releases/x.bin".to_string()),
            Extension(scope()),
            None,
            axum::http::HeaderMap::new(),
            Body::from(&b"x"[..]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "control");

        let resp = super::upload(
            State(ctx.state.clone()),
            Path("/releases/x.bin".to_string()),
            Extension(scope()),
            None,
            axum::http::HeaderMap::new(),
            Body::from(&b"x"[..]),
        )
        .await;
        assert!(
            !resp.status().is_success(),
            "out-of-scope write accepted via the alias: {}",
            resp.status()
        );
        assert!(ctx.state.storage.get("raw/releases/x.bin").await.is_err());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod ranged_read_checks_pin_tests {
    //! A raw client (curl, wget) has no digest of its own to check: a ranged read of a stored file
    //! whose bytes fail their pin sends no byte of it.
    use crate::test_helpers::{body_bytes, create_test_context, send, send_with_headers};
    use axum::body::Body;
    use axum::http::{Method, StatusCode};

    /// A full read that streams a file whose bytes fail their pin is counted as an integrity
    /// failure, as a buffered read is: the operator sees it in the metric, not in the log only.
    #[tokio::test]
    async fn a_streamed_read_that_fails_its_pin_is_counted() {
        let ctx = create_test_context();
        let content = vec![b'a'; 300_000];
        let put = send(
            &ctx.app,
            Method::PUT,
            "/raw/team/counted.bin",
            Body::from(content.clone()),
        )
        .await;
        assert!(put.status().is_success());
        let file =
            std::path::Path::new(&ctx.state.config.storage.path).join("raw/team/counted.bin");
        let mut damaged = content;
        damaged[10] = b'X';
        std::fs::write(&file, &damaged).unwrap();
        let counter =
            crate::metrics::STORAGE_OPERATIONS.with_label_values(&["get", "integrity_fail"]);
        let before = counter.get();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/raw/team/counted.bin",
            Body::empty(),
        )
        .await;
        let _ = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        assert!(
            counter.get() > before,
            "the streamed pin mismatch is counted"
        );
    }

    #[tokio::test]
    async fn a_ranged_read_of_a_file_that_fails_its_pin_sends_no_byte() {
        let ctx = create_test_context();
        let content = vec![b'a'; 300_000];
        let put = send(
            &ctx.app,
            Method::PUT,
            "/raw/team/big.bin",
            Body::from(content.clone()),
        )
        .await;
        assert!(put.status().is_success(), "upload: {}", put.status());

        // Intact: a range is served from the stored bytes.
        let ok = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/team/big.bin",
            vec![("range", "bytes=0-7")],
            Vec::new(),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(&body_bytes(ok).await[..], b"aaaaaaaa");

        // Damaged outside the requested interval.
        let file = std::path::Path::new(&ctx.state.config.storage.path).join("raw/team/big.bin");
        let mut damaged = content.clone();
        damaged[250_000] = b'X';
        std::fs::write(&file, &damaged).unwrap();
        for range in ["bytes=0-7", "bytes=8-", "bytes=-8"] {
            let resp = send_with_headers(
                &ctx.app,
                Method::GET,
                "/raw/team/big.bin",
                vec![("range", range)],
                Vec::new(),
            )
            .await;
            let status = resp.status();
            let body = body_bytes(resp).await;
            assert_ne!(
                status,
                StatusCode::PARTIAL_CONTENT,
                "{range}: a damaged file is not served as a range"
            );
            assert!(
                !body.windows(8).any(|w| w == b"aaaaaaaa"),
                "{range}: no byte of the file is sent"
            );
        }
    }

    #[tokio::test]
    async fn a_range_whose_temp_file_cannot_be_written_is_the_full_checked_file() {
        let ctx = create_test_context();
        ctx.state
            .storage
            .put("raw/f.bin", b"0123456789")
            .await
            .unwrap();
        let blocked = std::path::Path::new(&ctx.state.config.storage.path).join("tmp/streams");
        std::fs::create_dir_all(blocked.parent().unwrap()).unwrap();
        std::fs::write(&blocked, b"").unwrap();

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/f.bin",
            vec![("range", "bytes=2-5")],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let pin = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"0123456789"));
        assert_eq!(resp.headers()["etag"], format!("\"{pin}\"").as_str());
        assert_eq!(&body_bytes(resp).await[..], b"0123456789");
    }

    #[tokio::test]
    async fn a_pinned_file_above_the_size_limit_answers_a_range() {
        let ctx = create_test_context();
        let content = vec![b'a'; ctx.state.config.raw.max_file_size as usize + 1];
        ctx.state
            .storage
            .put("raw/big.bin", &content)
            .await
            .unwrap();

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/big.bin",
            vec![("range", "bytes=0-7")],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(&body_bytes(resp).await[..], b"aaaaaaaa");
    }

    #[tokio::test]
    async fn a_ranged_read_of_a_pinned_file_makes_no_buffered_read_of_it() {
        let (storage, counts) = crate::test_helpers::op_counting_storage();
        let ctx = crate::test_helpers::create_test_context_with_storage(storage);
        let put = send(&ctx.app, Method::PUT, "/raw/f.bin", b"0123456789".to_vec()).await;
        assert!(put.status().is_success(), "upload: {}", put.status());

        counts.reset();
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/f.bin",
            vec![("range", "bytes=2-5")],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(&body_bytes(resp).await[..], b"2345");
        assert!(
            !counts.snapshot().contains_key("get"),
            "{:?}",
            counts.snapshot()
        );
        assert!(
            !counts.snapshot().contains_key("get_range"),
            "{:?}",
            counts.snapshot()
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod proxy_tests {
    use crate::test_helpers::{body_bytes, send, send_with_headers, TestContext};
    use axum::http::{Method, StatusCode};
    use futures::StreamExt;
    use sha2::Digest;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A context whose raw prefix `up` is pulled through from `upstream`, with `configure` after.
    fn proxied(upstream: &str, configure: impl FnOnce(&mut crate::config::Config)) -> TestContext {
        let url = upstream.to_string();
        crate::test_helpers::create_test_context_with_config(move |cfg| {
            cfg.raw
                .proxies
                .insert("up".into(), crate::config::RepoProxyEntry::Simple(url));
            configure(cfg);
        })
    }

    /// An upstream that answers every request and must not be asked.
    async fn never_asked() -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"upstream".to_vec()))
            .expect(0)
            .mount(&upstream)
            .await;
        upstream
    }

    /// The fill temp files left in the storage path once no download runs.
    async fn temp_files(ctx: &TestContext) -> usize {
        ctx.state.cache_writes.settled().await;
        std::fs::read_dir(super::stream_temp_dir(&ctx.state.config.storage.path))
            .unwrap()
            .count()
    }

    async fn has_record(ctx: &TestContext, path: &str) -> bool {
        let record = super::pin_record_key(path);
        ctx.state.storage.stat(&record).await.is_some()
    }

    async fn assert_nothing_kept(ctx: &TestContext, path: &str) {
        assert_eq!(temp_files(ctx).await, 0);
        let stored = ctx.state.storage.stat(&format!("raw/{path}")).await;
        assert!(stored.is_none(), "{path} is stored");
        assert!(!has_record(ctx, path).await, "{path} has a record");
    }

    async fn ends_early(resp: axum::response::Response) -> bool {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .is_err()
    }

    /// What `answer` gives, which must not wait for the rest of a [`half_sent`] file.
    async fn soon<T>(answer: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), answer)
            .await
            .expect("waited for the whole upstream file")
    }

    struct HalfSent {
        url: String,
        requests: Arc<AtomicUsize>,
        finish: tokio::sync::watch::Sender<bool>,
    }

    /// An upstream that declares the length of `body`, sends its first half, and sends the rest
    /// once `finish` is true.
    async fn half_sent(body: &'static [u8]) -> HalfSent {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (finish, finished) = tokio::sync::watch::channel(false);
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::Relaxed);
                let mut finished = finished.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let _ = socket.read(&mut request).await;
                    let length = body.len();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
                    );
                    let (first, rest) = body.split_at(length / 2);
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(first).await;
                    let _ = finished.wait_for(|finished| *finished).await;
                    let _ = socket.write_all(rest).await;
                });
            }
        });
        HalfSent {
            url,
            requests,
            finish,
        }
    }

    #[test]
    fn the_upstream_url_appends_the_path_as_segments_of_the_base() {
        let url = |base, rest| super::upstream_url(base, rest).map(|u| u.to_string());
        assert_eq!(
            url("https://releases.hashicorp.com", "terraform/1.16.1/t.zip").as_deref(),
            Some("https://releases.hashicorp.com/terraform/1.16.1/t.zip")
        );
        assert_eq!(
            url("https://host/a", "b/c").as_deref(),
            Some("https://host/a/b/c")
        );
        assert_eq!(
            url("https://host/a/", "b/c").as_deref(),
            Some("https://host/a/b/c")
        );
        assert_eq!(
            url("https://host", "x?y#z%.zip").as_deref(),
            Some("https://host/x%3Fy%23z%25.zip")
        );
        assert_eq!(url("https://host", "a\tb"), None);
        assert_eq!(url("https://host", "a\u{1}b"), None);
        assert_eq!(
            url("https://host/a?q=1#f", "b").as_deref(),
            Some("https://host/a/b")
        );
        assert_eq!(url("not a url", "b"), None);
    }

    #[tokio::test]
    async fn a_miss_is_fetched_stored_with_its_pin_and_served_from_storage_after() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/tool/1.0/tool.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"zipbytes".to_vec()))
            .expect(1)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});
        let sha256 = hex::encode(sha2::Sha256::digest(b"zipbytes"));

        for (attempt, etag) in [("miss", None), ("hit", Some(format!("\"{sha256}\"")))] {
            let resp = send(&ctx.app, Method::GET, "/raw/up/tool/1.0/tool.zip", "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{attempt}");
            assert_eq!(
                resp.headers().get("etag").map(|v| v.to_str().unwrap()),
                etag.as_deref(),
                "{attempt}"
            );
            assert_eq!(resp.headers()["content-length"], "8", "{attempt}");
            assert_eq!(resp.headers()["content-type"], "application/zip");
            assert_eq!(resp.headers()["content-disposition"], "attachment");
            assert_eq!(resp.headers()["content-security-policy"], "sandbox");
            assert_eq!(&body_bytes(resp).await[..], b"zipbytes", "{attempt}");
            ctx.state.cache_writes.settled().await;
        }
        assert_eq!(
            ctx.state.storage.pin("raw/up/tool/1.0/tool.zip").await,
            Some(sha256)
        );
        assert_eq!(temp_files(&ctx).await, 0);
    }

    #[tokio::test]
    async fn parallel_first_requests_for_one_file_share_one_upstream_download() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/slow.zip"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"slowbytes".to_vec())
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |cfg| cfg.server.proxy_coalesce = true);

        let responses = futures::future::join_all(
            (0..8).map(|_| send(&ctx.app, Method::GET, "/raw/up/slow.zip", "")),
        )
        .await;
        for resp in responses {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], b"slowbytes");
        }
        assert_eq!(temp_files(&ctx).await, 0);
    }

    /// Eight parallel first requests for `up/slow.zip`, whose upstream serves `body` once, slowly:
    /// the status and text each one gets.
    async fn parallel_answers(
        body: &'static [u8],
        configure: impl FnOnce(&mut crate::config::Config),
    ) -> (TestContext, Vec<(StatusCode, Vec<u8>)>) {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/slow.zip"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(body.to_vec())
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |cfg| {
            cfg.server.proxy_coalesce = true;
            configure(cfg);
        });
        ctx.state
            .storage
            .put(&super::pin_record_key("up/slow.zip"), b"recorded")
            .await
            .unwrap();
        let responses = futures::future::join_all(
            (0..8).map(|_| send(&ctx.app, Method::GET, "/raw/up/slow.zip", "")),
        )
        .await;
        let mut answers = Vec::new();
        for resp in responses {
            answers.push((resp.status(), body_bytes(resp).await.to_vec()));
        }
        (ctx, answers)
    }

    #[tokio::test]
    async fn parallel_first_requests_for_a_file_above_the_limit_share_one_refusal() {
        let (ctx, answers) = parallel_answers(b"slowbytes", |cfg| cfg.raw.max_file_size = 4).await;
        for (status, text) in &answers {
            assert_eq!(*status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(text, &answers[0].1);
        }
        assert!(ctx.state.storage.stat("raw/up/slow.zip").await.is_none());
        assert_eq!(temp_files(&ctx).await, 0);
    }

    #[tokio::test]
    async fn parallel_first_requests_for_a_file_whose_hash_differs_share_one_refusal() {
        let (ctx, answers) = parallel_answers(b"slowbytes", |_| {}).await;
        for (status, text) in &answers {
            assert_eq!(*status, StatusCode::BAD_GATEWAY);
            assert_eq!(text, &answers[0].1);
        }
        let text = String::from_utf8(answers[0].1.clone()).unwrap();
        assert!(text.contains("recorded"), "{text}");
        assert!(ctx.state.storage.stat("raw/up/slow.zip").await.is_none());
        assert_eq!(temp_files(&ctx).await, 0);
    }

    #[tokio::test]
    async fn without_coalescing_parallel_first_requests_each_download_and_one_is_kept() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/slow.zip"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"slowbytes".to_vec())
                    .set_delay(std::time::Duration::from_millis(300)),
            )
            .expect(4)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |cfg| cfg.server.proxy_coalesce = false);

        let responses = futures::future::join_all(
            (0..4).map(|_| send(&ctx.app, Method::GET, "/raw/up/slow.zip", "")),
        )
        .await;
        for resp in responses {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], b"slowbytes");
        }
        assert_eq!(temp_files(&ctx).await, 0);
    }

    #[tokio::test]
    async fn a_path_below_a_prefix_is_asked_of_the_upstream_below_its_base_path() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/mirror/a/b.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ab".to_vec()))
            .expect(1)
            .mount(&upstream)
            .await;
        let ctx = proxied(&format!("{}/mirror", upstream.uri()), |_| {});

        let resp = send(&ctx.app, Method::GET, "/raw/up/a/b.zip", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"ab");
    }

    #[tokio::test]
    async fn a_redirect_to_another_server_is_followed_and_not_shown_to_the_client() {
        let assets = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/blob/x"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"asset".to_vec()))
            .expect(1)
            .mount(&assets)
            .await;
        let releases = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/releases/x.tar.gz"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/blob/x", assets.uri())),
            )
            .expect(1)
            .mount(&releases)
            .await;
        let ctx = proxied(&releases.uri(), |_| {});

        let resp = send(&ctx.app, Method::GET, "/raw/up/releases/x.tar.gz", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("location").is_none());
        assert_eq!(&body_bytes(resp).await[..], b"asset");
    }

    /// An upstream that sends `body` in one chunk with no `Content-Length`.
    async fn chunked_upstream(body: &'static [u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = [0u8; 4096];
                let _ = socket.read(&mut request).await;
                let head =
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let chunk = format!("{:x}\r\n", body.len());
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(chunk.as_bytes()).await;
                let _ = socket.write_all(body).await;
                let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn a_file_that_declares_a_length_above_the_limit_is_refused_and_not_stored() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"0123456789".to_vec()))
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |cfg| cfg.raw.max_file_size = 4);

        let resp = send(&ctx.app, Method::GET, "/raw/up/big.bin", "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("raw.max_file_size"), "{body}");
        assert_nothing_kept(&ctx, "up/big.bin").await;
    }

    #[tokio::test]
    async fn a_file_that_passes_the_limit_undeclared_ends_early_and_is_not_stored() {
        let upstream = chunked_upstream(b"0123456789").await;
        let ctx = proxied(&upstream, |cfg| cfg.raw.max_file_size = 4);

        let resp = send(&ctx.app, Method::GET, "/raw/up/big.bin", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("content-length").is_none());
        assert!(ends_early(resp).await);
        assert_nothing_kept(&ctx, "up/big.bin").await;

        // A range waits for the whole file, so it can still be told why there is none.
        let range = vec![("range", "bytes=0-1")];
        let resp = send_with_headers(&ctx.app, Method::GET, "/raw/up/big.bin", range, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_nothing_kept(&ctx, "up/big.bin").await;
    }

    #[tokio::test]
    async fn an_upstream_not_found_is_404_and_an_upstream_failure_is_a_gateway_error() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gone.zip"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/down.zip"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        for (file, status) in [
            ("gone.zip", StatusCode::NOT_FOUND),
            ("down.zip", StatusCode::BAD_GATEWAY),
        ] {
            let resp = send(&ctx.app, Method::GET, &format!("/raw/up/{file}"), "").await;
            assert_eq!(resp.status(), status, "{file}");
            assert!(
                ctx.state
                    .storage
                    .stat(&format!("raw/up/{file}"))
                    .await
                    .is_none(),
                "{file}"
            );
        }
        assert_eq!(temp_files(&ctx).await, 0);
    }

    /// The breaker of a proxied prefix is keyed by the prefix, the name already in request paths:
    /// its key is a label on `/metrics`, and the upstream's URL is never one.
    #[tokio::test]
    async fn a_raw_upstream_breaker_is_named_by_its_prefix_not_its_url() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |cfg| cfg.circuit_breaker.enabled = true);

        let resp = send(&ctx.app, Method::GET, "/raw/up/down.bin", "").await;
        assert!(resp.status().is_server_error(), "{}", resp.status());

        let keys = ctx.state.circuit_breaker.keys();
        assert!(keys.contains(&"raw:up".to_string()), "{keys:?}");
        let address = upstream.address().to_string();
        assert!(
            !keys.iter().any(|k| k.contains(&address)),
            "no breaker key names the upstream's address: {keys:?}"
        );
    }

    /// Each proxied prefix has its own breaker: one upstream that keeps failing opens its
    /// prefix's breaker, and a file under another prefix is still fetched.
    #[tokio::test]
    async fn an_open_breaker_of_one_prefix_leaves_another_prefix_served() {
        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/f.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"other".to_vec()))
            .expect(1)
            .mount(&up)
            .await;
        let other = up.uri();
        let ctx = proxied(&down.uri(), move |cfg| {
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.failure_threshold = 2;
            cfg.circuit_breaker.reset_timeout = 3600;
            cfg.raw
                .proxies
                .insert("ok".into(), crate::config::RepoProxyEntry::Simple(other));
        });

        for n in 0..3 {
            let resp = send(&ctx.app, Method::GET, &format!("/raw/up/{n}.bin"), "").await;
            assert!(resp.status().is_server_error(), "{}", resp.status());
        }
        let resp = send(&ctx.app, Method::GET, "/raw/up/next.bin", "").await;
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the failing prefix's breaker is open"
        );

        let resp = send(&ctx.app, Method::GET, "/raw/ok/f.bin", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"other");
        up.verify().await;
    }

    #[tokio::test]
    async fn an_upstream_429_is_429_with_its_retry_after_and_nothing_is_stored() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "17"))
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let resp = send(&ctx.app, Method::GET, "/raw/up/limited.zip", "").await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers()["retry-after"], "17");
        assert!(ctx.state.storage.stat("raw/up/limited.zip").await.is_none());
        assert_eq!(temp_files(&ctx).await, 0);
    }

    #[tokio::test]
    async fn a_download_that_breaks_off_ends_the_body_early_and_the_next_request_starts_over() {
        let upstream = crate::test_helpers::breaking_upstream(b"0123456789").await;
        let ctx = proxied(&upstream, |_| {});

        let resp = send(&ctx.app, Method::GET, "/raw/up/cut.bin", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(ends_early(resp).await);
        assert_nothing_kept(&ctx, "up/cut.bin").await;

        let resp = send(&ctx.app, Method::GET, "/raw/up/cut.bin", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"0123456789");
        ctx.state.cache_writes.settled().await;
        assert!(ctx.state.storage.stat("raw/up/cut.bin").await.is_some());
    }

    #[tokio::test]
    async fn a_range_of_a_download_that_breaks_off_is_a_gateway_error() {
        let upstream = crate::test_helpers::breaking_upstream(b"0123456789").await;
        let ctx = proxied(&upstream, |_| {});

        let range = vec![("range", "bytes=0-1")];
        let resp = send_with_headers(&ctx.app, Method::GET, "/raw/up/cut.bin", range, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_nothing_kept(&ctx, "up/cut.bin").await;
    }

    #[tokio::test]
    async fn a_first_request_is_answered_while_the_upstream_still_sends() {
        let upstream = half_sent(b"0123456789").await;
        let ctx = proxied(&upstream.url, |_| {});

        let resp = soon(send(&ctx.app, Method::GET, "/raw/up/slow.bin", "")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["content-length"], "10");
        let mut body = resp.into_body().into_data_stream();
        assert_eq!(&soon(body.next()).await.unwrap().unwrap()[..], b"0123");
        assert!(ctx.state.storage.stat("raw/up/slow.bin").await.is_none());

        upstream.finish.send_replace(true);
        let rest = axum::body::Body::from_stream(body);
        let rest = axum::body::to_bytes(rest, usize::MAX).await.unwrap();
        assert_eq!(&rest[..], b"456789");
        ctx.state.cache_writes.settled().await;
        assert_eq!(
            ctx.state.storage.pin("raw/up/slow.bin").await,
            Some(hex::encode(sha2::Sha256::digest(b"0123456789")))
        );
        assert!(has_record(&ctx, "up/slow.bin").await);
    }

    #[tokio::test]
    async fn a_request_during_a_download_gets_the_file_from_its_first_byte() {
        let upstream = half_sent(b"0123456789").await;
        let ctx = proxied(&upstream.url, |cfg| cfg.server.proxy_coalesce = true);

        let first = soon(send(&ctx.app, Method::GET, "/raw/up/slow.bin", "")).await;
        let mut first = first.into_body().into_data_stream();
        assert_eq!(&soon(first.next()).await.unwrap().unwrap()[..], b"0123");
        let second = soon(send(&ctx.app, Method::GET, "/raw/up/slow.bin", "")).await;
        assert_eq!(second.status(), StatusCode::OK);

        upstream.finish.send_replace(true);
        assert_eq!(&body_bytes(second).await[..], b"0123456789");
        assert_eq!(upstream.requests.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_client_that_goes_away_does_not_stop_the_download() {
        let upstream = half_sent(b"0123456789").await;
        let ctx = proxied(&upstream.url, |_| {});

        drop(soon(send(&ctx.app, Method::GET, "/raw/up/slow.bin", "")).await);
        upstream.finish.send_replace(true);
        ctx.state.cache_writes.settled().await;

        assert!(ctx.state.storage.stat("raw/up/slow.bin").await.is_some());
        let resp = send(&ctx.app, Method::GET, "/raw/up/slow.bin", "").await;
        assert_eq!(&body_bytes(resp).await[..], b"0123456789");
        assert_eq!(upstream.requests.load(Ordering::Relaxed), 1);
    }

    /// A file deleted after its first download is held back until it is compared with the record:
    /// a 200 already sent could not become the 502 of a file that differs.
    #[tokio::test]
    async fn a_file_with_a_recorded_sha256_is_answered_only_when_it_is_whole() {
        let upstream = half_sent(b"0123456789").await;
        let ctx = proxied(&upstream.url, |_| {});
        let sha256 = hex::encode(sha2::Sha256::digest(b"0123456789"));
        ctx.state
            .storage
            .put(&super::pin_record_key("up/slow.bin"), sha256.as_bytes())
            .await
            .unwrap();

        let answer = send(&ctx.app, Method::GET, "/raw/up/slow.bin", "");
        tokio::pin!(answer);
        let early = tokio::time::timeout(Duration::from_millis(300), &mut answer).await;
        assert!(early.is_err(), "answered before the file was compared");
        assert_eq!(upstream.requests.load(Ordering::Relaxed), 1);

        upstream.finish.send_replace(true);
        let resp = answer.await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["etag"], format!("\"{sha256}\""));
        assert_eq!(&body_bytes(resp).await[..], b"0123456789");
    }

    #[tokio::test]
    async fn an_upload_under_a_proxied_prefix_is_a_conflict_and_elsewhere_works() {
        let upstream = never_asked().await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let put = send(&ctx.app, Method::PUT, "/raw/up/a.zip", "x").await;
        assert_eq!(put.status(), StatusCode::CONFLICT);
        assert!(ctx.state.storage.stat("raw/up/a.zip").await.is_none());

        let put = send(&ctx.app, Method::PUT, "/raw/mine/a.zip", "x").await;
        assert_eq!(put.status(), StatusCode::OK);
        let get = send(&ctx.app, Method::GET, "/raw/mine/a.zip", "").await;
        assert_eq!(&body_bytes(get).await[..], b"x");
    }

    #[tokio::test]
    async fn a_deleted_copy_is_fetched_again_on_the_next_request() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/tool.zip"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tool".to_vec()))
            .expect(2)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let get = send(&ctx.app, Method::GET, "/raw/up/tool.zip", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        ctx.state.cache_writes.settled().await;
        let delete = send(&ctx.app, Method::DELETE, "/raw/up/tool.zip", "").await;
        assert_eq!(delete.status(), StatusCode::NO_CONTENT);
        assert!(ctx.state.storage.stat("raw/up/tool.zip").await.is_none());

        let get = send(&ctx.app, Method::GET, "/raw/up/tool.zip", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(&body_bytes(get).await[..], b"tool");
        assert!(ctx.state.storage.stat("raw/up/tool.zip").await.is_some());
        assert_eq!(
            &ctx.state
                .storage
                .get(&super::pin_record_key("up/tool.zip"))
                .await
                .unwrap()[..],
            hex::encode(sha2::Sha256::digest(b"tool")).as_bytes()
        );

        let delete = send(&ctx.app, Method::DELETE, "/raw/up/never.zip", "").await;
        assert_eq!(delete.status(), StatusCode::NOT_FOUND);
        let put = send(&ctx.app, Method::PUT, "/raw/up/tool.zip", "x").await;
        assert_eq!(put.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn after_a_delete_other_upstream_bytes_are_refused_and_not_stored() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"tool".to_vec()))
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let get = send(&ctx.app, Method::GET, "/raw/up/tool.zip", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        ctx.state.cache_writes.settled().await;
        let delete = send(&ctx.app, Method::DELETE, "/raw/up/tool.zip", "").await;
        assert_eq!(delete.status(), StatusCode::NO_CONTENT);
        upstream.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"swapped".to_vec()))
            .mount(&upstream)
            .await;

        let get = send(&ctx.app, Method::GET, "/raw/up/tool.zip", "").await;
        assert_eq!(get.status(), StatusCode::BAD_GATEWAY);
        let text = String::from_utf8(body_bytes(get).await.to_vec()).unwrap();
        assert!(
            text.contains(&hex::encode(sha2::Sha256::digest(b"tool"))),
            "{text}"
        );
        assert!(
            text.contains("/api/v1/admin/raw/unpin?path=up/tool.zip"),
            "{text}"
        );
        assert!(ctx.state.storage.stat("raw/up/tool.zip").await.is_none());
        assert_eq!(temp_files(&ctx).await, 0);
    }

    #[tokio::test]
    async fn the_record_of_a_deleted_file_does_not_block_a_file_below_its_path() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"x".to_vec()))
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let get = send(&ctx.app, Method::GET, "/raw/up/a", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        ctx.state.cache_writes.settled().await;
        let delete = send(&ctx.app, Method::DELETE, "/raw/up/a", "").await;
        assert_eq!(delete.status(), StatusCode::NO_CONTENT);
        let get = send(&ctx.app, Method::GET, "/raw/up/a/b", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        ctx.state.cache_writes.settled().await;
        assert!(ctx.state.storage.stat("raw/up/a/b").await.is_some());
    }

    #[tokio::test]
    async fn a_question_mark_number_sign_or_percent_reaches_the_upstream_encoded() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/what%3F%23%25.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"odd".to_vec()))
            .expect(1)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let resp = send(&ctx.app, Method::GET, "/raw/up/what%3F%23%25.txt", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"odd");
    }

    #[tokio::test]
    async fn a_path_in_an_internal_namespace_is_never_asked_of_the_upstream() {
        let upstream = never_asked().await;
        let ctx = proxied(&upstream.uri(), |cfg| {
            cfg.curation.internal_namespaces = vec!["up/corp-*".to_string()];
        });

        for verb in [Method::GET, Method::HEAD] {
            let resp = send(&ctx.app, verb.clone(), "/raw/up/corp-tool.zip", "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{verb}");
        }
    }

    #[tokio::test]
    async fn a_path_curation_blocks_is_refused_before_the_upstream_is_asked() {
        let upstream = never_asked().await;
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "raw", "name": "up/blocked*", "version": "*", "reason": "blocked"}]}"#,
        )
        .unwrap();
        let blocklist = blocklist.to_str().unwrap().to_string();
        let ctx = proxied(&upstream.uri(), move |cfg| {
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });

        for verb in [Method::GET, Method::HEAD] {
            let resp = send(&ctx.app, verb.clone(), "/raw/up/blocked.zip", "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{verb}");
        }
    }

    #[tokio::test]
    async fn a_range_of_a_cold_path_is_cut_from_the_stored_file() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/range.bin"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"0123456789".to_vec()))
            .expect(1)
            .mount(&upstream)
            .await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/up/range.bin",
            vec![("range", "bytes=2-5")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(&body_bytes(resp).await[..], b"2345");
        assert!(ctx.state.storage.stat("raw/up/range.bin").await.is_some());
    }

    /// An upstream that answers `response` to a HEAD and must not get a GET.
    async fn head_only(response: ResponseTemplate) -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(response)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&upstream)
            .await;
        upstream
    }

    #[tokio::test]
    async fn a_head_of_a_file_not_stored_is_answered_from_the_upstream_and_stores_nothing() {
        let file = ResponseTemplate::new(200).set_body_bytes(b"0123456789".to_vec());
        let upstream = head_only(file).await;
        let ctx = proxied(&upstream.uri(), |_| {});

        let resp = send(&ctx.app, Method::HEAD, "/raw/up/tool.zip", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["content-length"], "10");
        assert_eq!(resp.headers()["content-type"], "application/zip");
        assert!(resp.headers().get("etag").is_none());
        assert!(body_bytes(resp).await.is_empty());
        assert_nothing_kept(&ctx, "up/tool.zip").await;
    }

    #[tokio::test]
    async fn a_head_of_a_file_whose_upstream_declares_no_length_names_none() {
        let upstream = chunked_upstream(b"0123456789").await;
        let ctx = proxied(&upstream, |_| {});

        let resp = send(&ctx.app, Method::HEAD, "/raw/up/tool.zip", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("content-length").is_none());
    }

    #[tokio::test]
    async fn a_head_of_a_file_not_stored_is_refused_as_a_get_is() {
        let too_large = ResponseTemplate::new(200).set_body_bytes(b"0123456789".to_vec());
        let limited = ResponseTemplate::new(429).insert_header("Retry-After", "17");
        for (answer, status) in [
            (ResponseTemplate::new(404), StatusCode::NOT_FOUND),
            (ResponseTemplate::new(500), StatusCode::BAD_GATEWAY),
            (limited, StatusCode::TOO_MANY_REQUESTS),
            (too_large, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let upstream = MockServer::start().await;
            Mock::given(wiremock::matchers::any())
                .respond_with(answer)
                .mount(&upstream)
                .await;
            let ctx = proxied(&upstream.uri(), |cfg| cfg.raw.max_file_size = 4);

            for verb in [Method::HEAD, Method::GET] {
                let resp = send(&ctx.app, verb.clone(), "/raw/up/tool.zip", "").await;
                assert_eq!(resp.status(), status, "{verb}");
            }
            assert_nothing_kept(&ctx, "up/tool.zip").await;
        }
    }

    #[tokio::test]
    async fn a_head_of_a_stored_file_asks_no_upstream() {
        let upstream = never_asked().await;
        let ctx = proxied(&upstream.uri(), |_| {});
        ctx.state
            .storage
            .put("raw/up/tool.zip", b"stored")
            .await
            .unwrap();

        let resp = send(&ctx.app, Method::HEAD, "/raw/up/tool.zip", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["content-length"], "6");
    }

    #[tokio::test]
    async fn a_path_outside_every_prefix_is_404_and_asks_no_upstream() {
        let upstream = never_asked().await;
        let ctx = proxied(&upstream.uri(), |_| {});

        for uri in ["/raw/other/file.zip", "/raw/up", "/raw/upx/file.zip"] {
            for verb in [Method::GET, Method::HEAD] {
                let resp = send(&ctx.app, verb.clone(), uri, "").await;
                assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{verb} {uri}");
            }
        }
    }
}
