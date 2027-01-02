// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
// Production code only: tests may seed storage and build a backend. Handlers name no concrete storage backend (clippy.toml).
#![cfg_attr(not(test), deny(clippy::disallowed_types))]

pub(crate) mod ansible;
pub(crate) mod cargo_registry;
pub(crate) mod composer;
mod conan;
pub(crate) mod cpan;
pub(crate) mod deb;
pub mod docker;
pub mod docker_auth;
pub(crate) mod gems;
mod go;
pub(crate) mod hf;
mod maven;
pub(crate) mod maven_origin;
pub(crate) mod npm;
pub(crate) mod nuget;
pub(crate) mod pinned_gc;
pub(crate) mod pub_dart;
mod pypi;
pub(crate) mod range;
pub(crate) mod raw;
pub(crate) mod repo_pin;
pub(crate) mod rpm;
mod spool;
pub(crate) mod terraform;

// Cross-registry regression suite for namespace isolation on metadata paths (#732).
#[cfg(test)]
mod head_decision_tests;
#[cfg(test)]
mod ns_isolation_metadata_tests;

/// The internal state carried by backup and migrate along with what `list()` shows.
pub(crate) const INTERNAL_PREFIXES: &[&str] = &[
    npm::ORIGINS_PREFIX,
    npm::FIRST_SEEN_PREFIX,
    raw::PIN_RECORD_PREFIX,
];

pub use ansible::routes as ansible_routes;
pub(crate) use cargo_registry::canonical_crate_name;
pub use cargo_registry::rebuild_crate_name_records as rebuild_cargo_name_records;
pub use cargo_registry::routes as cargo_routes;
pub use composer::routes as composer_routes;
pub use conan::routes as conan_routes;
pub use cpan::routes as cpan_routes;
pub use deb::routes as deb_routes;
pub use docker::routes as docker_routes;
pub use docker_auth::DockerAuth;
pub use gems::routes as gems_routes;
pub(crate) use go::is_canonical_go_version;
pub use go::routes as go_routes;
pub use hf::routes as hf_routes;
pub use maven::routes as maven_routes;
pub use npm::routes as npm_routes;

// Storage-key builders reused by `nora import` so imported keys are
// byte-identical to the keys these handlers serve — GC/retention/UI browse walk
// keys as strings (review R7, contract `import-key-format-equals-handler-key-format`).
pub(crate) use maven::artifact_metadata_lock_key as maven_artifact_metadata_lock_key;
pub(crate) use maven::claim_imported as maven_claim_imported;
pub(crate) use maven::is_marked_hosted as maven_is_marked_hosted;
pub(crate) use maven::reconcile_metadata_after_retention as maven_reconcile_metadata_after_retention;
pub(crate) use maven::reconcile_version_metadata_after_retention as maven_reconcile_version_metadata_after_retention;
pub(crate) use maven::storage_key as maven_storage_key;
pub(crate) use maven::MavenVersionFile;
pub use nuget::alias_routes as nuget_alias_routes;
pub use nuget::push_routes as nuget_push_routes;
pub use nuget::routes as nuget_routes;
pub(crate) use nuget::{
    imported_package as nuget_imported_package, package_key as nuget_package_key,
    ImportedPackageError as NugetImportedPackageError,
};
pub use pub_dart::routes as pub_dart_routes;
pub use pypi::routes as pypi_routes;
pub(crate) use pypi::{
    claim_imported_project as pypi_claim_imported_project, own_file_key as pypi_own_file_key,
    record_own_file as pypi_record_own_file, record_stored_file as pypi_record_stored_file,
    storage_key as pypi_storage_key, OWN_PREFIX as PYPI_OWN_PREFIX,
};
// Retention retires a PyPI file's hash markers together with the file.
pub(crate) use pypi::HASH_MARKER_PREFIX as PYPI_HASH_MARKER_PREFIX;
pub use raw::routes as raw_routes;
pub(crate) use raw::storage_key as raw_storage_key;
pub use rpm::routes as rpm_routes;
pub use terraform::routes as terraform_routes;

use crate::circuit_breaker::{BreakerScope, CircuitBreakerRegistry};
use crate::config::UpstreamAuth;
use crate::metrics::{UPSTREAM_POLICY_BLOCKED_TOTAL, UPSTREAM_REQUEST_DURATION};
use crate::AppState;
use axum::body::{Body, Bytes};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use std::time::{Duration, Instant};

/// Remove the files directly in `dir` whose last write is at least `max_age` ago.
///
/// For the dedicated temp directories of streamed uploads and proxy fetches: a
/// transfer in progress keeps writing its file, so it never gets that old, while a
/// file orphaned by a crash (SIGKILL, OOM) or a failed commit stops changing and is
/// reaped. A missing directory is not an error. Returns how many files were removed.
pub(crate) fn remove_stale_temp_files(dir: &std::path::Path, max_age: Duration) -> u64 {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(e) => {
            tracing::warn!(path = %dir.display(), error = %e, "Failed to read temp directory for cleanup");
            return 0;
        }
    };
    let mut removed = 0u64;
    for entry in entries.flatten() {
        let is_stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= max_age);
        if is_stale && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Where streamed raw uploads and the upstream downloads of rpm and deb packages are written
/// before commit, under the storage path.
const STREAM_TEMP_SUBDIR: &str = "tmp/streams";

/// Idle age after which a streamed temp file is an orphan: the same bound as Docker proxy temp
/// files (#580).
const STREAM_TEMP_MAX_AGE: Duration = Duration::from_secs(4 * 60 * 60);

/// Remove streamed temp files orphaned by a crash mid-transfer (SIGKILL, OOM) or a failed
/// commit — nothing else ever removes them. Called at startup and every 5 minutes; a transfer in
/// progress keeps writing its file, so it is never this old.
pub fn cleanup_stream_temp_dir(data_dir: &str) {
    let dir = std::path::PathBuf::from(data_dir).join(STREAM_TEMP_SUBDIR);
    let removed = remove_stale_temp_files(&dir, STREAM_TEMP_MAX_AGE);
    if removed > 0 {
        tracing::info!(removed, dir = %dir.display(), "Cleaned up stale streamed temp files");
    }
}

/// Temp directory for streamed uploads and upstream downloads, created on demand. Lives inside
/// the storage path so the local backend's commit is a same-filesystem rename.
pub(crate) fn stream_temp_dir(data_dir: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(data_dir).join(STREAM_TEMP_SUBDIR);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::error!(path = %dir.display(), error = %e, "failed to create streamed temp directory");
    }
    dir
}

/// 413 for an upstream file of `registry` above `limit`, its `max_file_size`.
pub(crate) fn upstream_too_large(registry: &'static str, url: &str, limit: u64) -> Response {
    tracing::warn!(
        registry,
        url,
        limit,
        "upstream file exceeds {registry}.max_file_size, not stored"
    );
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("Upstream file is larger than {registry}.max_file_size ({limit} bytes)"),
    )
        .into_response()
}

/// 405 Method Not Allowed with `Allow` header (RFC 9110 §15.5.6).
pub(crate) fn method_not_allowed(allow: &'static str) -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)]).into_response()
}

/// How many JSON sidecars an index rebuild fetches from storage at once.
/// The rpm/deb rebuild runs inside every publish request; sequential reads
/// made each PUT O(repo size) in storage round-trips (~2 min per upload at
/// ~1.7k packages on GCS).
const SIDECAR_READ_CONCURRENCY: usize = 32;

/// The keys under `prefix`, each named as a read finds it. The older `_at_` form is left out: only
/// a prefix with `@` lists it, and for rpm and deb those objects belong to another repository.
pub(crate) async fn keys_as_read(
    storage: &crate::storage::Storage,
    prefix: &str,
) -> Result<Vec<String>, crate::storage::StorageError> {
    let listed = storage.list_with_meta_as_read(prefix).await?;

    Ok(listed.current.into_iter().map(|(key, _)| key).collect())
}

/// Read and parse every JSON sidecar under `prefix`, fetching concurrently.
///
/// Returns records in arbitrary order — callers sort for deterministic
/// index output, so ordering here is free to follow fetch completion.
pub(crate) async fn read_json_sidecars<T: serde::de::DeserializeOwned>(
    storage: &crate::storage::Storage,
    prefix: &str,
) -> Result<Vec<T>, String> {
    use futures::TryStreamExt;
    let keys = keys_as_read(storage, prefix)
        .await
        .map_err(|e| format!("list sidecars: {}", e.operator_detail()))?;
    futures::stream::iter(keys)
        .map(|key| async move {
            let data = storage
                .get(&key)
                .await
                .map_err(|e| format!("read sidecar {key}: {e}"))?;
            serde_json::from_slice::<T>(&data).map_err(|e| format!("parse sidecar {key}: {e}"))
        })
        .buffer_unordered(SIDECAR_READ_CONCURRENCY)
        .try_collect()
        .await
}

/// Read every key under `prefix` concurrently, returning each key and its bytes.
///
/// [`read_json_sidecars`] drops the key and parses each record; a packument rebuild keeps the
/// key, which *is* the version or the tag. A key that cannot be read fails the whole read with
/// that key and its error — leaving it out would assemble a document without it, and a tag left
/// out of a packument moves `latest` — while a key gone since the listing is passed over. Same
/// concurrency, same reason: on an object store each read is a network round-trip, and a package
/// with a few thousand versions paid them one at a time.
pub(crate) async fn read_keyed_blobs(
    storage: &crate::storage::Storage,
    prefix: &str,
) -> Result<Vec<(String, axum::body::Bytes)>, (String, crate::storage::StorageError)> {
    use futures::TryStreamExt;
    let keys = storage
        .list(prefix)
        .await
        .map_err(|e| (prefix.to_string(), e))?;
    let read: Vec<Option<(String, axum::body::Bytes)>> = futures::stream::iter(keys)
        .map(|key| async move {
            match storage.get(&key).await {
                Ok(data) => Ok(Some((key, data))),
                Err(crate::storage::StorageError::NotFound) => Ok(None),
                Err(e) => Err((key, e)),
            }
        })
        .buffer_unordered(SIDECAR_READ_CONCURRENCY)
        .try_collect()
        .await?;
    Ok(read.into_iter().flatten().collect())
}

/// 409 for a write against a pull-through repo (rpm/deb `proxies` entry) —
/// its content mirrors the upstream; local publish/delete/reindex would
/// diverge from (and be clobbered by) the next upstream metadata refresh.
pub(crate) fn proxied_repo_conflict() -> Response {
    (
        StatusCode::CONFLICT,
        "Repository is a pull-through proxy (read-only)",
    )
        .into_response()
}

pub(crate) use nora_registry::upstream_url::ends as upstream_url_ends;

/// Build NORA base URL from config (for URL rewriting).
///
/// Thin wrapper over [`ServerConfig::public_base_url`] — the single source of
/// truth for client-facing URLs.
pub(crate) fn nora_base_url(state: &AppState) -> String {
    state.config.server.public_base_url()
}

#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum ProxyError {
    NotFound,
    Upstream(u16),
    Network(String),
    CircuitOpen(String),
    /// The upstream answered and would not let NORA in: it refused the credential configured
    /// for it, or asked for one and none is configured (#1196). Alive, not down.
    CredentialsRefused,
    /// The upstream answered 429, or is still inside the window of an earlier 429: alive, said
    /// nothing about the artifact, and may be asked again at `until`, `retry_after` seconds from
    /// when the error was made (#1191). A miss answers from `until` (#1339).
    RateLimited {
        key: String,
        retry_after: u64,
        until: tokio::time::Instant,
    },
    /// The guard refused the destination an upstream gave: final for the request — no
    /// retry, no next upstream, no stale copy; 502, and the breaker is left as it was.
    Refused,
}

/// The `Authorization` value for an upstream request, built before the breaker is
/// consulted: a credential that cannot be a header is a configuration fault, not an
/// upstream outage, so it must neither reach the wire nor count toward opening the
/// breaker. Config loading rejects such tokens first (#1055); this is the backstop.
fn upstream_auth_header(
    auth: Option<UpstreamAuth<'_>>,
) -> Result<Option<reqwest::header::HeaderValue>, ProxyError> {
    auth.map(UpstreamAuth::header_value)
        .transpose()
        // `InvalidHeaderValue` displays a fixed text, never the header bytes — the
        // token cannot leak into the error (http 1.5 `header/value.rs`).
        .map_err(|e| ProxyError::Network(format!("upstream credential rejected: {e}")))
}

/// What the upstreams of a cold miss said, to answer it once every upstream was asked. A
/// miss is "not found" only when an upstream said so; when every upstream failed (5xx after
/// the retry, unreachable, breaker open) it is a gateway failure: a client that records a
/// 404 as "this artifact does not exist" (Maven) must not learn that from an outage.
/// One upstream answering "not found" decides 404 while another failed, as a group
/// repository skips a member that is down; with no upstream configured it is 404. An upstream
/// that refused NORA's credentials did not say "not found" either: it fails the miss like an
/// outage, and the answer says which it was (#1196). An upstream skipped for its open breaker
/// was not asked: with no answer from another upstream the miss is the 503 an open breaker is,
/// with `Retry-After` (#1198). An upstream that rate-limited NORA may have the artifact and can
/// be asked again soon: that decides the miss over every other answer, as a 429 with the
/// shortest `Retry-After` among them, since clients retry a 429 and not a 5xx (#1191).
#[derive(Debug, Default, Clone)]
pub(crate) struct UpstreamMiss {
    /// An upstream sent NORA where the guard refuses to go: decides the miss over every other
    /// answer (502).
    guard_refused: bool,
    not_found: bool,
    failed: bool,
    refused: bool,
    /// The breaker key of the first upstream skipped for its open breaker.
    open: Option<String>,
    /// The rate-limited upstreams and the end of each one's window (the latest seen for a key);
    /// the miss answers with the one that ends first, at the time it answers (#1339).
    limited: Vec<(String, tokio::time::Instant)>,
}

impl UpstreamMiss {
    /// The miss of a format with a single upstream, from its one answer.
    pub(crate) fn of(e: &ProxyError) -> Self {
        let mut miss = Self::default();
        miss.record(e);
        miss
    }

    /// Whether an upstream sent NORA where the guard refuses to go: the miss is then final
    /// for every request that shares it.
    pub(crate) fn guard_refused(&self) -> bool {
        self.guard_refused
    }

    /// Record one upstream's answer. Any 4xx is an answer, even where a fetch reports it as
    /// `Upstream(4xx)` rather than `NotFound` (Docker manifests); 5xx and network errors are
    /// failures; a refused credential and an open breaker are kinds of their own.
    pub(crate) fn record(&mut self, e: &ProxyError) {
        match e {
            ProxyError::NotFound => self.not_found = true,
            ProxyError::Upstream(code) if (400..500).contains(code) => self.not_found = true,
            ProxyError::Upstream(_) | ProxyError::Network(_) => self.failed = true,
            ProxyError::CredentialsRefused => self.refused = true,
            ProxyError::CircuitOpen(key) => {
                self.open.get_or_insert_with(|| key.clone());
            }
            ProxyError::RateLimited { key, until, .. } => self.limit(key, *until),
            ProxyError::Refused => self.guard_refused = true,
        }
    }

    /// Record the end of `key`'s window: for one upstream the latest (a window only grows).
    fn limit(&mut self, key: &str, until: tokio::time::Instant) {
        match self.limited.iter_mut().find(|(k, _)| k == key) {
            Some((_, held)) => *held = (*held).max(until),
            None => self.limited.push((key.to_string(), until)),
        }
    }

    /// Record an upstream that answered without the artifact (a listing that does not name it).
    pub(crate) fn answered(&mut self) {
        self.not_found = true;
    }

    /// Fold in one upstream that was asked under several names (Docker's `library/` fallback
    /// asks it for `alpine` and `library/alpine`): it said "not found" only if it failed
    /// under none of them, since a 4xx for one name says nothing about the other.
    pub(crate) fn record_upstream(&mut self, asked: &UpstreamMiss) {
        // A rate limit under one name is no "not found" for the other either (#1191).
        for (key, until) in &asked.limited {
            self.limit(key, *until);
        }
        self.guard_refused |= asked.guard_refused;
        if asked.failed || asked.refused || asked.open.is_some() {
            self.failed |= asked.failed;
            self.refused |= asked.refused;
            if self.open.is_none() {
                self.open.clone_from(&asked.open);
            }
        } else if asked.not_found && asked.limited.is_empty() {
            self.not_found = true;
        }
    }

    /// Whether an upstream failed to answer a listing, so the listing may be missing its tags.
    /// A 4xx is an answer (the upstream does not hold the name); a failure is not.
    pub(crate) fn listing_failed(&self) -> bool {
        self.failed || self.refused || self.open.is_some() || !self.limited.is_empty()
    }

    /// The same miss without its "not found" answers, for a listing that failed on one upstream
    /// while another said 404: the failure decides the response, never a 404 that would name
    /// the repository as absent.
    pub(crate) fn for_listing(&self) -> UpstreamMiss {
        UpstreamMiss {
            guard_refused: self.guard_refused,
            not_found: false,
            failed: self.failed,
            refused: self.refused,
            open: self.open.clone(),
            limited: self.limited.clone(),
        }
    }

    /// The status for the miss: 429 when an upstream rate-limited NORA; otherwise 404 when an
    /// upstream said "not found" or none was asked; otherwise 503 when one was skipped for its
    /// open breaker, 502 when every one failed or refused NORA's credentials.
    pub(crate) fn status(&self) -> StatusCode {
        if self.guard_refused {
            StatusCode::BAD_GATEWAY
        } else if !self.limited.is_empty() {
            StatusCode::TOO_MANY_REQUESTS
        } else if self.not_found {
            StatusCode::NOT_FOUND
        } else if self.open.is_some() {
            StatusCode::SERVICE_UNAVAILABLE
        } else if self.failed || self.refused {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::NOT_FOUND
        }
    }

    /// Whether no upstream answered at all: every one asked failed (5xx, unreachable, timed out)
    /// or was skipped for its open breaker, and none said "not found", refused NORA's credentials
    /// or rate-limited it. The miss is then an outage, and says nothing of the artifact.
    pub(crate) fn unanswered(&self) -> bool {
        (self.failed || self.open.is_some())
            && !self.not_found
            && !self.refused
            && self.limited.is_empty()
    }

    /// Whether an upstream rate-limited NORA and every other one asked said "not found": none
    /// failed, was skipped for its open breaker or refused NORA's credentials (#1332). Such a
    /// miss is a rate limit alone, which no other kind of failure hides.
    pub(crate) fn only_rate_limited(&self) -> bool {
        !self.limited.is_empty() && !self.failed && !self.refused && self.open.is_none()
    }

    /// Whether every upstream asked said "not found", and none failed, was skipped for its open
    /// breaker, refused NORA's credentials or rate-limited it: a miss that is safe to remember,
    /// since no upstream that may hold the artifact went unasked or unanswered (#1192).
    pub(crate) fn all_not_found(&self) -> bool {
        self.not_found
            && !self.failed
            && !self.refused
            && self.open.is_none()
            && self.limited.is_empty()
    }

    /// The breaker key of the first upstream skipped for its open breaker, when that made the
    /// miss a 503.
    pub(crate) fn open_key(&self) -> Option<&str> {
        self.open
            .as_deref()
            .filter(|_| self.status() == StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Whether the miss is a 502 at least one of whose upstreams refused NORA's credentials.
    pub(crate) fn credentials_refused(&self) -> bool {
        self.refused && self.status() == StatusCode::BAD_GATEWAY
    }

    /// The rate-limited upstream that made the miss a 429, and the seconds left of its window
    /// now: of several, the one whose window ends first (#1339). Read once per answer: two reads
    /// across a second boundary differ.
    pub(crate) fn rate_limited(&self) -> Option<(&str, u64)> {
        if self.status() != StatusCode::TOO_MANY_REQUESTS {
            return None;
        }
        let now = tokio::time::Instant::now();
        self.limited
            .iter()
            .min_by_key(|(_, until)| *until)
            .map(|(key, until)| (key.as_str(), crate::circuit_breaker::secs_left(*until, now)))
    }

    /// The response for the miss, logging a gateway failure for the operator.
    pub(crate) fn response(&self, registry: &str, path: &str) -> Response {
        if let Some((key, secs)) = self.rate_limited() {
            tracing::warn!(
                registry,
                path,
                upstream = key,
                retry_after = secs,
                "an upstream rate-limited NORA and none served the request, returning 429"
            );
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, secs.to_string())],
                rate_limited_body(secs),
            )
                .into_response();
        }
        let status = self.status();
        if let (StatusCode::SERVICE_UNAVAILABLE, Some(key)) = (status, &self.open) {
            tracing::warn!(
                registry,
                path,
                "no upstream answered and one was skipped for its open circuit breaker, returning 503"
            );
            return circuit_open_response(key);
        }
        if self.credentials_refused() {
            tracing::warn!(
                registry,
                path,
                "an upstream refused NORA's credentials and none answered, returning 502"
            );
        } else if status == StatusCode::BAD_GATEWAY {
            tracing::warn!(registry, path, "every upstream failed, returning 502");
        }
        status.into_response()
    }
}

/// A read of a stored copy split into what it found and why it failed: `(Some, None)` the copy,
/// `(None, None)` nothing stored there, `(None, Some)` the store failed and says nothing either
/// way. A cache read may treat the last two alike; a package served only from local copies may
/// not (see [`local_copy_unreadable`]).
pub(crate) fn cached_read<T>(
    read: Result<T, crate::storage::StorageError>,
) -> (Option<T>, Option<crate::storage::StorageError>) {
    match read {
        Ok(found) => (Some(found), None),
        Err(crate::storage::StorageError::NotFound) => (None, None),
        Err(e) => (None, Some(e)),
    }
}

/// What the `.sha256` sidecar written beside a cached copy says of the copy's bytes.
pub(crate) enum Sidecar {
    /// It names these bytes, or none was written (a copy cached before sidecars were, or whose
    /// sidecar write failed): nothing contradicts the copy.
    Holds,
    /// It names other bytes: the copy is not the one cached.
    Differs { expected: String, computed: String },
    /// The store could not read it: the copy cannot be checked, and is not served unchecked. A
    /// copy NORA owns is unavailable; a proxied one is fetched again, as on a cache miss.
    Unreadable(crate::storage::StorageError),
}

/// Check the cached copy `data` of `key` against the `.sha256` sidecar written beside it.
pub(crate) async fn check_sidecar(storage: &crate::Storage, key: &str, data: &[u8]) -> Sidecar {
    use sha2::Digest;
    match storage.get(&format!("{key}.sha256")).await {
        Ok(stored) => {
            let computed = hex::encode(sha2::Sha256::digest(data));
            let expected = String::from_utf8_lossy(&stored).into_owned();
            if computed == expected {
                Sidecar::Holds
            } else {
                Sidecar::Differs { expected, computed }
            }
        }
        Err(crate::storage::StorageError::NotFound) => Sidecar::Holds,
        Err(e) => Sidecar::Unreadable(e),
    }
}

/// Whether anything reads the release date of a proxied download of `rt`: the running curation's
/// release-age rule (global or `rt`'s own), or the quarantine of `rt` when upstream dates are
/// trusted — only a trusted date seeds its first-seen. A format asks an upstream for a date only
/// when this holds.
pub(crate) fn release_date_read(state: &AppState, rt: crate::registry_type::RegistryType) -> bool {
    state.curation().curation_engine.reads_release_date(rt)
        || (state.config.server.trust_upstream_dates
            && state.config.quarantine_mode_for(rt)
                != crate::digest_quarantine::QuarantineMode::Off)
}

/// 503 for a package served only from local copies (one in an internal namespace) whose copy the
/// store could not be asked about. The package is unavailable, not absent: a 403 or a 404 here
/// sends a client with several feeds to look for the name in the next one.
pub(crate) fn storage_unavailable(registry: &str, key: &str) -> Response {
    tracing::warn!(
        registry,
        key,
        "storage cannot be read for a package served only from local copies, returning 503"
    );
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("retry-after", "30")],
        "storage temporarily unavailable",
    )
        .into_response()
}

/// The answer for a package served only from local copies when the store failed to read its copy
/// at `key`: 500 for a copy that failed its integrity check, else [`storage_unavailable`].
pub(crate) fn local_copy_unreadable(
    registry: &str,
    key: &str,
    error: &crate::storage::StorageError,
) -> Response {
    if matches!(error, crate::storage::StorageError::IntegrityViolation) {
        tracing::error!(registry, key, "stored copy failed its integrity check");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored copy failed its integrity check",
        )
            .into_response();
    }
    tracing::warn!(registry, key, error = %error.operator_detail(), "storage read failed");
    storage_unavailable(registry, key)
}

/// 503 response for circuit breaker open state with Retry-After header. The body does not name
/// the upstream: its address (a private mirror's host) is the operator's, and goes to the log
/// only (#1335).
pub(crate) fn circuit_open_response(key: &str) -> Response {
    tracing::debug!(upstream = key, "circuit breaker open, returning 503");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("retry-after", "30")],
        CIRCUIT_OPEN_BODY,
    )
        .into_response()
}

/// The body of a 503 for an open breaker.
pub(crate) const CIRCUIT_OPEN_BODY: &str = "upstream temporarily unavailable";

/// The body of a 429 for a rate-limited upstream: what to do and when, without the upstream's
/// address (#1335).
pub(crate) fn rate_limited_body(secs: u64) -> String {
    format!("upstream is rate-limiting NORA, retry after {secs} seconds")
}

/// Detect a policy/geo block signature on an upstream 4xx response, returning a
/// bounded reason label (low metric cardinality) or `None` for a genuine 4xx.
///
/// Currently keys off `x-amzn-waf-reason`, which AWS CloudFront + WAF sets when a
/// rule blocks a request — a trade-control/geo rule returns it as a 404 that is
/// otherwise indistinguishable from a not-found (#881). More signatures can be
/// added here without touching the call site.
fn policy_block_reason(headers: &reqwest::header::HeaderMap) -> Option<&'static str> {
    let reason = headers.get("x-amzn-waf-reason")?;
    let is_geo = reason
        .to_str()
        .map(|v| v.eq_ignore_ascii_case("geo"))
        .unwrap_or(false);
    Some(if is_geo { "geo" } else { "waf" })
}

/// Where a redirect the client handed back unfollowed points, resolved against the URL that
/// answered: `None` for one pointing nowhere readable.
fn unfollowed_redirect(response: &reqwest::Response) -> Option<reqwest::Url> {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| response.url().join(v).ok())
}

/// What one request of a redirect chain NORA walks itself gave, with a client that follows no
/// redirect (`build_no_redirect_client`).
#[derive(Debug)]
pub(crate) enum Hopped {
    /// The body.
    Body(Vec<u8>),
    /// A redirect, to this URL, not followed: the caller decides on the next hop.
    Redirect(reqwest::Url),
}

/// [`proxy_fetch`] of one URL of a redirect chain: a redirect the client hands back is the
/// answer, [`Hopped::Redirect`].
pub(crate) async fn proxy_fetch_hop(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Hopped, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, On429::NotFound),
        auth,
        None,
        (
            |r: reqwest::Response| async { r.bytes().await.map(|b| Hopped::Body(b.to_vec())) },
            |r: &reqwest::Response| unfollowed_redirect(r).map(Hopped::Redirect),
        ),
        (cb, scope.into()),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_fetch_core<T, F, Fut>(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    extract: F,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<T, ProxyError>
where
    F: Fn(reqwest::Response) -> Fut + Copy,
    Fut: std::future::Future<Output = Result<T, reqwest::Error>>,
{
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, On429::NotFound),
        auth,
        extra_headers,
        (extract, |_: &reqwest::Response| None),
        (cb, scope.into()),
    )
    .await
}

/// What an upstream `429` is to the caller of the plain fetch (#1325).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum On429 {
    /// A "not found", like any other 4xx: the caller answers it as missing (the 1.4.8 behaviour,
    /// kept for every format not yet moved).
    NotFound,
    /// A rate limit: the upstream's window is recorded, every attempt checks it first, and the
    /// caller's miss answers `429` with `Retry-After`.
    RateLimited,
}

/// Whether an upstream request that failed — a 5xx, a network error, a timeout, a body that
/// breaks off — is sent once more, a second later, before the caller gets the failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retry {
    /// Sent once more: the caller has nothing else to answer with.
    Once,
    /// Not sent again: the caller answers from a stored copy when the upstream fails, and a
    /// second attempt would hold that answer back by another timeout (#1230).
    Never,
}

impl Retry {
    /// [`Retry::Never`] for a caller that falls back to a stored copy when the upstream fails,
    /// [`Retry::Once`] for one that has nothing to fall back to.
    pub(crate) fn unless_fallback(fallback: bool) -> Self {
        if fallback {
            Retry::Never
        } else {
            Retry::Once
        }
    }

    /// How many times a request is sent at most.
    fn attempts(self) -> u32 {
        match self {
            Retry::Once => 2,
            Retry::Never => 1,
        }
    }
}

/// [`proxy_fetch_core`] reading a response with `(extract, redirected)`: a redirect handed back
/// unfollowed is answered by `redirected` when it makes something of it, else an `Upstream`
/// error of its status.
async fn proxy_fetch_core_with<T, F, Fut, R>(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    (timeout, retry, on_429): (Duration, Retry, On429),
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    (extract, redirected): (F, R),
    (cb, scope): (&CircuitBreakerRegistry, BreakerScope<'_>),
) -> Result<T, ProxyError>
where
    F: Fn(reqwest::Response) -> Fut + Copy,
    Fut: std::future::Future<Output = Result<T, reqwest::Error>>,
    R: Fn(&reqwest::Response) -> Option<T>,
{
    let auth_header = upstream_auth_header(auth)?;
    let registry_str = scope.registry().as_str();
    let cb_key = scope.key();
    let window_key = scope.window_key();
    let limited = on_429 == On429::RateLimited;
    if limited {
        cb.rate_limits().check(&window_key)?;
    }
    let probe = cb.check(&cb_key)?;
    let attempts = retry.attempts();

    for attempt in 0..attempts {
        let last = attempt + 1 == attempts;
        // A second attempt follows a 5xx or a network error a second later; a 429 another request
        // got from this upstream meanwhile opened its window, which this attempt respects too.
        if limited && attempt > 0 {
            if let Err(e) = cb.rate_limits().check(&window_key) {
                cb.record_failure(&cb_key, probe);
                return Err(e);
            }
        }
        let mut request = client.get(url).timeout(timeout);
        if let Some(value) = &auth_header {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        if let Some((key, val)) = extra_headers {
            request = request.header(key, val);
        }

        let upstream_start = Instant::now();
        match request.send().await {
            Ok(response) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                if response.status().is_success() {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "2xx"])
                        .observe(elapsed);
                    match extract(response).await {
                        Ok(value) => {
                            cb.record_success(&cb_key, probe);
                            return Ok(value);
                        }
                        // 2xx but the body could not be read (e.g. a mid-stream
                        // drop): a failed request like one that failed before its headers.
                        Err(e) if !last => {
                            tracing::debug!(url, error = %e, "upstream body broke off, retrying in 1s");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                        Err(e) => {
                            cb.record_failure(&cb_key, probe);
                            return Err(ProxyError::Network(e.to_string()));
                        }
                    }
                }
                let status = response.status().as_u16();
                if response.status().is_redirection() {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "3xx"])
                        .observe(elapsed);
                    // The upstream answered, and pointed elsewhere: not asked again. A hop the
                    // caller walks on (a chain NORA follows itself) is no outcome of the upstream:
                    // the probe slot is given back as it was, and the chain's last answer decides.
                    // A 3xx that ends the request is an answer: alive.
                    return match redirected(&response) {
                        Some(next) => {
                            cb.release_probe(&cb_key, probe);
                            Ok(next)
                        }
                        None => {
                            cb.record_alive(&cb_key, probe);
                            Err(ProxyError::Upstream(status))
                        }
                    };
                }
                if (400..500).contains(&status) {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "4xx"])
                        .observe(elapsed);
                    // A policy/geo block (e.g. an AWS WAF geo rule) is a 4xx that is
                    // effectively an outage dressed up as a not-found: it logs nothing,
                    // never moves the breaker, and only bumps the 4xx metric — so an
                    // operator cannot tell it apart from a genuine 404. Surface it
                    // distinctly when the response carries a block signature (#881).
                    // A plain 4xx (no signature) stays silent, exactly as before.
                    if let Some(reason) = policy_block_reason(response.headers()) {
                        UPSTREAM_POLICY_BLOCKED_TOTAL
                            .with_label_values(&[registry_str, reason])
                            .inc();
                        tracing::warn!(
                            registry = registry_str,
                            url,
                            status,
                            reason,
                            "upstream returned a policy/geo block, relayed as 404 (not a genuine not-found) — check egress/region"
                        );
                    }
                    // A 4xx means the upstream is alive and answered — not an
                    // availability failure. `record_alive` closes the breaker
                    // from HalfOpen (so it recovers instead of slow-probing) but
                    // is a no-op in Closed, so a 4xx never clears a real failure
                    // tally (#606).
                    if limited && status == 429 {
                        // The window goes up before the breaker lets the next probe through.
                        let retry_after = response.headers().get(header::RETRY_AFTER);
                        let e = cb
                            .rate_limits()
                            .limited(&window_key, retry_after.map(|v| v.as_bytes()));
                        cb.record_alive(&cb_key, probe);
                        return Err(e);
                    }
                    cb.record_alive(&cb_key, probe);
                    return Err(ProxyError::NotFound);
                }
                if !last {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "5xx"])
                        .observe(elapsed);
                    tracing::debug!(url, status, "upstream 5xx, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, "5xx"])
                    .observe(elapsed);
                cb.record_failure(&cb_key, probe);
                return Err(ProxyError::Upstream(status));
            }
            Err(e) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                if e.is_refused() {
                    // Not the upstream failing: the guard's refusal. Not sent again, and the
                    // breaker neither records it nor keeps the probe slot.
                    cb.release_probe(&cb_key, probe);
                    return Err(ProxyError::Refused);
                }
                let status_label = if e.is_timeout() { "timeout" } else { "error" };
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, status_label])
                    .observe(elapsed);
                if !last {
                    tracing::debug!(url, error = %e, "upstream error, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                cb.record_failure(&cb_key, probe);
                return Err(ProxyError::Network(e.to_string()));
            }
        }
    }
    cb.record_failure(&cb_key, probe);
    Err(ProxyError::Network("max retries exceeded".into()))
}

/// Fetch binary content from upstream proxy with timeout and 1 retry.
pub(crate) async fn proxy_fetch(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Vec<u8>, ProxyError> {
    proxy_fetch_core(
        client,
        url,
        timeout,
        auth,
        None,
        |r| async { r.bytes().await.map(|b| b.to_vec()) },
        cb,
        scope,
    )
    .await
}

/// [`proxy_fetch`] with what an upstream `429` is chosen by the caller (#1325).
pub(crate) async fn proxy_fetch_on_429(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
    on_429: On429,
) -> Result<Vec<u8>, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, on_429),
        auth,
        None,
        (
            |r: reqwest::Response| async { r.bytes().await.map(|b| b.to_vec()) },
            |_: &reqwest::Response| None,
        ),
        (cb, scope.into()),
    )
    .await
}

/// The upstream's response to a GET of `url`, unread, with what an upstream `429` is chosen by the
/// caller (#1325).
pub(crate) async fn proxy_fetch_response(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    (timeout, on_429): (Duration, On429),
    auth: Option<UpstreamAuth<'_>>,
    (cb, scope): (&CircuitBreakerRegistry, BreakerScope<'_>),
) -> Result<reqwest::Response, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, on_429),
        auth,
        None,
        (
            |r: reqwest::Response| std::future::ready(Ok(r)),
            |_: &reqwest::Response| None,
        ),
        (cb, scope),
    )
    .await
}

/// [`proxy_fetch_text`] with the retry the caller chooses: a caller that
/// answers from a stored copy when the upstream fails asks it once ([`Retry::Never`]), so the copy
/// comes within one timeout (#1230).
pub(crate) async fn proxy_fetch_text_with_retry(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    (timeout, retry): (Duration, Retry),
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<String, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, retry, On429::NotFound),
        auth,
        extra_headers,
        (
            |r: reqwest::Response| r.text(),
            |_: &reqwest::Response| None,
        ),
        (cb, scope.into()),
    )
    .await
}

/// Fetch text content from upstream proxy with timeout and 1 retry.
pub(crate) async fn proxy_fetch_text(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<String, ProxyError> {
    proxy_fetch_core(
        client,
        url,
        timeout,
        auth,
        extra_headers,
        |r| r.text(),
        cb,
        scope,
    )
    .await
}

/// The upstream URL is `{upstream}/{path}`: a control byte, `?` or `#` in the path ends that
/// URL, and the upstream fetches another file. So a proxied path holds only the bytes of its
/// format, checked before the upstream is asked. Both formats admit ASCII letters, digits, `.` and
/// `/`, and the bytes their check lists beside them.
fn path_bytes_within(path: &str, extra: &[u8]) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/' || extra.contains(&b))
}

/// A proxied Debian path. dpkg's version grammar (`Dpkg/Version.pm`: `[-+:.0-9a-zA-Z~]`) admits
/// `- + : . ~` and alphanumerics; package names add `+`, and `_` separates the fields of a pool
/// file name. `^` is not a Debian version byte and stays refused.
pub(crate) fn deb_upstream_path_ok(path: &str) -> bool {
    path_bytes_within(path, b"-_+~:")
}

/// A proxied RPM path. The rpm library's version and release check (`rpm-0.25.1` `src/rpm/util.rs`,
/// `validate_version`) admits alphanumerics and `._+%{}~^`. `^` is the RPM snapshot operator, which
/// the URL parser keeps, so it is admitted here. `%` and `{}` are not: a `%` past the edge check is
/// refused anyway, and `{}` are spec-macro bytes that no lead or measurement asked for.
pub(crate) fn rpm_upstream_path_ok(path: &str) -> bool {
    path_bytes_within(path, b"-_+~:^")
}

/// The digest quarantine of a proxied rpm/deb repository: its own override, else the global one.
pub(crate) fn repo_quarantine_policy(
    state: &AppState,
    registry: &'static str,
) -> (crate::digest_quarantine::QuarantineMode, i64) {
    let scoped = match registry {
        "rpm" => &state.config.curation.rpm,
        _ => &state.config.curation.deb,
    };
    let global = &state.config.curation;
    crate::digest_quarantine::resolve_global(
        scoped.quarantine.as_ref().or(global.quarantine.as_ref()),
        scoped
            .quarantine_ttl
            .as_deref()
            .or(global.quarantine_ttl.as_deref()),
    )
}

/// The quarantine gate on a package of a proxied rpm/deb repository with the SHA-256 `sha256`.
/// Records the first-seen of a package new to this mirror, as the gate always does.
fn repo_held(
    state: &AppState,
    registry: &'static str,
    sha256: &str,
    policy: &(crate::digest_quarantine::QuarantineMode, i64),
    upstream: &str,
) -> Option<Response> {
    crate::digest_quarantine::proxy_gate_sha256(
        &state.digest_store,
        registry,
        sha256,
        &policy.0,
        policy.1,
        upstream,
        None,
    )
}

/// The quarantine decision on a package served from the cache of a proxied rpm/deb repository:
/// GET takes it before serving, HEAD before describing (#1368). With the quarantine off the copy
/// passes as it is; else the gate is asked on the pin the store returned, or, with no pin, on the
/// SHA-256 of the stored bytes, read through and the copy then opened again under that SHA-256 as
/// its pin. `Err` is the answer.
async fn repo_stored_gate(
    state: &AppState,
    registry: &'static str,
    key: &str,
    (len, pin, reader): StoredReader,
    policy: &(crate::digest_quarantine::QuarantineMode, i64),
    upstream: &str,
) -> Result<StoredReader, Response> {
    if matches!(policy.0, crate::digest_quarantine::QuarantineMode::Off) {
        return Ok((len, pin, reader));
    }
    if let Some(pin) = pin {
        return match repo_held(state, registry, &pin, policy, upstream) {
            Some(held) => Err(held),
            None => Ok((len, Some(pin), reader)),
        };
    }
    let failed = |e: &dyn std::fmt::Display| {
        tracing::error!(registry, key = %key, error = %e, "Failed to read stored upstream package");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    };
    let sha256 = sha256_of_reader(reader).await.map_err(|e| failed(&e))?;
    if let Some(held) = repo_held(state, registry, &sha256, policy, upstream) {
        return Err(held);
    }
    // The decision holds for the bytes it read: the copy opened again carries their SHA-256 as its
    // pin, so GET's stream cuts the body and HEAD answers 404 when the next read gives other bytes
    // or breaks off, as for a copy that fails its pin.
    let (len, _, reader) = state
        .storage
        .get_reader(key)
        .await
        .map_err(|e| failed(&e))?;
    Ok((len, Some(sha256), reader))
}

/// HEAD of an immutable package of a proxied rpm/deb repository while its quarantine is active:
/// the cache-hit open GET does, then the same quarantine decision (#1368). A copy GET would not
/// serve from the cache as it is — absent, or not the bytes of its pin, which GET finds as it
/// streams and cuts the body — is 404: GET would ask the upstream, a HEAD does not. A copy without
/// a pin that cannot be read through is 500 for both, from the shared gate; one that can is read
/// again against the SHA-256 the gate took, as GET streams it. The copy is read through to check
/// it; nothing of it is held in memory.
pub(crate) async fn repo_proxy_head(
    state: &AppState,
    registry: &'static str,
    key: &str,
    policy: &(crate::digest_quarantine::QuarantineMode, i64),
    content_type: &'static str,
) -> Response {
    let Ok(stored) = state.storage.get_reader(key).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (len, pin, reader) =
        match repo_stored_gate(state, registry, key, stored, policy, "cache").await {
            Ok(stored) => stored,
            Err(response) => return response,
        };
    // The bytes are checked against the pin here, as GET's stream checks them: the stored pin, or
    // the SHA-256 the gate took of a copy without one.
    if let Some(pin) = pin {
        match sha256_of_reader(reader).await {
            Ok(sha256) if sha256 == pin => {}
            Ok(_) => {
                tracing::warn!(registry, key = %key, "Cached upstream package does not match its pin");
                return StatusCode::NOT_FOUND.into_response();
            }
            Err(e) => {
                tracing::error!(registry, key = %key, error = %e, "Failed to read stored upstream package");
                return StatusCode::NOT_FOUND.into_response();
            }
        }
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_TYPE, content_type.to_string()),
        ],
    )
        .into_response()
}

pub(crate) struct RepoProxyFile<'a> {
    pub(crate) state: &'a AppState,
    pub(crate) registry: &'static str,
    pub(crate) rt: crate::registry_type::RegistryType,
    pub(crate) display: String,
    pub(crate) key: String,
    pub(crate) url: String,
    pub(crate) auth: Option<UpstreamAuth<'a>>,
    pub(crate) timeout_secs: u64,
    pub(crate) content_type: &'static str,
    /// The configured upstream of the repo when an upstream `429` is a rate limit (#1325): the
    /// rate limit's window is that upstream's, so a 429 from one mirror is no answer for a
    /// repo on another. The breaker stays the format's either way: its key is a metric label
    /// on `/metrics`, which names no mirror. `None` answers a 429 `404`, as 1.4.14 did.
    pub(crate) rate_limited_upstream: Option<&'a str>,
}

pub(crate) enum ServedMetadata {
    Current(Bytes),
    Stale(Bytes),
}

impl ServedMetadata {
    pub(crate) fn bytes(&self) -> &Bytes {
        match self {
            Self::Current(data) | Self::Stale(data) => data,
        }
    }

    pub(crate) fn response(self, content_type: &'static str) -> Response {
        match self {
            Self::Current(data) => metadata_response(content_type, data),
            Self::Stale(data) => {
                let mut response = metadata_response(content_type, data);
                response.headers_mut().insert(
                    header::HeaderName::from_static("x-nora-stale"),
                    header::HeaderValue::from_static("true"),
                );
                response
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RepoPull {
    CacheHit,
    ProxyFetch,
}

pub(crate) type PackageFill = futures::future::Shared<tokio::sync::oneshot::Receiver<Filled>>;

#[derive(Clone)]
pub(crate) enum Filled {
    Stored,
    Unstored(std::sync::Arc<Spooled>),
    Refused(Refusal),
}

#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    TooLarge,
    Unfetched,
    NotStored,
}

pub(crate) struct Spooled {
    path: std::path::PathBuf,
    sha256: String,
    guard: TempFileGuard,
}

struct Download {
    response: reqwest::Response,
    spool: spool::SpoolFile,
    sender: tokio::sync::oneshot::Sender<Filled>,
    store: bool,
}

type StoredReader = (
    u64,
    Option<String>,
    std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
);

impl RepoProxyFile<'_> {
    /// The breaker and the rate-limit window the repo's upstream requests go through, and what
    /// an upstream `429` is to them.
    fn scope(&self) -> (BreakerScope<'_>, On429) {
        match self.rate_limited_upstream {
            Some(upstream) => (
                BreakerScope::format_with_upstream_window(self.rt, upstream),
                On429::RateLimited,
            ),
            None => (self.rt.into(), On429::NotFound),
        }
    }

    async fn fetch(&self) -> Result<Bytes, ProxyError> {
        let (scope, on_429) = self.scope();
        proxy_fetch_on_429(
            &self.state.http_client,
            &self.url,
            Duration::from_secs(self.timeout_secs),
            self.auth,
            &self.state.circuit_breaker,
            scope,
            on_429,
        )
        .await
        .map(Bytes::from)
    }

    pub(crate) async fn store(
        &self,
        sha256: Option<&repo_pin::Sha256Hex>,
    ) -> Result<Bytes, Response> {
        let data = self.fetch().await.map_err(|e| match e {
            ProxyError::NotFound => {
                tracing::debug!(registry = self.registry, url = %self.url, "the upstream has no such file");
                StatusCode::BAD_GATEWAY.into_response()
            }
            e => self.unfetched(e),
        })?;
        if sha256.is_some_and(|sha256| repo_pin::Sha256Hex::of(&data) != *sha256) {
            tracing::debug!(registry = self.registry, url = %self.url, "upstream bytes do not match the expected sha256");
            return Err(StatusCode::BAD_GATEWAY.into_response());
        }
        self.state.storage.put(&self.key, &data).await.map_err(|e| {
            tracing::error!(registry = self.registry, key = %self.key, error = %e, "Failed to store upstream file");
            StatusCode::BAD_GATEWAY.into_response()
        })?;
        Ok(data)
    }

    pub(crate) async fn immutable_metadata(self, sha256: Option<&repo_pin::Sha256Hex>) -> Response {
        if let Ok(data) = self.state.storage.get(&self.key).await {
            self.record(RepoPull::CacheHit);
            return metadata_response(self.content_type, data);
        }
        match self.fetch().await {
            Ok(data) if sha256.is_some_and(|sha256| repo_pin::Sha256Hex::of(&data) != *sha256) => {
                tracing::debug!(registry = self.registry, url = %self.url, "upstream bytes do not match the expected sha256");
                StatusCode::BAD_GATEWAY.into_response()
            }
            Ok(data) => {
                self.record(RepoPull::ProxyFetch);
                self.state
                    .spawn_cache_immutable(self.registry, self.key, data.clone());
                metadata_response(self.content_type, data)
            }
            Err(e) => self.unfetched(e),
        }
    }

    /// A metadata file whose name begins with its sha256, as `createrepo_c` names them. The name is
    /// a convention, and the client checks the file against `repomd.xml`: other bytes are passed
    /// on, and not stored, as a stored copy is never asked for again.
    pub(crate) async fn hashed_metadata(self, sha256: &repo_pin::Sha256Hex) -> Response {
        if let Ok(data) = self.state.storage.get(&self.key).await {
            self.record(RepoPull::CacheHit);
            return metadata_response(self.content_type, data);
        }
        match self.fetch().await {
            Ok(data) => {
                self.record(RepoPull::ProxyFetch);
                if repo_pin::Sha256Hex::of(&data) == *sha256 {
                    self.state
                        .spawn_cache_immutable(self.registry, self.key, data.clone());
                } else {
                    tracing::warn!(registry = self.registry, url = %self.url, "upstream bytes do not match the sha256 in the file name; served, not stored");
                }
                metadata_response(self.content_type, data)
            }
            Err(e) => self.unfetched(e),
        }
    }

    pub(crate) async fn metadata(self, ttl: i64) -> Response {
        let content_type = self.content_type;
        match self.served_metadata(ttl).await {
            Ok(served) => served.response(content_type),
            Err(response) => response,
        }
    }

    pub(crate) async fn served_metadata(self, ttl: i64) -> Result<ServedMetadata, Response> {
        let state = self.state;
        let cached = state.storage.get(&self.key).await.ok();
        if let Some(data) = &cached {
            let modified = state.storage.stat(&self.key).await.map(|m| m.modified);
            if crate::cache_ttl::mutable_ref_fresh(true, ttl, modified) {
                self.record(RepoPull::CacheHit);
                return Ok(ServedMetadata::Current(data.clone()));
            }
        }
        match self.fetch().await {
            Ok(data) => {
                self.record(RepoPull::ProxyFetch);
                state.spawn_cache(self.registry, self.key, data.clone());
                Ok(ServedMetadata::Current(data))
            }
            Err(e) => match cached {
                Some(data) => {
                    tracing::warn!(registry = self.registry, url = %self.url, error = ?e, "upstream failed, serving stale cached copy");
                    Ok(ServedMetadata::Stale(data))
                }
                None => Err(self.unfetched(e)),
            },
        }
    }

    pub(crate) async fn package(self, max_file_size: u64) -> Response {
        if let Ok(stored) = self.state.storage.get_reader(&self.key).await {
            self.record(RepoPull::CacheHit);
            return self.serve_stored(stored, "cache").await;
        }
        let filled = match self.fill(max_file_size).await {
            Ok(filled) => filled,
            Err(response) => return response,
        };
        match filled {
            Filled::Stored => match self.state.storage.get_reader(&self.key).await {
                Ok(stored) => {
                    self.record(RepoPull::ProxyFetch);
                    self.serve_stored(stored, &self.url).await
                }
                Err(e) => {
                    tracing::error!(registry = self.registry, key = %self.key, error = %e, "Failed to read stored upstream package");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            },
            Filled::Unstored(spooled) => {
                self.record(RepoPull::ProxyFetch);
                self.serve_spooled(&spooled).await
            }
            Filled::Refused(Refusal::TooLarge) => {
                upstream_too_large(self.registry, &self.url, max_file_size)
            }
            Filled::Refused(Refusal::Unfetched) => StatusCode::BAD_GATEWAY.into_response(),
            Filled::Refused(Refusal::NotStored) => {
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }

    fn record(&self, pull: RepoPull) {
        use crate::activity_log::{ActionType, ActivityEntry};
        let (action, source, audit) = match pull {
            RepoPull::CacheHit => {
                self.state.metrics.record_cache_hit(self.registry);
                (ActionType::CacheHit, "CACHE", "cache_hit")
            }
            RepoPull::ProxyFetch => {
                self.state.metrics.record_cache_miss(self.registry);
                (ActionType::ProxyFetch, "PROXY", "proxy_fetch")
            }
        };
        self.state.metrics.record_download(self.registry);
        self.state.activity.push(ActivityEntry::new(
            action,
            self.display.clone(),
            self.rt,
            source,
        ));
        self.state.audit.log(crate::audit::AuditEntry::new(
            audit,
            "proxy",
            "",
            self.registry,
            "",
        ));
    }

    /// The answer for a file NORA holds no copy of: 404 only when the upstream says that it has
    /// none, so that a client does not read an outage as a missing file.
    fn unfetched(&self, e: ProxyError) -> Response {
        tracing::debug!(registry = self.registry, url = %self.url, error = ?e, "proxy fetch failed with no cached copy");
        match e {
            ProxyError::NotFound => StatusCode::NOT_FOUND.into_response(),
            ProxyError::CircuitOpen(reg) => circuit_open_response(&reg),
            // A 429 with what is left of the upstream's window, never a 404 (#1325).
            e @ ProxyError::RateLimited { .. } => {
                UpstreamMiss::of(&e).response(self.registry, &self.display)
            }
            ProxyError::Upstream(_)
            | ProxyError::Network(_)
            | ProxyError::CredentialsRefused
            | ProxyError::Refused => StatusCode::BAD_GATEWAY.into_response(),
        }
    }

    fn quarantine(&self) -> (crate::digest_quarantine::QuarantineMode, i64) {
        repo_quarantine_policy(self.state, self.registry)
    }

    fn held(&self, sha256: &str, upstream: &str) -> Option<Response> {
        repo_held(
            self.state,
            self.registry,
            sha256,
            &self.quarantine(),
            upstream,
        )
    }

    async fn serve_stored(&self, stored: StoredReader, upstream: &str) -> Response {
        let policy = self.quarantine();
        match repo_stored_gate(
            self.state,
            self.registry,
            &self.key,
            stored,
            &policy,
            upstream,
        )
        .await
        {
            Ok(stored) => self.package_response(stored),
            Err(response) => response,
        }
    }

    async fn serve_spooled(&self, spooled: &Spooled) -> Response {
        if let Some(held) = self.held(&spooled.sha256, &self.url) {
            return held;
        }
        let opened = match tokio::fs::File::open(&spooled.path).await {
            Ok(file) => file.metadata().await.map(|meta| (meta.len(), file)),
            Err(e) => Err(e),
        };
        let (len, file) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                tracing::error!(registry = self.registry, key = %self.key, error = %e, "Failed to open upstream package temp file");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        self.package_response((len, Some(spooled.sha256.clone()), Box::pin(file)))
    }

    fn package_response(&self, (len, pin, reader): StoredReader) -> Response {
        let body = nora_registry::verified::stream_body(
            nora_registry::verified::verify_while_streaming(reader, pin, self.key.clone()),
        );
        (
            [
                (
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(self.content_type),
                ),
                (header::CONTENT_LENGTH, header::HeaderValue::from(len)),
            ],
            body,
        )
            .into_response()
    }

    async fn fill(&self, limit: u64) -> Result<Filled, Response> {
        let mut refusal = None;
        let asked = async {
            self.ask(limit)
                .await
                .map_err(|response| refusal = Some(response))
                .ok()
        };
        let flight = if self.state.config.server.proxy_coalesce {
            let budget = crate::proxy_coalesce::follower_budget(self.timeout_secs);
            self.state
                .package_fills
                .leased(&self.key, self.registry, budget, || asked)
                .await
        } else {
            asked
                .await
                .map(|(value, own)| crate::proxy_coalesce::Flight::Alone { value, own })
        };
        let filled = match flight {
            Some(crate::proxy_coalesce::Flight::Leader { value, own, lease }) => {
                self.spawn_fill(own, limit, Some(lease));
                value
            }
            Some(crate::proxy_coalesce::Flight::Alone { value, own }) => {
                self.spawn_fill(own, limit, None);
                value
            }
            Some(crate::proxy_coalesce::Flight::Follower(value)) => value,
            None => {
                return Err(
                    refusal.unwrap_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into_response())
                )
            }
        };
        filled.await.map_err(|e| {
            tracing::error!(registry = self.registry, key = %self.key, error = %e, "upstream package download ended with no result");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
    }

    async fn ask(&self, limit: u64) -> Result<(PackageFill, Download), Response> {
        let (scope, on_429) = self.scope();
        let response = proxy_fetch_response(
            &self.state.http_client,
            &self.url,
            (Duration::from_secs(self.timeout_secs), on_429),
            self.auth,
            (&self.state.circuit_breaker, scope),
        )
        .await
        .map_err(|e| self.unfetched(e))?;
        if response.content_length().is_some_and(|len| len > limit) {
            return Err(upstream_too_large(self.registry, &self.url, limit));
        }
        let spool =
            match spool::SpoolFile::create(&stream_temp_dir(&self.state.config.storage.path)).await
            {
                Ok(spool) => spool,
                Err(e) => return Err(self.pass_through(response, limit, &e)),
            };
        let (sender, filled) = tokio::sync::oneshot::channel();
        let download = Download {
            response,
            spool,
            sender,
            store: !crate::skip_cache_write(&self.key),
        };
        Ok((futures::FutureExt::shared(filled), download))
    }

    fn pass_through(&self, response: reqwest::Response, limit: u64, e: &ProxyError) -> Response {
        if !matches!(
            self.quarantine().0,
            crate::digest_quarantine::QuarantineMode::Off
        ) {
            tracing::error!(registry = self.registry, key = %self.key, error = ?e, "Failed to create upstream package temp file");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        tracing::error!(registry = self.registry, key = %self.key, error = ?e, "Failed to create upstream package temp file, serving the package from the upstream, not stored");
        self.record(RepoPull::ProxyFetch);
        let length = response.content_length();
        let mut sent: u64 = 0;
        // Not stored, so there is no pin to check the bytes against: the open-world sink.
        let body = nora_registry::verified::open_world_stream_body(response.bytes_stream().map(
            move |chunk| {
                let chunk = chunk.map_err(std::io::Error::other)?;
                sent = sent.saturating_add(chunk.len() as u64);
                if sent > limit {
                    return Err(std::io::Error::other("upstream body passes max_file_size"));
                }
                Ok(chunk)
            },
        ));
        let mut response = (
            [(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(self.content_type),
            )],
            body,
        )
            .into_response();
        if let Some(length) = length {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, header::HeaderValue::from(length));
        }
        response
    }

    fn spawn_fill(
        &self,
        download: Download,
        limit: u64,
        lease: Option<crate::proxy_coalesce::Lease<PackageFill>>,
    ) {
        let state = self.state.clone();
        let (key, registry) = (self.key.clone(), self.registry);
        self.state.cache_writes.spawn(registry, async move {
            let Download {
                response,
                spool,
                sender,
                store,
            } = download;
            let filled =
                fill_package(&state, (registry, &key), (response, spool, limit), store).await;
            drop(lease);
            let _ = sender.send(filled);
        });
    }
}

async fn fill_package(
    state: &AppState,
    (registry, key): (&'static str, &str),
    (response, spool, limit): (reqwest::Response, spool::SpoolFile, u64),
    store: bool,
) -> Filled {
    let spool::SpoolFile { path, file, guard } = spool;
    let sha256 = match spool::write_spool(response, file, limit).await {
        Ok(sha256) => sha256,
        Err(spool::Unspooled::TooLarge) => return Filled::Refused(Refusal::TooLarge),
        Err(spool::Unspooled::Upstream(e)) => {
            tracing::warn!(registry, key, error = %e, "upstream package download broke off, not stored");
            return Filled::Refused(Refusal::Unfetched);
        }
        Err(spool::Unspooled::Disk(e)) => {
            tracing::error!(registry, key, error = %e, "Failed to write upstream package temp file");
            return Filled::Refused(Refusal::NotStored);
        }
    };
    let mut spooled = Spooled {
        path,
        sha256,
        guard,
    };
    if !store {
        return Filled::Unstored(std::sync::Arc::new(spooled));
    }
    let lock = state.publish_lock(key);
    let _held = lock.lock().await;
    if state.storage.stat(key).await.is_some() {
        return Filled::Stored;
    }
    match state
        .storage
        .put_from_path(key, &spooled.path, Some(&spooled.sha256))
        .await
    {
        Ok(()) => {
            spooled.guard.disarm();
            state.repo_index.invalidate(registry);
            Filled::Stored
        }
        Err(e) => {
            tracing::error!(registry, key, error = %e, "Failed to store upstream package, serving the downloaded file");
            Filled::Unstored(std::sync::Arc::new(spooled))
        }
    }
}

pub(crate) fn head_response(size: Option<u64>, content_type: &'static str) -> Response {
    match size {
        Some(size) => (
            StatusCode::OK,
            [
                (header::CONTENT_LENGTH, size.to_string()),
                (header::CONTENT_TYPE, content_type.to_string()),
            ],
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn metadata_response(content_type: &'static str, data: Bytes) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        data,
    )
        .into_response()
}

/// Forward a POST (request body + an allowlist of headers) to an upstream and
/// return its `(status, body, content-type)` verbatim. Mirrors `proxy_fetch_core`'s
/// circuit-breaker discipline (`check` → send → `record_success`/`record_alive`/
/// `record_failure`, one retry on 5xx/network).
///
/// Used for `npm audit` (#597): a query POST that must return the upstream's answer
/// as-is — including a 4xx (a real audit response, upstream is alive) — with only
/// 5xx / network / circuit-open surfaced as `ProxyError`.
///
/// `auth` is the configured proxy credential (Basic or Bearer); the caller's own
/// `Authorization` is never forwarded — pass only the intended headers in
/// `fwd_headers` (allowlist). The body is not inspected or decompressed here.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_forward_post(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    fwd_headers: &[(&str, &str)],
    body: &[u8],
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<(u16, Vec<u8>, Option<String>), ProxyError> {
    let auth_header = upstream_auth_header(auth)?;
    let scope = scope.into();
    let registry_str = scope.registry().as_str();
    let cb_key = scope.key();
    let probe = cb.check(&cb_key)?;

    for attempt in 0..2 {
        let mut request = client.post(url).timeout(timeout).body(body.to_vec());
        if let Some(value) = &auth_header {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        for (k, v) in fwd_headers {
            request = request.header(*k, *v);
        }

        let upstream_start = Instant::now();
        match request.send().await {
            Ok(response) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                let code = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if response.status().is_success() {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "2xx"])
                        .observe(elapsed);
                    match response.bytes().await {
                        Ok(b) => {
                            cb.record_success(&cb_key, probe);
                            return Ok((code, b.to_vec(), content_type));
                        }
                        Err(e) => {
                            cb.record_failure(&cb_key, probe);
                            return Err(ProxyError::Network(e.to_string()));
                        }
                    }
                }
                if (400..500).contains(&code) {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "4xx"])
                        .observe(elapsed);
                    // Upstream is alive and answered — a 4xx audit response is a real
                    // answer, forward it verbatim (not an availability failure). #606.
                    cb.record_alive(&cb_key, probe);
                    let b = response
                        .bytes()
                        .await
                        .map(|b| b.to_vec())
                        .unwrap_or_default();
                    return Ok((code, b, content_type));
                }
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, "5xx"])
                    .observe(elapsed);
                if attempt == 0 {
                    tracing::debug!(url, status = code, "upstream 5xx on POST, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                cb.record_failure(&cb_key, probe);
                return Err(ProxyError::Upstream(code));
            }
            Err(e) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                if e.is_refused() {
                    // Not the upstream failing: the guard's refusal. Not sent again, and the
                    // breaker neither records it nor keeps the probe slot.
                    cb.release_probe(&cb_key, probe);
                    return Err(ProxyError::Refused);
                }
                let status_label = if e.is_timeout() { "timeout" } else { "error" };
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, status_label])
                    .observe(elapsed);
                if attempt == 0 {
                    tracing::debug!(url, error = %e, "upstream error on POST, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                cb.record_failure(&cb_key, probe);
                return Err(ProxyError::Network(e.to_string()));
            }
        }
    }
    cb.record_failure(&cb_key, probe);
    Err(ProxyError::Network("max retries exceeded".into()))
}

// ============================================================================
// Streaming upload helpers (shared by docker blob uploads and raw uploads)
// ============================================================================

/// Outcome of streaming a request body to a temp file with a byte budget.
pub(crate) enum StreamOutcome {
    /// Wrote N bytes successfully.
    Ok(u64),
    /// Budget exceeded — aborted before writing the offending frame (413).
    TooLarge,
    /// Request-body stream errored mid-flight (client disconnect).
    ClientGone,
    /// Local write/flush failure (500).
    Io(std::io::Error),
}

/// Stream `body` into `file`, bounded to `budget` bytes, never holding more than
/// one frame in RAM (#817). The running total is checked BEFORE each write, so at
/// most `budget` bytes ever reach disk — a request over budget aborts without
/// writing the offending frame.
///
/// CANCEL-SAFETY: a pure per-frame read→write loop with no lock held and no
/// shared state mutated. If the future is dropped mid-stream, the partially
/// written file is reclaimed by the caller's `TempFileGuard`; nothing is left
/// half-set.
pub(crate) async fn stream_body_to_file(
    body: Body,
    file: &mut tokio::fs::File,
    budget: u64,
) -> StreamOutcome {
    use tokio::io::AsyncWriteExt;
    let mut stream = body.into_data_stream();
    let mut written: u64 = 0;
    while let Some(frame) = stream.next().await {
        let chunk = match frame {
            Ok(c) => c,
            Err(_) => return StreamOutcome::ClientGone,
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > budget {
            return StreamOutcome::TooLarge;
        }
        if let Err(e) = file.write_all(&chunk).await {
            return StreamOutcome::Io(e);
        }
    }
    if let Err(e) = file.flush().await {
        return StreamOutcome::Io(e);
    }
    // Durability: put_from_path's direct-rename commit relies on the caller
    // having fsync'd the source — without this, a power loss just after the
    // rename can leave the key's directory entry pointing at data that never
    // reached disk (latent for docker since the switch to streaming; #846).
    if let Err(e) = file.sync_all().await {
        return StreamOutcome::Io(e);
    }
    // Postcondition: a successful stream never exceeds the budget — the loop
    // returns TooLarge before writing any frame that would cross it.
    debug_assert!(
        written <= budget,
        "stream_body_to_file wrote {written} bytes > budget {budget}"
    );
    StreamOutcome::Ok(written)
}

/// Parse the `Content-Length` header, if present and well-formed.
pub(crate) fn content_length(headers: &axum::http::HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
}

/// RAII: delete a temp file on drop unless disarmed.
///
/// Ensures temp files are cleaned up on ALL error paths (network errors,
/// hash mismatch, panics, early returns via `?` operator) — #580.
pub(crate) struct TempFileGuard {
    path: Option<std::path::PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Disarm the guard — caller takes ownership of cleanup.
    /// Call this after successful `put_from_path` (which moves/deletes the file).
    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// sha256 of a file's contents, read in 256 KiB chunks — used to hash a
/// streamed upload without ever holding the body in memory.
pub(crate) async fn sha256_of_file(path: &std::path::Path) -> std::io::Result<String> {
    let file = tokio::fs::File::open(path).await?;
    sha256_of_reader(file).await
}

async fn sha256_of_reader(
    mut reader: impl tokio::io::AsyncRead + Unpin,
) -> std::io::Result<String> {
    use sha2::Digest;
    use tokio::io::AsyncReadExt;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match reader.read(&mut buf).await? {
            0 => break,
            n => hasher.update(&buf[..n]),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

// ============================================================================
// Conditional revalidation (#596)
// ============================================================================

/// Upstream cache validators persisted next to a cached object so a later
/// revalidation can send `If-None-Match` / `If-Modified-Since`. Stored as a
/// `<key>.meta` JSON sidecar — filesystem-first, survives restarts (ADR-2).
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Validators {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// Unix seconds of the last upstream confirmation: a 200, or a 304 that kept the copy. A cache
    /// that does not write its body again on a 304 takes its freshness from this (npm packuments,
    /// #1064); a sidecar without it leaves the body's write time as the freshness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<u64>,
}

impl Validators {
    /// True if at least one validator is present to drive a conditional request.
    pub fn is_some(&self) -> bool {
        self.etag.is_some() || self.last_modified.is_some()
    }
}

/// Outcome of a conditional upstream request.
pub(crate) enum Revalidation {
    /// Upstream answered `304 Not Modified` — the cached body is still valid.
    NotModified,
    /// Upstream answered `200` with a (possibly) new body and fresh validators.
    Modified {
        body: Vec<u8>,
        validators: Validators,
    },
}

/// Storage key of the validator sidecar for a cached object.
pub(crate) fn validators_key(key: &str) -> String {
    format!("{key}.meta")
}

/// Read the stored upstream validators for `key`, if any. Fail-open: any
/// read/parse error yields `None` (caller does a full fetch).
pub(crate) async fn read_validators(storage: &crate::Storage, key: &str) -> Option<Validators> {
    let data = storage.get(&validators_key(key)).await.ok()?;
    serde_json::from_slice::<Validators>(&data).ok()
}

/// Persist upstream validators next to `key`. Written AFTER the body so a
/// sidecar never advertises freshness for a body that is not there. With nothing
/// to store, validators already there are removed: they are of the body before,
/// and would confirm this one. A sidecar that names none stays: npm dates a copy
/// by an emptied one.
pub(crate) async fn write_validators(storage: &crate::Storage, key: &str, v: &Validators) {
    if !v.is_some() {
        let held = read_validators(storage, key).await;
        if held.is_some_and(|held| held.is_some()) {
            if let Err(e) = storage.delete(&validators_key(key)).await {
                tracing::warn!(key = %key, error = ?e, "failed to remove validator sidecar");
            }
        }
        return;
    }
    if let Ok(data) = serde_json::to_vec(v) {
        if let Err(e) = storage.put(&validators_key(key), &data).await {
            tracing::warn!(key = %key, error = ?e, "failed to write validator sidecar");
        }
    }
}

fn header_string(resp: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Conditional upstream fetch (#596). Sends `If-None-Match`/`If-Modified-Since`
/// from `validators`; returns `NotModified` on 304 (no body downloaded) or
/// `Modified { body, validators }` on 200. With empty `validators` it sends no
/// conditional headers, so it always yields `Modified` — that is how the full
/// fetch path captures validators for the first time.
///
/// Circuit breaker: 304/200 record success; transport/5xx and a 200 whose body
/// cannot be read record failure; 4xx returns `NotFound` (matching
/// `proxy_fetch_core`). No retry — revalidation is a lightweight check and the
/// caller falls back to a full fetch on error.
pub(crate) async fn proxy_fetch_conditional(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    validators: &Validators,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Revalidation, ProxyError> {
    conditional_fetch(
        client,
        url,
        (timeout, auth, validators),
        (cb, scope.into()),
        false,
    )
    .await
}

/// [`proxy_fetch_conditional`] keeping what a 4xx other than "not found" says: a 401 or 403 is
/// the upstream refusing NORA's credential, or asking for one (`CredentialsRefused`, #1196); a
/// 429 is a rate limit (`RateLimited`, #1191), recorded so the upstream is not asked again
/// before its `Retry-After`, and an upstream still inside such a window is not asked at all.
/// For a format whose callers tell those apart from a missing document.
pub(crate) async fn proxy_fetch_conditional_refusals(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    validators: &Validators,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Revalidation, ProxyError> {
    conditional_fetch(
        client,
        url,
        (timeout, auth, validators),
        (cb, scope.into()),
        true,
    )
    .await
}

async fn conditional_fetch(
    client: &crate::upstream_client::UpstreamClient,
    url: &str,
    (timeout, auth, validators): (Duration, Option<UpstreamAuth<'_>>, &Validators),
    (cb, scope): (&CircuitBreakerRegistry, BreakerScope<'_>),
    refusals: bool,
) -> Result<Revalidation, ProxyError> {
    let auth_header = upstream_auth_header(auth)?;
    let cb_key = scope.key();
    if refusals {
        cb.rate_limits().check(&cb_key)?;
    }
    let probe = cb.check(&cb_key)?;

    let mut request = client.get(url).timeout(timeout);
    if let Some(value) = auth_header {
        request = request.header(header::AUTHORIZATION, value);
    }
    if let Some(ref etag) = validators.etag {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    if let Some(ref lm) = validators.last_modified {
        request = request.header(header::IF_MODIFIED_SINCE, lm);
    }

    match request.send().await {
        Ok(response) => {
            let status = response.status();
            if status == reqwest::StatusCode::NOT_MODIFIED {
                cb.record_success(&cb_key, probe);
                return Ok(Revalidation::NotModified);
            }
            if status.is_success() {
                let new_validators = Validators {
                    etag: header_string(&response, header::ETAG),
                    last_modified: header_string(&response, header::LAST_MODIFIED),
                    checked: None,
                };
                return match response.bytes().await {
                    Ok(body) => {
                        cb.record_success(&cb_key, probe);
                        Ok(Revalidation::Modified {
                            body: body.to_vec(),
                            validators: new_validators,
                        })
                    }
                    Err(e) => {
                        // 2xx but the body could not be read (e.g. a mid-stream
                        // drop) — a fetch failure for the breaker, as in
                        // proxy_fetch_core; unreported, a half-open probe would
                        // hold its slot until the #585 stall recovery.
                        cb.record_failure(&cb_key, probe);
                        Err(ProxyError::Network(e.to_string()))
                    }
                };
            }
            let code = status.as_u16();
            if (400..500).contains(&code) {
                // 4xx — upstream alive; recover the breaker without clearing a
                // real failure tally, consistent with proxy_fetch_core (#606).
                cb.record_alive(&cb_key, probe);
                if refusals {
                    match code {
                        401 | 403 => return Err(ProxyError::CredentialsRefused),
                        429 => {
                            let retry_after = response.headers().get(header::RETRY_AFTER);
                            return Err(cb
                                .rate_limits()
                                .limited(&cb_key, retry_after.map(|v| v.as_bytes())));
                        }
                        _ => {}
                    }
                }
                return Err(ProxyError::NotFound);
            }
            if status.is_redirection() {
                // A redirect the client did not follow (off the upstream's origin): the
                // upstream answered, as in proxy_fetch_core.
                cb.record_alive(&cb_key, probe);
                return Err(ProxyError::Upstream(code));
            }
            cb.record_failure(&cb_key, probe);
            Err(ProxyError::Upstream(code))
        }
        // The guard's refusal: not the upstream failing; the probe goes back as it was.
        Err(e) if e.is_refused() => {
            cb.release_probe(&cb_key, probe);
            Err(ProxyError::Refused)
        }
        Err(e) => {
            cb.record_failure(&cb_key, probe);
            Err(ProxyError::Network(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_type::RegistryType;

    /// A streamed upload orphaned by a crash is reaped once idle past the bound; a
    /// file still being written is kept (#1055: a SIGKILL mid-PUT left them
    /// forever).
    #[test]
    fn test_cleanup_stream_temp_dir_reaps_only_idle_files() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().to_str().unwrap();
        let dir = stream_temp_dir(root);
        let orphan = dir.join("orphan");
        let live = dir.join("live");
        std::fs::write(&orphan, b"partial").unwrap();
        std::fs::write(&live, b"partial").unwrap();
        let idle =
            std::time::SystemTime::now() - STREAM_TEMP_MAX_AGE - std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&orphan)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(idle))
            .unwrap();

        cleanup_stream_temp_dir(root);

        assert!(!orphan.exists(), "an idle orphan must be reaped");
        assert!(live.exists(), "a file still being written must be kept");
    }

    /// 404 only when an upstream said "not found"; 502 when upstreams were asked and every
    /// one failed; 404 with no upstream at all.
    /// #1335: a 429 or 503 a client gets never names the upstream; its address is the operator's.
    #[tokio::test(start_paused = true)]
    async fn the_answer_to_a_client_names_no_upstream() {
        let key = "maven:https://mirror.internal.example/maven2";
        let body = |r: Response| async move {
            String::from_utf8(
                axum::body::to_bytes(r.into_body(), 1 << 16)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap()
        };
        let mut limited = UpstreamMiss::default();
        limited.record(&ProxyError::RateLimited {
            key: key.into(),
            retry_after: 7,
            until: tokio::time::Instant::now() + std::time::Duration::from_secs(7),
        });
        let r = limited.response("maven", "com/example/x.jar");
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let text = body(r).await;
        assert_eq!(
            text,
            "upstream is rate-limiting NORA, retry after 7 seconds"
        );
        let mut open = UpstreamMiss::default();
        open.record(&ProxyError::CircuitOpen(key.into()));
        let r = open.response("maven", "com/example/x.jar");
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let text = body(r).await;
        assert!(!text.contains("mirror.internal"), "{text}");
        assert_eq!(body(circuit_open_response(key)).await, CIRCUIT_OPEN_BODY);
    }

    #[test]
    fn a_miss_is_not_found_only_when_an_upstream_said_so() {
        use axum::http::StatusCode;
        let miss = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m.status()
        };
        let down = || ProxyError::Upstream(503);
        let unreachable = || ProxyError::Network("refused".into());
        let open = || ProxyError::CircuitOpen("maven".into());
        assert_eq!(miss(&[]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::NotFound]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::Upstream(401)]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::Upstream(499)]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::Upstream(500)]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[ProxyError::Upstream(399)]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[down()]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[unreachable()]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[open()]), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(miss(&[down(), unreachable()]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[down(), ProxyError::NotFound]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::NotFound, down()]), StatusCode::NOT_FOUND);

        // One upstream asked under two names: not found under one and failed under the
        // other is a failed upstream; another upstream's "not found" still decides 404.
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let folded = |upstreams: &[UpstreamMiss]| {
            let mut m = UpstreamMiss::default();
            for u in upstreams {
                m.record_upstream(u);
            }
            m.status()
        };
        let hub = asked(&[ProxyError::NotFound, down()]);
        let gone = asked(&[ProxyError::NotFound, ProxyError::NotFound]);
        assert_eq!(folded(&[]), StatusCode::NOT_FOUND);
        assert_eq!(folded(&[asked(&[])]), StatusCode::NOT_FOUND);
        assert_eq!(
            folded(&[asked(&[ProxyError::NotFound, down()])]),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(folded(&[gone]), StatusCode::NOT_FOUND);
        assert_eq!(
            folded(&[hub, asked(&[ProxyError::NotFound])]),
            StatusCode::NOT_FOUND
        );
    }

    /// A miss is unanswered only when every upstream asked failed or was skipped for its open
    /// breaker: one "not found", one refused credential or one rate limit is an answer, and a miss
    /// that asked nobody is not an outage.
    #[test]
    fn a_miss_is_unanswered_only_when_every_upstream_failed_or_was_skipped() {
        let miss = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let down = || ProxyError::Upstream(503);
        let unreachable = || ProxyError::Network("refused".into());
        let open = || ProxyError::CircuitOpen("docker".into());
        let limited = || ProxyError::RateLimited {
            key: "docker".into(),
            retry_after: 7,
            until: tokio::time::Instant::now() + std::time::Duration::from_secs(7),
        };
        for answers in [
            vec![down()],
            vec![unreachable()],
            vec![open()],
            vec![down(), open()],
            vec![unreachable(), down()],
        ] {
            assert!(miss(&answers).unanswered(), "{answers:?}");
        }
        for answers in [
            vec![],
            vec![ProxyError::NotFound],
            vec![ProxyError::Upstream(404)],
            vec![down(), ProxyError::NotFound],
            vec![ProxyError::CredentialsRefused],
            vec![down(), ProxyError::CredentialsRefused],
            vec![open(), ProxyError::CredentialsRefused],
            vec![limited()],
            vec![unreachable(), limited()],
        ] {
            assert!(!miss(&answers).unanswered(), "{answers:?}");
        }
        // Folded over the names one upstream was asked under: a failure under one name and
        // "not found" under the other is a failed upstream, so still no answer.
        let mut folded = UpstreamMiss::default();
        folded.record_upstream(&miss(&[ProxyError::NotFound, down()]));
        assert!(folded.unanswered());
    }

    /// An upstream that answered 429 with `retry_after` seconds.
    fn limited_for(retry_after: u64) -> ProxyError {
        ProxyError::RateLimited {
            key: format!("docker:http://limited-{retry_after}"),
            retry_after,
            until: tokio::time::Instant::now() + std::time::Duration::from_secs(retry_after),
        }
    }

    /// #1339: the `Retry-After` of a rate-limited miss is what is left of the window when NORA
    /// answers, not what the upstream said when it was asked: asking the other upstreams takes
    /// time. Several upstreams: the one whose window ends first decides, by deadline, not by the
    /// seconds each said. A miss folded in later (Docker's per-upstream misses) keeps its
    /// deadline. A window that ran out before the answer is still a 429, with the 1 s minimum.
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_miss_answers_what_is_left_of_its_window() {
        use crate::circuit_breaker::RateLimits;
        use std::time::Duration;
        let limits = RateLimits::default();
        let left = |miss: &UpstreamMiss| {
            miss.rate_limited()
                .map(|(key, secs)| (key.to_string(), secs))
        };
        let mut wrong = Vec::new();

        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://a", Some(b"30")));
        tokio::time::advance(Duration::from_secs(12)).await;
        if left(&miss) != Some(("maven:http://a".into(), 18)) {
            wrong.push(format!(
                "12 s after a 30 s window: {:?}, want 18",
                left(&miss)
            ));
        }

        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://b", Some(b"7")));
        tokio::time::advance(Duration::from_secs(4)).await;
        miss.record(&limits.limited("maven:http://c", Some(b"5")));
        if left(&miss) != Some(("maven:http://b".into(), 3)) {
            wrong.push(format!(
                "7 s at t=0 and 5 s at t=4: {:?}, want b with 3",
                left(&miss)
            ));
        }

        // One upstream twice in a miss, its window grown meanwhile: the other one now ends first.
        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://f", Some(b"5")));
        miss.record(&limits.limited("maven:http://g", Some(b"20")));
        miss.record(&limits.limited("maven:http://f", Some(b"60")));
        if left(&miss) != Some(("maven:http://g".into(), 20)) {
            wrong.push(format!(
                "a grown window and another: {:?}, want g with 20",
                left(&miss)
            ));
        }

        let asked = UpstreamMiss::of(&limits.limited("docker:http://d", Some(b"40")));
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut miss = UpstreamMiss::default();
        miss.record_upstream(&asked);
        if left(&miss) != Some(("docker:http://d".into(), 30)) {
            wrong.push(format!("folded in 10 s later: {:?}, want 30", left(&miss)));
        }
        if left(&miss.for_listing()) != Some(("docker:http://d".into(), 30)) {
            wrong.push(format!(
                "for a listing: {:?}, want 30",
                left(&miss.for_listing())
            ));
        }

        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://e", Some(b"1")));
        tokio::time::advance(Duration::from_secs(3)).await;
        if miss.status() != StatusCode::TOO_MANY_REQUESTS || left(&miss).map(|(_, s)| s) != Some(1)
        {
            wrong.push(format!(
                "run out before the answer: {} {:?}",
                miss.status(),
                left(&miss)
            ));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// #1191: an upstream that rate-limited NORA said nothing about the artifact: alone it is a
    /// 429, never 404, and an upstream asked under two names that answered 404 to one and 429
    /// to the other did not say "not found" either. A real 404 stays 404.
    #[test]
    fn an_upstream_rate_limit_is_not_a_missing_artifact() {
        use axum::http::StatusCode;
        assert_eq!(
            UpstreamMiss::of(&limited_for(7)).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            UpstreamMiss::of(&ProxyError::Upstream(404)).status(),
            StatusCode::NOT_FOUND
        );

        let mut hub = UpstreamMiss::default();
        hub.record(&ProxyError::Upstream(404));
        hub.record(&limited_for(7));
        let mut folded = UpstreamMiss::default();
        folded.record_upstream(&hub);
        assert_eq!(folded.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// #1191: a rate limit decides the miss over every other answer — "not found" (the
    /// artifact may be on the limited upstream), a refused credential, an open breaker, a
    /// failure — as a 429 with the shortest wait among the limited upstreams, folded or not.
    /// Clients retry a 429 and not a 5xx (measured), and the limited upstream is the only one
    /// whose answer can change soon.
    // Paused time: the waits are deadlines from now, a slow runner must not shorten them (#1339).
    #[tokio::test(start_paused = true)]
    async fn a_rate_limit_decides_the_miss() {
        use axum::http::StatusCode;
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let limited = || limited_for(7);
        let down = || ProxyError::Upstream(503);
        let open = || ProxyError::CircuitOpen("docker:http://open".into());
        let refused = || ProxyError::CredentialsRefused;
        let missing = || ProxyError::NotFound;
        let too_many = StatusCode::TOO_MANY_REQUESTS;
        #[rustfmt::skip]
        let rows: &[(&[&[ProxyError]], StatusCode, Option<u64>)] = &[
            // per upstream, the answers under each name; status; Retry-After
            (&[&[limited()]],                        too_many, Some(7)),
            (&[&[missing()], &[limited()]],          too_many, Some(7)),
            (&[&[limited()], &[missing()]],          too_many, Some(7)),
            (&[&[missing(), limited()]],             too_many, Some(7)),
            (&[&[refused()], &[limited()]],          too_many, Some(7)),
            (&[&[open()], &[limited()]],             too_many, Some(7)),
            (&[&[down()], &[limited()]],             too_many, Some(7)),
            (&[&[limited_for(30)], &[limited_for(5)]], too_many, Some(5)),
            (&[&[limited_for(5)], &[limited_for(30)]], too_many, Some(5)),
            // without a rate limit, nothing changes
            (&[&[missing()], &[down()]],             StatusCode::NOT_FOUND, None),
            (&[&[refused()]],                        StatusCode::BAD_GATEWAY, None),
            (&[&[open()]],                           StatusCode::SERVICE_UNAVAILABLE, None),
        ];
        for (upstreams, status, wait) in rows {
            let mut miss = UpstreamMiss::default();
            for names in upstreams.iter() {
                miss.record_upstream(&asked(names));
            }
            assert_eq!(miss.status(), *status, "{upstreams:?}");
            assert_eq!(miss.rate_limited().map(|(_, s)| s), *wait, "{upstreams:?}");
            let response = miss.response("docker", "myorg/app:1");
            assert_eq!(response.status(), *status, "{upstreams:?}");
            if let Some(wait) = wait {
                let header = response.headers().get(header::RETRY_AFTER);
                assert_eq!(
                    header.and_then(|v| v.to_str().ok()),
                    Some(wait.to_string().as_str()),
                    "{upstreams:?}"
                );
            }
        }
    }

    /// #1196: an upstream that refused NORA's credentials did not say "not found": alone it is
    /// a 502 that says so; another upstream's "not found" still decides 404, as for an outage.
    #[test]
    fn a_refused_credential_fails_the_miss_and_is_named() {
        use axum::http::StatusCode;
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let folded = |upstreams: &[UpstreamMiss]| {
            let mut m = UpstreamMiss::default();
            for u in upstreams {
                m.record_upstream(u);
            }
            m
        };
        let refused = || ProxyError::CredentialsRefused;
        let down = || ProxyError::Upstream(503);
        #[rustfmt::skip]
        let rows: &[(&[&[ProxyError]], StatusCode, bool)] = &[
            // per upstream, the answers under each name it was asked; status; named refused
            (&[&[refused()]],                                StatusCode::BAD_GATEWAY, true),
            (&[&[refused(), refused()]],                     StatusCode::BAD_GATEWAY, true),
            // one upstream, two names (library/): refused under one is not "not found"
            (&[&[ProxyError::NotFound, refused()]],          StatusCode::BAD_GATEWAY, true),
            (&[&[refused(), ProxyError::NotFound]],          StatusCode::BAD_GATEWAY, true),
            // the chain: another upstream's "not found" decides
            (&[&[refused()], &[ProxyError::NotFound]],       StatusCode::NOT_FOUND,   false),
            (&[&[ProxyError::Upstream(404)], &[refused()]],  StatusCode::NOT_FOUND,   false),
            // refused and down: a 502 that names the refusal
            (&[&[refused()], &[down()]],                     StatusCode::BAD_GATEWAY, true),
            (&[&[down()], &[refused()]],                     StatusCode::BAD_GATEWAY, true),
            // no refusal: as before
            (&[&[down()]],                                   StatusCode::BAD_GATEWAY, false),
            (&[],                                            StatusCode::NOT_FOUND,   false),
        ];
        for (upstreams, status, named) in rows {
            let each: Vec<UpstreamMiss> = upstreams.iter().map(|a| asked(a)).collect();
            let miss = folded(&each);
            assert_eq!(miss.status(), *status, "{upstreams:?}");
            assert_eq!(miss.credentials_refused(), *named, "{upstreams:?}");
        }
    }

    /// #1198: an upstream skipped for its open breaker was not asked. An answer from another
    /// upstream still decides 404; otherwise the miss is the 503 an open breaker always was,
    /// naming the first skipped upstream, even beside upstreams that failed.
    #[tokio::test]
    async fn an_open_breaker_is_503_unless_an_upstream_answered() {
        use axum::http::StatusCode;
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let open = |key: &str| ProxyError::CircuitOpen(key.into());
        let down = || ProxyError::Upstream(503);
        let refused = || ProxyError::CredentialsRefused;
        let a = "docker:https://a.example";
        let b = "docker:https://b.example";
        #[rustfmt::skip]
        let rows: &[(&[&[ProxyError]], StatusCode, Option<&str>)] = &[
            // per upstream, the answers under each name it was asked; status; key in the body
            (&[&[open(a)]],                                StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a), open(a)]],                       StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a)], &[open(b)]],                    StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a)], &[down()]],                     StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[down()], &[open(b)]],                     StatusCode::SERVICE_UNAVAILABLE, Some(b)),
            (&[&[open(a)], &[refused()]],                  StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a)], &[ProxyError::NotFound]],       StatusCode::NOT_FOUND,           None),
            (&[&[ProxyError::Upstream(400)], &[open(b)]],  StatusCode::NOT_FOUND,           None),
            // one upstream, two names (library/): open under one is not "not found"
            (&[&[ProxyError::NotFound, open(a)]],          StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            // no open breaker: as before
            (&[&[down()], &[down()]],                      StatusCode::BAD_GATEWAY,         None),
        ];
        for (upstreams, status, key) in rows {
            let mut miss = UpstreamMiss::default();
            for u in upstreams.iter().map(|a| asked(a)) {
                miss.record_upstream(&u);
            }
            assert_eq!(miss.status(), *status, "{upstreams:?}");
            assert!(!miss.credentials_refused(), "{upstreams:?}");
            let response = miss.response("docker", "x");
            assert_eq!(response.status(), *status, "{upstreams:?}");
            if let Some(key) = key {
                assert_eq!(
                    response.headers().get("retry-after").map(|v| v.as_bytes()),
                    Some(b"30".as_slice()),
                    "{upstreams:?}"
                );
                let body = axum::body::to_bytes(response.into_body(), 1 << 16)
                    .await
                    .unwrap();
                // The body names no upstream (#1335); the key is only in the log.
                assert_eq!(
                    body.as_ref(),
                    CIRCUIT_OPEN_BODY.as_bytes(),
                    "{upstreams:?} {key}"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_proxy_fetch_invalid_url() {
        let client = crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new());
        let cb = crate::circuit_breaker::CircuitBreakerRegistry::new(
            crate::config::CircuitBreakerConfig::default(),
        );
        let result = proxy_fetch(
            &client,
            "http://127.0.0.1:1/nonexistent",
            Duration::from_secs(2),
            None,
            &cb,
            RegistryType::Docker, // arbitrary variant, testing proxy logic not registry type
        )
        .await;
        assert!(matches!(result, Err(ProxyError::Network(_))));
    }

    // --- Policy/geo upstream block observability (#881) ---

    #[test]
    fn policy_block_reason_detects_waf_geo() {
        use reqwest::header::HeaderMap;
        let mut geo = HeaderMap::new();
        geo.insert("x-amzn-waf-reason", "geo".parse().unwrap());
        assert_eq!(policy_block_reason(&geo), Some("geo"));

        let mut other = HeaderMap::new();
        other.insert("x-amzn-waf-reason", "rate-based".parse().unwrap());
        assert_eq!(policy_block_reason(&other), Some("waf"));

        // A genuine 4xx (no WAF signature) is not a policy block.
        assert_eq!(policy_block_reason(&HeaderMap::new()), None);
    }

    /// A geo-blocked upstream 4xx (WAF `x-amzn-waf-reason: geo`) bumps the policy-block
    /// metric and is still relayed as `NotFound`; a plain 4xx does neither (#881).
    #[tokio::test]
    async fn upstream_waf_geo_block_surfaced_but_plain_4xx_silent() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Geo-blocked upstream: 404 + x-amzn-waf-reason: geo.
        let blocked = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404).insert_header("x-amzn-waf-reason", "geo"))
            .mount(&blocked)
            .await;
        let reg = RegistryType::Terraform;
        let before = UPSTREAM_POLICY_BLOCKED_TOTAL
            .with_label_values(&[reg.as_str(), "geo"])
            .get();
        let r = proxy_fetch_text(
            &crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new()),
            &blocked.uri(),
            Duration::from_secs(5),
            None,
            None,
            &noop_cb(),
            reg,
        )
        .await;
        assert!(matches!(r, Err(ProxyError::NotFound)));
        assert_eq!(
            UPSTREAM_POLICY_BLOCKED_TOTAL
                .with_label_values(&[reg.as_str(), "geo"])
                .get(),
            before + 1,
            "a WAF geo 4xx must bump the policy-block metric"
        );

        // Control: a plain 404 (no WAF signature) must NOT bump the metric.
        let plain = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&plain)
            .await;
        let reg2 = RegistryType::Cargo;
        let before2 = UPSTREAM_POLICY_BLOCKED_TOTAL
            .with_label_values(&[reg2.as_str(), "geo"])
            .get();
        let r2 = proxy_fetch_text(
            &crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new()),
            &plain.uri(),
            Duration::from_secs(5),
            None,
            None,
            &noop_cb(),
            reg2,
        )
        .await;
        assert!(matches!(r2, Err(ProxyError::NotFound)));
        assert_eq!(
            UPSTREAM_POLICY_BLOCKED_TOTAL
                .with_label_values(&[reg2.as_str(), "geo"])
                .get(),
            before2,
            "a plain 4xx must NOT bump the policy-block metric"
        );
    }

    // --- Conditional revalidation (#596) ---

    fn noop_cb() -> CircuitBreakerRegistry {
        CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig::default())
    }

    /// With no stored validators, the conditional fetch sends no `If-None-Match`,
    /// always gets a 200, and captures the upstream validators (this is also the
    /// full-fetch path that seeds the sidecar for next time).
    #[tokio::test]
    async fn conditional_200_captures_validators() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"v1\"")
                    .set_body_string("BODY-V1"),
            )
            .mount(&upstream)
            .await;

        let cb = noop_cb();
        let out = proxy_fetch_conditional(
            &crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new()),
            &upstream.uri(),
            Duration::from_secs(5),
            None,
            &Validators::default(),
            &cb,
            RegistryType::Npm,
        )
        .await
        .unwrap();

        match out {
            Revalidation::Modified { body, validators } => {
                assert_eq!(body, b"BODY-V1");
                assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
            }
            Revalidation::NotModified => panic!("expected Modified"),
        }
    }

    /// When validators are present they are sent as `If-None-Match`, and a 304
    /// yields `NotModified` with NO body download. The mock only answers 304 when
    /// the header is present, so a pass proves the header was sent.
    #[tokio::test]
    async fn conditional_304_sends_if_none_match_and_returns_not_modified() {
        use wiremock::matchers::{header_exists, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;

        let validators = Validators {
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
            checked: None,
        };
        let cb = noop_cb();
        let out = proxy_fetch_conditional(
            &crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new()),
            &upstream.uri(),
            Duration::from_secs(5),
            None,
            &validators,
            &cb,
            RegistryType::Npm,
        )
        .await
        .unwrap();

        assert!(matches!(out, Revalidation::NotModified));
    }

    /// Run one half-open probe through `proxy_fetch_conditional` against an
    /// upstream that answers with a 200 declaring `declared_len` bytes, writes
    /// `body`, and hangs up — with `declared_len > body.len()` the body breaks off
    /// mid-stream. The breaker (threshold 1, reset 1 h, so the #585 stall
    /// recovery cannot release the slot during the test) is tripped and its open
    /// timer backdated first, so the call IS the probe.
    async fn conditional_half_open_probe(
        cb: &CircuitBreakerRegistry,
        declared_len: usize,
        body: &[u8],
    ) -> Result<Revalidation, ProxyError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let serve_once = async {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {declared_len}\r\nconnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
        };

        cb.record_failure("npm", crate::circuit_breaker::ProbeToken::BACKGROUND);
        cb.expire_open_for_test("npm");
        let client = crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new());
        let validators = Validators::default();
        let fetch = proxy_fetch_conditional(
            &client,
            &upstream,
            Duration::from_secs(5),
            None,
            &validators,
            cb,
            RegistryType::Npm,
        );
        let ((), out) = tokio::join!(serve_once, fetch);
        out
    }

    fn half_open_test_cb() -> CircuitBreakerRegistry {
        CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 1,
            reset_timeout: 3600,
            overrides: std::collections::HashMap::new(),
        })
    }

    /// A half-open probe that gets a 200 whose body breaks off must report back
    /// as a failure, exactly like `proxy_fetch_core` ("2xx but the body could not
    /// be read"). Unreported, the probe slot stays held, and every request is
    /// rejected with CircuitOpen until the #585 stall recovery (reset_timeout)
    /// gives up on it.
    #[tokio::test]
    async fn conditional_truncated_200_returns_the_probe_as_a_failure() {
        let cb = half_open_test_cb();

        match conditional_half_open_probe(&cb, 64, b"only-part-of-the-body").await {
            Err(ProxyError::Network(_)) => {}
            Err(e) => panic!("a broken-off body is a network error, got {e:?}"),
            Ok(_) => panic!("a broken-off body must not be returned as a revalidation"),
        }

        // The breaker counted the failed probe: back to Open, not stuck HalfOpen.
        let health = cb.health_snapshot("npm").expect("breaker recorded");
        assert_eq!(
            health.status, "open",
            "the failed probe must re-open the breaker"
        );

        // The probe slot came back: once the open timer runs out, a new probe is
        // granted. A probe that never reported keeps the slot and this check is
        // CircuitOpen for the whole reset_timeout.
        cb.expire_open_for_test("npm");
        assert!(
            cb.check("npm").is_ok(),
            "the probe slot must be released, not held by the lost probe"
        );
    }

    /// Control for the harness above: the same raw upstream with a complete body
    /// is a successful probe that closes the breaker, so the failure above comes
    /// from the broken-off body and not from the harness.
    #[tokio::test]
    async fn conditional_complete_200_closes_the_half_open_breaker() {
        let body: &[u8] = b"the-whole-body";
        let cb = half_open_test_cb();

        match conditional_half_open_probe(&cb, body.len(), body).await {
            Ok(Revalidation::Modified { body: got, .. }) => assert_eq!(got, body),
            Ok(Revalidation::NotModified) => panic!("expected Modified, got NotModified"),
            Err(e) => panic!("expected Modified, got {e:?}"),
        }
        assert_eq!(cb.health_snapshot("npm").unwrap().status, "closed");
    }

    /// Every shared upstream helper sends the credential with its own scheme (#1055).
    /// The mock answers only when the exact `Authorization` value arrives, so each
    /// `Ok` proves the header went out as `Bearer <token>` / `Basic <b64>` — a helper
    /// that dropped the header or forced Basic would get a 404 instead.
    #[tokio::test]
    async fn every_upstream_helper_sends_the_configured_scheme() {
        use wiremock::matchers::{header, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (auth, expected) in [
            (UpstreamAuth::Bearer("npm_tok-1"), "Bearer npm_tok-1"),
            (UpstreamAuth::Basic("user:pass"), "Basic dXNlcjpwYXNz"),
        ] {
            let upstream = MockServer::start().await;
            Mock::given(method("GET"))
                .and(header("authorization", expected))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&upstream)
                .await;
            Mock::given(method("POST"))
                .and(header("authorization", expected))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .mount(&upstream)
                .await;
            let client = crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new());
            let cb = noop_cb();
            let url = upstream.uri();
            let t = Duration::from_secs(5);

            let bytes = proxy_fetch(&client, &url, t, Some(auth), &cb, RegistryType::Npm).await;
            assert_eq!(bytes.unwrap(), b"ok", "proxy_fetch with {expected}");

            let text =
                proxy_fetch_text(&client, &url, t, Some(auth), None, &cb, RegistryType::Npm).await;
            assert_eq!(text.unwrap(), "ok", "proxy_fetch_text with {expected}");

            let cond = proxy_fetch_conditional(
                &client,
                &url,
                t,
                Some(auth),
                &Validators::default(),
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert!(
                matches!(cond, Ok(Revalidation::Modified { .. })),
                "proxy_fetch_conditional with {expected}"
            );

            let post = proxy_forward_post(
                &client,
                &url,
                t,
                Some(auth),
                &[],
                b"{}",
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert_eq!(post.unwrap().0, 200, "proxy_forward_post with {expected}");
        }
    }

    /// A hop of a chain NORA walks itself answers 3xx: the chain goes on, and that hop
    /// says nothing about the upstream — a half-open breaker is not closed by it, the failures it
    /// counted stay, and the next hop gets the probe. Only the chain's last answer is the outcome.
    #[tokio::test]
    async fn a_3xx_hop_of_a_manual_chain_does_not_close_a_half_open_breaker() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/elsewhere"))
            .mount(&upstream)
            .await;
        let client = crate::upstream_client::UpstreamClient::unguarded(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        );
        let cb = CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 2,
            reset_timeout: 0,
            overrides: Default::default(),
        });
        let key = crate::circuit_breaker::BreakerScope::from(RegistryType::Npm).key();
        cb.record_failure(&key, crate::circuit_breaker::ProbeToken::BACKGROUND);
        cb.record_failure(&key, crate::circuit_breaker::ProbeToken::BACKGROUND);
        let hop = proxy_fetch_hop(
            &client,
            &upstream.uri(),
            Duration::from_secs(5),
            None,
            &cb,
            RegistryType::Npm,
        )
        .await;
        assert!(matches!(hop, Ok(Hopped::Redirect(_))), "{hop:?}");
        let health = cb.health_snapshot("npm").expect("breaker recorded");
        assert_ne!(
            health.status, "closed",
            "a 3xx hop closed the half-open breaker"
        );
        assert_eq!(
            health.failure_count, 2,
            "a 3xx hop reset the failures counted"
        );
        assert!(
            cb.check(&key).is_ok(),
            "the next hop of the chain gets the probe"
        );
    }

    /// A credential that cannot be a header never reaches the wire and is not an
    /// upstream outage: with a breaker that opens on the first failure, repeated
    /// bad-credential calls leave it closed. Control: one real network failure under
    /// the same config does open it, so the config is live and the test not vacuous.
    #[tokio::test]
    async fn invalid_credential_neither_sent_nor_counted_by_breaker() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&upstream)
            .await;
        let client = crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new());
        let t = Duration::from_secs(5);
        let strict = || {
            CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig {
                enabled: true,
                failure_threshold: 1,
                reset_timeout: 300,
                overrides: Default::default(),
            })
        };

        let cb = strict();
        for _ in 0..3 {
            let bad = proxy_fetch(
                &client,
                &upstream.uri(),
                t,
                Some(UpstreamAuth::Bearer("tok\n")),
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert!(matches!(bad, Err(ProxyError::Network(_))));
        }
        let requests = upstream.received_requests().await.unwrap();
        assert!(
            requests.is_empty(),
            "a bad credential must not reach the upstream"
        );
        let good = proxy_fetch(&client, &upstream.uri(), t, None, &cb, RegistryType::Npm).await;
        assert_eq!(good.unwrap(), b"ok", "breaker must still be closed");

        // Control: a genuine transport failure opens the same strict breaker.
        let cb = strict();
        let refused = proxy_fetch(
            &client,
            "http://127.0.0.1:1/x",
            t,
            None,
            &cb,
            RegistryType::Npm,
        )
        .await;
        assert!(matches!(refused, Err(ProxyError::Network(_))));
        let after = proxy_fetch(&client, &upstream.uri(), t, None, &cb, RegistryType::Npm).await;
        assert!(
            matches!(after, Err(ProxyError::CircuitOpen(_))),
            "control: breaker opens"
        );
    }

    /// Validators round-trip through storage (the sidecar lives on disk, so they
    /// survive a restart) — acceptance criterion for #596.
    #[tokio::test]
    async fn validators_sidecar_roundtrips_through_storage() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::Storage::new_local(dir.path().to_str().unwrap());

        // No body yet, but the sidecar is just another key — write then read.
        let key = "npm/pkg/metadata.json";
        let v = Validators {
            etag: Some("\"abc\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2026 07:28:00 GMT".to_string()),
            checked: None,
        };
        write_validators(&storage, key, &v).await;

        // Fresh Storage over the same dir = "after restart".
        let reloaded = crate::Storage::new_local(dir.path().to_str().unwrap());
        let got = read_validators(&reloaded, key)
            .await
            .expect("sidecar persists");
        assert_eq!(got, v);
        assert_eq!(validators_key(key), "npm/pkg/metadata.json.meta");
    }

    /// An empty validator set writes no sidecar (nothing to persist).
    #[tokio::test]
    async fn empty_validators_write_no_sidecar() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::Storage::new_local(dir.path().to_str().unwrap());
        write_validators(&storage, "npm/x/metadata.json", &Validators::default()).await;
        assert!(read_validators(&storage, "npm/x/metadata.json")
            .await
            .is_none());
    }

    /// What the router hands a handler for paths with empty segments (axum 0.8 / matchit 0.8):
    /// a `{param}` followed by a literal `/` matches an EMPTY segment; `Path` percent-decodes,
    /// so `%2F` puts `/` inside a single `{param}`; `{*rest}` keeps `//`, a leading `/` and a
    /// trailing `/`; nothing normalizes. Every handler must refuse such names itself.
    #[tokio::test]
    async fn the_router_hands_empty_segments_to_handlers_as_sent() {
        use crate::test_helpers::{body_bytes, send};
        use axum::extract::Path;
        use axum::http::{Method, StatusCode};
        use axum::routing::get;

        async fn one(Path(p): Path<String>) -> String {
            format!("[{p}]")
        }
        async fn two(Path((a, b)): Path<(String, String)>) -> String {
            format!("[{a}][{b}]")
        }
        let app: axum::Router = axum::Router::new()
            .route("/simple/{name}/", get(one))
            .route("/simple/{name}/{filename}", get(two))
            .route("/gems/info/{name}", get(one))
            .route("/w/{*path}", get(one))
            .route("/r/{repo}/{*path}", get(two));
        let cases = [
            ("/simple//", Some("[]")),
            ("/simple//x", Some("[][x]")),
            ("/simple/foo%2F/", Some("[foo/]")),
            ("/simple/%2Ffoo/x", Some("[/foo][x]")),
            ("/gems/info/", None),
            ("/gems/info/x%2F%2Fy", Some("[x//y]")),
            ("/w/a//b", Some("[a//b]")),
            ("/w//a", Some("[/a]")),
            ("/w/a/b/", Some("[a/b/]")),
            ("/w/a%2F%2Fb", Some("[a//b]")),
            ("/r//x", Some("[][x]")),
            ("/r/a//b", Some("[a][/b]")),
        ];
        for (uri, want) in cases {
            let resp = send(&app, Method::GET, uri, axum::body::Body::empty()).await;
            match want {
                Some(body) => {
                    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
                    assert_eq!(&body_bytes(resp).await[..], body.as_bytes(), "{uri}");
                }
                None => assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}"),
            }
        }
    }
}

/// An allowlist entry that pins an artifact's SHA-256 refuses other bytes on the first download
/// from the upstream, in every format that checks it on a cache hit: the pin is the operator's
/// statement of what the artifact is, and the first client (often CI) is the one it protects.
#[cfg(test)]
mod first_download_integrity {
    #![allow(clippy::unwrap_used)]

    use crate::config::{Config, CurationMode, MavenProxyEntry};
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use sha2::Digest;
    use wiremock::matchers::{any, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SERVED: &[u8] = b"TAMPERED";

    /// An upstream that answers every request with bytes other than the pinned ones.
    async fn upstream() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(SERVED.to_vec()))
            .mount(&server)
            .await;
        server
    }

    /// Requests `uri` twice under an allowlist that pins `name@version` to the SHA-256 of
    /// b"GOOD"; both answers are 403 and neither carries the upstream's bytes.
    async fn refused(
        server: &MockServer,
        registry: &str,
        name: &str,
        version: &str,
        uri: &str,
        configure: fn(&mut Config, String),
    ) {
        let entries = serde_json::json!([
            {"registry": registry, "name": name, "version": version, "integrity": pinned()}
        ]);
        refused_entries(server, registry, entries, uri, configure).await;
    }

    fn pinned() -> String {
        format!("sha256:{}", hex::encode(sha2::Sha256::digest(b"GOOD")))
    }

    /// A context in enforce mode with an allowlist of `entries`, its upstream at `url`.
    fn enforced(
        entries: serde_json::Value,
        url: String,
        configure: fn(&mut Config, String),
    ) -> crate::test_helpers::TestContext {
        let dir = tempfile::tempdir().unwrap();
        let allowlist = dir.path().join("allowlist.json");
        std::fs::write(
            &allowlist,
            serde_json::json!({"version": 1, "entries": entries}).to_string(),
        )
        .unwrap();
        let allowlist = allowlist.to_string_lossy().into_owned();
        // The allowlist is read when the context is built; the directory may go after that.
        let ctx = create_test_context_with_config(move |cfg| {
            configure(cfg, url);
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        drop(dir);
        ctx
    }

    async fn refused_entries(
        server: &MockServer,
        registry: &str,
        entries: serde_json::Value,
        uri: &str,
        configure: fn(&mut Config, String),
    ) {
        let ctx = enforced(entries, server.uri(), configure);
        for attempt in ["first download", "second download"] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            let status = resp.status();
            let body = body_bytes(resp).await;
            assert!(
                !body.windows(SERVED.len()).any(|w| w == SERVED),
                "{registry} {attempt}: the upstream's bytes were served"
            );
            assert_eq!(status, StatusCode::FORBIDDEN, "{registry} {attempt}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    #[tokio::test]
    async fn maven() {
        let s = upstream().await;
        let uri = "/maven2/com/corp/lib/1.0.0/lib-1.0.0.jar";
        refused(&s, "maven", "com.corp:lib", "1.0.0", uri, |c, u| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(u)];
        })
        .await;
    }

    #[tokio::test]
    async fn cargo() {
        let s = upstream().await;
        let uri = "/cargo/api/v1/crates/corp-lib/1.0.0/download";
        refused(&s, "cargo", "corp-lib", "1.0.0", uri, |c, u| {
            c.cargo.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn npm() {
        let s = upstream().await;
        crate::registry::npm::mount_listing(
            &s,
            "corp-lib",
            &[("1.0.0", "corp-lib/-/corp-lib-1.0.0.tgz")],
        )
        .await;
        let uri = "/npm/corp-lib/-/corp-lib-1.0.0.tgz";
        refused(&s, "npm", "corp-lib", "1.0.0", uri, |c, u| {
            c.npm.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn pypi() {
        let s = MockServer::start().await;
        let file = format!("{}/files/corp_lib-1.0.0.tar.gz", s.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{file}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&s)
            .await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(SERVED.to_vec()))
            .mount(&s)
            .await;
        let uri = "/simple/corp-lib/corp_lib-1.0.0.tar.gz";
        refused(&s, "pypi", "corp-lib", "1.0.0", uri, |c, u| {
            c.pypi.proxies = serde_json::from_value(serde_json::json!([u])).unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn gems() {
        let s = upstream().await;
        refused(
            &s,
            "gems",
            "corp",
            "1.0.0",
            "/gems/gems/corp-1.0.0.gem",
            |c, u| {
                c.gems.enabled = true;
                c.gems.proxy = Some(u);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn nuget() {
        let s = upstream().await;
        let uri = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg";
        refused(&s, "nuget", "corp.lib", "1.0.0", uri, |c, u| {
            c.nuget.enabled = true;
            c.nuget.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn pub_dart() {
        let s = upstream().await;
        let uri = "/pub/packages/corp/versions/1.0.0.tar.gz";
        refused(&s, "pub", "corp", "1.0.0", uri, |c, u| {
            c.pub_dart.enabled = true;
            c.pub_dart.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn ansible() {
        let s = upstream().await;
        let uri = "/ansible/download/corp-lib-1.0.0.tar.gz";
        refused(&s, "ansible", "corp.lib", "1.0.0", uri, |c, u| {
            c.ansible.enabled = true;
            c.ansible.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn cpan() {
        let s = upstream().await;
        let uri = "/cpan/authors/id/C/CO/CORP/Corp-Lib-1.0.tar.gz";
        refused(&s, "cpan", "Corp-Lib", "1.0", uri, |c, u| {
            c.cpan.enabled = true;
            c.cpan.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn docker_manifest() {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/vnd.docker.distribution.manifest.v2+json",
                    )
                    .set_body_bytes(SERVED.to_vec()),
            )
            .mount(&s)
            .await;
        refused(
            &s,
            "docker",
            "corp/app",
            "1.0",
            "/v2/corp/app/manifests/1.0",
            |c, u| {
                c.docker.upstreams = vec![crate::config::DockerUpstream {
                    metadata_ttl: None,
                    url: u,
                    auth: None,
                    namespace: None,
                    prefix: None,
                    namespaces: Vec::new(),
                }];
            },
        )
        .await;
    }

    /// A gem file name read two ways: the pin of the second reading holds.
    #[tokio::test]
    async fn gems_every_reading_of_the_file_name() {
        let s = upstream().await;
        let entries = serde_json::json!([
            {"registry": "gems", "name": "evil", "version": "1"},
            {"registry": "gems", "name": "evil-1", "version": "2.0", "integrity": pinned()}
        ]);
        refused_entries(
            &s,
            "gems",
            entries,
            "/gems/gems/evil-1-2.0-java.gem",
            |c, u| {
                c.gems.enabled = true;
                c.gems.proxy = Some(u);
            },
        )
        .await;
    }

    /// The package file in any case of its extension.
    #[tokio::test]
    async fn nuget_upper_case_extension() {
        let s = upstream().await;
        let uri = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.NUPKG";
        refused(&s, "nuget", "corp.lib", "1.0.0", uri, |c, u| {
            c.nuget.enabled = true;
            c.nuget.proxy = Some(u);
        })
        .await;
    }

    /// Every file of a pinned Maven version, the pom as well as the jar.
    #[tokio::test]
    async fn maven_pom() {
        let s = upstream().await;
        let uri = "/maven2/com/corp/lib/1.0.0/lib-1.0.0.pom";
        refused(&s, "maven", "com.corp:lib", "1.0.0", uri, |c, u| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(u)];
        })
        .await;
    }

    /// A conan package file, as well as the recipe files.
    #[tokio::test]
    async fn conan_package_file() {
        let s = upstream().await;
        let uri = "/conan/v2/conans/corp/1.0/_/_/revisions/r1/packages/p1/revisions/pr1/files/conan_package.tgz";
        refused(&s, "conan", "corp", "1.0", uri, |c, u| {
            c.conan.enabled = true;
            c.conan.proxy = Some(u);
        })
        .await;
    }

    /// An official image asked of the upstream under its `library/` name: the pin is on the name
    /// the client asked for.
    #[tokio::test]
    async fn docker_official_image() {
        let s = MockServer::start().await;
        Mock::given(path("/v2/library/app/manifests/1.0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/vnd.docker.distribution.manifest.v2+json",
                    )
                    .set_body_bytes(SERVED.to_vec()),
            )
            .mount(&s)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&s)
            .await;
        refused(
            &s,
            "docker",
            "app",
            "1.0",
            "/v2/app/manifests/1.0",
            |c, u| {
                c.docker.upstreams = vec![crate::config::DockerUpstream {
                    metadata_ttl: None,
                    url: u,
                    auth: None,
                    namespace: None,
                    prefix: None,
                    namespaces: Vec::new(),
                }];
            },
        )
        .await;
    }

    /// A copy stored before the pin (an older release cached it on its first download): a range of
    /// it is refused like the whole file, while a range of an unpinned file is still served.
    async fn range_refused(
        registry: &str,
        name: &str,
        version: &str,
        uri: &str,
        key: &str,
        configure: fn(&mut Config, String),
    ) {
        for pin in [true, false] {
            let mut entry =
                serde_json::json!({"registry": registry, "name": name, "version": version});
            if pin {
                entry["integrity"] = serde_json::Value::String(pinned());
            }
            let ctx = enforced(
                serde_json::json!([entry]),
                "http://127.0.0.1:9".to_string(),
                configure,
            );
            ctx.state.storage.put(key, SERVED).await.unwrap();
            let resp = crate::test_helpers::send_with_headers(
                &ctx.app,
                Method::GET,
                uri,
                vec![("range", "bytes=0-")],
                "",
            )
            .await;
            let status = resp.status();
            let body = body_bytes(resp).await;
            if pin {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{registry} range of a pinned file"
                );
                assert!(
                    !body.windows(SERVED.len()).any(|w| w == SERVED),
                    "{registry}: a range served the stored bytes"
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::PARTIAL_CONTENT,
                    "{registry} range of an unpinned file"
                );
            }
        }
    }

    /// In audit mode a pin refuses nothing, so a range of a pinned file is still a range: the range
    /// serve stands down only where a byte check could refuse.
    #[tokio::test]
    async fn range_of_a_pinned_file_in_audit_mode_is_still_served() {
        let dir = tempfile::tempdir().unwrap();
        let allowlist = dir.path().join("allowlist.json");
        std::fs::write(
            &allowlist,
            serde_json::json!({"version": 1, "entries": [
                {"registry": "gems", "name": "corp", "version": "1.0.0", "integrity": pinned()}
            ]})
            .to_string(),
        )
        .unwrap();
        let allowlist = allowlist.to_string_lossy().into_owned();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.gems.enabled = true;
            cfg.gems.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.mode = CurationMode::Audit;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        ctx.state
            .storage
            .put("gems/gems/corp-1.0.0.gem", SERVED)
            .await
            .unwrap();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/gems/gems/corp-1.0.0.gem",
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    }

    /// A gem file name read two ways, a stored copy and a range: the pin of the second reading
    /// holds the range too.
    #[tokio::test]
    async fn range_of_a_gem_with_two_readings() {
        let entries = serde_json::json!([
            {"registry": "gems", "name": "evil", "version": "1"},
            {"registry": "gems", "name": "evil-1", "version": "2.0", "integrity": pinned()}
        ]);
        let ctx = enforced(entries, "http://127.0.0.1:9".to_string(), |c, u| {
            c.gems.enabled = true;
            c.gems.proxy = Some(u);
        });
        ctx.state
            .storage
            .put("gems/gems/evil-1-2.0-java.gem", SERVED)
            .await
            .unwrap();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/gems/gems/evil-1-2.0-java.gem",
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// A blocklist ahead of the allowlist in the chain (it skips this artifact): the pin still
    /// holds the range, as it holds a full download.
    #[tokio::test]
    async fn range_with_a_blocklist_ahead_of_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            serde_json::json!({"version": 1, "rules": [
                {"registry": "pypi", "name": "other-lib", "version": "*", "reason": "test"}
            ]})
            .to_string(),
        )
        .unwrap();
        let allowlist = dir.path().join("allowlist.json");
        std::fs::write(
            &allowlist,
            serde_json::json!({"version": 1, "entries": [
                {"registry": "pypi", "name": "corp-lib", "version": "1.0.0", "integrity": pinned()}
            ]})
            .to_string(),
        )
        .unwrap();
        let (blocklist, allowlist) = (
            blocklist.to_string_lossy().into_owned(),
            allowlist.to_string_lossy().into_owned(),
        );
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies =
                serde_json::from_value(serde_json::json!(["http://127.0.0.1:9"])).unwrap();
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
            cfg.curation.allowlist_path = Some(allowlist);
        });
        ctx.state
            .storage
            .put("pypi/corp-lib/corp_lib-1.0.0.tar.gz", SERVED)
            .await
            .unwrap();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// A stale copy of a pinned SNAPSHOT, served because every upstream failed: the pin holds it.
    #[tokio::test]
    async fn maven_stale_snapshot_holds_the_pin() {
        let entries = serde_json::json!([
            {"registry": "maven", "name": "com.corp:lib", "version": "1.0-SNAPSHOT", "integrity": pinned()}
        ]);
        let ctx = enforced(entries, "http://127.0.0.1:9".to_string(), |c, u| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(u)];
            c.maven.metadata_ttl = 0;
        });
        ctx.state
            .storage
            .put(
                "maven/com/corp/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
                SERVED,
            )
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/corp/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
            "",
        )
        .await;
        let status = resp.status();
        let body = body_bytes(resp).await;
        assert!(
            !body.windows(SERVED.len()).any(|w| w == SERVED),
            "stale bytes served"
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn range_gems() {
        range_refused(
            "gems",
            "corp",
            "1.0.0",
            "/gems/gems/corp-1.0.0.gem",
            "gems/gems/corp-1.0.0.gem",
            |c, u| {
                c.gems.enabled = true;
                c.gems.proxy = Some(u);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn range_maven() {
        range_refused(
            "maven",
            "com.corp:lib",
            "1.0.0",
            "/maven2/com/corp/lib/1.0.0/lib-1.0.0.jar",
            "maven/com/corp/lib/1.0.0/lib-1.0.0.jar",
            |c, u| c.maven.proxies = vec![MavenProxyEntry::Simple(u)],
        )
        .await;
    }

    #[tokio::test]
    async fn range_pypi() {
        range_refused(
            "pypi",
            "corp-lib",
            "1.0.0",
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "pypi/corp-lib/corp_lib-1.0.0.tar.gz",
            |c, u| c.pypi.proxies = serde_json::from_value(serde_json::json!([u])).unwrap(),
        )
        .await;
    }

    #[tokio::test]
    async fn range_npm() {
        range_refused(
            "npm",
            "corp-lib",
            "1.0.0",
            "/npm/corp-lib/-/corp-lib-1.0.0.tgz",
            "npm/corp-lib/tarballs/corp-lib-1.0.0.tgz",
            |c, u| c.npm.proxy = Some(u),
        )
        .await;
    }

    #[tokio::test]
    async fn conan() {
        let s = upstream().await;
        let uri = "/conan/v2/conans/corp/1.0/_/_/revisions/r1/files/conan_sources.tgz";
        refused(&s, "conan", "corp", "1.0", uri, |c, u| {
            c.conan.enabled = true;
            c.conan.proxy = Some(u);
        })
        .await;
    }
}

/// An empty `NORA_<FORMAT>_PROXY` switches the format's upstream off: the config then reads the
/// format as having no upstream, and a request for something not stored is answered 404 without
/// asking anyone. Each case names an artifact the public default upstream does serve, so a
/// fallback to that default answers 200 (or 502 offline) instead of 404.
#[cfg(test)]
mod proxy_off_means_off {
    #![allow(clippy::unwrap_used)]

    use crate::config::Config;
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    async fn not_found(uri: &str, configure: fn(&mut Config)) {
        let ctx = create_test_context_with_config(configure);
        let resp = send(&ctx.app, Method::GET, uri, "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
    }

    #[tokio::test]
    async fn gems() {
        not_found("/gems/gems/rake-13.0.6.gem", |c| {
            c.gems.enabled = true;
            c.gems.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn nuget() {
        let uri = "/nuget/v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg";
        not_found(uri, |c| {
            c.nuget.enabled = true;
            c.nuget.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn conan() {
        not_found("/conan/v2/conans/zlib/1.3.1/_/_/latest", |c| {
            c.conan.enabled = true;
            c.conan.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn terraform() {
        not_found("/terraform/v1/providers/hashicorp/null/versions", |c| {
            c.terraform.enabled = true;
            c.terraform.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn ansible() {
        let uri =
            "/ansible/api/v3/plugin/ansible/content/published/collections/index/community/general/";
        not_found(uri, |c| {
            c.ansible.enabled = true;
            c.ansible.proxy = None;
        })
        .await;
    }

    /// What is stored keeps being served, whatever its age: with the upstream off it is all
    /// there is, and nothing reaches an upstream to refresh it.
    async fn stored(uri: &str, key: &str, body: &[u8], configure: fn(&mut Config)) {
        let ctx = create_test_context_with_config(configure);
        ctx.state.storage.put(key, body).await.unwrap();
        let resp = send(&ctx.app, Method::GET, uri, "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let served = crate::test_helpers::body_bytes(resp).await;
        assert_eq!(served.as_ref(), body, "{uri}");
    }

    #[tokio::test]
    async fn gems_stored_index() {
        stored("/gems/specs.4.8.gz", "gems/specs.4.8.gz", b"SPECS", |c| {
            c.gems.enabled = true;
            c.gems.proxy = None;
            c.gems.metadata_ttl = 0;
        })
        .await;
    }

    #[tokio::test]
    async fn cpan_stored_index() {
        let key = "cpan/modules/02packages.details.txt.gz";
        stored(
            "/cpan/modules/02packages.details.txt.gz",
            key,
            b"PKGS",
            |c| {
                c.cpan.enabled = true;
                c.cpan.proxy = None;
                c.cpan.metadata_ttl = 0;
            },
        )
        .await;
    }

    #[tokio::test]
    async fn terraform_stored_versions() {
        let key = "terraform/providers/corp/thing/versions.json";
        let body = br#"{"versions":[{"version":"1.0.0"}]}"#;
        stored(
            "/terraform/v1/providers/corp/thing/versions",
            key,
            body,
            |c| {
                c.terraform.enabled = true;
                c.terraform.proxy = None;
                c.terraform.metadata_ttl = 0;
            },
        )
        .await;
    }

    #[tokio::test]
    async fn nuget_stored_version_list() {
        let key = "nuget/flatcontainer/corp.lib/index.json";
        let body = br#"{"versions":["1.0.0"]}"#;
        stored(
            "/nuget/v3/flatcontainer/corp.lib/index.json",
            key,
            body,
            |c| {
                c.nuget.enabled = true;
                c.nuget.proxy = None;
                c.nuget.metadata_ttl = 0;
            },
        )
        .await;
    }

    #[tokio::test]
    async fn cpan() {
        not_found("/cpan/authors/id/H/HA/HAARG/Moo-2.005005.tar.gz", |c| {
            c.cpan.enabled = true;
            c.cpan.proxy = None;
        })
        .await;
    }

    // ---- Every route, measured: nothing leaves NORA ----

    const TF_PROVIDER_META: &[u8] = br#"{"_nora_upstream_url":"https://releases.example/p.zip","_nora_upstream_shasums_url":"https://releases.example/SHA256SUMS","_nora_upstream_shasums_sig_url":"https://releases.example/SHA256SUMS.sig"}"#;

    /// How the upstream setting is written: absent, blank (whatever wrote it: a file, the
    /// environment or code — handlers must read it as off too), or the public default.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Mode {
        Off,
        Blank,
        On,
    }

    fn set_upstream(proxy: &mut Option<String>, mode: Mode) {
        match mode {
            Mode::Off => *proxy = None,
            Mode::Blank => *proxy = Some("  ".to_string()),
            Mode::On => {}
        }
    }

    /// Where an address goes when the upstream is on: nowhere (answered locally), to the upstream
    /// over an empty store, or to an address an earlier configuration stored (needs the seeds).
    #[derive(Clone, Copy)]
    enum Reach {
        Local,
        Cold,
        Seeded,
    }

    /// Every option that has a format ask an upstream for more than the request itself: trusted
    /// dates, and a release-age rule and the quarantine that read them — both only observing, so
    /// the answer stays the stored copy or 404.
    fn read_dates(c: &mut Config) {
        c.server.trust_upstream_dates = true;
        c.curation.mode = crate::config::CurationMode::Audit;
        c.curation.min_release_age = Some("1h".to_string());
        c.curation.quarantine = Some(crate::digest_quarantine::QuarantineMode::Observe);
    }

    /// Every route of a format with its upstream switched off, over an empty store and over one
    /// holding stale copies and the upstream addresses an earlier configuration stored: no request
    /// leaves NORA, whatever host a handler meant to ask (the client goes through a recording proxy
    /// without idle connections, so each request is seen) — a date for a release included — and
    /// the answer is the stored copy (200) or 404. The control, per address: with the public
    /// default upstream on and nothing stored, every address not marked local reaches the upstream.
    async fn no_egress(
        format: &str,
        uris: &[(&str, Reach)],
        seeds: &[(&str, &[u8])],
        configure: fn(&mut Config, Mode),
    ) {
        use crate::test_helpers::{create_test_context_with_egress_proxy, EgressRecorder};
        for mode in [Mode::Off, Mode::Blank, Mode::On] {
            let upstream_on = mode == Mode::On;
            let recorder = EgressRecorder::start().await;
            let ctx = create_test_context_with_egress_proxy(&recorder.url, move |c| {
                configure(c, mode);
                read_dates(c);
            });
            for seeded in [false, true] {
                if seeded {
                    for (key, body) in seeds {
                        ctx.state.storage.put(key, body).await.unwrap();
                    }
                }
                for (uri, reach) in uris {
                    let before = recorder.seen().await.len();
                    let status = send(&ctx.app, Method::GET, uri, "").await.status();
                    // Revalidations and cache fills that run off the request path.
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                    let seen = recorder.seen().await;
                    let asked = &seen[before..];
                    if upstream_on {
                        let expected = match reach {
                            Reach::Cold => !seeded,
                            Reach::Seeded => seeded,
                            Reach::Local => false,
                        };
                        if expected {
                            assert!(
                                !asked.is_empty(),
                                "{format} control: {uri} never reached the default upstream (seeded: {seeded})"
                            );
                        }
                    } else {
                        assert!(
                            asked.is_empty(),
                            "{format} {uri} asked with the upstream {mode:?}: {asked:?}"
                        );
                        // 200: a stored copy; 204: Terraform's module answer pointing at NORA's own
                        // source route; 404: nothing stored.
                        assert!(
                            [StatusCode::OK, StatusCode::NO_CONTENT, StatusCode::NOT_FOUND]
                                .contains(&status),
                            "{format} {uri} with the upstream {mode:?} answered {status} (seeded: {seeded})"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn gems_every_route() {
        no_egress(
            "gems",
            &[
                ("/gems/specs.4.8.gz", Reach::Cold),
                ("/gems/latest_specs.4.8.gz", Reach::Cold),
                ("/gems/prerelease_specs.4.8.gz", Reach::Cold),
                ("/gems/info/rake", Reach::Cold),
                ("/gems/gems/rake-13.0.6.gem", Reach::Cold),
                (
                    "/gems/quick/Marshal.4.8/rake-13.0.6.gemspec.rz",
                    Reach::Cold,
                ),
            ],
            &[
                ("gems/specs.4.8.gz", b"SPECS"),
                ("gems/latest_specs.4.8.gz", b"SPECS"),
                ("gems/info/rake", b"---\n13.0.6 |checksum:00"),
            ],
            |c, mode| {
                c.gems.enabled = true;
                c.gems.metadata_ttl = 0;
                set_upstream(&mut c.gems.proxy, mode);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn nuget_every_route() {
        let mut uris = Vec::new();
        for prefix in ["nuget", "chocolatey", "pwsh"] {
            for (path, reach) in [
                ("v3/index.json", Reach::Local),
                ("v3/query?q=newtonsoft", Reach::Cold),
                ("v3/autocomplete?q=newt", Reach::Cold),
                ("v3/registration/newtonsoft.json/index.json", Reach::Cold),
                (
                    "v3/registration/awssdk.core/page/3.7.0/3.7.400.json",
                    Reach::Cold,
                ),
                ("v3/flatcontainer/newtonsoft.json/index.json", Reach::Cold),
                (
                    "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                    Reach::Cold,
                ),
                (
                    "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.nuspec",
                    Reach::Cold,
                ),
                ("v3/other/resource.json", Reach::Local),
            ] {
                uris.push((format!("/{prefix}/{path}"), reach));
            }
        }
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress(
            "nuget",
            &uris,
            &[(
                "nuget/flatcontainer/newtonsoft.json/index.json",
                br#"{"versions":["13.0.1"]}"#,
            )],
            |c, mode| {
                c.nuget.enabled = true;
                c.nuget.metadata_ttl = 0;
                set_upstream(&mut c.nuget.proxy, mode);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn conan_every_route() {
        let r = "/conan/v2/conans/zlib/1.3.1/_/_";
        let uris = [
            ("/conan/v1/ping".to_string(), Reach::Local),
            ("/conan/v2/ping".to_string(), Reach::Local),
            ("/conan/v2/conans/search?q=zlib".to_string(), Reach::Cold),
            (format!("{r}/latest"), Reach::Cold),
            (format!("{r}/revisions"), Reach::Cold),
            (format!("{r}/revisions/r1/files"), Reach::Cold),
            (format!("{r}/revisions/r1/files/conanfile.py"), Reach::Cold),
            (format!("{r}/revisions/r1/packages/p1/latest"), Reach::Cold),
            (
                format!("{r}/revisions/r1/packages/p1/revisions"),
                Reach::Cold,
            ),
            (
                format!("{r}/revisions/r1/packages/p1/revisions/pr1/files"),
                Reach::Cold,
            ),
            (
                format!("{r}/revisions/r1/packages/p1/revisions/pr1/files/conan_package.tgz"),
                Reach::Cold,
            ),
        ];
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress("conan", &uris, &[], |c, mode| {
            c.conan.enabled = true;
            c.conan.metadata_ttl = 0;
            set_upstream(&mut c.conan.proxy, mode);
        })
        .await;
    }

    #[tokio::test]
    async fn terraform_every_route() {
        let d = "/terraform/v1/providers/download/hashicorp/null/3.2.2";
        let uris = [
            (
                "/terraform/.well-known/terraform.json".to_string(),
                Reach::Local,
            ),
            (
                "/terraform/v1/providers/hashicorp/null/versions".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/v1/providers/hashicorp/null/3.2.2/download/linux/amd64".to_string(),
                Reach::Cold,
            ),
            (
                format!("{d}/terraform-provider-null_3.2.2_linux_amd64.zip"),
                Reach::Cold,
            ),
            (
                format!("{d}/terraform-provider-null_3.2.2_SHA256SUMS"),
                Reach::Cold,
            ),
            (
                format!("{d}/terraform-provider-null_3.2.2_SHA256SUMS.sig"),
                Reach::Cold,
            ),
            (
                "/terraform/v1/modules/corp/net/aws/versions".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/v1/modules/corp/net/aws/1.0.0/download".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/v1/modules/download/corp/net/aws/1.0.0/source".to_string(),
                Reach::Seeded,
            ),
            (
                "/terraform/registry.terraform.io/hashicorp/null/index.json".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/registry.terraform.io/hashicorp/null/3.2.2.json".to_string(),
                Reach::Cold,
            ),
            // A version whose platforms are listed but whose archives are not stored: the mirror
            // asks for each archive (`mirror_fetch_archive`).
            (
                "/terraform/registry.terraform.io/hashicorp/random/1.0.0.json".to_string(),
                Reach::Cold,
            ),
        ];
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress(
            "terraform",
            &uris,
            &[
                (
                    "terraform/modules/corp/net/aws/1.0.0/_source_url",
                    b"https://source.example/net.tar.gz",
                ),
                (
                    "terraform/providers/hashicorp/null/3.2.2/linux_amd64.json",
                    TF_PROVIDER_META,
                ),
                (
                    "terraform/providers/hashicorp/null/versions.json",
                    br#"{"versions":[{"version":"3.2.2","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
                ),
                (
                    "terraform/providers/hashicorp/random/versions.json",
                    br#"{"versions":[{"version":"1.0.0","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
                ),
            ],
            |c, mode| {
                c.terraform.enabled = true;
                c.terraform.metadata_ttl = 0;
                set_upstream(&mut c.terraform.proxy, mode);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn ansible_every_route() {
        let v3 = "/ansible/v3/collections/community/general";
        let idx = "/ansible/api/v3/plugin/ansible/content/published/collections/index";
        let uris = [
            ("/ansible/".to_string(), Reach::Local),
            ("/ansible/api/".to_string(), Reach::Local),
            ("/ansible/v3/collections/".to_string(), Reach::Cold),
            (format!("{v3}/"), Reach::Cold),
            (format!("{v3}/versions/"), Reach::Cold),
            (format!("{v3}/versions/8.0.0/"), Reach::Cold),
            (format!("{idx}/"), Reach::Cold),
            (format!("{idx}/community/general/"), Reach::Cold),
            (format!("{idx}/community/general/versions/"), Reach::Cold),
            (format!("{idx}/community/general/versions/8.0.0/"), Reach::Cold),
            ("/ansible/download/community-general-8.0.0.tar.gz".to_string(), Reach::Cold),
            (
                "/ansible/api/v3/plugin/ansible/content/published/collections/artifacts/community-general-8.0.0.tar.gz"
                    .to_string(),
                Reach::Cold,
            ),
        ];
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress("ansible", &uris, &[], |c, mode| {
            c.ansible.enabled = true;
            c.ansible.metadata_ttl = 0;
            set_upstream(&mut c.ansible.proxy, mode);
        })
        .await;
    }

    #[tokio::test]
    async fn cpan_every_route() {
        no_egress(
            "cpan",
            &[
                ("/cpan/modules/02packages.details.txt.gz", Reach::Cold),
                ("/cpan/modules/03modlist.data.gz", Reach::Cold),
                ("/cpan/authors/01mailrc.txt.gz", Reach::Cold),
                (
                    "/cpan/authors/id/H/HA/HAARG/Moo-2.005005.tar.gz",
                    Reach::Cold,
                ),
            ],
            &[("cpan/modules/02packages.details.txt.gz", b"PKGS")],
            |c, mode| {
                c.cpan.enabled = true;
                c.cpan.metadata_ttl = 0;
                set_upstream(&mut c.cpan.proxy, mode);
            },
        )
        .await;
    }

    /// Only `upstream_url` reads a format's upstream setting in its handler: every decision about
    /// asking an upstream goes through the one rule that reads a blank setting as switched off.
    #[test]
    fn only_upstream_url_reads_the_upstream_setting() {
        for (format, field, source) in [
            ("gems", "gems", include_str!("gems.rs")),
            ("nuget", "nuget", include_str!("nuget.rs")),
            ("conan", "conan", include_str!("conan.rs")),
            ("terraform", "terraform", include_str!("terraform.rs")),
            ("ansible", "ansible", include_str!("ansible.rs")),
            ("cpan", "cpan", include_str!("cpan.rs")),
        ] {
            let code = source.split("#[cfg(test)]").next().unwrap();
            let read = format!("state.config.{field}.proxy");
            // The field itself, not `proxy_timeout` or `proxy_auth`.
            let at: Vec<usize> = code
                .match_indices(&read)
                .map(|(i, _)| i)
                .filter(|i| {
                    !code[i + read.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
                .collect();
            assert_eq!(at.len(), 1, "{format}: {read} read {} times", at.len());
            let before = &code[..at[0]];
            let function = before.rfind("\nfn ").unwrap_or(0);
            assert!(
                before[function..].starts_with("\nfn upstream_url(state: &AppState)"),
                "{format}: {read} read outside upstream_url"
            );
        }
    }
}

/// An upstream's credential goes only to that upstream: a PyPI index may name its files on
/// another host, and that host must not receive the index's Basic credential.
#[cfg(test)]
mod pypi_credential_host {
    #![allow(clippy::unwrap_used)]

    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::Method;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn a_file_on_another_host_is_fetched_without_the_index_credential() {
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"SDIST".to_vec()))
            .mount(&files)
            .await;
        let index = MockServer::start().await;
        let href = format!("{}/files/corp_lib-1.0.0.tar.gz", files.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{href}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&index)
            .await;
        let url = index.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies = serde_json::from_value(serde_json::json!([
                {"url": url, "auth": "corp:s3cret"}
            ]))
            .unwrap();
        });
        let _ = send(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "",
        )
        .await;
        let leaked: Vec<_> = files
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.headers.get("authorization").is_some())
            .collect();
        assert!(
            leaked.is_empty(),
            "the index credential reached another host"
        );
    }

    /// Several upstreams: the credential of the upstream whose index named the file goes only to
    /// that upstream's origin — never to another configured upstream's host.
    #[tokio::test]
    async fn a_credential_never_reaches_another_configured_upstream() {
        let first = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"SDIST".to_vec()))
            .mount(&first)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&first)
            .await;
        let second = MockServer::start().await;
        let href = format!("{}/files/corp_lib-1.0.0.tar.gz", first.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{href}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&second)
            .await;
        let (a, b) = (first.uri(), second.uri());
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies = serde_json::from_value(serde_json::json!([
                {"url": a},
                {"url": b, "auth": "corp:s3cret"}
            ]))
            .unwrap();
        });
        let _ = send(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "",
        )
        .await;
        let requests = first.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .any(|r| r.url.path() == "/files/corp_lib-1.0.0.tar.gz"),
            "control: the file was asked of the first upstream's host"
        );
        assert!(
            requests
                .iter()
                .all(|r| r.headers.get("authorization").is_none()),
            "the second upstream's credential reached the first"
        );
    }

    #[tokio::test]
    async fn a_file_on_the_index_host_is_fetched_with_the_credential() {
        let index = MockServer::start().await;
        let href = format!("{}/files/corp_lib-1.0.0.tar.gz", index.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{href}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&index)
            .await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"SDIST".to_vec()))
            .mount(&index)
            .await;
        let url = index.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies = serde_json::from_value(serde_json::json!([
                {"url": url, "auth": "corp:s3cret"}
            ]))
            .unwrap();
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let file_requests: Vec<_> = index
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path().starts_with("/files/"))
            .collect();
        assert!(!file_requests.is_empty());
        assert!(
            file_requests
                .iter()
                .all(|r| r.headers.get("authorization").is_some()),
            "the index host must receive its credential for its own files"
        );
    }
}

/// The upstream-failure class as one table: every proxied cold-miss path of Maven, Docker,
/// Cargo, PyPI and Terraform, against every shape an upstream can answer in, alone and mixed
/// with another upstream. The expected status is the invariant itself: 404 when an upstream
/// answered 4xx ("not found"), 502 when every upstream failed — 5xx, refused, timed out.
#[cfg(test)]
mod upstream_failure_matrix {
    #![allow(clippy::unwrap_used)]

    use crate::circuit_breaker::upstream_key;
    use crate::config::{Config, DockerUpstream, MavenProxyEntry, RepoProxyEntry};
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::body::Body;
    use axum::http::{Method, StatusCode};
    use sha2::Digest;
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// How one upstream answers every request.
    #[derive(Clone, Copy, Debug)]
    enum Shape {
        Status(u16),
        Refused,
        /// Answers after the 1 s proxy timeout every case configures.
        Timeout,
        /// Its breaker is open, so it is skipped; it would serve the artifact if it were asked.
        Open,
    }

    /// The status a cold miss must get from upstreams answering in `shapes`: an answer decides
    /// 404, else a skipped upstream 503 (#1198), else 502.
    fn expected(shapes: &[Shape], format: &Format) -> StatusCode {
        let open = shapes.iter().any(|s| matches!(s, Shape::Open));
        if shapes
            .iter()
            .any(|s| matches!(s, Shape::Status(code) if (400..500).contains(code)))
        {
            if open {
                format.open_beside_an_answer
            } else {
                StatusCode::NOT_FOUND
            }
        } else if open {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_GATEWAY
        }
    }

    /// A format as the matrix drives it.
    struct Format {
        /// Points the format at the upstream URLs, in order, with a 1 s proxy timeout.
        configure: fn(&mut Config, Vec<String>),
        /// The breaker the upstream at a URL reports to; `None` for a path that asks its upstream
        /// without one (the open cases do not run).
        key: Option<fn(&str) -> String>,
        /// Whether it takes several upstreams (the mixed cases run).
        several: bool,
        /// A miss with an open breaker beside an upstream that answered 4xx. PyPI keeps the
        /// 503 it gave before the group rule (pypi.rs, #663).
        open_beside_an_answer: StatusCode,
    }

    /// An upstream answering in `shape`; the server is returned so it lives as long as the case.
    async fn upstream(shape: Shape) -> (String, Option<MockServer>) {
        let template = match shape {
            Shape::Refused => return ("http://127.0.0.1:9".to_string(), None),
            Shape::Status(code) => ResponseTemplate::new(code),
            Shape::Timeout => ResponseTemplate::new(200).set_delay(Duration::from_secs(5)),
            Shape::Open => ResponseTemplate::new(200),
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(template)
            // A skipped upstream is never asked; the server checks it when the case drops it.
            .expect(if matches!(shape, Shape::Open) {
                0..1
            } else {
                0..u64::MAX
            })
            .mount(&server)
            .await;
        (server.uri(), Some(server))
    }

    const ALONE: &[&[Shape]] = &[
        &[Shape::Status(503)],
        &[Shape::Refused],
        &[Shape::Timeout],
        &[Shape::Status(400)],
        &[Shape::Status(404)],
        &[Shape::Open],
    ];

    const MIXED: &[&[Shape]] = &[
        &[Shape::Status(503), Shape::Status(404)],
        &[Shape::Status(404), Shape::Status(503)],
        &[Shape::Timeout, Shape::Status(404)],
        &[Shape::Status(400), Shape::Refused],
        &[Shape::Status(503), Shape::Refused],
        &[Shape::Refused, Shape::Timeout],
        &[Shape::Open, Shape::Status(404)],
        &[Shape::Status(404), Shape::Open],
        &[Shape::Open, Shape::Status(400)],
        &[Shape::Open, Shape::Status(503)],
        &[Shape::Refused, Shape::Open],
        &[Shape::Timeout, Shape::Open],
        &[Shape::Open, Shape::Open],
    ];

    /// Runs every case for one path. One test per path, so the timed-out cases run side by side.
    async fn run(path: &str, format: &Format) {
        let mut cases: Vec<&[Shape]> = ALONE.to_vec();
        if format.several {
            cases.extend_from_slice(MIXED);
        }
        let key = format.key;
        cases.retain(|shapes| key.is_some() || !shapes.iter().any(|s| matches!(s, Shape::Open)));
        for shapes in cases {
            let mut urls = Vec::new();
            let mut servers = Vec::new();
            for shape in shapes {
                let (url, server) = upstream(*shape).await;
                urls.push(url);
                servers.push(server);
            }
            let open: Vec<String> = shapes
                .iter()
                .zip(&urls)
                .filter(|(s, _)| matches!(s, Shape::Open))
                .filter_map(|(_, url)| key.map(|key| key(url)))
                .collect();
            let (configure, on) = (format.configure, !open.is_empty());
            let ctx = create_test_context_with_config(move |cfg| {
                configure(cfg, urls);
                // On only where a breaker is open, with a threshold no failure here can reach.
                cfg.circuit_breaker.enabled = on;
                cfg.circuit_breaker.failure_threshold = 1000;
                cfg.circuit_breaker.reset_timeout = 3600;
            });
            for key in &open {
                ctx.state.circuit_breaker.open_for_test(key);
            }
            let resp = send(&ctx.app, Method::GET, path, Body::empty()).await;
            let expected = expected(shapes, format);
            assert_eq!(resp.status(), expected, "{path} {shapes:?}");
            assert_eq!(
                resp.headers().contains_key("retry-after"),
                expected == StatusCode::SERVICE_UNAVAILABLE,
                "{path} {shapes:?}"
            );
            drop(servers);
        }
    }

    fn maven(cfg: &mut Config, urls: Vec<String>) {
        cfg.maven.proxies = urls.into_iter().map(MavenProxyEntry::Simple).collect();
        cfg.maven.proxy_timeout = 1;
    }

    fn docker(cfg: &mut Config, urls: Vec<String>) {
        cfg.docker.upstreams = urls
            .into_iter()
            .map(|url| DockerUpstream {
                metadata_ttl: None,
                url,
                auth: None,
                namespace: None,
                prefix: None,
                namespaces: Vec::new(),
            })
            .collect();
        cfg.docker.proxy_timeout = 1;
    }

    fn cargo(cfg: &mut Config, urls: Vec<String>) {
        cfg.cargo.proxy = urls.into_iter().next();
        cfg.cargo.proxy_timeout = 1;
    }

    fn pypi(cfg: &mut Config, urls: Vec<String>) {
        // Plain URL entries, as `proxies = ["https://..."]` reads from the config file.
        cfg.pypi.proxies = serde_json::from_value(serde_json::json!(urls)).unwrap();
        cfg.pypi.proxy_timeout = 1;
    }

    fn terraform(cfg: &mut Config, urls: Vec<String>) {
        cfg.terraform.enabled = true;
        cfg.terraform.proxy = urls.into_iter().next();
        cfg.terraform.proxy_timeout = 1;
    }

    fn rpm(cfg: &mut Config, urls: Vec<String>) {
        cfg.rpm.enabled = true;
        let entries = urls.into_iter().map(RepoProxyEntry::Simple);
        cfg.rpm.proxies = entries.map(|entry| ("up".to_string(), entry)).collect();
        cfg.rpm.proxy_timeout = 1;
    }

    fn deb(cfg: &mut Config, urls: Vec<String>) {
        cfg.deb.enabled = true;
        let entries = urls.into_iter().map(RepoProxyEntry::Simple);
        cfg.deb.proxies = entries.map(|entry| ("up".to_string(), entry)).collect();
        cfg.deb.proxy_timeout = 1;
    }

    fn maven_key(url: &str) -> String {
        upstream_key("maven", url)
    }

    fn docker_key(url: &str) -> String {
        upstream_key("docker", url)
    }

    fn pypi_key(url: &str) -> String {
        upstream_key("pypi", url)
    }

    const MAVEN: Format = Format {
        configure: maven,
        key: Some(maven_key),
        several: true,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const DOCKER: Format = Format {
        configure: docker,
        key: Some(docker_key),
        several: true,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const CARGO: Format = Format {
        configure: cargo,
        key: Some(|_| "cargo".to_string()),
        several: false,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const PYPI: Format = Format {
        configure: pypi,
        key: Some(pypi_key),
        several: true,
        open_beside_an_answer: StatusCode::SERVICE_UNAVAILABLE,
    };

    const TERRAFORM: Format = Format {
        configure: terraform,
        key: Some(|_| "terraform".to_string()),
        several: false,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const RPM: Format = Format {
        configure: rpm,
        key: Some(|_| "rpm".to_string()),
        several: false,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const DEB: Format = Format {
        configure: deb,
        key: Some(|_| "deb".to_string()),
        several: false,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    fn sha256_hex() -> String {
        "ab".repeat(32)
    }

    #[tokio::test]
    async fn rpm_index() {
        run("/rpm/up/repodata/repomd.xml", &RPM).await;
    }

    #[tokio::test]
    async fn rpm_index_file_named_by_its_sha256() {
        let file = format!("/rpm/up/repodata/{}-primary.xml.gz", sha256_hex());
        run(&file, &RPM).await;
    }

    #[tokio::test]
    async fn rpm_package() {
        run("/rpm/up/Packages/a-1.0-1.noarch.rpm", &RPM).await;
    }

    #[tokio::test]
    async fn rpm_package_below_a_pin() {
        let pin = format!(
            "/rpm/up/@sha256:{}/Packages/a-1.0-1.noarch.rpm",
            sha256_hex()
        );
        run(&pin, &RPM).await;
    }

    #[tokio::test]
    async fn deb_index() {
        run("/deb/up/dists/stable/InRelease", &DEB).await;
    }

    #[tokio::test]
    async fn deb_by_hash_index_file() {
        let dir = "/deb/up/dists/stable/main/binary-amd64/by-hash/SHA256";
        run(&format!("{dir}/{}", sha256_hex()), &DEB).await;
    }

    #[tokio::test]
    async fn deb_package() {
        run("/deb/up/pool/main/a/a_1.0_all.deb", &DEB).await;
    }

    #[tokio::test]
    async fn deb_package_below_a_pin() {
        let pin = format!("/deb/up/@sha256:{}/pool/main/a/a_1.0_all.deb", sha256_hex());
        run(&pin, &DEB).await;
    }

    #[tokio::test]
    async fn maven_artifact() {
        run("/maven2/com/example/lib/1.0.0/lib-1.0.0.jar", &MAVEN).await;
    }

    #[tokio::test]
    async fn maven_metadata() {
        run("/maven2/com/example/lib/maven-metadata.xml", &MAVEN).await;
    }

    #[tokio::test]
    async fn maven_metadata_checksum() {
        run("/maven2/com/example/lib/maven-metadata.xml.sha1", &MAVEN).await;
    }

    #[tokio::test]
    async fn docker_manifest() {
        run("/v2/myorg/app/manifests/1.0", &DOCKER).await;
    }

    #[tokio::test]
    async fn docker_blob() {
        let blob = format!("sha256:{}", hex::encode(sha2::Sha256::digest(b"layer")));
        run(&format!("/v2/myorg/app/blobs/{blob}"), &DOCKER).await;
    }

    #[tokio::test]
    async fn cargo_sparse_index() {
        run("/cargo/index/se/rd/serde", &CARGO).await;
    }

    #[tokio::test]
    async fn cargo_crate_metadata() {
        run("/cargo/api/v1/crates/serde", &CARGO).await;
    }

    #[tokio::test]
    async fn cargo_crate_download() {
        run("/cargo/api/v1/crates/serde/1.0.0/download", &CARGO).await;
    }

    #[tokio::test]
    async fn pypi_simple_index() {
        run("/simple/flask/", &PYPI).await;
    }

    #[tokio::test]
    async fn pypi_file() {
        run("/simple/flask/flask-2.0.tar.gz", &PYPI).await;
    }

    #[tokio::test]
    async fn terraform_module_download() {
        run(
            "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download",
            &TERRAFORM,
        )
        .await;
    }
}

/// Every handler names its own registry to curation: per-registry thresholds, quarantine
/// and rules are looked up by that label, so a handler passing another registry's would
/// apply another registry's settings (#1098). In the code of `registry/<format>.rs`
/// (before its test module) the only `RegistryType::` variant is its own.
#[cfg(test)]
mod release_date_read {
    use crate::config::{Config, CurationMode};
    use crate::digest_quarantine::QuarantineMode;
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{create_test_context_with_config, reload_curation, reload_file};

    /// Apply `set` to every registry.
    fn each_section(c: &mut Config, set: fn(&mut Config, RegistryType)) {
        for &rt in RegistryType::all() {
            set(c, rt);
        }
    }

    /// A release-age rule of `rt`'s own, when it has a section.
    fn rule(c: &mut Config, rt: RegistryType) {
        if let Some(own) = c.curation.registry_override_mut(rt) {
            own.min_release_age = Some("1h".to_string());
        }
    }

    /// A quarantine of `rt`'s own, when it has a section.
    fn quarantine(c: &mut Config, rt: RegistryType) {
        if let Some(own) = c.curation.registry_override_mut(rt) {
            own.quarantine = Some(QuarantineMode::Enforce);
        }
    }

    /// The quarantine a reloaded release-age rule needs on a proxy, else the reload is refused.
    /// A reload does not install it, and without trusted dates it reads no date.
    fn observe(c: &mut Config) {
        c.curation.quarantine = Some(QuarantineMode::Observe);
    }

    /// Whether a download's release date is read, for every registry: by a release-age rule
    /// while curation is on, or, with trusted dates only, by the quarantine the registry is held
    /// to.
    #[tokio::test]
    async fn a_date_is_read_by_a_running_release_age_rule_or_a_trusting_quarantine() {
        type Setup = fn(&mut Config);
        // (row, trusted dates, the configuration NORA starts with) -> read for a registry with a
        // section of its own / for one without (Raw, Hugging Face)
        let rows: [(&str, bool, Setup, bool, bool); 9] = [
            ("nothing", true, |_| {}, false, false),
            (
                "global rule",
                false,
                |c| c.curation.min_release_age = Some("1h".into()),
                true,
                true,
            ),
            ("own rule", false, |c| each_section(c, rule), true, false),
            (
                "own rule, curation off",
                false,
                |c| {
                    c.curation.mode = CurationMode::Off;
                    each_section(c, rule);
                },
                false,
                false,
            ),
            (
                "trusted, global quarantine",
                true,
                |c| c.curation.quarantine = Some(QuarantineMode::Observe),
                true,
                false,
            ),
            (
                "trusted, own quarantine",
                true,
                |c| each_section(c, quarantine),
                true,
                false,
            ),
            (
                "trusted, own quarantine off",
                true,
                |c| {
                    c.curation.quarantine = Some(QuarantineMode::Enforce);
                    each_section(c, |c, rt| {
                        if let Some(own) = c.curation.registry_override_mut(rt) {
                            own.quarantine = Some(QuarantineMode::Off);
                        }
                    });
                },
                false,
                false,
            ),
            (
                "untrusted, global quarantine",
                false,
                |c| c.curation.quarantine = Some(QuarantineMode::Enforce),
                false,
                false,
            ),
            (
                "untrusted, own quarantine",
                false,
                |c| each_section(c, quarantine),
                false,
                false,
            ),
        ];
        for (row, trust, start) in rows.iter().map(|r| (r.0, r.1, r.2)) {
            let ctx = create_test_context_with_config(move |c| {
                c.server.trust_upstream_dates = trust;
                c.curation.mode = CurationMode::Enforce;
                start(c);
            });
            let (_, _, _, with_section, without_section) =
                *rows.iter().find(|r| r.0 == row).unwrap();
            for &rt in RegistryType::all() {
                let want = match ctx.state.config.curation.registry_override(rt) {
                    Some(_) => with_section,
                    None => without_section,
                };
                assert_eq!(
                    super::release_date_read(&ctx.state, rt),
                    want,
                    "{rt}: {row}"
                );
            }
        }
    }

    /// A release-age rule a reload brings in is read from then on: a global one by every
    /// registry, a registry's own by that registry alone. The server refuses a reload whose
    /// own rule cannot apply — rpm and deb downloads are not checked by name or date, cpan's
    /// carry none — and the running engine stays.
    #[tokio::test]
    async fn a_release_age_rule_a_reload_brings_in_is_read() {
        let start = || {
            create_test_context_with_config(|c| {
                // Untrusted: the quarantine reads no date, the rules alone do.
                c.server.trust_upstream_dates = false;
                c.curation.mode = CurationMode::Enforce;
                observe(c);
            })
        };
        let ctx = start();
        reload_curation(&ctx, |c| c.curation.min_release_age = Some("1h".into()));
        for &rt in RegistryType::all() {
            assert!(
                super::release_date_read(&ctx.state, rt),
                "{rt}: global rule"
            );
        }
        let refused = [RegistryType::Rpm, RegistryType::Deb, RegistryType::Cpan];
        for &target in RegistryType::all() {
            let ctx = start();
            if ctx
                .state
                .config
                .curation
                .registry_override(target)
                .is_none()
            {
                continue;
            }
            let (_dir, file) = reload_file(&ctx, move |c| rule(c, target));
            let reloaded = {
                let _lock = crate::test_env::env_lock();
                let held = crate::HeldQuarantine::of(&ctx.state.config.curation);
                crate::reload_curation(&ctx.state.reloadable, &held, &[], Some(file))
            };
            assert_eq!(
                reloaded.is_err(),
                refused.contains(&target),
                "{target}: {reloaded:?}"
            );
            for &rt in RegistryType::all() {
                assert_eq!(
                    super::release_date_read(&ctx.state, rt),
                    rt == target && reloaded.is_ok(),
                    "{rt}: {target}'s own rule"
                );
            }
        }
    }

    /// Another registry's rule or quarantine reads no date of the registries that ask for one.
    #[tokio::test]
    async fn another_registry_s_policy_reads_no_date() {
        for target in [RegistryType::Nuget, RegistryType::PyPI] {
            let ctx = create_test_context_with_config(move |c| {
                c.server.trust_upstream_dates = true;
                c.curation.mode = CurationMode::Enforce;
                each_section(c, rule);
                each_section(c, quarantine);
                let own = c.curation.registry_override_mut(target).unwrap();
                own.min_release_age = None;
                own.quarantine = None;
            });
            assert!(!super::release_date_read(&ctx.state, target), "{target}");
        }
    }
}

#[cfg(test)]
mod curation_label_whitelist {
    use crate::registry_type::RegistryType;
    use std::collections::BTreeSet;

    const HANDLERS: &[(&str, RegistryType, &str)] = &[
        (
            "ansible.rs",
            RegistryType::Ansible,
            include_str!("ansible.rs"),
        ),
        (
            "cargo_registry.rs",
            RegistryType::Cargo,
            include_str!("cargo_registry.rs"),
        ),
        (
            "composer.rs",
            RegistryType::Composer,
            include_str!("composer.rs"),
        ),
        ("conan.rs", RegistryType::Conan, include_str!("conan.rs")),
        ("cpan.rs", RegistryType::Cpan, include_str!("cpan.rs")),
        ("deb.rs", RegistryType::Deb, include_str!("deb.rs")),
        ("docker.rs", RegistryType::Docker, include_str!("docker.rs")),
        ("gems.rs", RegistryType::Gems, include_str!("gems.rs")),
        ("go.rs", RegistryType::Go, include_str!("go.rs")),
        ("hf.rs", RegistryType::HuggingFace, include_str!("hf.rs")),
        ("maven.rs", RegistryType::Maven, include_str!("maven.rs")),
        ("npm.rs", RegistryType::Npm, include_str!("npm.rs")),
        ("nuget.rs", RegistryType::Nuget, include_str!("nuget.rs")),
        (
            "pub_dart.rs",
            RegistryType::PubDart,
            include_str!("pub_dart.rs"),
        ),
        ("pypi.rs", RegistryType::PyPI, include_str!("pypi.rs")),
        ("raw.rs", RegistryType::Raw, include_str!("raw.rs")),
        ("rpm.rs", RegistryType::Rpm, include_str!("rpm.rs")),
        (
            "terraform.rs",
            RegistryType::Terraform,
            include_str!("terraform.rs"),
        ),
    ];

    /// The file up to its first test module: a module-level `#[cfg(test)]` whose item,
    /// after any further attributes, is a `mod`. A `#[cfg(test)]` helper function between
    /// production items (go.rs has one) does not end the production code.
    fn code(src: &str) -> &str {
        let mut at = 0;
        while let Some(i) = src[at..].find("\n#[cfg(test)]") {
            let start = at + i + 1;
            let item = src[start..]
                .lines()
                .skip(1)
                .find(|l| !l.trim_start().starts_with("#["))
                .unwrap_or("");
            if item.starts_with("mod ") || item.starts_with("pub mod ") {
                return &src[..start];
            }
            at = start;
        }
        src
    }

    /// The variants named as `RegistryType::<Variant>` in `code`.
    fn variants(code: &str) -> BTreeSet<String> {
        code.split("RegistryType::")
            .skip(1)
            .map(|rest| {
                rest.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect()
            })
            .collect()
    }

    #[test]
    fn the_production_code_ends_at_the_first_test_module() {
        let src = "fn a() {}\n#[cfg(test)]\nfn helper() {}\nfn b() { RegistryType::Go }\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n    fn t() { RegistryType::Npm }\n}\n";
        let code = code(src);
        assert!(code.contains("fn b()"), "{code}");
        assert!(!code.contains("mod tests"), "{code}");
        assert_eq!(variants(code), BTreeSet::from(["Go".to_string()]));
    }

    #[test]
    fn every_handler_names_only_its_own_registry() {
        let owns: BTreeSet<String> = HANDLERS
            .iter()
            .map(|(_, rt, _)| format!("{rt:?}"))
            .collect();
        assert_eq!(
            owns.len(),
            RegistryType::all().len(),
            "every registry has its handler here"
        );
        for (file, own, src) in HANDLERS {
            let code = code(src);
            for alias in ["RegistryType as", "RegistryType::{", "RegistryType::*"] {
                assert!(!code.contains(alias), "{file}: `{alias}` hides the label");
            }
            assert_eq!(
                variants(code),
                BTreeSet::from([format!("{own:?}")]),
                "{file} names another registry to curation"
            );
        }
    }
}

/// The retry an upstream request gets is the caller's choice (#1230): asked once more after a
/// failure by default — every format but Terraform's stale-capable metadata paths still is — and
/// once only for a caller that falls back to a stored copy.
#[cfg(test)]
mod retry_choice {
    #![allow(clippy::unwrap_used)]

    use super::{proxy_fetch_text, proxy_fetch_text_with_retry, ProxyError, Retry};
    use crate::circuit_breaker::CircuitBreakerRegistry;
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn failing() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        server
    }

    async fn asked(server: &MockServer, ending: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with(ending))
            .count()
    }

    #[tokio::test]
    async fn a_failed_request_is_asked_again_unless_the_caller_has_a_copy() {
        let cb = CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig::default());
        let client = crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new());
        for (retry, times) in [(None, 2), (Some(Retry::Once), 2), (Some(Retry::Never), 1)] {
            let server = failing().await;
            let url = format!("{}/thing", server.uri());
            let timeout = Duration::from_secs(5);
            let got = match retry {
                None => {
                    proxy_fetch_text(&client, &url, timeout, None, None, &cb, RegistryType::Maven)
                        .await
                }
                Some(retry) => {
                    proxy_fetch_text_with_retry(
                        &client,
                        &url,
                        (timeout, retry),
                        None,
                        None,
                        &cb,
                        RegistryType::Maven,
                    )
                    .await
                }
            };
            assert!(
                matches!(got, Err(ProxyError::Upstream(503))),
                "{retry:?}: {got:?}"
            );
            assert_eq!(asked(&server, "/thing").await, times, "{retry:?}");
        }
        assert_eq!(Retry::unless_fallback(true), Retry::Never);
        assert_eq!(Retry::unless_fallback(false), Retry::Once);
    }

    /// Another format's cold miss is still asked of its upstream twice before the 502.
    #[tokio::test]
    async fn another_format_still_asks_twice() {
        let server = failing().await;
        let url = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(url)];
            cfg.maven.proxy_timeout = 5;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/lib/1.0/lib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(asked(&server, "lib-1.0.jar").await, 2);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod repo_proxy_upstream_429 {
    //! #1325: an upstream `429` on a DEB or RPM file of a pull-through repo NORA holds no copy
    //! for is a rate limit, not a missing file; the window is the configured upstream's.
    use crate::config::{RepoProxy, RepoProxyEntry};
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{header, Method, StatusCode};
    use std::sync::{Arc, Mutex};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A format's package and metadata paths in repo `repo`, and the key of its metadata copy.
    struct Format {
        name: &'static str,
        package: &'static str,
        metadata: &'static str,
    }

    const FORMATS: [Format; 2] = [
        Format {
            name: "deb",
            package: "pool/main/p/probe/probe_1.0_all.deb",
            metadata: "dists/stable/Release",
        },
        Format {
            name: "rpm",
            package: "Packages/probe-1.0-1.noarch.rpm",
            metadata: "repodata/repomd.xml",
        },
    ];

    impl Format {
        fn url(&self, repo: &str, path: &str) -> String {
            format!("/{}/{repo}/{path}", self.name)
        }
    }

    async fn upstream(code: u16, retry_after: &str, delay_ms: u64) -> MockServer {
        let up = MockServer::start().await;
        let mut answer = ResponseTemplate::new(code)
            .set_body_string("You have been rate limited by mirror.internal.example")
            .set_delay(std::time::Duration::from_millis(delay_ms));
        if code == 429 {
            answer = answer.insert_header("Retry-After", retry_after);
        }
        Mock::given(method("GET"))
            .respond_with(answer)
            .mount(&up)
            .await;
        up
    }

    async fn serving() -> MockServer {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"upstream-bytes".to_vec()))
            .mount(&up)
            .await;
        up
    }

    /// Repo `a` on `a_up` (with Basic credentials) and repo `b` on `b_up`, of format `f`.
    fn context(f: &Format, a_up: &MockServer, b_up: &MockServer, on: bool) -> TestContext {
        let (a, b, name) = (a_up.uri(), b_up.uri(), f.name);
        create_test_context_with_config(move |cfg| {
            let proxies = [
                (
                    "a".to_string(),
                    RepoProxyEntry::Full(RepoProxy {
                        url: a,
                        auth: Some("probe:Probe-secret-9".into()),
                    }),
                ),
                ("b".to_string(), RepoProxyEntry::Simple(b)),
            ];
            if name == "deb" {
                cfg.deb.enabled = true;
                cfg.deb.metadata_ttl = 0;
                cfg.deb.upstream_429_retryable = on;
                cfg.deb.proxies.extend(proxies);
            } else {
                cfg.rpm.enabled = true;
                cfg.rpm.metadata_ttl = 0;
                cfg.rpm.upstream_429_retryable = on;
                cfg.rpm.proxies.extend(proxies);
            }
        })
    }

    async fn asked(up: &MockServer) -> usize {
        up.received_requests().await.map_or(0, |r| r.len())
    }

    async fn get(
        ctx: &TestContext,
        path: &str,
    ) -> (StatusCode, Option<u64>, Option<String>, String) {
        let resp = send(&ctx.app, Method::GET, path, "").await;
        let status = resp.status();
        let header_of = |name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let retry_after = header_of(header::RETRY_AFTER.as_str()).and_then(|v| v.parse().ok());
        let stale = header_of("x-nora-stale");
        let body = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
        (status, retry_after, stale, body)
    }

    /// Switch on, per format: a package then the metadata of repo `a` (and the other way round)
    /// are `429` with the window's `Retry-After` and a body naming no upstream, the upstream
    /// asked once; a stale metadata copy of `a` is served; repo `b`, on another upstream, is
    /// asked and served. Switch off: `404` on every request, every one asked, as 1.4.14 did.
    #[tokio::test]
    async fn an_upstream_429_on_a_cold_file_is_that_upstreams_rate_limit() {
        let mut wrong = Vec::new();
        for f in &FORMATS {
            for (first, second) in [(f.package, f.metadata), (f.metadata, f.package)] {
                for on in [true, false] {
                    let row = format!("{} {first} then {second} on={on}", f.name);
                    let (a_up, b_up) = (upstream(429, "17", 0).await, serving().await);
                    let ctx = context(f, &a_up, &b_up, on);
                    let answers = [
                        get(&ctx, &f.url("a", first)).await,
                        get(&ctx, &f.url("a", second)).await,
                    ];
                    for (status, secs, _, body) in &answers {
                        if on {
                            match secs {
                                Some(s @ 1..=17) if *status == StatusCode::TOO_MANY_REQUESTS => {
                                    if *body != crate::registry::rate_limited_body(*s) {
                                        wrong.push(format!("{row}: body {body:?}"));
                                    }
                                }
                                _ => wrong.push(format!("{row}: {status} Retry-After {secs:?}")),
                            }
                        } else if *status != StatusCode::NOT_FOUND {
                            wrong.push(format!("{row}: {status}, want 404"));
                        }
                    }
                    let sent = asked(&a_up).await;
                    if on && sent != 1 {
                        wrong.push(format!("{row}: upstream a asked {sent} times, want 1"));
                    }
                    if !on && sent < 2 {
                        wrong.push(format!(
                            "{row}: upstream a asked {sent} times, want every request"
                        ));
                    }
                    let (status, _, _, body) = get(&ctx, &f.url("b", f.package)).await;
                    if (status, body.as_str()) != (StatusCode::OK, "upstream-bytes") {
                        wrong.push(format!(
                            "{row}: repo b on another upstream: {status} {body:?}"
                        ));
                    }
                }
            }

            // A stale metadata copy is served while the window is open.
            let (a_up, b_up) = (upstream(429, "17", 0).await, serving().await);
            let ctx = context(f, &a_up, &b_up, true);
            ctx.state
                .storage
                .put(&format!("{}/a/{}", f.name, f.metadata), b"stale-metadata")
                .await
                .unwrap();
            get(&ctx, &f.url("a", f.package)).await;
            let (status, _, stale, body) = get(&ctx, &f.url("a", f.metadata)).await;
            if (status, stale.as_deref(), body.as_str())
                != (StatusCode::OK, Some("true"), "stale-metadata")
            {
                wrong.push(format!(
                    "{}: stale metadata: {status} {stale:?} {body:?}",
                    f.name
                ));
            }
            if asked(&a_up).await != 1 {
                wrong.push(format!(
                    "{}: stale metadata asked the upstream inside its window",
                    f.name
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The breaker stays the format's with the switch on or off, as 1.4.14 had it: an open one
    /// answers 503 for every repo of the format, and `/metrics` — open to anonymous clients by
    /// default — names no mirror, after a served request and after a rate limit alike.
    #[tokio::test]
    async fn the_breaker_stays_the_formats_and_metrics_name_no_mirror() {
        for f in &FORMATS {
            for on in [false, true] {
                let (a_up, b_up) = (upstream(429, "17", 0).await, serving().await);
                let (a, b, name) = (a_up.uri(), b_up.uri(), f.name);
                let ctx = create_test_context_with_config(move |cfg| {
                    cfg.circuit_breaker.enabled = true;
                    let proxies = [
                        ("a".to_string(), RepoProxyEntry::Simple(a)),
                        ("b".to_string(), RepoProxyEntry::Simple(b)),
                    ];
                    if name == "deb" {
                        cfg.deb.upstream_429_retryable = on;
                        cfg.deb.proxies.extend(proxies);
                    } else {
                        cfg.rpm.upstream_429_retryable = on;
                        cfg.rpm.proxies.extend(proxies);
                    }
                });
                // A served request and a rate-limited one, for a package and for metadata, then
                // the metrics an anonymous client reads.
                assert_eq!(get(&ctx, &f.url("b", f.package)).await.0, StatusCode::OK);
                assert_eq!(get(&ctx, &f.url("b", f.metadata)).await.0, StatusCode::OK);
                get(&ctx, &f.url("a", f.package)).await;
                get(&ctx, &f.url("a", f.metadata)).await;
                let (status, _, _, metrics) = get(&ctx, "/metrics").await;
                assert_eq!(status, StatusCode::OK, "{} on={on}", f.name);
                // The registry of metrics is the process's, shared with other tests whose mock
                // upstreams may reuse these ports: what this format may not have is a breaker
                // label of its own that carries an address.
                let named = format!("registry=\"{}:", f.name);
                assert!(
                    !metrics.contains(&named),
                    "{} on={on}: /metrics names a mirror: {}",
                    f.name,
                    metrics
                        .lines()
                        .filter(|l| l.contains(&named))
                        .collect::<Vec<_>>()
                        .join("; ")
                );
                ctx.state.circuit_breaker.open_for_test(f.name);
                // A package of `b` not asked before: its upstream is behind the format's breaker.
                let fresh = f.package.replace("probe", "other");
                let asked_fresh = get(&ctx, &f.url("b", &fresh)).await.0;
                assert_eq!(
                    asked_fresh,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{} on={on}: the format's breaker is open for every repo",
                    f.name
                );
            }
        }
    }

    /// Two cold requests for one package at once: the one that waits on the other's download
    /// gets the same `429`, and the upstream is asked once.
    #[tokio::test]
    async fn a_request_waiting_on_a_rate_limited_download_gets_the_rate_limit() {
        for f in &FORMATS {
            let (a_up, b_up) = (upstream(429, "17", 300).await, serving().await);
            let ctx = context(f, &a_up, &b_up, true);
            let url = f.url("a", f.package);
            let leader = get(&ctx, &url);
            let follower = async {
                // Starts while the first request's download is outstanding.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                get(&ctx, &url).await
            };
            let (first, second) = tokio::join!(leader, follower);
            assert_eq!(
                (first.0, second.0),
                (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
                "{}",
                f.name
            );
            assert_eq!(asked(&a_up).await, 1, "{}", f.name);
        }
    }

    /// The upstream's body and its credentials are in neither the answer nor the log.
    #[tokio::test]
    async fn the_rate_limit_names_no_upstream_body_or_credentials() {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Lines {
            type Writer = Lines;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }
        // Another test's thread may cache a callsite as uninteresting while this one captures:
        // the capture is taken again until it holds the rate limit's line, and every capture
        // is checked for the secrets — an empty one cannot pass for a clean one.
        let mut logged = false;
        for _ in 0..5 {
            let lines = Lines::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(lines.clone())
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
            for f in &FORMATS {
                let (a_up, b_up) = (upstream(429, "17", 0).await, serving().await);
                let ctx = context(f, &a_up, &b_up, true);
                let (status, _, _, body) = get(&ctx, &f.url("a", f.package)).await;
                assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{}", f.name);
                assert!(!body.contains("mirror.internal.example"), "{body}");
            }
            drop(guard);
            let log = String::from_utf8_lossy(&lines.0.lock().unwrap()).into_owned();
            for secret in ["Probe-secret-9", "mirror.internal.example"] {
                assert!(!log.contains(secret), "{secret} in the log: {log}");
            }
            if log.contains("returning 429") {
                logged = true;
                break;
            }
        }
        assert!(logged, "the rate limit is logged");
    }
}

/// The validators beside a stored copy are that copy's: a new body the upstream sent without any
/// must not be confirmed by those of the body before it.
#[cfg(test)]
mod validators_of_the_body_before {
    #![allow(clippy::unwrap_used)]

    use crate::config::Config;
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A format that revalidates its metadata, the request for a document, and the document as
    /// its upstream has it at version `v`.
    struct Format {
        name: &'static str,
        path: &'static str,
        document: fn(&str) -> String,
    }

    /// Every format below proxies `up`, revalidates, and holds its copies past their TTL.
    fn configure(cfg: &mut Config, up: &str) {
        macro_rules! proxied {
            ($($section:ident),+) => {$(
                cfg.$section.enabled = true;
                cfg.$section.proxy = Some(up.to_string());
                cfg.$section.metadata_ttl = 0;
                cfg.$section.revalidate = true;
            )+};
        }
        proxied!(gems, pub_dart, conan, nuget, ansible);
    }

    const FORMATS: &[Format] = &[
        Format {
            name: "gems",
            path: "/gems/info/rails",
            document: |v| format!("---\n{v} |checksum:abc\n"),
        },
        Format {
            name: "pub",
            path: "/pub/api/packages/http",
            document: |v| format!(r#"{{"name":"http","versions":[{{"version":"{v}"}}]}}"#),
        },
        Format {
            name: "conan",
            path: "/conan/v2/conans/zlib/1.3/_/_/latest",
            document: |v| format!(r#"{{"revision":"{v}"}}"#),
        },
        Format {
            name: "nuget versions",
            path: "/nuget/v3/flatcontainer/probe/index.json",
            document: |v| format!(r#"{{"versions":["{v}"]}}"#),
        },
        Format {
            name: "nuget registration",
            path: "/nuget/v3/registration/probe/index.json",
            document: |v| format!(r#"{{"items":[],"version":"{v}"}}"#),
        },
        Format {
            name: "ansible",
            path: "/ansible/v3/collections/community/general/",
            document: |v| format!(r#"{{"name":"general","version":"{v}"}}"#),
        },
    ];

    /// One request, and its cache write finished. A NuGet registration is sent gzipped.
    async fn get(ctx: &TestContext, path: &str) -> (StatusCode, String) {
        let resp = send(&ctx.app, Method::GET, path, "").await;
        let status = resp.status();
        let sent = body_bytes(resp).await;
        let mut body = String::new();
        if sent.starts_with(&[0x1f, 0x8b]) {
            let mut plain = flate2::read::GzDecoder::new(&sent[..]);
            std::io::Read::read_to_string(&mut plain, &mut body).unwrap();
        } else {
            body = String::from_utf8_lossy(&sent).into_owned();
        }
        ctx.state.cache_writes.settled().await;
        (status, body)
    }

    /// Only validators of a body go. An emptied sidecar stays: npm dates its copy by it, and with
    /// none the copy would look older than it is known to be. So does what is no sidecar at all.
    #[tokio::test]
    async fn are_all_that_is_removed() {
        use crate::registry::{validators_key, write_validators, Validators};

        let dir = tempfile::tempdir().unwrap();
        let storage = crate::Storage::new_local(dir.path().to_str().unwrap());
        let none = Validators {
            checked: Some(1),
            ..Validators::default()
        };
        for (held, stays) in [
            ("{}", true),
            ("---\n1.0.0 |checksum:abc\n", true),
            (r#"{"etag":"one"}"#, false),
            (
                r#"{"last_modified":"Fri, 01 Jan 2027 00:00:00 GMT"}"#,
                false,
            ),
        ] {
            let sidecar = validators_key("a/document");
            storage.put(&sidecar, held.as_bytes()).await.unwrap();
            write_validators(&storage, "a/document", &none).await;
            assert_eq!(storage.stat(&sidecar).await.is_some(), stays, "{held}");
        }
    }

    /// The upstream sends `1.0.0` with an ETag, then `2.0.0` without one, then is back at
    /// `1.0.0` with the first ETag and answers `304` to whoever names it. NORA holds `2.0.0` and
    /// has nothing to name: it gets `1.0.0`, and never a `304` that would keep `2.0.0`.
    #[tokio::test]
    async fn do_not_confirm_the_body_after_it() {
        let up = MockServer::start().await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| configure(cfg, &uri));
        let mut wrong = Vec::new();
        for f in FORMATS {
            let v1 = ResponseTemplate::new(200)
                .set_body_string((f.document)("1.0.0"))
                .insert_header("ETag", "\"one\"");
            let v2 = ResponseTemplate::new(200).set_body_string((f.document)("2.0.0"));
            for (answer, version) in [(v1.clone(), "1.0.0"), (v2, "2.0.0")] {
                up.reset().await;
                Mock::given(method("GET"))
                    .respond_with(answer)
                    .mount(&up)
                    .await;
                let (status, body) = get(&ctx, f.path).await;
                if status != StatusCode::OK || !body.contains(version) {
                    wrong.push(format!("{}: {version}: {status} {body:?}", f.name));
                }
            }
            up.reset().await;
            Mock::given(method("GET"))
                .and(header("if-none-match", "\"one\""))
                .respond_with(ResponseTemplate::new(304))
                .with_priority(1)
                .mount(&up)
                .await;
            Mock::given(method("GET"))
                .respond_with(v1)
                .with_priority(2)
                .mount(&up)
                .await;
            let (status, body) = get(&ctx, f.path).await;
            if status != StatusCode::OK || !body.contains("1.0.0") {
                wrong.push(format!("{}: back at 1.0.0: {status} {body:?}", f.name));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// An open breaker says the upstream is down without asking it: a format that serves its stored
/// metadata copy when the upstream fails serves it then too, marked stale, and does not ask.
#[cfg(test)]
mod open_breaker_serves_the_copy {
    #![allow(clippy::unwrap_used)]

    use crate::config::{Config, RepoProxyEntry};
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{header, Method, StatusCode};
    use wiremock::{matchers::any, Mock, MockServer, ResponseTemplate};

    /// One metadata document: its breaker, the request for it, and the key and bytes of its copy.
    struct Document {
        breaker: &'static str,
        path: &'static str,
        key: &'static str,
        copy: &'static str,
    }

    const fn document(
        breaker: &'static str,
        path: &'static str,
        key: &'static str,
        copy: &'static str,
    ) -> Document {
        Document {
            breaker,
            path,
            key,
            copy,
        }
    }

    const DOCUMENTS: &[Document] = &[
        document(
            "rpm",
            "/rpm/a/repodata/repomd.xml",
            "rpm/a/repodata/repomd.xml",
            "<repomd>held</repomd>",
        ),
        document(
            "rpm",
            "/rpm/a/repodata/primary.xml.gz",
            "rpm/a/repodata/primary.xml.gz",
            "held",
        ),
        document(
            "deb",
            "/deb/a/dists/stable/InRelease",
            "deb/a/dists/stable/InRelease",
            "held",
        ),
        document(
            "deb",
            "/deb/a/dists/stable/Release",
            "deb/a/dists/stable/Release",
            "held",
        ),
        document("gems", "/gems/specs.4.8.gz", "gems/specs.4.8.gz", "held"),
        document("gems", "/gems/info/rails", "gems/info/rails", "held"),
        document(
            "pub",
            "/pub/api/packages/http",
            "pub/api/packages/http.json",
            r#"{"name":"held"}"#,
        ),
        document(
            "pub",
            "/pub/api/packages/http/versions/1.0.0",
            "pub/api/packages/http/versions/1.0.0.json",
            r#"{"version":"held"}"#,
        ),
        document(
            "pub",
            "/pub/api/packages/http/advisories",
            "pub/api/packages/http/advisories.json",
            r#"{"advisories":["held"]}"#,
        ),
        document(
            "pub",
            "/pub/api/packages",
            // The sha256 of the empty query.
            "pub/search/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json",
            r#"{"packages":["held"]}"#,
        ),
        document(
            "conan",
            "/conan/v2/conans/zlib/1.3/_/_/latest",
            "conan/zlib/1.3/_/_/latest.json",
            r#"{"revision":"held"}"#,
        ),
        document(
            "nuget",
            "/nuget/v3/flatcontainer/held/index.json",
            "nuget/flatcontainer/held/index.json",
            r#"{"versions":["1.0.0"],"from":"held"}"#,
        ),
        document(
            "nuget",
            "/nuget/v3/registration/held/index.json",
            "nuget/registration/held/index.json",
            r#"{"items":[],"from":"held"}"#,
        ),
        document(
            "nuget",
            "/nuget/v3/registration/held/page/1.0.0/2.0.0.json",
            "nuget/registration/held/page/1.0.0/2.0.0.json",
            r#"{"items":[],"from":"held"}"#,
        ),
        document(
            "ansible",
            "/ansible/v3/collections/community/general/",
            "ansible/metadata/community/general.json",
            r#"{"name":"held","namespace":{"name":"community"}}"#,
        ),
        document(
            "cpan",
            "/cpan/modules/02packages.details.txt.gz",
            "cpan/modules/02packages.details.txt.gz",
            "held",
        ),
        document(
            "go",
            "/go/example.com/mod/@v/list",
            "go/example.com/mod/@v/list",
            "held",
        ),
    ];

    /// Every format above proxies `up`, with its copies always past their TTL.
    fn configure(cfg: &mut Config, up: &str, serve_stale: bool) {
        cfg.circuit_breaker.enabled = true;
        cfg.circuit_breaker.reset_timeout = 3600;
        let repo = || [("a".to_string(), RepoProxyEntry::Simple(up.to_string()))];
        cfg.rpm.enabled = true;
        cfg.rpm.metadata_ttl = 0;
        cfg.rpm.proxies.extend(repo());
        cfg.deb.enabled = true;
        cfg.deb.metadata_ttl = 0;
        cfg.deb.proxies.extend(repo());
        macro_rules! proxied {
            ($($section:ident),+) => {$(
                cfg.$section.enabled = true;
                cfg.$section.proxy = Some(up.to_string());
                cfg.$section.metadata_ttl = 0;
                cfg.$section.serve_stale = serve_stale;
            )+};
        }
        proxied!(gems, pub_dart, conan, nuget, ansible, cpan);
        cfg.go.enabled = true;
        cfg.go.proxy = Some(up.to_string());
        cfg.go.metadata_ttl = 0;
    }

    /// The status, the stale mark, whether `Retry-After` is there, and the body.
    async fn get(ctx: &TestContext, path: &str) -> (StatusCode, bool, bool, String) {
        let resp = send(&ctx.app, Method::GET, path, "").await;
        let stale = resp.headers().get("x-nora-stale").map(|v| v.as_bytes()) == Some(b"true");
        let retry = resp.headers().contains_key(header::RETRY_AFTER);
        let status = resp.status();
        let body = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
        (status, stale, retry, body)
    }

    /// Every document: with a copy, the copy marked stale, the upstream not asked; with no copy,
    /// or with `serve_stale` off where the format has it, the 503 with `Retry-After` as before.
    /// The upstream answers every request, so a request that reached it would be seen.
    #[tokio::test]
    async fn a_held_copy_is_served_and_a_missing_one_is_503() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&up)
            .await;
        let context = |serve_stale| {
            let uri = up.uri();
            let ctx = create_test_context_with_config(move |cfg| configure(cfg, &uri, serve_stale));
            for d in DOCUMENTS {
                ctx.state.circuit_breaker.open_for_test(d.breaker);
            }
            ctx
        };
        let (on, off) = (context(true), context(false));
        let mut wrong = Vec::new();
        for d in DOCUMENTS {
            let mut cases = vec![(&on, false, false), (&on, true, true)];
            if !matches!(d.breaker, "rpm" | "deb" | "go") {
                cases.push((&off, true, false));
            }
            for (ctx, held, served) in cases {
                if held {
                    let copy = d.copy.as_bytes();
                    ctx.state.storage.put(d.key, copy).await.unwrap();
                }
                let (status, stale, retry, body) = get(ctx, d.path).await;
                let right = if served {
                    status == StatusCode::OK && stale && body.contains("held")
                } else {
                    status == StatusCode::SERVICE_UNAVAILABLE && !stale && retry
                };
                if !right {
                    wrong.push(format!(
                        "{} held={held} served={served}: {status} stale={stale} \
                         retry-after={retry} {body:?}",
                        d.path
                    ));
                }
            }
        }
        let asked = up.received_requests().await.unwrap().len();
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(asked, 0, "an open breaker asks no upstream");
    }
}

/// A body that breaks off after the headers is a failed request like one that failed before
/// them: sent once more where a 5xx or a network error is, and one failure to the breaker.
#[cfg(test)]
mod a_broken_off_body {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const WHOLE: &[u8] = b"the-whole-body";

    /// An upstream that breaks off the body of its first `broken` answers and counts its requests.
    struct Upstream {
        listener: tokio::net::TcpListener,
        broken: usize,
        asked: AtomicUsize,
    }

    impl Upstream {
        async fn new(broken: usize) -> Self {
            Self {
                listener: tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                broken,
                asked: AtomicUsize::new(0),
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }

        async fn answer_one(&self) {
            let (mut sock, _) = self.listener.accept().await.unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req).await;
            let n = self.asked.fetch_add(1, Ordering::SeqCst);
            let body = if n < self.broken { &WHOLE[..5] } else { WHOLE };
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                WHOLE.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
        }
    }

    fn breaker(failure_threshold: u32) -> CircuitBreakerRegistry {
        CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig {
            enabled: true,
            failure_threshold,
            reset_timeout: 3600,
            overrides: std::collections::HashMap::new(),
        })
    }

    /// One fetch from `up`, which answers for as long as the fetch runs.
    async fn fetch(
        up: &Upstream,
        retry: Retry,
        cb: &CircuitBreakerRegistry,
    ) -> Result<Vec<u8>, ProxyError> {
        let url = format!("http://{}", up.listener.local_addr().unwrap());
        let client = crate::upstream_client::UpstreamClient::unguarded(reqwest::Client::new());
        let fetched = proxy_fetch_core_with(
            &client,
            &url,
            (Duration::from_secs(5), retry, On429::NotFound),
            None,
            None,
            (
                |r: reqwest::Response| async { r.bytes().await.map(|b| b.to_vec()) },
                |_: &reqwest::Response| None,
            ),
            (cb, crate::registry_type::RegistryType::Npm.into()),
        );
        tokio::pin!(fetched);
        loop {
            tokio::select! {
                got = &mut fetched => return got,
                () = up.answer_one() => {}
            }
        }
    }

    /// The second answer is whole: the caller gets it, and the breaker records no failure.
    #[tokio::test]
    async fn is_asked_for_once_more() {
        let up = Upstream::new(1).await;
        let cb = breaker(1);
        let got = fetch(&up, Retry::Once, &cb).await;
        assert!(
            matches!(&got, Ok(body) if body == WHOLE),
            "the second answer is whole, got {got:?}"
        );
        assert_eq!(up.asked(), 2);
        assert!(cb.check("npm").is_ok(), "a request that succeeded");
    }

    /// Both answers break off: a network error after two requests, one failure to the breaker.
    #[tokio::test]
    async fn twice_is_one_failure() {
        let up = Upstream::new(usize::MAX).await;
        let cb = breaker(2);
        let got = fetch(&up, Retry::Once, &cb).await;
        assert!(matches!(got, Err(ProxyError::Network(_))), "got {got:?}");
        assert_eq!(up.asked(), 2);
        assert!(cb.check("npm").is_ok(), "one failure of the two it takes");
        let _ = fetch(&up, Retry::Once, &cb).await;
        assert!(
            matches!(cb.check("npm"), Err(ProxyError::CircuitOpen(_))),
            "control: the second request's failure opens it"
        );
    }

    /// A caller with a stored copy to answer from does not wait for a second answer.
    #[tokio::test]
    async fn is_not_asked_for_again_when_a_copy_is_held() {
        let up = Upstream::new(1).await;
        let cb = breaker(1);
        let got = fetch(&up, Retry::Never, &cb).await;
        assert!(matches!(got, Err(ProxyError::Network(_))), "got {got:?}");
        assert_eq!(up.asked(), 1);
        assert!(
            matches!(cb.check("npm"), Err(ProxyError::CircuitOpen(_))),
            "the failure is recorded"
        );
    }
}
