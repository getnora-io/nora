// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::auth::{enforce_namespace_scope, NamespaceAuthority};
use crate::registry::{
    content_length, method_not_allowed, sha256_of_file, stream_body_to_file, stream_temp_dir,
    StreamOutcome, TempFileGuard,
};
use crate::storage::{Recorded, StorageError};
use crate::validation::validate_storage_key;
use crate::AppState;
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Router,
};
use nora_registry::annotations::Annotations;
use nora_registry::verified::verify_while_streaming;

const COPY_SOURCE: &str = "x-nora-copy-source";

/// Build the storage key for a Raw artifact at request-relative `path`.
///
/// Single source of truth for the `raw/<path>` layout so the handlers here and
/// `nora import` (review R7, contract `import-key-format-equals-handler-key-format`)
/// produce byte-identical keys that GC/retention/UI browse walk as strings.
pub(crate) fn storage_key(path: &str) -> String {
    format!("raw/{path}")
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

/// What [`raw_gate`] learned about the stored file while deciding.
enum RawSnapshot {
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
/// Raw files are treated as name=path, no version, publish date = the stored mtime (raw is
/// always hosted). #733: raw is hosted-only (no upstream), so an internal-namespace file is
/// operator-owned — curation is skipped and the local copy served; a missing one 404s naturally
/// (nothing is ever proxied).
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
        return Ok(RawSnapshot::NotRead);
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
        RawSnapshot::NotRead | RawSnapshot::Missing => None,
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

    match raw_gate(&state, &headers, &path, &key).await {
        Err(refusal) => return refusal,
        // Decided without the file's date because none could be read: not opened now (#1368).
        Ok(RawSnapshot::Missing) => return StatusCode::NOT_FOUND.into_response(),
        Ok(RawSnapshot::NotRead | RawSnapshot::Meta(_)) => {}
    }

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
    match state.storage.get_reader(&key).await {
        Ok((len, recorded, reader)) => {
            // Conditional GET — If-None-Match
            if let (Some(inm), Some(stored_hash)) = (
                headers
                    .get(header::IF_NONE_MATCH)
                    .and_then(|v| v.to_str().ok()),
                recorded.sha256.as_deref(),
            ) {
                let etag_val = format!("\"{}\"", stored_hash);
                if inm.trim() == etag_val || inm.trim() == "*" {
                    return (StatusCode::NOT_MODIFIED, [(header::ETAG, etag_val)]).into_response();
                }
            }

            let content_type = guess_content_type(&key);
            let etag = recorded.sha256.as_ref().map(|h| format!("\"{}\"", h));

            // Range request: 206 Partial Content, or 416 when the client asks past
            // the end. A partial body cannot be hashed, so a ranged serve skips the
            // streaming pin check below and relies on the client's own checksum —
            // the precedent docker set in #657.
            //
            // Raw objects are overwritable, so a resumed range against a replaced
            // object would splice two versions together: an `If-Range` that no
            // longer matches the current ETag falls through to the full 200.
            let if_range_matches = match headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok())
            {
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
                extra.extend(
                    recorded
                        .annotations
                        .response_headers()
                        .map(|(name, value)| (name.clone(), value.to_string())),
                );
                // A raw client checks no digest of its own, so a range of a pinned file is sent only
                // once the whole file passed its pin (GHSA-x5jx-6r5j-hjj9).
                let ranged = match recorded.sha256.as_deref() {
                    Some(pin) => {
                        crate::registry::range::verified_range_response(
                            &state.storage,
                            "raw",
                            (&key, &stream_temp_dir(&state.config.storage.path)),
                            &headers,
                            (len, pin),
                            content_type,
                            &extra,
                        )
                        .await
                    }
                    None => {
                        crate::registry::range::range_response_of(
                            &state.storage,
                            &[&key],
                            &headers,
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

            state.metrics.record_download("raw");
            state.activity.push(ActivityEntry::new(
                ActionType::Pull,
                path,
                crate::registry_type::RegistryType::Raw,
                "LOCAL",
            ));
            state
                .audit
                .log(AuditEntry::new("pull", "proxy", "", "raw", ""));

            let mut builder = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::CONTENT_LENGTH, len.to_string())
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CACHE_CONTROL, &state.config.raw.cache_control);
            for (name, value) in download_safety_headers() {
                builder = builder.header(name, value);
            }
            if let Some(ref hash) = recorded.sha256 {
                builder = builder.header(header::ETAG, format!("\"{}\"", hash));
            }
            for (name, value) in recorded.annotations.response_headers() {
                builder = builder.header(name, value);
            }
            builder
                .body(nora_registry::verified::stream_body(
                    verify_while_streaming(reader, recorded.sha256, key.clone()),
                ))
                .expect("valid response")
                .into_response()
        }
        Err(StorageError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, key = %key, "Failed to read raw artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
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

    let annotations = match Annotations::from_headers(&headers) {
        Ok(annotations) => annotations,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    if let Some(source) = headers.get(COPY_SOURCE) {
        if !annotations.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                "a copy inherits its source's annotations",
            )
                .into_response();
        }
        let actor = crate::auth::audit_actor(&user);
        return copy(&state, &key, &path, source, &headers, body, actor).await;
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

    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;

    let incoming = Recorded {
        sha256: Some(sha256),
        annotations,
    };
    match decide(&state, &key, &path, &headers, &incoming).await {
        Decision::Create => {}
        Decision::Overwrite => {
            return do_overwrite(
                &state,
                &key,
                &path,
                &temp_path,
                &incoming,
                &mut temp_guard,
                crate::auth::audit_actor(&user),
            )
            .await;
        }
        Decision::Refuse(response) => return response,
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
        .put_from_path(
            &key,
            &temp_path,
            incoming.sha256.as_deref(),
            &incoming.annotations,
        )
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

enum Decision {
    Create,
    Overwrite,
    Refuse(Response),
}

async fn decide(
    state: &AppState,
    key: &str,
    path: &str,
    headers: &HeaderMap,
    incoming: &Recorded,
) -> Decision {
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let file_exists = state.storage.stat(key).await.is_some();

    match (file_exists, if_none_match, if_match) {
        // No conditional headers, file exists → idempotent success if the
        // uploaded bytes match what's stored (#1036: object-storage clients
        // retry uploads after a partial transfer, and a retry of identical
        // bytes must not be a hard failure); 409 otherwise (backward compat,
        // immutability preserved for genuinely different content).
        (true, None, None) => {
            if incoming.sha256.is_some() && state.storage.recorded(key).await == *incoming {
                Decision::Overwrite
            } else {
                Decision::Refuse(
                    (
                        StatusCode::CONFLICT,
                        format!("File already exists: {}", path),
                    )
                        .into_response(),
                )
            }
        }

        // No conditional headers, file doesn't exist → create
        (false, None, None) => Decision::Create,

        // If-None-Match: * → create only if not exists
        (true, Some("*"), _) => Decision::Refuse(
            (StatusCode::PRECONDITION_FAILED, "Resource already exists").into_response(),
        ),
        (false, Some("*"), _) => Decision::Create,

        // If-None-Match with a specific ETag value (not useful for PUT, but handle gracefully)
        // Non-* If-None-Match on PUT: not meaningful per RFC 9110, reject
        (_, Some(_), None) => Decision::Refuse(
            (
                StatusCode::BAD_REQUEST,
                "If-None-Match on PUT only supports * value",
            )
                .into_response(),
        ),

        // If-Match: * → update only if resource exists
        (true, _, Some("*")) => Decision::Overwrite,
        (false, _, Some("*")) => Decision::Refuse(
            (StatusCode::PRECONDITION_FAILED, "Resource does not exist").into_response(),
        ),

        // If-Match: "<etag>" → update only if ETag matches
        (true, _, Some(etag)) => match state.storage.recorded(key).await.sha256 {
            Some(hash) if etag == format!("\"{}\"", hash) => Decision::Overwrite,
            Some(_) => {
                Decision::Refuse((StatusCode::PRECONDITION_FAILED, "ETag mismatch").into_response())
            }
            // Stored before pins existed — nothing to compare against.
            None => Decision::Refuse(
                (
                    StatusCode::PRECONDITION_FAILED,
                    "ETag not available for this resource",
                )
                    .into_response(),
            ),
        },
        (false, _, Some(_)) => Decision::Refuse(
            (StatusCode::PRECONDITION_FAILED, "Resource does not exist").into_response(),
        ),
    }
}

async fn copy(
    state: &AppState,
    key: &str,
    path: &str,
    source: &HeaderValue,
    headers: &HeaderMap,
    body: Body,
    actor: &str,
) -> Response {
    let Some(source) = source
        .to_str()
        .ok()
        .filter(|source| validate_storage_key(&storage_key(source)).is_ok())
    else {
        return (
            StatusCode::BAD_REQUEST,
            "X-Nora-Copy-Source must name a raw file by its ASCII path",
        )
            .into_response();
    };
    let source_key = storage_key(source);
    if source_key == key {
        return (
            StatusCode::BAD_REQUEST,
            "X-Nora-Copy-Source must name another file",
        )
            .into_response();
    }
    if axum::body::to_bytes(body, 0).await.is_err() {
        return (StatusCode::BAD_REQUEST, "a copy carries no body").into_response();
    }
    match raw_gate(state, headers, source, &source_key).await {
        Err(refusal) => return refusal,
        Ok(RawSnapshot::Missing) => {
            return (StatusCode::NOT_FOUND, "source not found").into_response()
        }
        Ok(RawSnapshot::NotRead | RawSnapshot::Meta(_)) => {}
    }

    let lock = state.publish_lock(key);
    let _guard = lock.lock().await;

    let incoming = state.storage.recorded(&source_key).await;
    if let Decision::Refuse(response) = decide(state, key, path, headers, &incoming).await {
        return response;
    }
    match state.storage.copy(&source_key, key, None).await {
        Ok(()) => {}
        Err(StorageError::NotFound) => {
            return (StatusCode::NOT_FOUND, "source not found").into_response()
        }
        Err(e) if name_taken(&e) => {
            return (
                StatusCode::CONFLICT,
                format!("Other files already use the name {path}"),
            )
                .into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, key = %key, source = %source_key, "Failed to copy raw artifact");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    state.metrics.record_upload("raw");
    state
        .audit
        .log(AuditEntry::new("copy", actor, path, "raw", source));
    state.activity.push(ActivityEntry::new(
        ActionType::Push,
        path.to_string(),
        crate::registry_type::RegistryType::Raw,
        "LOCAL",
    ));
    state.repo_index.invalidate("raw");
    match state.storage.recorded(key).await.sha256 {
        Some(hash) => (StatusCode::OK, [(header::ETAG, format!("\"{hash}\""))]).into_response(),
        None => StatusCode::OK.into_response(),
    }
}

/// Overwrite an existing file (conditional PUT with `If-Match`).
async fn do_overwrite(
    state: &AppState,
    key: &str,
    path: &str,
    temp_path: &std::path::Path,
    record: &Recorded,
    temp_guard: &mut TempFileGuard,
    actor: &str,
) -> Response {
    // put_from_path overwrites in place on both backends, avoiding the 404
    // window that delete-then-put created for concurrent readers.
    match state
        .storage
        .put_from_path(
            key,
            temp_path,
            record.sha256.as_deref(),
            &record.annotations,
        )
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
        Err(StorageError::NotFound) => StatusCode::NOT_FOUND.into_response(),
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
    // read, or by one `stat` now when it read none.
    let meta = match raw_gate(&state, &headers, &path, &key).await {
        Err(refusal) => return refusal,
        Ok(RawSnapshot::Missing) => None,
        Ok(RawSnapshot::Meta(meta)) => Some(meta),
        Ok(RawSnapshot::NotRead) => state.storage.stat(&key).await,
    };
    match meta {
        Some(meta) => {
            let mut builder = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_LENGTH, meta.size.to_string())
                .header(header::CONTENT_TYPE, guess_content_type(&key))
                .header(header::CACHE_CONTROL, &state.config.raw.cache_control);
            let recorded = state.storage.recorded(&key).await;
            if let Some(hash) = &recorded.sha256 {
                builder = builder.header(header::ETAG, format!("\"{}\"", hash));
            }
            for (name, value) in recorded.annotations.response_headers() {
                builder = builder.header(name, value);
            }
            if meta.modified > 0 {
                builder = builder.header(header::LAST_MODIFIED, format_http_date(meta.modified));
            }
            builder
                .body(axum::body::Body::empty())
                .expect("valid response")
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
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

        let copy = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/public-copy.txt",
            vec![("x-nora-copy-source", "secret.txt")],
            "",
        )
        .await;
        assert_eq!(copy.status(), StatusCode::FORBIDDEN);
        let leaked = send(&ctx.app, Method::GET, "/raw/public-copy.txt", "").await;
        assert_eq!(leaked.status(), StatusCode::NOT_FOUND);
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
        use crate::storage::{
            FileMeta, ObjectStorage, Recorded, Result as SResult, StorageBackend,
        };
        use axum::body::Bytes;
        use nora_registry::annotations::Annotations;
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
                    self.0.put(k, &next, &sha, &Annotations::default()).await?;
                }
                Ok(())
            }
        }
        #[async_trait::async_trait]
        impl StorageBackend for Replaced {
            async fn put(&self, k: &str, d: &[u8], s: &str, a: &Annotations) -> SResult<()> {
                self.0.put(k, d, s, a).await
            }
            async fn get(&self, k: &str) -> SResult<(Bytes, Recorded)> {
                self.0.get(k).await
            }
            async fn recorded(&self, k: &str) -> Recorded {
                self.0.recorded(k).await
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
            async fn put_from_path(
                &self,
                k: &str,
                src: &Path,
                s: Option<&str>,
                a: &Annotations,
            ) -> SResult<()> {
                self.0.put_from_path(k, src, s, a).await
            }
            async fn copy(&self, a: &str, b: &str, s: Option<&str>) -> SResult<()> {
                self.0.copy(a, b, s).await
            }
            async fn get_reader(
                &self,
                k: &str,
            ) -> SResult<(u64, Recorded, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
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
            async fn put(
                &self,
                k: &str,
                d: &[u8],
                s: &str,
                annotations: &nora_registry::annotations::Annotations,
            ) -> SResult<()> {
                self.0.put(k, d, s, annotations).await
            }
            async fn get(&self, k: &str) -> SResult<(Bytes, crate::storage::Recorded)> {
                self.0.get(k).await
            }
            async fn recorded(&self, k: &str) -> crate::storage::Recorded {
                self.0.recorded(k).await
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
            async fn put_from_path(
                &self,
                k: &str,
                src: &Path,
                s: Option<&str>,
                annotations: &nora_registry::annotations::Annotations,
            ) -> SResult<()> {
                if k.ends_with("/x") {
                    return Err(StorageError::Io(std::io::Error::other("upstream 503")));
                }
                self.0.put_from_path(k, src, s, annotations).await
            }
            async fn copy(&self, a: &str, b: &str, s: Option<&str>) -> SResult<()> {
                self.0.copy(a, b, s).await
            }
            async fn get_reader(
                &self,
                k: &str,
            ) -> SResult<(
                u64,
                crate::storage::Recorded,
                Pin<Box<dyn AsyncRead + Send + Unpin>>,
            )> {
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

    fn object_context() -> crate::test_helpers::TestContext {
        crate::test_helpers::create_test_context_with_storage(Storage::from_backend(
            std::sync::Arc::new(crate::storage::ObjectStorage::in_memory()),
        ))
    }

    fn annotation_headers(resp: &axum::http::Response<axum::body::Body>) -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter(|(name, _)| name.as_str().starts_with("x-nora-meta-"))
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap().to_string(),
                )
            })
            .collect();
        found.sort();
        found
    }

    fn header<'a>(resp: &'a axum::http::Response<axum::body::Body>, name: &str) -> &'a str {
        resp.headers().get(name).unwrap().to_str().unwrap()
    }

    const TAGS: [(&str, &str); 2] = [
        ("X-Nora-Meta-Commit", "abc123"),
        ("x-nora-meta-build-id", "42"),
    ];

    fn tags() -> Vec<(String, String)> {
        vec![
            ("x-nora-meta-build-id".to_string(), "42".to_string()),
            ("x-nora-meta-commit".to_string(), "abc123".to_string()),
        ]
    }

    #[tokio::test]
    async fn annotations_come_back_on_head_get_and_a_range_but_not_on_a_304() {
        for (backend, ctx) in [
            ("local", create_test_context()),
            ("object", object_context()),
        ] {
            let put = send_with_headers(
                &ctx.app,
                Method::PUT,
                "/raw/a/2026.bin",
                TAGS.to_vec(),
                b"0123456789".to_vec(),
            )
            .await;
            assert_eq!(put.status(), StatusCode::OK, "{backend}");

            let head = send(&ctx.app, Method::HEAD, "/raw/a/2026.bin", "").await;
            assert_eq!(annotation_headers(&head), tags(), "{backend} HEAD");
            let etag = header(&head, "etag").to_string();

            let get = send(&ctx.app, Method::GET, "/raw/a/2026.bin", "").await;
            assert_eq!(annotation_headers(&get), tags(), "{backend} GET");
            assert_eq!(&body_bytes(get).await[..], b"0123456789");

            let ranged = send_with_headers(
                &ctx.app,
                Method::GET,
                "/raw/a/2026.bin",
                vec![("range", "bytes=2-5")],
                "",
            )
            .await;
            assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT, "{backend}");
            assert_eq!(annotation_headers(&ranged), tags(), "{backend} range");

            let cached = send_with_headers(
                &ctx.app,
                Method::GET,
                "/raw/a/2026.bin",
                vec![("if-none-match", &etag)],
                "",
            )
            .await;
            assert_eq!(cached.status(), StatusCode::NOT_MODIFIED, "{backend}");
            assert!(annotation_headers(&cached).is_empty(), "{backend} 304");
        }
    }

    #[tokio::test]
    async fn an_invalid_annotation_is_refused_and_nothing_is_stored() {
        let ctx = create_test_context();
        let many: Vec<(String, String)> = (0..33)
            .map(|i| (format!("x-nora-meta-k{i}"), "v".to_string()))
            .collect();
        let large: Vec<(String, String)> = (0..3)
            .map(|i| (format!("x-nora-meta-k{i}"), "v".repeat(1000)))
            .collect();
        let one = |name: &str, value: &str| vec![(name.to_string(), value.to_string())];
        let cases = [
            (one("X-Nora-Meta-Bad_Key", "v"), "\"bad_key\""),
            (one("x-nora-meta-sha256", "v"), "reserved"),
            (one("x-nora-meta-k", "café"), "printable ASCII"),
            (many, "at most 32 annotations"),
            (large, "at most 1978 bytes"),
        ];
        for (i, (headers, problem)) in cases.iter().enumerate() {
            let uri = format!("/raw/bad/{i}.bin");
            let headers = headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            let resp = send_with_headers(&ctx.app, Method::PUT, &uri, headers, b"x".to_vec()).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{problem}");
            let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
            assert!(body.contains(problem), "{problem}: {body}");
            assert!(
                ctx.state.storage.stat(&uri[1..]).await.is_none(),
                "{problem}"
            );
        }
    }

    #[tokio::test]
    async fn a_reput_is_idempotent_only_with_the_same_annotations() {
        let ctx = create_test_context();
        let put = |headers: Vec<(&'static str, &'static str)>| {
            send_with_headers(
                &ctx.app,
                Method::PUT,
                "/raw/re.bin",
                headers,
                b"same".to_vec(),
            )
        };
        let commit = |value: &'static str| ("x-nora-meta-commit", value);
        assert_eq!(put(vec![commit("abc")]).await.status(), StatusCode::OK);
        assert_eq!(put(vec![commit("abc")]).await.status(), StatusCode::OK);
        assert_eq!(
            put(vec![commit("def")]).await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(put(vec![]).await.status(), StatusCode::CONFLICT);
        assert_eq!(
            put(vec![("if-match", "*"), commit("def")]).await.status(),
            StatusCode::OK
        );
        let head = send(&ctx.app, Method::HEAD, "/raw/re.bin", "").await;
        assert_eq!(
            annotation_headers(&head),
            vec![("x-nora-meta-commit".to_string(), "def".to_string())]
        );
    }

    #[tokio::test]
    async fn a_copy_serves_the_source_bytes_etag_and_annotations() {
        for (backend, ctx) in [
            ("local", create_test_context()),
            ("object", object_context()),
        ] {
            let put = send_with_headers(
                &ctx.app,
                Method::PUT,
                "/raw/a/2026.bin",
                TAGS.to_vec(),
                b"release".to_vec(),
            )
            .await;
            assert_eq!(put.status(), StatusCode::OK, "{backend}");
            let source = send(&ctx.app, Method::HEAD, "/raw/a/2026.bin", "").await;
            let etag = header(&source, "etag").to_string();

            let copy = send_with_headers(
                &ctx.app,
                Method::PUT,
                "/raw/a/latest.bin",
                vec![("x-nora-copy-source", "a/2026.bin")],
                "",
            )
            .await;
            assert_eq!(copy.status(), StatusCode::OK, "{backend}");
            assert_eq!(header(&copy, "etag"), etag, "{backend}");

            let get = send(&ctx.app, Method::GET, "/raw/a/latest.bin", "").await;
            assert_eq!(get.status(), StatusCode::OK, "{backend}");
            assert_eq!(header(&get, "etag"), etag, "{backend}");
            assert_eq!(annotation_headers(&get), tags(), "{backend}");
            assert_eq!(&body_bytes(get).await[..], b"release", "{backend}");
        }
    }

    #[tokio::test]
    async fn a_malformed_copy_is_refused_and_writes_nothing() {
        let ctx = create_test_context();
        let put = send(&ctx.app, Method::PUT, "/raw/src.bin", b"source".to_vec()).await;
        assert_eq!(put.status(), StatusCode::OK);
        let copy = |headers: Vec<(&'static str, &'static str)>, body: &'static [u8]| {
            send_with_headers(&ctx.app, Method::PUT, "/raw/dst.bin", headers, body)
        };
        let source = |path: &'static str| ("x-nora-copy-source", path);
        for (headers, body, status) in [
            (vec![source("missing.bin")], &b""[..], StatusCode::NOT_FOUND),
            (vec![source("src.bin")], &b"x"[..], StatusCode::BAD_REQUEST),
            (
                vec![source("src.bin"), ("x-nora-meta-commit", "abc")],
                &b""[..],
                StatusCode::BAD_REQUEST,
            ),
            (vec![source("/src.bin")], &b""[..], StatusCode::BAD_REQUEST),
            (
                vec![source("../src.bin")],
                &b""[..],
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let resp = copy(headers.clone(), body).await;
            assert_eq!(resp.status(), status, "{headers:?}");
        }
        assert!(ctx.state.storage.stat("raw/dst.bin").await.is_none());

        let onto_itself = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/raw/src.bin",
            vec![source("src.bin"), ("if-match", "*")],
            "",
        )
        .await;
        assert_eq!(onto_itself.status(), StatusCode::BAD_REQUEST);
        let get = send(&ctx.app, Method::GET, "/raw/src.bin", "").await;
        assert_eq!(&body_bytes(get).await[..], b"source");
    }

    #[tokio::test]
    async fn the_conditional_headers_apply_to_the_copy_destination() {
        let ctx = create_test_context();
        for (uri, body) in [("/raw/src.bin", "new"), ("/raw/dst.bin", "old")] {
            let put = send(&ctx.app, Method::PUT, uri, body.as_bytes().to_vec()).await;
            assert_eq!(put.status(), StatusCode::OK);
        }
        let copy = |conditional: Vec<(&'static str, &'static str)>| {
            let mut headers = vec![("x-nora-copy-source", "src.bin")];
            headers.extend(conditional);
            send_with_headers(&ctx.app, Method::PUT, "/raw/dst.bin", headers, "")
        };
        let stored =
            || async { body_bytes(send(&ctx.app, Method::GET, "/raw/dst.bin", "").await).await };

        assert_eq!(copy(vec![]).await.status(), StatusCode::CONFLICT);
        assert_eq!(&stored().await[..], b"old");
        assert_eq!(
            copy(vec![("if-none-match", "*")]).await.status(),
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(
            copy(vec![(
                "if-match",
                "\"0000000000000000000000000000000000000000000000000000000000000000\""
            )])
            .await
            .status(),
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(&stored().await[..], b"old");
        assert_eq!(copy(vec![("if-match", "*")]).await.status(), StatusCode::OK);
        assert_eq!(&stored().await[..], b"new");
        assert_eq!(copy(vec![]).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_copy_onto_a_taken_name_of_the_local_store_is_409() {
        let ctx = create_test_context();
        for uri in ["/raw/src.bin", "/raw/dir/f.txt"] {
            let put = send(&ctx.app, Method::PUT, uri, b"x".to_vec()).await;
            assert_eq!(put.status(), StatusCode::OK);
        }
        for dst in ["/raw/dir", "/raw/dir/f.txt/x"] {
            let copy = send_with_headers(
                &ctx.app,
                Method::PUT,
                dst,
                vec![("x-nora-copy-source", "src.bin")],
                "",
            )
            .await;
            assert_eq!(copy.status(), StatusCode::CONFLICT, "{dst}");
        }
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
