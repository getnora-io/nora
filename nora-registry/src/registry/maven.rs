// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Maven registry — Maven 2 repository layout with checksums, immutability,
//! and automatic `maven-metadata.xml` generation.
//!
//! Implements:
//!   GET  /maven2/{*path}  — download artifact, checksum, or metadata
//!   PUT  /maven2/{*path}  — upload artifact (with auto-checksum + metadata update)

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::auth::{enforce_namespace_scope, NamespaceAuthority};
use crate::circuit_breaker::BreakerScope;
use crate::config::UpstreamAuth;
use crate::registry::maven_origin::{Admit, Origin, VersionDir};
use crate::registry::{method_not_allowed, proxy_fetch_on_429, On429, UpstreamMiss};
use crate::registry_type::RegistryType;
use crate::storage::StorageError;
use crate::validation::ends_with_ci;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Router,
};
use quick_xml::{events::Event, Reader};
use sha2::Digest;
use std::collections::BTreeSet;
use std::time::Duration;

/// Build the storage key for a Maven artifact at repo-relative `path`.
///
/// Single source of truth for the `maven/<path>` layout so that anything writing
/// Maven objects (the handlers here, and `nora import` — review R7, contract
/// `import-key-format-equals-handler-key-format`) produces byte-identical keys
/// that GC/retention/UI browse walk as strings.
pub(crate) fn storage_key(path: &str) -> String {
    format!("maven/{path}")
}

/// Whether a request path (as decoded) holds only what a Maven coordinate and its file name
/// hold: ASCII letters and digits, `.`, `-`, `_`, `+` and `~` (versions), and `/`. Maven's version
/// rule bans `\ / : " < > | ? *` and nothing else (`maven-model-builder`
/// `DefaultModelValidator`, `ILLEGAL_VERSION_CHARS`), so `~` is a version byte; the group and
/// artifact ids hold letters, digits, `-`, `_`, `.` (`validateId`). Anything else — `\t`, `\n`,
/// `?`, `#` — is dropped or cut by the upstream URL, so the upstream would fetch a coordinate other
/// than the one curation checked.
fn is_maven_path(path: &str) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~' | b'/'))
}

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/maven2/{*path}",
        get(download)
            .put(upload)
            .fallback(|| async { method_not_allowed("GET, PUT") }),
    )
}

// ============================================================================
// Path parsing
// ============================================================================

struct MavenCoordinates {
    group_path: String,
    artifact_id: String,
    version: String,
    filename: String,
}

enum MavenPathKind {
    VersionFile(MavenCoordinates),
    #[allow(dead_code)]
    ArtifactMeta {
        group_path: String,
        artifact_id: String,
        filename: String,
    },
    Opaque,
}

#[derive(Debug, PartialEq, Eq)]
enum MavenMetadataLevel {
    Group,
    Artifact,
    Version,
}

fn classify_metadata_level(data: &[u8]) -> Option<MavenMetadataLevel> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);

    let mut depth = 0;
    let mut root_seen = false;
    let mut root_closed = false;
    let mut has_artifact_id = false;
    let mut has_version = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                let name = element.local_name();
                if depth == 0 {
                    if root_seen || name.as_ref() != b"metadata" {
                        return None;
                    }
                    root_seen = true;
                } else if depth == 1 {
                    has_artifact_id |= name.as_ref() == b"artifactId";
                    has_version |= name.as_ref() == b"version";
                }
                depth += 1;
            }
            Ok(Event::Empty(element)) => {
                let name = element.local_name();
                if depth == 0 {
                    if root_seen || name.as_ref() != b"metadata" {
                        return None;
                    }
                    root_seen = true;
                    root_closed = true;
                } else if depth == 1 {
                    has_artifact_id |= name.as_ref() == b"artifactId";
                    has_version |= name.as_ref() == b"version";
                }
            }
            Ok(Event::End(element)) => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    if element.local_name().as_ref() != b"metadata" {
                        return None;
                    }
                    root_closed = true;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    if !root_seen || !root_closed || depth != 0 {
        return None;
    }

    if has_version {
        Some(MavenMetadataLevel::Version)
    } else if has_artifact_id {
        Some(MavenMetadataLevel::Artifact)
    } else {
        Some(MavenMetadataLevel::Group)
    }
}

fn metadata_document_key(checksum_key: &str) -> Option<&str> {
    [".md5", ".sha1", ".sha256", ".sha512"]
        .into_iter()
        .find_map(|suffix| checksum_key.strip_suffix(suffix))
}

fn checksum_suffix(path: &str) -> Option<&'static str> {
    [".md5", ".sha1", ".sha256", ".sha512"]
        .into_iter()
        .find(|suffix| path.ends_with(suffix))
        .map(|suffix| &suffix[1..])
}

fn classify_path(path: &str) -> MavenPathKind {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    if segments.len() < 2 {
        return MavenPathKind::Opaque;
    }

    let last = segments[segments.len() - 1];

    if (last == "maven-metadata.xml" || last.starts_with("maven-metadata.xml."))
        && segments.len() >= 2
    {
        return MavenPathKind::ArtifactMeta {
            group_path: segments[..segments.len() - 2].join("/"),
            artifact_id: segments[segments.len() - 2].to_string(),
            filename: last.to_string(),
        };
    }

    if segments.len() >= 4 {
        return MavenPathKind::VersionFile(MavenCoordinates {
            group_path: segments[..segments.len() - 3].join("/"),
            artifact_id: segments[segments.len() - 3].to_string(),
            version: segments[segments.len() - 2].to_string(),
            filename: last.to_string(),
        });
    }

    MavenPathKind::Opaque
}

/// A stored file of one Maven version, read from its storage key
/// `maven/<group path>/<artifact>/<version>/<file>` (#1291).
///
/// The key is split from its end: the file is the last segment, the version and the artifact
/// the two before it, the group everything else. So `com/example/lib/1.0-SNAPSHOT/2.0/x.jar` is
/// a file of version `2.0` of `com.example.lib:1.0-SNAPSHOT` and never one of version
/// `1.0-SNAPSHOT` of `com.example:lib`. A `maven-metadata.xml` document is no version's file: its
/// path alone does not tell whose document it is (a SNAPSHOT version's, or an artifact's that
/// shares the directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MavenVersionFile<'k> {
    pub(crate) group_path: &'k str,
    pub(crate) artifact_id: &'k str,
    pub(crate) version: &'k str,
    pub(crate) file: &'k str,
}

impl<'k> MavenVersionFile<'k> {
    pub(crate) fn parse(key: &'k str) -> Option<Self> {
        let mut segments = key.strip_prefix("maven/")?.rsplitn(4, '/');
        let file = segments.next()?;
        let version = segments.next()?;
        let artifact_id = segments.next()?;
        let group_path = segments.next()?;
        if [group_path, artifact_id, version, file]
            .iter()
            .any(|segment| segment.is_empty())
            || is_metadata_document(file)
        {
            return None;
        }
        Some(Self {
            group_path,
            artifact_id,
            version,
            file,
        })
    }

    /// Whether this is a file of `artifact_id` in group `group_path`.
    pub(crate) fn of_artifact(&self, group_path: &str, artifact_id: &str) -> bool {
        self.group_path == group_path && self.artifact_id == artifact_id
    }
}

/// A `maven-metadata.xml` document or one of its checksums. An artifact whose id starts with
/// `maven-metadata` (`maven-metadata-tools-1.0.jar`) is an artifact like any other.
fn is_metadata_document(file: &str) -> bool {
    file == "maven-metadata.xml" || file.starts_with("maven-metadata.xml.")
}

/// The artifacts a `maven-metadata.xml` path can belong to. maven-resolver writes metadata at
/// three levels (`Maven2RepositoryLayoutFactory`): an artifact's (`group/artifact/`), a snapshot
/// version's (`group/artifact/1.0-SNAPSHOT/`) and a group's plugin list (`group/`), and the path
/// alone does not tell an artifact's from a group's. So the path reads as the artifact
/// `group:artifact`; as the artifact of a snapshot version, when its last directory is one; and
/// as the group, every artifact of which a `group.name:` namespace covers.
fn metadata_names(group_path: &str, artifact_id: &str) -> Vec<String> {
    let group = group_path.replace('/', ".");
    let mut names = vec![format!("{group}:{artifact_id}")];
    if is_snapshot(artifact_id) {
        if let Some((parent, artifact)) = group_path.rsplit_once('/') {
            names.push(format!("{}:{artifact}", parent.replace('/', ".")));
        }
    }
    if group.is_empty() {
        names.push(format!("{artifact_id}:"));
    } else {
        names.push(format!("{group}.{artifact_id}:"));
    }
    names
}

fn is_checksum_file(filename: &str) -> bool {
    ends_with_ci(filename, ".md5")
        || ends_with_ci(filename, ".sha1")
        || ends_with_ci(filename, ".sha256")
        || ends_with_ci(filename, ".sha512")
}

fn is_snapshot(version: &str) -> bool {
    version.ends_with("-SNAPSHOT")
}

/// Whether a Maven path points at a MUTABLE resource that must be revalidated when proxied:
/// `maven-metadata.xml` (and its checksums) is rewritten as versions are deployed, and SNAPSHOT
/// version files are republished in place. Release artifacts are immutable.
fn is_mutable_maven_path(path: &str) -> bool {
    if ends_with_ci(path, "maven-metadata.xml")
        || ends_with_ci(path, "maven-metadata.xml.sha1")
        || ends_with_ci(path, "maven-metadata.xml.md5")
        || ends_with_ci(path, "maven-metadata.xml.sha256")
        || ends_with_ci(path, "maven-metadata.xml.sha512")
    {
        return true;
    }
    matches!(classify_path(path), MavenPathKind::VersionFile(c) if is_snapshot(&c.version))
}

/// True when a URL points at Maven Central (one of its canonical hosts) — the only
/// Maven upstream with a per-artifact date source (its search API). A private mirror
/// (Nexus/Artifactory) returns false, so its coordinates are never sent to the public
/// search.maven.org (#68/#733).
fn url_is_maven_central(u: &str) -> bool {
    u.contains("repo1.maven.org")
        || u.contains("repo.maven.apache.org")
        || u.contains("search.maven.org")
        || u.contains("central.sonatype")
}

/// True when a configured Maven proxy points at Maven Central. Gates the search
/// query so internal coordinates are never sent to search.maven.org.
fn maven_upstream_is_central(state: &AppState) -> bool {
    state
        .config
        .maven
        .proxies
        .iter()
        .any(|p| url_is_maven_central(p.url()))
}

/// Best-effort upload timestamp for a Maven Central GAV via the Central search
/// API. Maven's repo protocol exposes no per-artifact date, so this is the only
/// source; any failure → `None` (the quarantine falls back to NORA's own clock).
async fn fetch_maven_central_date(
    client: &crate::upstream_client::UpstreamClient,
    group: &str,
    artifact: &str,
    version: &str,
    timeout_secs: u64,
) -> Option<i64> {
    let central = "https://search.maven.org";
    #[cfg(test)]
    let central = &hosted_snapshot_tests::CENTRAL
        .with_borrow(|url| url.clone().unwrap_or_else(|| central.into()));
    let url = format!(
        "{central}/solrsearch/select?q=g:%22{group}%22+AND+a:%22{artifact}%22+AND+v:%22{version}%22&core=gav&rows=1&wt=json"
    );
    let resp = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json: serde_json::Value = resp.json().await.ok()?;
    let ts_ms = json
        .get("response")?
        .get("docs")?
        .as_array()?
        .first()?
        .get("timestamp")?
        .as_i64()?;
    Some(ts_ms / 1000)
}

// ============================================================================
// Download
// ============================================================================

/// The version whose directory the file at `path` lies in, with the key of the lock its writers
/// take. An artifact's or a group's `maven-metadata.xml` lies in none.
fn version_of(path: &str) -> Option<(VersionDir, String)> {
    match classify_path(path) {
        MavenPathKind::VersionFile(c) => Some((
            VersionDir::new(&c.group_path, &c.artifact_id, &c.version),
            artifact_metadata_lock_key(&c.group_path, &c.artifact_id),
        )),
        MavenPathKind::ArtifactMeta {
            group_path,
            artifact_id,
            ..
        } => version_document_owner(&group_path, &artifact_id).map(|(group, artifact)| {
            (
                VersionDir::new(group, artifact, &artifact_id),
                artifact_metadata_lock_key(group, artifact),
            )
        }),
        MavenPathKind::Opaque => None,
    }
}

/// Make the version of the imported file at `key` NORA's own ([`VersionDir::claim`]). `claims` is
/// the run's own lock: an import transfers several files at once, and a claim that overlaps another
/// of the same version would take the file stored after the first for a cached one.
pub(crate) async fn claim_imported(
    storage: &crate::storage::Storage,
    claims: &tokio::sync::Mutex<()>,
    key: &str,
) -> Result<(), StorageError> {
    let _claim = claims.lock().await;
    match key.strip_prefix("maven/").and_then(version_of) {
        Some((version, _)) => version.claim(storage).await,
        None => Ok(()),
    }
}

/// Whether the version of the file at `key` is recorded as NORA's own.
pub(crate) async fn is_marked_hosted(storage: &crate::storage::Storage, key: &str) -> bool {
    match key.strip_prefix("maven/").and_then(version_of) {
        Some((version, _)) => matches!(version.origin(storage).await, Ok(Origin::Hosted)),
        None => false,
    }
}

/// What a stored file of a version passes before it is answered: the integrity pinned for the
/// version, then the quarantine. The quarantine counts from when NORA first saw the file: the
/// date an upstream gives its own file says nothing about one deployed here.
struct FileGate<'a> {
    /// The `group:artifact` and the version; `None` for a document, which neither check covers.
    coords: Option<&'a (String, String)>,
    mode: &'a crate::digest_quarantine::QuarantineMode,
    secs: i64,
}

impl FileGate<'_> {
    fn refusal(&self, state: &AppState, data: &[u8]) -> Option<Response> {
        let (name, version) = self.coords?;
        crate::curation::verify_integrity(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Maven,
            name,
            Some(version),
            data,
        )
        .or_else(|| {
            crate::digest_quarantine::proxy_gate_dated(
                &state.digest_store,
                "maven",
                data,
                self.mode,
                self.secs,
                "cache",
                None,
            )
        })
    }
}

/// The answer for a file of a version of NORA's own that must not come from an upstream: the
/// stored file, a checksum computed from the stored file it is of, or 404. The file passes its
/// checks before its checksum is answered too.
async fn serve_own(state: &AppState, path: &str, origin: Origin, gate: &FileGate<'_>) -> Response {
    let key = storage_key(path);
    if origin == Origin::Unfinished {
        tracing::warn!(key = %key, "maven: a deploy into this version has not finished; deploy it again");
        return crate::registry::storage_unavailable("maven", &key);
    }
    match state.storage.get(&key).await {
        Ok(data) => {
            return gate
                .refusal(state, &data)
                .unwrap_or_else(|| with_content_type(path, data).into_response())
        }
        Err(StorageError::NotFound) => {}
        Err(e) => return crate::registry::local_copy_unreadable("maven", &key, &e),
    }
    let Some(suffix) = checksum_suffix(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let of = key.trim_end_matches(suffix).trim_end_matches('.');
    match state.storage.get(of).await {
        Ok(data) => match checksum_hex(suffix.trim_start_matches('.'), &data) {
            Some(sum) => gate
                .refusal(state, &data)
                .unwrap_or_else(|| with_content_type(path, Bytes::from(sum)).into_response()),
            None => StatusCode::NOT_FOUND.into_response(),
        },
        Err(StorageError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => crate::registry::local_copy_unreadable("maven", of, &e),
    }
}

/// After an upstream was asked, whatever it answered: the answer from here if the version has
/// become NORA's own meanwhile. Read under the lock a deploy holds.
async fn became_own(
    state: &AppState,
    path: &str,
    version: Option<&(VersionDir, String)>,
    gate: &FileGate<'_>,
) -> Option<Response> {
    let (dir, lock_key) = version?;
    let lock = state.publish_lock(lock_key);
    let _guard = lock.lock().await;
    match dir.origin(&state.storage).await {
        Ok(origin) if origin.is_own() || origin == Origin::Unfinished => {
            Some(serve_own(state, path, origin, gate).await)
        }
        Ok(_) => None,
        Err(_) => Some(crate::registry::storage_unavailable(
            "maven",
            &storage_key(path),
        )),
    }
}

/// Cache a file of a version in the background, unless the version has become NORA's own.
fn spawn_version_cache(state: &AppState, version: (VersionDir, String), key: String, data: Bytes) {
    if crate::skip_cache_write(&key) {
        return;
    }
    let task = state.clone();
    state.cache_writes.spawn("maven", async move {
        let (dir, lock_key) = version;
        let lock = task.publish_lock(&lock_key);
        let _guard = lock.lock().await;
        if matches!(dir.admit(&task.storage).await, Ok(Admit::Store))
            && task.storage.put(&key, &data).await.is_ok()
        {
            task.repo_index.invalidate("maven");
        }
    });
}

async fn download(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let key = storage_key(&path);
    // A path with an empty segment names another artifact's file and must not reach
    // curation, storage or an upstream (which may normalise it to that artifact). Nor may one
    // with a byte the upstream URL drops or cuts at (`%09`, `%3F`): see `is_maven_path`.
    if !is_maven_path(&path) || crate::validation::validate_storage_key(&key).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }

    let artifact_name = path
        .split('/')
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("/");

    // Classify path for curation (used in both pre-download and integrity checks)
    let curation_coords = if let MavenPathKind::VersionFile(coords) = classify_path(&path) {
        let maven_name = format!(
            "{}:{}",
            coords.group_path.replace('/', "."),
            coords.artifact_id
        );
        Some((maven_name, coords.version))
    } else {
        None
    };

    // #733 serve-local: an internal-namespace artifact is operator-owned — skip curation and
    // serve any local copy (fresh below, or stale before the proxy loop); the upstream branch is
    // blocked separately (never proxy an internal name).
    let internal = curation_coords
        .as_ref()
        .map(|(n, _)| {
            crate::curation::is_internal_namespace(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                n,
            )
        })
        .unwrap_or(false);

    // Release date for the digest-quarantine first-seen clock (#748/#750), hoisted
    // to function scope so the serve gate below can use it. Maven's repo layout
    // exposes no per-artifact upload date, so for a Maven Central upstream we query
    // the Central search API (gated to a Central proxy to avoid leaking coordinates);
    // other proxies have no date (None → NORA's own clock). Hosted-only uses mtime.
    //
    // #754: the Central query only happens on a cache MISS. On a cache hit the digest
    // is already recorded (quarantine `record` is idempotent → the date is ignored),
    // so a cheap local stat skips the upstream round-trip — a cache hit never pays it.
    //
    // Whether a deploy into the version has not finished is read at the same time: every answer
    // waits for it, and a hit must not pay for it with a round-trip of its own.
    let version = version_of(&path).filter(|_| !state.config.maven.proxies.is_empty());
    let (cached_meta, unfinished) = tokio::join!(state.storage.stat(&key), async {
        match &version {
            Some((dir, _)) => state.maven_settled.is_unfinished(dir, &state.storage).await,
            None => Ok(false),
        }
    });
    let already_cached = cached_meta.is_some();
    let publish_date: Option<i64> =
        if let Some((ref maven_name, ref maven_version)) = curation_coords {
            if state.config.maven.proxies.is_empty() {
                crate::curation::extract_mtime_as_publish_date(&state.storage, &key).await
            } else if !already_cached
                && !internal
                && state.config.server.trust_upstream_dates
                && maven_upstream_is_central(&state)
            {
                // #68/#733: never send an internal-namespace GAV to the hardcoded public
                // search.maven.org — that would leak operator-internal coordinates.
                match maven_name.split_once(':') {
                    Some((group, artifact)) => {
                        fetch_maven_central_date(
                            &state.http_client,
                            group,
                            artifact,
                            maven_version,
                            state.config.maven.proxy_timeout,
                        )
                        .await
                    }
                    None => None,
                }
            } else {
                None
            }
        } else {
            None
        };

    // Curation check — only for versioned artifact files, not metadata
    if let Some((ref maven_name, ref maven_version)) = curation_coords {
        if !internal {
            if let Some(response) = crate::curation::check_download(
                &state.curation().curation_engine,
                state.bypass_token().as_deref(),
                &headers,
                crate::curation::RegistryType::Maven,
                maven_name,
                crate::curation::RequestVersion::Known(maven_version.to_string()),
                publish_date,
            ) {
                return response;
            }
        }
    }

    // Resolved here, not at the serve site, so the range branch below can see it.
    let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
        state.config.curation.maven.quarantine.as_ref().or(state
            .config
            .curation
            .quarantine
            .as_ref()),
        state
            .config
            .curation
            .maven
            .quarantine_ttl
            .as_deref()
            .or(state.config.curation.quarantine_ttl.as_deref()),
    );

    let gate = FileGate {
        coords: curation_coords.as_ref(),
        mode: &q_mode,
        secs: q_secs,
    };

    match unfinished {
        Ok(false) => {}
        Ok(true) => return serve_own(&state, &path, Origin::Unfinished, &gate).await,
        Err(_) => return crate::registry::storage_unavailable("maven", &key),
    }

    // Resumable download (#657): serve the requested bytes from the backend and skip
    // the full read below. Release artifacts only — maven-metadata.xml and SNAPSHOT
    // paths are mutable and need the freshness check. A partial read cannot be hashed,
    // so neither the quarantine gate nor the curation integrity check can run on it:
    // the range serve stands down while quarantine holds artifacts or an integrity rule
    // applies to the artifact.
    let integrity_applies = curation_coords
        .as_ref()
        .is_some_and(|(maven_name, maven_version)| {
            crate::curation::integrity_applies(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                maven_name,
                Some(maven_version),
            )
        });
    if !is_mutable_maven_path(&path)
        && matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off)
        && !integrity_applies
    {
        if let Some(meta) = cached_meta.as_ref() {
            if let Some(response) = crate::registry::range::range_response(
                &state.storage,
                &[&key],
                &headers,
                meta.size,
                maven_content_type(&path),
                &[(
                    header::CACHE_CONTROL,
                    "public, max-age=31536000, immutable".to_string(),
                )],
            )
            .await
            {
                if response.status() == StatusCode::PARTIAL_CONTENT {
                    state.metrics.record_download("maven");
                    state.metrics.record_cache_hit("maven");
                }
                return response;
            }
        }
    }

    // Read the cached artifact eagerly — kept for the freshness check and the stale-on-error fallback.
    let (cached, read_failure) = crate::registry::cached_read(state.storage.get(&key).await);
    // A stored copy whose bytes fail their pin is not a cache miss: it is answered fail-closed, no
    // upstream is asked and the copy is not replaced by upstream bytes (GHSA-x5jx-6r5j-hjj9).
    if let Some(e @ crate::storage::StorageError::IntegrityViolation) = &read_failure {
        return crate::registry::local_copy_unreadable("maven", &key, e);
    }

    // maven-metadata.xml and SNAPSHOT artifacts are MUTABLE (rewritten as versions deploy); a
    // proxied mutable path must be revalidated against upstream unless within a positive
    // metadata_ttl window — otherwise newly deployed versions / SNAPSHOT updates never appear.
    // Release artifacts are immutable and served from cache.
    let fresh = cached.is_some()
        && (!is_mutable_maven_path(&path)
            || crate::cache_ttl::mutable_ref_fresh(
                !state.config.maven.proxies.is_empty(),
                state.config.maven.metadata_ttl,
                cached_meta.as_ref().map(|m| m.modified),
            ));

    // Whose the version is matters once an upstream would be asked: of a version deployed here no
    // byte is an upstream's, and none is asked for one. A fresh copy is the same answer either
    // way, and does not pay for the question, which may list the version's directory.
    let mut own = None;
    if let Some((dir, _)) = version.as_ref().filter(|_| !fresh) {
        match dir.origin(&state.storage).await {
            Ok(origin) => own = Some(origin).filter(|origin| origin.is_own()),
            Err(_) => return crate::registry::storage_unavailable("maven", &key),
        }
    }

    if let Some(ref data) = cached {
        // A hosted artifact is authoritative at any age.
        if fresh || own.is_some() {
            // Curation integrity verification (issue #189)
            if let Some((ref maven_name, ref maven_version)) = curation_coords {
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::Maven,
                    maven_name,
                    Some(maven_version),
                    data,
                ) {
                    return response;
                }
            }

            state.metrics.record_download("maven");
            state.metrics.record_cache_hit("maven");
            state.activity.push(ActivityEntry::new(
                ActionType::CacheHit,
                artifact_name.clone(),
                crate::registry_type::RegistryType::Maven,
                "CACHE",
            ));
            state
                .audit
                .log(AuditEntry::new("cache_hit", "proxy", "", "maven", ""));
            // Quarantine only real version artifacts (.jar/.pom/.sha1, immutable
            // per version). maven-metadata.xml is mutable (curation_coords=None) —
            // never quarantine it or its digest would change forever.
            if curation_coords.is_some() {
                if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                    &state.digest_store,
                    "maven",
                    data,
                    &q_mode,
                    q_secs,
                    "cache",
                    // A file that was not stored when the upstream's date was asked for may have
                    // been deployed since: the date is the upstream file's alone.
                    publish_date.filter(|_| state.config.maven.proxies.is_empty()),
                ) {
                    return resp;
                }
            }
            let mut response = with_content_type(&path, data.clone()).into_response();
            if !is_mutable_maven_path(&path) {
                response
                    .headers_mut()
                    .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            }
            return response;
        }
    }

    if let Some(origin) = own {
        return serve_own(&state, &path, origin, &gate).await;
    }

    // #68 namespace isolation: the maven-metadata.xml (ArtifactMeta) path is not
    // covered by the VersionFile check_download above. An internal group:artifact's
    // metadata must never be fetched upstream (dependency confusion): serve any local
    // copy (deployed/cached metadata; the fresh path already returned above) and block
    // only when nothing is hosted locally — never proxy.
    if let MavenPathKind::ArtifactMeta {
        group_path,
        artifact_id,
        ..
    } = classify_path(&path)
    {
        if let Some(maven_name) =
            metadata_names(&group_path, &artifact_id)
                .into_iter()
                .find(|name| {
                    crate::curation::is_internal_namespace(
                        &state.curation().curation_engine,
                        crate::curation::RegistryType::Maven,
                        name,
                    )
                })
        {
            if let Some(ref data) = cached {
                state.metrics.record_download("maven");
                state.metrics.record_cache_hit("maven");
                return with_content_type(&path, data.clone()).into_response();
            }
            if let Some(e) = &read_failure {
                return crate::registry::local_copy_unreadable("maven", &key, e);
            }
            return crate::curation::check_namespace_isolation(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                &maven_name,
            )
            .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
        }
    }

    // #733: an internal-namespace VersionFile artifact with no fresh copy — serve any stale
    // local copy, else block; never proxy upstream. (The ArtifactMeta path is handled above.)
    if internal {
        if let Some(ref data) = cached {
            state.metrics.record_download("maven");
            state.metrics.record_cache_hit("maven");
            return with_content_type(&path, data.clone()).into_response();
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("maven", &key, e);
        }
        if let Some((ref maven_name, _)) = curation_coords {
            return crate::curation::check_namespace_isolation(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                maven_name,
            )
            .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    let metadata_request = match classify_path(&path) {
        MavenPathKind::ArtifactMeta {
            group_path,
            artifact_id,
            ..
        } => Some((
            group_path,
            artifact_id,
            metadata_document_key(&path).unwrap_or(&path).to_string(),
            checksum_suffix(&path),
        )),
        _ => None,
    };

    let mut miss = UpstreamMiss::default();
    for proxy in &state.config.maven.proxies {
        let upstream_path = metadata_request
            .as_ref()
            .map(|(_, _, document_path, _)| document_path.as_str())
            .unwrap_or(&path);
        let url = format!("{}/{}", proxy.url().trim_end_matches('/'), upstream_path);

        match proxy_fetch_on_429(
            &state.http_client,
            &url,
            Duration::from_secs(state.config.maven.proxy_timeout),
            proxy.auth().map(UpstreamAuth::Basic),
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Maven, proxy.url()),
            if state.config.maven.upstream_429_retryable {
                On429::RateLimited
            } else {
                On429::NotFound
            },
        )
        .await
        {
            Ok(data) => {
                if let Some(response) = became_own(&state, &path, version.as_ref(), &gate).await {
                    return response;
                }
                // The allowlist's pinned integrity holds on the first download too, before anything is cached:
                // the cache-hit branch checks the same rule.
                if let Some((ref maven_name, ref maven_version)) = curation_coords {
                    if let Some(response) = crate::curation::verify_integrity(
                        &state.curation().curation_engine,
                        crate::curation::RegistryType::Maven,
                        maven_name,
                        Some(maven_version),
                        &data,
                    ) {
                        return response;
                    }
                }
                state.metrics.record_download("maven");
                state.metrics.record_cache_miss("maven");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    artifact_name,
                    crate::registry_type::RegistryType::Maven,
                    "PROXY",
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "maven", ""));

                let response_data =
                    if let Some((group_path, artifact_id, document_path, requested_checksum)) =
                        &metadata_request
                    {
                        let metadata = merge_and_cache_proxy_metadata(
                            &state,
                            group_path,
                            artifact_id,
                            document_path,
                            &data,
                        )
                        .await;
                        let Some(metadata) = metadata else {
                            return became_own(&state, &path, version.as_ref(), &gate)
                                .await
                                .unwrap_or_else(|| {
                                    crate::registry::storage_unavailable("maven", &key)
                                });
                        };
                        match requested_checksum {
                            Some(suffix) => match checksum_hex(suffix, &metadata) {
                                Some(checksum) => Bytes::from(checksum),
                                None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                            },
                            None => metadata,
                        }
                    } else {
                        let copy = Bytes::from(data.clone());
                        match version.clone() {
                            Some(version) => {
                                spawn_version_cache(&state, version, key.clone(), copy)
                            }
                            None => state.spawn_cache("maven", key.clone(), copy),
                        }
                        Bytes::from(data.clone())
                    };

                // Quarantine only real version artifacts; never maven-metadata.xml.
                if curation_coords.is_some() {
                    let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                        state.config.curation.maven.quarantine.as_ref().or(state
                            .config
                            .curation
                            .quarantine
                            .as_ref()),
                        state
                            .config
                            .curation
                            .maven
                            .quarantine_ttl
                            .as_deref()
                            .or(state.config.curation.quarantine_ttl.as_deref()),
                    );
                    if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                        &state.digest_store,
                        "maven",
                        &data,
                        &q_mode,
                        q_secs,
                        &url,
                        publish_date,
                    ) {
                        return resp;
                    }
                }
                return with_content_type(&path, response_data).into_response();
            }
            // The guard refused where this upstream sent NORA: final for the request — no
            // next upstream, and no stale copy served or recorded by the quarantine.
            Err(crate::registry::ProxyError::Refused) => {
                return crate::upstream_client::refused_response();
            }
            // An open breaker skips this upstream for the next, as a failure does (#1198).
            Err(e) => {
                tracing::debug!(error = ?e, upstream = %proxy.url(), path = %path, "Maven proxy fetch failed, trying next");
                miss.record(&e);
            }
        }
    }

    if let Some(response) = became_own(&state, &path, version.as_ref(), &gate).await {
        return response;
    }

    // All proxies failed — serve the stale cached artifact if we have one (graceful).
    if let Some(ref data) = cached {
        tracing::warn!(registry = "maven", path = %path, "Maven upstream failed, serving stale cached artifact");
        // Quarantine still applies to a version artifact served from a stale cache:
        // a held SNAPSHOT must not be released just because the upstream went down
        // (mutable SNAPSHOT artifacts reach this path; immutable releases serve from
        // the fresh-cache branch above, which is already gated).
        // The allowlist's pinned integrity holds on a stale copy too: the verified read above did
        // not serve it.
        if let Some((ref maven_name, ref maven_version)) = curation_coords {
            if let Some(response) = crate::curation::verify_integrity(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                maven_name,
                Some(maven_version),
                data,
            ) {
                return response;
            }
        }
        if curation_coords.is_some() {
            let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                state.config.curation.maven.quarantine.as_ref().or(state
                    .config
                    .curation
                    .quarantine
                    .as_ref()),
                state
                    .config
                    .curation
                    .maven
                    .quarantine_ttl
                    .as_deref()
                    .or(state.config.curation.quarantine_ttl.as_deref()),
            );
            if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                &state.digest_store,
                "maven",
                data,
                &q_mode,
                q_secs,
                "cache-stale",
                publish_date,
            ) {
                return resp;
            }
        }
        let mut response = with_content_type(&path, data.clone()).into_response();
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-nora-stale"),
            axum::http::header::HeaderValue::from_static("true"),
        );
        return response;
    }

    miss.response("maven", &path)
}

// ============================================================================
// Upload
// ============================================================================

async fn upload(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
    body: Bytes,
) -> Response {
    if !path.is_ascii()
        || path.contains("..")
        || path.contains('\0')
        || path.starts_with('/')
        || !is_maven_path(&path)
    {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }
    // An empty segment (`com//x`, `x.jar/`) would name another artifact's file: refuse it
    // with the other invalid paths, before the scope check and the write.
    if crate::validation::validate_storage_key(&storage_key(&path)).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }

    // Enforce OIDC namespace_scope on the artifact coordinate (group/artifactId). The document of
    // a SNAPSHOT version is a file of the artifact the version is of.
    // An unrecognized (Opaque) path yields an empty coordinate → fail-closed (#583).
    let maven_namespace = match classify_path(&path) {
        MavenPathKind::VersionFile(c) => format!("{}/{}", c.group_path, c.artifact_id),
        MavenPathKind::ArtifactMeta {
            group_path,
            artifact_id,
            ..
        } => match version_document_owner(&group_path, &artifact_id) {
            Some((group, artifact)) => format!("{group}/{artifact}"),
            None => format!("{group_path}/{artifact_id}"),
        },
        MavenPathKind::Opaque => String::new(),
    };
    if enforce_namespace_scope(&authority, &maven_namespace).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }

    let key = storage_key(&path);

    let artifact_name = path
        .split('/')
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("/");

    match classify_path(&path) {
        MavenPathKind::VersionFile(coords) if is_checksum_file(&coords.filename) => {
            // A checksum is a file of its version: it is stored under the artifact's lock, as
            // the file it names is, so it never lands between the deletions of a version
            // retention is removing (#1298).
            let lock = state.publish_lock(&artifact_metadata_lock_key(
                &coords.group_path,
                &coords.artifact_id,
            ));
            let _guard = lock.lock().await;

            let version = VersionDir::new(&coords.group_path, &coords.artifact_id, &coords.version);
            if let Err(e) = state.maven_settled.claim(&version, &state.storage).await {
                tracing::error!(error = %e, key = %key, "maven: version not marked as deployed here; nothing stored");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }

            // Client uploading a checksum — verify against our computed value
            if state.config.maven.checksum_verify {
                if let Ok(computed) = state.storage.get(&key).await {
                    let computed_str = String::from_utf8_lossy(&computed).trim().to_string();
                    let client_str = String::from_utf8_lossy(&body).trim().to_string();
                    if computed_str != client_str {
                        tracing::warn!(
                            path = %path,
                            expected = %computed_str,
                            received = %client_str,
                            "SECURITY: Maven checksum mismatch on upload"
                        );
                        return (StatusCode::BAD_REQUEST, "Checksum mismatch").into_response();
                    }
                }
            }
            match state.storage.put(&key, &body).await {
                Ok(()) => {
                    state.repo_index.invalidate("maven");
                    StatusCode::CREATED.into_response()
                }
                Err(e) => {
                    tracing::error!(error = %e, key = %key, "Failed to store Maven checksum");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }

        MavenPathKind::VersionFile(coords) => {
            // Primary artifact upload (jar, pom, war, etc.)
            let snap = is_snapshot(&coords.version);

            // Lock on metadata key to serialize all uploads for the same artifact.
            // This prevents TOCTOU races on both immutability checks and
            // maven-metadata.xml generation (read-list-generate-write cycle).
            let metadata_lock_key =
                artifact_metadata_lock_key(&coords.group_path, &coords.artifact_id);
            let lock = state.publish_lock(&metadata_lock_key);
            let _guard = lock.lock().await;

            let version = VersionDir::new(&coords.group_path, &coords.artifact_id, &coords.version);
            // The cached copies of an upstream's version go first, also those a deploy that stopped
            // halfway has left: one of them is no deployed release.
            if matches!(
                version.origin(&state.storage).await,
                Ok(Origin::Cached | Origin::Unfinished)
            ) {
                if let Err(e) = state.maven_settled.claim(&version, &state.storage).await {
                    tracing::error!(error = %e, key = %key, "maven: version not marked as deployed here; nothing stored");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }

            if !snap
                && state.config.maven.immutable_releases
                && state.storage.stat(&key).await.is_some()
            {
                return (
                    StatusCode::CONFLICT,
                    format!(
                        "Version {}:{} is immutable (already deployed)",
                        coords.artifact_id, coords.version
                    ),
                )
                    .into_response();
            }

            if let Err(e) = state.maven_settled.claim(&version, &state.storage).await {
                tracing::error!(error = %e, key = %key, "maven: version not marked as deployed here; nothing stored");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }

            if let Err(e) = state.storage.put(&key, &body).await {
                tracing::error!(error = %e, key = %key, "Failed to store Maven artifact");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }

            compute_and_store_checksums(&state.storage, &key, &body).await;

            update_artifact_metadata(&state, &coords.group_path, &coords.artifact_id).await;

            state.metrics.record_upload("maven");
            state.audit.log(AuditEntry::new(
                "push",
                crate::auth::audit_actor(&user),
                &artifact_name,
                "maven",
                "",
            ));
            state.activity.push(ActivityEntry::new(
                ActionType::Push,
                artifact_name,
                crate::registry_type::RegistryType::Maven,
                "LOCAL",
            ));
            state.repo_index.invalidate("maven");

            StatusCode::CREATED.into_response()
        }

        MavenPathKind::ArtifactMeta {
            filename,
            group_path,
            artifact_id,
        } => {
            // A version-level document (`g/a/1.0-SNAPSHOT/maven-metadata.xml`) is deployed under
            // the lock of its artifact's document: retention reconciles it under that same lock
            // (#1281), so a deploy and the removal of a retired version's document never interleave.
            let owner_lock =
                version_document_owner(&group_path, &artifact_id).map(|(group, artifact)| {
                    state.publish_lock(&artifact_metadata_lock_key(group, artifact))
                });
            let _owner_guard = match &owner_lock {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            let server_managed = if filename == "maven-metadata.xml" {
                classify_metadata_level(&body) == Some(MavenMetadataLevel::Artifact)
            } else if let Some(metadata_key) = metadata_document_key(&key) {
                match state.storage.get(metadata_key).await {
                    Ok(metadata) => {
                        classify_metadata_level(&metadata) == Some(MavenMetadataLevel::Artifact)
                    }
                    Err(StorageError::NotFound) => false,
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            key = %metadata_key,
                            "Failed to read Maven metadata for checksum classification"
                        );
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                }
            } else {
                false
            };

            if server_managed {
                state.metrics.record_upload("maven");
                return StatusCode::CREATED.into_response();
            }

            if let Some((version, _)) = version_of(&path) {
                if let Err(e) = state.maven_settled.claim(&version, &state.storage).await {
                    tracing::error!(error = %e, key = %key, "maven: version not marked as deployed here; nothing stored");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                // The checksums stored beside the document are of the one it replaces. The client
                // sends its own next; until then they are computed from the stored document.
                if filename == "maven-metadata.xml" {
                    for suffix in ["md5", "sha1", "sha256", "sha512"] {
                        match state.storage.delete(&format!("{key}.{suffix}")).await {
                            Ok(()) | Err(StorageError::NotFound) => {}
                            Err(e) => {
                                tracing::error!(error = %e, key = %key, "maven: old checksum not removed; document not stored");
                                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                            }
                        }
                    }
                }
            }

            match state.storage.put(&key, &body).await {
                Ok(()) => {
                    state.metrics.record_upload("maven");
                    state.repo_index.invalidate("maven");
                    StatusCode::CREATED.into_response()
                }
                Err(e) => {
                    tracing::error!(error = %e, key = %key, "Failed to store Maven metadata");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }

        MavenPathKind::Opaque => match state.storage.put(&key, &body).await {
            Ok(()) => {
                state.metrics.record_upload("maven");
                state.audit.log(AuditEntry::new(
                    "push",
                    crate::auth::audit_actor(&user),
                    &artifact_name,
                    "maven",
                    "",
                ));
                state.activity.push(ActivityEntry::new(
                    ActionType::Push,
                    artifact_name,
                    crate::registry_type::RegistryType::Maven,
                    "LOCAL",
                ));
                state.repo_index.invalidate("maven");
                StatusCode::CREATED.into_response()
            }
            Err(e) => {
                tracing::error!(error = %e, key = %key, "Failed to store Maven artifact");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        },
    }
}

// ============================================================================
// Checksum helpers
// ============================================================================

fn checksum_hex(suffix: &str, data: &[u8]) -> Option<String> {
    match suffix {
        "md5" => Some(hex::encode(md5::Md5::digest(data))),
        "sha1" => Some(hex::encode(sha1::Sha1::digest(data))),
        "sha256" => Some(hex::encode(sha2::Sha256::digest(data))),
        "sha512" => Some(hex::encode(sha2::Sha512::digest(data))),
        _ => None,
    }
}

async fn compute_and_store_checksums(storage: &crate::storage::Storage, key: &str, data: &[u8]) {
    for suffix in ["md5", "sha1", "sha256", "sha512"] {
        let ck = format!("{}.{}", key, suffix);
        let Some(hash) = checksum_hex(suffix, data) else {
            continue;
        };
        if let Err(e) = storage.put(&ck, hash.as_bytes()).await {
            tracing::warn!(key = %ck, error = %e, "maven: failed to store checksum");
        }
    }
}

// ============================================================================
// Metadata generation
// ============================================================================

#[derive(Default)]
struct ArtifactMetadata {
    latest: Option<String>,
    release: Option<String>,
    last_updated: Option<String>,
    versions: Vec<String>,
}

fn parse_artifact_metadata(data: &[u8]) -> Option<ArtifactMetadata> {
    if classify_metadata_level(data) != Some(MavenMetadataLevel::Artifact) {
        return None;
    }

    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut metadata = ArtifactMetadata::default();
    let mut in_versions = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"versions" => {
                in_versions = true;
            }
            Ok(Event::Start(element))
                if element.local_name().as_ref() == b"version" && in_versions =>
            {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let version = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !version.is_empty() {
                    metadata.versions.push(version);
                }
            }
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"latest" => {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let latest = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !latest.is_empty() {
                    metadata.latest = Some(latest);
                }
            }
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"release" => {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let release = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !release.is_empty() {
                    metadata.release = Some(release);
                }
            }
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"lastUpdated" => {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let last_updated = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !last_updated.is_empty() {
                    metadata.last_updated = Some(last_updated);
                }
            }
            Ok(Event::End(element)) if element.local_name().as_ref() == b"versions" => {
                in_versions = false;
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    Some(metadata)
}

async fn stored_artifact_versions(
    state: &AppState,
    group_path: &str,
    artifact_id: &str,
) -> Result<BTreeSet<String>, StorageError> {
    stored_versions(&state.storage, group_path, artifact_id).await
}

/// The versions of an artifact that hold at least one file of their own (see
/// [`MavenVersionFile`]): a key of another artifact nested under a version directory, or a
/// `maven-metadata*` document left there, does not make that version stored (#1291).
async fn stored_versions(
    storage: &crate::storage::Storage,
    group_path: &str,
    artifact_id: &str,
) -> Result<BTreeSet<String>, StorageError> {
    let prefix = format!("maven/{}/{}/", group_path, artifact_id);
    let keys = storage.list(&prefix).await?;
    Ok(keys
        .iter()
        .filter_map(|key| MavenVersionFile::parse(key))
        .filter(|file| file.of_artifact(group_path, artifact_id))
        .map(|file| file.version.to_string())
        .collect())
}

fn merge_artifact_metadata(
    group_id: &str,
    artifact_id: &str,
    base: Option<&[u8]>,
    stored_versions: &BTreeSet<String>,
    last_updated: Option<&str>,
) -> Option<String> {
    let mut metadata = match base {
        Some(data) => parse_artifact_metadata(data)?,
        None => ArtifactMetadata::default(),
    };
    let mut known = BTreeSet::new();
    metadata
        .versions
        .retain(|version| known.insert(version.clone()));
    let mut additional: Vec<String> = stored_versions
        .iter()
        .filter(|version| !known.contains(*version))
        .cloned()
        .collect();
    sort_maven_versions(&mut additional);

    for version in additional {
        if metadata
            .latest
            .as_ref()
            .is_none_or(|latest| compare_maven_versions(latest, &version).is_lt())
        {
            metadata.latest = Some(version.clone());
        }
        if !is_snapshot(&version)
            && metadata
                .release
                .as_ref()
                .is_none_or(|release| compare_maven_versions(release, &version).is_lt())
        {
            metadata.release = Some(version.clone());
        }
        metadata.versions.push(version);
    }

    if metadata.versions.is_empty() {
        return None;
    }
    if metadata.latest.is_none() || metadata.release.is_none() {
        let mut sorted = metadata.versions.clone();
        sort_maven_versions(&mut sorted);
        metadata
            .latest
            .get_or_insert_with(|| sorted.last().cloned().unwrap_or_default());
        if metadata.release.is_none() {
            metadata.release = sorted
                .into_iter()
                .rev()
                .find(|version| !is_snapshot(version));
        }
    }

    Some(generate_metadata_xml_with_versioning(
        group_id,
        artifact_id,
        &metadata.versions,
        metadata.latest.as_deref().unwrap_or(""),
        metadata.release.as_deref().unwrap_or(""),
        last_updated.or(metadata.last_updated.as_deref()),
    ))
}

async fn merge_and_cache_proxy_metadata(
    state: &AppState,
    group_path: &str,
    artifact_id: &str,
    document_path: &str,
    upstream: &[u8],
) -> Option<Bytes> {
    let key = storage_key(document_path);

    // Serialize the read -> merge -> write -> checksums cycle with the upload-side
    // regeneration (`update_artifact_metadata`) and any concurrent proxy merge: all of them
    // write the same `maven-metadata.xml` key and its four checksum sidecars. Without a shared
    // lock those five independent `put`s interleave, leaving a stored `.sha1`/`.md5`/… that
    // corresponds to different bytes than the stored `.xml` (checksum-mismatch window). The
    // upload path locks the artifact's `maven-metadata.xml` key; locking the document key here
    // — identical for artifact-level metadata — keeps `publish_lock serializes all writes to the
    // same artifact path` intact on the proxy path too (#886). Held across the writes below.
    //
    // A SNAPSHOT version's document (`g/a/1.0-SNAPSHOT/maven-metadata.xml`) is also written
    // under the lock of its artifact's document, the lock its deploy takes and retention's
    // removal of a retired version's document holds (#1281): the document and its checksums
    // are written whole or removed whole, never a checksum left without its document (#1291).
    // The path may be the artifact-level document of `g.a:1.0-SNAPSHOT` too, so the document's
    // own lock is held as well. The artifact's lock is taken first: every holder of two of these
    // locks takes the shorter path first, so no two wait on each other.
    let owner_lock = version_document_owner(group_path, artifact_id)
        .map(|(group, artifact)| state.publish_lock(&artifact_metadata_lock_key(group, artifact)));
    let _owner_guard = match &owner_lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;

    // A document of a version that is NORA's own by now is not touched (`None`), nor when it is
    // not known whose the version is.
    let mut store = true;
    if let Some((group, artifact)) = version_document_owner(group_path, artifact_id) {
        let dir = VersionDir::new(group, artifact, artifact_id);
        match dir.admit(&state.storage).await {
            Ok(Admit::Store) => {}
            Ok(Admit::ServeOnly) => store = false,
            Ok(Admit::Own(_)) | Err(_) => return None,
        }
    }

    let cached = state.storage.get(&key).await.ok();
    let last_updated = [Some(upstream), cached.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(parse_artifact_metadata)
        .filter_map(|metadata| metadata.last_updated)
        .max();
    let data = match stored_artifact_versions(state, group_path, artifact_id).await {
        Ok(stored_versions) => merge_artifact_metadata(
            &group_path.replace('/', "."),
            artifact_id,
            Some(upstream),
            &stored_versions,
            last_updated.as_deref(),
        )
        .map_or_else(|| Bytes::copy_from_slice(upstream), Bytes::from),
        // The versions stored here could not be listed: the client gets the upstream's
        // document, as before, and the document cached here — which may name versions stored
        // here — is not overwritten with one that does not.
        Err(e) => {
            tracing::warn!(key = %key, error = %e.operator_detail(), "maven: stored versions not listed; upstream metadata served, not cached");
            return Some(Bytes::copy_from_slice(upstream));
        }
    };

    // Skip the write when the merged document is byte-identical to the cached
    // version — avoids 5 no-op storage writes (1 doc + 4 checksums) on every
    // revalidation under low/zero metadata_ttl (#888).
    if store && cached.as_deref() != Some(data.as_ref()) {
        if let Err(error) = state.storage.put(&key, &data).await {
            tracing::warn!(key = %key, error = %error, "maven: failed to cache metadata");
        } else {
            compute_and_store_checksums(&state.storage, &key, &data).await;
            state.repo_index.invalidate("maven");
        }
    }

    Some(data)
}

/// The key of an artifact's `maven-metadata.xml`: the lock every write of the artifact takes
/// (its file deploys, its document's deploy, retention's reconciliation of it).
pub(crate) fn artifact_metadata_lock_key(group_path: &str, artifact_id: &str) -> String {
    format!("maven/{group_path}/{artifact_id}/maven-metadata.xml")
}

/// The artifact a version-level `maven-metadata.xml` belongs to: a path `g/a/1.0-SNAPSHOT/`
/// reads as artifact `g/a` (the `ArtifactMeta` of a version has `artifact_id` = its version).
/// Only a SNAPSHOT has a version-level document, so any other path has no owner.
fn version_document_owner<'a>(
    group_path: &'a str,
    artifact_id: &str,
) -> Option<(&'a str, &'a str)> {
    if is_snapshot(artifact_id) {
        group_path.rsplit_once('/')
    } else {
        None
    }
}

/// The `<version>` a document declares as its own, read from the top level only: an artifact's
/// document lists versions under `<versioning>`, and has no `<version>` of its own.
fn top_level_version(data: &[u8]) -> Option<String> {
    if classify_metadata_level(data) != Some(MavenMetadataLevel::Version) {
        return None;
    }
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut depth = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                if depth == 1 && element.local_name().as_ref() == b"version" {
                    let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                    return quick_xml::escape::unescape(&text)
                        .ok()
                        .map(|v| v.into_owned());
                }
                depth += 1;
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Remove a retired SNAPSHOT's version-level `maven-metadata.xml` and its checksums (#1281).
///
/// The document is part of the version only when retention has taken the version's files and
/// nothing deployed since keeps a file in the version directory, and when its own `<version>` is
/// that version: a directory of an artifact-level document of another artifact (`g:a` and
/// `g.a:1.0-SNAPSHOT` share one) keeps it. A file in a nested directory belongs to another
/// coordinate and does not count. Nothing is removed for a non-SNAPSHOT version.
///
/// The caller holds the artifact's `publish_lock` (see [`artifact_metadata_lock_key`]), the lock
/// a deploy of this document takes, so the directory check and the removal see no deploy between.
pub(crate) async fn reconcile_version_metadata_after_retention(
    storage: &crate::storage::Storage,
    group_path: &str,
    artifact_id: &str,
    version: &str,
) -> Result<(), MetadataReconcileError> {
    if !is_snapshot(version) {
        return Ok(());
    }
    let dir = format!("maven/{group_path}/{artifact_id}/{version}/");
    let keys = storage.list(&dir).await?;
    let direct: Vec<&String> = keys
        .iter()
        .filter(|key| {
            key.strip_prefix(&dir)
                .is_some_and(|rest| !rest.contains('/'))
        })
        .collect();
    let own_file = |key: &&String| {
        MavenVersionFile::parse(key).is_some_and(|file| {
            file.of_artifact(group_path, artifact_id) && file.version == version
        })
    };
    if direct.iter().any(own_file) {
        return Ok(());
    }
    let document_key = format!("{dir}maven-metadata.xml");
    let current = match storage.get(&document_key).await {
        Ok(data) => data,
        Err(StorageError::NotFound) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if top_level_version(&current).as_deref() != Some(version) {
        return Ok(());
    }
    for key in direct {
        match storage.delete(key).await {
            Ok(()) | Err(StorageError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Why retention could not bring an artifact's `maven-metadata.xml` back in line with storage.
#[derive(Debug, thiserror::Error)]
pub(crate) enum MetadataReconcileError {
    #[error("storage: {0}")]
    Storage(#[from] StorageError),
    #[error("the stored document is not artifact-level maven-metadata.xml")]
    NotArtifactMetadata,
}

/// Remove from an artifact's stored `maven-metadata.xml` the `retired` versions retention
/// deleted (#1281). Every other version stays, including those a hosted+proxy read merged in
/// from an upstream (#885): rebuilding the document from storage alone would drop them.
///
/// A retired version that holds a key again (deployed between the deletion and this call)
/// stays listed. A `<latest>` or `<release>` that named a removed version is re-pointed at the
/// highest version left (`<release>`: the highest that is not a SNAPSHOT). A document left
/// with no version is deleted together with its checksums. Nothing is written when no listed
/// version was removed.
///
/// The caller holds the `publish_lock` of the document key, the lock uploads and proxy merges
/// of this artifact take.
pub(crate) async fn reconcile_metadata_after_retention(
    storage: &crate::storage::Storage,
    group_path: &str,
    artifact_id: &str,
    retired: &BTreeSet<String>,
) -> Result<(), MetadataReconcileError> {
    let key = format!("maven/{group_path}/{artifact_id}/maven-metadata.xml");
    let current = match storage.get(&key).await {
        Ok(data) => data,
        Err(StorageError::NotFound) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut metadata =
        parse_artifact_metadata(&current).ok_or(MetadataReconcileError::NotArtifactMetadata)?;
    let stored = stored_versions(storage, group_path, artifact_id).await?;
    let removed = |version: &String| retired.contains(version) && !stored.contains(version);
    if !metadata.versions.iter().any(removed) {
        return Ok(());
    }
    metadata.versions.retain(|version| !removed(version));

    if metadata.versions.is_empty() {
        for suffix in ["", ".md5", ".sha1", ".sha256", ".sha512"] {
            match storage.delete(&format!("{key}{suffix}")).await {
                Ok(()) | Err(StorageError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        return Ok(());
    }

    let mut sorted = metadata.versions.clone();
    sort_maven_versions(&mut sorted);
    if metadata.latest.as_ref().is_none_or(removed) {
        metadata.latest = sorted.last().cloned();
    }
    if metadata.release.as_ref().is_none_or(removed) {
        metadata.release = sorted.iter().rev().find(|v| !is_snapshot(v)).cloned();
    }
    let last_updated = crate::datetime::UtcTime::now().maven_last_updated();
    let xml = generate_metadata_xml_with_versioning(
        &group_path.replace('/', "."),
        artifact_id,
        &metadata.versions,
        metadata.latest.as_deref().unwrap_or(""),
        metadata.release.as_deref().unwrap_or(""),
        Some(&last_updated),
    );
    storage.put(&key, xml.as_bytes()).await?;
    compute_and_store_checksums(storage, &key, xml.as_bytes()).await;
    Ok(())
}

async fn update_artifact_metadata(state: &AppState, group_path: &str, artifact_id: &str) {
    let versions = match stored_artifact_versions(state, group_path, artifact_id).await {
        Ok(versions) => versions,
        Err(e) => {
            tracing::warn!(error = ?e, group_path, artifact_id, "maven: failed to list storage for metadata generation");
            return;
        }
    };

    if versions.is_empty() {
        return;
    }

    let prefix = format!("maven/{}/{}/", group_path, artifact_id);
    let metadata_key = format!("{}maven-metadata.xml", prefix);
    let current = state.storage.get(&metadata_key).await.ok();
    let group_id_dotted = group_path.replace('/', ".");
    let last_updated = crate::datetime::UtcTime::now().maven_last_updated();
    let xml = merge_artifact_metadata(
        &group_id_dotted,
        artifact_id,
        current.as_deref(),
        &versions,
        Some(&last_updated),
    )
    .unwrap_or_else(|| {
        let mut sorted: Vec<String> = versions.into_iter().collect();
        sort_maven_versions(&mut sorted);
        generate_metadata_xml(&group_id_dotted, artifact_id, &sorted)
    });

    if state
        .storage
        .put(&metadata_key, xml.as_bytes())
        .await
        .is_err()
    {
        tracing::error!(key = %metadata_key, "Failed to write maven-metadata.xml");
        return;
    }

    compute_and_store_checksums(&state.storage, &metadata_key, xml.as_bytes()).await;
}

fn sort_maven_versions(versions: &mut [String]) {
    versions.sort_by(|a, b| compare_maven_versions(a, b));
}

/// Compare Maven versions: split on `.`/`-`, compare numeric segments numerically.
/// SNAPSHOT sorts before release for the same base version.
fn compare_maven_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let a_base = a.strip_suffix("-SNAPSHOT").unwrap_or(a);
    let b_base = b.strip_suffix("-SNAPSHOT").unwrap_or(b);

    let a_parts: Vec<&str> = a_base.split(['.', '-']).collect();
    let b_parts: Vec<&str> = b_base.split(['.', '-']).collect();

    for (ap, bp) in a_parts.iter().zip(b_parts.iter()) {
        let ord = match (ap.parse::<u64>(), bp.parse::<u64>()) {
            (Ok(an), Ok(bn)) => an.cmp(&bn),
            _ => ap.cmp(bp),
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }

    // If all compared parts equal, shorter version is less (1.0 < 1.0.1)
    let base_ord = a_parts.len().cmp(&b_parts.len());
    if base_ord != std::cmp::Ordering::Equal {
        return base_ord;
    }

    // Same base: SNAPSHOT before release (1.0-SNAPSHOT < 1.0)
    let a_snap = a.ends_with("-SNAPSHOT");
    let b_snap = b.ends_with("-SNAPSHOT");
    b_snap.cmp(&a_snap)
}

/// Escape XML special characters in interpolated values.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn generate_metadata_xml(group_id: &str, artifact_id: &str, versions: &[String]) -> String {
    let latest = versions.last().map(|s| s.as_str()).unwrap_or("");
    let release = versions
        .iter()
        .rev()
        .find(|v| !v.ends_with("-SNAPSHOT"))
        .map(|s| s.as_str())
        .unwrap_or("");

    generate_metadata_xml_with_versioning(group_id, artifact_id, versions, latest, release, None)
}

fn generate_metadata_xml_with_versioning(
    group_id: &str,
    artifact_id: &str,
    versions: &[String],
    latest: &str,
    release: &str,
    last_updated: Option<&str>,
) -> String {
    let generated_last_updated;
    let last_updated = match last_updated {
        Some(last_updated) => last_updated,
        None => {
            generated_last_updated = crate::datetime::UtcTime::now().maven_last_updated();
            &generated_last_updated
        }
    };

    let version_elements: String = versions
        .iter()
        .map(|v| format!("      <version>{}</version>", xml_escape(v)))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>{}</groupId>
  <artifactId>{}</artifactId>
  <versioning>
    <latest>{}</latest>
    <release>{}</release>
    <versions>
{}
    </versions>
    <lastUpdated>{}</lastUpdated>
  </versioning>
</metadata>
"#,
        xml_escape(group_id),
        xml_escape(artifact_id),
        xml_escape(latest),
        xml_escape(release),
        version_elements,
        last_updated
    )
}

// ============================================================================
// Content type
// ============================================================================

fn maven_content_type(path: &str) -> &'static str {
    if ends_with_ci(path, ".pom") {
        "application/xml"
    } else if ends_with_ci(path, ".jar") {
        "application/java-archive"
    } else if ends_with_ci(path, ".xml") {
        "application/xml"
    } else if ends_with_ci(path, ".sha1")
        || ends_with_ci(path, ".md5")
        || ends_with_ci(path, ".sha256")
        || ends_with_ci(path, ".sha512")
    {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn with_content_type(
    path: &str,
    data: Bytes,
) -> (StatusCode, [(header::HeaderName, &'static str); 2], Bytes) {
    let content_type = maven_content_type(path);

    // maven-metadata.xml is mutable; release artifacts are immutable
    let cache_control = if ends_with_ci(path, "maven-metadata.xml")
        || ends_with_ci(path, "maven-metadata.xml.sha1")
        || ends_with_ci(path, "maven-metadata.xml.md5")
    {
        "public, max-age=60, must-revalidate"
    } else {
        "public, max-age=31536000, immutable"
    };

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, cache_control),
        ],
        data,
    )
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_is_maven_central() {
        // canonical Central hosts → true (date source available)
        assert!(url_is_maven_central("https://repo1.maven.org/maven2"));
        assert!(url_is_maven_central("https://repo.maven.apache.org/maven2"));
        assert!(url_is_maven_central("https://search.maven.org"));
        assert!(url_is_maven_central("https://central.sonatype.com"));
        // private mirrors → false: their coordinates must NEVER reach search.maven.org (#68/#733)
        assert!(!url_is_maven_central(
            "https://nexus.internal.corp/repository/maven"
        ));
        assert!(!url_is_maven_central("https://artifactory.acme.io/maven"));
        assert!(!url_is_maven_central("https://maven.pkg.github.com/acme"));
        assert!(!url_is_maven_central(""));
    }

    #[test]
    fn test_content_type_pom() {
        let (status, headers, _) =
            with_content_type("com/example/1.0/example-1.0.pom", Bytes::from("data"));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[0].1, "application/xml");
    }

    #[test]
    fn test_content_type_jar() {
        let (_, headers, _) =
            with_content_type("com/example/1.0/example-1.0.jar", Bytes::from("data"));
        assert_eq!(headers[0].1, "application/java-archive");
    }

    #[test]
    fn test_content_type_xml() {
        let (_, headers, _) =
            with_content_type("com/example/maven-metadata.xml", Bytes::from("data"));
        assert_eq!(headers[0].1, "application/xml");
    }

    #[test]
    fn test_content_type_sha1() {
        let (_, headers, _) =
            with_content_type("com/example/1.0/example-1.0.jar.sha1", Bytes::from("data"));
        assert_eq!(headers[0].1, "text/plain");
    }

    #[test]
    fn test_content_type_md5() {
        let (_, headers, _) =
            with_content_type("com/example/1.0/example-1.0.jar.md5", Bytes::from("data"));
        assert_eq!(headers[0].1, "text/plain");
    }

    #[test]
    fn test_content_type_sha256() {
        let (_, headers, _) = with_content_type(
            "com/example/1.0/example-1.0.jar.sha256",
            Bytes::from("data"),
        );
        assert_eq!(headers[0].1, "text/plain");
    }

    #[test]
    fn test_content_type_unknown() {
        let (_, headers, _) = with_content_type("some/random/file.bin", Bytes::from("data"));
        assert_eq!(headers[0].1, "application/octet-stream");
    }

    #[test]
    fn test_content_type_preserves_body() {
        let body = Bytes::from("test-jar-content");
        let (_, _, data) = with_content_type("test.jar", body.clone());
        assert_eq!(data, body);
    }

    #[test]
    fn test_is_mutable_maven_path() {
        // maven-metadata.xml and its checksums are mutable (rewritten as versions deploy).
        assert!(is_mutable_maven_path(
            "com/example/mylib/maven-metadata.xml"
        ));
        assert!(is_mutable_maven_path(
            "com/example/mylib/maven-metadata.xml.sha1"
        ));
        // SNAPSHOT version files are republished in place → mutable.
        assert!(is_mutable_maven_path(
            "com/example/mylib/1.0.0-SNAPSHOT/mylib-1.0.0-SNAPSHOT.jar"
        ));
        // Released artifacts are immutable.
        assert!(!is_mutable_maven_path(
            "com/example/mylib/1.0.0/mylib-1.0.0.jar"
        ));
        assert!(!is_mutable_maven_path(
            "com/example/mylib/1.0.0/mylib-1.0.0.pom"
        ));
    }

    // ── Path classification ─────────────────────────────────────────────

    #[test]
    fn test_classify_version_file() {
        match classify_path("com/example/mylib/1.0.0/mylib-1.0.0.jar") {
            MavenPathKind::VersionFile(c) => {
                assert_eq!(c.group_path, "com/example");
                assert_eq!(c.artifact_id, "mylib");
                assert_eq!(c.version, "1.0.0");
                assert_eq!(c.filename, "mylib-1.0.0.jar");
            }
            _ => panic!("expected VersionFile"),
        }
    }

    #[test]
    fn test_classify_version_checksum() {
        match classify_path("com/example/mylib/1.0.0/mylib-1.0.0.jar.sha1") {
            MavenPathKind::VersionFile(c) => {
                assert!(is_checksum_file(&c.filename));
                assert_eq!(c.version, "1.0.0");
            }
            _ => panic!("expected VersionFile"),
        }
    }

    #[test]
    fn test_classify_artifact_metadata() {
        match classify_path("com/example/mylib/maven-metadata.xml") {
            MavenPathKind::ArtifactMeta {
                group_path,
                artifact_id,
                filename,
            } => {
                assert_eq!(group_path, "com/example");
                assert_eq!(artifact_id, "mylib");
                assert_eq!(filename, "maven-metadata.xml");
            }
            _ => panic!("expected ArtifactMeta"),
        }
    }

    #[test]
    fn test_classify_metadata_checksum() {
        match classify_path("com/example/mylib/maven-metadata.xml.sha256") {
            MavenPathKind::ArtifactMeta {
                artifact_id,
                filename,
                ..
            } => {
                assert_eq!(artifact_id, "mylib");
                assert_eq!(filename, "maven-metadata.xml.sha256");
            }
            _ => panic!("expected ArtifactMeta"),
        }
    }

    #[test]
    fn test_classify_deep_group() {
        match classify_path("org/apache/maven/plugins/maven-compiler-plugin/3.11.0/maven-compiler-plugin-3.11.0.jar") {
            MavenPathKind::VersionFile(c) => {
                assert_eq!(c.group_path, "org/apache/maven/plugins");
                assert_eq!(c.artifact_id, "maven-compiler-plugin");
                assert_eq!(c.version, "3.11.0");
            }
            _ => panic!("expected VersionFile"),
        }
    }

    #[test]
    fn test_classify_snapshot() {
        match classify_path("com/example/mylib/1.0-SNAPSHOT/mylib-1.0-SNAPSHOT.jar") {
            MavenPathKind::VersionFile(c) => {
                assert!(is_snapshot(&c.version));
            }
            _ => panic!("expected VersionFile"),
        }
    }

    #[test]
    fn test_classify_opaque_short_path() {
        assert!(matches!(classify_path("a"), MavenPathKind::Opaque));
    }

    // ── Checksum detection ──────────────────────────────────────────────

    #[test]
    fn test_is_checksum_file() {
        assert!(is_checksum_file("foo.md5"));
        assert!(is_checksum_file("foo.sha1"));
        assert!(is_checksum_file("foo.sha256"));
        assert!(is_checksum_file("foo.sha512"));
        assert!(!is_checksum_file("foo.jar"));
        assert!(!is_checksum_file("foo.pom"));
    }

    // ── Version sorting ─────────────────────────────────────────────────

    #[test]
    fn test_sort_versions_lexicographic() {
        let mut v = vec!["1.0.0".into(), "0.9.0".into(), "1.1.0".into()];
        sort_maven_versions(&mut v);
        assert_eq!(v, vec!["0.9.0", "1.0.0", "1.1.0"]);
    }

    #[test]
    fn test_sort_snapshot_before_release() {
        let mut v = vec!["1.0.0-SNAPSHOT".into(), "1.0.0".into(), "0.9.0".into()];
        sort_maven_versions(&mut v);
        assert_eq!(v, vec!["0.9.0", "1.0.0-SNAPSHOT", "1.0.0"]);
    }

    #[test]
    fn test_sort_numeric_segments() {
        let mut v = vec!["10.0.0".into(), "9.0.0".into(), "2.1.0".into()];
        sort_maven_versions(&mut v);
        assert_eq!(v, vec!["2.1.0", "9.0.0", "10.0.0"]);
    }

    // ── Metadata XML generation ─────────────────────────────────────────

    #[test]
    fn test_generate_metadata_xml() {
        let xml = generate_metadata_xml("com.example", "mylib", &["0.9.0".into(), "1.0.0".into()]);
        assert!(xml.contains("<groupId>com.example</groupId>"));
        assert!(xml.contains("<artifactId>mylib</artifactId>"));
        assert!(xml.contains("<latest>1.0.0</latest>"));
        assert!(xml.contains("<release>1.0.0</release>"));
        assert!(xml.contains("<version>0.9.0</version>"));
        assert!(xml.contains("<version>1.0.0</version>"));
        // `yyyyMMddHHmmss`, as NORA always wrote it (#1282).
        let last_updated = xml
            .split("<lastUpdated>")
            .nth(1)
            .and_then(|rest| rest.split("</lastUpdated>").next())
            .unwrap();
        assert_eq!(last_updated.len(), 14, "{last_updated}");
        assert!(
            last_updated.bytes().all(|b| b.is_ascii_digit()),
            "{last_updated}"
        );
    }

    #[test]
    fn test_generate_metadata_snapshot_only() {
        let xml = generate_metadata_xml("com.example", "mylib", &["1.0.0-SNAPSHOT".into()]);
        assert!(xml.contains("<latest>1.0.0-SNAPSHOT</latest>"));
        assert!(xml.contains("<release></release>"));
    }

    #[test]
    fn test_merge_artifact_metadata_keeps_public_and_hosted_versions() {
        let upstream = br#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>library</artifactId>
  <versioning>
    <latest>2.0.0</latest>
    <release>2.0.0</release>
    <versions>
      <version>1.0.0</version>
      <version>2.0.0</version>
    </versions>
    <lastUpdated>20260728010000</lastUpdated>
  </versioning>
</metadata>
"#;
        let stored = BTreeSet::from(["0.5.0-internal".to_string(), "9.0.0-internal".to_string()]);

        let merged =
            merge_artifact_metadata("com.example", "library", Some(upstream), &stored, None)
                .unwrap();

        assert!(merged.contains("<version>1.0.0</version>"));
        assert!(merged.contains("<version>2.0.0</version>"));
        assert!(merged.contains("<version>0.5.0-internal</version>"));
        assert!(merged.contains("<version>9.0.0-internal</version>"));
        assert!(merged.contains("<latest>9.0.0-internal</latest>"));
        assert!(merged.contains("<release>9.0.0-internal</release>"));
        assert!(merged.contains("<lastUpdated>20260728010000</lastUpdated>"));

        let lower_only = BTreeSet::from(["0.5.0-internal".to_string()]);
        let merged =
            merge_artifact_metadata("com.example", "library", Some(upstream), &lower_only, None)
                .unwrap();
        assert!(merged.contains("<latest>2.0.0</latest>"));
        assert!(merged.contains("<release>2.0.0</release>"));
    }

    /// Retention reconciles the document under the artifact's publish lock, after the
    /// deletions. A retired version deployed again in between holds keys and stays listed;
    /// a version the document does not list changes nothing, not even `lastUpdated`.
    #[tokio::test]
    async fn test_reconcile_after_retention_keeps_a_version_stored_again() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().to_str().unwrap());
        let doc = generate_metadata_xml_with_versioning(
            "com.example",
            "lib",
            &["1.0.0".to_string(), "2.0.0".to_string()],
            "2.0.0",
            "2.0.0",
            Some("20260101000000"),
        );
        let key = "maven/com/example/lib/maven-metadata.xml";
        storage.put(key, doc.as_bytes()).await.unwrap();
        for v in ["1.0.0", "2.0.0"] {
            storage
                .put(&format!("maven/com/example/lib/{v}/lib-{v}.jar"), b"jar")
                .await
                .unwrap();
        }
        for retired in ["2.0.0", "3.0.0"] {
            reconcile_metadata_after_retention(
                &storage,
                "com/example",
                "lib",
                &BTreeSet::from([retired.to_string()]),
            )
            .await
            .unwrap();
            assert_eq!(storage.get(key).await.unwrap().as_ref(), doc.as_bytes());
        }
    }

    /// The document retention rewrites carries `lastUpdated` as NORA always wrote it,
    /// `yyyyMMddHHmmss` at the time of the rewrite (#1282).
    #[tokio::test]
    async fn test_reconcile_after_retention_dates_the_document_as_before() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::storage::Storage::new_local(dir.path().to_str().unwrap());
        let doc = generate_metadata_xml_with_versioning(
            "com.example",
            "lib",
            &["1.0.0".to_string(), "2.0.0".to_string()],
            "2.0.0",
            "2.0.0",
            Some("20260101000000"),
        );
        let key = "maven/com/example/lib/maven-metadata.xml";
        storage.put(key, doc.as_bytes()).await.unwrap();
        storage
            .put("maven/com/example/lib/1.0.0/lib-1.0.0.jar", b"jar")
            .await
            .unwrap();
        let before = crate::datetime::UtcTime::now().maven_last_updated();
        reconcile_metadata_after_retention(
            &storage,
            "com/example",
            "lib",
            &BTreeSet::from(["2.0.0".to_string()]),
        )
        .await
        .unwrap();
        let after = crate::datetime::UtcTime::now().maven_last_updated();
        let xml = String::from_utf8(storage.get(key).await.unwrap().to_vec()).unwrap();
        assert!(!xml.contains("<version>2.0.0</version>"), "{xml}");
        let last_updated = xml
            .split("<lastUpdated>")
            .nth(1)
            .and_then(|rest| rest.split("</lastUpdated>").next())
            .unwrap();
        assert_eq!(last_updated.len(), 14, "{xml}");
        assert!(last_updated.bytes().all(|b| b.is_ascii_digit()), "{xml}");
        assert!(
            before.as_str() <= last_updated && last_updated <= after.as_str(),
            "{before} <= {last_updated} <= {after}"
        );
    }

    #[test]
    fn test_classify_artifact_level_metadata() {
        let xml = br#"
            <metadata xmlns="http://maven.apache.org/METADATA/1.1.0">
              <groupId>com.example</groupId>
              <artifactId>library</artifactId>
              <versioning>
                <versions><version>1.0.0</version></versions>
              </versioning>
            </metadata>
        "#;
        assert_eq!(
            classify_metadata_level(xml),
            Some(MavenMetadataLevel::Artifact)
        );
    }

    #[test]
    fn test_classify_version_level_metadata() {
        let xml = br#"
            <metadata>
              <groupId>com.example</groupId>
              <artifactId>library</artifactId>
              <version>1.0-SNAPSHOT</version>
              <versioning><snapshot><buildNumber>1</buildNumber></snapshot></versioning>
            </metadata>
        "#;
        assert_eq!(
            classify_metadata_level(xml),
            Some(MavenMetadataLevel::Version)
        );
    }

    #[test]
    fn test_classify_group_level_metadata() {
        let xml = br#"
            <metadata>
              <plugins>
                <plugin>
                  <prefix>example</prefix>
                  <artifactId>example-maven-plugin</artifactId>
                </plugin>
              </plugins>
            </metadata>
        "#;
        assert_eq!(
            classify_metadata_level(xml),
            Some(MavenMetadataLevel::Group)
        );
    }

    #[test]
    fn test_reject_malformed_metadata() {
        assert_eq!(classify_metadata_level(b"<metadata>"), None);
        assert_eq!(classify_metadata_level(b"<project/>"), None);
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::test_helpers::{
        body_bytes, create_test_context, create_test_context_with_config, send, send_with_headers,
    };

    #[tokio::test]
    async fn test_maven_namespace_scope_enforced() {
        use crate::auth::NamespaceAuthority;
        use crate::config::ScopeEnforcement;
        use axum::body::Bytes;
        use axum::extract::{Path, State};
        use axum::http::StatusCode;
        use axum::Extension;

        let ctx = create_test_context();
        let scoped = NamespaceAuthority::from_oidc_scope(
            "ci",
            &["com/myorg/**".to_string()],
            ScopeEnforcement::Enforce,
        );

        // Out of scope (different group) -> 403.
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("com/other/lib/1.0/lib-1.0.jar".to_string()),
            Extension(scoped.clone()),
            None,
            Bytes::from_static(b"x"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Opaque (unrecognized) path under a real scope -> fail-closed 403.
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("foo".to_string()),
            Extension(scoped.clone()),
            None,
            Bytes::from_static(b"x"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // In scope -> enforcement passes (not 403).
        let resp = super::upload(
            State(ctx.state.clone()),
            Path("com/myorg/lib/1.0/lib-1.0.jar".to_string()),
            Extension(scoped),
            None,
            Bytes::from_static(b"x"),
        )
        .await;
        assert_ne!(resp.status(), StatusCode::FORBIDDEN);
    }
    use axum::body::Body;
    use axum::http::{header, Method, StatusCode};
    use sha2::Digest;

    #[tokio::test]
    async fn test_maven_put_get_roundtrip() {
        let ctx = create_test_context();
        let jar_data = b"fake-jar-content";

        let put = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/mylib/1.0/mylib-1.0.jar",
            Body::from(&jar_data[..]),
        )
        .await;
        assert_eq!(put.status(), StatusCode::CREATED);

        let get = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/mylib/1.0/mylib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(get.status(), StatusCode::OK);
        let body = body_bytes(get).await;
        assert_eq!(&body[..], jar_data);
    }

    /// A deploy rewrites the artifact's `maven-metadata.xml` with `lastUpdated` as NORA always
    /// wrote it, `yyyyMMddHHmmss` at the time of the deploy; the second deploy merges into the
    /// stored document (#1282).
    #[tokio::test]
    async fn test_maven_deploy_dates_the_metadata_as_before() {
        let ctx = create_test_context();
        for v in ["1.0", "2.0"] {
            let before = crate::datetime::UtcTime::now().maven_last_updated();
            let put = send(
                &ctx.app,
                Method::PUT,
                &format!("/maven2/com/example/dated/{v}/dated-{v}.jar"),
                Body::from("jar"),
            )
            .await;
            assert_eq!(put.status(), StatusCode::CREATED);
            let after = crate::datetime::UtcTime::now().maven_last_updated();
            let xml = ctx
                .state
                .storage
                .get("maven/com/example/dated/maven-metadata.xml")
                .await
                .unwrap();
            let xml = String::from_utf8(xml.to_vec()).unwrap();
            assert!(xml.contains(&format!("<version>{v}</version>")), "{xml}");
            let last_updated = xml
                .split("<lastUpdated>")
                .nth(1)
                .and_then(|rest| rest.split("</lastUpdated>").next())
                .unwrap();
            assert_eq!(last_updated.len(), 14, "{xml}");
            assert!(last_updated.bytes().all(|b| b.is_ascii_digit()), "{xml}");
            assert!(
                before.as_str() <= last_updated && last_updated <= after.as_str(),
                "{v}: {before} <= {last_updated} <= {after}"
            );
        }
    }

    #[tokio::test]
    async fn test_maven_not_found_no_proxy() {
        let ctx = create_test_context();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/missing/artifact/1.0/artifact-1.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_maven_content_type_pom() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/ex/1.0/ex-1.0.pom",
            Body::from("<project/>"),
        )
        .await;

        let get = send(&ctx.app, Method::GET, "/maven2/com/ex/1.0/ex-1.0.pom", "").await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(
            get.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/xml"
        );
    }

    #[tokio::test]
    async fn test_maven_content_type_jar() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/maven2/org/test/app/2.0/app-2.0.jar",
            Body::from("jar-data"),
        )
        .await;

        let get = send(
            &ctx.app,
            Method::GET,
            "/maven2/org/test/app/2.0/app-2.0.jar",
            "",
        )
        .await;
        assert_eq!(get.status(), StatusCode::OK);
        assert_eq!(
            get.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/java-archive"
        );
    }

    // ── Checksums ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_maven_auto_checksums() {
        let ctx = create_test_context();
        let data = b"test-jar-for-checksum";

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/ck/1.0/ck-1.0.jar",
            Body::from(&data[..]),
        )
        .await;

        // SHA-256
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/ck/1.0/ck-1.0.jar.sha256",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let hash = body_bytes(resp).await;
        let expected = hex::encode(sha2::Sha256::digest(data));
        assert_eq!(String::from_utf8_lossy(&hash), expected);

        // SHA-1
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/ck/1.0/ck-1.0.jar.sha1",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // MD5
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/ck/1.0/ck-1.0.jar.md5",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_maven_checksum_verify_ok() {
        let ctx = create_test_context();
        let data = b"checksum-test-jar";

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/cv/1.0/cv-1.0.jar",
            Body::from(&data[..]),
        )
        .await;

        let sha1 = hex::encode(sha1::Sha1::digest(data));
        let resp = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/cv/1.0/cv-1.0.jar.sha1",
            Body::from(sha1),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn test_maven_checksum_verify_mismatch() {
        let ctx = create_test_context();
        let data = b"checksum-mismatch-test";

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/cm/1.0/cm-1.0.jar",
            Body::from(&data[..]),
        )
        .await;

        let resp = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/cm/1.0/cm-1.0.jar.sha1",
            Body::from("0000000000000000000000000000000000000000"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // ── Immutability ────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_maven_release_immutability() {
        let ctx = create_test_context();

        let r1 = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/imm/1.0.0/imm-1.0.0.jar",
            Body::from("v1"),
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);

        let r2 = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/imm/1.0.0/imm-1.0.0.jar",
            Body::from("v2"),
        )
        .await;
        assert_eq!(r2.status(), StatusCode::CONFLICT);

        let get = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/imm/1.0.0/imm-1.0.0.jar",
            "",
        )
        .await;
        let body = body_bytes(get).await;
        assert_eq!(&body[..], b"v1");
    }

    #[tokio::test]
    async fn test_maven_snapshot_overwrite() {
        let ctx = create_test_context();

        let r1 = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar",
            Body::from("snapshot-v1"),
        )
        .await;
        assert_eq!(r1.status(), StatusCode::CREATED);

        let r2 = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar",
            Body::from("snapshot-v2"),
        )
        .await;
        assert_eq!(r2.status(), StatusCode::CREATED);

        let get = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/snap/1.0-SNAPSHOT/snap-1.0-SNAPSHOT.jar",
            "",
        )
        .await;
        let body = body_bytes(get).await;
        assert_eq!(&body[..], b"snapshot-v2");
    }

    // ── Metadata generation ─────────────────────────────────────────────

    #[tokio::test]
    async fn test_maven_metadata_generated() {
        let ctx = create_test_context();

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/meta/1.0.0/meta-1.0.0.jar",
            Body::from("v1"),
        )
        .await;

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/meta/2.0.0/meta-2.0.0.jar",
            Body::from("v2"),
        )
        .await;

        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/meta/maven-metadata.xml",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let body = body_bytes(resp).await;
        let xml = String::from_utf8_lossy(&body);
        assert!(xml.contains("<groupId>com.example</groupId>"));
        assert!(xml.contains("<artifactId>meta</artifactId>"));
        assert!(xml.contains("<version>1.0.0</version>"));
        assert!(xml.contains("<version>2.0.0</version>"));
        assert!(xml.contains("<latest>2.0.0</latest>"));
        assert!(xml.contains("<release>2.0.0</release>"));
    }

    /// An artifact whose id starts with `maven-metadata` is an artifact like any other: its jar
    /// is a file of its version, so the generated document lists that version. Only the
    /// metadata documents themselves (`maven-metadata.xml` and its checksums) are no version's
    /// file (#1291).
    async fn artifact_named_like_metadata_is_listed(ctx: crate::test_helpers::TestContext) {
        for v in ["1.0", "2.0"] {
            let r = send(
                &ctx.app,
                Method::PUT,
                &format!(
                    "/maven2/com/example/maven-metadata-tools/{v}/maven-metadata-tools-{v}.jar"
                ),
                Body::from(format!("jar {v}")),
            )
            .await;
            assert_eq!(r.status(), StatusCode::CREATED, "upload {v}");
        }
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/maven-metadata-tools/maven-metadata.xml",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let xml = String::from_utf8_lossy(&body_bytes(resp).await).to_string();
        assert!(xml.contains("<version>1.0</version>"), "{xml}");
        assert!(xml.contains("<version>2.0</version>"), "{xml}");
        assert!(xml.contains("<latest>2.0</latest>"), "{xml}");
    }

    #[tokio::test]
    async fn test_maven_artifact_named_like_metadata_is_listed_local() {
        artifact_named_like_metadata_is_listed(create_test_context()).await;
    }

    #[tokio::test]
    async fn test_maven_artifact_named_like_metadata_is_listed_object_store() {
        artifact_named_like_metadata_is_listed(crate::test_helpers::create_test_context_in_memory(
            |_| {},
        ))
        .await;
    }

    #[tokio::test]
    async fn test_maven_metadata_checksums() {
        let ctx = create_test_context();

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/mck/1.0.0/mck-1.0.0.jar",
            Body::from("data"),
        )
        .await;

        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/mck/maven-metadata.xml.sha256",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let hash = body_bytes(resp).await;
        assert_eq!(hash.len(), 64);
    }

    /// A cold miss is "not found" only when an upstream said so. When every upstream failed
    /// (5xx after the retry, refused connection) the answer is 502: Maven records a 404 as
    /// "this artifact does not exist" and stops asking until its update interval or `-U`.
    /// One upstream that answers "not found" still decides 404 while another has failed,
    /// as a group repository skips a member that is down.
    #[tokio::test]
    async fn a_cold_miss_is_404_only_when_an_upstream_said_not_found() {
        use crate::config::MavenProxyEntry;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        let missing = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&missing)
            .await;
        let refused = "http://127.0.0.1:9".to_string();

        for (upstreams, want) in [
            (vec![down.uri()], StatusCode::BAD_GATEWAY),
            (vec![refused.clone()], StatusCode::BAD_GATEWAY),
            (vec![down.uri(), refused.clone()], StatusCode::BAD_GATEWAY),
            (vec![missing.uri()], StatusCode::NOT_FOUND),
            (vec![down.uri(), missing.uri()], StatusCode::NOT_FOUND),
            (vec![missing.uri(), down.uri()], StatusCode::NOT_FOUND),
        ] {
            for path in [
                "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar",
                "/maven2/com/example/lib/maven-metadata.xml",
            ] {
                let entries = upstreams.clone();
                let ctx = create_test_context_with_config(move |config| {
                    config.maven.proxies =
                        entries.into_iter().map(MavenProxyEntry::Simple).collect();
                });
                let resp = send(&ctx.app, Method::GET, path, "").await;
                assert_eq!(resp.status(), want, "{path} {upstreams:?}");
            }
        }
        assert!(!down.received_requests().await.unwrap().is_empty());
        assert!(!missing.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_maven_hosted_proxy_metadata_collision_in_both_orders() {
        use crate::config::MavenProxyEntry;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let upstream_metadata = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>collision</artifactId>
  <versioning>
    <latest>2.0.0</latest>
    <release>2.0.0</release>
    <versions>
      <version>1.0.0</version>
      <version>2.0.0</version>
    </versions>
    <lastUpdated>20260728010000</lastUpdated>
  </versioning>
</metadata>
"#;
        Mock::given(method("GET"))
            .and(path("/com/example/collision/maven-metadata.xml"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(upstream_metadata, "application/xml"),
            )
            .mount(&upstream)
            .await;

        let new_context = || {
            let upstream_url = upstream.uri();
            create_test_context_with_config(move |config| {
                config.maven.proxies = vec![MavenProxyEntry::Simple(upstream_url)];
                config.maven.metadata_ttl = 0;
            })
        };

        let hosted_first = new_context();
        let upload = send(
            &hosted_first.app,
            Method::PUT,
            "/maven2/com/example/collision/9.0.0-internal/collision-9.0.0-internal.jar",
            Body::from("hosted-first"),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);

        let response = send(
            &hosted_first.app,
            Method::GET,
            "/maven2/com/example/collision/maven-metadata.xml",
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let metadata = body_bytes(response).await;
        let metadata_text = String::from_utf8_lossy(&metadata);
        assert!(metadata_text.contains("<version>1.0.0</version>"));
        assert!(metadata_text.contains("<version>2.0.0</version>"));
        assert!(metadata_text.contains("<version>9.0.0-internal</version>"));

        let checksum = body_bytes(
            send(
                &hosted_first.app,
                Method::GET,
                "/maven2/com/example/collision/maven-metadata.xml.sha1",
                "",
            )
            .await,
        )
        .await;
        assert_eq!(
            String::from_utf8_lossy(&checksum),
            hex::encode(sha1::Sha1::digest(&metadata))
        );

        let proxy_first = new_context();
        let response = send(
            &proxy_first.app,
            Method::GET,
            "/maven2/com/example/collision/maven-metadata.xml",
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let upload = send(
            &proxy_first.app,
            Method::PUT,
            "/maven2/com/example/collision/9.1.0-internal/collision-9.1.0-internal.jar",
            Body::from("proxy-first"),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);

        let response = send(
            &proxy_first.app,
            Method::GET,
            "/maven2/com/example/collision/maven-metadata.xml",
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let metadata = String::from_utf8_lossy(&body_bytes(response).await).into_owned();
        assert!(metadata.contains("<version>1.0.0</version>"));
        assert!(metadata.contains("<version>2.0.0</version>"));
        assert!(metadata.contains("<version>9.1.0-internal</version>"));
    }

    #[tokio::test]
    async fn test_client_artifact_metadata_does_not_overwrite_generated_metadata() {
        let ctx = create_test_context();

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/race/1.0.0/race-1.0.0.jar",
            Body::from("v1"),
        )
        .await;

        let stale = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/race/maven-metadata.xml",
                "",
            )
            .await,
        )
        .await;

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/race/2.0.0/race-2.0.0.jar",
            Body::from("v2"),
        )
        .await;

        let upload = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/race/maven-metadata.xml",
            Body::from(stale),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);

        let metadata = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/race/maven-metadata.xml",
                "",
            )
            .await,
        )
        .await;
        let metadata = String::from_utf8_lossy(&metadata);
        assert!(metadata.contains("<version>1.0.0</version>"));
        assert!(metadata.contains("<version>2.0.0</version>"));
        assert!(metadata.contains("<latest>2.0.0</latest>"));
        assert!(metadata.contains("<release>2.0.0</release>"));
    }

    #[tokio::test]
    async fn test_client_artifact_metadata_checksum_does_not_overwrite_generated_checksum() {
        let ctx = create_test_context();

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/race-checksum/1.0.0/race-checksum-1.0.0.jar",
            Body::from("v1"),
        )
        .await;
        let stale = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/race-checksum/maven-metadata.xml.sha256",
                "",
            )
            .await,
        )
        .await;

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/race-checksum/2.0.0/race-checksum-2.0.0.jar",
            Body::from("v2"),
        )
        .await;
        let expected = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/race-checksum/maven-metadata.xml.sha256",
                "",
            )
            .await,
        )
        .await;
        assert_ne!(stale, expected);

        let upload = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/race-checksum/maven-metadata.xml.sha256",
            Body::from(stale),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);

        let actual = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/race-checksum/maven-metadata.xml.sha256",
                "",
            )
            .await,
        )
        .await;
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_snapshot_version_metadata_and_checksum_are_preserved() {
        let ctx = create_test_context();
        let metadata = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>snapshot</artifactId>
  <version>1.0-SNAPSHOT</version>
  <versioning>
    <snapshot><timestamp>20260728.120000</timestamp><buildNumber>1</buildNumber></snapshot>
    <lastUpdated>20260728120000</lastUpdated>
  </versioning>
</metadata>
"#;

        let upload = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/snapshot/1.0-SNAPSHOT/maven-metadata.xml",
            Body::from(metadata),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);

        let checksum = hex::encode(sha1::Sha1::digest(metadata.as_bytes()));
        let checksum_upload = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/snapshot/1.0-SNAPSHOT/maven-metadata.xml.sha1",
            Body::from(checksum.clone()),
        )
        .await;
        assert_eq!(checksum_upload.status(), StatusCode::CREATED);

        let stored_metadata = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/snapshot/1.0-SNAPSHOT/maven-metadata.xml",
                "",
            )
            .await,
        )
        .await;
        assert_eq!(&stored_metadata[..], metadata.as_bytes());

        let stored_checksum = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/com/example/snapshot/1.0-SNAPSHOT/maven-metadata.xml.sha1",
                "",
            )
            .await,
        )
        .await;
        assert_eq!(String::from_utf8_lossy(&stored_checksum), checksum);
    }

    #[tokio::test]
    async fn test_group_plugin_metadata_is_preserved() {
        let ctx = create_test_context();
        let metadata = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <plugins>
    <plugin>
      <name>Example Maven Plugin</name>
      <prefix>example</prefix>
      <artifactId>example-maven-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
"#;

        let upload = send(
            &ctx.app,
            Method::PUT,
            "/maven2/org/example/plugins/maven-metadata.xml",
            Body::from(metadata),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);

        let stored = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/maven2/org/example/plugins/maven-metadata.xml",
                "",
            )
            .await,
        )
        .await;
        assert_eq!(&stored[..], metadata.as_bytes());
    }

    #[tokio::test]
    async fn test_maven_different_versions_different_artifacts() {
        let ctx = create_test_context();

        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/multi/1.0.0/multi-1.0.0.jar",
            Body::from("v1-jar"),
        )
        .await;
        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/multi/1.0.0/multi-1.0.0.pom",
            Body::from("<pom/>"),
        )
        .await;
        send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/multi/2.0.0/multi-2.0.0.jar",
            Body::from("v2-jar"),
        )
        .await;

        let r1 = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/multi/1.0.0/multi-1.0.0.jar",
            "",
        )
        .await;
        assert_eq!(r1.status(), StatusCode::OK);

        let r2 = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/multi/1.0.0/multi-1.0.0.pom",
            "",
        )
        .await;
        assert_eq!(r2.status(), StatusCode::OK);

        let r3 = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/multi/2.0.0/multi-2.0.0.jar",
            "",
        )
        .await;
        assert_eq!(r3.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_maven_range_request() {
        let ctx = create_test_context();
        let jar = b"0123456789abcdef";
        ctx.state
            .storage
            .put("maven/com/example/rng/1.0/rng-1.0.jar", jar)
            .await
            .unwrap();
        let url = "/maven2/com/example/rng/1.0/rng-1.0.jar";

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=2-5")], "").await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_RANGE)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("bytes 2-5/{}", jar.len())
        );
        assert_eq!(
            resp.headers()
                .get(header::ACCEPT_RANGES)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "application/java-archive"
        );
        assert_eq!(body_bytes(resp).await.as_ref(), &jar[2..=5]);

        // A client that already holds the whole artifact resumes with `bytes=<size>-`.
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            url,
            vec![("range", &format!("bytes={}-", jar.len())[..])],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_RANGE)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("bytes */{}", jar.len())
        );

        let resp = send(&ctx.app, Method::GET, url, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCEPT_RANGES)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(body_bytes(resp).await.as_ref(), &jar[..]);
    }

    #[tokio::test]
    async fn test_maven_range_ignored_on_mutable_path() {
        let ctx = create_test_context();
        let xml = b"<metadata>0123456789</metadata>";
        ctx.state
            .storage
            .put("maven/com/example/rng/maven-metadata.xml", xml)
            .await
            .unwrap();

        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/rng/maven-metadata.xml",
            vec![("range", "bytes=2-5")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::ACCEPT_RANGES).is_none());
        assert_eq!(body_bytes(resp).await.as_ref(), &xml[..]);
    }

    /// An upload to `com//acme/...` is refused: written, it would replace the canonical
    /// SNAPSHOT's bytes and record their pins under another string, so the canonical read
    /// would fail its pin gate and answer 404.
    #[tokio::test]
    async fn a_snapshot_upload_under_an_empty_segment_never_breaks_the_canonical_read() {
        use axum::http::{Method, StatusCode};
        let ctx = create_test_context();
        let canonical = "/maven2/com/acme/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar";
        let put = send(&ctx.app, Method::PUT, canonical, b"v1".to_vec()).await;
        assert_eq!(put.status(), StatusCode::CREATED);
        let _ = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com//acme/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
            b"v2".to_vec(),
        )
        .await;

        let mut broken = Vec::new();
        for path in [canonical.to_string(), format!("{canonical}.sha1")] {
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            if resp.status() != StatusCode::OK {
                broken.push(format!("{path} -> {}", resp.status()));
            }
        }
        assert!(broken.is_empty(), "canonical keys unservable: {broken:?}");
    }

    /// An upload path with an empty segment, inside or at the end, is refused at the door
    /// (400), not turned into a failed write (500).
    #[tokio::test]
    async fn an_upload_path_with_an_empty_segment_is_refused_with_400() {
        let ctx = crate::test_helpers::create_test_context();
        for uri in [
            "/maven2/com/example//p/1.0/p-1.0.jar",
            "/maven2/com/example/p/1.0/p-1.0.jar/",
        ] {
            let resp = crate::test_helpers::send(
                &ctx.app,
                axum::http::Method::PUT,
                uri,
                axum::body::Body::from("x"),
            )
            .await;
            assert_eq!(resp.status(), axum::http::StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    /// A release upload under `com//acme/...` never replaces the existing release.
    #[tokio::test]
    async fn a_release_upload_under_an_empty_segment_never_overwrites() {
        use axum::http::{Method, StatusCode};
        let ctx = create_test_context();
        let put = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/acme/lib/1.0/lib-1.0.jar",
            b"v1".to_vec(),
        )
        .await;
        assert_eq!(put.status(), StatusCode::CREATED);
        let alias = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com//acme/lib/1.0/lib-1.0.jar",
            b"v2".to_vec(),
        )
        .await;
        assert!(!alias.status().is_success(), "{}", alias.status());
        let get = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/acme/lib/1.0/lib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(&body_bytes(get).await[..], b"v1");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod index_cost_tests {
    //! Serving hosted maven-metadata.xml must cost the same storage round-trips for 1 and 100 versions.
    use crate::test_helpers::{create_test_context_with_storage, op_counting_storage, send};
    use axum::http::{Method, StatusCode};

    async fn metadata_ops(n: usize) -> (usize, String) {
        let (storage, ops) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        let mut versions = String::new();
        for i in 0..n {
            let version = format!("1.0.{i}");
            let jar_key = format!("maven/com/example/costlib/{version}/costlib-{version}.jar");
            ctx.state.storage.put(&jar_key, b"JAR").await.unwrap();
            versions.push_str(&format!("<version>{version}</version>"));
        }
        let last = format!("1.0.{}", n - 1);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><metadata><groupId>com.example</groupId>\
             <artifactId>costlib</artifactId><versioning><latest>{last}</latest>\
             <release>{last}</release><versions>{versions}</versions></versioning></metadata>"
        );
        ctx.state
            .storage
            .put(
                "maven/com/example/costlib/maven-metadata.xml",
                xml.as_bytes(),
            )
            .await
            .unwrap();
        ops.reset();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/costlib/maven-metadata.xml",
            "",
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "maven-metadata.xml with {n} versions"
        );
        (ops.total(), format!("{:?}", ops.snapshot()))
    }

    #[tokio::test]
    async fn maven_hosted_metadata_cost_is_independent_of_version_count() {
        let (small, small_ops) = metadata_ops(1).await;
        let (large, large_ops) = metadata_ops(100).await;
        assert_eq!(
            small, large,
            "hosted maven-metadata.xml must cost the same storage round-trips for 1 and 100 versions: {small_ops} vs {large_ops}"
        );
    }
}

#[cfg(test)]
mod upstream_failure_cases {
    #![allow(clippy::unwrap_used)]

    use crate::circuit_breaker::upstream_key;
    use crate::config::MavenProxyEntry;
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// the metadata checksum path is a maven cold miss too — a failed upstream is 502.
    #[tokio::test]
    async fn metadata_checksum_failed_upstream_is_502() {
        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;
        let url = down.uri();
        let ctx = create_test_context_with_config(move |c| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
        });
        for path in [
            "/maven2/com/example/lib/maven-metadata.xml.sha1",
            "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar.sha1",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{path}");
        }
    }

    /// #1325: an upstream `429` on a cold miss is a rate limit, not a missing artifact. The client
    /// gets `429` with `Retry-After` (Maven retries it; a `404` it records in `*.lastUpdated`), the
    /// body names no upstream, and the upstream is not asked again inside its window, by a repeat
    /// or by the second attempt of a request already waiting on a 5xx. Another upstream's `404`
    /// does not hide it; a held copy is still served; the window holds with the breaker off; the
    /// switch off answers `404` as before.
    #[tokio::test]
    async fn an_upstream_429_on_a_cold_miss_is_not_a_missing_artifact() {
        use wiremock::matchers::path as at;
        let jar = "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar";
        let upstream_jar = "/com/example/lib/1.0.0/lib-1.0.0.jar";
        // 17, not the 30 NORA uses when the header is missing: a lost header must show.
        let limited = || {
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "17")
                .set_body_string("You have been rate limited by mirror.internal.example")
        };
        let mut wrong = Vec::new();

        // (row, a second upstream answering 404, breaker on, switch on, expected status)
        for (row, second_404, breaker, on, want) in [
            ("alone", false, true, true, StatusCode::TOO_MANY_REQUESTS),
            (
                "then a 404",
                true,
                true,
                true,
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                "breaker off",
                false,
                false,
                true,
                StatusCode::TOO_MANY_REQUESTS,
            ),
            ("switch off", false, true, false, StatusCode::NOT_FOUND),
        ] {
            let first = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(limited())
                .mount(&first)
                .await;
            let second = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&second)
                .await;
            let mut proxies = vec![MavenProxyEntry::Simple(first.uri())];
            if second_404 {
                proxies.push(MavenProxyEntry::Simple(second.uri()));
            }
            let ctx = create_test_context_with_config(move |c| {
                c.circuit_breaker.enabled = breaker;
                c.maven.upstream_429_retryable = on;
                c.maven.proxies = proxies;
            });
            for attempt in ["first", "repeat"] {
                let resp = send(&ctx.app, Method::GET, jar, "").await;
                let got = resp.status();
                let retry_after = resp
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());
                let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
                if got != want {
                    wrong.push(format!("{row} ({attempt}): {got}, want {want}"));
                }
                if want == StatusCode::TOO_MANY_REQUESTS {
                    match retry_after {
                        Some(secs) if (1..=17).contains(&secs) => {
                            if body != crate::registry::rate_limited_body(secs) {
                                wrong.push(format!("{row} ({attempt}): body {body:?}"));
                            }
                        }
                        other => wrong.push(format!("{row} ({attempt}): Retry-After {other:?}")),
                    }
                }
            }
            let sent = first.received_requests().await.map_or(0, |r| r.len());
            if on && sent != 1 {
                wrong.push(format!(
                    "{row}: the limited upstream was asked {sent} times, want 1"
                ));
            }
        }

        // #1339: the Retry-After is what is left of the window when NORA answers: a second
        // upstream that takes 2 s to say 404 leaves 15 of the first one's 17.
        let first = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(limited())
            .mount(&first)
            .await;
        let slow = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404).set_delay(std::time::Duration::from_secs(2)))
            .mount(&slow)
            .await;
        let proxies = vec![
            MavenProxyEntry::Simple(first.uri()),
            MavenProxyEntry::Simple(slow.uri()),
        ];
        let ctx = create_test_context_with_config(move |c| c.maven.proxies = proxies);
        let resp = send(&ctx.app, Method::GET, jar, "").await;
        let secs = resp
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        // At most 15: a slow runner leaves less, never the 17 the upstream said.
        if resp.status() != StatusCode::TOO_MANY_REQUESTS || !matches!(secs, Some(1..=15)) {
            wrong.push(format!(
                "after a slow second upstream: {} Retry-After {secs:?}, want 429 with 15",
                resp.status()
            ));
        }

        // A request waiting to retry a 5xx does not send its second attempt into a window that
        // another request opened meanwhile.
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(at(upstream_jar))
            .respond_with(ResponseTemplate::new(503))
            .mount(&up)
            .await;
        Mock::given(method("GET"))
            .respond_with(limited())
            .mount(&up)
            .await;
        let url = up.uri();
        let ctx = create_test_context_with_config(move |c| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
        });
        let app = ctx.app.clone();
        let waiting = tokio::spawn(async move { send(&app, Method::GET, jar, "").await.status() });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let other = "/maven2/com/example/other/1.0.0/other-1.0.0.pom";
        let resp = send(&ctx.app, Method::GET, other, "").await;
        if resp.status() != StatusCode::TOO_MANY_REQUESTS {
            wrong.push(format!("the other request: {}", resp.status()));
        }
        let got = waiting.await.unwrap();
        if got != StatusCode::TOO_MANY_REQUESTS {
            wrong.push(format!("the waiting request: {got}, want 429"));
        }
        let jar_sent = up
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path() == upstream_jar)
            .count();
        if jar_sent != 1 {
            wrong.push(format!(
                "the waiting request sent {jar_sent} attempts, want 1"
            ));
        }

        // A held copy (metadata past its TTL) is served stale over a 429.
        let up = MockServer::start().await;
        let meta = "/maven2/com/example/lib/maven-metadata.xml";
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<metadata><groupId>com.example</groupId><artifactId>lib</artifactId><versioning><versions><version>1.0.0</version></versions></versioning></metadata>",
            ))
            .up_to_n_times(1)
            .mount(&up)
            .await;
        Mock::given(method("GET"))
            .respond_with(limited())
            .mount(&up)
            .await;
        let url = up.uri();
        let ctx = create_test_context_with_config(move |c| {
            c.maven.metadata_ttl = 0;
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
        });
        let warm = send(&ctx.app, Method::GET, meta, "").await;
        if warm.status() != StatusCode::OK {
            wrong.push(format!("warm metadata: {}", warm.status()));
        }
        let mut resp = StatusCode::NOT_FOUND;
        let mut stale = false;
        for _ in 0..50 {
            let r = send(&ctx.app, Method::GET, meta, "").await;
            resp = r.status();
            stale = r.headers().get("x-nora-stale").is_some();
            if resp == StatusCode::OK && stale {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        if resp != StatusCode::OK || !stale {
            wrong.push(format!("held copy: {resp}, stale={stale}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Every spelling of an upstream with userinfo that the client sends: once its breaker
    /// opens, neither the 503 body nor `/metrics` (anonymous by default) names the userinfo,
    /// and both name the upstream the client was sending to.
    #[tokio::test]
    async fn an_open_upstream_never_shows_its_userinfo() {
        use crate::url_userinfo::check::holds_no_secret;
        for (form, secrets) in crate::url_userinfo::FORMS {
            // Refused at once: nothing listens on port 9 of the loopback.
            let url = form
                .replace("mirror.example:8443", "127.0.0.1:9")
                .replace("mirror.example", "127.0.0.1:9")
                .replace("[2001:db8::1]:8443", "127.0.0.1:9")
                .replace("127.0.0.1:1/", "127.0.0.1:9/");
            let configured = url.clone();
            let ctx = create_test_context_with_config(move |c| {
                c.circuit_breaker.enabled = true;
                c.circuit_breaker.failure_threshold = 1;
                c.circuit_breaker.reset_timeout = 3600;
                c.maven.proxies = vec![MavenProxyEntry::Simple(configured)];
            });
            let path = "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar";
            send(&ctx.app, Method::GET, path, "").await; // trips the breaker
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{form}");
            let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
            holds_no_secret(&body, form, secrets);
            // The body names no upstream at all (#1335): neither its credentials nor its host.
            assert_eq!(body, crate::registry::CIRCUIT_OPEN_BODY, "{form}");

            let metrics = send(&ctx.app, Method::GET, "/metrics", "").await;
            let metrics = String::from_utf8(body_bytes(metrics).await.to_vec()).unwrap();
            assert!(
                metrics.contains("registry=\"maven:"),
                "{form}: a series per upstream"
            );
            holds_no_secret(&metrics, form, secrets);
        }
    }

    /// an open breaker on a maven upstream is still 503, not 502.
    #[tokio::test]
    async fn open_breaker_is_still_503() {
        let ctx = create_test_context_with_config(|c| {
            c.circuit_breaker.enabled = true;
            c.circuit_breaker.failure_threshold = 1;
            c.circuit_breaker.reset_timeout = 3600;
            c.maven.proxies = vec![MavenProxyEntry::Simple("http://127.0.0.1:9".into())];
        });
        let path = "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar";
        send(&ctx.app, Method::GET, path, "").await; // trips the breaker
        let resp = send(&ctx.app, Method::GET, path, "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// #1198: an upstream whose breaker is open is skipped, not asked, and the next one serves.
    #[tokio::test]
    async fn an_open_upstream_is_skipped_for_the_next() {
        let (skipped, serving) = (MockServer::start().await, MockServer::start().await);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("from-skipped"))
            .expect(0)
            .mount(&skipped)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("from-next"))
            .mount(&serving)
            .await;
        let urls = vec![skipped.uri(), serving.uri()];
        let ctx = create_test_context_with_config(move |c| {
            c.circuit_breaker.enabled = true;
            c.circuit_breaker.reset_timeout = 3600;
            c.maven.proxies = urls.into_iter().map(MavenProxyEntry::Simple).collect();
        });
        ctx.state
            .circuit_breaker
            .open_for_test(&upstream_key("maven", &skipped.uri()));
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), b"from-next");
    }

    /// #1198: each Maven upstream reports to a breaker of its own. A dead first upstream opens
    /// only its own; the next one keeps serving, on the request that opened it and after.
    #[tokio::test]
    async fn a_dead_upstream_opens_only_its_own_breaker() {
        let serving = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("from-next"))
            .mount(&serving)
            .await;
        let dead = "http://127.0.0.1:9".to_string();
        let urls = vec![dead.clone(), serving.uri()];
        let ctx = create_test_context_with_config(move |c| {
            c.circuit_breaker.enabled = true;
            c.circuit_breaker.failure_threshold = 1;
            c.circuit_breaker.reset_timeout = 3600;
            c.maven.proxies = urls.into_iter().map(MavenProxyEntry::Simple).collect();
        });
        for version in ["1.0.0", "1.0.1", "1.0.2"] {
            let path = format!("/maven2/com/example/lib/{version}/lib-{version}.jar");
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
        }
        let mut keys = vec![
            upstream_key("maven", &dead),
            upstream_key("maven", &serving.uri()),
        ];
        keys.sort();
        assert_eq!(ctx.state.circuit_breaker.keys(), keys);
        let cb = &ctx.state.circuit_breaker;
        assert!(cb.check(&upstream_key("maven", &dead)).is_err());
        assert!(cb.check(&upstream_key("maven", &serving.uri())).is_ok());
    }

    /// An upstream that sends NORA inside ends the request there. The stale copy is not
    /// served and not looked at: no quarantine first-seen is recorded for it, and the next
    /// upstream is not asked — a refusal is no failure to fall back from.
    #[tokio::test]
    async fn a_refusal_ends_before_failover_and_the_stale_copy() {
        let inside = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = inside.local_addr().unwrap().port();
        let refusing = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("http://localhost:{port}/inside").as_str(),
            ))
            .mount(&refusing)
            .await;
        let next = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("from-next"))
            .expect(0)
            .mount(&next)
            .await;
        let (first, second) = (refusing.uri(), next.uri());
        let ctx = create_test_context_with_config(move |c| {
            c.maven.metadata_ttl = 0;
            c.curation.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
            c.maven.proxies = vec![
                MavenProxyEntry::Simple(first),
                MavenProxyEntry::Simple(second),
            ];
        });
        let path = "/maven2/com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar";
        ctx.state
            .storage
            .put(
                &super::storage_key("com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar"),
                b"cached-copy",
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, path, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(resp.headers().get("x-nora-stale").is_none());
        assert_eq!(
            ctx.state.digest_store.len(),
            0,
            "a quarantine first-seen was recorded for the stale copy after a refusal"
        );
        drop(inside);
    }

    /// #1198: a copy whose revalidation found every upstream skipped is served stale, as when
    /// every upstream failed.
    #[tokio::test]
    async fn an_open_upstream_leaves_the_stale_copy_served() {
        let skipped = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("from-skipped"))
            .expect(0)
            .mount(&skipped)
            .await;
        let url = skipped.uri();
        let ctx = create_test_context_with_config(move |c| {
            c.circuit_breaker.enabled = true;
            c.circuit_breaker.reset_timeout = 3600;
            c.maven.metadata_ttl = 0;
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
        });
        let path = "/maven2/com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar";
        ctx.state
            .storage
            .put(
                &super::storage_key("com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar"),
                b"cached-copy",
            )
            .await
            .unwrap();
        ctx.state
            .circuit_breaker
            .open_for_test(&upstream_key("maven", &skipped.uri()));
        let resp = send(&ctx.app, Method::GET, path, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-nora-stale").map(|v| v.as_bytes()),
            Some(b"true".as_slice())
        );
        assert_eq!(body_bytes(resp).await.as_ref(), b"cached-copy");
    }
}

#[cfg(test)]
mod upstream_failure_edge_cases {
    use crate::config::MavenProxyEntry;
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// An upstream that never answers within proxy_timeout timed out, it did
    /// not say "not found" — 502.
    #[tokio::test]
    async fn timeout_is_502() {
        let slow = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&slow)
            .await;
        let url = slow.uri();
        let ctx = create_test_context_with_config(move |c| {
            c.maven.proxy_timeout = 1;
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/lib/1.0.0/lib-1.0.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
}

/// A name or path with an empty segment (or, where the name is one segment, any `/`) never
/// reaches curation, storage or an upstream: it would name another artifact's files, and an
/// upstream that normalises paths would answer for that other artifact.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod empty_segment_requests {
    use crate::test_helpers::{create_test_context_with_config, send, upstream_paths};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // The request path is the upstream path: an empty segment in it is refused before the
    // storage lookup and the upstream fetch.
    #[tokio::test]
    async fn an_artifact_path_with_an_empty_segment_never_reaches_upstream() {
        let up = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"JAR".to_vec()))
            .mount(&up)
            .await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
        });
        for path in [
            "/maven2/com//acme/foo/1.0/foo-1.0.jar",
            "/maven2/com/acme/foo/1.0/foo-1.0.jar/",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
        }
        let sent = upstream_paths(&up).await;
        assert!(sent.is_empty(), "sent upstream: {sent:?}");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/acme/foo/1.0/foo-1.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "control");
    }
}

/// Repository paths as maven-resolver builds them and Maven requests them (testdata/maven,
/// regenerated by the programs there).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod per_maven_resolver {
    use super::{classify_path, MavenPathKind};
    use crate::storage::{ObjectStorage, Storage};
    use crate::test_helpers::{create_test_context_with_storage_and_config, send, upstream_paths};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{any, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn corpus(file: &str) -> Vec<Vec<String>> {
        let path = format!("{}/testdata/maven/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|row| !row.starts_with('#'))
            .map(|row| row.split('\t').map(String::from).collect())
            .collect()
    }

    // Every artifact and checksum path the resolver builds reads back as its coordinates: the
    // group, the artifact, the base version (the directory; a timestamped snapshot's file lives
    // in its `-SNAPSHOT` directory) and the file name; every artifact-level metadata path as its
    // group and artifact.
    #[test]
    fn every_path_maven_resolver_builds_reads_as_its_coordinates() {
        let rows = corpus("layout.tsv");
        assert_eq!(rows.len(), 680);
        let mut files = 0;
        let mut metadata = 0;
        for row in &rows {
            let (kind, group, artifact, base_version, path) =
                (&row[0], &row[1], &row[2], &row[3], &row[7]);
            let file_name = path.rsplit('/').next().unwrap();
            match (kind.as_str(), classify_path(path)) {
                ("artifact" | "checksum", MavenPathKind::VersionFile(c)) => {
                    assert_eq!(c.group_path.replace('/', "."), *group, "{path}");
                    assert_eq!(c.artifact_id, *artifact, "{path}");
                    assert_eq!(c.version, *base_version, "{path}");
                    assert_eq!(c.filename, file_name, "{path}");
                    files += 1;
                }
                (
                    "metadata",
                    MavenPathKind::ArtifactMeta {
                        group_path,
                        artifact_id,
                        filename,
                    },
                ) if !artifact.is_empty() && base_version.is_empty() => {
                    assert_eq!(group_path.replace('/', "."), *group, "{path}");
                    assert_eq!(artifact_id, *artifact, "{path}");
                    assert_eq!(filename, "maven-metadata.xml", "{path}");
                    metadata += 1;
                }
                ("metadata", _) => {}
                (kind, _) => panic!("{kind} {path} is not read as a version file"),
            }
        }
        assert_eq!((files, metadata), (660, 5));
    }

    const SNAPSHOT_METADATA: &str = "<metadata><groupId>org.example</groupId><artifactId>snap</artifactId>\
        <version>1.0-SNAPSHOT</version><versioning><snapshot><timestamp>20261012.120000</timestamp>\
        <buildNumber>1</buildNumber></snapshot><lastUpdated>20261012120000</lastUpdated></versioning></metadata>";

    async fn upstream() -> MockServer {
        let up = MockServer::start().await;
        Mock::given(path_regex(r"maven-metadata\.xml$"))
            .respond_with(ResponseTemplate::new(200).set_body_string(SNAPSHOT_METADATA))
            .mount(&up)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"file".to_vec()))
            .mount(&up)
            .await;
        up
    }

    /// Whether a request names a file of a version (not metadata nor a checksum of metadata).
    fn is_version_file(path: &str) -> bool {
        !path.contains("maven-metadata.xml")
    }

    // Every request Maven sends reaches upstream at the path it sent (a metadata checksum as its
    // metadata document, from which NORA answers the checksum).
    #[tokio::test]
    async fn every_request_maven_sends_is_asked_upstream_as_sent() {
        let rows = corpus("client-requests.tsv");
        assert_eq!(rows.len(), 28);
        let up = upstream().await;
        let uri = up.uri();
        let storage = Storage::from_backend(std::sync::Arc::new(ObjectStorage::in_memory()));
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
        });
        for row in rows {
            let (coordinate, path) = (&row[0], &row[2]);
            assert_eq!(row[1], "GET");
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{coordinate}: {path}");
            let sent = path.strip_prefix("/maven2").unwrap();
            let asked = super::metadata_document_key(sent)
                .filter(|_| !is_version_file(sent))
                .unwrap_or(sent);
            assert!(
                upstream_paths(&up).await.iter().any(|p| p == asked),
                "{coordinate}: {path}"
            );
        }
    }

    // Every version file Maven fetches is curated as `groupId:artifactId` and the version it
    // asked for (a snapshot's `-SNAPSHOT` version): a rule naming them refuses it before upstream
    // is asked.
    #[tokio::test]
    async fn every_file_maven_fetches_is_curated_as_its_coordinate() {
        let rows: Vec<Vec<String>> = corpus("client-requests.tsv")
            .into_iter()
            .filter(|row| is_version_file(&row[2]))
            .collect();
        assert_eq!(rows.len(), 26);
        let rules: Vec<serde_json::Value> = rows
            .iter()
            .map(|row| {
                let parts: Vec<&str> = row[0].split(':').collect();
                serde_json::json!({"registry": "maven", "name": format!("{}:{}", parts[0], parts[1]), "version": parts[2], "reason": "test"})
            })
            .collect();
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            serde_json::json!({"version": 1, "rules": rules}).to_string(),
        )
        .unwrap();
        let up = upstream().await;
        let uri = up.uri();
        let storage = Storage::from_backend(std::sync::Arc::new(ObjectStorage::in_memory()));
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        for row in rows {
            let resp = send(&ctx.app, Method::GET, &row[2], "").await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "{}: {}",
                row[0],
                row[2]
            );
        }
        let sent = upstream_paths(&up).await;
        assert!(sent.is_empty(), "{sent:?}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod maven_version_metadata_identity {
    use crate::test_helpers::{create_test_context_with_config, send, upstream_paths};
    use axum::http::Method;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // maven-resolver writes metadata at three levels: `group/maven-metadata.xml`,
    // `group/artifact/maven-metadata.xml` and `group/artifact/version/maven-metadata.xml`
    // (resolver 1.9.27 `Maven2RepositoryLayoutFactory.java:196-213`; testdata/maven/layout.tsv),
    // and Maven reads the version level for a snapshot before its files
    // (testdata/maven/client-requests.tsv: `org/example/snap/1.0-SNAPSHOT/maven-metadata.xml`).
    // `com/mycorp/lib/1.0-SNAPSHOT/maven-metadata.xml` is metadata of `com.mycorp:lib`.
    #[tokio::test]
    async fn version_metadata_of_an_internal_artifact_is_not_asked_upstream() {
        for pattern in ["com.mycorp:*", "com.mycorp:lib"] {
            let up = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200).set_body_string(
                    "<metadata><groupId>com.mycorp</groupId><artifactId>lib</artifactId><version>1.0-SNAPSHOT</version></metadata>",
                ))
                .mount(&up)
                .await;
            let uri = up.uri();
            let ctx = create_test_context_with_config(|cfg| {
                cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
                cfg.curation.internal_namespaces = vec![pattern.to_string()];
            });
            for path in [
                "/maven2/com/mycorp/lib/maven-metadata.xml",
                "/maven2/com/mycorp/lib/1.0-SNAPSHOT/lib-1.0-20261012.120000-1.jar",
                "/maven2/com/mycorp/lib/1.0-SNAPSHOT/maven-metadata.xml",
                "/maven2/com/mycorp/lib/1.0-SNAPSHOT/maven-metadata.xml.sha1",
            ] {
                let resp = send(&ctx.app, Method::GET, path, "").await;
                let sent = upstream_paths(&up).await;
                assert!(
                    sent.is_empty(),
                    "{pattern} {path}: {} sent {sent:?}",
                    resp.status()
                );
            }
        }
    }

    // The group level, `com/mycorp/maven-metadata.xml`, is metadata of the group `com.mycorp`
    // (the plugins it holds): a namespace on the whole group holds for it, one on a single
    // artifact does not, and that twin shows the path does reach the upstream.
    #[tokio::test]
    async fn group_metadata_of_an_internal_group_is_not_asked_upstream() {
        for (pattern, internal) in [
            ("com.mycorp:*", true),
            ("com.mycorp.**", true),
            ("com.mycorp:lib", false),
        ] {
            let up = MockServer::start().await;
            Mock::given(any())
                .respond_with(
                    ResponseTemplate::new(200).set_body_string("<metadata><plugins/></metadata>"),
                )
                .mount(&up)
                .await;
            let uri = up.uri();
            let ctx = create_test_context_with_config(|cfg| {
                cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
                cfg.curation.internal_namespaces = vec![pattern.to_string()];
            });
            let path = "/maven2/com/mycorp/maven-metadata.xml";
            let resp = send(&ctx.app, Method::GET, path, "").await;
            let sent = upstream_paths(&up).await;
            assert_eq!(
                sent.is_empty(),
                internal,
                "{pattern} {path}: {} sent {sent:?}",
                resp.status()
            );
        }
    }
}

#[cfg(test)]
mod url_fold {
    //! A name or version holding a byte the upstream URL drops or cuts at (`%09`, `%0A`, `%0D`,
    //! `%3F`, `%23`) is refused by this handler with a 400 before curation, storage or the upstream
    //! sees it, and the upstream is never asked. Legitimate names of the format still reach it.
    use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};

    fn maven_proxy(cfg: &mut crate::config::Config, up: &str) {
        cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(up.to_string())];
    }

    #[tokio::test]
    async fn coordinate_with_a_smuggled_byte_is_refused() {
        let mut uris = Vec::new();
        for s in SMUGGLED {
            uris.push(format!("/maven2/com/ev{s}il/x/1.0/x-1.0.jar"));
            uris.push(format!("/maven2/com/evil/x{s}/1.0/x-1.0.jar"));
        }
        uris.push("/maven2/com/evil/x/1.0%091/x-1.0%091.jar".to_string());
        assert_refused("maven", &uris, maven_proxy).await;
    }

    /// Maven's version rule bans `\\ / : " < > | ? *` and no other byte
    /// (`DefaultModelValidator`), so `~` is a legitimate version byte, and the URL parser keeps it.
    #[tokio::test]
    async fn legitimate_tilde_version_reaches_upstream_and_deploys() {
        assert_served_upstream(
            "maven",
            "/maven2/org/example/my-lib/1.0~rc1/my-lib-1.0~rc1.jar",
            maven_proxy,
        )
        .await;
        let ctx = crate::test_helpers::create_test_context();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            axum::http::Method::PUT,
            "/maven2/org/example/my-lib/1.0~rc1/my-lib-1.0~rc1.jar",
            vec![("content-type", "application/octet-stream")],
            b"x".to_vec(),
        )
        .await;
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::CREATED,
            "tilde deploy refused"
        );
    }

    #[tokio::test]
    async fn legitimate_coordinate_still_reaches_upstream() {
        assert_served_upstream(
            "maven",
            "/maven2/org/example/my-lib_2/1.0.0-SNAPSHOT/my-lib_2-1.0.0-SNAPSHOT.pom",
            maven_proxy,
        )
        .await;
    }

    /// Every artifact path in the measured Maven layout corpus (`maven-resolver` 1.9.27,
    /// `testdata/maven/layout.tsv`) is a path a client requests: none may be refused.
    #[test]
    fn every_corpus_layout_path_is_accepted() {
        let corpus = include_str!("../../testdata/maven/layout.tsv");
        let refused: Vec<&str> = corpus
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .filter_map(|line| line.split('\t').nth(7))
            .filter(|path| !super::is_maven_path(path))
            .collect();
        assert!(refused.is_empty(), "legitimate paths refused: {refused:?}");
    }

    /// A deploy (PUT) to a coordinate with a byte the upstream URL drops or cuts at is refused with a
    /// 400 before anything is stored; the same deploy of a legitimate coordinate is stored (201).
    #[tokio::test]
    async fn deploy_with_a_smuggled_byte_is_refused_and_a_legitimate_one_stored() {
        for s in SMUGGLED {
            let ctx = crate::test_helpers::create_test_context();
            let resp = crate::test_helpers::send_with_headers(
                &ctx.app,
                axum::http::Method::PUT,
                &format!("/maven2/com/ev{s}il/x/1.0/x-1.0.jar"),
                vec![("content-type", "application/octet-stream")],
                b"x".to_vec(),
            )
            .await;
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::BAD_REQUEST,
                "deploy ev{s}il"
            );
        }
        let ctx = crate::test_helpers::create_test_context();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            axum::http::Method::PUT,
            "/maven2/com/evil/x/1.0/x-1.0.jar",
            vec![("content-type", "application/octet-stream")],
            b"x".to_vec(),
        )
        .await;
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::CREATED,
            "legitimate deploy refused"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod stored_copy_fails_pin_tests {
    //! A stored artifact whose bytes no longer match their pin is answered fail-closed: it is not a
    //! cache miss, no upstream is asked, and the stored copy is not replaced by upstream bytes.
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::body::Body;
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const PATH: &str = "com/corp/app/1.0/app-1.0.jar";

    #[tokio::test]
    async fn a_stored_artifact_that_fails_its_pin_is_not_replaced_by_the_upstream() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"upstream".to_vec()))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
        });
        let put = send(
            &ctx.app,
            Method::PUT,
            &format!("/maven2/{PATH}"),
            Body::from("operator"),
        )
        .await;
        assert!(put.status().is_success(), "upload: {}", put.status());

        let file =
            std::path::Path::new(&ctx.state.config.storage.path).join(format!("maven/{PATH}"));
        std::fs::write(&file, b"tampered").unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/maven2/{PATH}"),
            Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        ctx.state
            .cache_writes
            .finish(std::time::Duration::from_secs(5))
            .await;
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            0,
            "no upstream is asked for an artifact whose stored copy fails its pin"
        );
        assert_eq!(
            std::fs::read(&file).unwrap(),
            b"tampered",
            "the stored copy is not replaced"
        );
    }
}

#[cfg(test)]
mod merge_over_unlisted_versions {
    //! A proxied artifact's document is merged with the versions stored here and cached. When
    //! those versions cannot be listed, the upstream's document is served, as before, and the
    //! cached document — which names versions stored here — is not overwritten.
    use crate::test_helpers::{
        body_bytes, create_test_context_with_storage_and_config, mutation_probe, send,
    };
    use axum::body::Body;
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const UPSTREAM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>collision</artifactId>
  <versioning>
    <latest>2.0.0</latest>
    <release>2.0.0</release>
    <versions>
      <version>1.0.0</version>
      <version>2.0.0</version>
    </versions>
    <lastUpdated>20260728010000</lastUpdated>
  </versioning>
</metadata>
"#;

    #[tokio::test]
    async fn the_cached_merged_document_is_not_overwritten_when_stored_versions_are_unlisted() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/com/example/collision/maven-metadata.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(UPSTREAM, "application/xml"))
            .mount(&upstream)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let (storage, probe) = mutation_probe(dir.path().to_str().unwrap());
        let upstream_url = upstream.uri();
        let ctx = create_test_context_with_storage_and_config(storage, move |config| {
            config.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(upstream_url)];
            config.maven.metadata_ttl = 0;
        });
        let upload = send(
            &ctx.app,
            Method::PUT,
            "/maven2/com/example/collision/9.0.0-internal/collision-9.0.0-internal.jar",
            Body::from("hosted"),
        )
        .await;
        assert_eq!(upload.status(), StatusCode::CREATED);
        let doc = "/maven2/com/example/collision/maven-metadata.xml";
        let first = send(&ctx.app, Method::GET, doc, "").await;
        assert_eq!(first.status(), StatusCode::OK);
        let key = "maven/com/example/collision/maven-metadata.xml";
        let cached = ctx.state.storage.get(key).await.unwrap();
        assert!(
            String::from_utf8_lossy(&cached).contains("9.0.0-internal"),
            "control"
        );

        probe.forget_mutations().await;
        probe.fail_listings_of("maven/com/example/collision/").await;
        let again = send(&ctx.app, Method::GET, doc, "").await;
        assert_eq!(again.status(), StatusCode::OK);
        let body = String::from_utf8_lossy(&body_bytes(again).await).into_owned();
        assert!(body.contains("<version>2.0.0</version>"), "{body}");
        let written: Vec<_> = probe
            .mutations()
            .await
            .into_iter()
            .filter(|(_, k)| k.starts_with(key))
            .collect();
        assert!(written.is_empty(), "{written:?}");
        probe.heal().await;
        let kept = ctx.state.storage.get(key).await.unwrap();
        assert!(String::from_utf8_lossy(&kept).contains("9.0.0-internal"));
    }
}

#[cfg(test)]
mod hosted_snapshot_tests {
    use crate::config::MavenProxyEntry;
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const DIR: &str = "com/example/team/lib/1.0-SNAPSHOT";

    fn document(build: &str) -> String {
        format!(
            "<metadata><groupId>com.example.team</groupId><artifactId>lib</artifactId>\
             <version>1.0-SNAPSHOT</version><versioning><snapshot><timestamp>{build}</timestamp>\
             <buildNumber>1</buildNumber></snapshot><snapshotVersions><snapshotVersion>\
             <extension>jar</extension><value>1.0-{build}-1</value></snapshotVersion>\
             </snapshotVersions></versioning></metadata>"
        )
    }

    /// What NORA serves for `file` after a deploy, when the upstream holds the same path.
    async fn served(file: &str, ours: String, theirs: String, internal: bool) -> (String, String) {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{file}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(theirs))
            .mount(&up)
            .await;
        let url = up.uri();
        let ctx = create_test_context_with_config(move |c| {
            c.maven.metadata_ttl = 0;
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
            if internal {
                c.curation.internal_namespaces = vec!["com.example.team:*".to_string()];
            }
        });
        let uri = format!("/maven2/{file}");
        let put = send(&ctx.app, Method::PUT, &uri, ours).await;
        assert_eq!(put.status(), StatusCode::CREATED);
        let first = body_bytes(send(&ctx.app, Method::GET, &uri, "").await).await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // The upstream is gone: what is left is what NORA stored.
        up.reset().await;
        let then = body_bytes(send(&ctx.app, Method::GET, &uri, "").await).await;
        let text = |b: axum::body::Bytes| String::from_utf8_lossy(&b).into_owned();
        (text(first), text(then))
    }

    #[tokio::test]
    async fn a_deployed_snapshot_document_is_not_replaced_by_the_upstream() {
        let ours = document("20260102.000000");
        let got = served(
            &format!("{DIR}/maven-metadata.xml"),
            ours.clone(),
            document("20260101.000000"),
            false,
        )
        .await;
        assert_eq!(got, (ours.clone(), ours));
    }
    #[tokio::test]
    async fn a_deployed_snapshot_file_is_not_replaced_by_the_upstream() {
        let got = served(
            &format!("{DIR}/lib-1.0-SNAPSHOT.jar"),
            "ours".into(),
            "theirs".into(),
            false,
        )
        .await;
        assert_eq!(got, ("ours".to_string(), "ours".to_string()));
    }
    #[tokio::test]
    async fn control_a_deployed_release_stays() {
        let file = "com/example/team/lib/1.0/lib-1.0.jar";
        let got = served(file, "ours".into(), "theirs".into(), false).await;
        assert_eq!(got, ("ours".to_string(), "ours".to_string()));
    }
    #[tokio::test]
    async fn control_an_internal_snapshot_stays() {
        let got = served(
            &format!("{DIR}/lib-1.0-SNAPSHOT.jar"),
            "ours".into(),
            "theirs".into(),
            true,
        )
        .await;
        assert_eq!(got, ("ours".to_string(), "ours".to_string()));
    }

    use crate::test_helpers::{
        create_test_context, create_test_context_in_memory,
        create_test_context_with_storage_and_config, outage_storage, TestContext,
    };

    const RELEASE: &str = "com/example/team/lib/1.0";

    fn proxied(url: String) -> impl FnOnce(&mut crate::config::Config) {
        move |c| {
            c.maven.metadata_ttl = 0;
            c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
        }
    }

    async fn upstream(body: &str) -> MockServer {
        let up = MockServer::start().await;
        answer(&up, body).await;
        up
    }

    async fn answer(up: &MockServer, body: &str) {
        up.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(up)
            .await;
    }

    async fn asked(up: &MockServer) -> usize {
        up.received_requests().await.unwrap().len()
    }

    async fn get(ctx: &TestContext, file: &str) -> (StatusCode, String) {
        let r = send(&ctx.app, Method::GET, &format!("/maven2/{file}"), "").await;
        let status = r.status();
        let body = body_bytes(r).await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn put(ctx: &TestContext, file: &str, body: &str) -> StatusCode {
        send(
            &ctx.app,
            Method::PUT,
            &format!("/maven2/{file}"),
            body.to_string(),
        )
        .await
        .status()
    }

    /// Waits for a background cache write.
    async fn cached(ctx: &TestContext, file: &str) {
        let key = super::storage_key(file);
        for _ in 0..3000 {
            if ctx.state.storage.stat(&key).await.is_some() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{file} was not cached");
    }

    fn ok(body: &str) -> (StatusCode, String) {
        (StatusCode::OK, body.to_string())
    }

    async fn a_file_a_deployed_version_lacks_is_not_asked_of_the_upstream(
        ctx: TestContext,
        up: MockServer,
    ) {
        for dir in [DIR, RELEASE] {
            assert_eq!(
                put(&ctx, &format!("{dir}/lib.jar"), "ours").await,
                StatusCode::CREATED
            );
            for file in ["lib-sources.jar", "lib-sources.jar.sha1", "lib.pom"] {
                let (status, _) = get(&ctx, &format!("{dir}/{file}")).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{dir}/{file}");
            }
        }
        let (status, _) = get(&ctx, &format!("{DIR}/maven-metadata.xml")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(asked(&up).await, 0);
    }

    #[tokio::test]
    async fn a_missing_file_of_a_deployed_version_local() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        a_file_a_deployed_version_lacks_is_not_asked_of_the_upstream(ctx, up).await;
    }

    #[tokio::test]
    async fn a_missing_file_of_a_deployed_version_object_store() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_in_memory(proxied(up.uri()));
        a_file_a_deployed_version_lacks_is_not_asked_of_the_upstream(ctx, up).await;
    }

    /// The upstream's answer was under way when the version was deployed.
    async fn deploy_during_a_download(up_status: u16, file: &str, deployed: &str) {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(up_status)
                    .set_body_string("theirs")
                    .set_delay(std::time::Duration::from_millis(1500)),
            )
            .mount(&up)
            .await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let (got, status) = tokio::join!(get(&ctx, file), async {
            while asked(&up).await == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            put(&ctx, deployed, "ours").await
        });
        assert_eq!(status, StatusCode::CREATED);
        let want = if file == deployed {
            ok("ours")
        } else {
            (StatusCode::NOT_FOUND, String::new())
        };
        assert_eq!(got, want);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(get(&ctx, file).await, want);
        assert_eq!(get(&ctx, deployed).await, ok("ours"));
    }

    #[tokio::test]
    async fn a_deploy_during_a_download_wins() {
        let jar = format!("{RELEASE}/lib-1.0.jar");
        tokio::join!(
            deploy_during_a_download(200, &jar, &jar),
            deploy_during_a_download(500, &jar, &jar),
            deploy_during_a_download(404, &jar, &jar),
        );
    }

    #[tokio::test]
    async fn a_deploy_during_a_download_of_another_file_wins() {
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        let other = format!("{DIR}/lib-1.0-SNAPSHOT-sources.jar");
        deploy_during_a_download(200, &other, &jar).await;
    }

    #[tokio::test]
    async fn a_document_downloaded_during_a_deploy_is_not_stored() {
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        let document = format!("{DIR}/maven-metadata.xml");
        deploy_during_a_download(200, &document, &jar).await;
    }

    #[tokio::test]
    async fn a_deploy_of_the_upstreams_bytes_is_a_deploy() {
        let up = upstream("same").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        assert_eq!(get(&ctx, &jar).await, ok("same"));
        cached(&ctx, &jar).await;
        assert_eq!(put(&ctx, &jar, "same").await, StatusCode::CREATED);
        answer(&up, "changed").await;
        assert_eq!(get(&ctx, &jar).await, ok("same"));
    }

    #[tokio::test]
    async fn a_cached_snapshot_still_follows_the_upstream() {
        let up = upstream("one").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        assert_eq!(get(&ctx, &jar).await, ok("one"));
        cached(&ctx, &jar).await;
        answer(&up, "two").await;
        assert_eq!(get(&ctx, &jar).await, ok("two"));
    }

    #[tokio::test]
    async fn a_deploy_into_a_cached_version_leaves_none_of_the_cached_files() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let sources = format!("{RELEASE}/lib-1.0-sources.jar");
        let jar = format!("{RELEASE}/lib-1.0.jar");
        assert_eq!(get(&ctx, &sources).await, ok("theirs"));
        cached(&ctx, &sources).await;
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        assert_eq!(get(&ctx, &jar).await, ok("ours"));
        assert_eq!(get(&ctx, &sources).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_deployed_document_alone_makes_the_version_ours() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let document = format!("{DIR}/maven-metadata.xml");
        let ours = self::document("20260102.000000");
        assert_eq!(put(&ctx, &document, &ours).await, StatusCode::CREATED);
        assert_eq!(get(&ctx, &document).await, ok(&ours));
        let (status, _) = get(&ctx, &format!("{DIR}/lib-1.0-SNAPSHOT.jar")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(asked(&up).await, 0);
    }

    /// The first file of a version may be any of them: a checksum alone makes the version ours.
    #[tokio::test]
    async fn any_file_deployed_first_makes_the_version_ours() {
        for file in [
            format!("{DIR}/lib-1.0-SNAPSHOT.jar"),
            format!("{DIR}/lib-1.0-SNAPSHOT.jar.sha1"),
            format!("{DIR}/maven-metadata.xml"),
            format!("{DIR}/maven-metadata.xml.sha1"),
        ] {
            let ctx = create_test_context();
            assert_eq!(put(&ctx, &file, "x").await, StatusCode::CREATED);
            let (version, _) = super::version_of(&file).unwrap();
            let origin = version.origin(&ctx.state.storage).await.unwrap();
            assert_eq!(origin, super::Origin::Hosted, "{file}");
        }
    }

    /// The version may become NORA's own between the check of the upstream's answer and the
    /// write of its document: the write looks again.
    #[tokio::test]
    async fn an_upstream_document_is_not_written_into_a_deployed_version() {
        let ctx = create_test_context();
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        let path = format!("{DIR}/maven-metadata.xml");
        let theirs = document("20260101.000000");
        let merged = super::merge_and_cache_proxy_metadata(
            &ctx.state,
            "com/example/team/lib",
            "1.0-SNAPSHOT",
            &path,
            theirs.as_bytes(),
        )
        .await;
        assert!(merged.is_none());
        let stored = ctx.state.storage.stat(&super::storage_key(&path)).await;
        assert!(stored.is_none());
    }

    /// The checksums NORA stored for the upstream's document do not outlive it, in a version
    /// whose earlier files nothing is known of (nothing is removed there).
    #[tokio::test]
    async fn the_checksum_of_a_deployed_document_is_of_that_document() {
        use sha2::Digest;
        let theirs = document("20260101.000000");
        let up = upstream(&theirs).await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let jar = super::storage_key(&format!("{DIR}/lib-1.0-SNAPSHOT.jar"));
        ctx.state.storage.put(&jar, b"earlier").await.unwrap();
        let document = format!("{DIR}/maven-metadata.xml");
        assert_eq!(get(&ctx, &document).await, ok(&theirs));
        cached(&ctx, &format!("{document}.sha1")).await;
        let ours = self::document("20260102.000000");
        assert_eq!(put(&ctx, &document, &ours).await, StatusCode::CREATED);
        let want = hex::encode(sha1::Sha1::digest(ours.as_bytes()));
        assert_eq!(get(&ctx, &format!("{document}.sha1")).await, ok(&want));
        assert!(ctx.state.storage.stat(&jar).await.is_some());
    }

    #[tokio::test]
    async fn a_version_of_an_earlier_release_is_told_by_its_checksums() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        for (dir, sums, want) in [
            ("com/example/a/lib/1.0-SNAPSHOT", 4, "earlier"),
            ("com/example/b/lib/1.0-SNAPSHOT", 3, "theirs"),
            ("com/example/c/lib/1.0-SNAPSHOT", 0, "theirs"),
        ] {
            let file = format!("{dir}/lib-1.0-SNAPSHOT.jar");
            let key = super::storage_key(&file);
            ctx.state.storage.put(&key, b"earlier").await.unwrap();
            for suffix in ["md5", "sha1", "sha256", "sha512"].iter().take(sums) {
                let sum = format!("{key}.{suffix}");
                ctx.state.storage.put(&sum, b"0").await.unwrap();
            }
            assert_eq!(get(&ctx, &file).await, ok(want), "{sums} checksums");
            let (version, _) = super::version_of(&file).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert_ne!(
                version.origin(&ctx.state.storage).await.unwrap(),
                super::Origin::Cached,
                "a version that held files is never taken for a cached one"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_mark_stores_nothing_and_a_failed_read_asks_nobody() {
        let up = upstream("theirs").await;
        let (storage, outage) = outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, proxied(up.uri()));
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        outage.begin();
        outage.fail_writes_of(".hosted");
        assert_eq!(
            put(&ctx, &jar, "ours").await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        outage.end();
        assert!(ctx
            .state
            .storage
            .stat(&super::storage_key(&jar))
            .await
            .is_none());
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        outage.begin();
        outage.fail_reads_of(".hosted");
        assert_eq!(get(&ctx, &jar).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(asked(&up).await, 0);
    }

    /// A deploy that stopped after the mark, before the cached copies were gone.
    #[tokio::test]
    async fn an_unfinished_deploy_serves_nothing_and_the_next_one_finishes_it() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let jar = format!("{RELEASE}/lib-1.0.jar");
        let sources = format!("{RELEASE}/lib-1.0-sources.jar");
        for file in [&jar, &sources] {
            assert_eq!(get(&ctx, file).await, ok("theirs"));
            cached(&ctx, file).await;
        }
        let (version, _) = super::version_of(&jar).unwrap();
        version
            .set_mark(&ctx.state.storage, "hosted")
            .await
            .unwrap();
        pass(crate::registry::maven_origin::Settled::AT_MOST).await;
        for file in [&jar, &sources] {
            assert_eq!(get(&ctx, file).await.0, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        assert_eq!(get(&ctx, &jar).await, ok("ours"));
        assert_eq!(get(&ctx, &sources).await.0, StatusCode::NOT_FOUND);
    }

    /// A deploy that fails halfway is known at once in the process it failed in, however recently
    /// the marks told of none; one of another process (an import) is known once they are read again.
    #[tokio::test]
    async fn an_unfinished_deploy_is_known_however_recently_the_marks_were_read() {
        let up = upstream("theirs").await;
        let (storage, outage) = outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, proxied(up.uri()));
        let jar = format!("{RELEASE}/lib-1.0.jar");
        assert_eq!(get(&ctx, &jar).await, ok("theirs"));
        cached(&ctx, &jar).await;
        assert_eq!(get(&ctx, &jar).await, ok("theirs"));
        outage.fail_listings_of(&format!("maven/{RELEASE}/"));
        let sum = format!("{jar}.sha1");
        assert_eq!(
            put(&ctx, &sum, "0").await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        outage.end();
        for _ in 0..2 {
            assert_eq!(get(&ctx, &jar).await.0, StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        assert_eq!(get(&ctx, &jar).await, ok("ours"));

        let other = "com/example/team/lib/2.0/lib-2.0.jar";
        assert_eq!(get(&ctx, other).await, ok("theirs"));
        cached(&ctx, other).await;
        assert_eq!(get(&ctx, other).await, ok("theirs"));
        let (version, _) = super::version_of(other).unwrap();
        version
            .set_mark(&ctx.state.storage, "hosted")
            .await
            .unwrap();
        pass(crate::registry::maven_origin::Settled::AT_MOST).await;
        assert_eq!(get(&ctx, other).await.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    async fn pass(time: std::time::Duration) {
        tokio::time::pause();
        tokio::time::advance(time).await;
        tokio::time::resume();
    }

    /// A stored file that is fresh is answered with the same bytes whoever the version belongs to,
    /// so no listing of its directory is paid for, which on an object store costs more than the
    /// file. A stale one pays for it: an upstream is asked next, unless the version is ours.
    #[tokio::test]
    async fn a_fresh_stored_file_is_served_without_a_listing() {
        let up = upstream("theirs").await;
        let (storage, ops) = crate::test_helpers::op_counting_storage();
        let url = up.uri();
        let ctx = create_test_context_with_storage_and_config(storage, |c| {
            proxied(url)(c);
            c.maven.metadata_ttl = 3600;
        });
        let mut n = 0;
        for name in ["lib.jar", "lib.jar.sha1", "maven-metadata.xml"] {
            for snapshot in ["", "-SNAPSHOT"] {
                if snapshot.is_empty() && name == "maven-metadata.xml" {
                    continue;
                }
                for (mark, reads) in [(None, 2), (Some("hosted"), 2), (Some("cached"), 3)] {
                    n += 1;
                    let file = format!("com/example/team/lib/{n}{snapshot}/{name}");
                    let key = super::storage_key(&file);
                    ctx.state.storage.put(&key, b"stored").await.unwrap();
                    if let Some(mark) = mark {
                        let (dir, _) = super::version_of(&file).unwrap();
                        dir.set_mark(&ctx.state.storage, mark).await.unwrap();
                    }
                    // The marks are read for the first request and not for the ones that follow.
                    for reads in [reads, 1, 1] {
                        ops.reset();
                        assert_eq!(get(&ctx, &file).await, ok("stored"), "{file} {mark:?}");
                        let want = [("get", reads), ("stat", 1)].into();
                        assert_eq!(ops.snapshot(), want, "{file} {mark:?}");
                    }
                }
            }
        }
        assert_eq!(asked(&up).await, 0);
    }

    /// The bytes of a stored file cannot be read: whose the version is decides, and that was not
    /// asked while the file was expected to answer.
    #[tokio::test]
    async fn a_release_file_that_cannot_be_read_is_not_asked_of_the_upstream_when_ours() {
        for (marks, sums, status, asked_up) in [
            (&["hosted"][..], 0, StatusCode::SERVICE_UNAVAILABLE, 0),
            (&[], 4, StatusCode::SERVICE_UNAVAILABLE, 0),
            (&["hosted", "cached"], 0, StatusCode::SERVICE_UNAVAILABLE, 0),
            (&["cached"], 0, StatusCode::OK, 1),
        ] {
            let up = upstream("theirs").await;
            let (storage, outage) = outage_storage();
            let ctx = create_test_context_with_storage_and_config(storage, proxied(up.uri()));
            let jar = format!("{RELEASE}/lib-1.0.jar");
            let key = super::storage_key(&jar);
            ctx.state.storage.put(&key, b"stored").await.unwrap();
            for suffix in ["md5", "sha1", "sha256", "sha512"].iter().take(sums) {
                let sum = format!("{key}.{suffix}");
                ctx.state.storage.put(&sum, b"0").await.unwrap();
            }
            let (version, _) = super::version_of(&jar).unwrap();
            for mark in marks {
                version.set_mark(&ctx.state.storage, mark).await.unwrap();
            }
            let case = format!("{marks:?}, {sums} checksums");
            // With a mark that cannot be read the deploy may be unfinished: the file, which can be
            // read, does not answer.
            outage.begin();
            outage.fail_reads_of(".cached");
            assert_eq!(
                get(&ctx, &jar).await.0,
                StatusCode::SERVICE_UNAVAILABLE,
                "{case}"
            );
            outage.end();
            outage.begin();
            outage.fail_reads_of("lib-1.0.jar");
            assert_eq!(get(&ctx, &jar).await.0, status, "{case}");
            assert_eq!(asked(&up).await, asked_up, "{case}");
            // A mark that cannot be read tells nothing: neither the file nor an upstream answers.
            for mark in [".hosted", ".cached"] {
                outage.fail_reads_of(mark);
                assert_eq!(
                    get(&ctx, &jar).await.0,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{case}, {mark}"
                );
                assert_eq!(asked(&up).await, asked_up, "{case}, {mark}");
            }
        }
    }

    /// The document of `com.example.team:lib:1.0-SNAPSHOT` belongs to `lib`, whatever its path
    /// reads like: the scope that admits the version's files admits it, and no other does.
    #[tokio::test]
    async fn a_snapshot_document_needs_the_scope_of_its_artifact() {
        use crate::auth::NamespaceAuthority;
        use axum::extract::{Path, State};
        let document = format!("{DIR}/maven-metadata.xml");
        for (scope, want) in [
            ("com/example/team/lib/*", StatusCode::FORBIDDEN),
            ("com/example/team/lib/**/x", StatusCode::FORBIDDEN),
            ("com/example/team/lib", StatusCode::CREATED),
            ("com/example/team/*", StatusCode::CREATED),
            ("com/example/**", StatusCode::CREATED),
        ] {
            let ctx = create_test_context();
            let scoped = NamespaceAuthority::from_oidc_scope(
                "ci",
                &[scope.to_string()],
                crate::config::ScopeEnforcement::Enforce,
            );
            for file in [
                format!("{DIR}/lib-1.0-SNAPSHOT.jar"),
                document.clone(),
                format!("{document}.sha1"),
            ] {
                let got = super::upload(
                    State(ctx.state.clone()),
                    Path(file.clone()),
                    axum::Extension(scoped.clone()),
                    None,
                    axum::body::Bytes::from(self::document("20260102.000000")),
                )
                .await;
                assert_eq!(got.status(), want, "{scope}: {file}");
            }
            let (version, _) = super::version_of(&document).unwrap();
            let origin = version.origin(&ctx.state.storage).await.unwrap();
            let refused = want == StatusCode::FORBIDDEN;
            assert_eq!(origin == super::Origin::Empty, refused, "{scope}");
        }
    }

    /// A deploy takes the place of the very file that was cached, not only of the files beside
    /// it; the deployed release is immutable from then on.
    #[tokio::test]
    async fn a_deploy_takes_the_place_of_the_cached_file_once() {
        let up = upstream("theirs").await;
        let ctx = create_test_context_with_config(proxied(up.uri()));
        let jar = format!("{RELEASE}/lib-1.0.jar");
        assert_eq!(get(&ctx, &jar).await, ok("theirs"));
        cached(&ctx, &jar).await;
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        assert_eq!(get(&ctx, &jar).await, ok("ours"));
        assert_eq!(put(&ctx, &jar, "again").await, StatusCode::CONFLICT);
        assert_eq!(get(&ctx, &jar).await, ok("ours"));
    }

    /// Two files of one cached version imported at once: what the first stored is not taken for
    /// a cached copy by the second.
    #[tokio::test]
    async fn files_imported_together_into_a_cached_version_all_stay() {
        let (storage, outage) = outage_storage();
        let jar = super::storage_key(&format!("{RELEASE}/lib-1.0.jar"));
        let pom = super::storage_key(&format!("{RELEASE}/lib-1.0.pom"));
        let old = super::storage_key(&format!("{RELEASE}/lib-1.0-sources.jar"));
        let (version, _) = super::version_of(&format!("{RELEASE}/lib-1.0.jar")).unwrap();
        version.admit(&storage).await.unwrap();
        storage.put(&old, b"theirs").await.unwrap();

        let held = outage.hold_write_of(".hosted", b"1.0");
        let claims = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let import = |key: String| {
            let (storage, claims) = (storage.clone(), claims.clone());
            async move {
                super::claim_imported(&storage, &claims, &key)
                    .await
                    .unwrap();
                storage.put(&key, b"ours").await.unwrap();
            }
        };
        let second = tokio::spawn(import(pom.clone()));
        let deadline = std::time::Duration::from_secs(60);
        tokio::time::timeout(deadline, held.reached())
            .await
            .expect("the second import never marked the version");
        let first = tokio::spawn(import(jar.clone()));
        // The first either finishes while the second is held or waits for it.
        for _ in 0..50_000 {
            if first.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        held.release();
        first.await.unwrap();
        second.await.unwrap();
        for key in [&jar, &pom] {
            assert!(storage.stat(key).await.is_some(), "{key} is gone");
        }
        assert!(storage.stat(&old).await.is_none());
        assert_eq!(
            version.origin(&storage).await.unwrap(),
            super::Origin::Hosted
        );
    }

    /// A checksum computed from a stored file passes the checks of that file.
    #[tokio::test]
    async fn a_computed_checksum_passes_the_checks_of_its_file() {
        use sha2::Digest;
        let sum = hex::encode(sha2::Sha256::digest(b"ours"));
        for (rule, pin, want) in [
            ("none", "", StatusCode::OK),
            ("quarantine", "", StatusCode::FORBIDDEN),
            ("integrity", sum.as_str(), StatusCode::OK),
            ("integrity", &"0".repeat(64), StatusCode::FORBIDDEN),
        ] {
            let lists = tempfile::tempdir().unwrap();
            let allow = lists.path().join("allow.json");
            std::fs::write(
                &allow,
                serde_json::json!({"version": 1, "entries": [{
                    "registry": "maven", "name": "com.example.team:lib", "version": "1.0",
                    "integrity": format!("sha256:{pin}")}]})
                .to_string(),
            )
            .unwrap();
            let ctx = create_test_context_with_config(move |c| {
                c.maven.proxies = vec![MavenProxyEntry::Simple("http://127.0.0.1:1".into())];
                match rule {
                    "quarantine" => {
                        c.curation.quarantine =
                            Some(crate::digest_quarantine::QuarantineMode::Enforce);
                        c.curation.quarantine_ttl = Some("1h".to_string());
                    }
                    "integrity" => {
                        c.curation.mode = crate::config::CurationMode::Enforce;
                        c.curation.allowlist_path = Some(allow.display().to_string());
                    }
                    _ => {}
                }
            });
            let jar = format!("{RELEASE}/lib-1.0.jar");
            let key = super::storage_key(&jar);
            super::claim_imported(&ctx.state.storage, &tokio::sync::Mutex::new(()), &key)
                .await
                .unwrap();
            ctx.state.storage.put(&key, b"ours").await.unwrap();
            let (status, body) = get(&ctx, &format!("{jar}.sha256")).await;
            assert_eq!(status, want, "{rule} {pin}");
            if want == StatusCode::OK {
                assert_eq!(body, sum);
            }
            assert_eq!(get(&ctx, &jar).await.0, want, "{rule} {pin}, the file");
        }
    }

    thread_local! {
        /// The search of Maven Central, for the one test that answers it.
        pub(super) static CENTRAL: std::cell::RefCell<Option<String>> =
            const { std::cell::RefCell::new(None) };
    }

    /// A release deployed while NORA asks Central for the date of the upstream's copy is held from
    /// its deploy: the old date is not the deployed file's.
    #[tokio::test]
    async fn a_release_deployed_while_its_upstream_date_is_asked_is_held() {
        let up = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/solrsearch/select"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_secs(1))
                    .set_body_json(
                        serde_json::json!({"response": {"docs": [{"timestamp": 1_000_000_000_000_i64}]}}),
                    ),
            )
            .expect(1)
            .mount(&up)
            .await;
        CENTRAL.set(Some(up.uri()));
        let url = format!("{}/repo1.maven.org", up.uri());
        let ctx = create_test_context_with_config(|c| {
            proxied(url)(c);
            c.server.trust_upstream_dates = true;
            c.curation.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
            c.curation.quarantine_ttl = Some("1h".to_string());
        });
        let jar = format!("{RELEASE}/lib-1.0.jar");

        let ((status, _), deployed) = tokio::join!(get(&ctx, &jar), async {
            while asked(&up).await == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            put(&ctx, &jar, "ours").await
        });
        assert_eq!(deployed, StatusCode::CREATED);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(get(&ctx, &jar).await.0, StatusCode::FORBIDDEN);
    }

    /// A deploy refused because the release is stored changes nothing of whose the version is.
    #[tokio::test]
    async fn a_refused_deploy_does_not_make_the_version_ours() {
        let ctx = create_test_context_with_config(|c| c.maven.immutable_releases = true);
        let jar = format!("{RELEASE}/lib-1.0.jar");
        let key = super::storage_key(&jar);
        ctx.state.storage.put(&key, b"theirs").await.unwrap();
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CONFLICT);
        let (version, _) = super::version_of(&jar).unwrap();
        assert_eq!(
            version.origin(&ctx.state.storage).await.unwrap(),
            super::Origin::Unknown
        );
    }

    /// A file deployed while an upstream was asked for it is answered as the next request for it
    /// is: the pinned integrity and the quarantine hold for it too.
    #[tokio::test]
    async fn a_deploy_during_a_download_passes_the_same_checks() {
        for up_status in [200, 404] {
            for (rule, want) in [
                ("none", StatusCode::OK),
                ("quarantine", StatusCode::FORBIDDEN),
                ("integrity", StatusCode::FORBIDDEN),
            ] {
                let up = MockServer::start().await;
                Mock::given(method("GET"))
                    .respond_with(
                        ResponseTemplate::new(up_status)
                            .set_body_string("theirs")
                            .set_delay(std::time::Duration::from_millis(1000)),
                    )
                    .mount(&up)
                    .await;
                let lists = tempfile::tempdir().unwrap();
                let allow = lists.path().join("allow.json");
                std::fs::write(
                    &allow,
                    serde_json::json!({"version": 1, "entries": [{
                        "registry": "maven", "name": "com.example.team:lib", "version": "1.0",
                        "integrity": format!("sha256:{}", "0".repeat(64))}]})
                    .to_string(),
                )
                .unwrap();
                let url = up.uri();
                let ctx = create_test_context_with_config(move |c| {
                    c.maven.proxies = vec![MavenProxyEntry::Simple(url)];
                    match rule {
                        "quarantine" => {
                            c.curation.quarantine =
                                Some(crate::digest_quarantine::QuarantineMode::Enforce);
                            c.curation.quarantine_ttl = Some("1h".to_string());
                        }
                        "integrity" => {
                            c.curation.mode = crate::config::CurationMode::Enforce;
                            c.curation.allowlist_path = Some(allow.display().to_string());
                        }
                        _ => {}
                    }
                });
                let jar = format!("{RELEASE}/lib-1.0.jar");
                let (during, status) = tokio::join!(get(&ctx, &jar), async {
                    while asked(&up).await == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    put(&ctx, &jar, "ours").await
                });
                assert_eq!(status, StatusCode::CREATED);
                let after = get(&ctx, &jar).await;
                assert_eq!(after.0, want, "{rule}, next request");
                assert_eq!(during.0, want, "{rule}, upstream {up_status}");
            }
        }
    }

    #[tokio::test]
    async fn a_backup_and_a_migration_keep_whose_a_version_is() {
        let ctx = create_test_context();
        let jar = format!("{DIR}/lib-1.0-SNAPSHOT.jar");
        assert_eq!(put(&ctx, &jar, "ours").await, StatusCode::CREATED);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup.tar.gz");
        crate::backup::create_backup(&ctx.state.storage, &file)
            .await
            .unwrap();
        let restored = create_test_context();
        crate::backup::restore_backup(&restored.state.storage, &file)
            .await
            .unwrap();
        let (version, _) = super::version_of(&jar).unwrap();
        assert_eq!(
            version.origin(&restored.state.storage).await.unwrap(),
            super::Origin::Hosted
        );
        let moved = create_test_context();
        crate::migrate::migrate(
            &ctx.state.storage,
            &moved.state.storage,
            crate::migrate::MigrateOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            version.origin(&moved.state.storage).await.unwrap(),
            super::Origin::Hosted
        );
    }
}
