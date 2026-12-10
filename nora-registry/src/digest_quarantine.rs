// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Digest quarantine — first-seen tracking for proxy-fetched artifacts.
//!
//! Tracks when a content digest was first seen by NORA's proxy layer.
//! New digests can be held in quarantine for a configurable duration,
//! providing a time-based supply chain defense for registries that lack
//! upstream publish dates (e.g. Docker/OCI).
//!
//! Persistence: append-only JSONL file, compacted on startup via atomic rewrite.
//! Fail-open: corrupt or missing JSONL → empty store, all pulls pass.

use crate::datetime::now_unix;
use crate::log_redact::RecordedUrl;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::{error, info, warn};

use axum::http::{header, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};

/// Stale entry TTL: entries older than 90 days are pruned on startup.
const PRUNE_TTL_SECS: i64 = 90 * 24 * 3600;

// ============================================================================
// Quarantine Mode
// ============================================================================

/// Quarantine operating mode.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuarantineMode {
    /// Quarantine disabled (default).
    #[default]
    Off,
    /// Record + log, but don't block downloads.
    Observe,
    /// Block downloads for unknown/pending digests.
    Enforce,
}

impl std::fmt::Display for QuarantineMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => write!(f, "off"),
            Self::Observe => write!(f, "observe"),
            Self::Enforce => write!(f, "enforce"),
        }
    }
}

impl std::str::FromStr for QuarantineMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!(
                "unknown quarantine mode {:?} — valid values: off, observe, enforce",
                other
            )),
        }
    }
}

// ============================================================================
// Digest Entry
// ============================================================================

/// A single quarantine record persisted in JSONL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestEntry {
    /// Registry type (e.g. "docker").
    pub registry: String,
    /// Content digest (e.g. "sha256:abc123...").
    pub digest: String,
    /// Unix timestamp (seconds) when first seen by NORA.
    pub first_seen: i64,
    /// Upstream that provided the content (e.g. "registry-1.docker.io"), any userinfo in its
    /// URL masked as in the log, by its type.
    pub upstream: RecordedUrl,
}

// ============================================================================
// Quarantine Status
// ============================================================================

/// Result of checking a digest against the quarantine store.
#[derive(Debug, Clone, PartialEq)]
pub enum QuarantineStatus {
    /// Digest not seen before — just recorded.
    New,
    /// Digest known but still within quarantine window.
    Pending { remaining_secs: i64 },
    /// Digest has aged past the quarantine threshold.
    Mature,
}

impl QuarantineStatus {
    /// Value for the `X-Nora-Quarantine` response header.
    pub fn header_value(&self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Pending { .. } => "pending",
            Self::Mature => "mature",
        }
    }
}

// ============================================================================
// Digest Store
// ============================================================================

/// In-memory digest store backed by an append-only JSONL file.
///
/// Thread-safe via `parking_lot::RwLock`. Reads (check) take a shared lock,
/// writes (record) take an exclusive lock with double-check pattern.
pub struct DigestStore {
    entries: RwLock<HashMap<String, DigestEntry>>,
    ledger: Arc<Ledger>,
}

/// The append side of `quarantine.jsonl`: the one place entries are appended.
///
/// Appends take `state` for the whole write, so lines of different entries never
/// interleave whatever the filesystem does with concurrent `O_APPEND` writes; each
/// append is one `write_all` of whole lines. An entry whose append failed stays in
/// `unwritten` and is written ahead of the next append.
struct Ledger {
    path: PathBuf,
    state: Mutex<LedgerState>,
    /// Set while `state.unwritten` holds lines; read without the lock on every
    /// `record` and `check`, which then retry the append.
    has_unwritten: AtomicBool,
    /// A retry is already queued: one at a time, however many requests see `has_unwritten`.
    retry_queued: AtomicBool,
}

#[derive(Default)]
struct LedgerState {
    /// Lines (without the newline) not yet on disk because their append failed.
    unwritten: Vec<String>,
    /// The last append failed and may have left a torn line without its newline.
    torn: bool,
}

impl DigestStore {
    /// Load existing entries from JSONL, prune stale (>90d), compact file.
    ///
    /// Fail-open: corrupt lines are skipped, missing file → empty store. A line holding
    /// several entries (appends that met in versions before the ledger lock) yields each
    /// of them. The file is compacted only after it was read to the end: a read error
    /// leaves it as it is, so an I/O failure cannot erase entries it did not read.
    pub fn load(storage_path: &str) -> Self {
        let path = PathBuf::from(storage_path).join("quarantine.jsonl");
        let mut entries = HashMap::new();
        // Whether the file is known to end with a whole line: not after a failed read or
        // compaction, which may leave a torn last entry for the first append to end.
        let mut whole_lines = true;

        match File::open(&path) {
            Ok(file) => {
                let now = now_unix();
                let cutoff = now - PRUNE_TTL_SECS;
                let mut skipped = 0u32;
                let mut read_to_end = true;

                for raw in BufReader::new(file).split(b'\n') {
                    let raw = match raw {
                        Ok(raw) => raw,
                        Err(e) => {
                            error!(
                                path = %path.display(),
                                error = %e,
                                "Failed to read quarantine file, keeping it as it is (fail-open)"
                            );
                            read_to_end = false;
                            break;
                        }
                    };
                    if raw.trim_ascii().is_empty() {
                        continue;
                    }
                    let (found, damaged) = parse_ledger_line(&raw);
                    if damaged {
                        warn!(
                            recovered = found.len(),
                            "Skipping unparsable quarantine entry"
                        );
                        skipped += 1;
                    }
                    // A line written before the credential was masked is read masked,
                    // and loses it in the rewrite below.
                    for entry in found {
                        if entry.first_seen >= cutoff {
                            let key = format!("{}:{}", entry.registry, entry.digest);
                            entries.entry(key).or_insert(entry);
                        }
                    }
                }

                info!(
                    path = %path.display(),
                    entries = entries.len(),
                    skipped = skipped,
                    "Quarantine store loaded"
                );

                // Compact: atomic rewrite removes duplicates and pruned entries, and
                // puts every entry of a glued line on its own line.
                whole_lines = read_to_end && atomic_rewrite(&path, &entries);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                whole_lines = false;
                error!(
                    path = %path.display(),
                    error = %e,
                    "Failed to open quarantine file, starting empty and keeping it as it is (fail-open)"
                );
            }
        }

        Self {
            entries: RwLock::new(entries),
            ledger: Arc::new(Ledger::new(path, !whole_lines)),
        }
    }

    /// Create an empty store (for tests or when quarantine is off).
    pub fn empty(storage_path: &str) -> Self {
        let path = PathBuf::from(storage_path).join("quarantine.jsonl");
        Self {
            entries: RwLock::new(HashMap::new()),
            ledger: Arc::new(Ledger::new(path, false)),
        }
    }

    /// Record a proxy-fetched digest. Returns the entry (existing or new).
    ///
    /// Idempotent: if the digest already exists, the original entry is returned.
    /// New entries are appended to JSONL asynchronously.
    /// `first_seen` overrides the recorded first-seen timestamp with a trusted
    /// upstream release date (only when `server.trust_upstream_dates` is set and
    /// the registry caches one, #750); `None` uses NORA's own clock — the
    /// unspoofable default. SECURITY: a trusted date is upstream-supplied and
    /// spoofable, so it is opt-in via `trust_upstream_dates`.
    pub fn record(
        &self,
        registry: &str,
        digest: &str,
        upstream: &str,
        first_seen: Option<i64>,
    ) -> DigestEntry {
        let key = format!("{}:{}", registry, digest);

        self.ledger.retry_unwritten();
        // Fast path: read lock
        {
            let entries = self.entries.read();
            if let Some(entry) = entries.get(&key) {
                return entry.clone();
            }
        }

        // Slow path: write lock
        let mut entries = self.entries.write();
        // Double-check after acquiring write lock
        if let Some(entry) = entries.get(&key) {
            return entry.clone();
        }

        let entry = DigestEntry {
            registry: registry.to_string(),
            digest: digest.to_string(),
            first_seen: first_seen.unwrap_or_else(now_unix),
            upstream: RecordedUrl::new(upstream),
        };

        entries.insert(key, entry.clone());
        append_jsonl(&self.ledger, &entry);
        entry
    }

    // NOTE: the ledger records PROXY-fetched content only. Locally-pushed artifacts
    // are intentionally NOT recorded — the cooldown is a control on content arriving
    // from upstream, and the serve gate treats an unrecorded digest (`New`) as "serve".
    // A prior `record_trusted` matured local pushes here; it was removed because it
    // wrote the same key the proxy `check` reads, letting a local push set the
    // first-seen clock for a digest later fetched from upstream.

    /// Check quarantine status for a digest.
    #[must_use = "ignoring quarantine status may serve blocked artifacts"]
    pub fn check(&self, registry: &str, digest: &str, quarantine_secs: i64) -> QuarantineStatus {
        self.ledger.retry_unwritten();
        let key = format!("{}:{}", registry, digest);
        let entries = self.entries.read();

        match entries.get(&key) {
            None => QuarantineStatus::New,
            Some(entry) => {
                let age = now_unix() - entry.first_seen;
                if age >= quarantine_secs {
                    QuarantineStatus::Mature
                } else {
                    QuarantineStatus::Pending {
                        remaining_secs: quarantine_secs - age,
                    }
                }
            }
        }
    }

    /// Number of tracked digests.
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }
}

// ============================================================================
// Generic proxy quarantine gate
// ============================================================================
//
// Registry-agnostic generalization of the digest-quarantine wiring that
// previously lived only in the Docker handler. min-release-age cannot give a
// trustworthy release age on the proxy path (upstream dates are unsigned and
// spoofable, and several registries expose no date at all), so first-seen
// quarantine — keyed on the artifact's content digest and NORA's own clock — is
// the unspoofable supply-chain control that works for every proxy registry.

/// Resolve the effective quarantine `(mode, ttl_secs)` from the global curation
/// config. Returns `(Off, 0)` when disabled. Per-registry overrides can be
/// layered on top later; the proxy gate uses the global setting for now.
pub fn resolve_global(mode: Option<&QuarantineMode>, ttl: Option<&str>) -> (QuarantineMode, i64) {
    let mode = mode.cloned().unwrap_or(QuarantineMode::Off);
    if matches!(mode, QuarantineMode::Off) {
        return (QuarantineMode::Off, 0);
    }
    // Config validation refuses a TTL that does not parse (#1099); the default only
    // covers a config built without it.
    let secs = crate::curation::parse_duration(ttl.unwrap_or("14d")).unwrap_or(14 * 86400);
    (mode, secs)
}

/// Post-fetch / pre-serve quarantine gate for a proxy-fetched artifact.
///
/// Records the artifact's content digest as first-seen, then checks maturity.
/// Returns `Some(403)` to BLOCK (enforce mode, not yet mature), `None` to serve.
/// In observe mode it logs but never blocks. Idempotent: `record` preserves the
/// earliest `first_seen`, so calling this on every request (proxy fetch or cache
/// hit) is safe and the quarantine clock does not reset.
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
pub fn proxy_gate(
    store: &DigestStore,
    registry: &str,
    bytes: &[u8],
    mode: &QuarantineMode,
    quarantine_secs: i64,
    upstream: &str,
) -> Option<Response> {
    proxy_gate_dated(
        store,
        registry,
        bytes,
        mode,
        quarantine_secs,
        upstream,
        None,
    )
}

/// The first-seen a proxy handler gives [`proxy_gate_dated`]: its release date, only when upstream
/// dates are trusted (#750). Without trust a handler's date is NORA's cache-age of a metadata file —
/// when NORA last wrote a listing, not when it first fetched these bytes — and taken as first-seen
/// it would let a file fetched now pass as mature, so the quarantine keeps its own clock.
pub fn first_seen_seed(trust_upstream_dates: bool, release_date: Option<i64>) -> Option<i64> {
    release_date.filter(|_| trust_upstream_dates)
}

/// Like [`proxy_gate`], but seeds the first-seen clock from a trusted upstream
/// release date (#750). When `trusted_first_seen` is `Some` — only when
/// `server.trust_upstream_dates` is set and the registry caches a date — an
/// artifact whose release date is already older than the TTL matures
/// immediately, so a provably-old package is not held as "new to this mirror".
/// `None` falls back to NORA's own clock (the unspoofable default).
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
pub fn proxy_gate_dated(
    store: &DigestStore,
    registry: &str,
    bytes: &[u8],
    mode: &QuarantineMode,
    quarantine_secs: i64,
    upstream: &str,
    trusted_first_seen: Option<i64>,
) -> Option<Response> {
    if matches!(mode, QuarantineMode::Off) {
        return None;
    }
    use sha2::Digest;
    proxy_gate_sha256(
        store,
        registry,
        &hex::encode(sha2::Sha256::digest(bytes)),
        mode,
        quarantine_secs,
        upstream,
        trusted_first_seen,
    )
}

#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
pub fn proxy_gate_sha256(
    store: &DigestStore,
    registry: &str,
    sha256: &str,
    mode: &QuarantineMode,
    quarantine_secs: i64,
    upstream: &str,
    trusted_first_seen: Option<i64>,
) -> Option<Response> {
    if matches!(mode, QuarantineMode::Off) {
        return None;
    }
    let digest = format!("sha256:{sha256}");
    store.record(registry, &digest, upstream, trusted_first_seen);
    let status = store.check(registry, &digest, quarantine_secs);
    if matches!(status, QuarantineStatus::Mature) {
        return None;
    }
    // Operator-facing signal: previously a held artifact was visible only in this
    // WARN line. The metric lets the operator alert/graph on it, and the log + the
    // 403 now name the responsible policy (registry + quarantine_ttl + remaining).
    let outcome = if matches!(mode, QuarantineMode::Enforce) {
        "blocked"
    } else {
        "observed"
    };
    crate::metrics::QUARANTINE_HOLDS_TOTAL
        .with_label_values(&[registry, outcome])
        .inc();
    warn!(
        registry = %registry,
        digest = %digest,
        status = %status.header_value(),
        mode = %mode,
        quarantine_ttl_secs = quarantine_secs,
        "quarantine: proxy artifact held by registry policy"
    );
    if matches!(mode, QuarantineMode::Enforce) {
        Some(quarantine_forbidden(
            registry,
            &digest,
            &status,
            quarantine_secs,
        ))
    } else {
        None
    }
}

/// Build a generic 403 for a quarantined proxy artifact (non-Docker shape).
///
/// Names the responsible policy (`registry` + `quarantine_ttl_secs` + how much
/// longer the hold lasts) so the client — and an operator reading the body — can
/// tell WHY it was held, not just that it was.
fn quarantine_forbidden(
    registry: &str,
    digest: &str,
    status: &QuarantineStatus,
    quarantine_secs: i64,
) -> Response {
    let remaining = match status {
        QuarantineStatus::New => quarantine_secs,
        QuarantineStatus::Pending { remaining_secs } => *remaining_secs,
        QuarantineStatus::Mature => 0,
    };
    let quarantine_until = now_unix() + remaining;
    let body = serde_json::json!({
        "error": "quarantine",
        "message": format!(
            "held by quarantine policy on registry '{}': artifact must age past the quarantine window before it is served",
            registry
        ),
        "detail": {
            "registry": registry,
            "digest": digest,
            "policy": {
                "control": "quarantine",
                "quarantine_ttl_secs": quarantine_secs,
            },
            "quarantine_until": quarantine_until,
            "remaining_secs": remaining,
        }
    });
    (
        StatusCode::FORBIDDEN,
        [
            (
                HeaderName::from_static("x-nora-quarantine"),
                status.header_value(),
            ),
            (header::CONTENT_TYPE, "application/json"),
        ],
        body.to_string(),
    )
        .into_response()
}

// ============================================================================
// JSONL I/O helpers
// ============================================================================

/// Append a single entry to the JSONL file (async via spawn_blocking).
fn append_jsonl(ledger: &Arc<Ledger>, entry: &DigestEntry) {
    let json = match serde_json::to_string(entry) {
        Ok(j) => j,
        Err(_) => return,
    };
    let ledger = Arc::clone(ledger);
    tokio::task::spawn_blocking(move || ledger.append(Some(json)));
}

impl Ledger {
    /// `torn`: the file may end in a torn entry, so the first append starts a new line.
    fn new(path: PathBuf, torn: bool) -> Self {
        Self {
            path,
            state: Mutex::new(LedgerState {
                unwritten: Vec::new(),
                torn,
            }),
            has_unwritten: AtomicBool::new(false),
            retry_queued: AtomicBool::new(false),
        }
    }

    /// Retry the lines a failed append left unwritten, without waiting for the next new
    /// entry: a digest already in memory is not appended again, so its own retry must not
    /// depend on another digest arriving before the next restart.
    fn retry_unwritten(self: &Arc<Self>) {
        if !self.has_unwritten.load(Ordering::Acquire) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .retry_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let ledger = Arc::clone(self);
        runtime.spawn_blocking(move || ledger.append(None));
    }

    /// Append `json` as one line, after any lines a failed append left unwritten. `None`
    /// is a queued retry of those lines alone.
    fn append(&self, json: Option<String>) {
        let mut state = self.state.lock();
        if json.is_none() {
            // Cleared under the lock and before the attempt: a request that comes while it
            // runs, or after it fails, queues the next one, and at most one waits for the lock.
            self.retry_queued.store(false, Ordering::Release);
        }
        state.unwritten.extend(json);
        if state.unwritten.is_empty() {
            return;
        }
        let mut buf = String::new();
        if state.torn {
            // End a torn line, so the entries written now start on their own line.
            buf.push('\n');
        }
        for line in &state.unwritten {
            buf.push_str(line);
            buf.push('\n');
        }
        let written = self
            .path
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
            })
            .and_then(|mut file| file.write_all(buf.as_bytes()));
        match written {
            Ok(()) => {
                state.unwritten.clear();
                state.torn = false;
                self.has_unwritten.store(false, Ordering::Release);
            }
            Err(e) => {
                state.torn = true;
                self.has_unwritten.store(true, Ordering::Release);
                error!(
                    path = %self.path.display(),
                    error = %e,
                    unwritten = state.unwritten.len(),
                    "Failed to append quarantine entry, keeping it for the next append (fail-open)"
                );
            }
        }
    }
}

/// Every entry in one ledger line, and whether the line held anything else.
///
/// A line normally holds one entry. Versions before the ledger lock could write two
/// appends into one line, and a failed append can leave a torn entry with the next
/// one stuck to it; each whole entry in such a line is read from the `{` it starts
/// at. Inside a JSON string a quote is escaped, so no entry is read out of a value.
/// The line is read as bytes: bytes of a torn append that are not UTF-8 cost only the
/// entry they are in, and an entry with such bytes in a field is not read at all.
fn parse_ledger_line(line: &[u8]) -> (Vec<DigestEntry>, bool) {
    if let Ok(entry) = serde_json::from_slice::<DigestEntry>(line) {
        return (vec![entry], false);
    }
    let mut found = Vec::new();
    let mut damaged = false;
    let mut pos = 0;
    while let Some(offset) = line[pos..].iter().position(|b| *b == b'{') {
        let start = pos + offset;
        damaged |= !line[pos..start].trim_ascii().is_empty();
        let mut stream = serde_json::Deserializer::from_slice(&line[start..]).into_iter();
        match stream.next() {
            Some(Ok(entry)) => {
                found.push(entry);
                pos = start + stream.byte_offset();
            }
            _ => {
                damaged = true;
                pos = start + 1;
            }
        }
    }
    damaged |= !line[pos..].trim_ascii().is_empty();
    (found, damaged)
}

/// Rewrite JSONL atomically: write temp file → fsync → rename.
///
/// Crash-safe: a failed write leaves the old file intact. Returns whether the file now
/// holds only whole lines (rewritten or removed).
fn atomic_rewrite(path: &Path, entries: &HashMap<String, DigestEntry>) -> bool {
    if entries.is_empty() {
        return match fs::remove_file(path) {
            Ok(()) => true,
            Err(e) => e.kind() == ErrorKind::NotFound,
        };
    }

    let tmp_path = path.with_extension("jsonl.tmp");

    match File::create(&tmp_path) {
        Ok(mut file) => {
            let mut buf = String::new();
            for entry in entries.values() {
                if let Ok(json) = serde_json::to_string(entry) {
                    buf.push_str(&json);
                    buf.push('\n');
                }
            }
            if file.write_all(buf.as_bytes()).is_ok() && file.sync_all().is_ok() {
                match fs::rename(&tmp_path, path) {
                    Ok(()) => return true,
                    Err(e) => {
                        error!(error = %e, "Failed to rename quarantine temp file");
                        let _ = fs::remove_file(&tmp_path);
                    }
                }
            } else {
                error!("Failed to write quarantine temp file, keeping the ledger as it is");
                let _ = fs::remove_file(&tmp_path);
            }
        }
        Err(e) => {
            error!(error = %e, "Failed to create quarantine temp file");
        }
    }
    false
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use tempfile::TempDir;

    #[test]
    fn test_quarantine_mode_from_str() {
        assert_eq!(
            "off".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Off
        );
        assert_eq!(
            "observe".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Observe
        );
        assert_eq!(
            "enforce".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Enforce
        );
        // Case insensitive
        assert_eq!(
            "OBSERVE".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Observe
        );
        assert_eq!(
            "ENFORCE".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Enforce
        );
        assert_eq!(
            "Off".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Off
        );
    }

    #[test]
    fn test_quarantine_mode_rejects_invalid() {
        assert!("anything".parse::<QuarantineMode>().is_err());
        assert!("eforce".parse::<QuarantineMode>().is_err());
        assert!("enabled".parse::<QuarantineMode>().is_err());
        assert!("on".parse::<QuarantineMode>().is_err());
        assert!("".parse::<QuarantineMode>().is_err());
        // Error message includes valid values
        let err = "typo".parse::<QuarantineMode>().unwrap_err();
        assert!(err.contains("off"), "error should list valid values: {err}");
        assert!(
            err.contains("observe"),
            "error should list valid values: {err}"
        );
        assert!(
            err.contains("enforce"),
            "error should list valid values: {err}"
        );
    }

    #[test]
    fn test_quarantine_mode_display_roundtrip() {
        for mode in [
            QuarantineMode::Off,
            QuarantineMode::Observe,
            QuarantineMode::Enforce,
        ] {
            let s = mode.to_string();
            let parsed: QuarantineMode = s.parse().unwrap();
            assert_eq!(mode, parsed);
        }
    }

    #[test]
    fn test_quarantine_mode_default_is_off() {
        assert_eq!(QuarantineMode::default(), QuarantineMode::Off);
    }

    #[test]
    fn test_check_unknown_digest_is_new() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());

        let status = store.check("docker", "sha256:abc123", 86400);
        assert_eq!(status, QuarantineStatus::New);
    }

    #[tokio::test]
    async fn test_record_then_check_pending() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());

        store.record("docker", "sha256:abc123", "registry-1.docker.io", None);

        let status = store.check("docker", "sha256:abc123", 86400);
        match status {
            QuarantineStatus::Pending { remaining_secs } => {
                assert!(remaining_secs > 0);
                assert!(remaining_secs <= 86400);
            }
            other => panic!("Expected Pending, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_record_then_check_mature_zero_ttl() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());

        store.record("docker", "sha256:abc123", "registry-1.docker.io", None);

        // TTL=0 → immediately mature
        let status = store.check("docker", "sha256:abc123", 0);
        assert_eq!(status, QuarantineStatus::Mature);
    }

    #[tokio::test]
    async fn test_unrecorded_digest_is_new() {
        // The ledger tracks proxy-fetched content only. A digest that was never
        // proxy-recorded (e.g. a locally-pushed artifact, which is deliberately not
        // recorded) reads as `New`. The cache-serve gate treats `New` as "serve" and
        // blocks only `Pending`, so a local push is served and can never set the
        // first-seen clock for — or mature — a digest on the proxy path.
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());

        let status = store.check("docker", "sha256:never_seen", 86400);
        assert_eq!(status, QuarantineStatus::New);
    }

    #[tokio::test]
    async fn test_record_idempotent() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());

        let entry1 = store.record("docker", "sha256:abc", "upstream1", None);
        let entry2 = store.record("docker", "sha256:abc", "upstream2", None);

        assert_eq!(entry1.first_seen, entry2.first_seen);
        assert_eq!(entry1.upstream, entry2.upstream);
        assert_eq!(store.len(), 1);
    }

    /// An upstream configured with a credential is written down without it, in memory and in
    /// the ledger file; the rest of its URL is kept.
    #[tokio::test]
    async fn the_ledger_names_an_upstream_without_its_credential() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());
        let entry = store.record(
            "npm",
            "sha256:abc",
            "https://ci-user:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz?x=1",
            None,
        );
        let named = "https://***@npm.example/pkg/-/pkg-1.0.0.tgz?x=1";
        assert_eq!(entry.upstream.as_str(), named);
        let ledger = tmp.path().join("quarantine.jsonl");
        let mut written = String::new();
        for _ in 0..100 {
            written = std::fs::read_to_string(&ledger).unwrap_or_default();
            if !written.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(written.contains(named), "{written}");
        assert!(
            !written.contains("s3cret") && !written.contains("ci-user"),
            "{written}"
        );
        let reloaded = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(reloaded.len(), 1);
    }

    /// A ledger written before the credential was masked loses it on the next start: loading
    /// rewrites the file.
    #[test]
    fn a_credential_already_in_the_ledger_is_masked_on_load() {
        let tmp = TempDir::new().unwrap();
        let ledger = tmp.path().join("quarantine.jsonl");
        let line = serde_json::json!({
            "registry": "npm", "digest": "sha256:abc", "first_seen": now_unix(),
            "upstream": "https://ci-user:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz",
        });
        std::fs::write(&ledger, format!("{line}\n")).unwrap();
        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 1);
        let written = std::fs::read_to_string(&ledger).unwrap();
        assert!(
            written.contains("https://***@npm.example/pkg/-/pkg-1.0.0.tgz"),
            "{written}"
        );
        assert!(
            !written.contains("s3cret") && !written.contains("ci-user"),
            "{written}"
        );
    }

    #[tokio::test]
    async fn test_registry_isolation() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());

        store.record("docker", "sha256:abc", "docker-upstream", None);
        store.record("npm", "sha256:abc", "npmjs.org", None);

        assert_eq!(store.len(), 2);
    }

    #[tokio::test]
    async fn test_trusted_first_seen_matures_old_release() {
        // #750: when a trusted upstream release date is supplied, the artifact's
        // first_seen is that date — so a package released long ago is immediately
        // Mature (served), not held as "new to this mirror".
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());
        let two_years_ago = now_unix() - 2 * 365 * 86400;

        store.record(
            "pypi",
            "sha256:old",
            "files.pythonhosted.org",
            Some(two_years_ago),
        );
        // 14-day TTL: a 2-year-old release is well past it.
        assert_eq!(
            store.check("pypi", "sha256:old", 14 * 86400),
            QuarantineStatus::Mature
        );

        // A freshly-released artifact (date = now) is still held.
        store.record(
            "pypi",
            "sha256:fresh",
            "files.pythonhosted.org",
            Some(now_unix()),
        );
        assert!(matches!(
            store.check("pypi", "sha256:fresh", 14 * 86400),
            QuarantineStatus::Pending { .. }
        ));

        assert_eq!(store.len(), 2);
    }

    #[test]
    fn test_persistence_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().to_str().unwrap();
        let jsonl_path = tmp.path().join("quarantine.jsonl");

        // Write JSONL directly (bypass async spawn_blocking in record())
        let now = now_unix();
        let entries = [
            DigestEntry {
                registry: "docker".into(),
                digest: "sha256:aaa".into(),
                first_seen: now,
                upstream: "upstream1".into(),
            },
            DigestEntry {
                registry: "docker".into(),
                digest: "sha256:bbb".into(),
                first_seen: now,
                upstream: "upstream2".into(),
            },
        ];
        {
            let mut file = std::fs::File::create(&jsonl_path).unwrap();
            for e in &entries {
                writeln!(file, "{}", serde_json::to_string(e).unwrap()).unwrap();
            }
            file.flush().unwrap();
        }

        let store = DigestStore::load(path);
        assert_eq!(store.len(), 2);

        let status = store.check("docker", "sha256:aaa", 86400);
        assert!(matches!(status, QuarantineStatus::Pending { .. }));
    }

    #[test]
    fn test_load_empty_dir() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn test_load_corrupt_file_fail_open() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let valid = serde_json::json!({
            "registry": "docker",
            "digest": "sha256:good",
            "first_seen": now,
            "upstream": "up"
        });
        std::fs::write(&path, format!("not json\n{}\ngarbage\n", valid)).unwrap();

        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn test_prune_stale_entries() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let old_ts = now - (91 * 24 * 3600); // 91 days — stale
        let fresh_ts = now - (10 * 24 * 3600); // 10 days — kept

        let old = serde_json::json!({
            "registry": "docker", "digest": "sha256:old",
            "first_seen": old_ts, "upstream": "up"
        });
        let fresh = serde_json::json!({
            "registry": "docker", "digest": "sha256:fresh",
            "first_seen": fresh_ts, "upstream": "up"
        });
        std::fs::write(&path, format!("{}\n{}\n", old, fresh)).unwrap();

        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 1);

        assert!(matches!(
            store.check("docker", "sha256:fresh", 86400),
            QuarantineStatus::Mature
        ));
        assert_eq!(
            store.check("docker", "sha256:old", 86400),
            QuarantineStatus::New
        );
    }

    #[test]
    fn test_quarantine_status_header_values() {
        assert_eq!(QuarantineStatus::New.header_value(), "new");
        assert_eq!(
            QuarantineStatus::Pending {
                remaining_secs: 100
            }
            .header_value(),
            "pending"
        );
        assert_eq!(QuarantineStatus::Mature.header_value(), "mature");
    }

    #[test]
    fn test_atomic_rewrite_compacts_duplicates() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let entry = serde_json::json!({
            "registry": "docker", "digest": "sha256:dup",
            "first_seen": now, "upstream": "up"
        });
        std::fs::write(&path, format!("{}\n{}\n{}\n", entry, entry, entry)).unwrap();

        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 1);

        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 1);
    }

    #[test]
    fn test_empty_store_is_empty() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(tmp.path().to_str().unwrap());
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn test_digest_entry_serialization() {
        let entry = DigestEntry {
            registry: "docker".to_string(),
            digest: "sha256:abc".to_string(),
            first_seen: 1700000000,
            upstream: "registry-1.docker.io".into(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"registry\":\"docker\""));
        assert!(json.contains("\"first_seen\":1700000000"));

        let parsed: DigestEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.digest, "sha256:abc");
    }

    /// Every line of an old ledger loses its credential on load, not only the first: the
    /// rewrite keeps none of the users or passwords any line carried.
    #[test]
    fn every_credential_already_in_the_ledger_is_masked_on_load() {
        let tmp = TempDir::new().unwrap();
        let ledger = tmp.path().join("quarantine.jsonl");
        let now = now_unix();
        let mut text = String::new();
        for (digest, user) in [("sha256:aaa", "first-user"), ("sha256:bbb", "second-user")] {
            let line = serde_json::json!({
                "registry": "npm", "digest": digest, "first_seen": now,
                "upstream": format!("https://{user}:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz"),
            });
            text.push_str(&format!("{line}\n"));
        }
        std::fs::write(&ledger, text).unwrap();
        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 2);
        let written = std::fs::read_to_string(&ledger).unwrap();
        assert!(!written.contains("s3cret"), "{written}");
        assert!(!written.contains("-user"), "{written}");
    }
    /// Each line of a ledger is loaded as the log has its URL, whatever the lines around it
    /// hold: userinfo masked up to its last `@`, a URL without userinfo kept as it is; the
    /// rewritten file and a new record alike.
    #[tokio::test]
    async fn every_ledger_line_is_loaded_with_its_upstream_masked() {
        let rows = [
            (
                "sha256:a1",
                "https://ci-user:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz",
                "https://***@npm.example/pkg/-/pkg-1.0.0.tgz",
            ),
            (
                "sha256:a2",
                "https://npm.example/pkg/-/pkg-2.0.0.tgz",
                "https://npm.example/pkg/-/pkg-2.0.0.tgz",
            ),
            (
                "sha256:a3",
                "https://ci-user:p@ss@w0rd@npm.example/pkg",
                "https://***@npm.example/pkg",
            ),
            ("sha256:a4", "registry-1.docker.io", "registry-1.docker.io"),
            (
                "sha256:a5",
                "http://only-user@127.0.0.1:4873/pkg",
                "http://***@127.0.0.1:4873/pkg",
            ),
            (
                "sha256:a6",
                "https://second:s3cret@npm.example/x?q=a@b",
                "https://***@npm.example/x?q=a@b",
            ),
        ];
        let secrets = ["s3cret", "ci-user", "p@ss", "w0rd", "only-user", "second"];
        let now = now_unix();
        for reversed in [false, true] {
            let mut lines: Vec<_> = rows.iter().collect();
            if reversed {
                lines.reverse();
            }
            let tmp = TempDir::new().unwrap();
            let ledger = tmp.path().join("quarantine.jsonl");
            let text: String = lines
                .iter()
                .map(|(digest, upstream, _)| {
                    let line = serde_json::json!({
                        "registry": "npm", "digest": digest, "first_seen": now,
                        "upstream": upstream,
                    });
                    format!("{line}\n")
                })
                .collect();
            std::fs::write(&ledger, text).unwrap();
            let store = DigestStore::load(tmp.path().to_str().unwrap());
            assert_eq!(store.len(), rows.len());
            for (digest, upstream, recorded) in rows {
                // A digest already recorded answers its entry as loaded.
                let entry = store.record("npm", digest, "unused", None);
                assert_eq!(
                    entry.upstream.as_str(),
                    recorded,
                    "{upstream}, reversed: {reversed}"
                );
            }
            let written = std::fs::read_to_string(&ledger).unwrap();
            for secret in secrets {
                assert!(!written.contains(secret), "{secret} in {written}");
            }
            for (_, upstream, _) in rows {
                let entry = store.record("npm", &format!("new:{upstream}"), upstream, None);
                for secret in secrets {
                    assert!(!entry.upstream.as_str().contains(secret), "{entry:?}");
                }
            }
        }
    }
    /// Entries recorded at the same time from different requests all survive a restart:
    /// each is still held after the ledger is loaded again, with the first-seen it was
    /// recorded with, and every ledger line holds exactly one entry (what earlier versions
    /// read after a rollback).
    #[test]
    fn concurrent_records_all_survive_a_restart() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_str().unwrap().to_string();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .build()
            .unwrap();
        let store = Arc::new(DigestStore::empty(&root));
        let (threads, per_thread) = (16usize, 200usize);
        let digest = |t: usize, i: usize| format!("sha256:{:04}{i:060}", t % 8);
        let workers: Vec<_> = (0..threads)
            .map(|t| {
                let store = store.clone();
                let handle = rt.handle().clone();
                std::thread::spawn(move || {
                    let _guard = handle.enter();
                    // Two threads per digest set: the same key is recorded concurrently.
                    (0..per_thread)
                        .map(|i| {
                            let d = digest(t, i);
                            let e = store.record("npm", &d, "up", Some(now_unix() - i as i64));
                            (d, e.first_seen)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let recorded: HashMap<String, i64> = workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        let ledger = tmp.path().join("quarantine.jsonl");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let appended =
            |t: &str| t.matches("sha256:").count() >= recorded.len() && t.ends_with('\n');
        while !std::fs::read_to_string(&ledger).is_ok_and(|t| appended(&t)) {
            assert!(
                std::time::Instant::now() < deadline,
                "appends never finished"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(rt);
        let written = std::fs::read_to_string(&ledger).unwrap();
        let reloaded = DigestStore::load(&root);
        let entries = reloaded.entries.read();
        let lost: Vec<&String> = recorded
            .iter()
            .filter(|(d, first_seen)| {
                entries.get(&format!("npm:{d}")).map(|e| e.first_seen) != Some(**first_seen)
            })
            .map(|(d, _)| d)
            .collect();
        let lines: Vec<&str> = written.lines().collect();
        let not_one = lines
            .iter()
            .filter(|l| serde_json::from_str::<DigestEntry>(l).is_err())
            .count();
        assert!(
            lost.is_empty() && not_one == 0 && lines.len() == recorded.len(),
            "{} of {} entries lost or changed on reload, {} of {} lines not one entry; first lost: {:?}",
            lost.len(),
            recorded.len(),
            not_one,
            lines.len(),
            lost.first()
        );
    }

    /// A ledger line as the store writes it (fields in declaration order).
    fn ledger_line(digest: &str, first_seen: i64, upstream: &str) -> String {
        serde_json::to_string(&DigestEntry {
            registry: "docker".to_string(),
            digest: digest.to_string(),
            first_seen,
            upstream: RecordedUrl::new(upstream),
        })
        .unwrap()
    }

    /// A ledger line holding several entries — written by an earlier version when two appends
    /// met — yields all of them; a torn or damaged entry loses only itself.
    #[test]
    fn load_reads_every_entry_of_a_line_holding_several() {
        let now = now_unix();
        let (a, b, c) = (
            ledger_line("sha256:a", now - 10, "https://a.example"),
            ledger_line("sha256:b", now - 20, "https://b.example"),
            ledger_line("sha256:c", now - 30, "https://c.example"),
        );
        let quoted = ledger_line(
            "sha256:q",
            now - 40,
            r#"https://q.example/?x={"registry":"docker","digest":"sha256:z","first_seen":1,"upstream":"u"}"#,
        );
        // Keys in another order than the store writes them.
        let sorted = serde_json::json!({
            "upstream": "https://s.example", "first_seen": now - 50, "registry": "docker", "digest": "sha256:s",
        })
        .to_string();
        let torn_utf8 = [&a.as_bytes()[..a.len() / 2], &[0xe2, 0x82][..]].concat();
        let bad_byte_in_field = a.replacen("sha256:a", "sha256:\u{1}", 1).into_bytes();
        let bad_byte_in_field: Vec<u8> = bad_byte_in_field
            .into_iter()
            .map(|x| if x == 1 { 0xff } else { x })
            .collect();
        let bytes = |parts: &[&[u8]]| parts.concat();
        let n = b"\n".as_slice();
        let cases: Vec<(&str, Vec<u8>, Vec<&str>)> = vec![
            (
                "two in a line",
                bytes(&[a.as_bytes(), b.as_bytes(), n, n]),
                vec!["sha256:a", "sha256:b"],
            ),
            (
                "three in a line",
                bytes(&[a.as_bytes(), b.as_bytes(), c.as_bytes(), n, n, n]),
                vec!["sha256:a", "sha256:b", "sha256:c"],
            ),
            (
                "glued after a whole line",
                bytes(&[c.as_bytes(), n, a.as_bytes(), b.as_bytes(), n, n]),
                vec!["sha256:a", "sha256:b", "sha256:c"],
            ),
            (
                "torn last entry",
                bytes(&[a.as_bytes(), n, &b.as_bytes()[..b.len() / 2]]),
                vec!["sha256:a"],
            ),
            (
                "whole entry stuck to a torn one",
                bytes(&[
                    &a.as_bytes()[..a.len() / 2],
                    b.as_bytes(),
                    n,
                    c.as_bytes(),
                    n,
                ]),
                vec!["sha256:b", "sha256:c"],
            ),
            (
                "whole entry stuck to torn bytes that are not UTF-8",
                bytes(&[&torn_utf8, b.as_bytes(), n]),
                vec!["sha256:b"],
            ),
            (
                "whole entry followed by a torn one in the same line",
                bytes(&[b.as_bytes(), &c.as_bytes()[..c.len() / 2], n]),
                vec!["sha256:b"],
            ),
            (
                "a byte that is not UTF-8 inside a field",
                bytes(&[&bad_byte_in_field, n, b.as_bytes(), n]),
                vec!["sha256:b"],
            ),
            (
                "a line with no entry",
                bytes(&[b"not json", n, a.as_bytes(), n]),
                vec!["sha256:a"],
            ),
            (
                "marker inside a value",
                bytes(&[quoted.as_bytes(), n, a.as_bytes(), n]),
                vec!["sha256:a", "sha256:q"],
            ),
            (
                "marker inside a value of a glued line",
                bytes(&[a.as_bytes(), quoted.as_bytes(), n, n]),
                vec!["sha256:a", "sha256:q"],
            ),
            (
                "glued with keys in another order",
                bytes(&[a.as_bytes(), sorted.as_bytes(), n, n]),
                vec!["sha256:a", "sha256:s"],
            ),
        ];
        for (name, text, expected) in cases {
            let tmp = TempDir::new().unwrap();
            std::fs::write(tmp.path().join("quarantine.jsonl"), &text).unwrap();
            let store = DigestStore::load(tmp.path().to_str().unwrap());
            let entries = store.entries.read();
            let mut loaded: Vec<&str> = entries.values().map(|e| e.digest.as_str()).collect();
            loaded.sort_unstable();
            assert_eq!(
                loaded,
                expected,
                "{name}: {}",
                String::from_utf8_lossy(&text)
            );
            for entry in entries.values() {
                let original: DigestEntry = [&a, &b, &c, &quoted, &sorted]
                    .into_iter()
                    .map(|l| serde_json::from_str::<DigestEntry>(l).unwrap())
                    .find(|o| o.digest == entry.digest)
                    .unwrap();
                assert_eq!(
                    (&entry.registry, entry.first_seen, entry.upstream.as_str()),
                    (
                        &original.registry,
                        original.first_seen,
                        original.upstream.as_str()
                    ),
                    "{name}"
                );
            }
        }
    }

    /// Loading a ledger with glued lines rewrites it one entry per line, which any earlier
    /// version reads in full after a rollback.
    #[test]
    fn load_rewrites_glued_lines_one_entry_per_line() {
        let now = now_unix();
        let tmp = TempDir::new().unwrap();
        let ledger = tmp.path().join("quarantine.jsonl");
        let (a, b) = (
            ledger_line("sha256:a", now, "https://a.example"),
            ledger_line("sha256:b", now, "https://b.example"),
        );
        std::fs::write(&ledger, format!("{a}{b}\n\n")).unwrap();
        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 2);
        let written = std::fs::read_to_string(&ledger).unwrap();
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 2, "{written}");
        for line in lines {
            serde_json::from_str::<DigestEntry>(line).unwrap();
        }
    }

    /// An append that fails (the ledger cannot be opened) keeps its entry and writes it once
    /// the ledger can be written again — on the next request for any digest, also the same one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_append_is_written_by_the_next_request() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_str().unwrap().to_string();
        let ledger = tmp.path().join("quarantine.jsonl");
        std::fs::create_dir(&ledger).unwrap();
        let store = DigestStore::empty(&root);
        let entry = store.record("docker", "sha256:a", "https://a.example", None);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !store.ledger.has_unwritten.load(Ordering::Acquire) {
            assert!(
                std::time::Instant::now() < deadline,
                "the append never failed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        std::fs::remove_dir(&ledger).unwrap();
        while !std::fs::read_to_string(&ledger).is_ok_and(|t| t.contains("sha256:a")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the entry was never written"
            );
            let _ = store.check("docker", "sha256:a", 3600);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let reloaded = DigestStore::load(&root);
        let entries = reloaded.entries.read();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries["docker:sha256:a"].first_seen, entry.first_seen);
    }

    /// A ledger that cannot be read is left as it is: the store starts without it, and the
    /// next start that can read it has every entry.
    #[test]
    fn an_unreadable_ledger_is_not_rewritten() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let ledger = tmp.path().join("quarantine.jsonl");
        let text = format!(
            "{}\n",
            ledger_line("sha256:a", now_unix(), "https://a.example")
        );
        std::fs::write(&ledger, &text).unwrap();
        std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&ledger).is_ok() {
            // Running as root: permissions do not stop the read.
            return;
        }
        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert!(store.is_empty());
        std::fs::set_permissions(&ledger, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read_to_string(&ledger).unwrap(), text);
    }

    /// A compaction that cannot write its temp file leaves the ledger as it is, glued lines
    /// included, so the next start reads them again.
    #[test]
    fn a_failed_compaction_keeps_the_ledger() {
        let now = now_unix();
        let tmp = TempDir::new().unwrap();
        let ledger = tmp.path().join("quarantine.jsonl");
        let text = format!(
            "{}{}\n\n",
            ledger_line("sha256:a", now, "https://a.example"),
            ledger_line("sha256:b", now, "https://b.example")
        );
        std::fs::write(&ledger, &text).unwrap();
        std::fs::create_dir(tmp.path().join("quarantine.jsonl.tmp")).unwrap();
        let store = DigestStore::load(tmp.path().to_str().unwrap());
        assert_eq!(store.len(), 2);
        assert_eq!(std::fs::read_to_string(&ledger).unwrap(), text);
    }

    /// When the start could not compact a ledger ending in a torn entry, the first append
    /// starts on a line of its own instead of joining that entry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_first_append_after_a_failed_compaction_starts_a_line() {
        let now = now_unix();
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_str().unwrap().to_string();
        let ledger = tmp.path().join("quarantine.jsonl");
        let a = ledger_line("sha256:a", now, "https://a.example");
        let torn = ledger_line("sha256:t", now, "https://t.example");
        std::fs::write(&ledger, format!("{a}\n{}", &torn[..torn.len() - 3])).unwrap();
        std::fs::create_dir(tmp.path().join("quarantine.jsonl.tmp")).unwrap();
        let store = DigestStore::load(&root);
        store.record("docker", "sha256:b", "https://b.example", None);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let landed = |t: &str| t.contains("sha256:b") && t.ends_with('\n');
        let written = loop {
            let text = std::fs::read_to_string(&ledger).unwrap_or_default();
            if landed(&text) {
                break text;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the append never landed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        let last = written.lines().rfind(|l| !l.is_empty()).unwrap();
        let entry: DigestEntry = serde_json::from_str(last).unwrap();
        assert_eq!(entry.digest, "sha256:b", "{written}");
    }
}
