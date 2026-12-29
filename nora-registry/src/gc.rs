//! Garbage Collection — orphan detection for all registries.
//!
//! Mark-and-sweep approach:
//! 1. Collect candidate keys (blobs, checksums) per registry
//! 2. Determine which are referenced by parent artifacts
//! 3. Unreferenced = orphans → delete (or dry-run report)
//!
//! Registry-specific strategies:
//! - **Docker**: blobs not referenced by any manifest (config/layers/manifests)
//! - **Maven/npm/PyPI**: checksum sidecar files (.md5/.sha1/.sha256/.sha512)
//!   without a corresponding primary artifact
//! - **Go**: incomplete versions (missing .info or .zip from the expected set)
//! - **Cargo**: cross-check between index entries and .crate files
//! - **Raw**: no orphan detection (no version/reference model)

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::Instant;

use prometheus::{
    register_histogram, register_int_counter, register_int_gauge, Histogram, IntCounter, IntGauge,
};
use tracing::{info, warn};

use crate::storage::Storage;
use crate::validation::ends_with_ci;
use crate::PublishLocks;

// ============================================================================
// Prometheus metrics
// ============================================================================

pub static GC_BLOBS_REMOVED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_blobs_removed_total",
        "Total orphaned blobs/files removed by GC"
    )
    .expect("gc_blobs_removed metric")
});

pub static GC_BYTES_FREED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("nora_gc_bytes_freed_total", "Total bytes freed by GC")
        .expect("gc_bytes_freed metric")
});

pub static GC_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "nora_gc_duration_seconds",
        "Duration of GC runs in seconds",
        vec![0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 300.0]
    )
    .expect("gc_duration metric")
});

pub static GC_LAST_RUN: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "nora_gc_last_run_timestamp",
        "Unix timestamp of last GC run"
    )
    .expect("gc_last_run metric")
});

pub static GC_METADATA_PHANTOMS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_metadata_phantoms_total",
        "Total phantom version entries cleaned from metadata"
    )
    .expect("gc_metadata_phantoms metric")
});

pub static GC_PROXY_CACHE_EVICTED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_proxy_cache_evicted_total",
        "Total proxy-cached files evicted by size-based GC"
    )
    .expect("gc_proxy_cache_evicted metric")
});

pub static GC_PROXY_CACHE_BYTES_FREED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_proxy_cache_bytes_freed_total",
        "Total bytes freed by proxy-cache eviction"
    )
    .expect("gc_proxy_cache_bytes_freed metric")
});

pub static GC_STAT_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_stat_failures_total",
        "Orphans GC could not stat (kept, age unknown) — nonzero means GC may be unable to reclaim space; alert on it"
    )
    .expect("gc_stat_failures metric")
});

pub static GC_DOCKER_MARK_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_docker_mark_failures_total",
        "Docker GC sweeps skipped because manifest reachability could not be established"
    )
    .expect("gc_docker_mark_failures metric")
});

// ============================================================================
// GC Result
// ============================================================================

pub struct GcResult {
    pub total_candidates: usize,
    pub orphaned: usize,
    pub deleted: usize,
    pub bytes_freed: u64,
    pub orphan_keys: Vec<String>,
    pub duration_secs: f64,
    /// Registries with data but no GC orphan detection (name, file_count)
    pub uncovered: Vec<(String, usize)>,
    /// Phantom version entries cleaned from metadata files (npm/PyPI)
    pub metadata_phantoms_removed: usize,
    /// Orphans skipped because they were younger than the grace period —
    /// protected from the write-vs-GC race (#584). Benign: collected next pass.
    pub skipped_recent: usize,
    /// Orphans kept because their age could not be determined (stat failed).
    /// Nonzero is a warning sign: GC may be unable to make progress (disk grows
    /// silently). Tracked separately from `skipped_recent` and metered via
    /// `nora_gc_stat_failures_total` so it can be alerted on.
    pub stat_failures: usize,
    /// Docker objects were kept because the manifest graph could not be read.
    pub docker_mark_failed: bool,
    /// Proxy-cache eviction result (#866).
    pub proxy_cache_eviction: ProxyCacheEviction,
    /// What became of each phase of the pass, in the order they ran.
    pub phases: Vec<PhaseOutcome>,
    /// Report-only prefixes whose listing failed: their file count is not known, not zero.
    pub uncounted: Vec<String>,
}

/// Why a GC phase took nothing out of the store this pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhaseSkip {
    /// A listing the phase needs failed: what it would remove is not known. `detail` names
    /// the directory, for the operator (logs and CLI only).
    Listing { prefix: String, detail: String },
    /// The Docker manifest graph could not be read in full: a manifest failed to read or parse.
    IncompleteGraph { key: String },
    /// Turned off by configuration.
    Disabled,
}

impl std::fmt::Display for PhaseSkip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PhaseSkip::Listing { prefix, detail } => {
                write!(f, "listing {prefix} failed: {detail}")
            }
            PhaseSkip::IncompleteGraph { key } => {
                write!(f, "manifest graph incomplete ({key} could not be read)")
            }
            PhaseSkip::Disabled => write!(f, "disabled"),
        }
    }
}

/// One phase of a GC pass: its name and, if it took nothing out, why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseOutcome {
    pub phase: &'static str,
    pub skipped: Option<PhaseSkip>,
}

/// A listing a phase needs failed: logged with the directory, and the phase is skipped.
fn listing_skip(prefix: &str, e: &crate::storage::StorageError) -> PhaseSkip {
    let detail = e.operator_detail();
    tracing::error!(prefix, error = %detail, "GC: listing failed; the phase removes nothing");
    PhaseSkip::Listing {
        prefix: prefix.to_string(),
        detail,
    }
}

impl GcResult {
    /// Phases skipped because their input could not be read in full — a pass that did not
    /// check what it was meant to (CLI exit 1, scheduler "incomplete").
    pub fn failed_phases(&self) -> impl Iterator<Item = (&'static str, &PhaseSkip)> {
        self.phases.iter().filter_map(|p| match &p.skipped {
            Some(PhaseSkip::Disabled) | None => None,
            Some(skip) => Some((p.phase, skip)),
        })
    }

    /// Whether any phase was skipped for an input it could not read.
    pub fn incomplete(&self) -> bool {
        self.failed_phases().next().is_some()
    }

    /// Whether the pass took anything out of the store: orphans, metadata phantoms or
    /// proxy-cache files. In a dry run the counters are what would go, so the caller asks
    /// only of a pass that applied.
    pub fn removed_anything(&self) -> bool {
        self.deleted > 0
            || self.metadata_phantoms_removed > 0
            || self.proxy_cache_eviction.evicted_files > 0
    }
}

// ============================================================================
// Main GC entry point
// ============================================================================

/// Current wall-clock time as a Unix timestamp (seconds). Returns 0 if the
/// clock is before the epoch, which makes every file look "in the future" and
/// thus protected by the grace check — a safe (fail-closed) degradation.
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn run_gc(
    storage: &Storage,
    publish_locks: &PublishLocks,
    dry_run: bool,
    grace_secs: u64,
    npm_is_proxy: bool,
    proxy_cache_max_bytes: u64,
) -> GcResult {
    let start = Instant::now();
    info!(
        "Starting garbage collection (dry_run={}, grace_secs={})",
        dry_run, grace_secs
    );

    let mut all_orphans: Vec<String> = Vec::new();
    let mut total_candidates = 0usize;

    // Each detector is a phase with its own listings: one whose input could not be read in
    // full contributes no candidate, and the others go on.
    let mut phases: Vec<PhaseOutcome> = Vec::new();
    let mut take = |phase: &'static str, result: DetectionResult| {
        total_candidates += result.total;
        all_orphans.extend(result.orphans);
        phases.push(PhaseOutcome {
            phase,
            skipped: result.skip,
        });
    };

    // Docker orphan detection
    let docker_result = detect_docker_orphans(storage).await;
    let docker_mark_failed = docker_result.skip.is_some();
    take(
        "docker",
        DetectionResult {
            total: docker_result.total,
            orphans: docker_result.orphans,
            skip: docker_result.skip,
        },
    );

    // Checksum orphan detection: a sidecar and its artifact share a registry prefix, so each
    // prefix is a phase of its own.
    for (phase, prefix) in [
        ("checksum-maven", "maven/"),
        ("checksum-npm", "npm/"),
        ("checksum-pypi", "pypi/"),
    ] {
        take(phase, detect_checksum_orphans(storage, prefix).await);
    }

    // npm cache provenance sidecars (internal prefix, hidden from list())
    take("npm-origin", detect_origin_orphans(storage).await);

    // Go incomplete version detection
    take("go", detect_go_incomplete_versions(storage).await);

    // Cargo index/crate cross-check
    take("cargo", detect_cargo_orphans(storage).await);

    info!(
        "Found {} orphans out of {} candidates",
        all_orphans.len(),
        total_candidates
    );

    // Sort orphans: delete blobs before manifests so that if GC is interrupted
    // mid-run, we only leave harmless orphan blobs — never broken manifests
    // pointing to already-deleted blobs (#305).
    all_orphans.sort_by(|a, b| {
        let a_is_manifest = a.contains("/manifests/");
        let b_is_manifest = b.contains("/manifests/");
        a_is_manifest.cmp(&b_is_manifest)
    });

    let mut deleted = 0usize;
    let mut bytes_freed = 0u64;
    let mut skipped_recent = 0usize;
    let mut stat_failures = 0usize;
    let now = now_unix_secs();

    for key in &all_orphans {
        // Grace period (#584): never reap an orphan whose backing file is
        // younger than `grace_secs`. A blob written by an in-flight push whose
        // referencing manifest PUT has not landed yet looks orphaned but is
        // live — reaping it would strand the about-to-be-written manifest on a
        // missing layer. This is the canonical defence for the write-vs-GC race
        // (the manifest's key does not exist yet, so no lock can serialise
        // against it — only wall-clock age can). Applied to dry-run too, so the
        // preview matches what `--apply` would actually remove.
        //
        // Fail-closed: if the age cannot be determined (stat returned None),
        // keep the artifact rather than risk reaping a live one, and count it
        // separately (`stat_failures`) — a nonzero count means GC may be unable
        // to make progress, which is alertable.
        let Some(meta) = storage.stat(key).await else {
            warn!("GC: cannot stat {}, keeping it (age unknown)", key);
            stat_failures += 1;
            continue;
        };
        if grace_secs > 0 && now.saturating_sub(meta.modified) < grace_secs {
            skipped_recent += 1;
            continue;
        }

        if dry_run {
            bytes_freed += meta.size;
            info!("[dry-run] Would delete: {} ({} bytes)", key, meta.size);
            continue;
        }

        // Serialize with concurrent publish to prevent deleting an artifact
        // under a same-key write.
        let lock = crate::acquire_publish_lock(publish_locks, key);
        let _guard = lock.lock().await;
        if storage.delete(key).await.is_ok() {
            deleted += 1;
            bytes_freed += meta.size;
            info!("Deleted: {}", key);
        }
    }

    if skipped_recent > 0 {
        info!(
            "Skipped {} orphan(s) younger than grace ({}s) — likely in-flight uploads",
            skipped_recent, grace_secs
        );
    }
    if stat_failures > 0 {
        warn!(
            "GC could not stat {} orphan(s); kept them (age unknown). GC may be unable to reclaim space",
            stat_failures
        );
        GC_STAT_FAILURES.inc_by(stat_failures as u64);
    }

    if !dry_run {
        info!("Deleted {} orphans, freed {} bytes", deleted, bytes_freed);
        GC_BLOBS_REMOVED.inc_by(deleted as u64);
        GC_BYTES_FREED.inc_by(bytes_freed);
    }

    // Metadata phantom cleanup (npm/PyPI) — acquires per-key publish_lock
    // to prevent lost-update race with concurrent publish (#529).
    let (metadata_phantoms_removed, phantom_phases) =
        detect_and_clean_metadata_phantoms(storage, publish_locks, dry_run, npm_is_proxy).await;
    phases.extend(phantom_phases);
    if metadata_phantoms_removed > 0 {
        if !dry_run {
            GC_METADATA_PHANTOMS.inc_by(metadata_phantoms_removed as u64);
        }
        info!(
            "Metadata phantoms {}: {}",
            if dry_run { "detected" } else { "cleaned" },
            metadata_phantoms_removed
        );
    }

    // Proxy-cache eviction (#866): size-based LRU for rpm/deb/hf proxy-cached
    // files that have no sidecar and are not indexes.
    let proxy_cache_eviction =
        evict_proxy_cache(storage, publish_locks, proxy_cache_max_bytes, dry_run).await;
    phases.push(PhaseOutcome {
        phase: "proxy-cache",
        skipped: proxy_cache_eviction.skipped.clone(),
    });

    // Detect registries with data but no GC coverage
    // Raw has no version model and no reference graph — nothing to GC by design
    // Terraform/Pub/Ansible/NuGet store only cached metadata — no orphan graph,
    // but we track them so the GC report shows data exists outside coverage
    let mut uncovered = Vec::new();
    let mut uncounted = Vec::new();
    for prefix in [
        "raw/",
        "terraform/",
        "pub/",
        "ansible/",
        "nuget/",
        "gems/",
        "conan/",
        "rpm/",
        "deb/",
        "cpan/",
        "composer/",
    ] {
        let keys = match storage.list(prefix).await {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!(prefix, error = %e.operator_detail(), "GC: listing failed; files not counted");
                uncounted.push(prefix.to_string());
                continue;
            }
        };
        let count = keys.len();
        if count > 0 {
            let name = prefix.trim_end_matches('/').to_string();
            uncovered.push((name, count));
        }
    }

    let duration = start.elapsed().as_secs_f64();
    GC_DURATION.observe(duration);
    GC_LAST_RUN.set(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    );

    GcResult {
        total_candidates,
        orphaned: all_orphans.len(),
        deleted,
        bytes_freed,
        orphan_keys: all_orphans,
        duration_secs: duration,
        uncovered,
        metadata_phantoms_removed,
        skipped_recent,
        stat_failures,
        docker_mark_failed,
        proxy_cache_eviction,
        phases,
        uncounted,
    }
}

// ============================================================================
// Docker orphan detection
// ============================================================================

struct DetectionResult {
    total: usize,
    orphans: Vec<String>,
    /// Set when the phase's input could not be read in full: then `orphans` is empty.
    skip: Option<PhaseSkip>,
}

impl DetectionResult {
    fn skipped(skip: PhaseSkip) -> Self {
        Self {
            total: 0,
            orphans: Vec::new(),
            skip: Some(skip),
        }
    }
}

struct DockerDetectionResult {
    total: usize,
    orphans: Vec<String>,
    /// Set when the manifest graph could not be read in full: then `orphans` is empty.
    skip: Option<PhaseSkip>,
}

/// Extract config.digest + layers[].digest into `referenced`, and
/// manifests[].digest (manifest list entries) into `sub_manifests`.
fn collect_manifest_refs(
    json: &serde_json::Value,
    referenced: &mut HashSet<String>,
    sub_manifests: &mut HashSet<String>,
) {
    // config digest
    if let Some(digest) = json
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|v| v.as_str())
    {
        referenced.insert(digest.to_string());
    }
    // Image layers and OCI artifact blobs.
    for field in ["layers", "blobs"] {
        if let Some(layers) = json.get(field).and_then(|v| v.as_array()) {
            for layer in layers {
                if let Some(digest) = layer.get("digest").and_then(|v| v.as_str()) {
                    referenced.insert(digest.to_string());
                }
            }
        }
    }
    // Docker schema 1 uses fsLayers[].blobSum.
    if let Some(layers) = json.get("fsLayers").and_then(|v| v.as_array()) {
        for layer in layers {
            if let Some(digest) = layer.get("blobSum").and_then(|v| v.as_str()) {
                referenced.insert(digest.to_string());
            }
        }
    }
    // manifest list / image index: sub-manifest digests
    if let Some(manifests) = json.get("manifests").and_then(|v| v.as_array()) {
        for m in manifests {
            if let Some(digest) = m.get("digest").and_then(|v| v.as_str()) {
                sub_manifests.insert(digest.to_string());
            }
        }
    }
}

/// True if `ref_name` is a digest reference (sha256:… or sha512:…), not a tag.
fn is_digest_ref(ref_name: &str) -> bool {
    ref_name.starts_with("sha256:") || ref_name.starts_with("sha512:")
}

async fn detect_docker_orphans(storage: &Storage) -> DockerDetectionResult {
    let keys = match storage.list("docker/").await {
        Ok(keys) => keys,
        Err(e) => {
            GC_DOCKER_MARK_FAILURES.inc();
            return DockerDetectionResult {
                total: 0,
                orphans: Vec::new(),
                skip: Some(listing_skip("docker/", &e)),
            };
        }
    };

    let mut blobs: Vec<String> = Vec::new();
    let mut all_manifest_keys: Vec<String> = Vec::new();

    for key in &keys {
        if key.contains("/blobs/") {
            blobs.push(key.clone());
        } else if key.contains("/manifests/")
            && ends_with_ci(key, ".json")
            && !ends_with_ci(key, ".meta.json")
            && !ends_with_ci(key, ".stats.json")
        {
            all_manifest_keys.push(key.clone());
        }
    }

    let total = blobs.len();
    let mut manifests = HashMap::new();
    let mut referrers: HashMap<String, Vec<String>> = HashMap::new();
    let mut pending = Vec::new();

    // Read the entire manifest set before marking. Untagged manifests may be
    // subject-bearing referrers; a failed read or parse leaves an incomplete
    // graph, never evidence that their layers are unreferenced.
    for key in &all_manifest_keys {
        let data = match storage.get(key).await {
            Ok(data) => data,
            Err(_) => return docker_mark_failure(total, key),
        };
        let json: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(json) if json.is_object() => json,
            _ => return docker_mark_failure(total, key),
        };
        let Some((repo, filename)) = key.rsplit_once("/manifests/") else {
            return docker_mark_failure(total, key);
        };
        let ref_name = filename.strip_suffix(".json").unwrap_or(filename);
        if !is_digest_ref(ref_name) {
            use sha2::Digest;
            pending.push(key.clone());
            // A tagged manifest and its content-addressed aliases are roots,
            // including when only the tag file is present in local fixtures.
            pending.push(format!(
                "{repo}/manifests/sha256:{}.json",
                hex::encode(sha2::Sha256::digest(&data))
            ));
            pending.push(format!(
                "{repo}/manifests/sha512:{}.json",
                hex::encode(sha2::Sha512::digest(&data))
            ));
        }
        if let Some(subject) = json
            .get("subject")
            .and_then(|subject| subject.get("digest"))
            .and_then(|digest| digest.as_str())
        {
            referrers
                .entry(format!("{repo}/manifests/{subject}.json"))
                .or_default()
                .push(key.clone());
        }
        manifests.insert(key.clone(), json);
    }

    // Walk to a fixed point rather than imposing an index-depth limit. Both
    // forward index/subject edges and reverse subject->referrer edges stay in
    // their repository: the same digest in another repository is a separate
    // object. The visited set also terminates subject/index cycles.
    let mut reachable = HashSet::new();
    let mut referenced_blobs = HashSet::new();
    while let Some(key) = pending.pop() {
        if !reachable.insert(key.clone()) {
            continue;
        }
        if let Some(children) = referrers.get(&key) {
            pending.extend(children.iter().cloned());
        }
        let Some(json) = manifests.get(&key) else {
            continue; // A virtual content-addressed alias of a tagged manifest.
        };
        let Some((repo, _)) = key.rsplit_once("/manifests/") else {
            return docker_mark_failure(total, &key);
        };
        let mut blobs = HashSet::new();
        let mut children = HashSet::new();
        collect_manifest_refs(json, &mut blobs, &mut children);
        // A referenced blob may be stored under this repository's key or, for a
        // namespaced repository, under the un-namespaced legacy key that the serve
        // path falls back to (storage_get_reader_with_fallback). Protect both so GC keeps
        // a blob the server would still serve. strip_docker_namespace only drops a
        // leading registry host (a first segment containing '.'), so genuinely
        // distinct repositories do not collide and #984 cross-repo isolation holds.
        let legacy_repo = repo
            .strip_prefix("docker/")
            .map(|name| {
                format!(
                    "docker/{}",
                    crate::registry::docker::strip_docker_namespace(name)
                )
            })
            .filter(|legacy| legacy.as_str() != repo);
        for digest in blobs {
            referenced_blobs.insert(format!("{repo}/blobs/{digest}"));
            if let Some(ref legacy) = legacy_repo {
                referenced_blobs.insert(format!("{legacy}/blobs/{digest}"));
            }
        }
        for digest in children {
            let child_key = format!("{repo}/manifests/{digest}.json");
            // A child absent from local storage is not corruption: a pull-through
            // cache holds only the platforms clients actually pulled, so a cached
            // multi-arch index routinely lists children that were never fetched.
            // Skip it rather than abort — its own blobs are absent too, and any
            // blob it shares with a present sibling stays reachable through that
            // sibling. Aborting here would stop GC from ever collecting on a cache
            // that holds any partial index. A manifest that IS present but cannot
            // be read or parsed still aborts the sweep (handled when reading it).
            if manifests.contains_key(&child_key) {
                pending.push(child_key);
            }
        }
        if let Some(subject) = json
            .get("subject")
            .and_then(|subject| subject.get("digest"))
            .and_then(|digest| digest.as_str())
        {
            pending.push(format!("{repo}/manifests/{subject}.json"));
        }
    }

    // Only unreachable digest manifests and their sidecars may be swept.
    let meta_sidecars: HashSet<&String> = keys
        .iter()
        .filter(|k| k.contains("/manifests/") && ends_with_ci(k, ".meta.json"))
        .collect();
    // #1114: the pull-stats sidecar is reaped with its digest manifest too.
    let stats_sidecars: HashSet<&String> = keys
        .iter()
        .filter(|k| k.contains("/manifests/") && ends_with_ci(k, ".stats.json"))
        .collect();
    let mut orphan_digest_manifests: Vec<String> = Vec::new();
    for key in &all_manifest_keys {
        let filename = key.rsplit('/').next().unwrap_or("");
        let ref_name = filename.strip_suffix(".json").unwrap_or(filename);
        if is_digest_ref(ref_name) && !reachable.contains(key) {
            orphan_digest_manifests.push(key.clone());
            // Reap the .meta.json sidecar with its manifest (#949): it is
            // invisible to detection on its own, so it would leak forever.
            if let Some(stem) = key.strip_suffix(".json") {
                let sidecar = format!("{stem}.meta.json");
                if meta_sidecars.contains(&sidecar) {
                    orphan_digest_manifests.push(sidecar);
                }
                // #1114: reap the .stats.json pull-stats sidecar with it too.
                let stats_sidecar = format!("{stem}.stats.json");
                if stats_sidecars.contains(&stats_sidecar) {
                    orphan_digest_manifests.push(stats_sidecar);
                }
            }
        }
    }

    let mut orphans: Vec<String> = blobs
        .into_iter()
        .filter(|key| !referenced_blobs.contains(key))
        .collect();

    // Append orphaned digest manifests — they will be sorted after blobs by
    // the caller (run_gc's #305 invariant: blobs before manifests).
    orphans.extend(orphan_digest_manifests);

    DockerDetectionResult {
        total,
        orphans,
        skip: None,
    }
}

fn docker_mark_failure(total: usize, key: &str) -> DockerDetectionResult {
    warn!(
        key,
        "GC: cannot establish Docker manifest reachability; keeping all Docker objects"
    );
    GC_DOCKER_MARK_FAILURES.inc();
    DockerDetectionResult {
        total,
        orphans: Vec::new(),
        skip: Some(PhaseSkip::IncompleteGraph {
            key: key.to_string(),
        }),
    }
}

// ============================================================================
// Checksum orphan detection (Maven, npm, PyPI)
// ============================================================================

const CHECKSUM_EXTENSIONS: &[&str] = &[".md5", ".sha1", ".sha256", ".sha512"];

pub(crate) fn is_checksum_sidecar(key: &str) -> bool {
    CHECKSUM_EXTENSIONS.iter().any(|ext| ends_with_ci(key, ext))
}

fn primary_key_for_checksum(key: &str) -> Option<&str> {
    for ext in CHECKSUM_EXTENSIONS {
        if let Some(primary) = key.strip_suffix(ext) {
            return Some(primary);
        }
    }
    None
}

/// Revalidation validator sidecars (`<key>.meta`, #596) are produced ONLY for
/// npm metadata, so the orphan rule is scoped to the npm prefix — otherwise a
/// Maven artifact that legitimately ends in `.meta` could be false-deleted.
fn is_meta_sidecar(key: &str) -> bool {
    key.starts_with("npm/") && ends_with_ci(key, ".meta")
}

/// True for any sidecar whose orphan rule is "primary artifact absent".
fn is_orphanable_sidecar(key: &str) -> bool {
    is_checksum_sidecar(key) || is_meta_sidecar(key)
}

/// Primary artifact key a sidecar belongs to (checksum or `.meta`).
fn primary_key_for_sidecar(key: &str) -> Option<&str> {
    if is_meta_sidecar(key) {
        return key.strip_suffix(".meta");
    }
    primary_key_for_checksum(key)
}

/// npm cache provenance sidecars (#1055) whose cached object is gone. They live under
/// an internal prefix that `list()` hides, so they are walked separately.
async fn detect_origin_orphans(storage: &Storage) -> DetectionResult {
    use crate::registry::npm::{origin_key, origin_primary};
    let prefix = origin_key("npm/");
    let sidecars = match storage.list_internal(&prefix).await {
        Ok(sidecars) => sidecars,
        Err(e) => return DetectionResult::skipped(listing_skip(&prefix, &e)),
    };
    let total = sidecars.len();
    let mut orphans = Vec::new();
    for sidecar in sidecars {
        if let Some(primary) = origin_primary(&sidecar) {
            if storage.stat(primary).await.is_none() {
                orphans.push(sidecar);
            }
        }
    }
    DetectionResult {
        total,
        orphans,
        skip: None,
    }
}

/// Checksum and `.meta` sidecars under `prefix` (Maven, npm or PyPI) whose artifact is gone.
async fn detect_checksum_orphans(storage: &Storage, prefix: &str) -> DetectionResult {
    let keys = match storage.list(prefix).await {
        Ok(keys) => keys,
        Err(e) => return DetectionResult::skipped(listing_skip(prefix, &e)),
    };
    let checksums: Vec<String> = keys
        .into_iter()
        .filter(|key| is_orphanable_sidecar(key))
        .collect();

    let total = checksums.len();
    let mut orphans = Vec::new();

    for checksum_key in &checksums {
        if let Some(primary) = primary_key_for_sidecar(checksum_key) {
            // If the primary artifact doesn't exist, the checksum is orphaned
            if storage.stat(primary).await.is_none() {
                orphans.push(checksum_key.clone());
            }
        }
    }

    DetectionResult {
        total,
        orphans,
        skip: None,
    }
}

// ============================================================================
// Go incomplete version detection
// ============================================================================

/// Go modules store 3 files per version: .info, .mod, .zip
/// If any file is missing, the remaining files are orphaned (partial upload or failed delete).
async fn detect_go_incomplete_versions(storage: &Storage) -> DetectionResult {
    let keys = match storage.list("go/").await {
        Ok(keys) => keys,
        Err(e) => return DetectionResult::skipped(listing_skip("go/", &e)),
    };
    let mut versions: HashMap<String, Vec<String>> = HashMap::new();

    for key in &keys {
        // Pattern: go/{module}/@v/{version}.{info|mod|zip}
        if let Some(at_v_pos) = key.find("/@v/") {
            let file = &key[at_v_pos + 4..];
            let version_base = file
                .strip_suffix(".info")
                .or_else(|| file.strip_suffix(".mod"))
                .or_else(|| file.strip_suffix(".zip"));
            if let Some(ver) = version_base {
                let version_key = format!("{}/@v/{}", &key[..at_v_pos], ver);
                versions.entry(version_key).or_default().push(key.clone());
            }
        }
    }

    let total = versions.values().map(|v| v.len()).sum();
    let mut orphans = Vec::new();
    for (version_key, files) in &versions {
        // A complete version has at least .info and .zip (.mod is optional for some modules)
        let has_info = files.iter().any(|f| ends_with_ci(f, ".info"));
        let has_zip = files.iter().any(|f| ends_with_ci(f, ".zip"));
        if !has_info || !has_zip {
            info!(
                "Go incomplete version: {} (has {} of 3 expected files)",
                version_key,
                files.len()
            );
            orphans.extend(files.clone());
        }
    }

    DetectionResult {
        total,
        orphans,
        skip: None,
    }
}

// ============================================================================
// Cargo index/crate cross-check
// ============================================================================

/// Cargo stores .crate files and index entries separately.
/// Orphan = index entry without .crate file, or .crate without index entry.
async fn detect_cargo_orphans(storage: &Storage) -> DetectionResult {
    let keys = match storage.list("cargo/").await {
        Ok(keys) => keys,
        Err(e) => return DetectionResult::skipped(listing_skip("cargo/", &e)),
    };
    let mut crate_files: HashSet<String> = HashSet::new(); // names with a .crate
    let mut crate_keys: Vec<String> = Vec::new();
    // Names any index key speaks for: the index, NORA's upstream copy, the assembled index, an
    // entry. A .crate is kept while one of them names its crate.
    let mut indexed: HashSet<String> = HashSet::new();
    // cargo/index/<prefix>/<name>, with its crate's name
    let mut index_keys: Vec<(String, String)> = Vec::new();
    let mut index_entry_keys: Vec<String> = Vec::new(); // per-version cargo/index-entries/ (#39)

    // cargo/index-upstream/<prefix>/<name> (NORA's copy of an upstream's index) and
    // cargo/index-assembled/<prefix>/<name> (the index NORA assembled from entries): collected
    // with the crate, like its index.
    let mut per_crate_keys: Vec<(String, String)> = Vec::new();
    // cargo/_names/<canon>: the spelling a crate was published under, kept while any stored name has
    // that canon. `_names` cannot be a crate (a crate name starts with a letter or digit), so no
    // crate's files share the prefix.
    let mut name_records: Vec<(String, String)> = Vec::new();

    for key in &keys {
        if let Some(canon) = key
            .strip_prefix("cargo/_names/")
            .filter(|canon| is_crate_name(canon))
        {
            name_records.push((key.clone(), canon.to_string()));
            continue;
        }
        let per_crate = key
            .strip_prefix("cargo/index-upstream/")
            .or_else(|| key.strip_prefix("cargo/index-assembled/"));
        if let Some(rest) = per_crate {
            if let Some(name) = rest.rsplit('/').next().filter(|n| is_crate_name(n)) {
                per_crate_keys.push((key.clone(), name.to_string()));
                indexed.insert(name.to_string());
            }
        } else if let Some(rest) = key.strip_prefix("cargo/index-entries/") {
            // cargo/index-entries/<prefix>/<name>/<version>.json — the scan-regenerate source of truth
            index_entry_keys.push(key.clone());
            if let Some(name) = rest.rsplit('/').nth(1).filter(|n| is_crate_name(n)) {
                indexed.insert(name.to_string());
            }
        } else if let Some(rest) = key.strip_prefix("cargo/index/") {
            // cargo/index/<prefix>/<name>; the prefix is one segment for one- and two-letter names
            if let Some(name) = rest.rsplit('/').next().filter(|n| is_crate_name(n)) {
                index_keys.push((key.clone(), name.to_string()));
                indexed.insert(name.to_string());
            }
        } else if ends_with_ci(key, ".crate") {
            // cargo/name/version/name-version.crate
            let parts: Vec<&str> = key
                .strip_prefix("cargo/")
                .unwrap_or(key)
                .split('/')
                .collect();
            if parts.len() >= 2 {
                crate_files.insert(parts[0].to_string());
                crate_keys.push(key.clone());
            }
        }
    }

    let total = crate_keys.len() + index_keys.len() + per_crate_keys.len() + name_records.len();
    let mut orphans = Vec::new();

    // An upstream copy or an assembled index of a crate with no .crate stored, like its index.
    for (key, name) in &per_crate_keys {
        if !crate_files.contains(name) {
            info!("Cargo orphan index: {} (no .crate files)", key);
            orphans.push(key.clone());
        }
    }

    // Index entries without any .crate files
    for (key, name) in &index_keys {
        if !crate_files.contains(name) {
            info!("Cargo orphan index: {} (no .crate files)", key);
            orphans.push(key.clone());
            // Also remove the per-version entry keys for this fully-deleted crate (#39
            // layout), else a later publish's regenerate would resurrect index lines that
            // point at missing .crate files.
            let entries_prefix = format!(
                "{}/",
                key.replacen("cargo/index/", "cargo/index-entries/", 1)
            );
            for ek in &index_entry_keys {
                if ek.starts_with(&entries_prefix) {
                    orphans.push(ek.clone());
                }
            }
        }
    }

    // .crate files no index key names
    for key in &crate_keys {
        let parts: Vec<&str> = key
            .strip_prefix("cargo/")
            .unwrap_or(key)
            .split('/')
            .collect();
        if parts.len() >= 2 && !indexed.contains(parts[0]) {
            info!("Cargo orphan crate: {} (no index entry)", key);
            orphans.push(key.clone());
        }
    }

    // A name record no stored name has the canon of: its crate is gone (here, or in this pass).
    let removed: HashSet<&String> = orphans.iter().collect();
    let live: HashSet<String> = crate_keys
        .iter()
        .filter(|key| !removed.contains(key))
        .filter_map(|key| key.strip_prefix("cargo/")?.split('/').next())
        .map(crate::registry::canonical_crate_name)
        .chain(
            index_keys
                .iter()
                .chain(per_crate_keys.iter())
                .filter(|(key, _)| !removed.contains(key))
                .map(|(_, name)| crate::registry::canonical_crate_name(name)),
        )
        .collect();
    for (key, canon) in &name_records {
        if !live.contains(canon) {
            info!("Cargo orphan name record: {} (no crate of that name)", key);
            orphans.push(key.clone());
        }
    }

    DetectionResult {
        total,
        orphans,
        skip: None,
    }
}

/// A crate name as the registry accepts it: letters, digits, `-` and `_`. A key whose last segment
/// is not one (a file NORA keeps beside the index) speaks for no crate.
fn is_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

// ============================================================================
// Metadata phantom detection (npm/PyPI)
// ============================================================================

/// Detect and clean phantom version entries from npm/PyPI metadata files.
///
/// When GC/retention deletes version tarballs, the metadata.json may still
/// reference those deleted versions. This function:
/// 1. Lists all existing tarballs for each package
/// 2. Reads metadata.json and checks which versions have no tarball
/// 3. Removes phantom entries (and rewrites metadata.json if not dry_run)
async fn detect_and_clean_metadata_phantoms(
    storage: &Storage,
    publish_locks: &PublishLocks,
    dry_run: bool,
    npm_is_proxy: bool,
) -> (usize, Vec<PhaseOutcome>) {
    let mut total_removed = 0usize;
    let mut phases = Vec::new();

    // npm metadata cleanup — skip when npm is configured as a proxy (#925).
    // Proxy metadata is upstream-authoritative: absence of a local tarball is
    // expected (on-demand caching), not an orphan signal.
    if npm_is_proxy {
        info!("GC: skipping npm phantom cleanup (proxy mode — tarballs are cached on demand)");
        phases.push(PhaseOutcome {
            phase: "npm-phantom",
            skipped: Some(PhaseSkip::Disabled),
        });
    }
    let npm_keys = if npm_is_proxy {
        None
    } else {
        match storage.list("npm/").await {
            Ok(keys) => Some(keys),
            Err(e) => {
                phases.push(PhaseOutcome {
                    phase: "npm-phantom",
                    skipped: Some(listing_skip("npm/", &e)),
                });
                None
            }
        }
    };
    if let Some(npm_keys) = npm_keys {
        let mut npm_meta_keys: Vec<String> = Vec::new();
        let mut npm_tarball_keys: HashSet<String> = HashSet::new();

        for key in &npm_keys {
            if ends_with_ci(key, "/metadata.json") {
                npm_meta_keys.push(key.clone());
            } else if key.contains("/tarballs/") {
                npm_tarball_keys.insert(key.clone());
            }
        }

        for meta_key in &npm_meta_keys {
            if let Some(removed) =
                clean_npm_metadata(storage, publish_locks, meta_key, &npm_tarball_keys, dry_run)
                    .await
            {
                total_removed += removed;
            }
        }
        phases.push(PhaseOutcome {
            phase: "npm-phantom",
            skipped: None,
        });
    }

    // PyPI metadata cleanup
    let pypi_keys = match storage.list("pypi/").await {
        Ok(keys) => keys,
        Err(e) => {
            phases.push(PhaseOutcome {
                phase: "pypi-phantom",
                skipped: Some(listing_skip("pypi/", &e)),
            });
            return (total_removed, phases);
        }
    };
    let mut pypi_meta_keys: Vec<String> = Vec::new();
    let mut pypi_file_keys: HashSet<String> = HashSet::new();

    for key in &pypi_keys {
        if ends_with_ci(key, "/metadata.json") {
            pypi_meta_keys.push(key.clone());
        } else if !ends_with_ci(key, ".sha256")
            && !ends_with_ci(key, ".md5")
            && !ends_with_ci(key, ".sha1")
            && !ends_with_ci(key, ".sha512")
        {
            pypi_file_keys.insert(key.clone());
        }
    }

    for meta_key in &pypi_meta_keys {
        if let Some(removed) =
            clean_pypi_metadata(storage, publish_locks, meta_key, &pypi_file_keys, dry_run).await
        {
            total_removed += removed;
        }
    }
    phases.push(PhaseOutcome {
        phase: "pypi-phantom",
        skipped: None,
    });

    (total_removed, phases)
}

/// Clean phantom versions from a single npm metadata.json.
///
/// npm metadata has `versions` and `time` objects keyed by version string.
/// A phantom = a version key with no corresponding tarball in storage.
async fn clean_npm_metadata(
    storage: &Storage,
    publish_locks: &PublishLocks,
    meta_key: &str,
    all_tarball_keys: &HashSet<String>,
    dry_run: bool,
) -> Option<usize> {
    // LOCK ORDER: cleanup_lock (held by caller) → publish_lock (acquired here).
    // Serialize with npm publish to prevent lost-update race (#529).
    let lock = crate::acquire_publish_lock(publish_locks, meta_key);
    let _guard = lock.lock().await;

    let data = storage.get(meta_key).await.ok()?;
    let mut json: serde_json::Value = serde_json::from_slice(&data).ok()?;

    // Extract package name from key: npm/{name}/metadata.json
    let package_name = meta_key
        .strip_prefix("npm/")?
        .strip_suffix("/metadata.json")?;

    let versions = json.get("versions")?.as_object()?.clone();
    let mut phantoms: Vec<String> = Vec::new();

    for ver_key in versions.keys() {
        // npm tarballs: npm/{name}/tarballs/{name}-{version}.tgz
        // For scoped packages @scope/name, tarball uses just "name" part
        let name_part = if package_name.contains('/') {
            package_name.rsplit('/').next().unwrap_or(package_name)
        } else {
            package_name
        };
        let tarball_key = format!(
            "npm/{}/tarballs/{}-{}.tgz",
            package_name, name_part, ver_key
        );
        if !all_tarball_keys.contains(&tarball_key) {
            phantoms.push(ver_key.clone());
        }
    }

    if phantoms.is_empty() {
        return Some(0);
    }

    let count = phantoms.len();
    for phantom in &phantoms {
        info!(
            "[metadata-gc] npm {}: phantom version {} (no tarball)",
            package_name, phantom
        );
    }

    if !dry_run {
        // Remove phantom entries from versions object
        if let Some(versions_obj) = json.get_mut("versions").and_then(|v| v.as_object_mut()) {
            for phantom in &phantoms {
                versions_obj.remove(phantom.as_str());
            }
        }
        // Remove corresponding time entries
        if let Some(time_obj) = json.get_mut("time").and_then(|v| v.as_object_mut()) {
            for phantom in &phantoms {
                time_obj.remove(phantom.as_str());
            }
        }
        // Also delete the per-version index key (the scan-regenerate source of truth, #39) so a
        // later publish's regenerate does not re-add the phantom from disk.
        for phantom in &phantoms {
            let version_key = format!("npm/{}/versions/{}.json", package_name, phantom);
            let _ = storage.delete(&version_key).await;
        }
        // Rewrite metadata
        if let Ok(new_data) = serde_json::to_vec(&json) {
            if let Err(e) = storage.put(meta_key, &new_data).await {
                tracing::warn!(key = %meta_key, error = %e, "Failed to rewrite npm metadata after phantom cleanup");
            }
        }
    }

    Some(count)
}

/// Clean phantom releases from a single PyPI metadata.json.
///
/// PyPI metadata has `releases` keyed by version, each containing an array of files.
/// A phantom = a version key where none of the referenced files exist in storage.
async fn clean_pypi_metadata(
    storage: &Storage,
    publish_locks: &PublishLocks,
    meta_key: &str,
    all_file_keys: &HashSet<String>,
    dry_run: bool,
) -> Option<usize> {
    // LOCK ORDER: cleanup_lock (held by caller) → publish_lock (acquired here).
    // Serialize with any future metadata writers (#529).
    let lock = crate::acquire_publish_lock(publish_locks, meta_key);
    let _guard = lock.lock().await;

    let data = storage.get(meta_key).await.ok()?;
    let mut json: serde_json::Value = serde_json::from_slice(&data).ok()?;

    // Extract package name from key: pypi/{name}/metadata.json
    let package_name = meta_key
        .strip_prefix("pypi/")?
        .strip_suffix("/metadata.json")?;

    let releases = json.get("releases")?.as_object()?.clone();
    let mut phantoms: Vec<String> = Vec::new();

    for (ver_key, files_val) in &releases {
        let files = match files_val.as_array() {
            Some(arr) => arr,
            None => {
                phantoms.push(ver_key.clone());
                continue;
            }
        };

        // Check if ANY file from this release exists in storage
        let has_file = files.iter().any(|f| {
            if let Some(filename) = f.get("filename").and_then(|v| v.as_str()) {
                let file_key = format!("pypi/{}/{}", package_name, filename);
                all_file_keys.contains(&file_key)
            } else {
                false
            }
        });

        if !has_file && !files.is_empty() {
            phantoms.push(ver_key.clone());
        }
    }

    if phantoms.is_empty() {
        return Some(0);
    }

    let count = phantoms.len();
    for phantom in &phantoms {
        info!(
            "[metadata-gc] pypi {}: phantom release {} (no files)",
            package_name, phantom
        );
    }

    if !dry_run {
        if let Some(releases_obj) = json.get_mut("releases").and_then(|v| v.as_object_mut()) {
            for phantom in &phantoms {
                releases_obj.remove(phantom.as_str());
            }
        }
        if let Ok(new_data) = serde_json::to_vec(&json) {
            if let Err(e) = storage.put(meta_key, &new_data).await {
                tracing::warn!(key = %meta_key, error = %e, "Failed to rewrite PyPI metadata after phantom cleanup");
            }
        }
    }

    Some(count)
}

// ============================================================================
// Proxy-cache eviction (#866)
// ============================================================================

/// Result of proxy-cache eviction.
#[derive(Debug, Clone, Default)]
pub struct ProxyCacheEviction {
    /// Total proxy-cached bytes before eviction.
    pub total_bytes: u64,
    /// Number of files evicted.
    pub evicted_files: usize,
    /// Bytes freed by eviction.
    pub bytes_freed: u64,
    /// Why nothing was evicted, when the phase did not run: off (`max_bytes = 0`), or one of
    /// its listings failed — the least-recently-used order over every prefix in
    /// `PROXY_CACHE_PREFIXES` is one order, and with part of it unknown nothing is evicted.
    pub skipped: Option<PhaseSkip>,
}

/// Index files that must never be evicted — they are regenerated indexes,
/// not proxy-cached packages.
fn is_index_file(key: &str) -> bool {
    // rpm: repodata/
    if key.contains("/repodata/") {
        return true;
    }
    if key.starts_with("deb/") && crate::registry::deb::ByHash::of(key).is_some() {
        return true;
    }
    // deb: Packages, Packages.gz, Release, InRelease, etc.
    let filename = key.rsplit('/').next().unwrap_or(key);
    matches!(
        filename,
        "Packages"
            | "Packages.gz"
            | "Packages.bz2"
            | "Packages.xz"
            | "Release"
            | "Release.gpg"
            | "InRelease"
    )
}

/// Trees the size-based sweep walks. The package formats were added for #1431;
/// `cargo/` stays out until its sparse index and download layout has a payload
/// predicate as precise as these.
const PROXY_CACHE_PREFIXES: [&str; 8] = [
    "rpm/", "deb/", "hf/", "npm/", "pypi/", "go/", "nuget/", "maven/",
];

/// Whether `key` is a cached package payload — something the next request
/// re-fetches from upstream, so evicting it costs a fetch and never data.
///
/// `rpm/`, `deb/` and `hf/` accept everything that reached this point: their
/// metadata is already filtered out by `is_index_file` and the hosted-sidecar
/// check. The package formats cache a payload file next to regenerated metadata
/// in the same tree, so each one names its payload explicitly. A packument,
/// `dates.json`, `maven-metadata.xml`, a `@v/*.mod` or a checksum pin must
/// outlive eviction: a client cannot re-derive it from what is left.
fn is_proxy_payload(key: &str) -> bool {
    let filename = key.rsplit('/').next().unwrap_or(key);
    if key.starts_with("npm/") {
        // npm/{pkg}/tarballs/{name}-{version}.tgz — upstream/ holds the packument.
        return key.contains("/tarballs/") && filename.ends_with(".tgz");
    }
    if key.starts_with("pypi/") {
        // pypi/{pkg}/{distribution} — dates.json and the .sha256 pins are metadata.
        return !filename.eq_ignore_ascii_case("dates.json")
            && !is_checksum_sidecar(filename)
            && (filename.ends_with(".whl")
                || filename.ends_with(".tar.gz")
                || filename.ends_with(".tar.bz2")
                || filename.ends_with(".egg")
                || filename.ends_with(".zip"));
    }
    if key.starts_with("go/") {
        // go/{module}/@v/{version}.zip — .mod, .info and .ziphash are metadata.
        return key.contains("/@v/") && filename.ends_with(".zip");
    }
    if key.starts_with("nuget/") {
        // nuget/flatcontainer/{pkg}/{version}/{pkg}.{version}.nupkg
        return filename.ends_with(".nupkg");
    }
    if key.starts_with("maven/") {
        // Any artifact; maven-metadata.xml and its checksums are the index.
        return !filename.starts_with("maven-metadata.xml") && !is_checksum_sidecar(filename);
    }
    true
}

/// Evict proxy-cached artifacts when total size exceeds `max_bytes`.
///
/// Proxy-cached files = files under `rpm/` or `deb/` that:
/// - have NO corresponding `.nora-meta/` sidecar (hosted packages have one)
/// - are NOT themselves under `.nora-meta/`
/// - are NOT index files (repodata/, Packages, Release, etc.)
///
/// and every file under `hf/`: the Hugging Face format is pull-through only, with no
/// hosted files, sidecars or indexes (#579), so a repo named `repodata` is no index.
///
/// The package formats in `PROXY_CACHE_PREFIXES` are walked too, but only their
/// payload (`is_proxy_payload`) counts toward the cap and may be deleted (#1431).
///
/// Eviction order: oldest by mtime first (LRU approximation; immutable files
/// are never re-written, so mtime ≈ "least recently cached").
async fn evict_proxy_cache(
    storage: &Storage,
    publish_locks: &PublishLocks,
    max_bytes: u64,
    dry_run: bool,
) -> ProxyCacheEviction {
    if max_bytes == 0 {
        return ProxyCacheEviction {
            skipped: Some(PhaseSkip::Disabled),
            ..ProxyCacheEviction::default()
        };
    }

    let mut proxy_files: Vec<(String, u64, u64)> = Vec::new(); // (key, size, mtime)
    let mut sidecar_covered: HashSet<String> = HashSet::new();

    for prefix in PROXY_CACHE_PREFIXES {
        let entries = match storage.list_with_meta(prefix).await {
            Ok(e) => e,
            Err(e) => {
                return ProxyCacheEviction {
                    skipped: Some(listing_skip(prefix, &e)),
                    ..ProxyCacheEviction::default()
                };
            }
        };

        // First pass: collect sidecar-covered paths
        for (key, _meta) in &entries {
            // {registry}/{repo}/.nora-meta/{path}.json → covers {registry}/{repo}/{path}
            if let Some(rest) = key.strip_prefix(prefix) {
                if let Some((repo, meta_rest)) = rest.split_once("/.nora-meta/") {
                    if let Some(pkg_path) = meta_rest.strip_suffix(".json") {
                        let covered = format!("{prefix}{repo}/{pkg_path}");
                        sidecar_covered.insert(covered);
                    }
                }
            }
        }

        // Second pass: identify proxy-only files
        for (key, meta) in &entries {
            if prefix == "hf/" {
                proxy_files.push((key.clone(), meta.size, meta.modified));
                continue;
            }
            // Skip .nora-meta/ entries themselves
            if key.contains("/.nora-meta/") {
                continue;
            }
            // Skip index files
            if is_index_file(key) {
                continue;
            }
            // Package formats cache regenerated metadata beside their payload;
            // only the payload is re-fetchable, so only it is evictable (#1431).
            if !is_proxy_payload(key) {
                continue;
            }
            // Skip hosted files (have sidecar)
            if sidecar_covered.contains(key) {
                continue;
            }
            proxy_files.push((key.clone(), meta.size, meta.modified));
        }
    }

    let total_bytes: u64 = proxy_files.iter().map(|(_, s, _)| s).sum();

    if total_bytes <= max_bytes {
        return ProxyCacheEviction {
            total_bytes,
            evicted_files: 0,
            bytes_freed: 0,
            skipped: None,
        };
    }

    // Sort by mtime ascending (oldest first) for LRU eviction
    proxy_files.sort_by_key(|&(_, _, mtime)| mtime);

    let mut bytes_freed = 0u64;
    let mut evicted = 0usize;
    let bytes_to_free = total_bytes - max_bytes;

    for (key, size, _mtime) in &proxy_files {
        if bytes_freed >= bytes_to_free {
            break;
        }
        if dry_run {
            info!("[dry-run] proxy-cache evict: {} ({} bytes)", key, size);
        } else {
            let lock = crate::acquire_publish_lock(publish_locks, key);
            let _guard = lock.lock().await;
            if storage.delete(key).await.is_ok() {
                info!("proxy-cache evicted: {} ({} bytes)", key, size);
            }
        }
        bytes_freed += size;
        evicted += 1;
    }

    if !dry_run && evicted > 0 {
        GC_PROXY_CACHE_EVICTED.inc_by(evicted as u64);
        GC_PROXY_CACHE_BYTES_FREED.inc_by(bytes_freed);
    }

    info!(
        "Proxy-cache eviction{}: {} files, {} bytes freed (was {} / cap {})",
        if dry_run { " (dry-run)" } else { "" },
        evicted,
        bytes_freed,
        total_bytes,
        max_bytes
    );

    ProxyCacheEviction {
        total_bytes,
        evicted_files: evicted,
        bytes_freed,
        skipped: None,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn test_publish_locks() -> PublishLocks {
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()))
    }

    #[test]
    fn test_gc_result_defaults() {
        let result = GcResult {
            total_candidates: 0,
            orphaned: 0,
            deleted: 0,
            bytes_freed: 0,
            orphan_keys: vec![],
            duration_secs: 0.0,
            uncovered: vec![],
            metadata_phantoms_removed: 0,
            skipped_recent: 0,
            stat_failures: 0,
            docker_mark_failed: false,
            proxy_cache_eviction: ProxyCacheEviction::default(),
            phases: vec![],
            uncounted: vec![],
        };
        assert_eq!(result.total_candidates, 0);
        assert!(result.orphan_keys.is_empty());
    }

    #[test]
    fn test_is_checksum_sidecar() {
        assert!(is_checksum_sidecar("foo.md5"));
        assert!(is_checksum_sidecar("foo.sha1"));
        assert!(is_checksum_sidecar("foo.sha256"));
        assert!(is_checksum_sidecar("foo.sha512"));
        assert!(!is_checksum_sidecar("foo.jar"));
        assert!(!is_checksum_sidecar("foo.pom"));
        assert!(!is_checksum_sidecar("foo.tgz"));
    }

    #[test]
    fn test_primary_key_for_checksum() {
        assert_eq!(primary_key_for_checksum("a.jar.sha256"), Some("a.jar"));
        assert_eq!(primary_key_for_checksum("a.pom.md5"), Some("a.pom"));
        assert_eq!(primary_key_for_checksum("a.tgz.sha1"), Some("a.tgz"));
        assert_eq!(primary_key_for_checksum("a.jar"), None);
    }

    // -- Docker GC tests --

    #[tokio::test]
    async fn test_gc_docker_keeps_subject_referrers() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let image =
            serde_json::json!({"config":{"digest":"sha256:image-config"},"layers":[]}).to_string();
        let digest = format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(image.as_bytes()))
        );
        storage
            .put("docker/proof/manifests/release.json", image.as_bytes())
            .await
            .unwrap();
        let image_key = format!("docker/proof/manifests/{digest}.json");
        storage.put(&image_key, image.as_bytes()).await.unwrap();
        let attestation_key = "docker/proof/manifests/sha256:attestation.json";
        let attestation = serde_json::json!({
            "artifactType":"application/vnd.in-toto+json",
            "subject":{"digest":digest},
            "layers":[{"digest":"sha256:provenance"}]
        });
        storage
            .put(attestation_key, attestation.to_string().as_bytes())
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:image-config", b"config")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:provenance", b"provenance")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:unused", b"unused")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.deleted, 1, "only the unrelated orphan is deleted");
        assert!(storage.get(&image_key).await.is_ok());
        assert!(storage.get(attestation_key).await.is_ok());
        assert!(storage
            .get("docker/proof/blobs/sha256:provenance")
            .await
            .is_ok());
        assert!(storage
            .get("docker/proof/blobs/sha256:unused")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_gc_docker_failed_manifest_read_aborts_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let key = "docker/proof/manifests/release.json";
        storage
            .put(key, br#"{"layers":[{"digest":"sha256:required"}]}"#)
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:required", b"required")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:unused", b"unused")
            .await
            .unwrap();
        // Change the bytes without their integrity pin: the real storage GET fails.
        std::fs::write(
            dir.path().join(key),
            br#"{"layers":[{"digest":"sha256:changed"}]}"#,
        )
        .unwrap();
        assert!(storage.get(key).await.is_err());

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(
            result.deleted, 0,
            "an incomplete mark must not sweep Docker objects"
        );
        assert!(result.docker_mark_failed);
        assert!(storage
            .get("docker/proof/blobs/sha256:required")
            .await
            .is_ok());
        assert!(storage
            .get("docker/proof/blobs/sha256:unused")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_docker_invalid_manifest_aborts_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put("docker/proof/manifests/release.json", b"invalid JSON")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:required", b"required")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(
            result.deleted, 0,
            "unparseable manifests cannot prove blobs are unused"
        );
        assert!(result.docker_mark_failed);
        assert!(storage
            .get("docker/proof/blobs/sha256:required")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_docker_traverses_nested_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for (name, child) in [
            ("release", "sha256:level1"),
            ("sha256:level1", "sha256:level2"),
            ("sha256:level2", "sha256:image"),
        ] {
            let manifest = serde_json::json!({"manifests":[{"digest":child}]}).to_string();
            storage
                .put(
                    &format!("docker/proof/manifests/{name}.json"),
                    manifest.as_bytes(),
                )
                .await
                .unwrap();
        }
        storage
            .put(
                "docker/proof/manifests/sha256:image.json",
                br#"{"layers":[{"digest":"sha256:required"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:required", b"required")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(
            result.deleted, 0,
            "index depth must not make reachable layers collectible"
        );
    }

    #[tokio::test]
    async fn test_gc_docker_references_are_repository_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "docker/live/manifests/release.json",
                br#"{"layers":[{"digest":"sha256:shared"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/live/blobs/sha256:shared", b"same content")
            .await
            .unwrap();
        storage
            .put("docker/unused/blobs/sha256:shared", b"same content")
            .await
            .unwrap();

        run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert!(storage.get("docker/live/blobs/sha256:shared").await.is_ok());
        assert!(storage
            .get("docker/unused/blobs/sha256:shared")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_gc_docker_missing_index_child_does_not_abort_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "docker/proof/manifests/release.json",
                br#"{"manifests":[{"digest":"sha256:missing"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:unused", b"unused")
            .await
            .unwrap();
        // A child the index lists but local storage does not hold — e.g. a
        // platform a pull-through cache never fetched — is not corruption and must
        // not abort the sweep. The absent child has no present blobs of its own,
        // so an unreferenced blob stays collectible and marking does not fail.
        // (A manifest that IS present but cannot be read or parsed still aborts:
        // see test_gc_docker_invalid_manifest_aborts_sweep and
        // test_gc_docker_failed_manifest_read_aborts_sweep.)
        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert!(!result.docker_mark_failed);
        assert_eq!(result.deleted, 1, "the unreferenced blob is collectible");
        assert!(storage
            .get("docker/proof/blobs/sha256:unused")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_gc_docker_subject_cycles_terminate_and_orphan_groups_are_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for (repo, tagged) in [("live", true), ("unused", false)] {
            let a = br#"{"subject":{"digest":"sha256:b"},"layers":[{"digest":"sha256:layer-a"}]}"#;
            let b = br#"{"subject":{"digest":"sha256:a"},"layers":[{"digest":"sha256:layer-b"}]}"#;
            storage
                .put(&format!("docker/{repo}/manifests/sha256:a.json"), a)
                .await
                .unwrap();
            storage
                .put(&format!("docker/{repo}/manifests/sha256:b.json"), b)
                .await
                .unwrap();
            if tagged {
                storage
                    .put(&format!("docker/{repo}/manifests/release.json"), a)
                    .await
                    .unwrap();
            }
            storage
                .put(&format!("docker/{repo}/blobs/sha256:layer-a"), b"a")
                .await
                .unwrap();
            storage
                .put(&format!("docker/{repo}/blobs/sha256:layer-b"), b"b")
                .await
                .unwrap();
        }
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_gc(&storage, &test_publish_locks(), false, 0, false, 0),
        )
        .await
        .unwrap();
        assert!(!result.docker_mark_failed);
        assert_eq!(
            result.deleted, 4,
            "only the unrooted subject group is deleted"
        );
        for suffix in [
            "manifests/sha256:a.json",
            "manifests/sha256:b.json",
            "blobs/sha256:layer-a",
            "blobs/sha256:layer-b",
        ] {
            assert!(storage.get(&format!("docker/live/{suffix}")).await.is_ok());
            assert!(storage
                .get(&format!("docker/unused/{suffix}"))
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn test_gc_docker_keeps_schema1_layers_and_artifact_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "docker/proof/manifests/legacy.json",
                br#"{"schemaVersion":1,"fsLayers":[{"blobSum":"sha256:legacy"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/proof/manifests/artifact.json",
                br#"{"blobs":[{"digest":"sha256:artifact"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:legacy", b"legacy")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:artifact", b"artifact")
            .await
            .unwrap();
        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.deleted, 0);
    }

    #[tokio::test]
    async fn test_gc_empty_storage() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.total_candidates, 0);
        assert_eq!(result.orphaned, 0);
        assert_eq!(result.deleted, 0);
    }

    #[tokio::test]
    async fn test_gc_docker_no_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:configabc"},
            "layers": [{"digest": "sha256:layer111", "size": 100}]
        });
        storage
            .put(
                "docker/test/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:configabc", b"config-data")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:layer111", b"layer-data")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.orphaned, 0);
    }

    #[tokio::test]
    async fn test_gc_docker_finds_orphans_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:configabc"},
            "layers": [{"digest": "sha256:layer111", "size": 100}]
        });
        storage
            .put(
                "docker/test/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:configabc", b"config-data")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:layer111", b"layer-data")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:orphan999", b"orphan-data")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 0);
        assert!(result.orphan_keys[0].contains("orphan999"));
        // Orphan still exists (dry run)
        assert!(storage
            .get("docker/test/blobs/sha256:orphan999")
            .await
            .is_ok());
    }

    /// Regression for #584: a freshly-written orphan blob must NOT be deleted —
    /// it may be a layer from an in-flight push whose manifest PUT has not
    /// landed yet, and deleting it would strand that manifest on a missing
    /// layer. With a non-zero grace the orphan is detected but protected; with
    /// grace=0 (read-only maintenance window) it is collected. Drives the real
    /// `run_gc` delete path.
    #[tokio::test]
    async fn test_gc_grace_protects_recent_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // An unreferenced (orphan) blob, just written → mtime ≈ now.
        storage
            .put("docker/test/blobs/sha256:fresh000", b"in-flight-layer")
            .await
            .unwrap();

        // Generous grace: the orphan is detected but must NOT be deleted.
        let result = run_gc(&storage, &test_publish_locks(), false, 3600, false, 0).await;
        assert_eq!(result.orphaned, 1, "orphan should be detected");
        assert_eq!(
            result.deleted, 0,
            "recent orphan must be protected by grace"
        );
        assert_eq!(result.skipped_recent, 1);
        assert!(
            storage
                .get("docker/test/blobs/sha256:fresh000")
                .await
                .is_ok(),
            "blob from a possible in-flight push must survive (#584)"
        );

        // Dry-run honors grace too, so the preview matches `--apply`: a
        // protected orphan is reported as skipped, not as "would delete".
        let preview = run_gc(&storage, &test_publish_locks(), true, 3600, false, 0).await;
        assert_eq!(preview.skipped_recent, 1);
        assert_eq!(
            preview.bytes_freed, 0,
            "dry-run must not count a grace-protected orphan"
        );

        // grace=0 (no concurrent writes): the same orphan is now collected.
        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.deleted, 1, "grace=0 deletes the orphan");
        assert!(storage
            .get("docker/test/blobs/sha256:fresh000")
            .await
            .is_err());
    }

    /// #610 (hardening for #584): an orphan whose mtime is in the FUTURE (clock
    /// skew, or a file copied with a forward timestamp) must be protected, not
    /// deleted. The grace check uses `saturating_sub`, so `now - future` is 0
    /// (< grace) — never a wrap-around that would make it look ancient.
    #[tokio::test]
    async fn test_gc_grace_protects_future_mtime_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());

        let key = "docker/test/blobs/sha256:future00";
        storage.put(key, b"x").await.unwrap();

        // Backdate-forward the file's mtime to one hour ahead.
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(data.join(key))
            .unwrap()
            .set_modified(future)
            .unwrap();

        // A short grace: a normal old orphan would be deleted, but a future
        // mtime must still be treated as "too young" and kept.
        let result = run_gc(&storage, &test_publish_locks(), false, 60, false, 0).await;
        assert_eq!(
            result.skipped_recent, 1,
            "future-mtime orphan must be protected (saturating_sub)"
        );
        assert_eq!(result.deleted, 0);
        assert!(storage.get(key).await.is_ok());
    }

    /// #610: the grace period applies uniformly to all orphan classes, not just
    /// Docker blobs. A freshly-written non-Docker orphan (here a Maven checksum
    /// sidecar with no primary artifact) must also be protected.
    #[tokio::test]
    async fn test_gc_grace_protects_non_docker_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // A checksum sidecar with no primary artifact → orphan (checksum class).
        let key = "maven/com/example/1.0/old.jar.sha256";
        storage.put(key, b"deadbeef").await.unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 3600, false, 0).await;
        assert_eq!(result.orphaned, 1, "checksum orphan should be detected");
        assert_eq!(
            result.deleted, 0,
            "young non-docker orphan must be protected"
        );
        assert_eq!(result.skipped_recent, 1);
        assert!(storage.get(key).await.is_ok());
    }

    /// #610: a backend whose `stat` always returns `None`, to drive GC's
    /// fail-closed "age unknown → keep and count" branch. `list("docker/")`
    /// surfaces a single orphan blob; the rest of the surface is unused on this
    /// code path, so the other methods are inert stubs.
    struct StatNoneBackend {
        orphan: String,
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for StatNoneBackend {
        async fn stat(&self, _key: &str) -> Option<crate::storage::FileMeta> {
            None
        }
        async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
            Ok(if prefix == "docker/" {
                vec![self.orphan.clone()]
            } else {
                Vec::new()
            })
        }
        async fn put(&self, _key: &str, _data: &[u8], _sha256: &str) -> crate::storage::Result<()> {
            Ok(())
        }
        async fn get(
            &self,
            _key: &str,
        ) -> crate::storage::Result<(axum::body::Bytes, Option<String>)> {
            Err(crate::storage::StorageError::NotFound)
        }
        async fn pin(&self, _key: &str) -> Option<String> {
            None
        }
        async fn delete(&self, _key: &str) -> crate::storage::Result<()> {
            Ok(())
        }
        async fn health_check(&self) -> bool {
            true
        }
        async fn total_size(&self) -> u64 {
            0
        }
        fn backend_name(&self) -> &'static str {
            "stat-none-test"
        }
        async fn put_from_path(
            &self,
            _key: &str,
            _src: &std::path::Path,
            _sha256: Option<&str>,
        ) -> crate::storage::Result<()> {
            Ok(())
        }
        async fn get_reader(
            &self,
            _key: &str,
        ) -> crate::storage::Result<(
            u64,
            Option<String>,
            std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        )> {
            Err(crate::storage::StorageError::NotFound)
        }
        async fn copy(
            &self,
            _src: &str,
            _dst: &str,
            _sha256: Option<&str>,
        ) -> crate::storage::Result<()> {
            Err(crate::storage::StorageError::NotFound)
        }
    }

    /// #610 (hardening for #584): an orphan whose age cannot be determined
    /// (`stat` returns `None`) is FAIL-CLOSED — kept (never reaped) and counted
    /// in `stat_failures`, which feeds `nora_gc_stat_failures_total` so operators
    /// can alert on GC being unable to reclaim space.
    #[tokio::test]
    async fn test_gc_stat_failure_keeps_orphan_and_counts() {
        let before = GC_STAT_FAILURES.get();
        let storage = Storage::from_backend(std::sync::Arc::new(StatNoneBackend {
            orphan: format!("docker/lib/blobs/sha256:{}", "a".repeat(64)),
        }));

        // grace=0 would collect any normal orphan; the un-stattable one must
        // still survive because its age is unknown.
        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;

        assert_eq!(result.orphaned, 1, "the blob is detected as an orphan");
        assert_eq!(
            result.deleted, 0,
            "an orphan that cannot be stat'd must be kept (fail-closed)"
        );
        assert_eq!(
            result.stat_failures, 1,
            "the kept orphan is counted as a stat failure"
        );
        // The per-run count feeds the global counter. A strict `>` over the
        // pre-run value stays robust against other tests touching the same
        // monotonic metric (they only ever add).
        assert!(
            GC_STAT_FAILURES.get() > before,
            "nora_gc_stat_failures_total must increment"
        );
    }

    /// #610 (hardening for #584): the GC delete path and a concurrent publish to
    /// the same key serialise through `publish_lock` — never a torn write, panic
    /// or deadlock. This races `run_gc(grace=0)` (which reaps orphans under the
    /// lock) against a writer re-putting the same keys under the SAME locks.
    /// Non-deterministic by nature; it asserts only that every key ends in a
    /// clean terminal state.
    #[tokio::test]
    async fn test_gc_concurrent_push_and_gc_stay_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let locks = test_publish_locks();

        let keys: Vec<String> = (0..16)
            .map(|i| format!("docker/race/blobs/sha256:race{:04}", i))
            .collect();
        for k in &keys {
            storage.put(k, b"orphan").await.unwrap();
        }

        let writer = {
            let storage = storage.clone();
            let locks = locks.clone();
            let keys = keys.clone();
            async move {
                for k in &keys {
                    let lock = crate::acquire_publish_lock(&locks, k);
                    let _guard = lock.lock().await;
                    let _ = storage.put(k, b"rewritten-by-concurrent-push").await;
                }
            }
        };

        let (_gc, ()) = tokio::join!(run_gc(&storage, &locks, false, 0, false, 0), writer);

        // Every key is either reaped by GC or present with exactly one of the two
        // intended bodies — atomic writes guarantee no partial/torn content.
        for k in &keys {
            if let Ok(bytes) = storage.get(k).await {
                assert!(
                    bytes.as_ref() == b"orphan"
                        || bytes.as_ref() == b"rewritten-by-concurrent-push",
                    "key {k} has a torn body: {:?}",
                    bytes
                );
            }
        }
    }

    /// #596: a `.meta` validator sidecar is reaped when its npm metadata body is
    /// gone (orphan), kept when the body is present, and — crucially — a Maven
    /// artifact ending in `.meta` is NOT treated as a sidecar (no false delete).
    #[tokio::test]
    async fn test_gc_meta_sidecar_orphan_rule_is_npm_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Orphan npm .meta (no primary body) → reaped.
        storage
            .put("npm/orphan/metadata.json.meta", br#"{"etag":"v1"}"#)
            .await
            .unwrap();
        // npm .meta WITH its primary body → kept.
        storage
            .put("npm/live/metadata.json", b"body")
            .await
            .unwrap();
        storage
            .put("npm/live/metadata.json.meta", br#"{"etag":"v2"}"#)
            .await
            .unwrap();
        // Maven artifact literally ending in .meta, no primary → must NOT be a
        // sidecar candidate (false-delete guard).
        storage
            .put("maven/com/x/1.0/thing.meta", b"real-artifact")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert!(result.deleted >= 1);

        assert!(
            storage.get("npm/orphan/metadata.json.meta").await.is_err(),
            "orphan npm .meta must be reaped"
        );
        assert!(
            storage.get("npm/live/metadata.json.meta").await.is_ok(),
            "npm .meta with a live body must be kept"
        );
        assert!(
            storage.get("maven/com/x/1.0/thing.meta").await.is_ok(),
            "a Maven .meta artifact must never be treated as a sidecar"
        );
    }

    /// npm provenance sidecars (#1055) follow the `.meta` rule although `list()` hides
    /// them: one whose object is gone is reaped, a live one is kept.
    #[tokio::test]
    async fn test_gc_reaps_orphan_origin_sidecars() {
        use crate::registry::npm::origin_key;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let gone = origin_key("npm/gone/tarballs/gone-1.0.0.tgz");
        let live = origin_key("npm/live/tarballs/live-1.0.0.tgz");
        storage.put(&gone, b"npm:https://r.example").await.unwrap();
        storage
            .put("npm/live/tarballs/live-1.0.0.tgz", b"tgz")
            .await
            .unwrap();
        storage.put(&live, b"npm:https://r.example").await.unwrap();

        run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;

        assert!(storage.get(&gone).await.is_err());
        assert!(storage.get(&live).await.is_ok());
        assert!(storage
            .get("npm/live/tarballs/live-1.0.0.tgz")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_docker_deletes_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:configabc"},
            "layers": []
        });
        storage
            .put(
                "docker/test/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:configabc", b"config")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:orphan1", b"orphan")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 1);
        assert!(result.bytes_freed > 0);
        assert!(storage
            .get("docker/test/blobs/sha256:orphan1")
            .await
            .is_err());
        assert!(storage
            .get("docker/test/blobs/sha256:configabc")
            .await
            .is_ok());
    }

    /// The digest-named alias of a tag manifest is a root: pull-by-digest must
    /// keep working after GC (#949). Orphaned digest manifests take their
    /// .meta.json sidecar with them instead of leaking it.
    #[tokio::test]
    async fn test_gc_keeps_tag_manifest_digest_alias_and_reaps_sidecars() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:cfg"},
            "layers": []
        })
        .to_string();
        let digest = format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(manifest.as_bytes()))
        );
        let alias_key = format!("docker/test/manifests/{digest}.json");
        let alias_meta_key = format!("docker/test/manifests/{digest}.meta.json");

        storage
            .put("docker/test/manifests/latest.json", manifest.as_bytes())
            .await
            .unwrap();
        storage.put(&alias_key, manifest.as_bytes()).await.unwrap();
        storage.put(&alias_meta_key, b"{}").await.unwrap();
        storage
            .put("docker/test/blobs/sha256:cfg", b"cfg")
            .await
            .unwrap();

        // Untagged digest manifest: orphan, and its sidecars must go with it —
        // both the .meta.json and the #1114 .stats.json pull-stats sidecar.
        storage
            .put("docker/test/manifests/sha256:dead.json", b"{}")
            .await
            .unwrap();
        storage
            .put("docker/test/manifests/sha256:dead.meta.json", b"{}")
            .await
            .unwrap();
        storage
            .put(
                "docker/test/manifests/sha256:dead.stats.json",
                b"{\"downloads\":9,\"last_pulled\":1}",
            )
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.deleted, 3);
        assert!(storage.get(&alias_key).await.is_ok());
        assert!(storage.get(&alias_meta_key).await.is_ok());
        assert!(storage
            .get("docker/test/manifests/sha256:dead.json")
            .await
            .is_err());
        assert!(storage
            .get("docker/test/manifests/sha256:dead.meta.json")
            .await
            .is_err());
        assert!(
            storage
                .get("docker/test/manifests/sha256:dead.stats.json")
                .await
                .is_err(),
            "the orphan manifest's .stats.json sidecar must be reaped with it"
        );
    }

    /// an orphan digest manifest WITHOUT a .meta.json (best-effort
    /// meta write failed) still has its .stats.json reaped with it.
    #[tokio::test]
    async fn gc_reaps_stats_sidecar_without_meta() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        storage
            .put("docker/t/manifests/sha256:dead.json", b"{}")
            .await
            .unwrap();
        storage
            .put(
                "docker/t/manifests/sha256:dead.stats.json",
                b"{\"downloads\":1,\"last_pulled\":1}",
            )
            .await
            .unwrap();
        run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert!(storage
            .get("docker/t/manifests/sha256:dead.stats.json")
            .await
            .is_err());
    }

    /// Manifest list (image index) tag transitively protects sub-manifest blobs.
    #[tokio::test]
    async fn test_gc_manifest_list_references() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Manifest list (image index) references two sub-manifests by digest.
        let manifest = serde_json::json!({
            "manifests": [
                {"digest": "sha256:platformA", "size": 100},
                {"digest": "sha256:platformB", "size": 200}
            ]
        });
        // Sub-manifests (stored as digest-keyed files) reference actual blobs.
        let sub_a = serde_json::json!({
            "config": {"digest": "sha256:cfg_a"},
            "layers": [{"digest": "sha256:layer_a", "size": 50}]
        });
        let sub_b = serde_json::json!({
            "config": {"digest": "sha256:cfg_b"},
            "layers": [{"digest": "sha256:layer_b", "size": 60}]
        });
        storage
            .put(
                "docker/multi/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:platformA.json",
                sub_a.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:platformB.json",
                sub_b.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_a", b"cfg-a")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_a", b"layer-a")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_b", b"cfg-b")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_b", b"layer-b")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.orphaned, 0);
    }

    // -- #655: Tag-rooted Docker GC tests --

    /// #655 (part 2): Two tags with different blobs — all blobs are tag-reachable,
    /// no orphans detected.
    #[tokio::test]
    async fn test_gc_tag_rooted_no_orphans_for_tagged_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest_a = serde_json::json!({
            "config": {"digest": "sha256:cfg_a"},
            "layers": [{"digest": "sha256:layer_a", "size": 100}]
        });
        let manifest_b = serde_json::json!({
            "config": {"digest": "sha256:cfg_b"},
            "layers": [{"digest": "sha256:layer_b", "size": 200}]
        });
        storage
            .put(
                "docker/repo/manifests/v1.json",
                manifest_a.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/repo/manifests/v2.json",
                manifest_b.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:cfg_a", b"config-a")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:layer_a", b"layer-a")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:cfg_b", b"config-b")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:layer_b", b"layer-b")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;
        assert_eq!(result.orphans.len(), 0, "all blobs are tag-referenced");
    }

    /// #655 (part 2): Re-pushing a tag with new content makes the OLD digest
    /// manifest and its exclusive blobs orphaned.
    #[tokio::test]
    async fn test_gc_tag_rooted_repush_orphans_old_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Simulate: tag "latest" was pushed with content A, then re-pushed with B.
        // After re-push, the tag manifest points to B's content. The old digest
        // manifest (sha256:old_digest) still exists alongside B.

        let old_manifest = serde_json::json!({
            "config": {"digest": "sha256:old_config"},
            "layers": [{"digest": "sha256:old_layer", "size": 100}]
        });
        let new_manifest = serde_json::json!({
            "config": {"digest": "sha256:new_config"},
            "layers": [{"digest": "sha256:new_layer", "size": 200}]
        });

        // Current tag points to new content
        storage
            .put(
                "docker/repo/manifests/latest.json",
                new_manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        // Old digest manifest lingers from previous push
        storage
            .put(
                "docker/repo/manifests/sha256:old_digest.json",
                old_manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        // New digest manifest (current)
        storage
            .put(
                "docker/repo/manifests/sha256:new_digest.json",
                new_manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();

        // Blobs for both versions
        storage
            .put("docker/repo/blobs/sha256:old_config", b"old-cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:old_layer", b"old-layer")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:new_config", b"new-cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:new_layer", b"new-layer")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;

        // Old blobs (old_config, old_layer) are orphaned because only the tag
        // manifest (latest.json) is consulted, and it references new_* blobs.
        let orphan_blobs: Vec<&String> = result
            .orphans
            .iter()
            .filter(|k| k.contains("/blobs/"))
            .collect();
        assert_eq!(orphan_blobs.len(), 2, "old config + old layer are orphaned");
        assert!(
            orphan_blobs.iter().any(|k| k.contains("old_config")),
            "old config blob must be orphaned"
        );
        assert!(
            orphan_blobs.iter().any(|k| k.contains("old_layer")),
            "old layer blob must be orphaned"
        );

        // New blobs must NOT be orphaned
        assert!(
            !result.orphans.iter().any(|k| k.contains("new_config")),
            "new config blob must be kept"
        );
        assert!(
            !result.orphans.iter().any(|k| k.contains("new_layer")),
            "new layer blob must be kept"
        );

        // The old digest manifest itself should be detected as orphaned
        let orphan_manifests: Vec<&String> = result
            .orphans
            .iter()
            .filter(|k| k.contains("/manifests/"))
            .collect();
        assert_eq!(
            orphan_manifests.len(),
            2,
            "both orphan digest manifests (old + new, new is not tag-reachable as sub-manifest)"
        );
        assert!(
            orphan_manifests
                .iter()
                .any(|k| k.contains("sha256:old_digest")),
            "old digest manifest must be orphaned"
        );
    }

    /// #655 (part 2): A manifest list tag transitively protects sub-manifests'
    /// blobs. Digest-keyed sub-manifests referenced by the index are resolved
    /// in step 3 and their blobs kept.
    #[tokio::test]
    async fn test_gc_tag_rooted_manifest_list_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Tag "latest" is a manifest list (image index)
        let index = serde_json::json!({
            "manifests": [
                {"digest": "sha256:sub_amd64", "size": 100, "platform": {"architecture": "amd64"}},
                {"digest": "sha256:sub_arm64", "size": 100, "platform": {"architecture": "arm64"}}
            ]
        });
        // Sub-manifest for amd64
        let sub_amd64 = serde_json::json!({
            "config": {"digest": "sha256:cfg_amd64"},
            "layers": [{"digest": "sha256:layer_amd64", "size": 500}]
        });
        // Sub-manifest for arm64
        let sub_arm64 = serde_json::json!({
            "config": {"digest": "sha256:cfg_arm64"},
            "layers": [{"digest": "sha256:layer_arm64", "size": 600}]
        });

        storage
            .put(
                "docker/multi/manifests/latest.json",
                index.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:sub_amd64.json",
                sub_amd64.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:sub_arm64.json",
                sub_arm64.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_amd64", b"cfg-amd64")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_amd64", b"layer-amd64")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_arm64", b"cfg-arm64")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_arm64", b"layer-arm64")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;
        assert_eq!(
            result.orphans.len(),
            0,
            "all blobs and sub-manifests are transitively reachable from the tag"
        );
    }

    /// #655 (part 2): A digest manifest with no tag pointing to it (and not a
    /// sub-manifest of any tagged manifest list) is detected as an orphan.
    #[tokio::test]
    async fn test_gc_tag_rooted_orphan_digest_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let tagged = serde_json::json!({
            "config": {"digest": "sha256:live_cfg"},
            "layers": [{"digest": "sha256:live_layer", "size": 100}]
        });
        let orphan = serde_json::json!({
            "config": {"digest": "sha256:dead_cfg"},
            "layers": [{"digest": "sha256:dead_layer", "size": 200}]
        });

        // A proper tagged manifest
        storage
            .put(
                "docker/repo/manifests/v1.json",
                tagged.to_string().as_bytes(),
            )
            .await
            .unwrap();
        // A digest-only manifest — no tag points to it
        storage
            .put(
                "docker/repo/manifests/sha256:orphan_digest.json",
                orphan.to_string().as_bytes(),
            )
            .await
            .unwrap();

        // Blobs for both
        storage
            .put("docker/repo/blobs/sha256:live_cfg", b"cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:live_layer", b"layer")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:dead_cfg", b"dead-cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:dead_layer", b"dead-layer")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;

        // The orphan digest manifest itself
        assert!(
            result
                .orphans
                .iter()
                .any(|k| k.contains("sha256:orphan_digest")),
            "digest manifest with no tag must be orphaned"
        );
        // Its exclusive blobs
        assert!(
            result.orphans.iter().any(|k| k.contains("dead_cfg")),
            "blob only referenced by orphaned digest manifest must be orphaned"
        );
        assert!(
            result.orphans.iter().any(|k| k.contains("dead_layer")),
            "blob only referenced by orphaned digest manifest must be orphaned"
        );
        // Live blobs must NOT be orphaned
        assert!(
            !result.orphans.iter().any(|k| k.contains("live_cfg")),
            "tag-referenced blob must be kept"
        );
        assert!(
            !result.orphans.iter().any(|k| k.contains("live_layer")),
            "tag-referenced blob must be kept"
        );
    }

    #[tokio::test]
    async fn test_gc_scans_all_registries() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Cargo: crate without index = orphan
        storage
            .put("cargo/serde/1.0.0/serde-1.0.0.crate", b"crate-data")
            .await
            .unwrap();
        // Go: only .zip without .info = incomplete version
        storage
            .put("go/cache/download/mod/@v/v1.0.0.zip", b"zip")
            .await
            .unwrap();
        // Raw: no GC coverage
        storage.put("raw/some-file.txt", b"raw-data").await.unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        // Cargo crate without index entry = 1 orphan
        // Go .zip without .info = 1 orphan (incomplete version)
        assert_eq!(result.orphaned, 2);
        // Only raw remains uncovered
        assert_eq!(result.uncovered.len(), 1);
        assert_eq!(result.uncovered[0].0, "raw");
    }

    // -- Checksum orphan tests --

    #[tokio::test]
    async fn test_gc_go_complete_version_no_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("go/example.com/mod/@v/v1.0.0.info", b"{}")
            .await
            .unwrap();
        storage
            .put("go/example.com/mod/@v/v1.0.0.mod", b"module")
            .await
            .unwrap();
        storage
            .put("go/example.com/mod/@v/v1.0.0.zip", b"zip")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(
            result.orphaned, 0,
            "complete Go version should have no orphans"
        );
    }

    #[tokio::test]
    async fn test_gc_go_incomplete_version() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Only .mod — missing .info and .zip
        storage
            .put("go/example.com/mod/@v/v1.0.0.mod", b"module")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.orphaned, 1);
        assert!(result.orphan_keys[0].ends_with(".mod"));
    }

    /// Rows G1/G2: a crate's name record (`cargo/_names/<canon>`) is kept while a stored crate has that
    /// canon in any spelling, and collected with the last one; a record no crate has the canon of is
    /// an orphan.
    #[tokio::test]
    async fn a_name_record_lives_and_goes_with_its_crate() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            // my-crate: published and alive; its record is kept.
            "cargo/index/my/-c/my-crate",
            "cargo/index-entries/my/-c/my-crate/1.0.0.json",
            "cargo/my-crate/1.0.0/my-crate-1.0.0.crate",
            "cargo/_names/my-crate",
            // gone-crate: its index has no .crate left, so it goes, and its record with it.
            "cargo/index/go/ne/gone_crate",
            "cargo/index-entries/go/ne/gone_crate/1.0.0.json",
            "cargo/_names/gone-crate",
            // a record no crate has the canon of.
            "cargo/_names/never-published",
            // a crate named `names` (it exists on crates.io): its files are a crate's, not records.
            "cargo/index/na/me/names",
            "cargo/index-entries/na/me/names/0.14.0.json",
            "cargo/names/0.14.0/names-0.14.0.crate",
            "cargo/names/metadata.json",
            "cargo/_names/names",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        assert!(!result
            .orphans
            .contains(&"cargo/_names/my-crate".to_string()));
        assert!(result
            .orphans
            .contains(&"cargo/_names/gone-crate".to_string()));
        assert!(result
            .orphans
            .contains(&"cargo/_names/never-published".to_string()));
        assert!(!result
            .orphans
            .contains(&"cargo/my-crate/1.0.0/my-crate-1.0.0.crate".to_string()));
        for key in [
            "cargo/index/na/me/names",
            "cargo/index-entries/na/me/names/0.14.0.json",
            "cargo/names/0.14.0/names-0.14.0.crate",
            "cargo/names/metadata.json",
            "cargo/_names/names",
        ] {
            assert!(
                !result.orphans.contains(&key.to_string()),
                "{key} collected"
            );
        }
    }

    /// An orphan index takes its own entries with it, never those of a crate whose name it starts.
    #[tokio::test]
    async fn an_orphan_index_takes_only_its_own_entries() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "cargo/index/se/rd/serde",
            "cargo/index-entries/se/rd/serde/1.0.0.json",
            "cargo/index/se/rd/serde-derive",
            "cargo/index-entries/se/rd/serde-derive/1.0.0.json",
            "cargo/serde-derive/1.0.0/serde-derive-1.0.0.crate",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        assert!(result
            .orphans
            .contains(&"cargo/index/se/rd/serde".to_string()));
        assert!(result
            .orphans
            .contains(&"cargo/index-entries/se/rd/serde/1.0.0.json".to_string()));
        for key in [
            "cargo/index/se/rd/serde-derive",
            "cargo/index-entries/se/rd/serde-derive/1.0.0.json",
            "cargo/serde-derive/1.0.0/serde-derive-1.0.0.crate",
        ] {
            assert!(!result.orphans.contains(&key.to_string()), "{key}");
        }
    }

    /// A crate file is kept while any index key names its crate — the index, NORA's upstream copy,
    /// the assembled index or a per-version entry — whatever the name's length; a crate file with
    /// none is an orphan.
    #[tokio::test]
    async fn a_crate_file_with_any_index_key_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "cargo/index-upstream/it/oa/itoa",
            "cargo/itoa/1.0.11/itoa-1.0.11.crate",
            "cargo/index-assembled/pu/b1/pub1",
            "cargo/pub1/0.1.0/pub1-0.1.0.crate",
            "cargo/index-entries/pu/b2/pub2/0.1.0.json",
            "cargo/pub2/0.1.0/pub2-0.1.0.crate",
            "cargo/index/1/a",
            "cargo/a/0.1.0/a-0.1.0.crate",
            "cargo/index/2/ab",
            "cargo/ab/0.1.0/ab-0.1.0.crate",
            "cargo/lone/1.0.0/lone-1.0.0.crate",
            "cargo/index/config.json",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        for key in [
            "cargo/itoa/1.0.11/itoa-1.0.11.crate",
            "cargo/pub1/0.1.0/pub1-0.1.0.crate",
            "cargo/pub2/0.1.0/pub2-0.1.0.crate",
            "cargo/a/0.1.0/a-0.1.0.crate",
            "cargo/ab/0.1.0/ab-0.1.0.crate",
            "cargo/index-upstream/it/oa/itoa",
            "cargo/index/1/a",
            "cargo/index/config.json",
        ] {
            assert!(
                !result.orphans.contains(&key.to_string()),
                "{key} taken for an orphan"
            );
        }
        assert!(result
            .orphans
            .contains(&"cargo/lone/1.0.0/lone-1.0.0.crate".to_string()));
    }

    /// NORA's upstream copy of a crate's index and the index it assembled are collected like the
    /// index itself: an orphan when no `.crate` of that crate is stored, kept when one is (one- and
    /// two-letter names included).
    #[tokio::test]
    async fn cargo_upstream_copy_is_an_orphan_without_crate_files() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "cargo/index-upstream/se/rd/serde",
            "cargo/index-upstream/to/ki/tokio",
            "cargo/index-upstream/1/a",
            "cargo/index-upstream/1/b",
            "cargo/index-assembled/se/rd/serde",
            "cargo/index-assembled/to/ki/tokio",
            "cargo/index-assembled/2/cd",
            "cargo/tokio/1.0.0/tokio-1.0.0.crate",
            "cargo/a/0.1.0/a-0.1.0.crate",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        for (key, orphan) in [
            ("cargo/index-upstream/se/rd/serde", true),
            ("cargo/index-upstream/to/ki/tokio", false),
            ("cargo/index-upstream/1/a", false),
            ("cargo/index-upstream/1/b", true),
            ("cargo/index-assembled/se/rd/serde", true),
            ("cargo/index-assembled/to/ki/tokio", false),
            ("cargo/index-assembled/2/cd", true),
        ] {
            assert_eq!(result.orphans.contains(&key.to_string()), orphan, "{key}");
        }
    }

    #[tokio::test]
    async fn test_gc_cargo_matching_index_no_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("cargo/serde/1.0.0/serde-1.0.0.crate", b"crate")
            .await
            .unwrap();
        storage
            .put("cargo/index/se/rd/serde", b"index-data")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(
            result.orphaned, 0,
            "cargo with matching index should have no orphans"
        );
    }

    #[tokio::test]
    async fn test_gc_cargo_orphan_index_without_crate() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Index entry but no .crate file
        storage
            .put("cargo/index/se/rd/serde", b"index-data")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.orphaned, 1);
        assert!(result.orphan_keys[0].contains("index"));
    }

    // -- Checksum orphan tests --

    #[tokio::test]
    async fn test_gc_maven_checksum_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Primary artifact exists with its checksums
        storage
            .put("maven/com/example/1.0/lib.jar", b"jar-data")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha256", b"abc123")
            .await
            .unwrap();
        // Orphan checksum — primary artifact was deleted
        storage
            .put("maven/com/example/1.0/old.jar.sha256", b"dead")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/old.jar.md5", b"dead")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.orphaned, 2);
        assert_eq!(result.deleted, 2);
        // Non-orphan checksum still exists
        assert!(storage
            .get("maven/com/example/1.0/lib.jar.sha256")
            .await
            .is_ok());
        // Primary artifact untouched
        assert!(storage.get("maven/com/example/1.0/lib.jar").await.is_ok());
    }

    #[tokio::test]
    async fn test_gc_npm_checksum_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("npm/lodash/tarballs/lodash-4.17.21.tgz", b"tarball")
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-4.17.21.tgz.sha256", b"hash")
            .await
            .unwrap();
        // Orphan: tarball deleted but hash remains
        storage
            .put("npm/lodash/tarballs/lodash-3.0.0.tgz.sha256", b"old-hash")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 1);
        assert!(storage
            .get("npm/lodash/tarballs/lodash-4.17.21.tgz.sha256")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_pypi_checksum_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("pypi/flask/flask-2.0.tar.gz", b"package")
            .await
            .unwrap();
        storage
            .put("pypi/flask/flask-2.0.tar.gz.sha256", b"hash")
            .await
            .unwrap();
        // Orphan
        storage
            .put("pypi/flask/flask-1.0.tar.gz.sha256", b"old-hash")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 1);
    }

    #[tokio::test]
    async fn test_gc_mixed_docker_and_checksum_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Docker: 1 referenced blob + 1 orphan
        let manifest = serde_json::json!({
            "config": {"digest": "sha256:config1"},
            "layers": []
        });
        storage
            .put(
                "docker/app/manifests/v1.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:config1", b"config")
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:stale-blob", b"stale")
            .await
            .unwrap();

        // Maven: 1 orphan checksum
        storage
            .put("maven/com/test/1.0/lib.jar.sha1", b"orphan-hash")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.orphaned, 2); // 1 docker blob + 1 maven checksum
        assert_eq!(result.deleted, 2);
    }

    #[tokio::test]
    async fn test_gc_no_checksum_orphans_when_all_valid() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("maven/com/example/1.0/lib.jar", b"data")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.md5", b"hash")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha1", b"hash")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha256", b"hash")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha512", b"hash")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        // 4 checksums scanned, 0 orphans
        assert_eq!(result.total_candidates, 4);
        assert_eq!(result.orphaned, 0);
    }

    #[tokio::test]
    async fn test_gc_bytes_freed_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({"config": {"digest": "sha256:cfg"}, "layers": []});
        storage
            .put(
                "docker/x/manifests/v1.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/x/blobs/sha256:cfg", b"c")
            .await
            .unwrap();
        storage
            .put("docker/x/blobs/sha256:dead", b"12345")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.deleted, 1);
        assert_eq!(result.bytes_freed, 5); // "12345" = 5 bytes
    }

    // -- Metadata phantom tests --

    #[tokio::test]
    async fn test_gc_npm_no_phantoms() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // metadata + matching tarball
        let meta = serde_json::json!({
            "versions": {"1.0.0": {"name": "lodash"}},
            "time": {"1.0.0": "2024-01-15T10:30:00Z"}
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-1.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.metadata_phantoms_removed, 0);
    }

    #[tokio::test]
    async fn test_gc_npm_phantom_detected_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // metadata references 1.0.0 and 2.0.0, but only 2.0.0 tarball exists
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": {"name": "lodash"},
                "2.0.0": {"name": "lodash"}
            },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "2.0.0": "2024-06-01T00:00:00Z"
            }
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.metadata_phantoms_removed, 1);

        // Dry run: metadata should be unchanged
        let data = storage.get("npm/lodash/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(json["versions"]["1.0.0"].is_object()); // still there
    }

    #[tokio::test]
    async fn test_gc_npm_phantom_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let meta = serde_json::json!({
            "versions": {
                "1.0.0": {"name": "lodash"},
                "2.0.0": {"name": "lodash"}
            },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "2.0.0": "2024-06-01T00:00:00Z"
            }
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.metadata_phantoms_removed, 1);

        // Verify phantom was removed
        let data = storage.get("npm/lodash/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(json["versions"]["1.0.0"].is_null());
        assert!(json["versions"]["2.0.0"].is_object());
        assert!(json["time"]["1.0.0"].is_null());
        assert!(json["time"]["2.0.0"].is_string());
    }

    #[tokio::test]
    async fn test_gc_pypi_no_phantoms() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let meta = serde_json::json!({
            "releases": {
                "1.0.0": [{"filename": "flask-1.0.0.tar.gz"}]
            }
        });
        storage
            .put(
                "pypi/flask/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("pypi/flask/flask-1.0.0.tar.gz", b"package")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(result.metadata_phantoms_removed, 0);
    }

    #[tokio::test]
    async fn test_gc_pypi_phantom_detected() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let meta = serde_json::json!({
            "releases": {
                "1.0.0": [{"filename": "flask-1.0.0.tar.gz"}],
                "2.0.0": [{"filename": "flask-2.0.0.tar.gz"}]
            }
        });
        storage
            .put(
                "pypi/flask/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        // Only 2.0.0 tarball exists
        storage
            .put("pypi/flask/flask-2.0.0.tar.gz", b"package")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.metadata_phantoms_removed, 1);

        // Verify phantom was removed
        let data = storage.get("pypi/flask/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(json["releases"]["1.0.0"].is_null());
        assert!(json["releases"]["2.0.0"].is_array());
    }

    #[tokio::test]
    async fn test_gc_mixed_orphans_and_phantoms() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Docker: 1 orphan blob
        let manifest = serde_json::json!({
            "config": {"digest": "sha256:cfg1"},
            "layers": []
        });
        storage
            .put(
                "docker/app/manifests/v1.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:cfg1", b"config")
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:stale", b"old")
            .await
            .unwrap();

        // npm: 1 phantom version
        let meta = serde_json::json!({
            "versions": {"1.0.0": {}, "2.0.0": {}},
            "time": {"1.0.0": "2024-01-01T00:00:00Z", "2.0.0": "2024-06-01T00:00:00Z"}
        });
        storage
            .put(
                "npm/test-pkg/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/test-pkg/tarballs/test-pkg-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(&storage, &test_publish_locks(), false, 0, false, 0).await;
        assert_eq!(result.orphaned, 1); // docker blob
        assert_eq!(result.deleted, 1);
        assert_eq!(result.metadata_phantoms_removed, 1); // npm phantom
    }

    /// npm phantom cleanup must be skipped when npm is in proxy mode (#925).
    /// Proxy metadata is upstream-authoritative; missing local tarballs are
    /// expected (on-demand caching), not orphan signals.
    #[tokio::test]
    async fn test_gc_npm_proxy_skips_phantom_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // npm metadata with 2 versions, but only 1 tarball — a "phantom" in
        // hosted mode, but legitimate in proxy mode.
        let meta = serde_json::json!({
            "versions": {"1.0.0": {}, "2.0.0": {}},
            "time": {"1.0.0": "2024-01-01T00:00:00Z", "2.0.0": "2024-06-01T00:00:00Z"}
        });
        storage
            .put(
                "npm/express/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/express/tarballs/express-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        // Hosted mode: phantom is cleaned
        let hosted = run_gc(&storage, &test_publish_locks(), true, 0, false, 0).await;
        assert_eq!(
            hosted.metadata_phantoms_removed, 1,
            "hosted: phantom detected"
        );

        // Proxy mode: phantom cleanup is skipped entirely
        let proxy = run_gc(&storage, &test_publish_locks(), true, 0, true, 0).await;
        assert_eq!(
            proxy.metadata_phantoms_removed, 0,
            "proxy: npm phantom cleanup must be skipped"
        );
    }

    // -- #866: Proxy-cache eviction tests --

    /// Basic eviction: 5 proxy files at 100 bytes each = 500 bytes total.
    /// Cap = 300 → 2 oldest files evicted (freeing 200 bytes → 300 remaining).
    #[tokio::test]
    async fn test_evict_proxy_cache_basic() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());

        // Create 5 proxy files with staggered mtime
        let payload = vec![0u8; 100];
        for i in 0..5u32 {
            let key = format!("rpm/repo/Packages/{}-1.0.rpm", i);
            storage.put(&key, &payload).await.unwrap();
            // Set mtime: file 0 is oldest, file 4 is newest
            let mtime = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + u64::from(i) * 1000);
            std::fs::File::options()
                .write(true)
                .open(data.join(&key))
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }

        let result = evict_proxy_cache(&storage, &test_publish_locks(), 300, false).await;
        assert_eq!(result.total_bytes, 500);
        assert_eq!(result.evicted_files, 2, "2 oldest files evicted");
        assert_eq!(result.bytes_freed, 200);

        // Files 0 and 1 (oldest) should be gone
        assert!(storage.get("rpm/repo/Packages/0-1.0.rpm").await.is_err());
        assert!(storage.get("rpm/repo/Packages/1-1.0.rpm").await.is_err());
        // Files 2-4 still present
        assert!(storage.get("rpm/repo/Packages/2-1.0.rpm").await.is_ok());
        assert!(storage.get("rpm/repo/Packages/3-1.0.rpm").await.is_ok());
        assert!(storage.get("rpm/repo/Packages/4-1.0.rpm").await.is_ok());
    }

    /// Files WITH .nora-meta/ sidecars (hosted packages) must never be evicted.
    #[tokio::test]
    async fn test_evict_proxy_cache_skips_hosted() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let payload = vec![0u8; 200];
        // Hosted package (has sidecar)
        storage
            .put("rpm/myrepo/Packages/hosted-1.0.rpm", &payload)
            .await
            .unwrap();
        storage
            .put("rpm/myrepo/.nora-meta/Packages/hosted-1.0.rpm.json", b"{}")
            .await
            .unwrap();
        // Proxy package (no sidecar)
        storage
            .put("rpm/myrepo/Packages/proxy-1.0.rpm", &payload)
            .await
            .unwrap();

        // Cap = 100 → only proxy file can be evicted
        let result = evict_proxy_cache(&storage, &test_publish_locks(), 100, false).await;
        assert_eq!(result.evicted_files, 1);
        // Hosted file must survive
        assert!(storage
            .get("rpm/myrepo/Packages/hosted-1.0.rpm")
            .await
            .is_ok());
        // Proxy file evicted
        assert!(storage
            .get("rpm/myrepo/Packages/proxy-1.0.rpm")
            .await
            .is_err());
    }

    /// cap=0 means eviction is disabled — nothing evicted regardless of size.
    #[tokio::test]
    async fn test_evict_proxy_cache_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("rpm/repo/Packages/big-1.0.rpm", &vec![0u8; 1000])
            .await
            .unwrap();

        let result = evict_proxy_cache(&storage, &test_publish_locks(), 0, false).await;
        assert_eq!(result.evicted_files, 0);
        assert_eq!(result.total_bytes, 0); // disabled returns immediately
        assert!(storage.get("rpm/repo/Packages/big-1.0.rpm").await.is_ok());
    }

    /// Index files (repodata/repomd.xml, Packages, Release) must never be evicted.
    #[tokio::test]
    async fn test_evict_proxy_cache_skips_index_files() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let payload = vec![0u8; 100];
        // Index files
        storage
            .put("rpm/repo/repodata/repomd.xml", &payload)
            .await
            .unwrap();
        storage
            .put("deb/repo/dists/stable/main/binary-amd64/Packages", &payload)
            .await
            .unwrap();
        storage
            .put("deb/repo/dists/stable/Release", &payload)
            .await
            .unwrap();
        storage
            .put("deb/repo/dists/stable/InRelease", &payload)
            .await
            .unwrap();
        // One real proxy package
        storage
            .put("rpm/repo/Packages/evictme-1.0.rpm", &payload)
            .await
            .unwrap();

        // Cap = 1 → aggressive, but index files must be immune
        let result = evict_proxy_cache(&storage, &test_publish_locks(), 1, false).await;
        assert_eq!(
            result.evicted_files, 1,
            "only the non-index proxy file evicted"
        );
        assert!(storage.get("rpm/repo/repodata/repomd.xml").await.is_ok());
        assert!(storage
            .get("deb/repo/dists/stable/main/binary-amd64/Packages")
            .await
            .is_ok());
        assert!(storage.get("deb/repo/dists/stable/Release").await.is_ok());
        assert!(storage.get("deb/repo/dists/stable/InRelease").await.is_ok());
    }

    /// #1431: the package formats count toward the cap, but only their payload
    /// is evictable — a packument, dates.json, maven-metadata.xml, a `@v/*.mod`
    /// or a checksum pin cannot be re-derived from what eviction leaves behind.
    #[tokio::test]
    async fn test_evict_proxy_cache_package_formats_keep_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let payload = vec![0u8; 100];
        let metadata = [
            "npm/express/upstream/packument.json",
            "npm/express/tarballs/express-1.0.0.tgz.sha256",
            "pypi/requests/dates.json",
            "pypi/requests/requests-2.0.0.whl.sha256",
            "go/github.com/x/y/@v/v1.0.0.mod",
            "go/github.com/x/y/@v/v1.0.0.info",
            "go/github.com/x/y/@v/v1.0.0.ziphash",
            "nuget/flatcontainer/x/index.json",
            "maven/org/apache/maven/maven-metadata.xml",
            "maven/org/apache/maven/maven-metadata.xml.sha256",
        ];
        let payloads = [
            "npm/express/tarballs/express-1.0.0.tgz",
            "pypi/requests/requests-2.0.0.whl",
            "go/github.com/x/y/@v/v1.0.0.zip",
            "nuget/flatcontainer/x/1.0.0/x.1.0.0.nupkg",
            "maven/org/apache/maven/3.9.0/maven-3.9.0.jar",
        ];
        for key in metadata.iter().chain(payloads.iter()) {
            storage.put(key, &payload).await.unwrap();
        }

        // Cap = 1 → evict everything evictable; metadata must be immune.
        let result = evict_proxy_cache(&storage, &test_publish_locks(), 1, false).await;
        assert_eq!(
            result.total_bytes,
            (payloads.len() as u64) * 100,
            "the cap accounts for the package formats, metadata excluded"
        );
        assert_eq!(
            result.evicted_files,
            payloads.len(),
            "every payload evicted, nothing else"
        );
        for key in metadata {
            assert!(
                storage.get(key).await.is_ok(),
                "{key} is metadata and must survive eviction"
            );
        }
        for key in payloads {
            assert!(
                storage.get(key).await.is_err(),
                "{key} is a payload and must be evicted"
            );
        }
    }

    #[tokio::test]
    async fn test_evict_proxy_cache_skips_deb_by_hash_files() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let payload = vec![0u8; 100];
        let by_hash = [
            "deb/repo/dists/stable/main/binary-amd64/by-hash/SHA256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "rpm/repo/by-hash/MD5Sum/0123456789abcdef0123456789abcdef",
        ];
        for key in by_hash {
            storage.put(key, &payload).await.unwrap();
        }
        storage
            .put("deb/repo/pool/main/e/evictme_1.0_amd64.deb", &payload)
            .await
            .unwrap();

        let result = evict_proxy_cache(&storage, &test_publish_locks(), 1, false).await;
        // Only deb has by-hash files: an rpm key that looks like one is evicted like any other.
        assert_eq!(result.evicted_files, 2);
        assert!(storage.get(by_hash[0]).await.is_ok(), "deb by-hash evicted");
        assert!(storage.get(by_hash[1]).await.is_err(), "rpm key kept");
    }

    #[tokio::test]
    async fn test_evict_proxy_cache_counts_hf_files_named_by_hash() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = "hf/models/org/by-hash/SHA256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        storage.put(key, &[0u8; 100]).await.unwrap();

        let result = evict_proxy_cache(&storage, &test_publish_locks(), 1, false).await;
        assert_eq!(result.evicted_files, 1);
        assert!(storage.get(key).await.is_err());
    }

    /// Hugging Face files (#579) count toward the same cap as rpm/deb, oldest first across
    /// formats, and every one is evictable: hf has no hosted files or indexes, so a repo
    /// named `repodata` is no exemption.
    #[tokio::test]
    async fn test_evict_proxy_cache_counts_hf_files() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        let payload = vec![0u8; 100];
        let keys = [
            "hf/models/org/repodata/blobs/0000000000000000000000000000000000000000",
            "rpm/repo/Packages/old-1.0.rpm",
            "hf/models/gpt2/blobs/1111111111111111111111111111111111111111",
            "hf/models/org/model/blobs/2222222222222222222222222222222222222222222222222222222222222222",
        ];
        for (i, key) in keys.iter().enumerate() {
            storage.put(key, &payload).await.unwrap();
            let mtime = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + i as u64 * 1000);
            std::fs::File::options()
                .write(true)
                .open(data.join(key))
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }
        let result = evict_proxy_cache(&storage, &test_publish_locks(), 150, false).await;
        assert_eq!(result.total_bytes, 400);
        assert_eq!(
            result.evicted_files, 3,
            "the three oldest go, across formats"
        );
        for key in &keys[..3] {
            assert!(storage.get(key).await.is_err(), "{key} survived");
        }
        assert!(storage.get(keys[3]).await.is_ok());
    }

    /// Both rpm/ and deb/ proxy files count toward the same cap.
    #[tokio::test]
    async fn test_evict_proxy_cache_mixed_rpm_deb() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());

        let payload = vec![0u8; 100];
        // 2 rpm + 2 deb = 400 bytes total
        for (i, prefix) in ["rpm", "deb", "rpm", "deb"].iter().enumerate() {
            let key = format!("{}/repo/Packages/pkg{}-1.0.pkg", prefix, i);
            storage.put(&key, &payload).await.unwrap();
            let mtime = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + i as u64 * 1000);
            std::fs::File::options()
                .write(true)
                .open(data.join(&key))
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }

        // Cap = 200 → evict 2 oldest (200 bytes freed)
        let result = evict_proxy_cache(&storage, &test_publish_locks(), 200, false).await;
        assert_eq!(result.total_bytes, 400);
        assert_eq!(result.evicted_files, 2);
        assert_eq!(result.bytes_freed, 200);
    }
}

#[cfg(test)]
mod docker_gc_reachability {
    //! Independent reachability checks for Docker GC (#1079): a pull-through
    //! cache holds only the platforms clients pulled, and a cross-repo mount
    //! lands its blob before its manifest. Both must stay correct.
    use super::*;
    use std::sync::Arc;

    fn locks() -> PublishLocks {
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()))
    }

    fn digest(bytes: &[u8]) -> String {
        use sha2::Digest;
        format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
    }

    async fn put(storage: &Storage, key: &str, bytes: &[u8]) {
        storage.put(key, bytes).await.unwrap();
    }

    /// A manifest stored as a client pushes it: under its digest, and under `tag` if given.
    async fn manifest(
        storage: &Storage,
        repo: &str,
        tag: Option<&str>,
        json: serde_json::Value,
    ) -> String {
        let bytes = json.to_string().into_bytes();
        let d = digest(&bytes);
        put(
            storage,
            &format!("docker/{repo}/manifests/{d}.json"),
            &bytes,
        )
        .await;
        if let Some(tag) = tag {
            put(
                storage,
                &format!("docker/{repo}/manifests/{tag}.json"),
                &bytes,
            )
            .await;
        }
        d
    }

    fn image(config: &str, layers: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 1},
            "layers": layers.iter().map(|d| serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": 1})).collect::<Vec<_>>(),
        })
    }

    fn index(children: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": children.iter().map(|d| serde_json::json!({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": d, "size": 1})).collect::<Vec<_>>(),
        })
    }

    async fn blobs(storage: &Storage, repo: &str, digests: &[&str]) {
        for d in digests {
            put(storage, &format!("docker/{repo}/blobs/{d}"), d.as_bytes()).await;
        }
    }

    /// The keys a dry run would delete.
    async fn would_delete(storage: &Storage) -> Vec<String> {
        run_gc(storage, &locks(), true, 0, false, 0)
            .await
            .orphan_keys
    }

    fn kept(deleted: &[String], keys: &[String]) {
        for key in keys {
            assert!(
                !deleted.contains(key),
                "{key} would be deleted; deleted: {deleted:?}"
            );
        }
    }

    fn walkdir_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }

    const ORPHAN: &str = "docker/app/blobs/sha256:0rphan";

    // A pull-through cache holds only the platforms clients pulled: the index's other children
    // are not here, which is no reason to stop collecting.
    #[tokio::test]
    async fn an_index_child_not_held_does_not_stop_collection() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        blobs(&storage, "app", &["sha256:cfg", "sha256:layer"]).await;
        put(&storage, ORPHAN, b"x").await;
        let pulled = manifest(
            &storage,
            "app",
            None,
            image("sha256:cfg", &["sha256:layer"]),
        )
        .await;
        let arm = format!("sha256:{}", "a".repeat(64));
        let ppc = format!("sha256:{}", "b".repeat(64));
        manifest(
            &storage,
            "app",
            Some("latest"),
            index(&[&pulled, &arm, &ppc]),
        )
        .await;

        let deleted = would_delete(&storage).await;
        kept(
            &deleted,
            &[
                format!("docker/app/manifests/{pulled}.json"),
                "docker/app/blobs/sha256:cfg".to_string(),
                "docker/app/blobs/sha256:layer".to_string(),
            ],
        );
        assert!(
            deleted.contains(&ORPHAN.to_string()),
            "GC stopped over children it does not hold: {deleted:?}"
        );
    }

    // `POST /v2/b/blobs/uploads/?mount=L&from=a` links the blob into `b` (a hard link on local
    // storage); the manifest that references it in `b` lands next. GC between the two must keep
    // it — a freshly linked object is stamped current so the grace window covers it.
    #[tokio::test]
    async fn a_blob_mounted_into_a_repository_survives_until_its_manifest_lands() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        let storage = Storage::new_local(path.to_str().unwrap());
        blobs(&storage, "a", &["sha256:cfg", "sha256:shared"]).await;
        manifest(
            &storage,
            "a",
            Some("v1"),
            image("sha256:cfg", &["sha256:shared"]),
        )
        .await;
        // An hour old, as a layer pushed long ago is.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for entry in walkdir_files(&path) {
            std::fs::File::options()
                .write(true)
                .open(&entry)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        storage
            .copy(
                "docker/a/blobs/sha256:shared",
                "docker/b/blobs/sha256:shared",
                None,
            )
            .await
            .unwrap();

        let result = run_gc(&storage, &locks(), false, 600, false, 0).await;
        assert!(
            storage.get("docker/b/blobs/sha256:shared").await.is_ok(),
            "a mounted blob was deleted before its manifest landed: {:?}",
            result.orphan_keys
        );
    }

    // A namespaced manifest can reference a blob stranded at the legacy
    // (un-namespaced) key — a partial key migration, or a flat blob still served
    // through the ns→legacy read fallback (storage_get_reader_with_fallback). The server
    // serves it; GC must keep it, mirroring the fallback the serve path honors.
    #[tokio::test]
    async fn a_namespaced_manifest_keeps_its_legacy_keyed_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        put(&storage, "docker/library/nginx/blobs/sha256:cfg", b"cfg").await;
        put(
            &storage,
            "docker/library/nginx/blobs/sha256:layer",
            b"layer",
        )
        .await;
        manifest(
            &storage,
            "docker.io/library/nginx",
            Some("latest"),
            image("sha256:cfg", &["sha256:layer"]),
        )
        .await;

        let deleted = would_delete(&storage).await;
        kept(
            &deleted,
            &[
                "docker/library/nginx/blobs/sha256:cfg".to_string(),
                "docker/library/nginx/blobs/sha256:layer".to_string(),
            ],
        );
    }
}

#[cfg(test)]
#[cfg(unix)]
mod incomplete_listing {
    //! A listing that could not read part of the store is not a complete listing.
    //! When the manifests of a repository cannot be read but its blobs can, the blobs of a
    //! live image must not be judged unreferenced: GC keeps every Docker object and says
    //! the manifest graph is incomplete, as it does when a manifest itself cannot be read.
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    fn locks() -> PublishLocks {
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()))
    }

    fn digest(bytes: &[u8]) -> String {
        use sha2::Digest;
        format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
    }

    /// Gives a directory its mode back when dropped, so the temporary store can be removed
    /// even when an assertion fails while the directory is closed.
    struct Closed {
        dir: PathBuf,
        mode: u32,
    }

    impl Closed {
        /// Take every permission from `dir`; panic unless reading it then really fails
        /// (it does not for root, which reads any directory whatever its mode).
        fn close(dir: &Path) -> Self {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            let closed = Self {
                dir: dir.to_path_buf(),
                mode,
            };
            assert!(
                std::fs::read_dir(dir).is_err(),
                "precondition: {} is still readable at mode 000 — the test runs as root \
                 and proves nothing; run it as an ordinary user",
                dir.display()
            );
            closed
        }
    }

    impl Drop for Closed {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(self.mode));
        }
    }

    /// A tagged image in `docker/app`: its manifest under the tag and under its digest,
    /// its config and its layer. Returns the blob keys.
    async fn live_image(storage: &Storage) -> Vec<String> {
        let config = b"config-bytes";
        let layer = b"layer-bytes";
        let (config_d, layer_d) = (digest(config), digest(layer));
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_d, "size": config.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_d, "size": layer.len()}],
        })
        .to_string()
        .into_bytes();
        let manifest_d = digest(&manifest);
        for (key, bytes) in [
            ("docker/app/manifests/v1.json".to_string(), &manifest[..]),
            (
                format!("docker/app/manifests/{manifest_d}.json"),
                &manifest[..],
            ),
            (format!("docker/app/blobs/{config_d}"), &config[..]),
            (format!("docker/app/blobs/{layer_d}"), &layer[..]),
        ] {
            storage.put(&key, bytes).await.unwrap();
        }
        let blobs = vec![
            format!("docker/app/blobs/{config_d}"),
            format!("docker/app/blobs/{layer_d}"),
        ];
        // Before the fault, GC sees the image whole and keeps its blobs.
        let before = run_gc(storage, &locks(), true, 0, false, 0).await;
        assert!(!before.docker_mark_failed);
        for blob in &blobs {
            assert!(
                !before.orphan_keys.contains(blob),
                "control: {blob} orphaned"
            );
        }
        blobs
    }

    fn assert_kept(result: &GcResult, blobs: &[String]) {
        for blob in blobs {
            assert!(
                !result.orphan_keys.contains(blob),
                "{blob} of a live image judged an orphan; orphans: {:?}",
                result.orphan_keys
            );
        }
        assert!(
            result.docker_mark_failed,
            "GC must report that the manifest graph is incomplete"
        );
    }

    #[tokio::test]
    async fn unreadable_manifests_dir_dry_run_marks_no_live_blob() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let blobs = live_image(&storage).await;

        let _closed = Closed::close(&root.join("docker/app/manifests"));
        let result = run_gc(&storage, &locks(), true, 0, false, 0).await;
        assert_kept(&result, &blobs);
    }

    #[tokio::test]
    async fn unreadable_manifests_dir_apply_deletes_no_live_blob() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let blobs = live_image(&storage).await;

        let closed = Closed::close(&root.join("docker/app/manifests"));
        let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
        drop(closed);
        for blob in &blobs {
            assert!(
                root.join(blob).is_file(),
                "{blob} of a live image was deleted; deleted {} objects",
                result.deleted
            );
        }
        assert_eq!(result.deleted, 0);
        assert_kept(&result, &blobs);
    }

    /// The same fault without file permissions, so it holds under root too: the manifests
    /// directory is replaced by a symlink loop, which neither reads as a directory nor as
    /// missing (ELOOP) — its contents cannot be told.
    #[tokio::test]
    async fn manifests_dir_that_cannot_be_resolved_marks_no_live_blob() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let blobs = live_image(&storage).await;

        let manifests = root.join("docker/app/manifests");
        std::fs::rename(&manifests, dir.path().join("moved-out")).unwrap();
        std::os::unix::fs::symlink(&manifests, &manifests).unwrap();
        let err = std::fs::read_dir(&manifests).unwrap_err();
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "precondition: the loop must not read as missing"
        );

        let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
        for blob in &blobs {
            assert!(
                root.join(blob).is_file(),
                "{blob} of a live image was deleted"
            );
        }
        assert_kept(&result, &blobs);
    }

    /// The same class beyond Docker: whatever GC keeps because a key in another directory
    /// names it is unprotected when that directory cannot be read.
    ///
    /// Cargo: a `.crate` is kept while an index key names its crate; the index sits under
    /// `cargo/index/`, the crate under `cargo/<name>/`.
    #[tokio::test]
    async fn unreadable_cargo_index_deletes_no_crate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let krate = "cargo/serde/1.0.0/serde-1.0.0.crate";
        storage.put(krate, b"crate").await.unwrap();
        storage
            .put("cargo/index/se/rd/serde", b"index-data")
            .await
            .unwrap();
        let before = run_gc(&storage, &locks(), true, 0, false, 0).await;
        assert!(
            before.orphan_keys.is_empty(),
            "control: {:?}",
            before.orphan_keys
        );

        let closed = Closed::close(&root.join("cargo/index"));
        let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
        drop(closed);
        assert!(
            root.join(krate).is_file(),
            "the .crate of an indexed crate was deleted; orphans: {:?}",
            result.orphan_keys
        );
    }

    /// npm (hosted): a version in `metadata.json` is a phantom when no tarball is listed;
    /// the tarballs sit in `npm/<pkg>/tarballs/`, the metadata one level up.
    #[tokio::test]
    async fn unreadable_npm_tarballs_removes_no_published_version() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let meta = serde_json::json!({
            "versions": {"1.0.0": {"name": "lodash"}},
            "time": {"1.0.0": "2024-01-15T10:30:00Z"}
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                &serde_json::to_vec(&meta).unwrap(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-1.0.0.tgz", b"tarball")
            .await
            .unwrap();
        let before = run_gc(&storage, &locks(), true, 0, false, 0).await;
        assert_eq!(before.metadata_phantoms_removed, 0, "control");

        let closed = Closed::close(&root.join("npm/lodash/tarballs"));
        let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
        drop(closed);
        let data = storage.get("npm/lodash/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(
            json["versions"]["1.0.0"].is_object(),
            "a published version was dropped from metadata ({} phantoms removed)",
            result.metadata_phantoms_removed
        );
    }

    /// Proxy-cache eviction (rpm/deb): a file is hosted, and never evicted, while its
    /// sidecar is listed under `<repo>/.nora-meta/`.
    #[tokio::test]
    async fn unreadable_rpm_sidecars_evicts_no_hosted_package() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let hosted = "rpm/myrepo/Packages/hosted-1.0.rpm";
        storage.put(hosted, &[0u8; 200]).await.unwrap();
        storage
            .put("rpm/myrepo/.nora-meta/Packages/hosted-1.0.rpm.json", b"{}")
            .await
            .unwrap();
        let before = run_gc(&storage, &locks(), true, 0, false, 100).await;
        assert_eq!(before.proxy_cache_eviction.evicted_files, 0, "control");

        let closed = Closed::close(&root.join("rpm/myrepo/.nora-meta"));
        let result = run_gc(&storage, &locks(), false, 0, false, 100).await;
        drop(closed);
        assert!(
            root.join(hosted).is_file(),
            "a hosted package was evicted as proxy cache ({} evicted)",
            result.proxy_cache_eviction.evicted_files
        );
    }

    /// Backup: an archive that silently lacks a directory it could not read is reported as
    /// a complete backup, and the loss shows only at restore.
    #[tokio::test]
    async fn unreadable_dir_fails_backup() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let blobs = live_image(&storage).await;
        let out = dir.path().join("backup.tar.gz");

        let closed = Closed::close(&root.join("docker/app/manifests"));
        let result = crate::backup::create_backup(&storage, &out).await;
        drop(closed);
        assert!(
            result.is_err(),
            "a backup missing an unreadable directory reported success: {} artifacts ({} blobs stored)",
            result.map(|s| s.artifact_count).unwrap_or_default(),
            blobs.len()
        );
    }

    /// A store that cannot be read in full is not backed up: the archive from before stays as
    /// it was, and the error names the directory and what to do (the operator reads it).
    #[tokio::test]
    async fn unreadable_lost_found_fails_backup_and_keeps_the_old_archive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        storage.put("raw/a.txt", b"a").await.unwrap();
        let out = dir.path().join("backup.tar.gz");
        std::fs::write(&out, b"the archive from before").unwrap();
        std::fs::create_dir(root.join("lost+found")).unwrap();

        let closed = Closed::close(&root.join("lost+found"));
        let result = crate::backup::create_backup(&storage, &out).await;
        drop(closed);
        let err = result.expect_err("a backup of a store it cannot read in full");
        assert!(err.contains("lost+found"), "{err}");
        assert!(err.contains("subdirectory"), "{err}");
        assert_eq!(std::fs::read(&out).unwrap(), b"the archive from before");
    }

    /// Nor is it migrated: the error names the directory.
    #[tokio::test]
    async fn unreadable_lost_found_fails_migrate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let from = Storage::new_local(root.to_str().unwrap());
        from.put("raw/a.txt", b"a").await.unwrap();
        let to = Storage::new_local(dir.path().join("to").to_str().unwrap());
        std::fs::create_dir(root.join("lost+found")).unwrap();

        let closed = Closed::close(&root.join("lost+found"));
        let result = crate::migrate::migrate(
            &from,
            &to,
            crate::migrate::MigrateOptions { dry_run: false },
        )
        .await;
        drop(closed);
        let err = result.expect_err("a migration of a store it cannot read in full");
        assert!(err.contains("lost+found"), "{err}");
        assert!(to.stat("raw/a.txt").await.is_none(), "nothing is copied");
    }

    /// Proxy-cache eviction is one least-recently-used order over rpm/, deb/ and hf/: with one
    /// of them unlisted the order is unknown, and nothing is evicted.
    #[tokio::test]
    async fn eviction_with_one_prefix_unlisted_evicts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, probe) = crate::test_helpers::mutation_probe(dir.path().to_str().unwrap());
        storage
            .put("rpm/repo/Packages/a-1.0.rpm", &[0u8; 200])
            .await
            .unwrap();
        storage
            .put("deb/repo/pool/main/b_1.0_amd64.deb", &[0u8; 200])
            .await
            .unwrap();
        probe.forget_mutations().await;

        probe.fail_listings_of("hf/").await;
        run_gc(&storage, &locks(), false, 0, false, 100).await;
        assert!(
            probe.mutations().await.is_empty(),
            "hf/ was not listed, yet: {:?}",
            probe.mutations().await
        );

        probe.heal().await;
        let healed = run_gc(&storage, &locks(), false, 0, false, 100).await;
        assert!(
            healed.proxy_cache_eviction.evicted_files > 0,
            "after hf/ heals"
        );
    }

    fn skip_of<'a>(result: &'a GcResult, phase: &str) -> Option<&'a PhaseSkip> {
        result
            .phases
            .iter()
            .find(|p| p.phase == phase)
            .unwrap_or_else(|| panic!("no phase {phase}: {:?}", result.phases))
            .skipped
            .as_ref()
    }

    /// checksum-npm and npm-phantom each list `npm/` themselves: a failure of one call skips
    /// only its own phase, the other runs (the fault is injected by call number).
    #[tokio::test]
    async fn phases_sharing_a_prefix_fail_on_their_own_listing() {
        for (nth, failed, ran) in [
            (1, "checksum-npm", "npm-phantom"),
            (2, "npm-phantom", "checksum-npm"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (storage, probe) =
                crate::test_helpers::mutation_probe(dir.path().to_str().unwrap());
            probe.fail_nth_listing_of("npm/", nth).await;
            let result = run_gc(&storage, &locks(), true, 0, false, 0).await;
            assert!(
                matches!(skip_of(&result, failed), Some(PhaseSkip::Listing { prefix, .. }) if prefix == "npm/"),
                "{failed}: {:?}",
                result.phases
            );
            assert_eq!(skip_of(&result, ran), None, "{ran} runs");
            assert!(result.incomplete());
        }
    }

    /// A pass with one phase unreadable still does what the others can, and says it is not
    /// clean: the Docker orphan goes, Cargo is untouched and reported skipped.
    #[tokio::test]
    async fn a_mixed_pass_applies_the_readable_phases_and_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, probe) = crate::test_helpers::mutation_probe(dir.path().to_str().unwrap());
        storage
            .put("docker/app/blobs/sha256:orphan", b"orphan")
            .await
            .unwrap();
        storage
            .put("cargo/index/se/rd/serde", b"index-data")
            .await
            .unwrap();
        probe.forget_mutations().await;
        probe.fail_listings_of("cargo/").await;

        let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
        assert_eq!(
            probe.mutations().await,
            vec![("delete", "docker/app/blobs/sha256:orphan".to_string())]
        );
        assert!(matches!(
            skip_of(&result, "cargo"),
            Some(PhaseSkip::Listing { .. })
        ));
        assert_eq!(skip_of(&result, "docker"), None);
        assert!(result.incomplete());
        let failed: Vec<_> = result.failed_phases().map(|(p, _)| p).collect();
        assert_eq!(failed, vec!["cargo"]);

        // Healed, the next pass collects the Cargo orphan.
        probe.heal().await;
        let healed = run_gc(&storage, &locks(), false, 0, false, 0).await;
        assert!(!healed.incomplete(), "{:?}", healed.phases);
        assert!(storage.stat("cargo/index/se/rd/serde").await.is_none());
    }

    /// A healthy pass is complete; phases turned off by configuration are reported, not failed.
    #[tokio::test]
    async fn a_healthy_pass_is_complete_and_off_phases_are_not_failures() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let result = run_gc(&storage, &locks(), true, 0, true, 0).await;
        assert!(!result.incomplete(), "{:?}", result.phases);
        assert_eq!(skip_of(&result, "proxy-cache"), Some(&PhaseSkip::Disabled));
        assert_eq!(skip_of(&result, "npm-phantom"), Some(&PhaseSkip::Disabled));
        assert!(result.uncounted.is_empty());
    }

    /// A report-only listing that fails is "not counted", not zero, and does not fail the pass.
    #[tokio::test]
    async fn an_unlisted_report_prefix_is_not_counted_rather_than_zero() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, probe) = crate::test_helpers::mutation_probe(dir.path().to_str().unwrap());
        storage.put("raw/a.txt", b"a").await.unwrap();
        probe.fail_listings_of("raw/").await;
        let result = run_gc(&storage, &locks(), true, 0, false, 0).await;
        assert_eq!(result.uncounted, vec!["raw/".to_string()]);
        assert!(result.uncovered.iter().all(|(name, _)| name != "raw"));
        assert!(!result.incomplete());
    }

    /// A manifest that cannot be read is an incomplete graph, apart from a failed listing.
    #[tokio::test]
    async fn an_unreadable_manifest_is_an_incomplete_graph() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let key = "docker/app/manifests/v1.json";
        storage.put(key, b"{}").await.unwrap();
        std::fs::write(root.join(key), b"changed without its pin").unwrap();
        let result = run_gc(&storage, &locks(), true, 0, false, 0).await;
        assert_eq!(
            skip_of(&result, "docker"),
            Some(&PhaseSkip::IncompleteGraph {
                key: key.to_string()
            })
        );
        assert!(result.docker_mark_failed);
        assert!(result.incomplete());
    }

    /// A store path that is a file is not an empty store: backup and migrate refuse, naming the
    /// store, and the archive from before stays as it was.
    #[tokio::test]
    async fn a_store_path_that_is_a_file_fails_backup_and_migrate() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("store");
        std::fs::write(&file, b"not a directory").unwrap();
        let storage = Storage::new_local(file.to_str().unwrap());
        let out = dir.path().join("backup.tar.gz");
        std::fs::write(&out, b"the archive from before").unwrap();
        let err = crate::backup::create_backup(&storage, &out)
            .await
            .expect_err("a backup of a store path that is a file");
        // Refused before any listing: the store itself is not a directory.
        assert!(err.contains(file.to_str().unwrap()), "{err}");
        assert!(err.contains("not a directory"), "{err}");
        assert_eq!(std::fs::read(&out).unwrap(), b"the archive from before");
        let to = Storage::new_local(dir.path().join("to").to_str().unwrap());
        let err = crate::migrate::migrate(
            &storage,
            &to,
            crate::migrate::MigrateOptions { dry_run: false },
        )
        .await
        .expect_err("a migration from a store path that is a file");
        // Refused before any listing: the store itself is not a directory.
        assert!(err.contains(file.to_str().unwrap()), "{err}");
        assert!(err.contains("not a directory"), "{err}");
    }

    /// Backup and migrate also read the internal prefixes after the whole-store listing: that
    /// listing failing alone stops them too — the archive from before stays, nothing is copied.
    #[tokio::test]
    async fn a_failed_internal_listing_fails_backup_and_migrate() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, probe) =
            crate::test_helpers::mutation_probe(dir.path().join("data").to_str().unwrap());
        storage.put("raw/a.txt", b"a").await.unwrap();
        let internal = crate::registry::npm::INTERNAL_PREFIXES[0];
        probe.fail_listings_of(internal).await;

        let out = dir.path().join("backup.tar.gz");
        std::fs::write(&out, b"the archive from before").unwrap();
        crate::backup::create_backup(&storage, &out)
            .await
            .expect_err("a backup whose internal listing failed");
        assert_eq!(std::fs::read(&out).unwrap(), b"the archive from before");

        let to = Storage::new_local(dir.path().join("to").to_str().unwrap());
        crate::migrate::migrate(
            &storage,
            &to,
            crate::migrate::MigrateOptions { dry_run: false },
        )
        .await
        .expect_err("a migration whose internal listing failed");
        // Nothing is copied: the destination directory was never even made.
        assert!(!dir.path().join("to").exists(), "nothing is copied");
    }

    /// An object store whose listing fails on its second page: backup and migrate refuse
    /// rather than act on the first page (S3 parity).
    #[tokio::test]
    async fn an_object_store_listing_failing_on_its_second_page_fails_backup_and_migrate() {
        const FIRST_PAGE: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><KeyCount>1</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>true</IsTruncated><NextContinuationToken>page2</NextContinuationToken><Contents><Key>raw/a.txt</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>"x"</ETag><Size>1</Size></Contents></ListBucketResult>"#;
        const DENIED: &str = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>denied</Message></Error>"#;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::query_param(
                "continuation-token",
                "page2",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(403).set_body_raw(DENIED, "application/xml"),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_raw(FIRST_PAGE, "application/xml"),
            )
            .with_priority(2)
            .mount(&server)
            .await;
        let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::new(
            &server.uri(),
            "b",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        )));

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("backup.tar.gz");
        std::fs::write(&out, b"the archive from before").unwrap();
        crate::backup::create_backup(&storage, &out)
            .await
            .expect_err("a backup whose listing failed on its second page");
        assert_eq!(std::fs::read(&out).unwrap(), b"the archive from before");

        let to = Storage::new_local(dir.path().join("to").to_str().unwrap());
        crate::migrate::migrate(
            &storage,
            &to,
            crate::migrate::MigrateOptions { dry_run: false },
        )
        .await
        .expect_err("a migration whose listing failed on its second page");
        // Nothing is copied: the destination directory was never even made.
        assert!(!dir.path().join("to").exists(), "nothing is copied");
        // The second page was asked for: the failure is on it, not on the first.
        let asked = server.received_requests().await.unwrap();
        assert!(
            asked.iter().any(|r| r
                .url
                .query()
                .unwrap_or("")
                .contains("continuation-token=page2")),
            "{asked:?}"
        );
    }

    /// Backup and migrate stand for the whole store: a store directory that is missing, a
    /// dangling link or a file is a refusal before anything is written — the archive from
    /// before stays, the destination stays empty — not an empty store.
    #[tokio::test]
    async fn backup_and_migrate_refuse_a_store_that_is_not_there() {
        for case in ["missing", "dangling link", "dangling link/", "file"] {
            let dir = tempfile::tempdir().unwrap();
            let store = dir.path().join("store");
            match case {
                "missing" => {}
                "dangling link" | "dangling link/" => {
                    std::os::unix::fs::symlink(dir.path().join("gone"), &store).unwrap()
                }
                _ => std::fs::write(&store, b"not a directory").unwrap(),
            }
            let spelled = if case.ends_with('/') {
                format!("{}/", store.display())
            } else {
                store.display().to_string()
            };
            let storage = Storage::new_local(&spelled);
            let out = dir.path().join("backup.tar.gz");
            std::fs::write(&out, b"the archive from before").unwrap();
            let err = crate::backup::create_backup(&storage, &out)
                .await
                .expect_err(case);
            assert!(err.contains(store.to_str().unwrap()), "{case}: {err}");
            assert_eq!(
                std::fs::read(&out).unwrap(),
                b"the archive from before",
                "{case}"
            );
            assert!(
                !dir.path().join("backup.tar.gz.tmp").exists(),
                "{case}: no temporary archive"
            );

            let to = Storage::new_local(dir.path().join("to").to_str().unwrap());
            let err = crate::migrate::migrate(
                &storage,
                &to,
                crate::migrate::MigrateOptions { dry_run: false },
            )
            .await
            .expect_err(case);
            assert!(err.contains(store.to_str().unwrap()), "{case}: {err}");
            assert!(!dir.path().join("to").exists(), "{case}: nothing written");
        }
    }

    /// GC over a store whose root is a dangling link: every phase is skipped as unlisted, the
    /// pass is incomplete, and nothing is removed.
    #[tokio::test]
    async fn gc_over_a_dangling_store_link_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::os::unix::fs::symlink(dir.path().join("gone"), &store).unwrap();
        // Spelled with a trailing slash, the same store.
        let storage = Storage::new_local(&format!("{}/", store.display()));
        let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
        assert!(result.incomplete(), "{:?}", result.phases);
        assert!(matches!(
            result
                .phases
                .iter()
                .find(|p| p.phase == "docker")
                .unwrap()
                .skipped,
            Some(PhaseSkip::Listing { .. })
        ));
        assert_eq!(result.deleted, 0);
    }

    /// GC and backup over a store root that is not there, however the path is spelled: GC is
    /// incomplete and removes nothing; backup refuses and leaves the archive from before.
    #[tokio::test]
    async fn gc_and_backup_over_a_store_root_that_is_not_there() {
        for what in ["missing", "dangling link", "file"] {
            for spelling in ["store", "store/", "store/.", "store/./"] {
                let dir = tempfile::tempdir().unwrap();
                let store = dir.path().join("store");
                match what {
                    "missing" => {}
                    "dangling link" => {
                        std::os::unix::fs::symlink(dir.path().join("gone"), &store).unwrap()
                    }
                    _ => std::fs::write(&store, b"not a directory").unwrap(),
                }
                let case = format!("{what} spelled {spelling}");
                let storage = Storage::new_local(dir.path().join(spelling).to_str().unwrap());
                let result = run_gc(&storage, &locks(), false, 0, false, 0).await;
                assert!(result.incomplete(), "{case}: {:?}", result.phases);
                assert_eq!(result.deleted, 0, "{case}");
                let out = dir.path().join("backup.tar.gz");
                std::fs::write(&out, b"the archive from before").unwrap();
                crate::backup::create_backup(&storage, &out)
                    .await
                    .expect_err(&case);
                assert_eq!(
                    std::fs::read(&out).unwrap(),
                    b"the archive from before",
                    "{case}"
                );
            }
        }
    }
}
