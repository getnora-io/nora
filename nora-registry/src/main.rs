// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![deny(clippy::unwrap_used)]
// The storage boundary lists of clippy.toml are denied by ui/ and registry/ only.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
#![forbid(unsafe_code)]
#![warn(clippy::large_stack_frames, clippy::large_futures)]
// Test code is linted under `--all-targets` but is not held to the production
// restriction/style lints (see lib.rs for rationale). Scoped to `cfg(test)`.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::redundant_clone,
        clippy::int_plus_one,
        clippy::field_reassign_with_default,
        clippy::unnecessary_get_then_check,
        clippy::single_match,
        clippy::redundant_field_names,
        clippy::len_zero,
        clippy::items_after_test_module
    )
)]

// musl's mallocng serializes every allocation on one global lock, which collapses into kernel
// futex contention under many async workers; mimalloc's per-thread heaps avoid it. Feature
// `mimalloc` is on by default; `--no-default-features` falls back to the system allocator.
// Declaring the static needs no unsafe here (the GlobalAlloc impl lives in the crate), so
// `#![forbid(unsafe_code)]` still holds. The unit tests count allocations instead (the
// `allocation-counter` dev-dependency is their global allocator, #1305).
#[cfg(feature = "mimalloc")]
#[cfg(not(test))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod activity_log;
mod admin;
mod audit;
mod auth;
mod backup;
mod cache_ttl;
mod cache_writes;
mod circuit_breaker;
mod cleanup;
mod config;
mod coordination;
mod curation;
mod dashboard_metrics;
mod datetime;
mod digest_quarantine;
mod docker_key_migration;
#[cfg(feature = "fault-injection")]
mod fault_injection;
mod gc;
mod hash_pin_store;
mod health;
mod import;
mod log_file;
mod log_redact;
mod metrics;
mod migrate;
mod mirror;
mod openapi;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod process_limits;
mod proxy_coalesce;
mod rate_limit;
mod registry;
mod registry_type;
mod repo_index;
mod request_id;
mod retention;
mod secrets;
mod server_conn;
mod shared_cache;
mod signing;
mod storage;
mod store_answer;
mod supervise;
mod tokens;
mod ui;
mod upstream_client;
mod url_userinfo;
mod validation;

#[cfg(test)]
mod test_env;
#[cfg(test)]
mod test_helpers;
#[cfg(test)]
mod upstream_connect_tests;

use arc_swap::ArcSwap;
use axum::{body::Bytes, extract::DefaultBodyLimit, http::HeaderValue, middleware, Router};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::signal;
use tracing::{error, info, warn};
use tracing_subscriber::{prelude::*, EnvFilter};

use activity_log::ActivityLog;
use audit::AuditLog;
use auth::HtpasswdAuth;
use config::{Config, CoordinationMode, CurationMode, StorageMode, TlsConfig};
use dashboard_metrics::DashboardMetrics;
use registry_type::RegistryType;
use repo_index::RepoIndex;
use secrets::{expose_opt, ProtectedString};
use server_conn::ConnLimits;
pub use storage::Storage;
use tokens::TokenStore;

use futures::FutureExt;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};

#[derive(Parser)]
#[command(name = "nora", version, about = "Multi-protocol artifact registry")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the registry server (default)
    Serve,
    /// Backup all artifacts to a tar.gz file
    Backup {
        /// Output file path (e.g., backup.tar.gz)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Restore artifacts from a backup file
    Restore {
        /// Input backup file path
        #[arg(short, long)]
        input: PathBuf,
    },
    /// Garbage collect orphaned blobs and checksum sidecars
    Gc {
        /// Actually delete orphans (default: dry-run only)
        #[arg(long, default_value = "false")]
        apply: bool,
    },
    /// Show retention plan (dry-run)
    RetentionPlan,
    /// Apply retention policies (delete old versions)
    RetentionApply {
        /// Confirm deletion (required to actually delete)
        #[arg(long)]
        yes: bool,
    },
    /// Migrate artifacts between storage backends
    Migrate {
        /// Source storage: local or s3
        #[arg(long)]
        from: String,
        /// Destination storage: local or s3
        #[arg(long)]
        to: String,
        /// Dry run - show what would be migrated without copying
        #[arg(long, default_value = "false")]
        dry_run: bool,
    },
    /// Pre-fetch dependencies through NORA proxy cache
    Mirror {
        #[command(subcommand)]
        format: mirror::MirrorFormat,
        /// NORA registry URL
        #[arg(long, default_value = "http://localhost:4000", global = true)]
        registry: String,
        /// Max concurrent downloads
        #[arg(long, default_value = "8", global = true)]
        concurrency: usize,
        /// Output results as JSON (for CI pipelines)
        #[arg(long, global = true)]
        json: bool,
    },
    /// Import artifacts from an external registry (Artifactory / Nexus) into NORA (#599)
    Import {
        #[command(subcommand)]
        action: import::ImportCommand,
    },
    /// Curation tools: validate files, explain decisions
    Curation {
        #[command(subcommand)]
        action: CurationCommand,
    },
    /// Migrate legacy Docker storage keys to namespaced format
    MigrateDockerKeys {
        /// Dry run — show what would be migrated without modifying storage
        #[arg(long, default_value = "false")]
        dry_run: bool,
    },
    /// Recover an artifact whose hash pin no longer matches its bytes (#601).
    ///
    /// Updates the pin to `--expected` only if the on-disk bytes already hash
    /// to it. If the disk is genuinely corrupt (does not match), it refuses —
    /// re-pin cannot heal corruption; restore from backup first.
    RePin {
        /// Storage key, e.g. `raw/myorg/app-1.0.0.bin`
        key: String,
        /// The SHA-256 (64-char hex) the operator knows to be canonical for
        /// this key — from a CI manifest, upstream checksum, or lockfile.
        #[arg(long)]
        expected: String,
        /// Apply the change. Without this, prints what would change (dry run).
        #[arg(long)]
        yes: bool,
    },
    /// Check a running NORA server's health endpoint (for Docker HEALTHCHECK).
    ///
    /// Reads `NORA_HOST`/`NORA_PORT` the same way the server does, probes
    /// `GET /health`, and exits 0 on a 2xx response, 1 otherwise. Needs no
    /// external tools (curl/wget) and no hardcoded address.
    Healthcheck {
        /// Request timeout in seconds.
        #[arg(long, default_value = "5")]
        timeout_secs: u64,
    },
}

#[derive(Subcommand)]
enum CurationCommand {
    /// Validate blocklist/allowlist JSON files
    Validate {
        /// Path to the JSON file to validate
        file: PathBuf,
    },
    /// Explain curation decision for a specific package
    Explain {
        /// Package in format "registry:name@version" (e.g., "cargo:serde@1.0.0")
        package: String,
    },
}

/// Per-key publish locks — shared between `AppState`, GC and the storage commit path to
/// serialize metadata read-modify-write operations on the same artifact.
///
/// # Lock ordering
///
/// `cleanup_lock` → `publish_lock`. Never acquire `cleanup_lock` while
/// holding a `publish_lock` (handlers never touch `cleanup_lock`).
///
/// # One process, or also the volume
///
/// The map holds one tokio mutex per key, which serializes the tasks of THIS process. With
/// `coordination.mode = "filesystem"` each slot also takes the key's `flock` file under
/// `<storage>/.nora-locks/`, so the key is serialized across processes too and a second
/// replica can serve beside the first (#796). That lock is reentrant per process, which
/// matters because one path takes the same key's lock twice: the handler holds the publish
/// lock, and the storage commit lock around the write takes it again.
#[derive(Clone)]
pub struct PublishLocks {
    slots: Arc<parking_lot::Mutex<HashMap<String, Arc<PublishSlot>>>>,
    volume: Option<Arc<coordination::FilesystemLocks>>,
}

impl Default for PublishLocks {
    /// Process-local, as the type always was: `Default` must never quietly start taking locks
    /// on the volume.
    fn default() -> Self {
        Self::process_local()
    }
}

impl PublishLocks {
    /// Locks held in this process alone: the one-server shape, and what the maintenance
    /// commands use (they run without a server, and warn when one is running, #988).
    pub fn process_local() -> Self {
        Self::with_volume(None)
    }

    /// Locks held in this process, and on the storage volume so that a peer process waits.
    pub(crate) fn on_volume(volume: Arc<coordination::FilesystemLocks>) -> Self {
        Self::with_volume(Some(volume))
    }

    fn with_volume(volume: Option<Arc<coordination::FilesystemLocks>>) -> Self {
        Self {
            slots: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            volume,
        }
    }

    fn slot(&self, key: &str) -> Arc<PublishSlot> {
        let mut slots = self.slots.lock();
        Arc::clone(slots.entry(key.to_string()).or_insert_with(|| {
            Arc::new(PublishSlot {
                local: tokio::sync::Mutex::new(()),
                lock_name: coordination::publish_lock_name(key),
                volume: self.volume.clone(),
            })
        }))
    }

    /// Whether a writer holds (or held) this key's lock here. A reader asks before it waits:
    /// a key with no slot is one nothing in this process is writing.
    fn has_lock(&self, key: &str) -> bool {
        self.slots.lock().contains_key(key)
    }

    /// Drop the slots no writer holds any more (the caller counted references).
    fn prune_unused(&self) {
        self.slots
            .lock()
            .retain(|_, slot| Arc::strong_count(slot) > 1);
    }
}

/// One key's lock: the tokio mutex that serializes this process, and the name of the volume
/// lock that serializes every process when coordination is on.
pub struct PublishSlot {
    local: tokio::sync::Mutex<()>,
    lock_name: String,
    volume: Option<Arc<coordination::FilesystemLocks>>,
}

impl PublishSlot {
    /// Take the key's lock for this process, and on the volume when coordination is on.
    ///
    /// A volume lock that cannot be taken (the holder is alive but stalled, the store is
    /// read-only, `flock` is unimplemented there) is a warning, not a refusal: the write then
    /// runs with the same serialization NORA had before coordination existed, which is what
    /// every release so far did. Refusing instead would turn a stalled peer into a failed
    /// cache fill, and a cache fill that fails must fall back to the upstream that is already
    /// answering, not take the registry down with it.
    #[must_use = "the lock is released when the guard drops"]
    pub async fn lock(&self) -> PublishGuard<'_> {
        let local = self.local.lock().await;
        let volume = match &self.volume {
            None => None,
            Some(volume) => {
                let volume = Arc::clone(volume);
                let name = self.lock_name.clone();
                match tokio::task::spawn_blocking(move || volume.exclusive(&name)).await {
                    Ok(Ok(Some(guard))) => Some(guard),
                    Ok(Ok(None)) => {
                        warn!(lock = %self.lock_name, "publish lock: a peer still holds it");
                        None
                    }
                    Ok(Err(e)) => {
                        warn!(lock = %self.lock_name, error = %e, "publish lock: not taken");
                        None
                    }
                    Err(e) => {
                        warn!(lock = %self.lock_name, error = %e, "publish lock: task failed");
                        None
                    }
                }
            }
        };
        PublishGuard {
            _local: local,
            _volume: volume,
        }
    }
}

/// Held for as long as the caller needs the key: dropping it releases both locks.
#[must_use = "the lock is released when the guard drops"]
pub struct PublishGuard<'a> {
    _local: tokio::sync::MutexGuard<'a, ()>,
    _volume: Option<coordination::ExclusiveFile>,
}

/// One GC pass of the scheduler. A pass that removed anything marks every repository index
/// stale, so the dashboard, `/api/ui/stats` and the artifact gauges show the store and not
/// what it held before the pass; a write marks its own registry the same way.
async fn gc_pass(
    storage: &Storage,
    publish_locks: &PublishLocks,
    repo_index: &RepoIndex,
    dry_run: bool,
    grace_secs: u64,
    npm_is_proxy: bool,
    proxy_cache_max_bytes: u64,
) -> gc::GcResult {
    let result = gc::run_gc(
        storage,
        publish_locks,
        dry_run,
        grace_secs,
        npm_is_proxy,
        proxy_cache_max_bytes,
    )
    .await;
    if !dry_run && result.removed_anything() {
        repo_index.invalidate_all();
    }
    result
}

/// The line the GC scheduler logs when a pass ends: whether the pass checked everything it was
/// meant to (`complete`) or skipped a phase it could not read in full (`incomplete`, with the
/// phases and why), and the report-only prefixes it could not count. Files evicted by
/// `[gc] proxy_cache_max_bytes` are counted apart from the orphans: they are neither in
/// `deleted` nor in its `bytes_freed`.
fn gc_done_line(result: &gc::GcResult, dry_run: bool) -> String {
    let eviction = &result.proxy_cache_eviction;
    let outcome = if result.incomplete() {
        "incomplete"
    } else {
        "complete"
    };
    let mut line = if dry_run {
        // A dry pass deletes nothing: its counts are what a real pass would take.
        format!(
            "GC scheduler: dry run {outcome} in {:.1}s — {} orphans ({} bytes would be freed), {} would be evicted from the proxy cache ({} bytes), {} metadata phantoms, {} skipped (grace)",
            result.duration_secs,
            result.orphaned,
            result.bytes_freed,
            eviction.evicted_files,
            eviction.bytes_freed,
            result.metadata_phantoms_removed,
            result.skipped_recent
        )
    } else {
        format!(
            "GC scheduler: {outcome} in {:.1}s — {} orphans ({} deleted, {} bytes freed), {} evicted from the proxy cache ({} bytes freed), {} metadata phantoms, {} skipped (grace)",
            result.duration_secs,
            result.orphaned,
            result.deleted,
            result.bytes_freed,
            eviction.evicted_files,
            eviction.bytes_freed,
            result.metadata_phantoms_removed,
            result.skipped_recent
        )
    };
    let skipped: Vec<String> = result
        .failed_phases()
        .map(|(phase, why)| format!("{phase} ({why})"))
        .collect();
    if !skipped.is_empty() {
        line.push_str(&format!(" — skipped: {}", skipped.join("; ")));
        // A phase is skipped on its own inputs: that says nothing of how the others did.
        line.push_str(" — skipping a phase does not undo what the other phases changed");
    }
    if !result.uncounted.is_empty() {
        line.push_str(&format!(
            " — not counted (listing failed): {}",
            result.uncounted.join(", ")
        ));
    }
    line
}

/// What a retention pass left alone because its age was unknown: the count, even when it is
/// nothing, and per rule a few of the versions by name.
fn print_retention_skipped(result: &retention::RetentionResult) {
    for line in retention_skipped_lines(result) {
        println!("{line}");
    }
}

/// The line the retention scheduler logs when a pass ends, and whether the pass was complete:
/// incomplete when it left a registry alone because a listing failed or a version because
/// its age was unknown, or when a step failed, all named.
fn retention_done_line(result: &retention::RetentionResult) -> (bool, String) {
    let totals = format!(
        "{:.1}s — {} versions, {} keys, {} bytes freed",
        result.duration_secs, result.planned, result.deleted_keys, result.bytes_freed
    );
    if result.is_complete() {
        return (true, format!("Retention scheduler: complete in {totals}"));
    }
    let mut line = format!("Retention scheduler: incomplete in {totals}");
    let skipped: Vec<String> = result
        .skipped
        .iter()
        .filter_map(|s| match s {
            retention::Skipped::Registry(registry, why) => {
                Some(format!("{} ({why})", registry.as_str()))
            }
            retention::Skipped::Version(_) => None,
        })
        .chain(match result.skipped_versions().count() {
            0 => None,
            n => Some(format!("{n} versions (age unknown, kept by this pass)")),
        })
        .collect();
    if !skipped.is_empty() {
        line.push_str(&format!(" — skipped: {}", skipped.join("; ")));
    }
    if !result.failures.is_empty() {
        let failed: Vec<String> = result.failures.iter().map(ToString::to_string).collect();
        line.push_str(&format!(" — failed: {}", failed.join("; ")));
    }
    (false, line)
}

fn retention_applied_detail(result: &retention::RetentionResult) -> String {
    let mut detail = format!(
        "keys={} bytes_freed={} duration={:.1}s",
        result.deleted_keys, result.bytes_freed, result.duration_secs
    );
    for retention::Failure { registry, step, .. } in &result.failures {
        detail.push_str(&match step {
            retention::FailedStep::Delete { name, version, .. } => {
                format!(" delete_failed={registry}:{name}@{version}")
            }
            retention::FailedStep::Rebuild { repo } => format!(" rebuild_failed={registry}/{repo}"),
        });
    }
    detail
}

/// The lines `retention-plan` and `retention-apply` print about what the run left alone: the
/// registries a listing of which failed, and the versions of unknown age, kept by this
/// pass. Both counts are printed even when they are nothing.
fn retention_skipped_lines(result: &retention::RetentionResult) -> Vec<String> {
    let registries = result
        .skipped
        .iter()
        .filter(|s| matches!(s, retention::Skipped::Registry(..)))
        .count();
    let versions = result.skipped_versions().count();
    let mut lines = vec![
        format!(
            "  Registries skipped: {registries} (a listing failed; nothing of them deleted from \
             the failure on)"
        ),
        format!("  Versions skipped:   {versions} (age unknown, kept by this pass)"),
    ];
    lines.extend(
        result
            .skipped_report(retention::SKIPPED_EXAMPLES)
            .into_iter()
            .map(|line| format!("    {line}")),
    );
    lines
}

/// One retention pass of the scheduler; a pass that deleted keys marks every repository
/// index stale, as `gc_pass` does. A pass that found versions to delete leaves one audit
/// entry: `retention-apply` when it deleted them, `retention-dry-run` when `dry_run` only
/// planned it, so the trail never records a deletion that did not happen.
async fn retention_pass(
    storage: &Storage,
    publish_locks: &PublishLocks,
    repo_index: &RepoIndex,
    signer: Option<&signing::RepoSigner>,
    run: retention::RetentionRun<'_>,
    audit: &AuditLog,
) -> retention::RetentionResult {
    let dry_run = run.dry_run;
    let result = retention::run_retention(storage, publish_locks, signer, run).await;
    if !dry_run && result.deleted_keys > 0 {
        repo_index.invalidate_all();
    }
    if result.planned > 0 || !result.failures.is_empty() {
        audit.log(audit::AuditEntry::new(
            if dry_run {
                "retention-dry-run"
            } else {
                "retention-apply"
            },
            "scheduler",
            &format!("{} versions", result.planned),
            "*",
            &if dry_run {
                // Nothing was deleted: the bytes are what an applied pass would free.
                format!(
                    "would_free_bytes={} duration={:.1}s",
                    result.bytes_freed, result.duration_secs
                )
            } else {
                retention_applied_detail(&result)
            },
        ));
    }
    result
}

/// Set `nora_artifacts_total` and the per-registry `nora_storage_bytes` from the
/// repository index, first rebuilding each enabled registry's index that a restart, a
/// write or a cleanup pass marked stale — the read `/api/ui/stats` does. An index nothing
/// touched since its last rebuild is served from memory without a storage round-trip; a
/// stale one costs one listing of its registry, at most once per call.
async fn refresh_artifact_gauges(
    repo_index: &RepoIndex,
    storage: &Storage,
    enabled: &HashSet<RegistryType>,
) {
    for rt in enabled {
        let _ = repo_index.get(rt.as_str(), storage).await;
    }
    for (rt, count) in repo_index.counts() {
        metrics::ARTIFACTS_TOTAL
            .with_label_values(&[rt.as_str()])
            .set(count as i64);
    }
    for (rt, bytes) in repo_index.sizes() {
        metrics::STORAGE_BYTES
            .with_label_values(&[rt.as_str()])
            .set(bytes as i64);
    }
}

/// Get or create a per-key publish lock for TOCTOU protection.
///
/// Used by both `AppState::publish_lock()` and GC metadata cleanup to ensure
/// all metadata writes to the same key are serialized.
pub fn acquire_publish_lock(locks: &PublishLocks, key: &str) -> Arc<PublishSlot> {
    locks.slot(key)
}

/// Curation-related config that can be hot-reloaded via SIGHUP.
pub struct ReloadableConfig {
    pub curation_engine: curation::CurationEngine,
    pub bypass_token: Option<ProtectedString>,
    /// When this configuration took effect (unix seconds), later at every reload: what a
    /// registry serves may change with it, so a response it rewrites is no older than this.
    pub loaded_at: i64,
}

impl ReloadableConfig {
    /// The bypass token of this version of the config.
    pub fn bypass(&self) -> Option<&str> {
        self.bypass_token.as_ref().map(|t| t.expose())
    }
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Storage,
    pub config: Arc<Config>,
    pub enabled_registries: Arc<HashSet<RegistryType>>,
    pub start_time: Instant,
    pub startup_duration_ms: u64,
    pub auth: Option<Arc<HtpasswdAuth>>,
    pub tokens: Option<TokenStore>,
    pub metrics: Arc<DashboardMetrics>,
    pub activity: Arc<ActivityLog>,
    pub audit: Arc<AuditLog>,
    pub docker_auth: Arc<registry::DockerAuth>,
    /// The Docker token service's signing key, when `docker_anon_pull` runs it (#1226).
    pub(crate) docker_tokens: Option<Arc<auth::docker_token::DockerTokens>>,
    pub repo_index: Arc<RepoIndex>,
    pub http_client: upstream_client::UpstreamClient,
    /// The same client, except that it never follows a redirect: for a format whose answer
    /// depends on what each hop said (hf: the commit rides on the Hub's redirect).
    pub http_client_no_redirect: upstream_client::UpstreamClient,
    /// The same client, except that it follows a redirect only on the origin of the URL asked
    /// (npm tarballs: a private package's name goes to no other host).
    pub http_client_same_origin: upstream_client::UpstreamClient,
    /// Canonical repo ids the Hugging Face upstream named, for curation of aliases (#579).
    pub hf_canonical_ids: Arc<registry::hf::CanonicalIds>,
    pub upload_sessions: Arc<RwLock<HashMap<String, registry::docker::UploadSession>>>,
    /// Per-key publish locks for TOCTOU protection (immutable releases)
    publish_locks: PublishLocks,
    /// Hot-reloadable curation config (swapped atomically on SIGHUP).
    pub reloadable: Arc<ArcSwap<ReloadableConfig>>,
    /// Per-IP failed auth attempt tracker for brute-force protection
    pub auth_failures: Arc<auth::AuthFailureTracker>,
    /// OIDC validator for workload identity (CI/CD)
    pub oidc: Option<Arc<auth::OidcValidator>>,
    pub(crate) circuit_breaker: Arc<circuit_breaker::CircuitBreakerRegistry>,
    /// Single-flight coalescer for the proxy cache-miss path: collapses a
    /// thundering herd of concurrent requests for the same key into one
    /// upstream fetch (#595). In-memory and rebuildable (empty after restart).
    pub(crate) proxy_coalesce: proxy_coalesce::InflightMap<registry::npm::Revalidated>,
    /// Docker blob fills in flight, shared by every request for the blob (#1003).
    pub(crate) blob_flights: proxy_coalesce::InflightMap<registry::docker::BlobShare>,
    pub(crate) package_fills: proxy_coalesce::InflightMap<registry::PackageFill>,
    /// Raw pull-through fills in flight: parallel first requests for one file share one
    /// upstream download (#1065).
    pub(crate) raw_fills: proxy_coalesce::InflightMap<Result<(), crate::registry::raw::Refusal>>,
    /// Docker manifest misses in flight: concurrent requests for a tag no upstream has share one
    /// round of upstream requests (#1192). In-memory and rebuildable.
    pub(crate) manifest_flights: proxy_coalesce::InflightMap<registry::docker::ManifestShare>,
    /// Docker tags no upstream has, for `[docker] miss_ttl` seconds (#1192).
    pub(crate) manifest_misses: Arc<registry::docker::MissCache>,
    pub digest_store: Arc<digest_quarantine::DigestStore>,
    /// Repository index signer (rpm/deb). `None` = indexes are unsigned.
    pub signer: Option<Arc<signing::RepoSigner>>,
    /// Pre-compiled upstream hostname searchers for leak detection (#386)
    pub leak_finders: metrics::LeakFinders,
    /// Shared shutdown signal so on-demand background tasks (e.g. the admin
    /// reindex warm-up) stop promptly on SIGTERM/SIGINT (#306).
    pub cancel_token: tokio_util::sync::CancellationToken,
    /// Off-request-path docker pull-stats accumulator (#1114): a manifest GET
    /// bumps the per-key counter here; a background task flushes it in batches
    /// to a `.stats.json` sidecar, so `.meta.json` is never rewritten by a pull.
    /// In-memory, rebuildable-empty after a restart.
    pub(crate) pull_stats: Arc<registry::docker::PullStatsAccumulator>,
    /// The supervisor of the long-lived background tasks; `/health` asks it (supervise.rs).
    pub(crate) tasks: Arc<supervise::Supervisor>,
    /// The maintenance loop's heartbeat, which `tasks` reads.
    pub(crate) maintenance: Arc<supervise::Heartbeat>,
    /// Cache writes running after their response; a graceful stop waits for them.
    pub(crate) cache_writes: cache_writes::CacheWrites,
    /// Pushes of NuGet packages received at once (`nuget.push_limits.slots`).
    pub(crate) nuget_push_slots: Arc<tokio::sync::Semaphore>,
}

/// Whether a proxied answer is left uncached: the object store left the current request
/// unanswered, and a write to it would wait behind it (#1182). One debug line per skipped key.
fn skip_cache_write(key: &str) -> bool {
    let skip = storage::answer::unanswered_in_this_request();
    if skip {
        tracing::debug!(key, "object store did not answer this request; not cached");
    }
    skip
}

impl AppState {
    /// Load a snapshot of the current curation engine (lock-free read via ArcSwap).
    pub fn curation(&self) -> arc_swap::Guard<Arc<ReloadableConfig>> {
        self.reloadable.load()
    }

    /// One version of the reloadable curation config — engine and bypass token together — held
    /// for a whole request, across its awaits. A decision that reads the engine and the token
    /// through two loads can see two versions when a reload lands between them (#1368).
    pub fn curation_snapshot(&self) -> Arc<ReloadableConfig> {
        self.reloadable.load_full()
    }

    /// Shorthand for the curation bypass token from the reloadable config.
    pub fn bypass_token(&self) -> Option<String> {
        self.reloadable
            .load()
            .bypass_token
            .as_ref()
            .map(|s| s.expose().to_string())
    }

    /// Get or create a per-key publish lock for TOCTOU protection.
    pub fn publish_lock(&self, key: &str) -> Arc<PublishSlot> {
        acquire_publish_lock(&self.publish_locks, key)
    }

    /// Background-cache proxy data and invalidate the registry index.
    ///
    /// Use for ALL proxy caching instead of manual `tokio::spawn` + `storage.put`.
    /// Guarantees that `repo_index.invalidate()` is called AFTER the write completes,
    /// avoiding the race condition where invalidation fires before the file lands on S3.
    pub fn spawn_cache(&self, registry: &'static str, key: String, data: Bytes) {
        if skip_cache_write(&key) {
            return;
        }
        let storage = self.storage.clone();
        let repo_index = Arc::clone(&self.repo_index);
        self.cache_writes.spawn(registry, async move {
            if storage.put(&key, &data).await.is_ok() {
                repo_index.invalidate(registry);
            }
        });
    }

    /// Like [`spawn_cache`], but skips the write if the key already exists (immutable artifacts).
    pub fn spawn_cache_immutable(&self, registry: &'static str, key: String, data: Bytes) {
        if skip_cache_write(&key) {
            return;
        }
        let storage = self.storage.clone();
        let repo_index = Arc::clone(&self.repo_index);
        self.cache_writes.spawn(registry, async move {
            if storage.stat(&key).await.is_none() && storage.put(&key, &data).await.is_ok() {
                repo_index.invalidate(registry);
            }
        });
    }
}

/// Wait for the stopped schedulers and for the cache writes in flight, together, for at most
/// `within`; warn of what is still running when it passes. A cache write left running is
/// dropped with the process; storage writes are atomic, so it leaves no partial file.
async fn finish_background_work(
    schedulers: Vec<tokio::task::JoinHandle<()>>,
    cache_writes: &cache_writes::CacheWrites,
    within: std::time::Duration,
) {
    info!(
        schedulers = schedulers.len(),
        "Waiting for background schedulers and cache writes to finish ({}s timeout)...",
        within.as_secs()
    );
    let schedulers_done = async {
        // CANCEL-SAFETY: timeout wraps join_all of scheduler handles. On timeout, the
        // JoinHandles are dropped which cancels the spawned tasks — this is intentional
        // since we're shutting down and don't need their results.
        tokio::time::timeout(within, futures::future::join_all(schedulers))
            .await
            .is_ok()
    };
    let (schedulers_done, writes_left) = tokio::join!(schedulers_done, cache_writes.finish(within));
    if !schedulers_done {
        warn!(
            "Background schedulers did not finish within {}s, proceeding with shutdown",
            within.as_secs()
        );
    }
    if writes_left > 0 {
        warn!(
            cache_writes = writes_left,
            "Cache writes still running after {}s are dropped; those artifacts are fetched \
             from the upstream again",
            within.as_secs()
        );
    }
}

/// Mask credentials in a proxy URL for safe logging.
///
/// `http://user:pass@proxy:3128` → `http://***@proxy:3128`
fn sanitize_proxy_url(url: &str) -> String {
    url_userinfo::masked(url).into_owned()
}

/// Log detected outbound proxy configuration from environment variables.
fn log_outbound_proxy() {
    let vars = [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ];
    for var in &vars {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                info!(var = %var, proxy = %sanitize_proxy_url(&val), "Outbound proxy detected from environment");
                break;
            }
        }
    }
    let no_proxy = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if !no_proxy.is_empty() {
        info!(no_proxy = %no_proxy, "NO_PROXY exclusions configured");
    }
}

/// User-Agent sent by all outbound HTTP clients. Compile-time `&'static str`
/// via `concat!`/`env!` — no per-call heap allocation.
const USER_AGENT: &str = concat!("nora/", env!("CARGO_PKG_VERSION"));

/// Build HTTP client with optional custom CA certificate support.
///
/// When `timeout` is `Some`, a default request timeout is set on the client
/// (used by `nora mirror` for long-running downloads). When `no_proxy` is true
/// the client ignores any `HTTP(S)_PROXY` env — required for loopback probes
/// (the healthcheck) that must reach the local server directly, not via an
/// upstream proxy. `redirect` is reqwest's own default (`Policy::default()`) for
/// every client but the one in [`build_no_redirect_client`].
fn build_http_client(
    tls: &TlsConfig,
    timeout: Option<std::time::Duration>,
    no_proxy: bool,
    redirect: reqwest::redirect::Policy,
) -> reqwest::Client {
    http_client_builder(tls, timeout, no_proxy, redirect)
        .build()
        .expect("Failed to build HTTP client")
}

/// The builder of an upstream client of `nora serve`, for a redirect policy: the shared
/// builder with no request timeout of its own (each request sets its format's
/// `proxy_timeout`), and `server.upstream_connect_timeout` for a connection to become ready,
/// unless it is `0` (#1361). A request timeout shorter than it ends the attempt first.
pub(crate) fn serve_upstream_builder(
    config: &Config,
    redirect: Option<reqwest::redirect::Policy>,
) -> reqwest::ClientBuilder {
    let builder = http_client_builder(&config.tls, None, false, redirect.unwrap_or_default());
    match config.server.upstream_connect_timeout {
        0 => builder,
        secs => builder.connect_timeout(std::time::Duration::from_secs(secs)),
    }
}

/// The builder [`build_http_client`] finishes: user agent, redirect policy, timeout, proxy
/// settings and custom CA. The upstream clients of `nora serve` finish it themselves
/// ([`upstream_client::upstream_clients`]).
fn http_client_builder(
    tls: &TlsConfig,
    timeout: Option<std::time::Duration>,
    no_proxy: bool,
    redirect: reqwest::redirect::Policy,
) -> reqwest::ClientBuilder {
    let mut builder = reqwest::ClientBuilder::new()
        .user_agent(USER_AGENT)
        .redirect(redirect);

    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }

    if no_proxy {
        builder = builder.no_proxy();
    }

    if let Some(ref ca_path) = tls.ca_cert {
        match std::fs::read(ca_path) {
            Ok(pem) => match reqwest::tls::Certificate::from_pem(&pem) {
                Ok(cert) => {
                    builder = builder.add_root_certificate(cert);
                    info!(path = %ca_path, "Custom CA certificate loaded");
                }
                Err(e) => {
                    error!(path = %ca_path, error = %e, "Failed to parse CA certificate");
                    panic!("Cannot start with invalid CA certificate: {}", ca_path);
                }
            },
            Err(e) => {
                error!(path = %ca_path, error = %e, "Failed to read CA certificate file");
                panic!(
                    "Cannot start: CA certificate file not readable: {}",
                    ca_path
                );
            }
        }
    }

    builder
}

/// The `[tls] ca_cert` certificates for the S3 or GCS client, read where a store is built so a
/// deployment on local storage never reads them for it. A bundle that cannot be read or taken
/// stops the start as a configuration error (#1186), through the exit that waits for the log file.
fn storage_root_certificates(tls: &TlsConfig) -> Result<Vec<storage::RootCertificate>, Exit> {
    match storage::root_certificates(tls.ca_cert.as_deref()) {
        Ok(roots) => {
            if !roots.is_empty() {
                info!(
                    count = roots.len(),
                    "Object store trusts the tls.ca_cert certificates too"
                );
            }
            Ok(roots)
        }
        Err(e) => {
            error!(error = %e, "Cannot start with this configuration");
            eprintln!("nora: {e}");
            Err(Exit(config::EXIT_CONFIG))
        }
    }
}

/// Each redirect is decided by [`nora_registry::npm_links::next_hop`]: one the credential may go
/// along is followed, one off the origin is handed back, and past the tenth the request fails.
pub(crate) fn same_origin_redirects() -> reqwest::redirect::Policy {
    use nora_registry::npm_links::{self, Hop};
    reqwest::redirect::Policy::custom(|attempt| {
        // The previous URLs are the one asked, first, and every hop followed since: the
        // redirect being decided is the `len()`-th.
        let previous = attempt.previous();
        let Some(asked) = previous.first() else {
            return attempt.stop();
        };
        let left_origin = previous.iter().any(|u| !npm_links::same_origin(asked, u));
        match npm_links::next_hop(previous.len(), asked, left_origin, attempt.url()) {
            Hop::WithCredential => attempt.follow(),
            Hop::WithoutCredential => attempt.stop(),
            Hop::Refuse => attempt.error("redirect not followed"),
        }
    })
}

/// Build the `/health` probe URL from the configured listen host. Wildcard
/// binds are probed over loopback — you cannot connect *to* `0.0.0.0` / `::`.
/// Both wildcards probe `127.0.0.1`: a `::` server is dual-stack (or falls back
/// to `0.0.0.0`), so IPv4 loopback reaches it in every case, whereas `::1` would
/// miss the fallback.
fn healthcheck_url(host: &str, port: u16) -> String {
    let h = match host {
        "0.0.0.0" | "::" | "[::]" => "127.0.0.1",
        other => other,
    };
    // Bracket a bare IPv6 literal for the URL authority.
    if h.contains(':') && !h.starts_with('[') {
        format!("http://[{h}]:{port}/health")
    } else {
        format!("http://{h}:{port}/health")
    }
}

/// Probe a running server's `/health` and map the result to a process exit
/// code: 0 if it returns 2xx (server up), 1 otherwise. Backs the `healthcheck`
/// subcommand so Docker HEALTHCHECK needs no curl/wget and no hardcoded address.
async fn run_healthcheck(timeout_secs: u64) -> i32 {
    // Read the listen host/port the same way the server does (env vars), without
    // loading or validating the full config — a probe must not abort on a missing
    // NORA_PUBLIC_URL or any other server-only requirement.
    let host = std::env::var("NORA_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("NORA_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(4000);
    let url = healthcheck_url(&host, port);
    // Reuse the central HTTP client builder, but with no_proxy: a loopback probe
    // must reach the local server directly, never through an upstream HTTP proxy
    // (which would 502 the local address when HTTP_PROXY is set).
    let client = build_http_client(
        &TlsConfig::default(),
        Some(std::time::Duration::from_secs(timeout_secs)),
        true,
        reqwest::redirect::Policy::default(),
    );
    match client.get(&url).send().await {
        // /health returns 200 when healthy, 503 when storage is unreachable.
        Ok(resp) if resp.status().is_success() => 0,
        Ok(resp) => {
            eprintln!("healthcheck: {url} -> HTTP {}", resp.status());
            1
        }
        Err(e) => {
            eprintln!("healthcheck: {url} -> {e}");
            1
        }
    }
}

/// The request layers inside metrics, shared by the server and the test router so the
/// tests run the order the server runs (#542). Innermost first: curation_refusal (audit)
/// → request_id → leak_detection → rewrite_ui_base_path → auth. auth runs first of these;
/// the audit layer sits inside it so it knows who was refused, and request_id runs before
/// the handler so the ID is available to it.
/// Response security headers applied to every route, outermost. `nosniff`,
/// `DENY` framing and the referrer policy are uniform and override whatever a
/// handler set. The Content-Security-Policy is added only when a handler set
/// none (`if_not_present`): the UI's permissive policy (it needs `unsafe-inline`)
/// is the default, but the raw download handler sets its own `sandbox` policy on
/// user-uploaded bytes and that stricter one must survive. Kept in one function
/// so the server and its test run the same layering.
pub(crate) fn apply_security_headers<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    use tower_http::set_header::SetResponseHeaderLayer;
    router
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            axum::http::header::HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'"),
        ))
}

pub(crate) fn request_layers(router: Router<AppState>, state: &AppState) -> Router<AppState> {
    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit::curation_refusal_middleware,
        ))
        .layer(middleware::from_fn(request_id::request_id_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            metrics::leak_detection_middleware,
        ))
        // Prefix the UI's root-absolute self-links + redirects with the public_url
        // path so the UI works under a sub-path behind a proxy. No-op when unset;
        // only buffers text/html (UI pages), so blob streams pass through untouched.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ui::rewrite_ui_base_path,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ))
        // Outside auth, so a token or user looked up in a store that did not answer counts
        // too; inside the panic guard, which answers its 500 as it is (#1182).
        .layer(middleware::from_fn(
            store_answer::unanswered_store_middleware,
        ))
        // Outermost of these, so a panic in auth, a middleware or a handler answers 500
        // (counted by the metrics layer outside) and the panic message goes to the log only.
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        // Outside all of them, so it judges the final response — the handler's, auth's 401, a
        // limiter's 429, a store's 503 or the panic guard's 500 — before it leaves (GHSA-x5jx-6r5j-hjj9).
        .layer(middleware::from_fn_with_state(
            state.clone(),
            shared_cache::shared_cache_policy,
        ))
}

#[cfg(test)]
mod panic_strategy_tests {
    //! The shipped build unwinds: under `panic = "abort"` every `catch_unwind` guard
    //! and the panic layer are dead code, and one panic ends the only replica. Tests always
    //! build with unwind, whatever the profile says, so this reads the build inputs instead:
    //! the Cargo manifests and the files that run a release build.
    use std::path::{Path, PathBuf};

    /// Lines of a build file that select the abort strategy: a profile key, a
    /// `CARGO_PROFILE_*_PANIC` variable, `--config profile.*.panic` or `-C panic`. Compared
    /// without whitespace, quotes or case, so each spelling of one setting is one form.
    fn abort_switches(text: &str) -> Vec<String> {
        text.lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .map(|line| {
                line.chars()
                    .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                    .collect::<String>()
                    .to_ascii_lowercase()
            })
            .filter(|line| line.contains("panic=abort") || line.contains("panic:abort"))
            .collect()
    }

    /// The manifests, Cargo configs, Dockerfiles, workflows and Makefile of the workspace.
    fn build_inputs(root: &Path) -> Vec<PathBuf> {
        let mut files = vec![
            root.join("Cargo.toml"),
            root.join("nora-registry/Cargo.toml"),
            root.join(".cargo/config.toml"),
            root.join(".cargo/config"),
            root.join("Makefile"),
        ];
        for dir in [root.to_path_buf(), root.join(".github/workflows")] {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("Dockerfile")
                    || name.ends_with(".yml")
                    || name.ends_with(".yaml")
                {
                    files.push(entry.path());
                }
            }
        }
        files.into_iter().filter(|f| f.is_file()).collect()
    }

    #[test]
    fn no_build_input_selects_panic_abort() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let inputs = build_inputs(root);
        assert!(
            inputs.iter().any(|f| f.ends_with("Dockerfile")),
            "the release Dockerfile is among the inputs read"
        );
        for file in inputs {
            let found = abort_switches(&std::fs::read_to_string(&file).unwrap());
            assert!(found.is_empty(), "{}: {found:?}", file.display());
        }
    }

    /// The features `name` turns on through the manifest's `[features]`, itself included;
    /// `dep:` and `crate/feature` entries are kept as they are written.
    fn feature_closure(features: &toml::Table, name: &str) -> std::collections::BTreeSet<String> {
        let mut on = std::collections::BTreeSet::new();
        let mut next = vec![name.to_owned()];
        while let Some(feature) = next.pop() {
            if !on.insert(feature.clone()) {
                continue;
            }
            if let Some(enables) = features.get(&feature).and_then(|f| f.as_array()) {
                next.extend(enables.iter().filter_map(|f| f.as_str()).map(str::to_owned));
            }
        }
        on
    }

    /// Lines of the build inputs that may pass `--all-features`: cargo-deny's check, which
    /// builds nothing.
    const ALL_FEATURES_ALLOWED: &[(&str, &str)] =
        &[(".github/workflows/ci.yml", "arguments: --all-features")];

    /// The `/__fi/` panic routes are in no shipped build: neither the default features nor any
    /// other feature turn it on, however indirectly; no build file names it, and none builds
    /// with `--all-features`.
    #[test]
    fn no_shipped_build_enables_fault_injection() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let manifest = root.join("nora-registry/Cargo.toml");
        let doc: toml::Table = std::fs::read_to_string(&manifest).unwrap().parse().unwrap();
        let features = doc["features"].as_table().unwrap();
        assert!(features.contains_key("fault-injection"));
        assert!(features.contains_key("default"));
        for name in features.keys().filter(|name| *name != "fault-injection") {
            let on = feature_closure(features, name);
            assert!(
                !on.iter().any(|f| f.contains("fault-injection")),
                "feature {name} turns on {on:?}"
            );
        }
        for file in build_inputs(root).into_iter().filter(|f| *f != manifest) {
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(!text.contains("fault-injection"), "{}", file.display());
            let relative = file
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            for line in text.lines().filter(|line| line.contains("--all-features")) {
                assert!(
                    ALL_FEATURES_ALLOWED.contains(&(relative.as_str(), line.trim())),
                    "{relative}: {line}"
                );
            }
        }
    }

    /// The manifest's features, exactly: one added, or one turning another on, is read here
    /// first.
    const FEATURES: &[(&str, &[&str])] = &[
        ("default", &["mimalloc"]),
        ("mimalloc", &["dep:mimalloc"]),
        ("demo", &[]),
        ("fault-injection", &[]),
    ];

    /// The tables of the crate's manifest. Not among them: `cargo-features` (a profile's
    /// `rustflags` could pass `--cfg`), and in `[package]` neither `build` nor `links`.
    const CRATE_TABLES: &[&str] = &[
        "package",
        "lib",
        "bin",
        "dependencies",
        "target",
        "dev-dependencies",
        "bench",
        "lints",
        "features",
    ];
    const PACKAGE_KEYS: &[&str] = &[
        "name",
        "version",
        "edition",
        "license",
        "authors",
        "repository",
        "homepage",
        "description",
        "keywords",
        "categories",
        "metadata",
    ];

    /// The tables of the workspace manifest and the keys of its profiles: no `rustflags`.
    const WORKSPACE_TABLES: &[&str] = &["workspace", "profile"];
    const PROFILE_KEYS: &[&str] = &[
        "inherits",
        "debug",
        "strip",
        "codegen-units",
        "panic",
        "lto",
    ];

    /// The directories of the repository, but build output, git's and npm's.
    fn repository_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
        out.push(dir.to_path_buf());
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let name = entry.file_name();
            if entry.path().is_dir()
                && !["target", ".git", "node_modules"].contains(&&*name.to_string_lossy())
            {
                repository_dirs(&entry.path(), out);
            }
        }
    }

    /// What can turn a feature on without `--features` is held to the forms listed here, and
    /// anything else fails: no package of the workspace has a build script (`build.rs`, or
    /// `package.build`), which could print `cargo:rustc-cfg=feature="…"`; no directory of the
    /// repository has a Cargo config (`.cargo/config.toml`, or any file of `.cargo/` but the
    /// `audit.toml` cargo audit reads), whose `rustflags` or `[env]` would reach every build run under it; the features are [`FEATURES`]; the manifests hold only the listed
    /// tables and profile keys.
    #[test]
    fn the_build_inputs_are_the_listed_ones() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let read = |file: PathBuf| -> toml::Table {
            std::fs::read_to_string(&file).unwrap().parse().unwrap()
        };
        let workspace = read(root.join("Cargo.toml"));
        let members = workspace["workspace"]["members"].as_array().unwrap();
        assert!(members.len() >= 2, "{members:?}");
        for member in members {
            let dir = root.join(member.as_str().unwrap());
            assert!(
                !dir.join("build.rs").exists(),
                "{}: build.rs",
                dir.display()
            );
            let manifest = read(dir.join("Cargo.toml"));
            for key in ["build", "links"] {
                assert!(
                    manifest["package"].get(key).is_none(),
                    "{}: package.{key}",
                    dir.display()
                );
            }
        }
        let mut dirs = Vec::new();
        repository_dirs(root, &mut dirs);
        assert!(dirs.contains(&root.join("nora-registry/src")));
        // A `.cargo/` may hold only `audit.toml`, which cargo audit reads and no build does (RustSec
        // ignores with their reasons); a `config.toml` or `config` there, or anything else, fails.
        for dir in dirs {
            let cargo_dir = dir.join(".cargo");
            if !cargo_dir.exists() {
                continue;
            }
            for entry in std::fs::read_dir(&cargo_dir).unwrap() {
                let name = entry.unwrap().file_name();
                assert_eq!(name, "audit.toml", "{}/.cargo/{name:?}", dir.display());
            }
        }

        let manifest = read(root.join("nora-registry/Cargo.toml"));
        let features: Vec<(String, Vec<String>)> = manifest["features"]
            .as_table()
            .unwrap()
            .iter()
            .map(|(name, on)| {
                let on = on.as_array().unwrap().iter();
                (
                    name.clone(),
                    on.map(|f| f.as_str().unwrap().to_owned()).collect(),
                )
            })
            .collect();
        let listed: Vec<(String, Vec<String>)> = FEATURES
            .iter()
            .map(|(name, on)| (name.to_string(), on.iter().map(|f| f.to_string()).collect()))
            .collect();
        let sorted = |mut v: Vec<(String, Vec<String>)>| {
            v.sort();
            v
        };
        assert_eq!(sorted(features), sorted(listed));
        for table in manifest.keys() {
            assert!(
                CRATE_TABLES.contains(&table.as_str()),
                "nora-registry: [{table}]"
            );
        }
        for key in manifest["package"].as_table().unwrap().keys() {
            assert!(
                PACKAGE_KEYS.contains(&key.as_str()),
                "nora-registry: package.{key}"
            );
        }
        for table in workspace.keys() {
            assert!(
                WORKSPACE_TABLES.contains(&table.as_str()),
                "workspace: [{table}]"
            );
        }
        for (profile, keys) in workspace["profile"].as_table().unwrap() {
            for key in keys.as_table().unwrap().keys() {
                assert!(
                    PROFILE_KEYS.contains(&key.as_str()),
                    "profile.{profile}.{key}"
                );
            }
        }
    }

    /// `--all-features` is found in each build file it can appear in, the release Dockerfile
    /// first; the allowed line is the one cargo-deny runs.
    #[test]
    fn the_build_files_read_include_the_dockerfile_and_ci() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let inputs = build_inputs(root);
        for (file, line) in ALL_FEATURES_ALLOWED {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            assert!(text.lines().any(|l| l.trim() == *line), "{file}: {line}");
            assert!(inputs.contains(&root.join(file)), "{file}");
        }
        assert!(inputs.contains(&root.join("Dockerfile")));
        assert!(inputs.contains(&root.join(".github/workflows/release.yml")));
    }

    /// The `cfg` predicates the sources may use, without whitespace. Each decides what a build
    /// compiles; one that is not here — an `any(…)` that the default `mimalloc` would satisfy,
    /// say — is read before it is added.
    const CFG_PREDICATES: &[&str] = &[
        "test",
        "not(test)",
        "unix",
        "not(unix)",
        r#"target_os="linux""#,
        r#"not(target_os="linux")"#,
        "kani",
        r#"feature="mimalloc""#,
        r#"feature="demo""#,
        r#"not(feature="demo")"#,
        r#"feature="fault-injection""#,
        r#"not(feature="fault-injection")"#,
    ];

    /// The attributes a `cfg_attr` of the sources may apply: lint levels.
    const CFG_ATTR_APPLIES: &[&str] = &["allow(", "deny(", "warn(", "expect("];

    /// The macros that may name the fault-injection feature or module: the warning a
    /// fault-injection build logs at start.
    const NAMES_FAULT_INJECTION: &[&str] = &["warn"];

    /// What decides whether code of a source file is compiled, outside the items under
    /// `#[cfg(test)]` (in no shipped build): each `cfg` predicate, each `cfg_attr`, each
    /// `#[path]` and `include!`, each declaration of the fault-injection module and each
    /// macro naming it. Read with syn, so a form split over lines or written in another
    /// spacing is the same form.
    #[derive(Default)]
    struct CompiledWhen {
        /// The `cfg` predicates, `cfg_attr` conditions and `cfg!` arguments, without whitespace.
        predicates: Vec<String>,
        /// What a `cfg_attr` applies, without whitespace.
        applied: Vec<String>,
        /// `#[path]` attributes, `include!` macros and the other macros naming the feature.
        refused: Vec<String>,
        /// The `cfg` predicates of each `mod fault_injection`.
        modules: Vec<Vec<String>>,
    }

    fn compact(tokens: &impl ToString) -> String {
        tokens.to_string().split_whitespace().collect()
    }

    fn names_fault_injection(text: &str) -> bool {
        text.contains("fault-injection") || text.contains("fault_injection")
    }

    impl CompiledWhen {
        /// The `cfg` predicates of `attrs`, and whether one of them is exactly `test`.
        fn cfgs(attrs: &[syn::Attribute]) -> (Vec<String>, bool) {
            let cfgs: Vec<String> = attrs
                .iter()
                .filter(|a| a.path().is_ident("cfg"))
                .map(|a| match &a.meta {
                    syn::Meta::List(list) => compact(&list.tokens),
                    _ => "cfg without a predicate".to_owned(),
                })
                .collect();
            let test = cfgs.iter().any(|c| c == "test");
            (cfgs, test)
        }

        fn read(text: &str) -> Self {
            let file = syn::parse_file(text).unwrap();
            let mut found = Self::default();
            if !Self::cfgs(&file.attrs).1 {
                syn::visit::Visit::visit_file(&mut found, &file);
            }
            found
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for CompiledWhen {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            let attrs = match item {
                syn::Item::Mod(m) => &m.attrs,
                syn::Item::Fn(f) => &f.attrs,
                syn::Item::Impl(i) => &i.attrs,
                syn::Item::Use(u) => &u.attrs,
                syn::Item::Const(c) => &c.attrs,
                syn::Item::Static(s) => &s.attrs,
                syn::Item::Struct(s) => &s.attrs,
                syn::Item::Enum(e) => &e.attrs,
                syn::Item::Macro(m) => &m.attrs,
                syn::Item::Trait(t) => &t.attrs,
                syn::Item::Type(t) => &t.attrs,
                _ => {
                    syn::visit::visit_item(self, item);
                    return;
                }
            };
            let (cfgs, test) = Self::cfgs(attrs);
            if test {
                return;
            }
            if let syn::Item::Mod(m) = item {
                if names_fault_injection(&m.ident.to_string()) {
                    self.modules.push(cfgs);
                }
            }
            syn::visit::visit_item(self, item);
        }

        fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
            if let syn::ImplItem::Fn(f) = item {
                if Self::cfgs(&f.attrs).1 {
                    return;
                }
            }
            syn::visit::visit_impl_item(self, item);
        }

        fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
            let path = attr.path();
            if path.is_ident("path") {
                self.refused.push("#[path]".to_owned());
            }
            let syn::Meta::List(list) = &attr.meta else {
                return;
            };
            if path.is_ident("cfg") {
                self.predicates.push(compact(&list.tokens));
            } else if path.is_ident("cfg_attr") {
                let all = compact(&list.tokens);
                let (predicate, applied) = all.split_once(',').unwrap_or((&all, ""));
                self.predicates.push(predicate.to_owned());
                self.applied.push(applied.to_owned());
            }
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            let name = mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            let tokens = compact(&mac.tokens);
            if name == "cfg" {
                self.predicates.push(tokens);
            } else if name == "include" {
                self.refused.push(format!("include!({tokens})"));
            } else if names_fault_injection(&tokens)
                && !NAMES_FAULT_INJECTION.contains(&name.as_str())
            {
                self.refused.push(format!("{name}!({tokens})"));
            }
        }
    }

    /// The source files of the crate, but the fault-injection module's own: it is what the
    /// feature compiles.
    fn crate_sources() -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        files.retain(|f| *f != src.join("fault_injection.rs"));
        files
    }

    /// The fault-injection module is compiled only under its own feature: it is declared once,
    /// under exactly `#[cfg(feature = "fault-injection")]`; no `#[path]` or `include!` brings
    /// its file in under another name; every `cfg` of the sources is one of
    /// [`CFG_PREDICATES`], so no `any(…)` lets another feature compile it; a `cfg_attr`
    /// applies lint levels only; and no macro but the start warning names it. Anything else
    /// that uses the module then fails to compile in the default build.
    #[test]
    fn fault_injection_is_compiled_only_under_its_own_feature() {
        let mut modules = Vec::new();
        for file in crate_sources() {
            let found = CompiledWhen::read(&std::fs::read_to_string(&file).unwrap());
            let place = file.display();
            for predicate in &found.predicates {
                assert!(
                    CFG_PREDICATES.contains(&predicate.as_str()),
                    "{place}: cfg({predicate})"
                );
            }
            for applied in &found.applied {
                assert!(
                    CFG_ATTR_APPLIES.iter().any(|a| applied.starts_with(a)),
                    "{place}: cfg_attr(…, {applied})"
                );
            }
            assert!(found.refused.is_empty(), "{place}: {:?}", found.refused);
            modules.extend(found.modules);
        }
        assert_eq!(
            modules,
            [vec![r#"feature="fault-injection""#.to_owned()]],
            "the module is declared once, under its feature alone"
        );
    }

    /// Each way a source could compile the module under another condition is found, in any
    /// spacing or over several lines; what the sources do now is not.
    #[test]
    fn every_way_to_compile_fault_injection_otherwise_is_found() {
        let fine = CompiledWhen::read(
            r#"
            #[cfg(feature = "fault-injection")]
            mod fault_injection;
            #[cfg(not(feature = "fault-injection"))]
            fn quiet() {}
            #[cfg_attr(test, allow(clippy::unwrap_used))]
            fn f() {
                #[cfg(feature = "fault-injection")]
                warn!("fault-injection build: /__fi/ routes make the server panic");
            }
            #[cfg(test)]
            mod tests {
                #[cfg(any(test, feature = "fault-injection"))]
                fn t() { assert!(text.contains("fault-injection")); }
            }
            "#,
        );
        assert!(fine
            .predicates
            .iter()
            .all(|p| CFG_PREDICATES.contains(&p.as_str())));
        assert!(fine.refused.is_empty(), "{:?}", fine.refused);
        assert_eq!(
            fine.modules,
            [vec![r#"feature="fault-injection""#.to_owned()]]
        );

        for (bad, predicate) in [
            (
                "#[cfg(any(feature = \"mimalloc\",\n feature = \"fault-injection\"))]\nmod fault_injection;",
                r#"any(feature="mimalloc",feature="fault-injection")"#,
            ),
            ("#[cfg(all())] fn f() {}", "all()"),
            (
                "fn f() { #[cfg(not(feature = \"demo-x\"))] let a = 1; }",
                r#"not(feature="demo-x")"#,
            ),
            ("#[cfg_attr(kani_x, allow(x))] fn f() {}", "kani_x"),
            ("fn f() { if cfg!(any(unix)) {} }", "any(unix)"),
        ] {
            let found = CompiledWhen::read(bad);
            assert!(
                found.predicates.contains(&predicate.to_owned())
                    && !CFG_PREDICATES.contains(&predicate),
                "{bad}: {:?}",
                found.predicates
            );
        }
        let found = CompiledWhen::read("#[cfg_attr(unix, path = \"fault_injection.rs\")] mod fi;");
        assert!(!CFG_ATTR_APPLIES
            .iter()
            .any(|a| found.applied[0].starts_with(a)));
        for bad in [
            "#[path = \"fault_injection.rs\"]\nmod fi;",
            "fn f() { include!(concat!(\"fault_\", \"injection.rs\")); }",
            "fn f() { routes.merge(crate::macros::fi!(fault_injection::routes())); }",
        ] {
            assert!(!CompiledWhen::read(bad).refused.is_empty(), "{bad}");
        }
        let twice = CompiledWhen::read(
            "#[cfg(feature = \"fault-injection\")] mod fault_injection;\n#[cfg(feature = \"fault-injection\")] mod fault_injection_b;",
        );
        assert_eq!(twice.modules.len(), 2);
        let ungated = CompiledWhen::read("mod fault_injection;");
        assert_eq!(ungated.modules, [Vec::<String>::new()]);
    }

    #[test]
    fn every_spelling_of_abort_is_found_and_unwind_is_not() {
        for abort in [
            "[profile.release]\npanic = \"abort\"",
            "release = { panic = 'abort' }",
            "ENV CARGO_PROFILE_RELEASE_PANIC=abort",
            "  CARGO_PROFILE_RELEASE_PANIC: abort",
            "cargo build --release --config 'profile.release.panic=\"abort\"'",
            "RUSTFLAGS=\"-C panic=abort\" cargo build --release",
            "PANIC = \"ABORT\"",
        ] {
            assert_eq!(abort_switches(abort).len(), 1, "{abort}");
        }
        for fine in [
            "[profile.release]\npanic = \"unwind\"",
            "# panic = \"abort\" was the setting up to 1.4.2",
            "tracing::error!(\"background cache task panicked\")",
        ] {
            assert!(abort_switches(fine).is_empty(), "{fine}");
        }
    }
}

#[cfg(test)]
mod panic_layer_tests {
    //! A panic in a handler or in a middleware of `request_layers` answers that request with
    //! 500 and leaves the router serving.
    use crate::test_helpers::{body_bytes, create_test_context, send};
    use axum::http::{Method, StatusCode};
    use axum::routing::get;
    use axum::Router;

    #[tokio::test]
    async fn a_panicking_handler_answers_500_and_the_next_request_is_served() {
        let ctx = create_test_context();
        let routes = Router::new()
            .route(
                "/boom",
                get(|| async {
                    panic!("secret-detail-of-the-bug");
                    #[allow(unreachable_code)]
                    "never"
                }),
            )
            .route("/fine", get(|| async { "fine" }));
        let app = crate::request_layers(routes, &ctx.state).with_state(ctx.state.clone());

        let response = send(&app, Method::GET, "/boom", "").await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = body_bytes(response).await;
        assert!(
            !String::from_utf8_lossy(&body).contains("secret-detail"),
            "the panic message goes to the log, not to the client"
        );

        let response = send(&app, Method::GET, "/fine", "").await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[cfg(test)]
mod middleware_stack_tests {
    /// The server applies the audit layer once — in `request_layers`, which the test router
    /// shares, so router tests see where the server runs it. A second copy (say outside
    /// auth) would record each refusal twice, once as `anonymous`; a missing or commented-out
    /// layer is caught by the audit tests themselves. Comments are skipped, and the needle is
    /// built at run time so this test's own text does not count.
    #[test]
    fn the_audit_layer_is_applied_once() {
        let code: String = include_str!("main.rs")
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let needle = ["curation_refusal", "_middleware"].concat();
        assert!(
            code.matches(&needle).count() <= 1,
            "{needle} applied more than once"
        );
    }
}

#[cfg(test)]
mod security_header_tests {
    use super::apply_security_headers;
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    async fn header_of(app: &Router, path: &str, name: &str) -> Option<String> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    }

    // A handler that sets its own CSP (the raw download handler, `sandbox`) keeps it; a handler
    // that sets none gets the permissive UI default. The default must not override a stricter
    // handler policy, or raw's user-uploaded bytes would run under the UI's `unsafe-inline`.
    #[tokio::test]
    async fn a_handler_csp_survives_the_default() {
        let app = apply_security_headers(
            Router::<()>::new()
                .route(
                    "/raw-like",
                    get(|| async { ([(header::CONTENT_SECURITY_POLICY, "sandbox")], "bytes") }),
                )
                .route("/ui-like", get(|| async { "page" })),
        );
        assert_eq!(
            header_of(&app, "/raw-like", "content-security-policy").await,
            Some("sandbox".to_string())
        );
        let default = header_of(&app, "/ui-like", "content-security-policy")
            .await
            .expect("a route without its own CSP gets the default");
        assert!(
            default.contains("script-src 'self' 'unsafe-inline'"),
            "default UI CSP expected, got {default}"
        );
        // nosniff is uniform and overrides, on both.
        for path in ["/raw-like", "/ui-like"] {
            assert_eq!(
                header_of(&app, path, "x-content-type-options").await,
                Some("nosniff".to_string())
            );
        }
    }
}

#[cfg(test)]
mod healthcheck_tests {
    use super::healthcheck_url;

    #[test]
    fn wildcard_hosts_probe_loopback() {
        assert_eq!(
            healthcheck_url("0.0.0.0", 4000),
            "http://127.0.0.1:4000/health"
        );
        // Both wildcards probe IPv4 loopback (reaches dual-stack and the
        // 0.0.0.0 fallback alike).
        assert_eq!(healthcheck_url("::", 4000), "http://127.0.0.1:4000/health");
        assert_eq!(
            healthcheck_url("[::]", 4000),
            "http://127.0.0.1:4000/health"
        );
    }

    #[test]
    fn specific_hosts_pass_through_with_ipv6_bracketing() {
        assert_eq!(
            healthcheck_url("127.0.0.1", 8080),
            "http://127.0.0.1:8080/health"
        );
        assert_eq!(
            healthcheck_url("example.com", 80),
            "http://example.com:80/health"
        );
        assert_eq!(healthcheck_url("::1", 4000), "http://[::1]:4000/health");
        assert_eq!(
            healthcheck_url("[2001:db8::1]", 4000),
            "http://[2001:db8::1]:4000/health"
        );
    }
}

/// Bind the server's TCP listener, preferring dual-stack for the IPv6 wildcard.
///
/// For `::` we create the socket explicitly and clear `IPV6_V6ONLY`, so the
/// listener accepts both IPv4 and IPv6 regardless of the host's `bindv6only`
/// sysctl (#574). If IPv6 is unavailable, we fall back to `0.0.0.0` (IPv4-only)
/// rather than failing to start. Any other host (specific IP or name) binds
/// normally.
async fn bind_listener(host: &str, port: u16) -> std::io::Result<tokio::net::TcpListener> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    if host == "::" || host == "0:0:0:0:0:0:0:0" {
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        match bind_v6_dual_stack(v6) {
            Ok(listener) => return Ok(listener),
            Err(e) => {
                warn!(
                    error = %e,
                    "dual-stack bind on [::] failed; falling back to 0.0.0.0 (IPv4-only)"
                );
                let v4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
                return tokio::net::TcpListener::bind(v4).await;
            }
        }
    }
    tokio::net::TcpListener::bind((host, port)).await
}

/// Create a dual-stack (`IPV6_V6ONLY = false`) IPv6 listener via `socket2`,
/// returning it as a non-blocking `tokio` listener.
fn bind_v6_dual_stack(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Socket, Type};

    let socket = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    socket.set_only_v6(false)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod shutdown_drain_tests {
    //! Graceful shutdown drains in-flight requests for at most the shutdown timeout
    //! (#1016): a client that stops reading can no longer hold the process past it.
    use super::{serve_with_drain, ServeEnd};
    use axum::body::{Body, Bytes};
    use axum::routing::get;
    use axum::Router;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A body that never ends, in 64 KiB pieces.
    async fn endless() -> Body {
        let piece = Bytes::from(vec![7u8; 64 * 1024]);
        Body::from_stream(futures::stream::repeat_with(move || {
            Ok::<_, std::io::Error>(piece.clone())
        }))
    }

    /// Three pieces 100 ms apart: a download that finishes on its own.
    async fn short() -> Body {
        use futures::StreamExt;
        Body::from_stream(futures::stream::iter(0..3u8).then(|i| async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, std::io::Error>(Bytes::from(vec![i; 1024]))
        }))
    }

    async fn start(
        drain: Duration,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<std::io::Result<ServeEnd>>,
    ) {
        let app = Router::new()
            .route("/endless", get(endless))
            .route("/short", get(short));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_with_drain(
            listener,
            app,
            async move {
                let _ = rx.await;
            },
            drain,
            super::ConnLimits {
                header_read_timeout: Duration::from_secs(30),
                keep_alive_timeout: Duration::from_secs(120),
                max_connections: 64,
            },
        ));
        (addr, tx, server)
    }

    /// A client reads the start of an endless body and then stops reading, keeping the
    /// connection open (dockerd after a failed layer). After the signal, serving ends
    /// at the deadline instead of waiting on that connection forever.
    #[tokio::test]
    async fn stalled_client_cannot_hold_shutdown_past_the_deadline() {
        let drain = Duration::from_millis(300);
        let (addr, stop, server) = start(drain).await;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /endless HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 4096];
        let _ = client.read(&mut head).await.unwrap(); // started, then never read again

        let signalled = Instant::now();
        stop.send(()).unwrap();
        let end = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("serving must end at the drain deadline, not wait on the stalled client")
            .unwrap()
            .unwrap();
        assert_eq!(end, ServeEnd::DeadlinePassed);
        assert!(
            signalled.elapsed() >= drain,
            "in-flight requests get the whole drain window"
        );
        drop(client);
    }

    /// An idle keep-alive connection is closed at the signal and does not hold serving
    /// until the deadline.
    #[tokio::test]
    async fn an_idle_keep_alive_connection_does_not_hold_shutdown() {
        let (addr, stop, server) = start(Duration::from_secs(5)).await;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /short HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        while !seen.windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before the response ended");
            seen.extend_from_slice(&buf[..n]);
        }
        let signalled = Instant::now();
        stop.send(()).unwrap();
        // CANCEL-SAFETY: awaiting the server task's handle; a timeout fails the test.
        let end = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(end, ServeEnd::Drained);
        assert!(signalled.elapsed() < Duration::from_secs(2));
    }

    /// A download already in flight when the signal comes, and short enough to finish
    /// within the deadline, completes whole; serving ends as drained.
    #[tokio::test]
    async fn in_flight_download_finishes_within_the_deadline() {
        let (addr, stop, server) = start(Duration::from_secs(5)).await;
        let download = tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET /short HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.unwrap();
            all
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send(()).unwrap();
        let end = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(end, ServeEnd::Drained);
        let response = download.await.unwrap();
        let body_bytes = response.iter().filter(|b| matches!(b, 0..=2)).count();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        assert!(body_bytes >= 3 * 1024, "the whole body arrived");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod connection_limit_tests {
    //! A connection whose request head does not arrive in time is closed, an idle keep-alive
    //! connection lives longer than that, and open connections are capped.
    use super::{serve_with_drain, ConnLimits, ServeEnd};
    use axum::extract::ConnectInfo;
    use axum::routing::get;
    use axum::Router;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const HEAD: Duration = Duration::from_millis(300);
    const IDLE: Duration = Duration::from_millis(1500);
    const REQUEST: &[u8] = b"GET /ok HTTP/1.1\r\nHost: x\r\n\r\n";

    /// A server under test, stopped when the test drops it.
    struct TestServer {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<std::io::Result<ServeEnd>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start(max_connections: usize) -> TestServer {
        start_with(ConnLimits {
            header_read_timeout: HEAD,
            keep_alive_timeout: IDLE,
            max_connections,
        })
        .await
    }

    async fn start_with(limits: ConnLimits) -> TestServer {
        let app = Router::new().route("/ok", get(|| async { "ok" })).route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve_with_drain(
            listener,
            app,
            std::future::pending(),
            Duration::from_secs(1),
            limits,
        ));
        TestServer { addr, task }
    }

    /// One response off a keep-alive connection: its head and its `content-length` body.
    async fn read_response(stream: &mut TcpStream) -> String {
        let mut raw = Vec::new();
        let mut byte = [0u8; 1];
        while !raw.ends_with(b"\r\n\r\n") {
            assert_eq!(
                stream.read(&mut byte).await.unwrap(),
                1,
                "closed mid-response"
            );
            raw.push(byte[0]);
        }
        let head = String::from_utf8(raw).unwrap();
        let length: usize = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .map(str::to_owned)
            })
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).await.unwrap();
        head + &String::from_utf8(body).unwrap()
    }

    /// How long until the server closes `stream`, if it does within `limit`.
    async fn closed_within(stream: &mut TcpStream, limit: Duration) -> Option<Duration> {
        let start = Instant::now();
        let mut buf = [0u8; 1024];
        loop {
            let left = limit.saturating_sub(start.elapsed());
            // CANCEL-SAFETY: a read on the test's own socket; on timeout nothing is lost
            // that the test still needs.
            match tokio::time::timeout(left, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return Some(start.elapsed()),
                Ok(Ok(_)) => continue,
                Err(_) => return None,
            }
        }
    }

    #[tokio::test]
    async fn a_head_that_never_completes_is_closed() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /ok HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let closed = closed_within(&mut client, Duration::from_secs(5)).await;
        assert!(
            closed.is_some_and(|d| d < HEAD * 4),
            "an unfinished head holds the connection: {closed:?}"
        );
    }

    /// A fresh connection that sends nothing gets the header timeout, not the idle one.
    #[tokio::test]
    async fn a_connection_that_sends_nothing_is_closed_at_the_header_timeout() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let closed = closed_within(&mut client, Duration::from_secs(5)).await;
        assert!(
            closed.is_some_and(|d| d < HEAD * 4),
            "a silent connection was kept: {closed:?}"
        );
    }

    /// The first head's timeout runs from the accept: a client that waits before its first
    /// byte has that much less time for the rest.
    #[tokio::test]
    async fn the_first_head_is_timed_from_the_accept() {
        let head = Duration::from_secs(1);
        let server = start_with(ConnLimits {
            header_read_timeout: head,
            keep_alive_timeout: IDLE,
            max_connections: 16,
        })
        .await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let connected = Instant::now();
        tokio::time::sleep(Duration::from_millis(800)).await;
        client.write_all(b"GET /ok HTTP/1.1\r\n").await.unwrap();
        let closed = closed_within(&mut client, Duration::from_secs(5)).await;
        let since_connect = connected.elapsed();
        assert!(closed.is_some(), "an unfinished head held the connection");
        assert!(
            since_connect < head + Duration::from_millis(400),
            "closed {since_connect:?} after the connect"
        );
    }

    /// A slow client sending its head a byte at a time gains nothing by it.
    #[tokio::test]
    async fn a_head_sent_a_byte_at_a_time_is_closed_at_the_header_timeout() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let start = Instant::now();
        for byte in b"GET /ok HTTP/1.1\r\nHost: x\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
            if client.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let closed = closed_within(&mut client, Duration::from_secs(5)).await;
        let total = start.elapsed();
        assert!(closed.is_some(), "a trickled head holds the connection");
        assert!(total < HEAD * 8, "closed after {total:?}");
    }

    /// The header timeout is not an idle timeout: a proxy reuses an idle connection after
    /// longer than that (traefik up to 90 s), and NORA must not close it first.
    #[tokio::test]
    async fn an_idle_keep_alive_connection_outlives_the_header_timeout() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(REQUEST).await.unwrap();
        assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

        tokio::time::sleep(HEAD * 3).await;
        client.write_all(REQUEST).await.unwrap();
        assert!(
            read_response(&mut client).await.starts_with("HTTP/1.1 200"),
            "the idle connection was reused"
        );

        let closed = closed_within(&mut client, IDLE * 3).await;
        assert!(
            closed.is_some_and(|d| d >= IDLE - HEAD),
            "idle past the keep-alive timeout, closed after {closed:?}"
        );
    }

    /// A later head on a keep-alive connection gets the header timeout from its first byte,
    /// not the idle allowance.
    #[tokio::test]
    async fn a_later_head_is_timed_from_its_first_byte() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(REQUEST).await.unwrap();
        assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

        tokio::time::sleep(HEAD).await;
        client.write_all(b"GET /ok HTTP/1.1\r\n").await.unwrap();
        let closed = closed_within(&mut client, IDLE * 3).await;
        assert!(
            closed.is_some_and(|d| d < HEAD * 2),
            "a started head got more than the header timeout: {closed:?}"
        );
    }

    #[tokio::test]
    async fn past_max_connections_a_new_client_waits_until_one_closes() {
        let server = start(1).await;
        let addr = server.addr;
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(REQUEST).await.unwrap();
        assert!(read_response(&mut first).await.starts_with("HTTP/1.1 200"));

        let mut second = TcpStream::connect(addr).await.unwrap();
        second.write_all(REQUEST).await.unwrap();
        let mut byte = [0u8; 1];
        // CANCEL-SAFETY: a read on the test's own socket, retried below.
        let early = tokio::time::timeout(HEAD, second.read(&mut byte)).await;
        assert!(
            early.is_err(),
            "the second connection was served past the cap"
        );

        drop(first);
        // CANCEL-SAFETY: as above.
        let response = tokio::time::timeout(Duration::from_secs(5), read_response(&mut second))
            .await
            .expect("served once the first connection closed");
        assert!(response.starts_with("HTTP/1.1 200"));
    }

    /// A client speaking HTTP/2 from its first byte (prior knowledge) is served, as it
    /// was by axum's server.
    #[tokio::test]
    async fn an_http2_prior_knowledge_client_is_served() {
        let server = start(16).await;
        let addr = server.addr;
        let client = reqwest::Client::builder() // nosemgrep: reqwest-client-bypass
            .http2_prior_knowledge()
            .no_proxy()
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{addr}/peer"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), reqwest::Version::HTTP_2);
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.unwrap(), "127.0.0.1");
    }

    /// The first bytes are read under the header timeout too.
    #[tokio::test]
    async fn a_partial_http2_preface_is_closed_at_the_header_timeout() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();
        let closed = closed_within(&mut client, Duration::from_secs(5)).await;
        assert!(
            closed.is_some_and(|d| d < HEAD * 4),
            "a partial preface held the connection: {closed:?}"
        );
    }

    /// An HTTP/2 peer that goes silent and answers no ping is closed.
    #[tokio::test]
    async fn a_silent_http2_peer_is_closed_when_it_answers_no_ping() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        let closed = closed_within(&mut client, IDLE * 4).await;
        assert!(
            closed.is_some_and(|d| d < IDLE + HEAD * 4),
            "a silent HTTP/2 peer was kept: {closed:?}"
        );
    }

    /// The HTTP/2 preface and an empty SETTINGS frame.
    const H2_START: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

    /// A HEADERS frame on stream 1 ending its stream: `GET http://x/`, HPACK-coded from the
    /// static table.
    const H2_GET: &[u8] = b"\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01x";

    /// Play an HTTP/2 client that is alive: acknowledge each SETTINGS, answer each PING.
    /// Returns how long after `from` the server closed the connection, if it did within
    /// `limit`, and when the response to stream 1 ended, if it came.
    async fn h2_alive_until_closed(
        stream: &mut TcpStream,
        from: Instant,
        limit: Duration,
    ) -> (Option<Duration>, Option<Instant>) {
        let mut answered = None;
        loop {
            let left = limit.saturating_sub(from.elapsed());
            let mut head = [0u8; 9];
            // CANCEL-SAFETY: a read on the test's own socket; on timeout the test ends.
            match tokio::time::timeout(left, stream.read_exact(&mut head)).await {
                Ok(Ok(_)) => {}
                Ok(Err(_)) => return (Some(from.elapsed()), answered),
                Err(_) => return (None, answered),
            }
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let mut payload = vec![0u8; length];
            if stream.read_exact(&mut payload).await.is_err() {
                return (Some(from.elapsed()), answered);
            }
            let (kind, flags, id) = (head[3], head[4], &head[5..9]);
            let reply: Option<Vec<u8>> = match kind {
                0x4 if flags & 1 == 0 => Some(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00".to_vec()),
                0x6 if flags & 1 == 0 => {
                    Some([&b"\x00\x00\x08\x06\x01\x00\x00\x00\x00"[..], &payload].concat())
                }
                0x0 | 0x1 if flags & 1 == 1 && id == [0, 0, 0, 1] => {
                    answered = Some(Instant::now());
                    None
                }
                _ => None,
            };
            if let Some(reply) = reply {
                if stream.write_all(&reply).await.is_err() {
                    return (Some(from.elapsed()), answered);
                }
            }
        }
    }

    /// An HTTP/2 client that answers every ping but opens no stream is closed as an HTTP/1
    /// one that sends no head: at the header timeout from the accept. It does not hold a
    /// connection, and a place under `max_connections`, for as long as it answers.
    #[tokio::test]
    async fn an_http2_client_that_opens_no_stream_is_closed_at_the_header_timeout() {
        let server = start(16).await;
        let mut client = TcpStream::connect(server.addr).await.unwrap();
        let connected = Instant::now();
        client.write_all(H2_START).await.unwrap();
        let (closed, _) = h2_alive_until_closed(&mut client, connected, IDLE * 4).await;
        assert!(
            closed.is_some_and(|d| d < HEAD * 4),
            "an HTTP/2 client with no stream was kept: {closed:?}"
        );
    }

    /// After its last stream an HTTP/2 connection is idle as a keep-alive one: kept at least
    /// the keep-alive timeout (past the header timeout), and closed once that has passed,
    /// although the client answers every ping.
    #[tokio::test]
    async fn an_idle_http2_connection_is_closed_at_the_keep_alive_timeout() {
        let server = start(16).await;
        let mut client = TcpStream::connect(server.addr).await.unwrap();
        let connected = Instant::now();
        client.write_all(H2_START).await.unwrap();
        client.write_all(H2_GET).await.unwrap();
        let (closed, answered) = h2_alive_until_closed(&mut client, connected, IDLE * 4).await;
        let answered = answered.expect("the request on stream 1 is answered");
        let closed = closed.map(|at| connected + at - answered);
        assert!(
            closed.is_some_and(|d| d >= IDLE - HEAD && d < IDLE + HEAD * 4),
            "idle after its stream for {closed:?}, keep-alive {IDLE:?}"
        );
    }

    /// Handlers (the lockout, token routes) still see the client's address.
    #[tokio::test]
    async fn a_request_carries_the_peer_address() {
        let server = start(16).await;
        let addr = server.addr;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /peer HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(read_response(&mut client).await.ends_with("127.0.0.1"));
    }
}

#[cfg(test)]
mod bind_tests {
    use super::bind_listener;

    #[tokio::test]
    async fn dual_stack_listener_accepts_ipv4() {
        // A "::" bind must accept IPv4 clients — via dual-stack, or via the
        // 0.0.0.0 fallback when IPv6 is unavailable. Guards against an IPv4
        // regression from defaulting the container bind to "::".
        let listener = bind_listener("::", 0).await.expect("bind ::");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("IPv4 loopback connects to a :: listener");
    }
}

fn main() {
    // Before the runtime opens its first descriptor: the runtime itself needs some (#1321).
    let open_files = process_limits::raise_open_files();
    if let Some(line) = process_limits::early_notice(&open_files) {
        eprintln!("{line}");
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Cannot start the async runtime")
        .block_on(async_main(open_files));
}

async fn async_main(open_files: process_limits::Outcome) {
    let cli = Cli::parse();

    // Initialize logging (JSON for server, plain for CLI commands)
    let is_server = matches!(cli.command, None | Some(Commands::Serve));
    let (log_file, log_known) = init_logging(is_server);
    // Drains the log file when `main` returns, and when a panic unwinds it (a port already
    // taken): every way out but an exit, which drains it itself.
    let drained = log_file.drain_on_drop();

    // The audit writer, a task the process cannot run without, ends the process from its own
    // thread with this hook, the log file drained first, whatever the main task is doing.
    match run(cli, is_server, log_known, log_file.exit_hook(), open_files).await {
        Ok(()) => drop(drained),
        Err(Exit(code)) => log_file.exit_after_logs(code),
    }
}

/// A command that ends the process with this code (the healthcheck's 0 included). `main` ends
/// it through [`log_file::LogFile::exit_after_logs`] instead of returning: a return waits for
/// every blocking task of the runtime (tokio's `Runtime` drop waits for them without limit), the
/// exit these commands always had does not.
#[derive(Debug, PartialEq, Eq)]
struct Exit(i32);

/// The command `cli` names, up to its end: `Err` carries the code the process exits with.
async fn run(
    cli: Cli,
    is_server: bool,
    log_known: log_redact::KnownTexts,
    exit_hook: supervise::ExitHook,
    open_files: process_limits::Outcome,
) -> Result<(), Exit> {
    // Healthcheck is a client-side probe (Docker HEALTHCHECK) — handle it before
    // loading the full server config, which it does not need and which can abort
    // (e.g. NORA_PUBLIC_URL is required on a 0.0.0.0 bind).
    if let Some(Commands::Healthcheck { timeout_secs }) = &cli.command {
        return Err(Exit(run_healthcheck(*timeout_secs).await));
    }

    let config = match Config::load() {
        Ok(config) => config,
        Err(e) => {
            // A clean, non-retried stop: the units list EXIT_CONFIG in
            // RestartPreventExitStatus= (#1025).
            error!(error = %e, "Cannot start with this configuration");
            // stderr is not written through the log filter: the same filter, by hand.
            eprintln!("nora: {}", log_known.redact_text(&e.to_string()));
            return Err(Exit(config::EXIT_CONFIG));
        }
    };
    // The userinfo of a configured upstream that the log filter cannot find by reading a URL
    // (a password with a space, an address the parser cannot read) is masked wherever it
    // appears from here on. SIGHUP reloads curation only, so the upstreams do not change.
    log_known.mask_also(config.userinfo_the_filter_misses());

    // Locks on the volume, when the operator asks for them (#796). Created before the store
    // because the local backend's commit locks take part: a body and its hash pin are two
    // files, and only the same lock the handlers take keeps two processes from interleaving
    // them (#1041).
    let coordination_locks = match config.coordination.mode {
        CoordinationMode::Filesystem => {
            match coordination::FilesystemLocks::open(std::path::Path::new(&config.storage.path)) {
                Ok(locks) => {
                    if is_server {
                        info!(
                            dir = %locks.root().display(),
                            "Coordination on the storage volume: locks are flock(2) files \
                             under this directory, which the filesystem server must enforce \
                             across clients (CephFS, NFSv4, local)"
                        );
                    }
                    Some(locks)
                }
                // Fail closed: the operator asked for coordination, and a store that cannot
                // hold a lock would let every replica believe it holds them all.
                Err(e) => {
                    error!(
                        path = %config.storage.path,
                        error = %e,
                        "coordination.mode = \"filesystem\" but the lock directory cannot be used"
                    );
                    return Err(Exit(config::EXIT_CONFIG));
                }
            }
        }
        CoordinationMode::Off => None,
    };

    // Initialize storage based on mode
    let storage = match config.storage.mode {
        StorageMode::Local => {
            if is_server {
                info!(path = %config.storage.path, "Using local storage");
            }
            Storage::new_local_coordinated(&config.storage.path, coordination_locks.clone())
        }
        StorageMode::S3 => {
            if is_server {
                info!(
                    s3_url = %config.storage.s3_url,
                    bucket = %config.storage.bucket,
                    region = %config.storage.s3_region,
                    has_credentials = config.storage.s3_access_key.is_some(),
                    virtual_hosted = config.storage.s3_virtual_hosted,
                    "Using S3 storage"
                );
            }
            Storage::new_s3(
                &config.storage.s3_url,
                &config.storage.bucket,
                &config.storage.s3_region,
                expose_opt(&config.storage.s3_access_key),
                expose_opt(&config.storage.s3_secret_key),
                config.storage.s3_virtual_hosted,
                &storage_root_certificates(&config.tls)?,
            )
        }
        StorageMode::Gcs => {
            if is_server {
                info!(
                    bucket = %config.storage.bucket,
                    has_service_account = config.storage.gcs_service_account_path.is_some(),
                    base_url = %config.storage.gcs_base_url.as_deref().unwrap_or("https://storage.googleapis.com"),
                    "Using Google Cloud Storage"
                );
            }
            Storage::new_gcs(
                &config.storage.bucket,
                config.storage.gcs_service_account_path.as_deref(),
                config.storage.gcs_base_url.as_deref(),
                &storage_root_certificates(&config.tls)?,
            )
        }
    };
    storage.set_answer_timeout(config.storage.answer_timeout());

    // Dispatch to command
    match cli.command {
        None | Some(Commands::Serve) => {
            // Boxed: the server future is larger than the large-future lint allows on the stack.
            Box::pin(run_server(
                config,
                storage,
                exit_hook,
                open_files,
                coordination_locks,
            ))
            .await?;
        }
        Some(Commands::Backup { output }) => {
            if let Err(e) = backup::create_backup(&storage, &output).await {
                error!("Backup failed: {}", e);
                return Err(Exit(1));
            }
        }
        Some(Commands::Restore { input }) => {
            if let Err(e) = backup::restore_backup(&storage, &input).await {
                error!("Restore failed: {}", e);
                return Err(Exit(1));
            }
        }
        Some(Commands::Gc { apply }) => {
            let dry_run = !apply;
            if apply {
                warn_if_server_running(&storage, "gc --apply", "[gc] enabled = true").await;
            }
            let cli_publish_locks: PublishLocks = PublishLocks::process_local();
            // Grace applies to manual GC too: `nora gc --apply` is often run while
            // traffic is live, when in-flight pushes are most likely (#584).
            let result = gc::run_gc(
                &storage,
                &cli_publish_locks,
                dry_run,
                config.gc.grace_secs,
                !config.npm.upstream_urls().is_empty(),
                config.gc.proxy_cache_max_bytes,
            )
            .await;
            println!("GC Summary{}:", if dry_run { " (dry-run)" } else { "" });
            println!("  Candidates:       {}", result.total_candidates);
            println!("  Orphaned:          {}", result.orphaned);
            println!("  Deleted:           {}", result.deleted);
            println!("  Bytes freed:       {}", result.bytes_freed);
            if result.docker_mark_failed {
                println!("  Docker sweep:      skipped (manifest graph incomplete; all Docker objects kept)");
            }
            if result.skipped_recent > 0 {
                println!(
                    "  Skipped (grace):   {} (younger than {}s — likely in-flight uploads)",
                    result.skipped_recent, config.gc.grace_secs
                );
            }
            if result.stat_failures > 0 {
                println!(
                    "  Stat failures:     {} (kept, age unknown — GC may be unable to reclaim space)",
                    result.stat_failures
                );
            }
            println!("  Duration:          {:.1}s", result.duration_secs);
            if dry_run && !result.orphan_keys.is_empty() {
                println!("\nOrphan keys:");
                for key in &result.orphan_keys {
                    println!("  {}", key);
                }
                println!("\nRun with --apply to delete orphans.");
            }
            if result.proxy_cache_eviction.evicted_files > 0
                || result.proxy_cache_eviction.total_bytes > 0
            {
                let e = &result.proxy_cache_eviction;
                println!(
                    "  Proxy cache:       {} bytes total, {} files evicted, {} bytes freed",
                    e.total_bytes, e.evicted_files, e.bytes_freed
                );
            }
            if !result.uncovered.is_empty() {
                let parts: Vec<String> = result
                    .uncovered
                    .iter()
                    .map(|(name, count)| format!("{} ({} files)", name, count))
                    .collect();
                println!("\nNote: GC does not scan: {}", parts.join(", "));
            }
            for (phase, why) in result.failed_phases() {
                println!("  Skipped:           {phase} — {why}");
            }
            if result.incomplete() {
                println!("  Skipping a phase does not undo what the other phases changed.");
            }
            if !result.uncounted.is_empty() {
                println!(
                    "  Not counted:       {} (listing failed)",
                    result.uncounted.join(", ")
                );
            }
            // A phase that could not read its input checked nothing: the pass is not clean.
            if result.incomplete() {
                return Err(Exit(1));
            }
        }
        Some(Commands::RetentionPlan) => {
            let cli_publish_locks: PublishLocks = PublishLocks::process_local();
            // Dry-run: plans only, no deletions and no index regeneration —
            // no signer needed.
            let result = retention::run_retention(
                &storage,
                &cli_publish_locks,
                None,
                retention::RetentionRun {
                    rules: &config.retention.rules,
                    dry_run: true,
                    raw_proxies: &config.raw.proxies,
                },
            )
            .await;
            println!("Retention Plan (dry-run):");
            println!("  Versions to delete: {}", result.planned);
            println!("  Bytes to free:      {}", result.bytes_freed);
            for (group, plans) in &result.plans {
                for plan in plans {
                    println!(
                        "  {} / {} — {} ({})",
                        group, plan.version_name, plan.reason, plan.size
                    );
                }
            }
            if result.planned == 0 {
                println!("\nNothing to delete.");
            } else {
                println!("\nRun `nora retention-apply` to execute.");
            }
            print_retention_skipped(&result);
            print_retention_coverage(&config);
            // A registry whose listing failed was not checked, or a version whose age is unknown was
            // kept: the run is not clean.
            if !result.skipped.is_empty() {
                return Err(Exit(1));
            }
        }
        Some(Commands::RetentionApply { yes }) => {
            let cli_publish_locks: PublishLocks = PublishLocks::process_local();
            if !yes {
                // Show plan first, require --yes to execute
                let result = retention::run_retention(
                    &storage,
                    &cli_publish_locks,
                    None,
                    retention::RetentionRun {
                        rules: &config.retention.rules,
                        dry_run: true,
                        raw_proxies: &config.raw.proxies,
                    },
                )
                .await;
                println!("Retention Plan:");
                println!("  Versions to delete: {}", result.planned);
                println!("  Bytes to free:      {}", result.bytes_freed);
                for (group, plans) in &result.plans {
                    for plan in plans {
                        println!(
                            "  {} / {} — {} ({})",
                            group, plan.version_name, plan.reason, plan.size
                        );
                    }
                }
                if result.planned > 0 {
                    println!(
                        "\nThis will delete {} versions. Run with --yes to confirm.",
                        result.planned
                    );
                } else {
                    println!("\nNothing to delete.");
                }
                print_retention_skipped(&result);
                print_retention_coverage(&config);
                // A registry whose listing failed was not checked, or a version whose age is unknown was
                // kept: the run is not clean.
                if !result.skipped.is_empty() {
                    return Err(Exit(1));
                }
            } else {
                warn_if_server_running(
                    &storage,
                    "retention-apply --yes",
                    "[retention] enabled = true",
                )
                .await;
                // Real deletions rebuild rpm/deb indexes — sign them with the
                // same key the server would, or clients start failing
                // verification after a CLI retention pass.
                let signer = build_signer(&config, &config.enabled_registries())?;
                let result = retention::run_retention(
                    &storage,
                    &cli_publish_locks,
                    signer.as_deref(),
                    retention::RetentionRun {
                        rules: &config.retention.rules,
                        dry_run: false,
                        raw_proxies: &config.raw.proxies,
                    },
                )
                .await;
                println!("Retention Applied:");
                println!("  Versions deleted:   {}", result.planned);
                println!("  Keys deleted:       {}", result.deleted_keys);
                println!("  Bytes freed:        {}", result.bytes_freed);
                if result.planned > 0 || !result.failures.is_empty() {
                    let audit =
                        AuditLog::new(&config.storage.path, config.audit.mode.clone(), exit_hook);
                    audit.log(audit::AuditEntry::new(
                        "retention-apply",
                        "cli",
                        &format!("{} versions", result.planned),
                        "*",
                        &retention_applied_detail(&result),
                    ));
                    audit.shutdown().await;
                }
                print_retention_skipped(&result);
                println!("  Failed steps:       {}", result.failures.len());
                for failure in &result.failures {
                    println!("    {failure}");
                }
                print_retention_coverage(&config);
                if !result.is_complete() {
                    return Err(Exit(1));
                }
            }
        }
        Some(Commands::Mirror {
            format,
            registry,
            concurrency,
            json,
        }) => {
            let client = build_http_client(
                &config.tls,
                Some(std::time::Duration::from_secs(300)),
                false,
                reqwest::redirect::Policy::default(),
            );
            if let Err(e) = mirror::run_mirror(format, &registry, concurrency, json, &client).await
            {
                error!("Mirror failed: {}", e);
                return Err(Exit(1));
            }
        }
        Some(Commands::Migrate { from, to, dry_run }) => {
            let source = match from.as_str() {
                "local" => Storage::new_local(&config.storage.path),
                "s3" => Storage::new_s3(
                    &config.storage.s3_url,
                    &config.storage.bucket,
                    &config.storage.s3_region,
                    expose_opt(&config.storage.s3_access_key),
                    expose_opt(&config.storage.s3_secret_key),
                    config.storage.s3_virtual_hosted,
                    &storage_root_certificates(&config.tls)?,
                ),
                "gcs" => Storage::new_gcs(
                    &config.storage.bucket,
                    config.storage.gcs_service_account_path.as_deref(),
                    config.storage.gcs_base_url.as_deref(),
                    &storage_root_certificates(&config.tls)?,
                ),
                _ => {
                    error!("Invalid source: '{}'. Use 'local', 's3', or 'gcs'", from);
                    return Err(Exit(1));
                }
            };

            let dest = match to.as_str() {
                "local" => Storage::new_local(&config.storage.path),
                "s3" => Storage::new_s3(
                    &config.storage.s3_url,
                    &config.storage.bucket,
                    &config.storage.s3_region,
                    expose_opt(&config.storage.s3_access_key),
                    expose_opt(&config.storage.s3_secret_key),
                    config.storage.s3_virtual_hosted,
                    &storage_root_certificates(&config.tls)?,
                ),
                "gcs" => Storage::new_gcs(
                    &config.storage.bucket,
                    config.storage.gcs_service_account_path.as_deref(),
                    config.storage.gcs_base_url.as_deref(),
                    &storage_root_certificates(&config.tls)?,
                ),
                _ => {
                    error!("Invalid destination: '{}'. Use 'local', 's3', or 'gcs'", to);
                    return Err(Exit(1));
                }
            };

            if from == to {
                error!("Source and destination cannot be the same");
                return Err(Exit(1));
            }

            let options = migrate::MigrateOptions { dry_run };

            if let Err(e) = migrate::migrate(&source, &dest, options).await {
                error!("Migration failed: {}", e);
                return Err(Exit(1));
            }
        }
        Some(Commands::Curation { action }) => match action {
            CurationCommand::Validate { file } => {
                run_curation_validate(&file)?;
            }
            CurationCommand::Explain { package } => {
                run_curation_explain(&config, &package)?;
            }
        },
        Some(Commands::Import { action }) => {
            if let Err(e) = import::run(action, &storage, &config).await {
                error!("Import failed: {}", e);
                return Err(Exit(1));
            }
        }
        Some(Commands::MigrateDockerKeys { dry_run }) => {
            let namespaces = docker_key_migration::upstream_namespaces(&config.docker);

            if config.docker.upstreams.len() > 1 {
                warn!(
                    namespaces = ?namespaces,
                    upstream_count = config.docker.upstreams.len(),
                    "Multiple Docker upstreams configured; legacy keys move under the first upstream's namespace, copies under every upstream's namespace are kept"
                );
            }

            match docker_key_migration::migrate_docker_keys(
                &storage,
                &namespaces,
                docker_key_migration::MigrateDockerKeysOptions { dry_run },
            )
            .await
            {
                Ok(stats) => {
                    if stats.failed > 0 {
                        error!("{} keys failed to migrate", stats.failed);
                        return Err(Exit(1));
                    }
                }
                Err(e) => {
                    error!("Docker key migration failed: {}", e);
                    return Err(Exit(1));
                }
            }
        }
        Some(Commands::RePin { key, expected, yes }) => {
            let expected = expected.to_ascii_lowercase();
            if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                error!("--expected must be a 64-character hex SHA-256");
                return Err(Exit(2));
            }
            match storage.repin(&key, &expected, yes).await {
                Ok(storage::RepinOutcome::DiskMismatch { disk, expected }) => {
                    error!(
                        key = %key,
                        on_disk = %disk,
                        expected = %expected,
                        "re-pin refused: on-disk bytes do not match --expected — the artifact is corrupt. Restore it from backup, then re-pin."
                    );
                    return Err(Exit(1));
                }
                Ok(storage::RepinOutcome::AlreadyPinned { hash }) => {
                    println!("Pin already matches {hash} — nothing to do.");
                }
                Ok(storage::RepinOutcome::WouldUpdate { old, new }) => {
                    println!(
                        "Would re-pin {key}:\n  old: {}\n  new: {new}\nRe-run with --yes to apply.",
                        old.as_deref().unwrap_or("(none)")
                    );
                }
                Ok(storage::RepinOutcome::Updated { old, new }) => {
                    // Loud audit trail — re-pin is a privileged integrity override.
                    warn!(
                        key = %key,
                        old = ?old,
                        new = %new,
                        "INTEGRITY RE-PIN: hash pin updated by operator (#601)"
                    );
                    println!(
                        "Re-pinned {key}:\n  old: {}\n  new: {new}",
                        old.as_deref().unwrap_or("(none)")
                    );
                }
                Err(e) => {
                    error!(key = %key, "re-pin failed: {}", e);
                    return Err(Exit(1));
                }
            }
        }
        // Handled before storage init by the early dispatch above; the command
        // has already returned by the time control would reach here.
        Some(Commands::Healthcheck { .. }) => unreachable!(),
    }
    Ok(())
}

/// Build the repository index signer (#128). `None` disables signing:
/// explicitly via config, when no signing-capable registry (rpm/deb) is
/// enabled, or on S3 storage without a configured `signing.key_path` (warned
/// — there is no local data directory to keep a generated key in). A present
/// but unreadable/corrupt key is fatal: silently serving unsigned (or with a
/// silently rotated key) would break every client pinning the public key.
fn build_signer(
    config: &config::Config,
    enabled: &std::collections::HashSet<RegistryType>,
) -> Result<Option<Arc<signing::RepoSigner>>, Exit> {
    if !enabled.contains(&RegistryType::Rpm) && !enabled.contains(&RegistryType::Deb) {
        return Ok(None);
    }
    if !config.signing.enabled {
        info!("repository index signing disabled by config");
        return Ok(None);
    }
    let path = if !config.signing.key_path.is_empty() {
        std::path::PathBuf::from(&config.signing.key_path)
    } else if config.storage.mode == config::StorageMode::Local {
        std::path::Path::new(&config.storage.path).join(".signing/nora.key")
    } else {
        tracing::warn!(
            "repository index signing disabled: storage is not local and signing.key_path \
             is not set (NORA_SIGNING_KEY_PATH)"
        );
        return Ok(None);
    };
    match signing::RepoSigner::load_or_generate(&path) {
        Ok(signer) => {
            info!(
                fingerprint = %signer.fingerprint(),
                path = %path.display(),
                "repository index signing enabled"
            );
            if signer.was_generated() && config.storage.mode != config::StorageMode::Local {
                tracing::warn!(
                    path = %path.display(),
                    "signing key was GENERATED on this boot while artifacts live in an \
                     object store — if this path is per-pod/ephemeral, every replica or \
                     reschedule mints a new identity and clients fail verification. \
                     Provision one key and mount it read-only on every replica."
                );
            }
            Ok(Some(Arc::new(signer)))
        }
        Err(e) => {
            eprintln!("Fatal: repository index signing key error: {e}");
            // A key file NORA will not sign with is refused on every restart:
            // EXIT_CONFIG, which the units do not restart into (#1025). A key
            // that could not be read may appear on a restart, so that keeps 1.
            let code = match e {
                signing::KeyLoadError::Refused(_) => config::EXIT_CONFIG,
                signing::KeyLoadError::Io(_) => 1,
            };
            Err(Exit(code))
        }
    }
}

fn run_curation_validate(file: &Path) -> Result<(), Exit> {
    let content = match std::fs::read_to_string(file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: Cannot read '{}': {}", file.display(), e);
            return Err(Exit(1));
        }
    };

    // Try as blocklist first
    if let Ok(parsed) = serde_json::from_str::<curation::BlocklistFile>(&content) {
        if parsed.version != 1 {
            eprintln!(
                "ERROR: Unsupported blocklist version {} (expected 1)",
                parsed.version
            );
            return Err(Exit(1));
        }
        println!("OK: Valid blocklist — {} rules", parsed.rules.len());
        for (i, rule) in parsed.rules.iter().enumerate() {
            println!(
                "  [{}] {}/{}@{} — {}",
                i + 1,
                rule.registry,
                rule.name,
                rule.version,
                rule.reason
            );
        }
        return Ok(());
    }

    // Try as allowlist
    if let Ok(parsed) = serde_json::from_str::<curation::AllowlistFile>(&content) {
        if parsed.version != 1 {
            eprintln!(
                "ERROR: Unsupported allowlist version {} (expected 1)",
                parsed.version
            );
            return Err(Exit(1));
        }
        let with_integrity = parsed
            .entries
            .iter()
            .filter(|e| e.integrity.is_some())
            .count();
        println!(
            "OK: Valid allowlist — {} entries ({} with integrity)",
            parsed.entries.len(),
            with_integrity
        );
        for (i, entry) in parsed.entries.iter().enumerate() {
            let integrity_flag = if entry.integrity.is_some() {
                " [hash]"
            } else {
                ""
            };
            println!(
                "  [{}] {}/{}@{}{}",
                i + 1,
                entry.registry,
                entry.name,
                entry.version,
                integrity_flag
            );
        }
        return Ok(());
    }

    eprintln!(
        "ERROR: '{}' is not a valid blocklist or allowlist JSON",
        file.display()
    );
    eprintln!("  Expected {{ \"version\": 1, \"rules\": [...] }} or {{ \"version\": 1, \"entries\": [...] }}");
    Err(Exit(1))
}

/// The parts of a `registry:name@version` curation-explain spec.
#[derive(Debug, PartialEq)]
enum ExplainSpec {
    Parsed {
        registry: RegistryType,
        name: String,
        version: Option<String>,
    },
    NoColon,
    UnknownRegistry(String),
}

/// Parse a `registry:name@version` spec (the command a refusal's hint names) back
/// into its parts. The version follows the LAST `@`, except: an `@` that starts
/// the name opens an npm scope (`npm:@scope/pkg`), and a `raw` name carries no
/// version — its path may itself contain `@` (`raw:dir/a@b.txt`), so the whole
/// remainder is the name. Pure, so a table test pins every registry's convention
/// and the round-trip of the hint `explain_command` builds (#1099).
fn parse_explain_spec(spec: &str) -> ExplainSpec {
    let Some((registry_str, rest)) = spec.split_once(':') else {
        return ExplainSpec::NoColon;
    };
    let Some(registry) = RegistryType::from_str_opt(registry_str) else {
        return ExplainSpec::UnknownRegistry(registry_str.to_string());
    };
    let (name, version) = if registry == RegistryType::Raw {
        // A raw name is a path and carries no version; it may itself contain '@'.
        (rest.to_string(), None)
    } else {
        match rest.rfind('@') {
            Some(at) if at > 0 => (rest[..at].to_string(), Some(rest[at + 1..].to_string())),
            _ => (rest.to_string(), None),
        }
    };
    ExplainSpec::Parsed {
        registry,
        name,
        version,
    }
}

fn run_curation_explain(config: &Config, package_spec: &str) -> Result<(), Exit> {
    let (registry, name, version) = match parse_explain_spec(package_spec) {
        ExplainSpec::Parsed {
            registry,
            name,
            version,
        } => (registry, name, version),
        ExplainSpec::NoColon => {
            eprintln!("ERROR: Expected format 'registry:name@version' (e.g., 'cargo:serde@1.0.0')");
            return Err(Exit(1));
        }
        ExplainSpec::UnknownRegistry(registry_str) => {
            eprintln!(
                "ERROR: Unknown registry '{}'. Use: {}",
                registry_str,
                RegistryType::all()
                    .iter()
                    .map(|r| r.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            return Err(Exit(1));
        }
    };

    // What is configured, for the reader. The decision below comes from the engine the server
    // builds (`build_curation_engine`), so explain answers what the server would decide.
    if let Some(ref path) = config.curation.blocklist_path {
        match curation::BlocklistFilter::from_file(path) {
            Ok(filter) => println!("Blocklist: {} ({} rules)", path, filter.rule_count()),
            Err(e) => println!("Blocklist: {} (ERROR: {})", path, e),
        }
    } else {
        println!("Blocklist: not configured");
    }

    if let Some(ref path) = config.curation.allowlist_path {
        match curation::AllowlistFilter::from_file(path, config.curation.require_integrity) {
            Ok(filter) => println!("Allowlist: {} ({} entries)", path, filter.entry_count()),
            Err(e) => println!("Allowlist: {} (ERROR: {})", path, e),
        }
    } else {
        println!("Allowlist: not configured");
    }

    if config.curation.internal_namespaces.is_empty() {
        println!("Namespaces: not configured");
    } else {
        println!(
            "Namespaces: {} patterns",
            config.curation.internal_namespaces.len()
        );
    }

    let (min_age, problems) = curation::MinReleaseAgeFilter::from_config(&config.curation);
    for problem in &problems {
        println!("Min-release-age: ERROR: {}", problem);
    }
    match min_age {
        Some(filter) => match filter.global_only() {
            Some((secs, value)) => println!("Min-release-age: {} ({}s)", value, secs),
            None => println!("Min-release-age: {}", filter.summary()),
        },
        None if problems.is_empty() => println!("Min-release-age: not configured"),
        None => {}
    }

    let engine = match build_curation_engine(config) {
        Ok(engine) => engine,
        Err(e) => {
            println!("Mode: {}", config.curation.mode);
            println!("Decision: the server refuses this configuration and does not start: {e}");
            return Err(Exit(78));
        }
    };

    println!("Mode: {}", config.curation.mode);
    println!("---");

    let request = curation::FilterRequest {
        registry,
        upstream: None,
        name: name.clone(),
        version: curation::RequestVersion::named(version.as_deref()),
        integrity: None,
        bypass: false,
        publish_date: None,
    };

    let result = engine.evaluate(&request);
    println!(
        "Package: {}:{}@{}",
        registry.as_str(),
        name,
        version.as_deref().unwrap_or("*")
    );
    println!("Decision: {:?}", result.decision);
    println!(
        "Decided by: {}",
        result.decided_by.as_deref().unwrap_or("(default)")
    );
    if result.audited {
        println!("Mode: AUDIT (would block but logs only)");
    }
    Ok(())
}

#[cfg(test)]
mod explain_spec_tests {
    use super::*;

    #[test]
    fn parse_explain_spec_recovers_each_registrys_at_convention() {
        let cases: &[(&str, RegistryType, &str, Option<&str>)] = &[
            (
                "cargo:serde@1.0.0",
                RegistryType::Cargo,
                "serde",
                Some("1.0.0"),
            ),
            (
                "npm:is-number@7.0.0",
                RegistryType::Npm,
                "is-number",
                Some("7.0.0"),
            ),
            // an '@' that starts the name opens an npm scope, not a version
            (
                "npm:@scope/pkg@1.0.0",
                RegistryType::Npm,
                "@scope/pkg",
                Some("1.0.0"),
            ),
            ("npm:@scope/pkg", RegistryType::Npm, "@scope/pkg", None),
            (
                "docker:library/nginx@sha256:abc",
                RegistryType::Docker,
                "library/nginx",
                Some("sha256:abc"),
            ),
            // #1099 D1: a raw path with '@' and no version must NOT split on the '@'
            // — otherwise the hint explains a different package than the one refused.
            ("raw:dir/a@b.txt", RegistryType::Raw, "dir/a@b.txt", None),
            ("raw:path/to/file", RegistryType::Raw, "path/to/file", None),
            ("gems:rails", RegistryType::Gems, "rails", None),
        ];
        for (spec, reg, name, ver) in cases {
            match parse_explain_spec(spec) {
                ExplainSpec::Parsed {
                    registry,
                    name: n,
                    version: v,
                } => assert_eq!(
                    (registry, n.as_str(), v.as_deref()),
                    (*reg, *name, *ver),
                    "spec={spec}"
                ),
                other => panic!("spec={spec}: expected Parsed, got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_explain_spec_flags_malformed_specs() {
        assert_eq!(parse_explain_spec("no-colon-here"), ExplainSpec::NoColon);
        match parse_explain_spec("bogusreg:thing") {
            ExplainSpec::UnknownRegistry(r) => assert_eq!(r, "bogusreg"),
            other => panic!("expected UnknownRegistry, got {other:?}"),
        }
    }

    /// Reverse of `shell_word`: a single-quoted token back to its contents, a bare
    /// token unchanged — what a shell does before `nora curation explain` runs.
    fn shell_unquote(word: &str) -> String {
        match word.strip_prefix('\'').and_then(|w| w.strip_suffix('\'')) {
            Some(inner) => inner.replace(r"'\''", "'"),
            None => word.to_string(),
        }
    }

    /// #1099: the hint explains the package it NAMES, and its spec is
    /// one shell word so pasting it is safe. For each registry over a corpus —
    /// single-letter names (`@` at index 1), npm scopes, raw paths with `@`, and
    /// shell metacharacters in the name AND in the version — the spec the shell
    /// hands back parses to the same registry/name/version, and the spec is one
    /// shell word (bare safe chars, or a single-quoted token).
    #[test]
    fn explain_command_round_trips_and_is_one_shell_word() {
        let cases: &[(RegistryType, &str, Option<&str>)] = &[
            (RegistryType::Npm, "q", Some("1.5.1")), // single-letter: '@' at index 1 (H3)
            (RegistryType::Npm, "@scope/pkg", Some("1.0.0")),
            (RegistryType::Cargo, "serde", Some("1.0.0")),
            (
                RegistryType::Docker,
                "library/nginx",
                Some("sha256:0123abcd"),
            ),
            (RegistryType::Raw, "dir/a@b.txt", None), // raw path with '@', no version
            (RegistryType::Raw, "dir/my file.txt", None),
            (RegistryType::Npm, "is-number", Some("7.0.0$(touch x)")), // metachar version (H9)
            (RegistryType::Npm, "is-number", Some("7.0.0;id")),
            (RegistryType::Raw, "a`id`b", None), // metachar name
        ];
        for &(rt, name, version) in cases {
            let hint = crate::curation::explain_command(rt.as_str(), name, version);
            let spec = hint
                .strip_prefix("nora curation explain ")
                .expect("hint shape");
            // One shell word: bare safe chars, or a single-quoted token. A version
            // with a metacharacter must land INSIDE the quotes (H9), not after.
            let bare_safe = !spec.is_empty()
                && spec
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "@%+=:,./_-".contains(c));
            let quoted = spec.len() >= 2 && spec.starts_with('\'') && spec.ends_with('\'');
            assert!(
                bare_safe || quoted,
                "spec is not one shell word: {spec:?} ({}:{name})",
                rt.as_str()
            );
            match parse_explain_spec(&shell_unquote(spec)) {
                ExplainSpec::Parsed {
                    registry,
                    name: n,
                    version: v,
                } => assert_eq!(
                    (registry, n.as_str(), v.as_deref()),
                    (rt, name, version),
                    "round-trip for {}:{name}",
                    rt.as_str()
                ),
                other => panic!("{}:{name}: expected Parsed, got {other:?}", rt.as_str()),
            }
        }
    }
}

/// Initialize tracing subscriber with stdout + optional file output.
///
/// When `NORA_LOG_FILE` is set, logs are duplicated to the specified file path
/// through a writing thread ([`log_file`]). The file layer uses the same format and level
/// filter as stdout. The returned [`log_file::LogFile`] is how the process ends with its
/// lines in the file: `main` drains it when it returns or unwinds, and every exit goes through it.
/// It also returns the set of texts the log layers mask besides URLs ([`log_redact::KnownTexts`]),
/// filled once the configuration is read.
fn init_logging(json_format: bool) -> (log_file::LogFile, log_redact::KnownTexts) {
    let known = log_redact::KnownTexts::default();
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    // Optional file output via NORA_LOG_FILE
    let log_file = match std::env::var("NORA_LOG_FILE") {
        Ok(path) if !path.is_empty() => open_log_file(&path).unwrap_or_default(),
        _ => log_file::LogFile::default(),
    };

    // Every layer comes from `log_redact::layer`, the one that writes through the redaction:
    // stdout always, `NORA_LOG_FILE` when set, JSON for the server and text for the commands.
    let file_layer = log_file.lines().map(|lines| {
        let file_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        log_redact::layer(json_format, lines, known.clone()).with_filter(file_filter)
    });
    tracing_subscriber::registry()
        .with(env_filter)
        .with(log_redact::layer(
            json_format,
            std::io::stdout,
            known.clone(),
        ))
        .with(file_layer)
        .init();
    (log_file, known)
}

/// Open a log file for writes through its thread. Creates parent directories as needed.
fn open_log_file(path: &str) -> Option<log_file::LogFile> {
    let file_path = std::path::Path::new(path);

    // Create parent directories if needed
    if let Some(parent) = file_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                eprintln!(
                    "WARNING: cannot create log directory {}: {e}",
                    parent.display()
                );
                return None;
            }
        }
    }

    let file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("WARNING: cannot open log file {}: {e}", file_path.display());
            return None;
        }
    };

    eprintln!("Log file: {path}");
    Some(log_file::LogFile::new(file))
}

/// Auth routes behind the auth limiter; registry routes behind the read and the write limiter,
/// a request spending the bucket of its class ([`rate_limit::request_class`]). Each limiter is
/// built for its quota ([`rate_limit::LimiterQuotas::routes`]). Returns the quotas the built
/// limiters enforce, read back from them, for the startup log.
fn rate_limited_routes<S: Clone + Send + Sync + 'static>(
    auth_routes: Router<S>,
    registry_routes: Router<S>,
    quotas: &rate_limit::LimiterQuotas,
    trusted_proxies: config::TrustedProxies,
) -> (Router<S>, rate_limit::RouteQuotas) {
    let routes = quotas.routes();
    let (auth_limiter, auth) = rate_limit::auth_rate_limiter(routes.auth, trusted_proxies.clone());
    let (write_limiter, write) =
        rate_limit::upload_rate_limiter(routes.write, trusted_proxies.clone());
    let (read_limiter, read) = rate_limit::general_rate_limiter(routes.read, trusted_proxies);

    let auth_routes = auth_routes.layer(auth_limiter);
    let limited_registry =
        registry_routes.layer(rate_limit::ReadWriteLimit::new(read_limiter, write_limiter));

    let enforced = rate_limit::RouteQuotas { auth, write, read };
    (
        Router::new().merge(auth_routes).merge(limited_registry),
        enforced,
    )
}

#[cfg(test)]
mod rate_limited_routes_tests {
    use super::*;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    /// Every registry answer is inert in a browser: what a client or an upstream put in a
    /// registry — HTML, SVG, an XML document with a stylesheet — cannot run script on NORA's
    /// origin, whatever type the format serves it as. Package clients do not read the header.
    #[tokio::test]
    async fn every_registry_answer_carries_a_sandbox_policy() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::{body::Body, http::Method};
        let ctx = create_test_context_with_config(|c| {
            c.registries = Some(crate::config::RegistriesSection {
                enable: Some(crate::config::EnableSpec::List(
                    RegistryType::all()
                        .iter()
                        .map(|r| r.as_str().to_string())
                        .collect(),
                )),
            });
        });
        assert_eq!(
            ctx.state.enabled_registries.len(),
            RegistryType::all().len(),
            "every registry is mounted"
        );
        let sandboxed = |resp: &axum::response::Response| {
            resp.headers()
                .get_all("content-security-policy")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.split(';').any(|d| d.trim() == "sandbox"))
        };
        // One route each registry answers, whatever its status.
        let routes = [
            (RegistryType::Docker, "/v2/_catalog"),
            (RegistryType::Maven, "/maven2/com/example/x/1.0/x.html"),
            (RegistryType::Npm, "/npm/x"),
            (RegistryType::Cargo, "/cargo/index/config.json"),
            (RegistryType::PyPI, "/simple/x/"),
            (RegistryType::Go, "/go/example.com/x/@v/list"),
            (RegistryType::Raw, "/raw/x/x.html"),
            (RegistryType::Gems, "/gems/specs.4.8.gz"),
            (
                RegistryType::Terraform,
                "/terraform/.well-known/terraform.json",
            ),
            (RegistryType::Ansible, "/ansible/"),
            (RegistryType::Nuget, "/nuget/v3/autocomplete"),
            (RegistryType::PubDart, "/pub/api/packages"),
            (RegistryType::Conan, "/conan/v1/ping"),
            (RegistryType::Rpm, "/rpm/x/x.html"),
            (RegistryType::Deb, "/deb/x/x.html"),
            (RegistryType::Cpan, "/cpan/modules/03modlist.data.gz"),
            (RegistryType::Composer, "/composer/packages.json"),
            (RegistryType::HuggingFace, "/hf/api/models/x/y"),
        ];
        let covered: std::collections::HashSet<_> = routes.iter().map(|(rt, _)| *rt).collect();
        assert_eq!(
            covered.len(),
            RegistryType::all().len(),
            "a route for every registry"
        );
        for (rt, uri) in routes {
            let resp = send(&ctx.app, Method::GET, uri, Body::empty()).await;
            assert!(
                sandboxed(&resp),
                "{}: {uri}: {}",
                rt.as_str(),
                resp.status()
            );
        }
        // A stored Maven document, answered inline as XML.
        let pom = b"<?xml version=\"1.0\"?><project/>";
        let uri = "/maven2/com/example/a/1.0/a-1.0.pom";
        let put = send(&ctx.app, Method::PUT, uri, Body::from(&pom[..])).await;
        assert!(put.status().is_success(), "{}", put.status());
        let get = send(&ctx.app, Method::GET, uri, Body::empty()).await;
        assert_eq!(get.status(), axum::http::StatusCode::OK);
        assert_eq!(get.headers()["content-type"], "application/xml");
        assert!(sandboxed(&get));
    }

    /// A request from one client, as the routes see it behind `ConnectInfo`.
    async fn send(app: &Router, method: &str, path: &str) -> axum::response::Response {
        let mut req = axum::http::Request::builder()
            .method(axum::http::Method::from_bytes(method.as_bytes()).unwrap())
            .uri(path)
            .body(axum::body::Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                4000,
            ))));
        app.clone().oneshot(req).await.unwrap()
    }

    async fn sent(app: &Router, method: &str, path: &str, count: usize) -> Vec<u16> {
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(send(app, method, path).await.status().as_u16());
        }
        out
    }

    /// The routes built from these bursts, one request a second each: auth routes at
    /// `/api/tokens`, registry routes shaped like docker's catch-all and npm's.
    fn routes_with(auth_burst: u32, upload_burst: u32, general_burst: u32) -> Router {
        let rl = config::RateLimitConfig {
            enabled: true,
            auth_rps: 1,
            auth_burst,
            upload_rps: 1,
            upload_burst,
            general_rps: 1,
            general_burst,
        };
        let ok = || async { "ok" };
        let auth = Router::new().route("/api/tokens", axum::routing::get(ok));
        let registry = Router::new()
            .route("/v2/{*rest}", axum::routing::any(ok))
            .route("/npm/{*path}", axum::routing::get(ok).put(ok).post(ok));
        let quotas = rate_limit::limiter_quotas(&rl);
        let (app, enforced) = rate_limited_routes(
            auth,
            registry,
            &quotas,
            config::TrustedProxies::default_loopback(),
        );
        assert_eq!(enforced, quotas.routes());
        app
    }

    // Reads spend the general_* bucket and writes the upload_* bucket, each its own: a client
    // that has spent its writes still reads, and one that has spent its reads still writes.
    #[tokio::test]
    async fn reads_and_writes_from_one_client_spend_their_own_buckets() {
        let app = routes_with(1, 2, 3);
        assert_eq!(sent(&app, "PUT", "/npm/pkg", 3).await, vec![200, 200, 429]);
        assert_eq!(
            sent(&app, "GET", "/v2/x/manifests/1", 4).await,
            vec![200, 200, 200, 429],
            "reads once the writes are spent"
        );

        let app = routes_with(1, 2, 3);
        assert_eq!(
            sent(&app, "HEAD", "/v2/x/blobs/sha256:00", 3).await,
            vec![200, 200, 200]
        );
        assert_eq!(
            sent(&app, "GET", "/npm/pkg", 1).await,
            vec![429],
            "HEAD reads"
        );
        assert_eq!(
            sent(&app, "POST", "/v2/x/blobs/uploads/", 3).await,
            vec![200, 200, 429],
            "writes once the reads are spent"
        );
    }

    // npm's audit POST reads; a method NORA does not know writes.
    #[tokio::test]
    async fn the_npm_audit_post_reads_and_an_unknown_method_writes() {
        let app = routes_with(1, 1, 2);
        assert_eq!(sent(&app, "PROPFIND", "/v2/x", 2).await, vec![200, 429]);
        assert_eq!(
            sent(&app, "POST", "/npm/-/npm/v1/security/advisories/bulk", 2).await,
            vec![200, 200],
            "the audit once the writes are spent"
        );
        assert_eq!(
            sent(&app, "GET", "/npm/pkg", 1).await,
            vec![429],
            "audit read"
        );
    }

    // Auth routes answer to auth_* alone: general_* is the read setting, not a second auth limit,
    // and neither registry bucket, both smaller here than the auth burst, reaches them.
    #[tokio::test]
    async fn auth_routes_are_limited_by_the_auth_settings_only() {
        let app = routes_with(3, 1, 1);
        assert_eq!(
            sent(&app, "GET", "/api/tokens", 4).await,
            vec![200, 200, 200, 429]
        );
    }

    /// The burst a response announces in `x-ratelimit-limit`.
    async fn announced(app: &Router, method: &str, path: &str) -> u32 {
        send(app, method, path).await.headers()["x-ratelimit-limit"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    // A read announces the read burst and a write the write burst (#1205: GENERAL_BURST=2000
    // with the upload default 500 announced 500 on a cargo download). Until 1.5 a general_*
    // setting below upload_* (the helm chart's 100/200 against 200/500) reads at upload_*.
    #[tokio::test]
    async fn a_read_announces_the_read_burst_and_a_write_the_write_burst() {
        let app = routes_with(1, 500, 2000);
        assert_eq!(announced(&app, "GET", "/v2/x/manifests/1").await, 2000);
        assert_eq!(announced(&app, "PUT", "/npm/pkg").await, 500);
        let app = routes_with(1, 500, 200);
        assert_eq!(announced(&app, "GET", "/v2/x/manifests/1").await, 500);
        assert_eq!(announced(&app, "PUT", "/npm/pkg").await, 500);
    }

    // Whatever the rates, the routes are built with the quotas they are given, each from its
    // own setting: rates far apart and far above 1000/s, bursts above u16::MAX.
    #[test]
    fn the_routes_enforce_the_quotas_they_are_given() {
        for (auth, upload, general) in [
            (1_500_000, 5_000_000, 3),
            ((1 << 32) + 200, 7, u64::MAX),
            (999, 1_000_001, 600),
        ] {
            let rl = config::RateLimitConfig {
                enabled: true,
                auth_rps: auth,
                auth_burst: 70_000,
                upload_rps: upload,
                upload_burst: 100_000,
                general_rps: general,
                general_burst: 65_536,
            };
            let quotas = rate_limit::limiter_quotas(&rl);
            let (_, enforced) = rate_limited_routes::<()>(
                Router::new(),
                Router::new(),
                &quotas,
                config::TrustedProxies::default_loopback(),
            );
            assert_eq!(enforced, quotas.routes(), "{auth} {upload} {general}");
        }
    }
}

async fn run_server(
    mut config: Config,
    storage: Storage,
    exit_hook: supervise::ExitHook,
    open_files: process_limits::Outcome,
    coordination_locks: Option<Arc<coordination::FilesystemLocks>>,
) -> Result<(), Exit> {
    let start_time = Instant::now();

    // The local store directory exists from the start on: a listing takes a missing one for a
    // fault, not for an empty store. One that cannot be made, or is not a directory once
    // made (a file, a dangling link), stops the server here with its path. A directory made
    // here is made durably — its name and the names of those made above it are fsync'd — so
    // nothing acknowledged under it is lost with the store's own name in a power loss.
    if config.storage.mode == StorageMode::Local {
        if let Err(e) = storage::create_store_dir(std::path::Path::new(&config.storage.path)) {
            error!(path = %config.storage.path, error = %e, "the storage directory cannot be created; not starting");
            return Err(Exit(1));
        }
        if let Err(e) = storage.require_present().await {
            error!(error = %e.operator_detail(), "the storage directory is not usable; not starting");
            return Err(Exit(1));
        }
    }

    // Log rate limiting configuration
    info!(
        enabled = config.rate_limit.enabled,
        auth_rps = config.rate_limit.auth_rps,
        auth_burst = config.rate_limit.auth_burst,
        upload_rps = config.rate_limit.upload_rps,
        upload_burst = config.rate_limit.upload_burst,
        general_rps = config.rate_limit.general_rps,
        general_burst = config.rate_limit.general_burst,
        "Rate limiting configured"
    );

    // Load auth if enabled
    let auth = if config.auth.enabled {
        let path = Path::new(&config.auth.htpasswd_file);
        match HtpasswdAuth::from_file(path) {
            Some(auth) => {
                info!(users = auth.list_users().len(), "Auth enabled");
                Some(auth)
            }
            None if config.auth.oidc.is_active() => {
                // #996 — OIDC-only is the intended setup; a missing htpasswd is
                // not a misconfiguration, so log at info rather than a warning
                // that trains operators to ignore auth warnings. Basic still
                // takes API tokens as the password (#1094).
                info!(
                    oidc_providers = config.auth.oidc.providers.len(),
                    "No htpasswd (OIDC-only): Basic auth accepts API tokens only"
                );
                None
            }
            None => {
                warn!(file = %config.auth.htpasswd_file, "Auth enabled but htpasswd file not found or empty");
                None
            }
        }
    } else {
        warn!("Authentication is DISABLED — all endpoints are publicly accessible. Set [auth] enabled=true for production.");
        None
    };

    // #590: a loopback bind without NORA_PUBLIC_URL makes the registry service index
    // advertise unreachable URLs to clients behind a reverse proxy. Warn (not fatal —
    // local-only use is the default and valid). A public_url that itself points at
    // loopback is caught separately by config validation.
    if config.server.public_url.is_none() && Config::is_loopback_host(&config.server.host) {
        warn!(
            "server.host is loopback ('{}') and NORA_PUBLIC_URL is not set — behind a reverse \
             proxy the service index (/nuget/v3/index.json and others) will advertise \
             unreachable http://{}:{} URLs to remote clients. Set \
             NORA_PUBLIC_URL=https://registry.example.com if proxied; ignore this if NORA is \
             only used locally.",
            config.server.host, config.server.host, config.server.port
        );
    }

    // Initialize token store if auth is enabled
    let tokens = if config.auth.enabled {
        let token_path = Path::new(&config.auth.token_storage);
        // Fail fast: with auth enabled a token store that cannot create/write its
        // directory is unusable. Surface it at boot with the resolved path instead
        // of swallowing the mkdir error and failing later with a bare ENOENT on the
        // first POST /api/tokens (#816). Under a systemd sandbox a relative
        // token_storage resolves outside ReadWritePaths and is not writable.
        if let Err(e) = std::fs::create_dir_all(token_path) {
            error!(
                path = %config.auth.token_storage,
                error = %e,
                "Cannot create token storage directory — auth is enabled but tokens cannot be \
                 persisted. Set NORA_AUTH_TOKEN_STORAGE to a writable absolute path (e.g. \
                 /var/lib/nora/tokens, inside the service's ReadWritePaths)."
            );
            return Err(Exit(1));
        }
        info!(path = %config.auth.token_storage, "Token storage initialized");
        Some(TokenStore::with_cache_ttl(
            token_path,
            std::time::Duration::from_secs(config.auth.token_cache_ttl),
        ))
    } else {
        None
    };

    // The Docker token service under anonymous pull (#1226): its key lives beside the API
    // tokens, so replicas sharing token_storage share it. Fail fast like the token store: a
    // key that cannot be read or created leaves authenticated push without a token.
    let docker_tokens = if config.auth.enabled && config.auth.docker_anon_pull {
        match auth::docker_token::DockerTokens::load_or_create(Path::new(
            &config.auth.token_storage,
        )) {
            Ok(tokens) => Some(Arc::new(tokens)),
            Err(e) => {
                error!(
                    path = %config.auth.token_storage,
                    error = %e,
                    "Cannot read or create the Docker token key in token storage — \
                     auth.docker_anon_pull needs it for authenticated push"
                );
                return Err(Exit(1));
            }
        }
    } else {
        None
    };

    let storage_path = config.storage.path.clone();
    let rate_limit_enabled = config.rate_limit.enabled;

    // Warn about plaintext credentials in config.toml
    config.warn_plaintext_credentials();

    log_outbound_proxy();
    match config.server.upstream_connect_timeout {
        0 => info!("Upstream connect timeout: none, an attempt ends at the request timeout"),
        secs => info!(seconds = secs, "Upstream connect timeout"),
    }
    // Built before NuGet discovery writes into the configuration: what discovery finds is not
    // the operator's.
    let clients = match upstream_client::upstream_clients(
        &config,
        upstream_client::ProxySource::Env,
        &[],
        |redirect| serve_upstream_builder(&config, redirect),
    ) {
        Ok(clients) => clients,
        Err(e) => {
            error!(error = %e, "Cannot start with this configuration");
            eprintln!("nora: {e}");
            return Err(Exit(config::EXIT_CONFIG));
        }
    };
    let http_client = clients.follow;
    let http_client_no_redirect = clients.no_redirect;
    let http_client_same_origin = clients.same_origin;

    // Initialize Docker auth with shared HTTP client (includes custom CA certs)
    let docker_auth = registry::DockerAuth::new(http_client.clone(), config.docker.proxy_timeout);

    // Discover NuGet search endpoints from upstream service index
    if config.nuget.enabled {
        registry::nuget::discover_search_endpoints(&http_client, &mut config.nuget).await;
    }

    // Build curation engine (shared helper, also used by SIGHUP reload).
    // Fail-closed: in enforce mode an unparsable filter aborts boot rather
    // than starting in a silent allow-all state (#586) — with EXIT_CONFIG, a
    // clean stop the units do not restart into, as for any other configuration
    // NORA cannot start with (#1025).
    let curation_engine = match build_curation_engine(&config) {
        Ok(engine) => engine,
        Err(e) => {
            error!(error = %e, "Cannot start in enforce mode");
            eprintln!("nora: cannot start in enforce mode: {e}");
            return Err(Exit(config::EXIT_CONFIG));
        }
    };
    if curation_engine.is_active() {
        info!(
            mode = %config.curation.mode,
            "Curation layer active"
        );
    }

    // Determine enabled registries from config
    let enabled_registries = config.enabled_registries();

    // Back-propagate the resolved set into the per-registry `enabled` flags so
    // hosted handlers (rpm/deb/raw) that re-check `config.<reg>.enabled` agree
    // with route mounting. Without this, an enable-set from
    // NORA_REGISTRIES_ENABLE / [registries].enable mounts the routes but leaves
    // the flags at their defaults, so rpm/deb 404. (#856)
    config.apply_enabled_registries(&enabled_registries);

    // An open proxy is announced on every start (#1135): written down, it is the operator's
    // decision; left at the default, 1.5.0 refuses to start with it, and the gauge lets an alert
    // see that before the upgrade does.
    let curation_mode_implicit = match config.curation_mode_notice() {
        Some(config::CurationModeNotice::Implicit(proxies)) => {
            let names: Vec<&str> = proxies.iter().map(|rt| rt.as_str()).collect();
            warn!(
                registries = %names.join(", "),
                "curation.mode is not set and proxy registries are enabled: upstream packages are served unchecked. From 1.5.0 NORA will not start without curation.mode; set it (NORA_CURATION_MODE or [curation] mode) to \"off\" to keep this behaviour, or to \"audit\" or \"enforce\""
            );
            true
        }
        Some(config::CurationModeNotice::ExplicitOff(proxies)) => {
            let names: Vec<&str> = proxies.iter().map(|rt| rt.as_str()).collect();
            warn!(
                registries = %names.join(", "),
                "curation.mode=off is set: upstream packages are served unchecked"
            );
            false
        }
        None => false,
    };
    metrics::CONFIG_DEPRECATED
        .with_label_values(&["curation_mode_implicit"])
        .set(i64::from(curation_mode_implicit));

    // Make the enabled set available to the UI sidebar so its nav lists exactly
    // the enabled registries (matching the dashboard body). Set once, immutable.
    ui::components::set_enabled_registries(enabled_registries.clone());

    // NuGet push stays on only over a store whose conditional create holds (#1210).
    registry::nuget::settle_push(&mut config, &storage).await;
    let nuget_push_slots = config.nuget.push_limits.slots;

    // Registry routes — only merge enabled registries
    let registry_routes = registry_routes(&enabled_registries, config.nuget.push);

    // Routes WITHOUT rate limiting (health, metrics, UI)
    let public_routes = Router::new()
        .merge(health::routes())
        .merge(metrics::routes())
        .merge(ui::routes())
        .merge(openapi::routes());
    #[cfg(feature = "fault-injection")]
    let public_routes = {
        warn!("fault-injection build: /__fi/ routes make the server panic, not for production");
        public_routes.merge(fault_injection::routes())
    };

    let app_routes = if rate_limit_enabled {
        let quotas = rate_limit::limiter_quotas(&config.rate_limit);
        if quotas.read_borrows_upload() {
            warn!(
                general_rps = config.rate_limit.general_rps,
                general_burst = config.rate_limit.general_burst,
                upload_rps = config.rate_limit.upload_rps,
                upload_burst = config.rate_limit.upload_burst,
                "Registry reads are limited by general_*, which is below upload_*: until 1.5 \
                 reads use the larger of the two; from 1.5 general_* alone, so set \
                 NORA_RATE_LIMIT_GENERAL_RPS/BURST to what reads need"
            );
        }
        let (routes, enforced) = rate_limited_routes(
            auth::token_routes(),
            registry_routes,
            &quotas,
            config.auth.trusted_proxies.clone(),
        );
        // What the built limiters enforce, read back from them: any narrowing between the
        // configuration and the limiters shows here, next to "Rate limiting configured".
        info!(
            auth_rps = enforced.auth.per_second(),
            auth_burst = enforced.auth.burst,
            write_rps = enforced.write.per_second(),
            write_burst = enforced.write.burst,
            read_rps = enforced.read.per_second(),
            read_burst = enforced.read.burst,
            "Rate limits enforced"
        );
        routes
    } else {
        info!("Rate limiting DISABLED");
        Router::new()
            .merge(auth::token_routes())
            .merge(registry_routes)
    };

    let startup_duration_ms = start_time.elapsed().as_millis() as u64;

    let cb_config = config.circuit_breaker.clone();
    let audit_mode = config.audit.mode.clone();

    // Initialize digest quarantine store. Load the durable on-disk store whenever
    // ANY quarantine is effectively active — global OR a per-registry override
    // (e.g. docker-only [curation.docker] quarantine). Gating on the global field
    // alone built an empty() store for per-registry-only configs, so after a
    // restart a still-young cached digest read as `New` and was served early —
    // a fail-open the check-only cache-serve gate cannot catch (#765). The
    // predicate is the same one config validation uses, so they cannot diverge.
    let digest_store = if config.any_quarantine_active() {
        Arc::new(digest_quarantine::DigestStore::load(&storage_path))
    } else {
        Arc::new(digest_quarantine::DigestStore::empty(&storage_path))
    };

    let oidc_validator = if config.auth.oidc.enabled {
        Some(auth::OidcValidator::new(
            config.auth.oidc.clone(),
            http_client.clone(),
        ))
    } else {
        None
    };

    let bypass_token = config.curation.bypass_token.clone();
    let reloadable = Arc::new(ArcSwap::from_pointee(ReloadableConfig {
        curation_engine,
        bypass_token,
        loaded_at: crate::datetime::now_unix(),
    }));

    let leak_finders = metrics::LeakFinders::new(config.upstream_hostnames());

    let enabled_registries = Arc::new(enabled_registries);
    // Cancellation token for graceful shutdown of background tasks (#306). Created
    // before AppState so on-demand handlers (admin reindex warm-up) can observe it.
    let cancel_token = tokio_util::sync::CancellationToken::new();
    let signer = build_signer(&config, &enabled_registries)?;

    let (tasks, maintenance) = supervision(&config.server);
    let state = AppState {
        storage,
        config: Arc::new(config),
        enabled_registries,
        start_time,
        startup_duration_ms,
        auth: auth.map(Arc::new),
        tokens,
        metrics: Arc::new(DashboardMetrics::new()),
        activity: Arc::new(ActivityLog::new(50)),
        audit: Arc::new(AuditLog::new(&storage_path, audit_mode, exit_hook)),
        docker_auth: Arc::new(docker_auth),
        docker_tokens,
        repo_index: Arc::new(RepoIndex::new()),
        http_client,
        http_client_no_redirect,
        http_client_same_origin,
        hf_canonical_ids: Arc::default(),
        upload_sessions: Arc::new(RwLock::new(HashMap::new())),
        publish_locks: match &coordination_locks {
            Some(locks) => PublishLocks::on_volume(Arc::clone(locks)),
            None => PublishLocks::process_local(),
        },
        reloadable,
        auth_failures: Arc::new(auth::AuthFailureTracker::new(5, 900)),
        oidc: oidc_validator.map(Arc::new),
        circuit_breaker: Arc::new(circuit_breaker::CircuitBreakerRegistry::new(cb_config)),
        proxy_coalesce: proxy_coalesce::InflightMap::new(),
        blob_flights: proxy_coalesce::InflightMap::new(),
        package_fills: proxy_coalesce::InflightMap::new(),
        raw_fills: proxy_coalesce::InflightMap::new(),
        manifest_flights: proxy_coalesce::InflightMap::new(),
        manifest_misses: Arc::new(registry::docker::MissCache::default()),
        digest_store,
        signer,
        leak_finders,
        cancel_token: cancel_token.clone(),
        pull_stats: Arc::new(registry::docker::PullStatsAccumulator::default()),
        tasks,
        maintenance,
        cache_writes: cache_writes::CacheWrites::default(),
        nuget_push_slots: Arc::new(tokio::sync::Semaphore::new(nuget_push_slots)),
    };

    // Initialize circuit breaker gauge to 0 (Closed) for every breaker key (#441)
    let breaker_keys = circuit_breaker::initial_gauge_keys(&state.config);
    let breaker_keys: Vec<&str> = breaker_keys.iter().map(String::as_str).collect();
    state.circuit_breaker.init_gauges(&breaker_keys);

    // Shared lock: nothing that calls storage.delete may run concurrently.
    // The periodic cleanup cycle takes it once per cycle and runs every due
    // pass under it; it also serializes future manual/admin cleanup entry
    // points against that cycle.
    let cleanup_lock = Arc::new(tokio::sync::Mutex::new(()));

    let mut scheduler_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    // #1114: fold accumulated docker pull counts into their .stats.json sidecars
    // every PULL_STATS_FLUSH_INTERVAL and once more on shutdown. Pushed to the
    // scheduler handles so the final flush completes within the shutdown drain,
    // keeping the stats loss to at most one interval only on a hard crash.
    let flush_state = state.clone();
    scheduler_handles.push(state.tasks.spawn("pull_stats", move || {
        registry::docker::pull_stats_flush_loop(
            flush_state.clone(),
            registry::docker::PULL_STATS_FLUSH_INTERVAL,
        )
    }));

    // Retention is pushed first: it deletes expired versions, creating the
    // orphans the GC pass then sweeps in the same cycle.
    let mut cleanup_passes: Vec<cleanup::CleanupPass> = Vec::new();

    if state.config.retention.enabled && !state.config.retention.rules.is_empty() {
        let storage = state.storage.clone();
        let publish_locks = state.publish_locks.clone();
        let signer = state.signer.clone();
        let rules = state.config.retention.rules.clone();
        let raw_proxies = state.config.raw.proxies.clone();
        let dry_run = state.config.retention.dry_run;
        let audit = state.audit.clone();
        let repo_index = state.repo_index.clone();
        cleanup_passes.push(cleanup::CleanupPass {
            name: "retention",
            interval: std::time::Duration::from_secs(state.config.retention.interval),
            run: Box::new(move || {
                let storage = storage.clone();
                let publish_locks = publish_locks.clone();
                let signer = signer.clone();
                let rules = rules.clone();
                let raw_proxies = raw_proxies.clone();
                let audit = audit.clone();
                let repo_index = repo_index.clone();
                async move {
                    info!(
                        dry_run = dry_run,
                        "Retention scheduler: starting periodic run"
                    );
                    let result = retention_pass(
                        &storage,
                        &publish_locks,
                        &repo_index,
                        signer.as_deref(),
                        retention::RetentionRun {
                            rules: &rules,
                            dry_run,
                            raw_proxies: &raw_proxies,
                        },
                        &audit,
                    )
                    .await;
                    let (complete, line) = retention_done_line(&result);
                    if complete {
                        info!("{line}");
                    } else {
                        warn!("{line}");
                    }
                }
                .boxed()
            }),
        });
        info!(
            interval_secs = state.config.retention.interval,
            rules = state.config.retention.rules.len(),
            dry_run = state.config.retention.dry_run,
            "Retention scheduler started"
        );
    }

    if state.config.gc.enabled {
        let storage = state.storage.clone();
        let publish_locks = state.publish_locks.clone();
        let dry_run = state.config.gc.dry_run;
        let grace_secs = state.config.gc.grace_secs;
        let npm_is_proxy = !state.config.npm.upstream_urls().is_empty();
        let proxy_cache_max_bytes = state.config.gc.proxy_cache_max_bytes;
        let repo_index = state.repo_index.clone();
        cleanup_passes.push(cleanup::CleanupPass {
            name: "gc",
            interval: std::time::Duration::from_secs(state.config.gc.interval),
            run: Box::new(move || {
                let storage = storage.clone();
                let publish_locks = publish_locks.clone();
                let repo_index = repo_index.clone();
                async move {
                    info!("GC scheduler: starting periodic run");
                    let result = gc_pass(
                        &storage,
                        &publish_locks,
                        &repo_index,
                        dry_run,
                        grace_secs,
                        npm_is_proxy,
                        proxy_cache_max_bytes,
                    )
                    .await;
                    let line = gc_done_line(&result, dry_run);
                    if result.incomplete() || !result.uncounted.is_empty() {
                        warn!("{line}");
                    } else {
                        info!("{line}");
                    }
                }
                .boxed()
            }),
        });
        info!(
            interval_secs = state.config.gc.interval,
            dry_run = state.config.gc.dry_run,
            "GC scheduler started"
        );
    }

    if !cleanup_passes.is_empty() {
        let passes = Arc::new(cleanup_passes);
        let cancel = cancel_token.clone();
        scheduler_handles.push(state.tasks.spawn("cleanup", move || {
            cleanup::run_cleanup_scheduler(
                Arc::clone(&passes),
                Arc::clone(&cleanup_lock),
                coordination_locks.clone(),
                cancel.clone(),
            )
        }));
    }

    let app = Router::new()
        .merge(public_routes)
        .merge(app_routes)
        // Admin control-plane routes — gated admin-only by auth_middleware
        // (auth::is_admin_path); abuse is bounded by the in-handler reindex
        // debounce rather than the optional HTTP rate limiter.
        .merge(admin::routes())
        .layer(DefaultBodyLimit::max(
            state.config.server.body_limit_mb * 1024 * 1024,
        ));
    let app = apply_security_headers(app);
    // Middleware layer order — LOAD-BEARING, do not reorder (#542).
    //
    // In axum, last .layer() = outermost (runs first). Execution order:
    //   reject_null_bytes → metrics → [request_layers: auth → rewrite_ui_base_path
    //   → leak_detection → request_id → curation_refusal (audit)] → handler
    //
    // reject_null_bytes MUST be outermost to block null-byte path attacks
    // before any processing occurs.
    // metrics MUST be next-outermost so it counts ALL responses including
    // auth rejections (401/403/429) in nora_http_requests_total.
    // The layers inside metrics are built by `request_layers`, which the test
    // router uses too, so the tests run the order the server runs. The order of
    // the two outer ones is held by the shipped server with auth on
    // (tests/edge_double_encoding.rs): a refused path is 400, not 401, and is not
    // counted; a 401 is.
    let app = request_layers(app, &state)
        .layer(middleware::from_fn(metrics::metrics_middleware))
        .layer(middleware::from_fn(
            validation::reject_null_bytes_middleware,
        ))
        .with_state(state.clone());

    // Open this instance's staging directory, removing what dead instances (SIGKILL,
    // OOM, power cut) left in theirs.
    state.storage.prepare().await;

    // Clean up stale Docker temp files from previous runs (#530, #580).
    if state.config.docker.enabled {
        registry::docker::cleanup_upload_temp_dir(&state.config.storage.path);
        registry::docker::cleanup_proxy_temp_dir(&state.config.storage.path);
    }
    // ...and streamed raw uploads and rpm and deb upstream downloads a crash cut off.
    if state.config.raw.enabled || state.config.rpm.enabled || state.config.deb.enabled {
        registry::cleanup_stream_temp_dir(&state.config.storage.path);
    }
    // ...and NuGet pushes spooled when a crash or a lost commit ended them.
    registry::nuget::cleanup_push_temp_dir(&state.config.storage.path);
    // ...and Hugging Face cache fills a crash cut off mid-file.
    if state.config.hf.enabled {
        registry::hf::cleanup_fill_temp_dir(&state.config.storage.path);
    }

    // Cargo: the name record of every crate published before records existed (`-` and `_` name one
    // crate), before the first request: until then another spelling of such a crate would reach the
    // upstream, and a publish of it would pass. A panic there must not take the server down.
    if state.enabled_registries.contains(&RegistryType::Cargo) {
        let started = std::time::Instant::now();
        let rebuilt =
            std::panic::AssertUnwindSafe(registry::rebuild_cargo_name_records(&state.storage))
                .catch_unwind()
                .await;
        match rebuilt {
            Ok(()) => tracing::info!(
                elapsed_ms = started.elapsed().as_millis() as u64,
                "cargo name records checked"
            ),
            Err(e) => tracing::error!(panic = ?e, "cargo name-record rebuild panicked"),
        }
    }

    let listener = bind_listener(&state.config.server.host, state.config.server.port)
        .await
        .expect("Failed to bind");
    // Report the address actually bound (reflects any IPv6 -> IPv4 fallback).
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| state.config.server.bind_addr());

    info!(
        address = %addr,
        version = env!("CARGO_PKG_VERSION"),
        storage = state.storage.backend_name(),
        auth_enabled = state.auth.is_some(),
        body_limit_mb = state.config.server.body_limit_mb,
        "Nora started"
    );

    // Log enabled registries and their mount points
    let enabled_names: Vec<String> = state
        .enabled_registries
        .iter()
        .map(|r| format!("{} ({})", r.display_name(), r.mount_point()))
        .collect();
    info!(
        registries = ?enabled_names,
        count = state.enabled_registries.len(),
        "Enabled registries"
    );

    info!(
        health = "/health",
        ready = "/ready",
        metrics = "/metrics",
        ui = "/ui/",
        api_docs = "/api-docs",
        "System endpoints"
    );

    spawn_maintenance(&state, MAINTENANCE_PERIOD);

    // SIGHUP handler: hot-reload curation policy
    #[cfg(unix)]
    {
        let slot = state.reloadable.clone();
        let held = Arc::new(HeldQuarantine::of(&state.config.curation));
        let hosted_ids = Arc::new(state.config.nuget.hosted_ids.clone());
        state.tasks.spawn("sighup", move || {
            let (slot, held, hosted_ids) = (slot.clone(), held.clone(), hosted_ids.clone());
            async move {
                let mut sighup = signal::unix::signal(signal::unix::SignalKind::hangup())
                    .expect("Failed to install SIGHUP handler");
                loop {
                    sighup.recv().await;
                    info!("SIGHUP received — reloading curation policy");
                    match reload_curation(&slot, &held, &hosted_ids, Config::path_from_env()) {
                        Ok(()) => info!("Curation policy reloaded successfully"),
                        Err(e) => {
                            error!(error = %e, "Curation policy reload failed, keeping previous config")
                        }
                    }
                }
            }
        });
    }

    // Graceful shutdown on SIGTERM/SIGINT, draining for at most `shutdown_timeout` (#1016)
    let drain = std::time::Duration::from_secs(state.config.server.shutdown_timeout);
    let limits = ConnLimits::from_config(&state.config.server);
    info!(
        header_read_timeout_secs = state.config.server.header_read_timeout,
        keep_alive_timeout_secs = state.config.server.keep_alive_timeout,
        max_connections = state.config.server.max_connections,
        "Connection limits"
    );
    process_limits::log_outcome(&open_files, state.config.server.max_connections);
    match serve_with_drain(listener, app, shutdown_signal(), drain, limits)
        .await
        .expect("Server error")
    {
        ServeEnd::Drained => {}
        ServeEnd::DeadlinePassed => warn!(
            shutdown_timeout_secs = state.config.server.shutdown_timeout,
            "Connections still open after the shutdown timeout are closed; finishing shutdown"
        ),
    }

    // Signal background schedulers to stop, and wait for them and for the cache writes still
    // running after their response, together and within the same 10 s the schedulers always
    // had (#306): the documented stop budget (drain + 10 s) does not grow.
    cancel_token.cancel();
    finish_background_work(
        scheduler_handles,
        &state.cache_writes,
        std::time::Duration::from_secs(10),
    )
    .await;

    // Drain audit log — AFTER schedulers and cache writes finish so their final entries are
    // captured (#543)
    state.audit.shutdown().await;

    // Flush token last_used timestamps to disk
    if let Some(ref token_store) = state.tokens {
        token_store.flush_last_used().await;
    }

    info!(
        uptime_seconds = state.start_time.elapsed().as_secs(),
        "Nora shutdown complete"
    );
    Ok(())
}

/// Cadence of the maintenance loop.
const MAINTENANCE_PERIOD: std::time::Duration = std::time::Duration::from_secs(30);

/// The supervisor of the server's long-lived tasks, and the maintenance loop's heartbeat it
/// reads: stalled after `server.maintenance_stall_secs` without a completed tick.
/// The server and the test router both get them here: the process's one
/// ([`supervise::of_process`]).
pub(crate) fn supervision(
    server: &config::ServerConfig,
) -> (Arc<supervise::Supervisor>, Arc<supervise::Heartbeat>) {
    let stall = std::time::Duration::from_secs(server.maintenance_stall_secs);
    #[cfg(feature = "fault-injection")]
    let stall = fault_injection::maintenance_max_silence().unwrap_or(stall);
    supervise::of_process(stall)
}

/// Background task: flush token last_used + periodic maintenance every `period`.
/// Under the supervisor: a panicking tick restarts the loop, and the heartbeat fails
/// /health when the loop stops starting ticks or every tick panics.
fn spawn_maintenance(state: &AppState, period: std::time::Duration) {
    let maintenance_state = state.clone();
    // The supervisor's detached work: a run still going after a restart of the loop is not
    // joined by a second.
    let work = Arc::new(MaintenanceWork::new(&state.tasks));
    state.tasks.spawn("maintenance", move || {
        let state = maintenance_state.clone();
        let work = Arc::clone(&work);
        run_maintenance(period, Arc::clone(&state.maintenance), move |tick_count| {
            let state = state.clone();
            let work = Arc::clone(&work);
            async move { maintenance_tick(&state, tick_count, &work).await }
        })
    });
}

/// The work a maintenance tick starts and does not wait for: each runs apart from the tick,
/// one run at a time, and reports its own panics (`nora_task_panics_total{task}`).
struct MaintenanceWork {
    /// Token `last_used` to disk; its file rewrites must not be cut halfway.
    token_flush: supervise::Detached,
    /// The store's size and the per-registry gauges: a whole listing, as long as it takes.
    storage_size: supervise::Detached,
}

impl MaintenanceWork {
    fn new(tasks: &supervise::Supervisor) -> Self {
        Self {
            token_flush: tasks.detached("token_flush"),
            storage_size: tasks.detached("storage_size"),
        }
    }
}

/// How long a maintenance tick may run before it is cut, for a loop ticking every `period`
/// whose heartbeat may be silent for `max_silence`: a third of what the window leaves after
/// one period. Between two beats then fit the wait for the next tick, a tick that panics
/// just inside its deadline and the restarted loop's first tick cut at it, with one more
/// deadline to spare for the restart backoff (1 s after a single panic) and scheduling. So a
/// store that never answers, or one panic, keeps `/health` 200. With the default 300 s window
/// that is 90 s; with the smallest, 90 s, it is 20 s. The tick waits on one cheap storage
/// request only, so its deadline does not depend on how much the store holds.
fn tick_deadline(
    period: std::time::Duration,
    max_silence: std::time::Duration,
) -> std::time::Duration {
    max_silence.saturating_sub(period) / 3
}

/// Run `tick` every `period`, numbering the ticks from 1, and record on `heartbeat` each one
/// that completes or is cut at its deadline ([`tick_deadline`]). The first tick fires at once;
/// a tick that runs past its slot delays the next to the following one. A cut tick is logged
/// and counted, and the next starts on schedule: waiting on a store is not a dead loop, and
/// `/ready` reports the store. A panicking tick ends the loop, which its supervisor restarts.
/// The beats stop when ticks keep panicking or one holds its thread so that it cannot be cut,
/// since the work they stand for (readiness refresh, starting the token flush and the size
/// count) is no longer done.
async fn run_maintenance<F, Fut>(
    period: std::time::Duration,
    heartbeat: Arc<supervise::Heartbeat>,
    mut tick: F,
) where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let deadline = tick_deadline(period, heartbeat.max_silence());
    // Exported from the start, at 0, so that `increase` over it sees the first cut tick.
    std::sync::LazyLock::force(&metrics::MAINTENANCE_TIMEOUTS_TOTAL);
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tick_count: u64 = 0;
    loop {
        interval.tick().await;
        tick_count += 1;
        // CANCEL-SAFETY: a tick cut here is dropped at whatever await it was in, which is
        // the reachability request: dropped unanswered, it publishes the store unreachable
        // (object store), or the next tick does, finding the probe still running (local disk). The token
        // flush and the size count run in tasks of their own (`MaintenanceWork`) that the
        // cut does not stop, session and lock expiry do not await, and the temp-file sweep is
        // a detached blocking task.
        if tokio::time::timeout(deadline, tick(tick_count))
            .await
            .is_err()
        {
            metrics::MAINTENANCE_TIMEOUTS_TOTAL.inc();
            warn!(
                tick = tick_count,
                deadline_ms = deadline.as_millis() as u64,
                "maintenance tick cut at its deadline: storage too slow or not answering"
            );
        }
        heartbeat.beat();
    }
}

/// One tick of the maintenance loop: start the token `last_used` flush, expire upload
/// sessions and failure-tracker entries, and ask the store whether it answers; every second
/// tick start the count of the store's size and gauges, every tenth evict unused publish
/// locks and stale temp files.
async fn maintenance_tick(state: &AppState, tick_count: u64, work: &MaintenanceWork) {
    #[cfg(feature = "fault-injection")]
    fault_injection::maintenance_fault().await;
    if let Some(ref token_store) = state.tokens {
        let token_store = token_store.clone();
        work.token_flush
            .start(async move { token_store.flush_last_used().await });
    }
    registry::docker::cleanup_expired_sessions(&state.upload_sessions);
    state.auth_failures.cleanup();

    // Every 60s (odd ticks — the interval's first tick fires immediately, so the storage
    // gauge is counted right after boot): the store's whole size and the per-registry
    // artifact counts and logical bytes from the index (#446). The "total" storage_bytes
    // label is the full physical footprint; per-registry is summed artifact size. Started,
    // not awaited: on a large bucket or directory tree the count takes longer than a tick
    // may run, and readiness does not depend on it. Skipped while the previous count still runs.
    if !tick_count.is_multiple_of(2) {
        let storage = state.storage.clone();
        let repo_index = Arc::clone(&state.repo_index);
        let enabled = Arc::clone(&state.enabled_registries);
        work.storage_size.start(async move {
            storage.refresh_total_size_cache().await;
            metrics::STORAGE_BYTES
                .with_label_values(&["total"])
                .set(storage.total_size().await as i64);
            refresh_artifact_gauges(&repo_index, &storage, &enabled).await;
        });
        metrics::UPTIME_SECONDS.set(state.start_time.elapsed().as_secs() as i64);
    }

    // Every tick, the boot tick included so readiness is known before the first probe:
    // one cheap request to the store (#869) — the first page of a listing, or a write probe
    // on the local disk. The tick waits on nothing else.
    state.storage.refresh_reachability().await;

    // Every 5 minutes (tick_count % 10 == 0): evict unused publish locks
    // + clean up stale proxy and upload temp files (#580)
    if tick_count.is_multiple_of(10) {
        state.publish_locks.prune_unused();
        let storage_path = state.config.storage.path.clone();
        tokio::task::spawn_blocking(move || {
            registry::docker::cleanup_proxy_temp_dir(&storage_path);
            registry::hf::cleanup_fill_temp_dir(&storage_path);
            // Reclaim upload temp files orphaned by a storage-write failure
            // without waiting for a restart. cleanup_expired_sessions only
            // frees temps still tracked by a live (expired) session, so an
            // orphan whose session entry is already gone would otherwise
            // survive on disk until the next boot. Age-guarded by SESSION_TTL,
            // so in-progress uploads are never reaped.
            registry::docker::cleanup_upload_temp_dir(&storage_path);
            registry::cleanup_stream_temp_dir(&storage_path);
            registry::nuget::cleanup_push_temp_dir(&storage_path);
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod cache_write_stop_tests {
    use crate::test_helpers::{
        body_bytes, create_test_context_with_storage_and_config, send, slow_write_storage,
    };
    use axum::http::{Method, StatusCode};
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The first write takes this long, each later one this much longer: far longer than
    /// answering, all of them together far shorter than the stop's ceiling.
    const WRITE: Duration = Duration::from_millis(300);

    /// The stop as `main` runs it after the connections drained: no schedulers here.
    async fn stop(state: &crate::AppState) {
        super::finish_background_work(Vec::new(), &state.cache_writes, Duration::from_secs(10))
            .await;
    }

    /// An npm tarball answered right before a graceful stop is in storage after it: the stop
    /// waits for the write that runs after the response, so a restart without the upstream
    /// still serves it.
    #[tokio::test]
    async fn an_npm_tarball_answered_before_a_stop_is_kept() {
        let upstream = MockServer::start().await;
        let packument = serde_json::json!({
            "name": "testpkg",
            "versions": { "1.0.0": { "dist": {
                "tarball": format!("{}/testpkg/-/testpkg-1.0.0.tgz", upstream.uri())
            } } },
            "time": { "1.0.0": "2020-01-15T10:30:00.000Z" }
        });
        Mock::given(method("GET"))
            .and(path("/testpkg"))
            .respond_with(ResponseTemplate::new(200).set_body_string(packument.to_string()))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/testpkg/-/testpkg-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"TGZ-BYTES".to_vec()))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_storage_and_config(slow_write_storage(WRITE), |c| {
            c.npm.proxy = Some(uri)
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/npm/testpkg/-/testpkg-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"TGZ-BYTES");
        stop(&ctx.state).await;

        let kept = ctx
            .state
            .storage
            .get("npm/testpkg/tarballs/testpkg-1.0.0.tgz")
            .await;
        assert_eq!(kept.unwrap().as_ref(), b"TGZ-BYTES");
    }

    /// Both ways a handler caches through the state are waited for: `spawn_cache` and its
    /// immutable form, which most formats use for their artifacts.
    #[tokio::test]
    async fn both_cache_helpers_are_waited_for() {
        let ctx = create_test_context_with_storage_and_config(slow_write_storage(WRITE), |_| {});
        ctx.state
            .spawn_cache("raw", "raw/a".into(), super::Bytes::from_static(b"a"));
        ctx.state
            .spawn_cache_immutable("raw", "raw/b".into(), super::Bytes::from_static(b"b"));
        stop(&ctx.state).await;
        assert_eq!(ctx.state.storage.get("raw/a").await.unwrap().as_ref(), b"a");
        assert_eq!(ctx.state.storage.get("raw/b").await.unwrap().as_ref(), b"b");
    }

    /// The same for an artifact cached through `spawn_cache` (Maven).
    #[tokio::test]
    async fn a_maven_artifact_answered_before_a_stop_is_kept() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/com/example/lib/1.0/lib-1.0.jar"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"JAR-BYTES".to_vec()))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_storage_and_config(slow_write_storage(WRITE), |c| {
            c.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)]
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/lib/1.0/lib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"JAR-BYTES");
        stop(&ctx.state).await;

        let kept = ctx
            .state
            .storage
            .get("maven/com/example/lib/1.0/lib-1.0.jar")
            .await;
        assert_eq!(kept.unwrap().as_ref(), b"JAR-BYTES");
    }
}

#[cfg(test)]
mod background_task_tests {
    //! Every long-lived task the server starts runs under its supervisor. `run_server` cannot
    //! run in a test (it binds a port and waits for a signal), so this reads it, and every
    //! function of this file it calls, from the source.
    use std::collections::{BTreeMap, BTreeSet};

    const SOURCE: &str = include_str!("main.rs");

    /// The tasks the server runs, by the name they are supervised under.
    const SUPERVISED: [&str; 4] = ["cleanup", "maintenance", "pull_stats", "sighup"];

    /// Spawns in that code that are not long-lived, by the function they are in: the task of
    /// one connection, which ends with it, and the temp-file sweep of every tenth maintenance
    /// tick, which ends with its sweep.
    const SHORT_LIVED: [(&str, &str); 2] = [
        ("serve_with_drain", "connections.spawn("),
        ("maintenance_tick", "tokio::task::spawn_blocking("),
    ];

    /// The top-level functions of this file, by name: the lines from the one that declares
    /// it to the closing brace at the start of a line.
    fn functions() -> BTreeMap<String, String> {
        let mut found = BTreeMap::new();
        let mut current: Option<(String, Vec<&str>)> = None;
        for line in SOURCE.lines() {
            if let Some((name, mut body)) = current.take() {
                body.push(line);
                if line == "}" {
                    found.insert(name, body.join("\n"));
                } else {
                    current = Some((name, body));
                }
                continue;
            }
            let declared = ["pub(crate) ", "pub "]
                .iter()
                .fold(line, |l, p| l.strip_prefix(p).unwrap_or(l));
            let declared = declared.strip_prefix("async ").unwrap_or(declared);
            if let Some(rest) = declared.strip_prefix("fn ") {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                current = Some((name, vec![line]));
            }
        }
        found
    }

    /// `run_server` and every function of this file it reaches.
    fn server_code() -> BTreeMap<String, String> {
        let all = functions();
        let mut reached = BTreeMap::new();
        let mut next = vec!["run_server".to_owned()];
        while let Some(name) = next.pop() {
            let Some(body) = all.get(&name) else { continue };
            if reached.insert(name.clone(), body.clone()).is_some() {
                continue;
            }
            for callee in all.keys() {
                let called = body.match_indices(callee.as_str()).any(|(i, _)| {
                    let before = body[..i].chars().next_back();
                    let after = body[i + callee.len()..].trim_start();
                    !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                        && (after.starts_with('(') || after.starts_with("::<"))
                });
                if called {
                    next.push(callee.clone());
                }
            }
        }
        reached
    }

    /// Each call in `code` whose name starts with `spawn`, written out with the path or
    /// receiver before it (`tokio::spawn(`, `state.tasks.spawn(`), and each thread builder.
    fn spawns(code: &str) -> Vec<String> {
        let path = |c: char| c.is_alphanumeric() || matches!(c, '_' | ':' | '.');
        let mut found = Vec::new();
        for (i, _) in code.match_indices("spawn") {
            let name_end = i + code[i..]
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(code.len() - i);
            if !code[name_end..].trim_start().starts_with('(') {
                continue;
            }
            let start = code[..i].rfind(|c: char| !path(c)).map_or(0, |s| s + 1);
            found.push(format!("{}(", &code[start..name_end]));
        }
        for (i, _) in code.match_indices("thread::Builder") {
            let start = code[..i].rfind(|c: char| !path(c)).map_or(0, |s| s + 1);
            found.push(code[start..i + "thread::Builder".len()].to_owned());
        }
        found
    }

    /// The task name a supervised spawn starts, or `None` for any other call.
    fn supervised_name<'a>(call: &str, after: &'a str) -> Option<&'a str> {
        if call != "tasks.spawn(" && !call.ends_with(".tasks.spawn(") {
            return None;
        }
        let name = after.trim_start().strip_prefix('"')?;
        Some(&name[..name.find('"')?])
    }

    #[test]
    fn the_server_starts_every_long_lived_task_under_its_supervisor() {
        let code = server_code();
        for name in ["run_server", "spawn_maintenance", "maintenance_tick"] {
            assert!(code.contains_key(name), "{name} is read");
        }
        let mut supervised = BTreeSet::new();
        for (function, body) in &code {
            let mut rest = body.as_str();
            for call in spawns(body) {
                let at = rest.find(&call).unwrap() + call.len();
                let after = &rest[at..];
                rest = after;
                if code.contains_key(call.trim_end_matches('(')) {
                    // A function of this file: read on its own.
                    continue;
                }
                match supervised_name(&call, after) {
                    Some(name) => {
                        supervised.insert(name.to_owned());
                    }
                    None => assert!(
                        SHORT_LIVED.contains(&(function.as_str(), call.as_str())),
                        "{function}: {call} starts a task past the supervisor"
                    ),
                }
            }
        }
        assert_eq!(supervised, BTreeSet::from(SUPERVISED.map(str::to_owned)));
    }

    /// The reading finds a task started past the supervisor in each spelling, and tells a
    /// supervised one by its name.
    #[test]
    fn a_spawn_past_the_supervisor_is_found() {
        for (bad, call) in [
            ("let t = tokio::spawn(work());", "tokio::spawn("),
            ("tokio::task::spawn (work());", "tokio::task::spawn("),
            ("handle.spawn(work());", "handle.spawn("),
            (
                "std::thread::Builder::new().spawn(work);",
                "std::thread::Builder",
            ),
            ("set.spawn_local(work());", "set.spawn_local("),
            ("let t = spawn(work());", "spawn("),
        ] {
            let found = spawns(bad);
            assert!(found.contains(&call.to_owned()), "{bad}: {found:?}");
            assert!(
                found
                    .iter()
                    .all(|c| supervised_name(c, "(\"sighup\"").is_none()),
                "{bad}"
            );
        }
        let good = "state.tasks.spawn(\"sighup\", run);";
        assert_eq!(spawns(good), ["state.tasks.spawn("]);
        assert_eq!(
            supervised_name("state.tasks.spawn(", "\"sighup\", run);"),
            Some("sighup")
        );
        assert!(functions().len() > 20);
    }
}

#[cfg(test)]
mod maintenance_loop_tests {
    //! The maintenance loop under its supervisor: a panicking tick restarts the
    //! loop, ticks that never complete and a hung tick fail `/health`. Real time at a 20 ms
    //! cadence: the margins are whole ticks.
    use super::{run_maintenance, tick_deadline};
    use crate::supervise::{Heartbeat, Supervisor, Timing};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const PERIOD: Duration = Duration::from_millis(20);

    fn supervised(silence: Duration) -> (Arc<Supervisor>, Arc<Heartbeat>) {
        let heartbeat = Arc::new(Heartbeat::new(silence));
        let timing = Timing {
            backoff_min: Duration::from_millis(5),
            backoff_max: Duration::from_millis(20),
            stable_run: Duration::from_secs(60),
            crash_loop: 5,
        };
        let tasks = Supervisor::with(vec![("maintenance", Arc::clone(&heartbeat))], timing);
        (Arc::new(tasks), heartbeat)
    }

    #[tokio::test]
    async fn a_panicking_tick_restarts_the_loop() {
        let (tasks, heartbeat) = supervised(Duration::from_secs(300));
        let runs = Arc::new(AtomicU64::new(0));
        let completed = Arc::new(AtomicU64::new(0));
        let (r, c, hb) = (
            Arc::clone(&runs),
            Arc::clone(&completed),
            Arc::clone(&heartbeat),
        );
        let task = tasks.spawn("maintenance", move || {
            let run = r.fetch_add(1, Ordering::SeqCst);
            let c = Arc::clone(&c);
            run_maintenance(PERIOD, Arc::clone(&hb), move |n| {
                let c = Arc::clone(&c);
                async move {
                    assert!(
                        !(run == 0 && n == 2),
                        "a bug in the second tick of the first run"
                    );
                    c.fetch_add(1, Ordering::SeqCst);
                }
            })
        });
        tokio::time::sleep(PERIOD * 20).await;
        assert!(
            !task.is_finished(),
            "the loop ended with the panicking tick"
        );
        assert_eq!(runs.load(Ordering::SeqCst), 2, "restarted once");
        assert!(
            completed.load(Ordering::SeqCst) >= 4,
            "ticks after the panic complete"
        );
        assert!(heartbeat.silent_for() < PERIOD * 10, "the loop still beats");
        assert_eq!(tasks.failing(), None);
        task.abort();
    }

    /// A loop whose every tick panics never flushes tokens or refreshes readiness again,
    /// though the supervisor keeps restarting it: that fails liveness.
    #[tokio::test]
    async fn a_tick_that_panics_every_time_fails_liveness() {
        let (tasks, _heartbeat) = supervised(PERIOD * 10);
        let hb = Arc::clone(&_heartbeat);
        let task = tasks.spawn("maintenance", move || {
            run_maintenance(PERIOD, Arc::clone(&hb), |_| async {
                panic!("a bug in every tick");
            })
        });
        tokio::time::sleep(PERIOD * 30).await;
        assert!(!task.is_finished(), "the supervisor goes on restarting it");
        assert_eq!(tasks.failing(), Some("maintenance"));
        task.abort();
    }

    /// Ticks that each fail only after running a while — past the supervisor's stable run,
    /// so no crash loop shows — still never complete: the heartbeat fails liveness.
    #[tokio::test]
    async fn ticks_that_fail_late_every_time_fail_liveness() {
        // A window whose tick deadline (120 ms) is well past the panic.
        let heartbeat = Arc::new(Heartbeat::new(PERIOD * 19));
        let timing = Timing {
            backoff_min: Duration::from_millis(5),
            backoff_max: Duration::from_millis(5),
            stable_run: PERIOD,
            crash_loop: 5,
        };
        let tasks = Arc::new(Supervisor::with(
            vec![("maintenance", Arc::clone(&heartbeat))],
            timing,
        ));
        let hb = Arc::clone(&heartbeat);
        let task = tasks.spawn("maintenance", move || {
            run_maintenance(PERIOD, Arc::clone(&hb), |_| async {
                tokio::time::sleep(PERIOD * 2).await;
                panic!("a bug that shows after a while");
            })
        });
        tokio::time::sleep(PERIOD * 30).await;
        assert_eq!(tasks.failing(), Some("maintenance"));
        task.abort();
    }

    /// The tick deadline leaves room in every allowed stall window for the wait for the next
    /// tick, a tick that panics just inside the deadline, and the restarted loop's first tick
    /// cut at it, plus the restart backoff.
    #[test]
    fn the_tick_deadline_fits_a_panic_and_a_cut_tick_in_the_window() {
        let period = super::MAINTENANCE_PERIOD;
        let backoff = Timing::default().backoff_min;
        // 90: the smallest window the configuration accepts; 300: the default.
        for secs in [90, 300, 3600] {
            let window = Duration::from_secs(secs);
            let deadline = tick_deadline(period, window);
            assert!(
                deadline >= Duration::from_secs(20),
                "{secs} s: {deadline:?}"
            );
            assert!(
                period + deadline * 2 + backoff < window,
                "{secs} s: a panic and a cut tick overrun the window"
            );
        }
        assert_eq!(
            tick_deadline(period, Duration::from_secs(300)),
            Duration::from_secs(90)
        );
    }

    /// A tick that waits on something that never answers (a silent store) is cut at its
    /// deadline: the loop goes on ticking on schedule, so liveness holds.
    #[tokio::test]
    async fn a_tick_waiting_on_a_silent_store_is_cut_and_liveness_holds() {
        let (tasks, heartbeat) = supervised(PERIOD * 10);
        let hb = Arc::clone(&heartbeat);
        let last = Arc::new(AtomicU64::new(0));
        let l = Arc::clone(&last);
        let task = tasks.spawn("maintenance", move || {
            let l = Arc::clone(&l);
            run_maintenance(PERIOD, Arc::clone(&hb), move |n| {
                l.store(n, Ordering::SeqCst);
                async move {
                    if n == 2 {
                        std::future::pending::<()>().await;
                    }
                }
            })
        });
        tokio::time::sleep(PERIOD * 30).await;
        assert_eq!(
            tasks.failing(),
            None,
            "a tick waiting on the store is not a dead loop"
        );
        assert!(
            last.load(Ordering::SeqCst) >= 10,
            "ticks after the cut one run on schedule"
        );
        task.abort();
    }

    /// Every tick waiting, none ever completing: each cut tick is progress, so liveness holds.
    #[tokio::test]
    async fn ticks_that_all_wait_on_the_store_keep_liveness() {
        let (tasks, heartbeat) = supervised(PERIOD * 10);
        let hb = Arc::clone(&heartbeat);
        let task = tasks.spawn("maintenance", move || {
            run_maintenance(PERIOD, Arc::clone(&hb), |_| std::future::pending::<()>())
        });
        tokio::time::sleep(PERIOD * 30).await;
        assert_eq!(tasks.failing(), None, "a loop of cut ticks is alive");
        task.abort();
    }

    /// `nora_maintenance_timeouts_total` is exported from the loop's start, at 0, before any
    /// tick is cut, so an alert on its `increase` sees the first cut. The counter is the
    /// process's: run alone (`--exact`), this test sees a series no other test created.
    #[tokio::test(start_paused = true)]
    async fn the_cut_counter_is_exported_before_the_first_cut() {
        let heartbeat = Arc::new(Heartbeat::new(Duration::from_secs(90)));
        let task = tokio::spawn(run_maintenance(
            super::MAINTENANCE_PERIOD,
            heartbeat,
            |_| async {},
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            prometheus::gather()
                .iter()
                .any(|family| family.name() == "nora_maintenance_timeouts_total"),
            "the counter appears only with the first cut tick"
        );
        task.abort();
    }

    /// A tick cut at its deadline is counted in `nora_maintenance_timeouts_total`, which an
    /// alert on a store that does not answer reads. The counter is the process's, shared with
    /// tests running beside this one, which only add to it.
    #[tokio::test(start_paused = true)]
    async fn a_cut_tick_is_counted() {
        let period = super::MAINTENANCE_PERIOD;
        let silence = Duration::from_secs(90);
        let cuts = || super::metrics::MAINTENANCE_TIMEOUTS_TOTAL.get();
        let before = cuts();
        let heartbeat = Arc::new(Heartbeat::new(silence));
        let task = tokio::spawn(run_maintenance(period, heartbeat, |n| async move {
            if n == 1 {
                std::future::pending::<()>().await;
            }
        }));
        tokio::time::sleep(tick_deadline(period, silence) + Duration::from_secs(1)).await;
        assert!(cuts() > before, "a cut tick is not counted");
        task.abort();
    }

    /// After a cut tick the next one starts at its slot: the slots the cut tick overran are
    /// skipped, not run back to back against a store that is not answering.
    #[tokio::test]
    async fn a_cut_tick_keeps_the_cadence() {
        const SLOT: Duration = Duration::from_millis(50);
        // A 150 ms deadline: tick 2 (at 50 ms) is cut at 200 ms, past the slots at 100 and 150.
        let (tasks, heartbeat) = supervised(SLOT * 10);
        let hb = Arc::clone(&heartbeat);
        let (started, mut start_times) = tokio::sync::mpsc::unbounded_channel();
        let task = tasks.spawn("maintenance", move || {
            let started = started.clone();
            run_maintenance(SLOT, Arc::clone(&hb), move |n| {
                let _ = started.send(tokio::time::Instant::now());
                async move {
                    if n == 2 {
                        std::future::pending::<()>().await;
                    }
                }
            })
        });
        tokio::time::sleep(SLOT * 8).await;
        task.abort();
        let mut starts = Vec::new();
        while let Ok(start) = start_times.try_recv() {
            starts.push(start);
        }
        assert!(
            starts.len() >= 4,
            "ticks after the cut one: {}",
            starts.len()
        );
        assert!(
            starts[3] - starts[2] >= SLOT / 2,
            "the tick after the cut one is followed by the next slot, not at once: {:?}",
            starts[3] - starts[2]
        );
    }

    /// A tick that holds its thread cannot be cut: the loop starts no new tick, and that
    /// fails liveness.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tick_that_blocks_its_thread_fails_liveness() {
        let (tasks, heartbeat) = supervised(PERIOD * 10);
        let hb = Arc::clone(&heartbeat);
        let task = tasks.spawn("maintenance", move || {
            run_maintenance(PERIOD, Arc::clone(&hb), |n| async move {
                if n == 2 {
                    std::thread::sleep(PERIOD * 40);
                }
            })
        });
        // The test thread waits on its own clock: a blocked worker can hold up tokio's timers.
        std::thread::sleep(PERIOD * 2);
        assert_eq!(tasks.failing(), None, "within the silence it may keep");
        std::thread::sleep(PERIOD * 20);
        assert_eq!(
            tasks.failing(),
            Some("maintenance"),
            "a loop that starts no tick stops the beats"
        );
        task.abort();
    }
}

#[cfg(test)]
mod server_supervision_tests {
    //! The supervisor and the maintenance heartbeat the server runs with, as `supervision`
    //! builds them from the server configuration, on tokio's paused clock: the windows are
    //! whole seconds and minutes.
    use super::{run_maintenance, supervision, MAINTENANCE_PERIOD};
    use crate::config::ServerConfig;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const SECOND: Duration = Duration::from_secs(1);

    /// `/health` fails once no tick has completed for the whole configured window, and not a
    /// second before: the default, the smallest the configuration accepts and longer ones.
    #[tokio::test(start_paused = true)]
    async fn the_stall_window_is_the_whole_configured_window() {
        let default = ServerConfig::default().maintenance_stall_secs;
        assert_eq!(default, 300);
        for secs in [default, 90, 600, 3600] {
            let server = ServerConfig {
                maintenance_stall_secs: secs,
                ..ServerConfig::default()
            };
            let (tasks, heartbeat) = supervision(&server);
            assert_eq!(heartbeat.max_silence(), SECOND * secs as u32);
            tokio::time::sleep(SECOND * (secs as u32 - 1)).await;
            assert_eq!(tasks.failing(), None, "{secs} s window, 1 s before");
            tokio::time::sleep(SECOND * 2).await;
            assert_eq!(
                tasks.failing(),
                Some("maintenance"),
                "{secs} s window, 1 s after"
            );
        }
    }

    /// The server's restart timing: 1 s before the first restart, doubled after each panic up
    /// to a minute; a task panicking at every start fails `/health` at its fifth panic, not
    /// before.
    #[tokio::test(start_paused = true)]
    async fn the_server_restarts_a_task_after_a_doubling_backoff_and_flags_the_fifth_panic() {
        let (tasks, _heartbeat) = supervision(&ServerConfig::default());
        let origin = tokio::time::Instant::now();
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = Arc::clone(&starts);
        let task = tasks.spawn("test_server_timing", move || {
            let mut starts = s.lock().unwrap();
            starts.push(origin.elapsed().as_secs());
            // Past twenty runs, a restart without a pause would spin and stop the paused
            // clock: the run then waits, so the test fails on the starts instead of hanging.
            let spinning = starts.len() > 20;
            async move {
                if spinning {
                    std::future::pending::<()>().await;
                }
                panic!("a bug in every run")
            }
        });
        // Panics at 0, 1, 3, 7 and 15 s.
        tokio::time::sleep(Duration::from_millis(14_500)).await;
        assert_eq!(tasks.failing(), None, "four panics in a row");
        tokio::time::sleep(SECOND).await;
        assert_eq!(tasks.failing(), Some("test_server_timing"));
        tokio::time::sleep(SECOND * 230).await;
        task.abort();
        assert_eq!(
            *starts.lock().unwrap(),
            [0, 1, 3, 7, 15, 31, 63, 123, 183, 243]
        );
    }

    /// One panicking maintenance tick, under the supervisor and heartbeat the server runs
    /// with, never fails `/health`: the loop restarts and its ticks go on.
    #[tokio::test(start_paused = true)]
    async fn one_panicking_tick_keeps_liveness_under_the_server_supervisor() {
        let (tasks, heartbeat) = supervision(&ServerConfig::default());
        let runs = Arc::new(AtomicU64::new(0));
        let ticks = Arc::new(AtomicU64::new(0));
        let (r, t, hb) = (
            Arc::clone(&runs),
            Arc::clone(&ticks),
            Arc::clone(&heartbeat),
        );
        let task = tasks.spawn("maintenance", move || {
            let run = r.fetch_add(1, Ordering::SeqCst);
            let t = Arc::clone(&t);
            run_maintenance(MAINTENANCE_PERIOD, Arc::clone(&hb), move |n| {
                let t = Arc::clone(&t);
                async move {
                    assert!(!(run == 0 && n == 1), "a bug in the first tick");
                    t.fetch_add(1, Ordering::SeqCst);
                }
            })
        });
        for _ in 0..60 {
            tokio::time::sleep(SECOND * 10).await;
            assert_eq!(tasks.failing(), None);
        }
        task.abort();
        assert_eq!(runs.load(Ordering::SeqCst), 2, "restarted once");
        assert!(
            ticks.load(Ordering::SeqCst) >= 19,
            "ticks every 30 s after the restart"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod maintenance_storage_tests {
    //! The server's own maintenance loop and tick over a store that is slow, silent or
    //! large, and a tick cut at its deadline.
    use crate::test_helpers::{
        body_bytes, create_test_context_with_auth, create_test_context_with_storage_and_config,
        long_count_storage, outage_storage, send, slow_listing_storage,
    };
    use axum::http::{Method, StatusCode};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    /// A large bucket: the first page of its listing answers at once, the whole listing
    /// (1.6 s) takes longer than a tick may run (633 ms with a 2 s window). Readiness comes
    /// from that first page, so `/ready` turns 200 and stays 200; the size, counted from the
    /// whole listing apart from the tick, shows once that listing ends.
    #[tokio::test]
    async fn a_large_bucket_is_ready_and_its_size_follows() {
        let storage = slow_listing_storage(Duration::from_millis(400));
        for i in 0..5 {
            storage
                .put(&format!("raw/big/{i}.bin"), &[0u8; 100])
                .await
                .unwrap();
        }
        let ctx = create_test_context_with_storage_and_config(storage, |c| {
            c.server.maintenance_stall_secs = 2
        });
        super::spawn_maintenance(&ctx.state, Duration::from_millis(100));

        let mut ready = StatusCode::SERVICE_UNAVAILABLE;
        for _ in 0..10 {
            ready = send(&ctx.app, Method::GET, "/ready", "").await.status();
            if ready == StatusCode::OK {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(ready, StatusCode::OK, "ready from the first page");

        let mut size = 0;
        for _ in 0..40 {
            let ready = send(&ctx.app, Method::GET, "/ready", "").await.status();
            assert_eq!(
                ready,
                StatusCode::OK,
                "readiness does not wait for the listing"
            );
            let health = send(&ctx.app, Method::GET, "/health", "").await;
            assert_eq!(health.status(), StatusCode::OK);
            let json: serde_json::Value =
                serde_json::from_slice(&body_bytes(health).await).unwrap();
            size = json["storage"]["total_size_bytes"].as_u64().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(size >= 500, "the size of the whole listing: {size}");
    }

    /// Counting the store's size panics, late, every time: the panic is logged and counted
    /// under `storage_size`, the next count starts again, and the loop and readiness go on.
    #[tokio::test]
    async fn a_panic_counting_the_size_is_reported_and_the_loop_goes_on() {
        let panics = || {
            super::metrics::TASK_PANICS_TOTAL
                .with_label_values(&["storage_size"])
                .get()
        };
        let before = panics();
        let (storage, outage) = outage_storage();
        outage.panic_counting_size();
        let ctx = create_test_context_with_storage_and_config(storage, |c| {
            c.server.maintenance_stall_secs = 2
        });
        super::spawn_maintenance(&ctx.state, Duration::from_millis(100));

        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            panics() - before >= 2,
            "each panic counted, and the count starts again after one"
        );
        assert_eq!(ctx.state.tasks.failing(), None);
        let ready = send(&ctx.app, Method::GET, "/ready", "").await.status();
        assert_eq!(ready, StatusCode::OK, "readiness is not the size count");
    }

    /// A tick panics once while the size count it started still runs: the loop is restarted,
    /// and the restarted loop does not start a second count beside the first.
    #[tokio::test]
    async fn a_restarted_loop_does_not_start_a_second_size_count() {
        let (storage, counts) = long_count_storage();
        let ctx = create_test_context_with_storage_and_config(storage, |_| {});
        super::spawn_maintenance(&ctx.state, Duration::from_millis(50));
        // The server's restart backoff is 1 s; the restarted loop's first tick is an odd one,
        // which starts a count.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(
            counts.probes.load(Ordering::SeqCst) >= 3,
            "the loop runs again after the panicking tick"
        );
        assert_eq!(
            counts.most_counting.load(Ordering::SeqCst),
            1,
            "a second count ran beside the first after the restart"
        );
    }

    /// A store that accepted the connection and went silent: `/health` stays 200 for
    /// twice the stall window, `/ready` is 503; once the store answers again `/ready`
    /// turns 200 under the same loop, which never failed.
    #[tokio::test]
    async fn a_silent_store_fails_readiness_not_liveness() {
        let (storage, outage) = outage_storage();
        outage.silence();
        let ctx = create_test_context_with_storage_and_config(storage, |c| {
            c.server.maintenance_stall_secs = 2
        });
        super::spawn_maintenance(&ctx.state, Duration::from_millis(100));

        for _ in 0..45 {
            let health = send(&ctx.app, Method::GET, "/health", "").await;
            assert_eq!(
                health.status(),
                StatusCode::OK,
                "liveness while the store is silent"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let ready = send(&ctx.app, Method::GET, "/ready", "").await;
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

        outage.end();
        let mut ready = StatusCode::SERVICE_UNAVAILABLE;
        for _ in 0..50 {
            ready = send(&ctx.app, Method::GET, "/ready", "").await.status();
            if ready == StatusCode::OK {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(ready, StatusCode::OK, "the store answers again");
        assert_eq!(ctx.state.tasks.failing(), None);
    }

    /// Poll `/ready` until it answers `want`, at most `polls` times 100 ms apart, asserting
    /// `/health` 200 at every poll. Returns the last `/ready` status.
    ///
    /// The local-store tests below run a 6 s stall window: its 1.97 s tick deadline stays
    /// above what an fsync usually takes on a busy test host, so only a probe that really does
    /// not come back is cut. A tick is 100 ms; the poll budgets cover the deadline and stay far
    /// inside the 150 s a verdict takes to expire, so only a tick's probe can turn `/ready`.
    /// Turning 200 waits for an fsync, which a loaded host can stretch past the deadline: those
    /// budgets are the longer ones, and a passing poll ends them early.
    async fn ready_becomes(app: &axum::Router, want: StatusCode, polls: usize) -> StatusCode {
        let mut ready = send(app, Method::GET, "/ready", "").await.status();
        for _ in 0..polls {
            if ready == want {
                break;
            }
            let health = send(app, Method::GET, "/health", "").await;
            assert_eq!(health.status(), StatusCode::OK, "liveness meanwhile");
            tokio::time::sleep(Duration::from_millis(100)).await;
            ready = send(app, Method::GET, "/ready", "").await.status();
        }
        ready
    }

    /// The local store stops taking writes (a read-only remount, a full disk): the next
    /// tick's write probe sees it, so `/ready` turns 503 within a tick while `/health` stays
    /// 200; writable again, `/ready` turns 200 under the same loop.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unwritable_local_store_fails_readiness_within_a_tick() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.maintenance_stall_secs = 6
        });
        super::spawn_maintenance(&ctx.state, Duration::from_millis(100));
        let ok = ready_becomes(&ctx.app, StatusCode::OK, 150).await;
        assert_eq!(ok, StatusCode::OK, "writable store");

        let dir = ctx._tempdir.path();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let unwritable = ready_becomes(&ctx.app, StatusCode::SERVICE_UNAVAILABLE, 50).await;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            unwritable,
            StatusCode::SERVICE_UNAVAILABLE,
            "read-only store"
        );

        let ok = ready_becomes(&ctx.app, StatusCode::OK, 150).await;
        assert_eq!(ok, StatusCode::OK, "writable again");
        assert_eq!(ctx.state.tasks.failing(), None);
    }

    /// Each tick, whatever its number, probes the store: the tick right after the local
    /// store turns read-only answers `/ready` 503, the next one after it is writable again
    /// answers 200.
    #[cfg(unix)]
    #[tokio::test]
    async fn every_tick_sees_a_local_store_change() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = crate::test_helpers::create_test_context();
        let work = super::MaintenanceWork::new(&ctx.state.tasks);
        let dir = ctx._tempdir.path();
        let ready = || async { send(&ctx.app, Method::GET, "/ready", "").await.status() };

        super::maintenance_tick(&ctx.state, 2, &work).await;
        assert_eq!(ready().await, StatusCode::OK);
        for (tick, mode, want) in [
            (3, 0o500, StatusCode::SERVICE_UNAVAILABLE),
            (4, 0o700, StatusCode::OK),
            (5, 0o500, StatusCode::SERVICE_UNAVAILABLE),
            (6, 0o700, StatusCode::OK),
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
            super::maintenance_tick(&ctx.state, tick, &work).await;
            let got = ready().await;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(got, want, "after tick {tick}");
        }
    }

    /// The local disk stops answering (the write probe blocks): `/ready` turns 503 once the
    /// tick after the cut one finds the probe still waiting, and `/health` stays 200 past the
    /// whole stall window; when the disk answers again `/ready` turns 200, under the same loop.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hung_local_disk_fails_readiness_not_liveness() {
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.maintenance_stall_secs = 6
        });
        super::spawn_maintenance(&ctx.state, Duration::from_millis(100));
        let ok = ready_becomes(&ctx.app, StatusCode::OK, 150).await;
        assert_eq!(ok, StatusCode::OK, "answering disk");

        let disk = crate::test_helpers::hang_health_probe(ctx._tempdir.path());
        // The probe is cut at the 1.97 s tick deadline; the tick after finds it waiting.
        let hung = ready_becomes(&ctx.app, StatusCode::SERVICE_UNAVAILABLE, 50).await;
        assert_eq!(
            hung,
            StatusCode::SERVICE_UNAVAILABLE,
            "disk that does not answer"
        );
        for _ in 0..65 {
            let health = send(&ctx.app, Method::GET, "/health", "").await;
            assert_eq!(health.status(), StatusCode::OK, "liveness on a hung disk");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        disk.answer();
        let ok = ready_becomes(&ctx.app, StatusCode::OK, 150).await;
        assert_eq!(ok, StatusCode::OK, "the disk answers again");
        assert_eq!(ctx.state.tasks.failing(), None);
    }

    /// A tick cut while the token `last_used` flush runs (its deadline can fall at any await)
    /// does not cut the flush: the timestamps it took still land on disk.
    #[tokio::test]
    async fn a_cut_tick_finishes_its_token_flush() {
        let ctx = create_test_context_with_auth(&[("admin", "pw")]);
        let tokens = ctx.state.tokens.as_ref().unwrap();
        let token = tokens
            .create_token("admin", 30, None, super::tokens::Role::Read)
            .unwrap();
        tokens.verify_token(&token).unwrap();

        // Polled once and dropped, wherever it was: the flush has taken the pending timestamps.
        let work = super::MaintenanceWork::new(&ctx.state.tasks);
        let _ = futures::FutureExt::now_or_never(super::maintenance_tick(&ctx.state, 2, &work));

        let mut last_used = None;
        for _ in 0..50 {
            last_used = tokens.list_tokens("admin")[0].last_used;
            if last_used.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(last_used.is_some(), "the flush ran to its end");
    }
}

/// How serving ended after the shutdown signal.
#[derive(Debug, PartialEq, Eq)]
enum ServeEnd {
    /// Every in-flight request finished within the drain window.
    Drained,
    /// The drain window passed with connections still open.
    DeadlinePassed,
}

/// Serve `app` until `shutdown` resolves, then give in-flight requests `drain` to finish.
///
/// Each connection is served under `limits` (header and keep-alive timeouts, see
/// [`server_conn`]); past `max_connections` open ones, no new connection is accepted until
/// one closes. At the signal the listener closes and every connection finishes the request
/// in flight and closes. A client that stops reading a response would hold its connection
/// forever, so connections still open when the window passes are not waited for: they are
/// dropped, and the shutdown steps (schedulers, audit drain, token flush) run.
async fn serve_with_drain<F>(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: F,
    drain: std::time::Duration,
    limits: ConnLimits,
) -> std::io::Result<ServeEnd>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let permits = Arc::new(tokio::sync::Semaphore::new(limits.max_connections));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        // CANCEL-SAFETY: `next_connection` only waits for a permit and an accept, both
        // cancel-safe: dropped at the signal it releases the permit it may hold and loses no
        // accepted connection. `shutdown` stays pinned; `join_next` loses no task.
        tokio::select! {
            () = &mut shutdown => break,
            (permit, stream, remote) = next_connection(&listener, &permits) => {
                let (app, stopped) = (app.clone(), stopped.clone());
                connections.spawn(async move {
                    let _permit = permit;
                    server_conn::serve_connection(stream, remote, app, limits, stopped).await;
                });
            }
            Some(ended) = connections.join_next(), if !connections.is_empty() => {
                log_connection_end(ended);
            }
        }
    }
    drop(listener);
    // Receivers are closed only by dropping them, so `send` cannot fail while the
    // connections hold theirs; afterwards nobody needs the signal.
    let _ = stop.send(true);
    // CANCEL-SAFETY: on timeout the wait ends and `connections` is dropped, which drops
    // the connections still open; nothing else is lost.
    let drained = tokio::time::timeout(drain, async {
        while let Some(ended) = connections.join_next().await {
            log_connection_end(ended);
        }
    })
    .await;
    Ok(match drained {
        Ok(()) => ServeEnd::Drained,
        Err(_) => ServeEnd::DeadlinePassed,
    })
}

/// The next client connection, once fewer than `max_connections` are open.
async fn next_connection(
    listener: &tokio::net::TcpListener,
    permits: &Arc<tokio::sync::Semaphore>,
) -> (
    tokio::sync::OwnedSemaphorePermit,
    tokio::net::TcpStream,
    std::net::SocketAddr,
) {
    let permit = Arc::clone(permits)
        .acquire_owned()
        .await
        .expect("the connection semaphore is never closed");
    loop {
        match listener.accept().await {
            Ok((stream, remote)) => return (permit, stream, remote),
            // One client's connection went away before it was accepted.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                ) => {}
            // Out of file descriptors and the like: wait instead of spinning on it.
            Err(e) => {
                error!(error = %e, "accepting a connection failed, retrying in 1 s");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

/// A connection task that panicked is logged; the server goes on.
fn log_connection_end(ended: Result<(), tokio::task::JoinError>) {
    if let Err(e) = ended {
        if e.is_panic() {
            error!(panic = ?e, "connection task panicked");
        }
    }
}

/// Wait for shutdown signal (SIGTERM or SIGINT)
async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    // CANCEL-SAFETY: Both futures (ctrl_c and terminate) are signal listeners
    // with no intermediate state. Dropping either loses nothing — the process
    // is about to shut down regardless.
    tokio::select! {
        _ = ctrl_c => {
            info!("Received SIGINT, starting graceful shutdown...");
        }
        _ = terminate => {
            info!("Received SIGTERM, starting graceful shutdown...");
        }
    }
}

/// The quarantine settings NORA started with, by key. Every format reads the quarantine from
/// the configuration NORA started with, and the start decides whether the store of first-seen
/// digests is loaded, so a SIGHUP does not apply a change to it: the reload holds these — and
/// nothing else of that configuration — to name what it leaves for a restart.
pub(crate) struct HeldQuarantine(Vec<(String, String)>);

impl HeldQuarantine {
    fn of(curation: &config::CurationConfig) -> Self {
        Self(curation.unreloaded_settings())
    }

    /// The keys whose setting in `loaded` is not the one NORA started with: set, changed or
    /// removed, globally or in a registry's own section.
    fn unapplied(&self, loaded: &config::CurationConfig) -> Vec<String> {
        let loaded = loaded.unreloaded_settings();
        self.0
            .iter()
            .filter(|(key, held)| {
                loaded
                    .iter()
                    .find(|(name, _)| name == key)
                    .is_none_or(|(_, value)| value != held)
            })
            .map(|(key, _)| key.clone())
            .collect()
    }
}

/// Reload curation policy from the configuration file at `path` (triggered by SIGHUP).
///
/// Re-reads the file, rebuilds the CurationEngine with new filters, and atomically swaps it,
/// with the bypass token, into `slot`. It is handed the slot and the quarantine NORA started
/// with, not the state: the rest of the start configuration is out of its reach, so the engine
/// it installs is the one the file it read describes. Tests reload through this function, not
/// a copy of it.
/// Storage, auth, port, and other settings are NOT reloaded — only curation, and of it not the
/// digest quarantine: a setting the file changes there is named in a warning, it waits for a
/// restart ([`HeldQuarantine::unapplied`]).
fn reload_curation(
    slot: &ArcSwap<ReloadableConfig>,
    held: &HeldQuarantine,
    hosted_ids: &[String],
    path: Option<String>,
) -> Result<(), String> {
    let config = Config::try_load_from(path)?;
    // `nuget.hosted_ids` is read at startup only (#1210): a reload that finds it changed says so,
    // or an operator could take a newly listed id for protected.
    if config.nuget.hosted_ids != hosted_ids {
        warn!(
            running = ?hosted_ids,
            in_file = ?config.nuget.hosted_ids,
            "nuget.hosted_ids changed in the configuration; a reload does not apply it, a restart does"
        );
    }

    // Fail-closed: `build_curation_engine` returns Err in enforce mode if any
    // filter no longer parses, so a broken allowlist surfaces here and the
    // `?` short-circuits BEFORE the `store` below — the previous (working)
    // engine is kept and never swapped for an allow-all one (#586).
    let engine = build_curation_engine(&config)?;
    let unreloaded = held.unapplied(&config.curation);

    // Strictly later than the configuration it replaces, even within the same second: a
    // client's copy dated by the old one is then never current.
    let loaded_at = crate::datetime::now_unix().max(slot.load().loaded_at + 1);
    slot.store(Arc::new(ReloadableConfig {
        curation_engine: engine,
        bypass_token: config.curation.bypass_token,
        loaded_at,
    }));

    if !unreloaded.is_empty() {
        warn!(
            keys = ?unreloaded,
            "Changed curation keys are not applied by a reload; they apply after a restart"
        );
    }
    Ok(())
}

/// Build a CurationEngine from the given config (used at startup and reload).
///
/// Fail-closed in enforce mode: if a configured filter fails to parse, this
/// returns `Err` instead of silently dropping it. Dropping a deny-by-default
/// allowlist would turn the engine into allow-all, so callers must refuse to
/// boot (startup) or refuse to swap (SIGHUP reload) — see #586. The file is
/// parsed exactly once here, so there is no validate-then-rebuild TOCTOU
/// window: the same parse that is checked is the one that is installed.
///
/// In audit/off mode a parse error is logged and the filter dropped (the
/// engine is advisory there), so this never returns `Err`.
fn build_curation_engine(config: &Config) -> Result<curation::CurationEngine, String> {
    let enforce = config.curation.mode == CurationMode::Enforce;
    let mut engine = curation::CurationEngine::new(config.curation.clone());

    // Load blocklist filter if configured
    if let Some(ref path) = config.curation.blocklist_path {
        match curation::BlocklistFilter::from_file(path) {
            Ok(filter) => {
                let count = filter.rule_count();
                engine.add_filter(Box::new(filter));
                info!(path = %path, rules = count, "Blocklist filter loaded");
            }
            Err(e) if enforce => return Err(format!("invalid blocklist {path}: {e}")),
            Err(e) => error!(path = %path, error = %e, "Failed to load blocklist"),
        }
    }

    // Load allowlist filter if configured
    if let Some(ref path) = config.curation.allowlist_path {
        match curation::AllowlistFilter::from_file(path, config.curation.require_integrity) {
            Ok(filter) => {
                let count = filter.entry_count();
                engine.add_filter(Box::new(filter));
                info!(path = %path, entries = count, "Allowlist filter loaded");
            }
            Err(e) if enforce => return Err(format!("invalid allowlist {path}: {e}")),
            Err(e) => error!(path = %path, error = %e, "Failed to load allowlist"),
        }
    }

    // Load namespace isolation filter if configured
    if !config.curation.internal_namespaces.is_empty() {
        let ns_filter = curation::NamespaceFilter::new(config.curation.internal_namespaces.clone());
        let count = ns_filter.pattern_count();
        engine.set_namespace_filter(Box::new(ns_filter));
        info!(patterns = count, "Namespace isolation filter loaded");
    }

    // Load the min-release-age filter if the global value or any per-registry one
    // is set: a per-registry value applies on its own (#1098).
    let (min_age, problems) = curation::MinReleaseAgeFilter::from_config(&config.curation);
    if enforce && !problems.is_empty() {
        return Err(format!("invalid min_release_age: {}", problems.join("; ")));
    }
    for problem in &problems {
        error!(problem = %problem, "Invalid min_release_age");
    }
    if let Some(filter) = min_age {
        match filter.global_only() {
            Some((secs, value)) => {
                info!(min_age = %value, seconds = secs, "Min-release-age filter loaded")
            }
            None => info!(min_age = %filter.summary(), "Min-release-age filter loaded"),
        }
        engine.add_filter(Box::new(filter));
    }

    Ok(engine)
}

/// The routes of the enabled registries — one assembly for the server and the tests, so a test
/// reaches every route a client does (the NuGet aliases included).
/// `nuget_push`: whether NuGet push is on, as [`registry::nuget::settle_push`] left it.
fn registry_routes(enabled: &HashSet<RegistryType>, nuget_push: bool) -> Router<AppState> {
    let mut registry_routes = Router::new();
    for reg in enabled {
        match reg {
            // The Docker token service rides with the registry routes, under their read and
            // write quotas, not the auth quota: clients ask it for a token on nearly every
            // repository operation (#1226), as a Basic request on /v2 is checked under them too.
            RegistryType::Docker => {
                registry_routes = registry_routes
                    .merge(registry::docker_routes())
                    .merge(auth::docker_token::routes())
            }
            RegistryType::Maven => {
                registry_routes = registry_routes.merge(registry::maven_routes())
            }
            RegistryType::Npm => registry_routes = registry_routes.merge(registry::npm_routes()),
            RegistryType::Cargo => {
                registry_routes = registry_routes.merge(registry::cargo_routes())
            }
            RegistryType::PyPI => registry_routes = registry_routes.merge(registry::pypi_routes()),
            RegistryType::Raw => registry_routes = registry_routes.merge(registry::raw_routes()),
            RegistryType::Go => registry_routes = registry_routes.merge(registry::go_routes()),
            RegistryType::Gems => registry_routes = registry_routes.merge(registry::gems_routes()),
            RegistryType::Terraform => {
                registry_routes = registry_routes.merge(registry::terraform_routes())
            }
            RegistryType::Ansible => {
                registry_routes = registry_routes.merge(registry::ansible_routes())
            }
            RegistryType::Nuget => {
                registry_routes = registry_routes
                    .merge(registry::nuget_routes())
                    .merge(registry::nuget_alias_routes());
                if nuget_push {
                    registry_routes = registry_routes.merge(registry::nuget_push_routes());
                }
            }
            RegistryType::PubDart => {
                registry_routes = registry_routes.merge(registry::pub_dart_routes())
            }
            RegistryType::Conan => {
                registry_routes = registry_routes.merge(registry::conan_routes())
            }
            RegistryType::Rpm => registry_routes = registry_routes.merge(registry::rpm_routes()),
            RegistryType::Deb => registry_routes = registry_routes.merge(registry::deb_routes()),
            RegistryType::Cpan => registry_routes = registry_routes.merge(registry::cpan_routes()),
            RegistryType::Composer => {
                registry_routes = registry_routes.merge(registry::composer_routes())
            }
            RegistryType::HuggingFace => {
                tracing::info!(
                    "Hugging Face proxy enabled: public models only (datasets answer 501), \
                     files over plain HTTP (Xet is never proxied)"
                );
                registry_routes = registry_routes.merge(registry::hf_routes())
            }
        }
    }
    // A registry answer is never a page of NORA's: whatever a client or an upstream stored —
    // HTML, SVG, an XML document with a stylesheet — a browser runs no script from it, on any
    // format and any type the format serves it as. Package clients ignore the header; the
    // UI's own pages are not under these routes.
    let registry_routes =
        registry_routes.layer(axum::middleware::from_fn(upstream_client::refusal_latch));
    registry_routes.layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
        axum::http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    ))
}

/// The warning a deleting maintenance command prints before it runs (#988), or `None` when
/// no server is running on the storage. The command takes its own, empty publish-lock map,
/// so its deletions are not serialized with a server's publishes: a publish racing a
/// deletion of the same artifact can lose files. `Unknown` warns too: a server the command
/// cannot see is as much of a risk as one it can. A warning, not a refusal: a stale answer
/// costs one line on stderr.
fn live_server_warning(
    command: &str,
    schedule: &str,
    presence: storage::ServerPresence,
) -> Option<String> {
    let safely = format!(
        "Run it while the server is stopped, or leave it to the server's schedule ({schedule})."
    );
    match presence {
        storage::ServerPresence::NotRunning => None,
        storage::ServerPresence::Running => Some(format!(
            "warning: a NORA server is running on this storage; the deletions of `nora {command}` \
             are not serialized with the server's publishes. {safely}"
        )),
        storage::ServerPresence::Unknown => Some(format!(
            "warning: `nora {command}` cannot tell whether a NORA server is running on this \
             storage; if one is, its deletions are not serialized with the server's publishes. \
             {safely}"
        )),
    }
}

/// Print [`live_server_warning`] to stderr, in one line.
async fn warn_if_server_running(storage: &Storage, command: &str, schedule: &str) {
    if let Some(warning) = live_server_warning(command, schedule, storage.server_presence().await) {
        eprintln!("{warning}");
    }
}

#[cfg(test)]
mod live_server_warning_tests {
    use super::live_server_warning;
    use crate::storage::ServerPresence;

    /// #988: no server, no warning; a running server and one the command cannot see both
    /// warn in one line that names the command and the server's schedule.
    #[test]
    fn warns_in_one_line_unless_no_server_runs() {
        assert_eq!(
            live_server_warning(
                "gc --apply",
                "[gc] enabled = true",
                ServerPresence::NotRunning
            ),
            None
        );
        for presence in [ServerPresence::Running, ServerPresence::Unknown] {
            let warning = live_server_warning("gc --apply", "[gc] enabled = true", presence)
                .unwrap_or_else(|| panic!("{presence:?}: no warning"));
            assert!(!warning.contains('\n'), "{warning}");
            assert!(warning.contains("`nora gc --apply`"), "{warning}");
            assert!(warning.contains("[gc] enabled = true"), "{warning}");
            assert!(warning.contains("server is stopped"), "{warning}");
        }
    }
}

/// Print the note about enabled registries no retention rule covers.
fn print_retention_coverage(config: &Config) {
    if let Some(note) =
        retention_coverage_note(&config.enabled_registries(), &config.retention.rules)
    {
        println!("\n{note}");
    }
}

/// The enabled registries no retention rule names, from the config alone: the note reads nothing
/// from the store, so a registry without a rule is not listed for it (nor delays or fails the
/// command) — retention lists only the registries a rule can cover.
fn retention_coverage_note(
    enabled: &HashSet<RegistryType>,
    rules: &[config::RetentionRule],
) -> Option<String> {
    let covered: HashSet<&str> = rules.iter().map(|r| r.registry.as_str()).collect();
    if covered.contains("*") {
        return None;
    }
    let uncovered: Vec<&str> = RegistryType::all()
        .iter()
        .filter(|r| enabled.contains(r) && !covered.contains(r.as_str()))
        .map(|r| r.as_str())
        .collect();
    (!uncovered.is_empty()).then(|| {
        format!(
            "Note: No retention rules for these enabled registries: {}",
            uncovered.join(", ")
        )
    })
}

/// A task the process cannot run without (the audit writer) ends it at once, with 70, and with
/// its last line in `NORA_LOG_FILE`, even while the main task is stuck inside a poll: a
/// synchronous call on a store that does not answer. The child process below is this test binary
/// run again on one test, so the exit ends it and not the test runner.
#[cfg(test)]
mod audit_exit_tests {
    use std::time::{Duration, Instant};

    /// Set in the child process only.
    const CHILD: &str = "NORA_TEST_AUDIT_EXIT_CHILD";
    const LAST_LINE: &str = "a task the server cannot run without died, exiting";

    /// The child: logging as `main` sets it up, the audit writer's exit hook as `main` hands it
    /// out, a panic in the writer, and a main thread blocked in a synchronous call meanwhile.
    #[test]
    #[ignore = "the child process of audit_exit_is_immediate_while_main_is_blocked"]
    fn audit_exit_child() {
        let _lock = crate::test_env::env_lock();
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let (log_file, _) = crate::init_logging(false);
        let exit = log_file.exit_hook();
        std::thread::spawn(move || {
            crate::supervise::blocking("audit", &exit, || panic!("a bug in the audit writer"));
        });
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(3);
    }

    #[test]
    fn audit_exit_is_immediate_while_main_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("nora-file.log");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "audit_exit_tests::audit_exit_child",
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env("NORA_LOG_FILE", &log)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let file = std::fs::read_to_string(&log).unwrap_or_default();
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(crate::supervise::EXIT_TASK_PANICKED),
            "the process did not end with 70 within 20 s of the audit writer's panic"
        );
        assert!(
            file.contains(LAST_LINE),
            "NORA_LOG_FILE has no {LAST_LINE:?}: {file:?}"
        );
    }
}

#[cfg(test)]
mod log_file_tests {
    use super::open_log_file;

    #[test]
    fn open_log_file_creates_parent_dirs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("nested").join("dir").join("nora.log");
        let result = open_log_file(path.to_str().unwrap());
        assert!(result.is_some(), "should open file with nested dirs");
        assert!(path.exists(), "log file should be created");
    }

    #[test]
    fn open_log_file_invalid_path() {
        let result = open_log_file("/nonexistent-root-82371/nora.log");
        assert!(result.is_none(), "should return None for invalid path");
    }

    #[test]
    fn open_log_file_appends() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("nora.log");
        std::fs::write(&path, "existing\n").unwrap();
        let result = open_log_file(path.to_str().unwrap());
        assert!(result.is_some());
        // Drop the writer to flush
        drop(result);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.starts_with("existing\n"),
            "should preserve existing content"
        );
    }

    #[test]
    fn open_log_file_empty_path() {
        // open_log_file is called only when path is non-empty,
        // but test defensively
        let result = open_log_file("");
        // Empty path will fail to open
        assert!(result.is_none());
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::sanitize_proxy_url;

    #[test]
    fn sanitize_with_credentials() {
        assert_eq!(
            sanitize_proxy_url("http://user:p%40ss@proxy:3128"),
            "http://***@proxy:3128"
        );
    }

    #[test]
    fn sanitize_user_only() {
        assert_eq!(
            sanitize_proxy_url("http://admin@proxy:3128"),
            "http://***@proxy:3128"
        );
    }

    #[test]
    fn sanitize_no_credentials() {
        assert_eq!(sanitize_proxy_url("http://proxy:3128"), "http://proxy:3128");
    }

    #[test]
    fn sanitize_socks5() {
        assert_eq!(
            sanitize_proxy_url("socks5://user:pass@proxy:1080"),
            "socks5://***@proxy:1080"
        );
    }

    #[test]
    fn sanitize_empty() {
        assert_eq!(sanitize_proxy_url(""), "");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod curation_reload_tests {
    use super::build_curation_engine;
    use crate::config::{Config, CurationConfig, CurationMode};

    fn config_with_allowlist(mode: CurationMode, allowlist_path: String) -> Config {
        Config {
            curation: CurationConfig {
                mode,
                allowlist_path: Some(allowlist_path),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Regression for #586: a SIGHUP reload must NOT swap to an allow-all engine
    /// when the allowlist no longer parses. `reload_curation()` gates its
    /// `ArcSwap::store` on `build_curation_engine(&config)?`, so this is the
    /// exact function the production reload path runs: in enforce mode a
    /// malformed allowlist must return `Err` (so `?` short-circuits before the
    /// swap and the previous engine survives), not a silently-dropped,
    /// deny-by-default-defeating filter.
    #[test]
    fn enforce_rejects_malformed_allowlist() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("allowlist.json");
        std::fs::write(&path, b"{ not valid json").unwrap();

        let config = config_with_allowlist(CurationMode::Enforce, path.to_str().unwrap().into());
        let result = build_curation_engine(&config);
        assert!(
            result.is_err(),
            "enforce mode must reject a malformed allowlist, got an engine"
        );
    }

    /// A well-formed allowlist still builds, and the filter is actually
    /// installed (engine active) — the fix must not reject valid reloads.
    #[test]
    fn enforce_accepts_valid_allowlist() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("allowlist.json");
        std::fs::write(&path, br#"{"version": 1, "entries": []}"#).unwrap();

        let config = config_with_allowlist(CurationMode::Enforce, path.to_str().unwrap().into());
        let engine = build_curation_engine(&config).expect("valid allowlist must build");
        assert!(engine.is_active(), "allowlist filter must be installed");
    }

    /// Audit/off mode stays lenient (matches boot behavior): a broken file
    /// there is logged and dropped, never blocking the build, since the engine
    /// is advisory.
    #[test]
    fn non_enforce_is_lenient_on_malformed_allowlist() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("allowlist.json");
        std::fs::write(&path, b"garbage").unwrap();

        let config = config_with_allowlist(CurationMode::Off, path.to_str().unwrap().into());
        assert!(build_curation_engine(&config).is_ok());
    }

    /// Ages given in seconds, keyed by registry: what the engine decides for a
    /// release of that age.
    fn blocked(config: &Config, registry: crate::curation::RegistryType, age_secs: i64) -> bool {
        use crate::curation::{Decision, FilterRequest, RequestVersion};
        let engine = build_curation_engine(config).expect("engine builds");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let result = engine.evaluate(&FilterRequest {
            registry,
            upstream: None,
            name: "pkg".to_string(),
            version: RequestVersion::named(Some("1.0.0")),
            integrity: None,
            bypass: false,
            publish_date: Some(now - age_secs),
        });
        match result.decision {
            Decision::Block { rule, .. } => {
                assert_eq!(rule, "min-release-age");
                true
            }
            _ => false,
        }
    }

    fn enforce() -> Config {
        Config {
            curation: CurationConfig {
                mode: CurationMode::Enforce,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// #1098: a per-registry minimum age without a global one is applied to its
    /// registry, and only to it.
    #[test]
    fn a_per_registry_min_release_age_alone_is_applied_to_its_registry() {
        use crate::curation::RegistryType;
        let mut config = enforce();
        config.curation.npm.min_release_age = Some("3d".to_string());
        assert!(blocked(&config, RegistryType::Npm, 3_600));
        assert!(!blocked(&config, RegistryType::Npm, 4 * 86_400));
        for other in [RegistryType::PyPI, RegistryType::Cargo, RegistryType::Raw] {
            assert!(!blocked(&config, other, 3_600), "{other}");
        }
    }

    /// With a global value, an override applies to its registry and the global
    /// value to the others — every registry that has an override, cpan included.
    #[test]
    fn an_override_applies_to_its_registry_and_the_global_value_to_the_others() {
        use crate::curation::RegistryType;
        let mut config = enforce();
        config.curation.min_release_age = Some("1h".to_string());
        config.curation.npm.min_release_age = Some("3d".to_string());
        config.curation.cpan.min_release_age = Some("3d".to_string());
        config.curation.pypi.min_release_age = Some("1d".to_string());
        let two_hours = 2 * 3_600;
        assert!(blocked(&config, RegistryType::Npm, two_hours));
        assert!(blocked(&config, RegistryType::Cpan, two_hours));
        assert!(blocked(&config, RegistryType::PyPI, two_hours));
        assert!(!blocked(&config, RegistryType::PyPI, 2 * 86_400));
        assert!(!blocked(&config, RegistryType::Cargo, two_hours));
        assert!(blocked(&config, RegistryType::Cargo, 1_800));
    }

    /// In enforce mode an unparsable per-registry value refuses the build and
    /// names the value, as an unparsable global one does — it is never dropped.
    #[test]
    fn enforce_rejects_an_unparsable_per_registry_min_release_age() {
        // With a global value and without one: the per-registry value is read either way.
        for global in [Some("7d"), None] {
            let mut config = enforce();
            config.curation.min_release_age = global.map(str::to_string);
            config.curation.npm.min_release_age = Some("3x".to_string());
            let err = build_curation_engine(&config).err().unwrap_or_else(|| {
                panic!("global {global:?}: an unparsable value must refuse the build")
            });
            assert!(err.contains("curation.npm.min_release_age"), "{err}");
            assert!(err.contains("3x"), "{err}");
        }
    }

    /// The line a reload logs about keys it leaves for a restart, if it logs one.
    fn restart_warning(log: &str) -> Option<&str> {
        log.lines()
            .find(|line| line.contains("WARN") && line.contains("restart"))
    }

    /// A reload does not apply the quarantine: the handlers read it from the
    /// configuration NORA started with. A SIGHUP that changes it says so, naming
    /// each changed key, the global ones and a registry's own, and only those.
    #[tokio::test]
    async fn a_reload_that_changes_the_quarantine_warns_it_waits_for_a_restart() {
        use crate::digest_quarantine::QuarantineMode;
        let ctx = crate::test_helpers::create_test_context_with_config(
            crate::test_helpers::quarantine_7d,
        );
        let (log, _capture) = crate::test_helpers::LogCapture::start();
        crate::test_helpers::reload_curation(&ctx, |config| {
            config.curation.quarantine_ttl = Some("14d".to_string());
            config.curation.npm.quarantine = Some(QuarantineMode::Observe);
            config.curation.pub_dart.quarantine_ttl = Some("1d".to_string());
        });

        let text = log.text();
        let warning = restart_warning(&text)
            .unwrap_or_else(|| panic!("no restart warning after a quarantine change:\n{text}"));
        for key in [
            "curation.quarantine_ttl",
            "curation.npm.quarantine",
            "curation.pub.quarantine_ttl",
        ] {
            assert!(warning.contains(&format!("\"{key}\"")), "{key}: {warning}");
        }
        for unchanged in ["curation.quarantine", "curation.npm.quarantine_ttl"] {
            assert!(
                !warning.contains(&format!("\"{unchanged}\"")),
                "{unchanged} did not change: {warning}"
            );
        }
    }

    /// `min_release_age`, global or a registry's own, is in the engine a reload
    /// builds: a SIGHUP that changes only it applies it and warns of no restart.
    #[tokio::test]
    async fn a_reload_that_changes_only_the_release_age_warns_of_no_restart() {
        let ctx = crate::test_helpers::create_test_context_with_config(
            crate::test_helpers::quarantine_7d,
        );
        let npm = crate::curation::RegistryType::Npm;
        assert!(!ctx.state.curation().curation_engine.reads_release_date(npm));
        let (log, _capture) = crate::test_helpers::LogCapture::start();
        crate::test_helpers::reload_curation(&ctx, |config| {
            config.curation.min_release_age = Some("3d".to_string());
            config.curation.npm.min_release_age = Some("1d".to_string());
        });

        let text = log.text();
        assert_eq!(restart_warning(&text), None, "{text}");
        assert!(
            ctx.state.curation().curation_engine.reads_release_date(npm),
            "the reload did not install the release-age rule"
        );
    }

    /// The settings a reload leaves for a restart, decided from the two configurations alone:
    /// a quarantine key set, changed or removed — globally and in each registry's own
    /// section — is named, by the key config.toml spells it with; an unchanged one, and every
    /// key a reload applies (the engine's and the bypass token), is not.
    #[test]
    fn a_reload_names_each_quarantine_setting_it_leaves_for_a_restart() {
        use crate::curation::RegistryType;
        let curation = |text: &str| {
            toml::from_str::<Config>(text)
                .unwrap_or_else(|e| panic!("{text}: {e}"))
                .curation
        };
        let unapplied = |started: &str, loaded: &str| {
            super::HeldQuarantine::of(&curation(started)).unapplied(&curation(loaded))
        };
        let none: Vec<String> = Vec::new();
        let plain = "[curation]\nmode = \"enforce\"\n";
        let set = format!("{plain}quarantine = \"enforce\"\nquarantine_ttl = \"7d\"\n");
        let other = format!("{plain}quarantine = \"observe\"\nquarantine_ttl = \"3d\"\n");
        let both = ["curation.quarantine", "curation.quarantine_ttl"];
        for (started, loaded, want, row) in [
            (plain, plain.to_string(), none.clone(), "global: neither"),
            (&set, set.clone(), none.clone(), "global: unchanged"),
            (plain, set.clone(), both.map(String::from).to_vec(), "global: set"),
            (&set, plain.to_string(), both.map(String::from).to_vec(), "global: removed"),
            (&set, other.clone(), both.map(String::from).to_vec(), "global: changed"),
            (
                &set,
                format!("{plain}quarantine = \"enforce\"\n"),
                vec!["curation.quarantine_ttl".to_string()],
                "global: ttl removed alone",
            ),
            (
                plain,
                "[curation]\nmode = \"audit\"\nallowlist_path = \"a.json\"\nblocklist_path = \"b.json\"\n\
                 require_integrity = true\ninternal_namespaces = [\"corp/*\"]\nmin_release_age = \"1d\"\n\
                 [curation.npm]\nmin_release_age = \"2d\"\n"
                    .to_string(),
                none.clone(),
                "keys a reload applies",
            ),
        ] {
            assert_eq!(unapplied(started, &loaded), want, "{row}");
        }
        for &rt in RegistryType::all() {
            if curation(plain).registry_override(rt).is_none() {
                continue;
            }
            let own = |body: &str| format!("{plain}[curation.{rt}]\n{body}");
            let set = own("quarantine = \"enforce\"\nquarantine_ttl = \"7d\"\n");
            let other = own("quarantine = \"off\"\nquarantine_ttl = \"1d\"\n");
            let keys = vec![
                format!("curation.{rt}.quarantine"),
                format!("curation.{rt}.quarantine_ttl"),
            ];
            for (started, loaded, want, row) in [
                (set.clone(), set.clone(), none.clone(), "unchanged"),
                (plain.to_string(), set.clone(), keys.clone(), "set"),
                (set.clone(), plain.to_string(), keys.clone(), "removed"),
                (set.clone(), other.clone(), keys.clone(), "changed"),
                (
                    set.clone(),
                    own("quarantine = \"enforce\"\n"),
                    vec![format!("curation.{rt}.quarantine_ttl")],
                    "ttl removed alone",
                ),
            ] {
                assert_eq!(unapplied(&started, &loaded), want, "{rt}: {row}");
            }
        }
    }

    /// What a SIGHUP installs is the engine of the file it reads: a release-age rule the file
    /// brings in applies from then on, one the file drops no longer does, and a file that does
    /// not load leaves the running engine in place.
    #[test]
    fn a_reload_installs_the_engine_of_the_file_it_reads() {
        use crate::curation::RegistryType;
        let slot = arc_swap::ArcSwap::from_pointee(super::ReloadableConfig {
            curation_engine: build_curation_engine(&enforce()).unwrap(),
            bypass_token: None,
            loaded_at: 0,
        });
        let reads = |slot: &arc_swap::ArcSwap<super::ReloadableConfig>| {
            RegistryType::all()
                .iter()
                .filter(|&&rt| slot.load().curation_engine.reads_release_date(rt))
                .count()
        };
        let all = RegistryType::all().len();
        let held = super::HeldQuarantine::of(&enforce().curation);
        assert_eq!(reads(&slot), 0, "started without a release-age rule");
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let file = Some(path.to_string_lossy().into_owned());
        // The reload applies the env overrides, so no other test may change them meanwhile.
        let _lock = crate::test_env::env_lock();
        for (text, loads, want, why) in [
            (
                "[curation]\nmode = \"enforce\"\nquarantine = \"observe\"\nmin_release_age = \"1h\"\n",
                true,
                all,
                "brought in",
            ),
            (
                "[curation]\nmode = \"enforce\"\nquarantine = \"observe\"\n",
                true,
                0,
                "dropped",
            ),
            (
                "[curation]\nmode = \"enforce\"\nquarantine = \"observe\"\n[curation.npm]\nmin_release_age = \"1h\"\n",
                true,
                1,
                "npm's own",
            ),
            (
                "[curation\nmode = \"enforce\"\n",
                false,
                1,
                "a file that does not parse keeps npm's",
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            let reloaded = super::reload_curation(&slot, &held, &[], file.clone());
            assert_eq!(reloaded.is_ok(), loads, "{why}: {reloaded:?}");
            assert_eq!(reads(&slot), want, "{why}");
        }
        assert!(slot
            .load()
            .curation_engine
            .reads_release_date(RegistryType::Npm));
    }
}

/// the production stack is `request_layers` plus exactly metrics and
/// reject_null_bytes outside it (white list), and the test router builds its layers only
/// through `request_layers`. Needles are built at run time so this text does not match.
#[cfg(test)]
mod middleware_stack_whitelist {
    fn squash(s: &str) -> String {
        s.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .flat_map(|l| l.chars())
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    #[test]
    fn the_test_router_builds_its_layers_only_through_request_layers() {
        let code = squash(include_str!("test_helpers.rs"));
        assert!(code.contains(&["crate::request_layers", "(routes,&state)"].concat()));
        assert_eq!(code.matches(&["from_fn", ""].concat()).count(), 0);
        assert_eq!(
            code.matches(&[".layer", "("].concat()).count(),
            1,
            "only DefaultBodyLimit"
        );
    }
}

#[cfg(test)]
mod cleanup_pass_tests {
    //! A scheduled GC or retention pass that takes files out of the store marks the
    //! repository indexes stale: the dashboard counts what is there after the pass.
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn locks() -> PublishLocks {
        PublishLocks::process_local()
    }

    /// `n` proxy-cached rpm files of 100 bytes, the first one the oldest.
    async fn rpm_cache(data: &Path, n: u32) -> Storage {
        let storage = Storage::new_local(data.to_str().unwrap());
        for i in 0..n {
            let key = format!("rpm/repo/Packages/{i}-1.0.rpm");
            storage.put(&key, &[0u8; 100]).await.unwrap();
            std::fs::File::options()
                .write(true)
                .open(data.join(&key))
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000 + u64::from(i) * 1000))
                .unwrap();
        }
        storage
    }

    async fn counted(index: &RepoIndex, storage: &Storage, registry: &str) -> usize {
        index
            .get(registry, storage)
            .await
            .iter()
            .map(|r| r.versions)
            .sum()
    }

    #[tokio::test]
    async fn a_gc_pass_that_evicts_marks_the_index_stale() {
        let dir = tempfile::tempdir().unwrap();
        let storage = rpm_cache(dir.path(), 5).await;
        let index = RepoIndex::new();
        assert_eq!(counted(&index, &storage, "rpm").await, 5);
        let result = gc_pass(&storage, &locks(), &index, false, 0, false, 300).await;
        assert_eq!(result.proxy_cache_eviction.evicted_files, 2);
        assert_eq!(counted(&index, &storage, "rpm").await, 3);
    }

    #[tokio::test]
    async fn a_dry_gc_pass_leaves_the_store_and_its_counts() {
        let dir = tempfile::tempdir().unwrap();
        let storage = rpm_cache(dir.path(), 5).await;
        let index = RepoIndex::new();
        assert_eq!(counted(&index, &storage, "rpm").await, 5);
        let result = gc_pass(&storage, &locks(), &index, true, 0, false, 300).await;
        assert_eq!(
            result.proxy_cache_eviction.evicted_files, 2,
            "what would go"
        );
        assert!(storage.get("rpm/repo/Packages/0-1.0.rpm").await.is_ok());
        assert_eq!(counted(&index, &storage, "rpm").await, 5);
    }

    #[tokio::test]
    async fn a_retention_pass_that_deletes_marks_the_index_stale() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, rules) = go_versions(dir.path()).await;
        let index = RepoIndex::new();
        let before = counted(&index, &storage, "go").await;
        assert!(before >= 3, "{before}");
        let audit = AuditLog::new(
            dir.path().to_str().unwrap(),
            audit::AuditMode::Off,
            supervise::recorded_exit(),
        );
        let result = retention_pass(
            &storage,
            &locks(),
            &index,
            None,
            retention::RetentionRun {
                rules: &rules,
                dry_run: false,
                raw_proxies: &std::collections::BTreeMap::new(),
            },
            &audit,
        )
        .await;
        assert_eq!(result.planned, 2);
        let after = counted(&index, &storage, "go").await;
        assert_eq!(
            after,
            before / 3,
            "one version of three left: {before} -> {after}"
        );
    }

    /// Three go module versions and a `keep_last = 1` rule: a pass finds two to delete.
    async fn go_versions(data: &Path) -> (Storage, Vec<config::RetentionRule>) {
        let storage = Storage::new_local(data.to_str().unwrap());
        for ver in ["v1.0.0", "v2.0.0", "v3.0.0"] {
            for ext in ["info", "mod", "zip"] {
                let key = format!("go/github.com/user/repo/@v/{ver}.{ext}");
                storage.put(&key, b"x").await.unwrap();
            }
        }
        let rules = vec![config::RetentionRule {
            registry: "go".to_string(),
            name_glob: None,
            keep_last: Some(1),
            older_than_days: None,
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
        }];
        (storage, rules)
    }

    /// The actions a retention pass wrote to `audit.jsonl` under `audit_dir`.
    async fn audited_actions(
        storage: &Storage,
        rules: &[config::RetentionRule],
        dry_run: bool,
        audit_dir: &Path,
    ) -> Vec<String> {
        let audit = AuditLog::new(
            audit_dir.to_str().unwrap(),
            audit::AuditMode::File,
            supervise::recorded_exit(),
        );
        let result = retention_pass(
            storage,
            &locks(),
            &RepoIndex::new(),
            None,
            retention::RetentionRun {
                rules,
                dry_run,
                raw_proxies: &std::collections::BTreeMap::new(),
            },
            &audit,
        )
        .await;
        assert_eq!(result.planned, 2, "two of three versions are due");
        let path = audit.path().clone();
        audit.shutdown().await;
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                format!(
                    "{} {}",
                    entry["action"].as_str().unwrap(),
                    entry["detail"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn a_dry_retention_pass_is_not_audited_as_applied() {
        let data = tempfile::tempdir().unwrap();
        let audit_dir = tempfile::tempdir().unwrap();
        let (storage, rules) = go_versions(data.path()).await;
        let actions = audited_actions(&storage, &rules, true, audit_dir.path()).await;
        assert_eq!(actions.len(), 1, "{actions:?}");
        assert!(
            actions[0].starts_with("retention-dry-run would_free_bytes="),
            "{actions:?}"
        );
        assert!(
            !actions[0].contains("bytes_freed") && !actions[0].contains("keys="),
            "{actions:?}"
        );
        assert!(
            storage
                .get("go/github.com/user/repo/@v/v1.0.0.zip")
                .await
                .is_ok(),
            "a dry run deletes nothing"
        );
    }

    #[tokio::test]
    async fn an_applied_retention_pass_is_audited_as_applied() {
        let data = tempfile::tempdir().unwrap();
        let audit_dir = tempfile::tempdir().unwrap();
        let (storage, rules) = go_versions(data.path()).await;
        let actions = audited_actions(&storage, &rules, false, audit_dir.path()).await;
        assert_eq!(actions.len(), 1, "{actions:?}");
        assert!(
            actions[0].starts_with("retention-apply keys=6 bytes_freed="),
            "{actions:?}"
        );
        assert!(storage
            .get("go/github.com/user/repo/@v/v1.0.0.zip")
            .await
            .is_err());
    }

    #[test]
    fn the_gc_done_line_names_the_proxy_cache_evictions_apart_from_the_orphans() {
        let result = gc::GcResult {
            total_candidates: 10,
            orphaned: 3,
            deleted: 2,
            bytes_freed: 700,
            orphan_keys: Vec::new(),
            duration_secs: 0.5,
            uncovered: Vec::new(),
            metadata_phantoms_removed: 1,
            skipped_recent: 1,
            stat_failures: 0,
            docker_mark_failed: false,
            proxy_cache_eviction: gc::ProxyCacheEviction {
                total_bytes: 9_000,
                evicted_files: 5,
                bytes_freed: 4_096,
                skipped: None,
            },
            phases: Vec::new(),
            uncounted: Vec::new(),
        };
        let line = gc_done_line(&result, false);
        assert!(
            line.contains("3 orphans (2 deleted, 700 bytes freed)"),
            "{line}"
        );
        assert!(
            line.contains("5 evicted from the proxy cache (4096 bytes freed)"),
            "{line}"
        );
        // A dry pass freed nothing: the line says what an applied pass would.
        let dry = gc_done_line(&result, true);
        assert!(dry.contains("dry run"), "{dry}");
        assert!(dry.contains("700 bytes would be freed"), "{dry}");
        assert!(
            dry.contains("5 would be evicted from the proxy cache (4096 bytes)"),
            "{dry}"
        );
        assert!(
            !dry.contains("deleted") && !dry.contains("bytes freed"),
            "{dry}"
        );
    }

    /// The scheduler says whether a pass checked everything: a skipped phase makes it
    /// "incomplete", names the phase and why; a report prefix it could not count is named.
    #[test]
    fn the_gc_done_line_says_incomplete_and_names_skipped_phases() {
        let mut result = gc::GcResult {
            total_candidates: 0,
            orphaned: 0,
            deleted: 0,
            bytes_freed: 0,
            orphan_keys: Vec::new(),
            duration_secs: 0.1,
            uncovered: Vec::new(),
            metadata_phantoms_removed: 0,
            skipped_recent: 0,
            stat_failures: 0,
            docker_mark_failed: false,
            proxy_cache_eviction: gc::ProxyCacheEviction::default(),
            phases: vec![gc::PhaseOutcome {
                phase: "proxy-cache",
                skipped: Some(gc::PhaseSkip::Disabled),
            }],
            uncounted: Vec::new(),
        };
        let clean = gc_done_line(&result, false);
        assert!(clean.starts_with("GC scheduler: complete in"), "{clean}");
        assert!(!clean.contains("other phases"), "{clean}");
        assert!(!clean.contains("skipped:"), "{clean}");

        result.phases.push(gc::PhaseOutcome {
            phase: "cargo",
            skipped: Some(gc::PhaseSkip::Listing {
                prefix: "cargo/".to_string(),
                detail: "the store directory cargo/index could not be read".to_string(),
            }),
        });
        result.uncounted.push("raw/".to_string());
        for dry_run in [false, true] {
            let line = gc_done_line(&result, dry_run);
            assert!(line.contains("incomplete in"), "{line}");
            assert!(
                line.contains("skipping a phase does not undo what the other phases changed"),
                "{line}"
            );
            assert!(
                line.contains("skipped: cargo (listing cargo/ failed"),
                "{line}"
            );
            assert!(
                line.contains("not counted (listing failed): raw/"),
                "{line}"
            );
        }
    }

    /// A registry skipped by a late recheck, after a version of it was deleted: the summary does
    /// not say nothing of it was planned or deleted, only that nothing more was from the failure.
    #[test]
    fn a_registry_skipped_after_a_deletion_is_not_reported_untouched() {
        let result = retention::RetentionResult {
            planned: 1,
            deleted_keys: 2,
            bytes_freed: 10,
            duration_secs: 0.1,
            plans: Vec::new(),
            skipped: vec![retention::Skipped::Registry(
                registry_type::RegistryType::Maven,
                retention::ListingFailed {
                    prefix: "maven/g/a/2.0/".to_string(),
                    detail: "the store directory maven/g/a/2.0 could not be read".to_string(),
                },
            )],
            failures: Vec::new(),
        };
        let lines = retention_skipped_lines(&result).join("\n");
        assert!(!lines.contains("nothing of them planned"), "{lines}");
        assert!(lines.contains("from the failure on"), "{lines}");
    }

    /// The retention scheduler's line and the CLI's lines name both kinds of skip: a registry a
    /// listing of which failed, with why, and the versions of unknown age, by rule. A clean pass
    /// says complete, and the CLI prints both counts at zero.
    #[test]
    fn retention_lines_name_both_kinds_of_skip() {
        let mut result = retention::RetentionResult {
            planned: 2,
            deleted_keys: 3,
            bytes_freed: 40,
            duration_secs: 0.5,
            plans: Vec::new(),
            skipped: Vec::new(),
            failures: Vec::new(),
        };
        let (complete, clean) = retention_done_line(&result);
        assert!(complete, "{clean}");
        assert!(
            clean.starts_with("Retention scheduler: complete in"),
            "{clean}"
        );
        assert!(!clean.contains("skipped"), "{clean}");
        let lines = retention_skipped_lines(&result);
        assert!(
            lines.iter().any(|l| l.contains("Registries skipped: 0")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Versions skipped:   0")),
            "{lines:?}"
        );

        result.skipped = vec![
            retention::Skipped::Registry(
                registry_type::RegistryType::Go,
                retention::ListingFailed {
                    prefix: "go/".to_string(),
                    detail: "the store directory go/m could not be read".to_string(),
                },
            ),
            retention::Skipped::Version(retention::SkippedVersion {
                group: "docker:app".to_string(),
                version: "v1".to_string(),
                rule: "docker".to_string(),
            }),
        ];
        let (complete, line) = retention_done_line(&result);
        assert!(!complete, "{line}");
        assert!(
            line.starts_with("Retention scheduler: incomplete in"),
            "{line}"
        );
        assert!(line.contains("go (listing go/ failed"), "{line}");
        assert!(line.contains("1 versions (age unknown"), "{line}");
        let lines = retention_skipped_lines(&result).join("\n");
        for says in [
            "Registries skipped: 1",
            "Versions skipped:   1",
            "registry `go`",
            "listing go/ failed",
            "rule `docker`",
            "docker:app v1",
        ] {
            assert!(lines.contains(says), "lacks {says:?}:\n{lines}");
        }
    }

    #[test]
    fn failures_reach_the_scheduler_line_and_the_audit_detail() {
        let result = retention::RetentionResult {
            planned: 1,
            deleted_keys: 2,
            bytes_freed: 10,
            duration_secs: 0.1,
            plans: Vec::new(),
            skipped: Vec::new(),
            failures: vec![
                retention::Failure {
                    registry: RegistryType::Raw,
                    step: retention::FailedStep::Delete {
                        name: "tree".to_string(),
                        version: "v1".to_string(),
                        key: "raw/tree/v1/a.txt".to_string(),
                    },
                    error: "connection reset".to_string(),
                },
                retention::Failure {
                    registry: RegistryType::Rpm,
                    step: retention::FailedStep::Rebuild {
                        repo: "prod".to_string(),
                    },
                    error: "write repomd.xml: connection reset".to_string(),
                },
            ],
        };
        let (complete, line) = retention_done_line(&result);
        assert!(!complete, "{line}");
        for says in [
            "delete of raw:tree v1 at raw/tree/v1/a.txt: connection reset",
            "index rebuild of rpm/prod (run -/reindex): write repomd.xml: connection reset",
        ] {
            assert!(line.contains(says), "lacks {says:?}: {line}");
        }
        assert!(!line.contains("skipped"), "{line}");
        assert_eq!(
            retention_applied_detail(&result),
            "keys=2 bytes_freed=10 duration=0.1s delete_failed=raw:tree@v1 rebuild_failed=rpm/prod"
        );
    }

    /// The coverage note names the enabled registries no rule names, from the config: none
    /// that is disabled, none a rule names, and nothing when a `*` rule covers them all.
    #[test]
    fn the_retention_coverage_note_names_enabled_registries_without_a_rule() {
        let rule = |registry: &str| config::RetentionRule {
            registry: registry.into(),
            name_glob: None,
            keep_last: Some(1),
            older_than_days: None,
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
        };
        let enabled: HashSet<RegistryType> =
            [RegistryType::Maven, RegistryType::PyPI, RegistryType::Raw]
                .into_iter()
                .collect();
        let note = retention_coverage_note(&enabled, &[rule("maven")]).unwrap();
        assert!(note.contains("pypi") && note.contains("raw"), "{note}");
        assert!(
            !note.contains("maven") && !note.contains("docker"),
            "{note}"
        );
        assert!(retention_coverage_note(&enabled, &[rule("*")]).is_none());
        assert!(
            retention_coverage_note(&enabled, &[rule("maven"), rule("pypi"), rule("raw")])
                .is_none()
        );
    }

    fn artifacts_gauge(rt: RegistryType) -> i64 {
        metrics::ARTIFACTS_TOTAL
            .with_label_values(&[rt.as_str()])
            .get()
    }

    fn bytes_gauge(rt: RegistryType) -> i64 {
        metrics::STORAGE_BYTES
            .with_label_values(&[rt.as_str()])
            .get()
    }

    /// The only test that sets the per-registry gauges: they are process-wide.
    #[tokio::test]
    async fn the_artifact_gauges_follow_the_store_without_a_read_of_the_ui() {
        let (storage, ops) = test_helpers::op_counting_storage();
        // Five proxy-cached rpm repositories of one 100-byte file each, and go data
        // of a registry that is not enabled.
        for i in 0..5 {
            storage
                .put(&format!("rpm/repo{i}/Packages/{i}-1.0.rpm"), &[0u8; 100])
                .await
                .unwrap();
        }
        storage
            .put("go/github.com/user/repo/@v/v1.0.0.zip", b"x")
            .await
            .unwrap();
        let enabled: HashSet<RegistryType> = [RegistryType::Rpm].into_iter().collect();
        // A fresh process: nothing has read the index yet.
        let index = RepoIndex::new();

        ops.reset();
        refresh_artifact_gauges(&index, &storage, &enabled).await;
        assert_eq!(
            artifacts_gauge(RegistryType::Rpm),
            5,
            "first tick after a restart"
        );
        assert_eq!(bytes_gauge(RegistryType::Rpm), 500);
        assert_eq!(
            ops.snapshot(),
            [("list_with_meta", 1)].into_iter().collect(),
            "one listing, of the enabled registry only"
        );

        ops.reset();
        refresh_artifact_gauges(&index, &storage, &enabled).await;
        assert_eq!(
            ops.total(),
            0,
            "nothing changed: no storage round-trip, {:?}",
            ops.snapshot()
        );
        assert_eq!(artifacts_gauge(RegistryType::Rpm), 5);

        // A write marks its registry stale, as every handler does.
        storage
            .put("rpm/repo5/Packages/5-1.0.rpm", &[0u8; 100])
            .await
            .unwrap();
        index.invalidate("rpm");
        refresh_artifact_gauges(&index, &storage, &enabled).await;
        assert_eq!(
            artifacts_gauge(RegistryType::Rpm),
            6,
            "the tick after a write"
        );
        assert_eq!(bytes_gauge(RegistryType::Rpm), 600);

        // A GC pass evicts the proxy cache down to 300 bytes.
        let result = gc_pass(&storage, &locks(), &index, false, 0, false, 300).await;
        assert_eq!(result.proxy_cache_eviction.evicted_files, 3);
        refresh_artifact_gauges(&index, &storage, &enabled).await;
        assert_eq!(
            artifacts_gauge(RegistryType::Rpm),
            3,
            "the tick after a GC pass"
        );
        assert_eq!(bytes_gauge(RegistryType::Rpm), 300);
    }
}

/// The cargo name records (`-` and `_` name one crate) of a store from an older release are written
/// before the server listens: a request before them would reach the upstream for another spelling of
/// a published crate, and a publish of it would pass. Needles are built at run time so this text
/// does not match.
#[cfg(test)]
mod cargo_name_records_before_listening {
    fn squash(s: &str) -> String {
        s.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .flat_map(|l| l.chars())
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    /// Whether `run_server` rebuilds the records, awaited, before it binds the listener.
    fn rebuilt_before_binding(code: &str) -> bool {
        let code = squash(code);
        let Some(start) = code.find(&["async", "fnrun_server("].concat()) else {
            return false;
        };
        let body = &code[start..];
        let rebuild =
            body.find(&["registry::rebuild_cargo_name_records", "(&state.storage))"].concat());
        let bind = body.find(&["letlistener=bind_listener", "(&state.config.server.host"].concat());
        matches!((rebuild, bind), (Some(r), Some(b)) if r < b)
    }

    #[test]
    fn the_records_are_rebuilt_before_the_listener_binds() {
        assert!(rebuilt_before_binding(include_str!("main.rs")));
    }

    // Controls: without the call, or with it after the bind, the check refuses.
    #[test]
    fn the_check_refuses_a_missing_or_late_rebuild() {
        let src = include_str!("main.rs");
        let call = ["registry::rebuild_cargo_name_records", "(&state.storage)"].concat();
        let missing = src.replace(&call, "std::future::ready(())");
        assert!(!rebuilt_before_binding(&missing));
        let bound = [".expect(\"Failed to", " bind\");"].concat();
        let at = missing.find(&bound).unwrap() + bound.len();
        let late = format!(
            "{}\n    let _ = {call});\n{}",
            &missing[..at],
            &missing[at..]
        );
        assert!(!rebuilt_before_binding(&late));
    }
}

#[cfg(test)]
mod unanswered_cache_write_tests {
    use crate::test_helpers::*;
    use axum::body::Bytes;

    /// A proxied answer is not cached when the store left the request unanswered: no write
    /// is spawned to wait behind it (#1182). The control: the same call caches when the
    /// store answered.
    #[tokio::test]
    async fn a_request_the_store_left_unanswered_caches_nothing() {
        let (storage, counts) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        let ((), _) = crate::storage::answer::scope(async {
            crate::storage::answer::note_unanswered();
            ctx.state.spawn_cache(
                "maven",
                "maven/a/1/a-1.jar".into(),
                Bytes::from_static(b"A"),
            );
            ctx.state.spawn_cache_immutable(
                "maven",
                "maven/b/1/b-1.jar".into(),
                Bytes::from_static(b"B"),
            );
        })
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(counts.snapshot().get("put").copied().unwrap_or(0), 0);

        let ((), _) = crate::storage::answer::scope(async {
            ctx.state.spawn_cache(
                "maven",
                "maven/c/1/c-1.jar".into(),
                Bytes::from_static(b"C"),
            );
        })
        .await;
        for _ in 0..200 {
            if counts.snapshot().get("put").copied().unwrap_or(0) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(counts.snapshot().get("put").copied().unwrap_or(0), 1);
    }
}

/// #796: the publish lock's second half — the same key in two processes.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod publish_lock_volume_tests {
    use super::*;

    /// The publish path takes the key's `flock` on the volume, so a peer process cannot reach
    /// the same key while this one holds it. Two registries stand in for two processes: a lock
    /// is refcounted within one.
    #[tokio::test]
    async fn a_publish_lock_is_taken_on_the_volume() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = "npm/left-pad/metadata.json";
        let name = coordination::publish_lock_name(key);

        let a_volume = coordination::FilesystemLocks::open(dir.path()).unwrap();
        let b_volume = coordination::FilesystemLocks::open(dir.path()).unwrap();
        let a = PublishLocks::on_volume(Arc::clone(&a_volume));
        let b = PublishLocks::on_volume(Arc::clone(&b_volume));

        assert!(
            b_volume.try_exclusive(&name).unwrap().is_some(),
            "nothing holds the key yet"
        );
        let a_slot = a.slot(key);
        let held = a_slot.lock().await;
        assert!(
            b_volume.try_exclusive(&name).unwrap().is_none(),
            "the key's volume lock must be held for as long as the guard lives"
        );
        drop(held);
        assert!(
            b_volume.try_exclusive(&name).unwrap().is_some(),
            "dropping the guard must release it"
        );

        // The other replica's own handle is unaffected: it takes the lock through its slot.
        let b_slot = b.slot(key);
        drop(b_slot.lock().await);
    }

    /// One path takes a key's lock twice: a handler holds the publish lock and the storage's
    /// commit lock takes it again inside the write. Through one shared registry the second hold
    /// must not block against the first, or every coordinated write would stall for the whole
    /// timeout. A second map over a *different* registry still sees the lock as taken.
    #[tokio::test]
    async fn a_nested_hold_through_a_second_map_shares_the_volume_lock() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = "npm/left-pad/versions/1.0.0.json";
        let volume = coordination::FilesystemLocks::open(dir.path()).unwrap();
        // AppState's publish locks and the local backend's commit locks: one process, two maps.
        let handler = PublishLocks::on_volume(Arc::clone(&volume));
        let commit = PublishLocks::on_volume(Arc::clone(&volume));
        let observer = coordination::FilesystemLocks::open(dir.path()).unwrap();
        let name = coordination::publish_lock_name(key);

        let handler_slot = handler.slot(key);
        let held = handler_slot.lock().await;
        let commit_slot = commit.slot(key);
        let nested = tokio::time::timeout(std::time::Duration::from_secs(5), commit_slot.lock())
            .await
            .expect("a nested hold in the same process must not wait for the volume lock");
        assert!(
            observer.try_exclusive(&name).unwrap().is_none(),
            "the nested hold still excludes another process"
        );
        drop(nested);
        assert!(
            observer.try_exclusive(&name).unwrap().is_none(),
            "the outer hold still stands"
        );
        drop(held);
        assert!(observer.try_exclusive(&name).unwrap().is_some());
    }

    /// The one-server shape takes no volume lock at all: nothing appears on disk.
    #[tokio::test]
    async fn a_process_local_publish_lock_never_touches_the_volume() {
        let dir = tempfile::TempDir::new().unwrap();
        let locks = PublishLocks::process_local();
        let slot = locks.slot("docker/x/blobs/sha256:00");
        let held = slot.lock().await;
        drop(held);
        assert!(
            locks.has_lock("docker/x/blobs/sha256:00"),
            "the slot stays in the map until it is pruned"
        );
        assert!(
            !dir.path().join(crate::validation::LOCK_DIR).exists(),
            "a process-local lock must not create the lock directory"
        );
    }
}
