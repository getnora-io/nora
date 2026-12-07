// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! In-memory repository index with lazy rebuild on invalidation.
//!
//! Design:
//! - Rebuild happens ONLY on write operations, not TTL
//! - Double-checked locking prevents duplicate rebuilds
//! - Arc<Vec> for zero-cost reads
//! - Single rebuild at a time per registry (rebuild_lock)

use crate::registry_type::RegistryType;
use crate::storage::{FileMeta, Storage};
use crate::ui::components::format_timestamp;
use crate::validation::ends_with_ci;
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;
use tracing::info;

/// Repository info for UI display
#[derive(Debug, Clone, Serialize, Default)]
pub struct RepoInfo {
    pub name: String,
    pub versions: usize,
    pub size: u64,
    pub updated: String,
    /// True for root-level files in raw storage (not directories)
    #[serde(default)]
    pub is_file: bool,
    /// Newest modification time (epoch seconds) behind `updated`, so a page that folds
    /// entries together can take the newest of them (#1216).
    #[serde(skip)]
    pub modified: u64,
}

/// Index for a single registry type
///
/// Every invalidation moves `generation` on; a rebuild records the generation it starts from
/// and, once stored, marks the index as built up to that one. An invalidation that lands while
/// a rebuild is listing storage leaves the index dirty, so the next read rebuilds again instead
/// of keeping a listing taken before the write.
pub struct RegistryIndex {
    data: RwLock<Arc<Vec<RepoInfo>>>,
    generation: AtomicU64,
    built: AtomicU64,
    rebuild_lock: AsyncMutex<()>,
}

impl RegistryIndex {
    pub fn new() -> Self {
        Self {
            data: RwLock::new(Arc::new(Vec::new())),
            generation: AtomicU64::new(1),
            built: AtomicU64::new(0),
            rebuild_lock: AsyncMutex::new(()),
        }
    }

    /// Mark index as needing rebuild
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    fn is_dirty(&self) -> bool {
        self.built.load(Ordering::Acquire) != self.generation.load(Ordering::Acquire)
    }

    /// The generation a rebuild covers: read before it lists storage.
    fn rebuild_from(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn get_cached(&self) -> Arc<Vec<RepoInfo>> {
        Arc::clone(&self.data.read())
    }

    /// Store a rebuild that listed storage after `from` was read: the index is clean only if
    /// nothing invalidated it since.
    fn set(&self, data: Vec<RepoInfo>, from: u64) {
        *self.data.write() = Arc::new(data);
        // Rebuilds are serialized by `rebuild_lock`, so `from` never goes back.
        self.built.store(from, Ordering::Release);
    }

    pub fn count(&self) -> usize {
        // A directory that holds only generated metadata/sidecars — e.g. Maven's
        // artifact-level `maven-metadata.xml`, which lands in the parent dir of
        // the version dirs — materialises as a RepoInfo with zero versions. It
        // is not a repository, so it must not inflate the per-registry count
        // that `/api/ui/stats` and `nora_artifacts_total` report (it would show
        // maven:2 for a single pushed jar). Size is unaffected: `total_size`
        // sums every bucket, so `storage_bytes` stays == on-disk `du`.
        self.data.read().iter().filter(|r| r.versions > 0).count()
    }

    /// Sum of artifact bytes in this registry's cached index (no rebuild).
    pub fn total_size(&self) -> u64 {
        self.data.read().iter().map(|r| r.size).sum()
    }
}

impl Default for RegistryIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// Main repository index for all registries
pub struct RepoIndex {
    indexes: HashMap<RegistryType, RegistryIndex>,
    /// The NuGet packages NORA hosts (imported), by lowercase id, with the versions their
    /// records list: rebuilt with the NuGet index, from one listing of the records, so search
    /// does not list every package's records on each request. `None` until a rebuild has
    /// listed them, and again when the last rebuild could not: which ids are NORA's own is
    /// then not known, and search does not guess it from an older listing.
    nuget_hosted: RwLock<Option<Arc<HashMap<String, Vec<String>>>>>,
    /// Epoch-seconds of the last accepted admin reindex (0 = never). Used to
    /// debounce operator-triggered reindex so a tight `reindex + read` loop
    /// cannot amplify into repeated full-storage scans (see `try_accept_reindex`).
    last_reindex: AtomicU64,
}

impl RepoIndex {
    pub fn new() -> Self {
        let mut indexes = HashMap::new();
        for rt in RegistryType::all() {
            indexes.insert(*rt, RegistryIndex::new());
        }
        Self {
            indexes,
            nuget_hosted: RwLock::new(None),
            last_reindex: AtomicU64::new(0),
        }
    }

    /// Invalidate a specific registry index
    pub fn invalidate(&self, registry: &str) {
        if let Some(rt) = RegistryType::from_str_opt(registry) {
            if let Some(idx) = self.indexes.get(&rt) {
                idx.invalidate();
            }
        }
    }

    /// Invalidate every registry index so each rebuilds from storage on next read.
    /// Backs the admin reindex endpoint for the "rescan all paths" case.
    pub fn invalidate_all(&self) {
        for idx in self.indexes.values() {
            idx.invalidate();
        }
    }

    /// Debounce gate for operator-triggered reindex. Returns `Ok(())` and records
    /// `now_epoch` if at least `min_interval` seconds have passed since the last
    /// accepted reindex; otherwise returns `Err(retry_after_secs)` without
    /// recording. This is the one DoS control that holds even when HTTP rate
    /// limiting is disabled in config.
    pub fn try_accept_reindex(&self, now_epoch: u64, min_interval: u64) -> Result<(), u64> {
        let last = self.last_reindex.load(Ordering::Acquire);
        if last != 0 {
            let elapsed = now_epoch.saturating_sub(last);
            if elapsed < min_interval {
                return Err(min_interval - elapsed);
            }
        }
        self.last_reindex.store(now_epoch, Ordering::Release);
        Ok(())
    }

    /// Get index with double-checked locking (prevents race condition)
    pub async fn get(&self, registry: &str, storage: &Storage) -> Arc<Vec<RepoInfo>> {
        let reg_type = match RegistryType::from_str_opt(registry) {
            Some(rt) => rt,
            None => return Arc::new(Vec::new()),
        };
        let index = match self.indexes.get(&reg_type) {
            Some(idx) => idx,
            None => return Arc::new(Vec::new()),
        };

        // Fast path: not dirty, return cached
        if !index.is_dirty() {
            return index.get_cached();
        }

        // Slow path: acquire rebuild lock (only one thread rebuilds)
        let _guard = index.rebuild_lock.lock().await;

        // Double-check under lock (another thread may have rebuilt)
        if index.is_dirty() {
            let from = index.rebuild_from();
            let data = match reg_type {
                RegistryType::Docker => build_docker_index(storage).await,
                RegistryType::Maven => build_maven_index(storage).await,
                RegistryType::Npm => build_npm_index(storage).await,
                RegistryType::Cargo => build_cargo_index(storage).await,
                RegistryType::PyPI => build_pypi_index(storage).await,
                RegistryType::Go => build_go_index(storage).await,
                RegistryType::Raw => build_raw_index(storage).await,
                RegistryType::Nuget => {
                    let (p, s) = crate::registry::nuget::INDEX_PATTERN;
                    // An index whose records could not be listed stays dirty, as one whose
                    // files could not, and its hosted packages are not known until a rebuild
                    // lists both: never the listing from before the write that made it dirty,
                    // nor records beside an index of packages that was not built (search shows
                    // NORA's own packages from that index, and could not show them as held).
                    let hosted = crate::registry::nuget::hosted_index(storage).await;
                    let data = build_nuget_index(storage, p, s).await;
                    let built = hosted.is_some() && data.is_some();
                    *self.nuget_hosted.write() = hosted.filter(|_| built).map(Arc::new);
                    data.filter(|_| built)
                }
                RegistryType::Gems => build_gems_index(storage).await,
                RegistryType::Terraform => {
                    let (p, s) = crate::registry::terraform::INDEX_PATTERN;
                    build_generic_index(storage, p, s).await
                }
                RegistryType::Ansible => {
                    let (p, s) = crate::registry::ansible::INDEX_PATTERN;
                    build_generic_index(storage, p, s).await
                }
                RegistryType::PubDart => {
                    let (p, s) = crate::registry::pub_dart::INDEX_PATTERN;
                    build_generic_index(storage, p, s).await
                }
                RegistryType::Conan => build_conan_index(storage).await,
                RegistryType::Rpm => {
                    let (p, s) = crate::registry::rpm::INDEX_PATTERN;
                    build_generic_index(storage, p, s).await
                }
                RegistryType::Deb => {
                    let (p, s) = crate::registry::deb::INDEX_PATTERN;
                    build_generic_index(storage, p, s).await
                }
                RegistryType::Cpan => build_cpan_index(storage).await,
                RegistryType::Composer => build_composer_index(storage).await,
                RegistryType::HuggingFace => build_hf_index(storage).await,
            };
            match data {
                Some(data) => {
                    info!(registry = registry, count = data.len(), "Index rebuilt");
                    index.set(data, from);
                }
                None => {
                    // Storage list failed mid-rebuild. Leave the index dirty so the
                    // next read retries instead of caching an empty result as fresh:
                    // otherwise a transient storage error during a restore/resync
                    // would make the UI report zero artifacts on healthy data.
                    tracing::warn!(
                        registry = registry,
                        "index rebuild skipped: storage list failed; serving stale index"
                    );
                }
            }
        }

        index.get_cached()
    }

    /// The NuGet packages NORA hosts, by lowercase id, with the versions their records list, as
    /// of the NuGet index (rebuilt first when it is stale); `None` when the last rebuild could
    /// not list the records.
    pub async fn nuget_hosted(
        &self,
        storage: &Storage,
    ) -> Option<Arc<HashMap<String, Vec<String>>>> {
        self.get("nuget", storage).await;
        self.nuget_hosted.read().clone()
    }

    /// Get counts for stats (no rebuild, just current state)
    pub fn counts(&self) -> HashMap<RegistryType, usize> {
        self.indexes
            .iter()
            .map(|(rt, idx)| (*rt, idx.count()))
            .collect()
    }

    /// Get total artifact bytes per registry from the cached index (no rebuild).
    pub fn sizes(&self) -> HashMap<RegistryType, u64> {
        self.indexes
            .iter()
            .map(|(rt, idx)| (*rt, idx.total_size()))
            .collect()
    }
}

impl Default for RepoIndex {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Index builders
// ============================================================================

/// List storage keys under `prefix` for an index rebuild. Returns `None` (not an
/// empty Vec) when the listing itself fails, so the caller can keep the existing
/// index dirty and retry rather than caching a falsely-empty result as fresh.
async fn list_keys(storage: &Storage, prefix: &str) -> Option<Vec<(String, FileMeta)>> {
    match storage.list_with_meta(prefix).await {
        Ok(keys) => Some(keys),
        Err(e) => {
            tracing::warn!(prefix, error = %e.operator_detail(), "index rebuild: storage list failed");
            None
        }
    }
}

async fn build_docker_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "docker/").await?;
    let mut repos: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if ends_with_ci(key, ".meta.json") || ends_with_ci(key, ".stats.json") {
            continue;
        }

        if let Some(rest) = key.strip_prefix("docker/") {
            // Support both single-segment and namespaced images:
            // docker/alpine/manifests/latest.json → name="alpine"
            // docker/library/alpine/blobs/sha256:... → name="library/alpine"
            let parts: Vec<_> = rest.split('/').collect();
            // Repo name = everything before the "manifests"/"blobs" segment.
            let Some(boundary) = parts.iter().position(|&p| p == "manifests" || p == "blobs")
            else {
                continue;
            };
            if boundary < 1 {
                continue;
            }
            let raw_name = parts[..boundary].join("/");
            // A push under a registry host or prefix is listed under the name it was pushed as.
            let name = match raw_name
                .strip_prefix(crate::config::QUALIFIED_PUSH_ROOT)
                .and_then(|rest| rest.strip_prefix('/'))
            {
                Some(qualified) => qualified.to_string(),
                None => crate::registry::docker::strip_docker_namespace(&raw_name).to_string(),
            };
            let entry = repos.entry(name).or_insert((0, 0, 0));

            // Size = ACTUAL on-disk bytes of every file in the repo (blobs +
            // manifests), each counted once. The old code summed the manifest's
            // declared config+layer sizes — a "virtual" size that multi-counts
            // layers shared across tags and ignores real storage, so a 7.2G
            // image tree could be reported as something else entirely (#588).
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }

            // Count = number of distinct tags. Each push writes BOTH a
            // tag manifest (`manifests/<tag>.json`) and a content-addressed
            // `manifests/sha256:<digest>.json`; counting both double-counted
            // every image (#588). Count only the tag form.
            if parts[boundary] == "manifests"
                && parts.len() == boundary + 2
                && crate::registry::docker::tag_from_manifest_file(parts[boundary + 1]).is_some()
            {
                entry.0 += 1;
            }
        }
    }

    Some(to_sorted_vec(repos))
}

async fn build_maven_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "maven/").await?;
    let mut repos: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("maven/") {
            let parts: Vec<_> = rest.split('/').collect();
            if parts.len() >= 2 {
                let path = parts[..parts.len() - 1].join("/");
                let entry = repos.entry(path).or_insert((0, 0, 0));
                // A Maven artifact ships with a swarm of sidecars — `.sha1`,
                // `.md5`, `.sha256`, `.sha512` and `maven-metadata.xml` — none
                // of which are separate artifacts. Count only primary files so
                // the dashboard doesn't report 5× the real artifact count
                // (#588). Sidecar bytes still count toward size (= on-disk du).
                let is_metadata = key.ends_with("maven-metadata.xml");
                if !crate::gc::is_checksum_sidecar(key) && !is_metadata {
                    entry.0 += 1;
                }

                entry.1 += meta.size;
                if meta.modified > entry.2 {
                    entry.2 = meta.modified;
                }
            }
        }
    }

    Some(to_sorted_vec(repos))
}

async fn build_npm_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "npm/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    // Count tarballs instead of parsing metadata.json (faster than parsing JSON)
    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("npm/") {
            // Pattern: npm/{package}/tarballs/{file}.tgz
            // Scoped:  npm/@scope/package/tarballs/{file}.tgz
            if rest.contains("/tarballs/") && ends_with_ci(key, ".tgz") {
                let parts: Vec<_> = rest.split('/').collect();
                if !parts.is_empty() {
                    // Scoped packages: @scope/package → parts[0]="@scope", parts[1]="package"
                    let name = if parts[0].starts_with('@') && parts.len() >= 4 {
                        format!("{}/{}", parts[0], parts[1])
                    } else {
                        parts[0].to_string()
                    };
                    let entry = packages.entry(name).or_insert((0, 0, 0));
                    entry.0 += 1;

                    entry.1 += meta.size;
                    if meta.modified > entry.2 {
                        entry.2 = meta.modified;
                    }
                }
            }
        }
    }

    Some(to_sorted_vec(packages))
}

async fn build_cargo_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "cargo/").await?;
    let mut crates: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if ends_with_ci(key, ".crate") {
            if let Some(rest) = key.strip_prefix("cargo/") {
                let parts: Vec<_> = rest.split('/').collect();
                if !parts.is_empty() {
                    let name = parts[0].to_string();
                    let entry = crates.entry(name).or_insert((0, 0, 0));
                    entry.0 += 1;

                    entry.1 += meta.size;
                    if meta.modified > entry.2 {
                        entry.2 = meta.modified;
                    }
                }
            }
        }
    }

    Some(to_sorted_vec(crates))
}

/// `pypi/<package>/dates.json`: the release dates NORA keeps for a package, not a file of it.
fn is_pypi_dates_record(rest: &str) -> bool {
    rest.split_once('/')
        .is_some_and(|(_, file)| file == "dates.json")
}

async fn build_pypi_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "pypi/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("pypi/") {
            let parts: Vec<_> = rest.split('/').collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let entry = packages.entry(name).or_insert((0, 0, 0));
                // Count only real distribution files — a checksum sidecar
                // (`<file>.sha256`) and the release-date record (`dates.json`) are not
                // artifacts (#588). Their bytes still count toward size so the total
                // matches on-disk du.
                if !crate::gc::is_checksum_sidecar(key) && !is_pypi_dates_record(rest) {
                    entry.0 += 1;
                }

                entry.1 += meta.size;
                if meta.modified > entry.2 {
                    entry.2 = meta.modified;
                }
            }
        }
    }

    // A package NORA holds only the release dates of has no artifact to list.
    packages.retain(|_, entry| entry.0 > 0);
    Some(to_sorted_vec(packages))
}

async fn build_go_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "go/").await?;
    let mut modules: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("go/") {
            // Pattern: go/{module}/@v/{version}.zip
            // Count .zip files as versions (authoritative artifacts)
            if rest.contains("/@v/") && ends_with_ci(key, ".zip") {
                // Extract module path: everything before /@v/
                if let Some(pos) = rest.rfind("/@v/") {
                    let module = &rest[..pos];
                    let entry = modules.entry(module.to_string()).or_insert((0, 0, 0));
                    entry.0 += 1;

                    entry.1 += meta.size;
                    if meta.modified > entry.2 {
                        entry.2 = meta.modified;
                    }
                }
            }
        }
    }

    Some(to_sorted_vec(modules))
}

async fn build_raw_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "raw/").await?;
    // (count, size, modified, is_file)
    let mut groups: HashMap<String, (usize, u64, u64, bool)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("raw/") {
            let is_root_file = !rest.contains('/');
            let group = rest.split('/').next().unwrap_or(rest).to_string();
            let entry = groups.entry(group).or_insert((0, 0, 0, is_root_file));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    let mut result: Vec<_> = groups
        .into_iter()
        .map(|(name, (versions, size, modified, is_file))| RepoInfo {
            name,
            versions,
            size,
            updated: if modified > 0 {
                format_timestamp(modified)
            } else {
                "N/A".to_string()
            },
            is_file,
            modified,
        })
        .collect();

    // Directories first (alphabetical), then files (alphabetical)
    result.sort_by(|a, b| a.is_file.cmp(&b.is_file).then_with(|| a.name.cmp(&b.name)));
    Some(result)
}

/// Generic index builder: groups files under `prefix` by first path segment.
/// Only counts files matching `suffix` (e.g. ".gem", ".nupkg", ".tar.gz").
/// NuGet's packages: the .nupkg files under the flat-container keys (proxied, and imported before
/// #1210) and under `nuget/hosted/` (imported since), counted per id over both.
async fn build_nuget_index(storage: &Storage, prefix: &str, suffix: &str) -> Option<Vec<RepoInfo>> {
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for prefix in [prefix, "nuget/hosted/"] {
        let keys = list_keys(storage, prefix).await?;
        count_packages(&keys, prefix, suffix, &mut packages);
    }
    Some(to_sorted_vec(packages))
}

async fn build_generic_index(
    storage: &Storage,
    prefix: &str,
    suffix: &str,
) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, prefix).await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();
    count_packages(&keys, prefix, suffix, &mut packages);
    Some(to_sorted_vec(packages))
}

/// Count the files `keys` holds under `prefix` with `suffix` into `packages`, by the name of the
/// first path segment after the prefix: files, their bytes, the newest modification.
fn count_packages(
    keys: &[(String, FileMeta)],
    prefix: &str,
    suffix: &str,
    packages: &mut HashMap<String, (usize, u64, u64)>,
) {
    for (key, meta) in keys {
        if !key.ends_with(suffix) {
            continue;
        }
        if let Some(rest) = key.strip_prefix(prefix) {
            let name = rest.split('/').next().unwrap_or(rest).to_string();
            if name.is_empty() {
                continue;
            }
            let entry = packages.entry(name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }
}

/// Gems index: keys like gems/gems/{name}-{version}.gem
/// Uses split_gem_filename to extract package name from flat file layout.
async fn build_gems_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "gems/gems/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if !key.ends_with(".gem") {
            continue;
        }
        if let Some(rest) = key.strip_prefix("gems/gems/") {
            let stem = rest.strip_suffix(".gem").unwrap_or(rest);
            let name = match crate::registry::gems::split_gem_filename(stem) {
                Some((n, _)) => n,
                None => stem.to_string(),
            };
            if name.is_empty() {
                continue;
            }
            let entry = packages.entry(name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    Some(to_sorted_vec(packages))
}

/// CPAN index: keys like cpan/authors/id/A/AU/AUTHOR/[subdir/]Dist-Name-1.0.tar.gz. A
/// package is one author's distribution, named by its author path as its UI page is
/// (`A/AU/AUTHOR/Dist-Name`); its versions are the archives `parse_dist_archive_filename`
/// reads. The `.meta`/`.readme` beside an archive and the author's `CHECKSUMS` are not
/// artifacts.
async fn build_cpan_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let prefix = crate::registry::cpan::INDEX_PATTERN.0;
    let keys = list_keys(storage, prefix).await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        let Some(package) = key.strip_prefix(prefix).and_then(cpan_package_of) else {
            continue;
        };
        let entry = packages.entry(package).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        if meta.modified > entry.2 {
            entry.2 = meta.modified;
        }
    }

    Some(to_sorted_vec(packages))
}

/// The CPAN package a key under `cpan/authors/id/` belongs to: its author path (subdirectories
/// included) and the distribution `parse_dist_archive_filename` reads from the FILE NAME alone —
/// the parser never sees a directory, whose name may look like `name_version` — or none for a
/// file that is no distribution archive (`.meta`, `.readme`, `CHECKSUMS`).
fn cpan_package_of(rel: &str) -> Option<String> {
    let (author_path, file) = rel.rsplit_once('/')?;
    let (distribution, _) = crate::registry::cpan::parse_dist_archive_filename(file)?;
    Some(format!("{author_path}/{distribution}"))
}

/// Composer index: one entry per `vendor/package` holding an archive, uploaded
/// (`composer/hosted/{name}/dists/{version}.zip`) or cached
/// (`composer/dists/{name}/{version}/{ref}.{type}`), counting its archives.
async fn build_composer_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "composer/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (key, meta) in &keys {
        let Some(name) = crate::registry::composer::package_of_archive(key) else {
            continue;
        };
        let entry = packages.entry(name).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        if meta.modified > entry.2 {
            entry.2 = meta.modified;
        }
    }
    Some(to_sorted_vec(packages))
}

/// Hugging Face index: cached files under `hf/models/{repo}/blobs/{digest}`, one entry per
/// repository id (one or two segments), counting its cached files.
async fn build_hf_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "hf/models/").await?;
    let mut repos: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (key, meta) in &keys {
        let Some(repo) = key.strip_prefix("hf/models/").and_then(hf_repo_of) else {
            continue;
        };
        let entry = repos.entry(repo.to_string()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        if meta.modified > entry.2 {
            entry.2 = meta.modified;
        }
    }
    Some(to_sorted_vec(repos))
}

/// The repository id of a key under `hf/models/`: `{repo}/blobs/{digest}`, a digest with no
/// `/`, or none for anything else under the prefix.
fn hf_repo_of(rel: &str) -> Option<&str> {
    let (repo, digest) = rel.rsplit_once("/blobs/")?;
    (!repo.is_empty() && !digest.is_empty() && !digest.contains('/')).then_some(repo)
}

/// Conan index: keys like conan/{name}/{ver}/{user}/{chan}/revisions/{rev}/files/{file}
async fn build_conan_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "conan/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("conan/") {
            // First segment is the package name
            let name = rest.split('/').next().unwrap_or(rest).to_string();
            if name.is_empty() {
                continue;
            }
            let entry = packages.entry(name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    Some(to_sorted_vec(packages))
}

/// Convert HashMap to sorted Vec<RepoInfo>
fn to_sorted_vec(map: HashMap<String, (usize, u64, u64)>) -> Vec<RepoInfo> {
    let mut result: Vec<_> = map
        .into_iter()
        .map(|(name, (versions, size, modified))| RepoInfo {
            name,
            versions,
            size,
            updated: if modified > 0 {
                format_timestamp(modified)
            } else {
                "N/A".to_string()
            },
            is_file: false,
            modified,
        })
        .collect();

    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

/// Pagination helper
pub fn paginate<T: Clone>(data: &[T], page: usize, limit: usize) -> (Vec<T>, usize) {
    let total = data.len();
    let start = page.saturating_sub(1) * limit;

    if start >= total {
        return (Vec::new(), total);
    }

    let end = (start + limit).min(total);
    (data[start..end].to_vec(), total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpan_key_belongs_to_its_author_paths_distribution() {
        let of = |rel| cpan_package_of(rel);
        for (rel, package) in [
            ("A/AU/AUTHOR/Foo-Bar-1.0.tar.gz", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.tar.bz2", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.tar.xz", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.zip", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.tgz", "A/AU/AUTHOR/Foo-Bar"),
            (
                "A/AU/AUTHOR/finance-quote_0.18.tar.gz",
                "A/AU/AUTHOR/finance-quote",
            ),
            // A subdirectory is part of the author path, never parsed as a distribution.
            (
                "A/AU/AUTHOR/old_2019/Foo-Bar-1.0.tar.gz",
                "A/AU/AUTHOR/old_2019/Foo-Bar",
            ),
            (
                "A/AU/AUTHOR/old_2019/Baz-Qux-2.0.tar.gz",
                "A/AU/AUTHOR/old_2019/Baz-Qux",
            ),
        ] {
            assert_eq!(of(rel).as_deref(), Some(package), "{rel}");
        }
        for rel in [
            "A/AU/AUTHOR/Foo-Bar-1.0.meta",
            "A/AU/AUTHOR/Foo-Bar-1.0.readme",
            "A/AU/AUTHOR/CHECKSUMS",
            "Foo-Bar-1.0.tar.gz",
        ] {
            assert_eq!(of(rel), None, "{rel}");
        }
    }

    #[test]
    fn try_accept_reindex_first_call_accepted() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
    }

    #[test]
    fn try_accept_reindex_debounces_within_window() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
        // 3s later, still inside the 10s window -> rejected with remaining secs.
        assert_eq!(idx.try_accept_reindex(1003, 10), Err(7));
    }

    #[test]
    fn try_accept_reindex_allows_after_window() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
        assert!(idx.try_accept_reindex(1010, 10).is_ok());
    }

    #[test]
    fn rejected_reindex_does_not_advance_window() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
        // A rejected call must NOT record its timestamp, otherwise a tight loop
        // would keep sliding the window forward and never accept.
        assert!(idx.try_accept_reindex(1005, 10).is_err());
        assert!(idx.try_accept_reindex(1010, 10).is_ok());
    }

    #[test]
    fn invalidate_all_marks_every_index_dirty() {
        let idx = RepoIndex::new();
        // Clear dirty on every index (they start dirty).
        for ri in idx.indexes.values() {
            ri.set(Vec::new(), ri.rebuild_from());
            assert!(!ri.is_dirty());
        }
        idx.invalidate_all();
        for ri in idx.indexes.values() {
            assert!(ri.is_dirty());
        }
    }

    #[test]
    fn test_paginate_first_page() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let (page, total) = paginate(&data, 1, 3);
        assert_eq!(page, vec![1, 2, 3]);
        assert_eq!(total, 10);
    }

    #[test]
    fn test_paginate_second_page() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let (page, total) = paginate(&data, 2, 3);
        assert_eq!(page, vec![4, 5, 6]);
        assert_eq!(total, 10);
    }

    #[test]
    fn test_paginate_last_page_partial() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let (page, total) = paginate(&data, 4, 3);
        assert_eq!(page, vec![10]);
        assert_eq!(total, 10);
    }

    #[test]
    fn test_paginate_beyond_range() {
        let data = vec![1, 2, 3];
        let (page, total) = paginate(&data, 5, 3);
        assert!(page.is_empty());
        assert_eq!(total, 3);
    }

    #[test]
    fn test_paginate_empty_data() {
        let data: Vec<i32> = vec![];
        let (page, total) = paginate(&data, 1, 10);
        assert!(page.is_empty());
        assert_eq!(total, 0);
    }

    #[test]
    fn test_paginate_page_zero() {
        // page 0 with saturating_sub becomes 0, so start = 0
        let data = vec![1, 2, 3];
        let (page, _) = paginate(&data, 0, 2);
        assert_eq!(page, vec![1, 2]);
    }

    #[test]
    fn test_paginate_large_limit() {
        let data = vec![1, 2, 3];
        let (page, total) = paginate(&data, 1, 100);
        assert_eq!(page, vec![1, 2, 3]);
        assert_eq!(total, 3);
    }

    #[test]
    fn test_registry_index_new() {
        let idx = RegistryIndex::new();
        assert_eq!(idx.count(), 0);
        assert!(idx.is_dirty());
    }

    #[test]
    fn test_registry_index_invalidate() {
        let idx = RegistryIndex::new();
        // Initially dirty
        assert!(idx.is_dirty());

        // Set data clears dirty
        idx.set(
            vec![RepoInfo {
                name: "test".to_string(),
                versions: 1,
                size: 100,
                updated: "2026-01-01".to_string(),
                ..Default::default()
            }],
            idx.rebuild_from(),
        );
        assert!(!idx.is_dirty());
        assert_eq!(idx.count(), 1);

        // Invalidate makes it dirty again
        idx.invalidate();
        assert!(idx.is_dirty());
    }

    /// An invalidation between the start of a rebuild and the index it stores is not lost: the
    /// stored listing may predate the write, so the index stays marked for the next read.
    #[test]
    fn an_invalidation_during_a_rebuild_leaves_the_index_dirty() {
        let idx = RegistryIndex::new();
        let from = idx.rebuild_from();
        idx.invalidate();
        idx.set(Vec::new(), from);
        assert!(idx.is_dirty());
        // The next rebuild, started after the write, covers it.
        let from = idx.rebuild_from();
        idx.set(Vec::new(), from);
        assert!(!idx.is_dirty());
    }

    #[test]
    fn test_registry_index_get_cached() {
        let idx = RegistryIndex::new();
        idx.set(
            vec![
                RepoInfo {
                    name: "a".to_string(),
                    versions: 2,
                    size: 200,
                    updated: "today".to_string(),
                    ..Default::default()
                },
                RepoInfo {
                    name: "b".to_string(),
                    versions: 1,
                    size: 100,
                    updated: "yesterday".to_string(),
                    ..Default::default()
                },
            ],
            idx.rebuild_from(),
        );

        let cached = idx.get_cached();
        assert_eq!(cached.len(), 2);
        assert_eq!(cached[0].name, "a");
    }

    #[test]
    fn test_registry_index_default() {
        let idx = RegistryIndex::default();
        assert_eq!(idx.count(), 0);
    }

    #[test]
    fn test_repo_index_new() {
        let idx = RepoIndex::new();
        let counts = idx.counts();
        for rt in RegistryType::all() {
            assert_eq!(
                counts.get(rt).copied().unwrap_or(0),
                0,
                "non-zero for {}",
                rt
            );
        }
    }

    /// The Hugging Face index counts the files cached per repository id, one or two segments,
    /// and nothing else under `hf/` or outside it; an empty cache builds empty and settles.
    #[tokio::test]
    async fn hf_index_counts_cached_files_per_repository() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let idx = RepoIndex::new();
        assert!(idx.get("hf", &storage).await.is_empty());
        assert!(!idx.indexes[&RegistryType::HuggingFace].is_dirty());
        for (key, body) in [
            ("hf/models/org/model/blobs/aaaa", &b"12345"[..]),
            ("hf/models/org/model/blobs/bbbb", b"123"),
            ("hf/models/gpt2/blobs/cccc", b"1"),
            ("hf/models/org/model/other", b"x"),
            ("hf/models/org/model/blobs/dd/ee", b"x"),
            ("cpan/authors/id/F/FO/FOO/Foo-Bar-1.0.tar.gz", b"tgz"),
            ("raw/some/file.bin", b"raw"),
        ] {
            storage.put(key, body).await.unwrap();
        }
        idx.invalidate("hf");
        let mut got: Vec<(String, usize, u64)> = idx
            .get("hf", &storage)
            .await
            .iter()
            .map(|r| (r.name.clone(), r.versions, r.size))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![("gpt2".to_string(), 1, 1), ("org/model".to_string(), 2, 8)]
        );
    }

    #[test]
    fn test_repo_index_invalidate() {
        let idx = RepoIndex::new();
        // Should not panic for any registry (all 13 + unknown)
        for rt in RegistryType::all() {
            idx.invalidate(rt.as_str());
        }
        idx.invalidate("unknown"); // should be a no-op
    }

    #[test]
    fn test_repo_index_default() {
        let idx = RepoIndex::default();
        let counts = idx.counts();
        for rt in RegistryType::all() {
            assert_eq!(
                counts.get(rt).copied().unwrap_or(0),
                0,
                "non-zero for {}",
                rt
            );
        }
    }

    #[test]
    fn test_to_sorted_vec() {
        let mut map = std::collections::HashMap::new();
        map.insert("zebra".to_string(), (3usize, 100u64, 0u64));
        map.insert("alpha".to_string(), (1, 50, 1700000000));

        let result = to_sorted_vec(map);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].name, "alpha");
        assert_eq!(result[0].versions, 1);
        assert_eq!(result[0].size, 50);
        assert_ne!(result[0].updated, "N/A");
        assert_eq!(result[1].name, "zebra");
        assert_eq!(result[1].versions, 3);
        assert_eq!(result[1].updated, "N/A"); // modified = 0
    }

    // ── #588: dashboard stats must reflect real on-disk data ──────────────
    // count = primary artifacts only (no checksum sidecars / metadata / digest
    // manifests); size = actual on-disk bytes (du), never a manifest "virtual"
    // size. Seed a Storage and exercise the real build_*_index path (PM-4).

    fn temp_storage() -> (tempfile::TempDir, crate::Storage) {
        let dir = tempfile::TempDir::new().unwrap();
        let s = crate::Storage::new_local(dir.path().to_str().unwrap());
        (dir, s)
    }

    #[tokio::test]
    async fn pypi_index_excludes_checksum_sidecars_from_count() {
        let (_d, s) = temp_storage();
        s.put("pypi/six/six-1.16.0-py3-none-any.whl", &[0u8; 100])
            .await
            .unwrap();
        s.put("pypi/six/six-1.16.0-py3-none-any.whl.sha256", b"deadbeef")
            .await
            .unwrap();

        let repos = build_pypi_index(&s).await.expect("index built");
        assert_eq!(repos.len(), 1);
        // ONE artifact, not two — the .sha256 sidecar is not an artifact (#588).
        assert_eq!(repos[0].versions, 1, "checksum sidecar must not be counted");
        // ...but its bytes still count toward size, so size == on-disk du.
        assert_eq!(repos[0].size, 100 + 8);
    }

    #[tokio::test]
    async fn pypi_index_counts_no_release_dates_record() {
        let (_d, s) = temp_storage();
        s.put("pypi/six/six-1.16.0-py3-none-any.whl", &[0u8; 100])
            .await
            .unwrap();
        s.put("pypi/six/dates.json", br#"{"a":null}"#)
            .await
            .unwrap();
        // A package NORA holds only the release dates of (a refused download).
        s.put("pypi/other/dates.json", b"{}").await.unwrap();
        // A file named like the record but deeper is still a file.
        s.put("pypi/deep/sub/dates.json", &[0u8; 5]).await.unwrap();

        let repos = build_pypi_index(&s).await.expect("index built");
        let names: Vec<&str> = repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["deep", "six"], "{names:?}");
        let six = repos.iter().find(|r| r.name == "six").unwrap();
        assert_eq!(six.versions, 1, "dates.json is not an artifact");
        assert_eq!(six.size, 100 + 10, "its bytes still count toward size");
    }

    #[tokio::test]
    async fn maven_index_counts_only_primary_artifacts() {
        let (_d, s) = temp_storage();
        let base = "maven/com/example/app/1.0";
        s.put(&format!("{base}/app-1.0.jar"), &[0u8; 200])
            .await
            .unwrap();
        s.put(&format!("{base}/app-1.0.pom"), &[0u8; 50])
            .await
            .unwrap();
        for ext in ["jar.sha1", "jar.md5", "jar.sha256", "jar.sha512"] {
            s.put(&format!("{base}/app-1.0.{ext}"), b"x").await.unwrap();
        }
        s.put(&format!("{base}/maven-metadata.xml"), &[0u8; 30])
            .await
            .unwrap();

        let repos = build_maven_index(&s).await.expect("index built");
        let total: usize = repos.iter().map(|r| r.versions).sum();
        // jar + pom = 2 primary; the 4 checksums + metadata.xml are NOT counted
        // (old code reported 7) (#588).
        assert_eq!(total, 2, "only primary artifacts counted, got {total}");
        // size still sums every file on disk (du).
        let size: u64 = repos.iter().map(|r| r.size).sum();
        assert_eq!(size, 200 + 50 + 4 + 30);
    }

    #[tokio::test]
    async fn maven_stats_count_excludes_metadata_only_dir() {
        // Real layout (what a `mvn deploy` / proxy produces): the
        // artifact-level `maven-metadata.xml` lands in the PARENT dir of the
        // version dirs, so the on-disk tree has two directories for one jar:
        //   maven/com/example/a/            <- metadata only (zero artifacts)
        //   maven/com/example/a/1.0/        <- the jar (one artifact)
        // The metadata-only dir is not a repository. `/api/ui/stats` and
        // `nora_artifacts_total` (both read RegistryIndex::count via counts())
        // must report maven:1 for the single pushed jar, NOT 2.
        let (_d, s) = temp_storage();
        s.put("maven/com/example/a/1.0/a-1.0.jar", &[0u8; 200])
            .await
            .unwrap();
        s.put("maven/com/example/a/maven-metadata.xml", &[0u8; 30])
            .await
            .unwrap();

        // Exercise the exact prod path /api/ui/stats walks: RepoIndex::get(...)
        // builds + caches the index, then counts() reads it.
        let idx = RepoIndex::new();
        let repos = idx.get("maven", &s).await;
        // Two on-disk dir buckets, but only one carries an artifact.
        assert_eq!(repos.len(), 2, "both dirs are indexed buckets");
        assert_eq!(
            idx.counts().get(&RegistryType::Maven).copied().unwrap_or(0),
            1,
            "count must exclude the versions:0 metadata-only dir"
        );
        // Size still sums every on-disk file (du), metadata bytes included.
        let size: u64 = repos.iter().map(|r| r.size).sum();
        assert_eq!(size, 200 + 30, "metadata bytes still count toward size==du");
    }

    #[tokio::test]
    async fn docker_index_real_size_not_virtual_and_single_count() {
        let (_d, s) = temp_storage();
        // Manifest DECLARES huge layer sizes (virtual) but the actual blob
        // files on disk are tiny — the index must report the on-disk size.
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "config": { "size": 1_000_000, "digest": "sha256:cfg" },
            "layers": [ { "size": 9_000_000, "digest": "sha256:lyr" } ]
        })
        .to_string();
        // Same image pushed by tag AND its content-addressed digest manifest.
        s.put(
            "docker/library/app/manifests/latest.json",
            manifest.as_bytes(),
        )
        .await
        .unwrap();
        s.put(
            "docker/library/app/manifests/sha256:abc123.json",
            manifest.as_bytes(),
        )
        .await
        .unwrap();
        // Real blobs on disk (tiny).
        s.put("docker/library/app/blobs/sha256:cfg", &[0u8; 120])
            .await
            .unwrap();
        s.put("docker/library/app/blobs/sha256:lyr", &[0u8; 340])
            .await
            .unwrap();

        let repos = build_docker_index(&s).await.expect("index built");
        assert_eq!(repos.len(), 1);
        // Count = 1 tag, NOT 2 (the digest manifest is not a separate image).
        assert_eq!(repos[0].versions, 1, "tag + digest manifest double-counted");
        // Size = actual on-disk bytes (2 manifests + 2 blobs), NOT the
        // declared 10_000_000 virtual size.
        let on_disk = (manifest.len() as u64) * 2 + 120 + 340;
        assert_eq!(
            repos[0].size, on_disk,
            "size must be on-disk du, not virtual"
        );
        assert!(repos[0].size < 10_000_000, "must not report virtual size");
    }

    /// #738 A/B: an index rebuild must read size/mtime from the listing
    /// (`list_with_meta`) and NEVER issue a per-key `stat()` — which on S3 is a
    /// HEAD per key (N+1). A backend that counts `stat()` calls and serves the
    /// metadata via `list_with_meta` proves the rebuild now does ZERO stats
    /// while still computing the correct on-disk size (the old path did one HEAD per key).
    #[tokio::test]
    async fn docker_index_uses_list_with_meta_not_per_key_stat() {
        use crate::storage::{FileMeta, StorageBackend};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingBackend {
            entries: Vec<(String, FileMeta)>,
            stat_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for CountingBackend {
            async fn stat(&self, _key: &str) -> Option<FileMeta> {
                self.stat_calls.fetch_add(1, Ordering::SeqCst);
                None
            }
            async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
                Ok(self
                    .entries
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .map(|(k, _)| k.clone())
                    .collect())
            }
            async fn list_with_meta(
                &self,
                prefix: &str,
            ) -> crate::storage::Result<Vec<(String, FileMeta)>> {
                Ok(self
                    .entries
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .cloned()
                    .collect())
            }
            async fn put(
                &self,
                _k: &str,
                _d: &[u8],
                _sha256: &str,
                _annotations: &nora_registry::annotations::Annotations,
            ) -> crate::storage::Result<()> {
                Ok(())
            }
            async fn get(
                &self,
                _k: &str,
            ) -> crate::storage::Result<(axum::body::Bytes, crate::storage::Recorded)> {
                Err(crate::storage::StorageError::NotFound)
            }
            async fn recorded(&self, _k: &str) -> crate::storage::Recorded {
                crate::storage::Recorded::default()
            }
            async fn delete(&self, _k: &str) -> crate::storage::Result<()> {
                Ok(())
            }
            async fn health_check(&self) -> bool {
                true
            }
            async fn total_size(&self) -> u64 {
                0
            }
            fn backend_name(&self) -> &'static str {
                "counting-test"
            }
            async fn put_from_path(
                &self,
                _k: &str,
                _s: &std::path::Path,
                _sha256: Option<&str>,
                _annotations: &nora_registry::annotations::Annotations,
            ) -> crate::storage::Result<()> {
                Ok(())
            }
            async fn get_reader(
                &self,
                _k: &str,
            ) -> crate::storage::Result<(
                u64,
                crate::storage::Recorded,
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

        let stat_calls = Arc::new(AtomicUsize::new(0));
        let entries = vec![
            (
                "docker/library/app/manifests/latest.json".to_string(),
                FileMeta {
                    size: 100,
                    modified: 5,
                },
            ),
            (
                "docker/library/app/blobs/sha256:lyr".to_string(),
                FileMeta {
                    size: 340,
                    modified: 9,
                },
            ),
        ];
        let storage = Storage::from_backend(Arc::new(CountingBackend {
            entries,
            stat_calls: Arc::clone(&stat_calls),
        }));

        let repos = build_docker_index(&storage).await.expect("index built");

        // After the fix: the rebuild made ZERO per-key stat() calls.
        assert_eq!(
            stat_calls.load(Ordering::SeqCst),
            0,
            "#738: index rebuild must not stat() per key — size/mtime come from list_with_meta"
        );
        // Correctness preserved: size = sum of listed sizes (100 + 340), 1 tag.
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].versions, 1);
        assert_eq!(repos[0].size, 440);
    }

    /// a .stats.json sidecar is not a tag in the docker repo index.
    #[tokio::test]
    async fn docker_index_skips_the_stats_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::new_local(dir.path().to_str().unwrap());
        s.put("docker/img/manifests/v1.json", b"{}").await.unwrap();
        s.put("docker/img/manifests/v1.stats.json", b"{}")
            .await
            .unwrap();
        let repos = build_docker_index(&s).await.expect("index built");
        assert_eq!(repos[0].versions, 1);
    }

    /// A push under a registry host or prefix is listed under the name it was pushed as, apart
    /// from the upstream's copy of the name without the host.
    #[tokio::test]
    async fn docker_index_lists_a_push_under_a_host_by_its_full_name() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::new_local(dir.path().to_str().unwrap());
        s.put("docker/_/quay.io/org/img/manifests/v1.json", b"{}")
            .await
            .unwrap();
        s.put("docker/_/hub/acme/tool/manifests/v1.json", b"{}")
            .await
            .unwrap();
        s.put("docker/quay.io/org/img/manifests/up.json", b"{}")
            .await
            .unwrap();
        let repos = build_docker_index(&s).await.expect("index built");
        let mut names: Vec<&str> = repos.iter().map(|r| r.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["hub/acme/tool", "org/img", "quay.io/org/img"]);
    }

    /// only tags count as versions: a sha512 digest copy of a manifest is not one.
    #[tokio::test]
    async fn docker_index_counts_only_tags() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::new_local(dir.path().to_str().unwrap());
        s.put("docker/img/manifests/v1.json", b"{}").await.unwrap();
        let digest = format!("sha512:{}", "a".repeat(128));
        s.put(&format!("docker/img/manifests/{digest}.json"), b"{}")
            .await
            .unwrap();
        let repos = build_docker_index(&s).await.expect("index built");
        assert_eq!(repos[0].versions, 1);
    }
}
