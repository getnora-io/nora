// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::components::{format_size, format_timestamp, html_escape, sanitize_href};
use super::templates::encode_uri_component;
use crate::activity_log::ActivityEntry;
use crate::auth::AuthenticatedUser;
use crate::registry_type::RegistryType;
use crate::repo_index::RepoInfo;
use crate::validation::ends_with_ci;
use crate::AppState;
use crate::Storage;
use axum::{
    extract::{Path, Query, State},
    response::Json,
    Extension,
};
use nora_registry::annotations::Annotations;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use utoipa::ToSchema;

#[derive(Serialize)]
pub struct RegistryStats {
    pub docker: usize,
    pub maven: usize,
    pub npm: usize,
    pub cargo: usize,
    pub pypi: usize,
    pub go: usize,
    pub raw: usize,
    pub nuget: usize,
    pub gems: usize,
    pub terraform: usize,
    pub ansible: usize,
    #[serde(rename = "pub")]
    pub pub_dart: usize,
    pub conan: usize,
    pub rpm: usize,
    pub deb: usize,
    pub cpan: usize,
    pub composer: usize,
    pub hf: usize,
}

#[derive(Serialize)]
pub struct TagInfo {
    pub name: String,
    pub size: u64,
    pub created: String,
    pub downloads: u64,
    pub last_pulled: Option<String>,
    pub os: String,
    pub arch: String,
    pub layers_count: usize,
    pub pull_command: String,
}

#[derive(Serialize)]
pub struct DockerDetail {
    pub tags: Vec<TagInfo>,
}

#[derive(Serialize)]
pub struct VersionInfo {
    pub version: String,
    pub size: u64,
    pub published: String,
    pub cached: bool,
    #[serde(skip_serializing_if = "Annotations::is_empty")]
    pub annotations: Annotations,
}

#[derive(Serialize, Default)]
pub struct PackageMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
}

impl PackageMetadata {
    pub fn has_any(&self) -> bool {
        self.description.is_some()
            || self.license.is_some()
            || self.author.is_some()
            || self.homepage.is_some()
            || self.repository.is_some()
            || !self.keywords.is_empty()
    }
}

#[derive(Serialize)]
pub struct PackageDetail {
    pub versions: Vec<VersionInfo>,
    pub prerelease_count: usize,
    /// Total stable versions available (may be > versions.len() if truncated)
    pub total_stable: usize,
    pub metadata: PackageMetadata,
}

/// One version of a Composer package NORA holds an archive of.
#[derive(Serialize)]
pub struct ComposerVersion {
    pub version: String,
    pub size: u64,
    pub published: String,
    /// Uploaded to NORA, not cached from an upstream.
    pub hosted: bool,
}

#[derive(Serialize)]
pub struct ComposerDetail {
    pub versions: Vec<ComposerVersion>,
}

#[derive(Serialize)]
pub struct MavenArtifact {
    pub filename: String,
    pub size: u64,
}

#[derive(Serialize)]
pub struct MavenDetail {
    pub artifacts: Vec<MavenArtifact>,
}

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct DashboardResponse {
    pub global_stats: GlobalStats,
    pub registry_stats: Vec<RegistryCardStats>,
    pub mount_points: Vec<MountPoint>,
    pub activity: Vec<ActivityEntry>,
    pub uptime_seconds: u64,
    pub startup_duration_ms: u64,
}

#[derive(Serialize, ToSchema)]
pub struct GlobalStats {
    pub downloads: u64,
    pub uploads: u64,
    pub artifacts: u64,
    pub cache_hit_percent: f64,
    pub storage_bytes: u64,
}

#[derive(Serialize, ToSchema)]
pub struct RegistryCardStats {
    pub name: String,
    pub artifact_count: usize,
    pub downloads: u64,
    pub uploads: u64,
    pub size_bytes: u64,
}

#[derive(Serialize, ToSchema)]
pub struct MountPoint {
    pub registry: String,
    pub mount_path: String,
    /// The upstream addresses, for a caller NORA knows; credentials an address carries are cut.
    pub proxy_upstreams: Vec<String>,
    /// The registry has upstreams the caller is not shown: `proxy_upstreams` is empty for them.
    pub proxy_hidden: bool,
}

// ============ API Handlers ============

pub async fn api_stats(State(state): State<AppState>) -> Json<RegistryStats> {
    // Trigger index rebuild if needed, then get counts
    for reg in state.enabled_registries.iter() {
        let _ = state.repo_index.get(reg.as_str(), &state.storage).await;
    }

    let counts = state.repo_index.counts();
    let get = |rt: RegistryType| counts.get(&rt).copied().unwrap_or(0);
    Json(RegistryStats {
        docker: get(RegistryType::Docker),
        maven: get(RegistryType::Maven),
        npm: get(RegistryType::Npm),
        cargo: get(RegistryType::Cargo),
        pypi: get(RegistryType::PyPI),
        go: get(RegistryType::Go),
        raw: get(RegistryType::Raw),
        nuget: get(RegistryType::Nuget),
        gems: get(RegistryType::Gems),
        terraform: get(RegistryType::Terraform),
        ansible: get(RegistryType::Ansible),
        pub_dart: get(RegistryType::PubDart),
        conan: get(RegistryType::Conan),
        rpm: get(RegistryType::Rpm),
        deb: get(RegistryType::Deb),
        cpan: get(RegistryType::Cpan),
        composer: get(RegistryType::Composer),
        hf: get(RegistryType::HuggingFace),
    })
}

pub async fn api_dashboard(
    State(state): State<AppState>,
    user: Option<Extension<AuthenticatedUser>>,
) -> Json<DashboardResponse> {
    let authenticated = user.map(|Extension(u)| u.0 != "anonymous").unwrap_or(false);
    Json(build_dashboard_response(&state, authenticated).await)
}

/// The upstream address `url` as the dashboard shows it: an `http(s)` address without its
/// userinfo, judged by the client's parser ([`crate::url_userinfo::for_dashboard`]); `None`
/// for one that is not shown.
fn shown_address(url: &str) -> Option<String> {
    crate::url_userinfo::for_dashboard(url).map(std::borrow::Cow::into_owned)
}

/// Build the dashboard JSON payload.
///
/// When `authenticated` is false, `proxy_upstreams` is redacted (empty vec)
/// to avoid leaking upstream registry topology to anonymous callers, and
/// `proxy_hidden` says a registry has upstreams. When it is true, each address
/// shows without the credentials it may carry.
pub async fn build_dashboard_response(state: &AppState, authenticated: bool) -> DashboardResponse {
    let mut total_storage: u64 = 0;
    let mut total_artifacts: usize = 0;
    let mut registry_card_stats = Vec::new();
    let mut mount_points = Vec::new();

    for reg in RegistryType::all() {
        if !state.enabled_registries.contains(reg) {
            continue;
        }

        let name = reg.as_str();
        let repos = state.repo_index.get(name, &state.storage).await;
        let size: u64 = repos.iter().map(|r| r.size).sum();
        let versions: usize = repos.iter().map(|r| r.versions).sum();

        total_storage += size;
        total_artifacts += versions;

        registry_card_stats.push(RegistryCardStats {
            name: name.to_string(),
            artifact_count: versions,
            downloads: state.metrics.get_registry_downloads(name),
            uploads: state.metrics.get_registry_uploads(name),
            size_bytes: size,
        });

        let configured = state.config.upstream_urls_of(*reg);
        // A caller NORA does not know sees no address; a known one sees each address the
        // client parser reads, and an address it cannot read stays hidden.
        let proxy_upstreams: Vec<String> = if authenticated {
            configured
                .iter()
                .filter_map(|url| shown_address(url))
                .collect()
        } else {
            vec![]
        };
        let proxy_hidden = proxy_upstreams.len() < configured.len();

        mount_points.push(MountPoint {
            registry: reg.display_name().to_string(),
            mount_path: reg.mount_point().to_string(),
            proxy_upstreams,
            proxy_hidden,
        });
    }

    let global_stats = GlobalStats {
        downloads: state.metrics.downloads(),
        uploads: state.metrics.uploads(),
        artifacts: total_artifacts as u64,
        cache_hit_percent: state.metrics.cache_hit_rate(),
        storage_bytes: total_storage,
    };

    let activity = state.activity.recent(20);
    let uptime_seconds = state.start_time.elapsed().as_secs();

    DashboardResponse {
        global_stats,
        registry_stats: registry_card_stats,
        mount_points,
        activity,
        uptime_seconds,
        startup_duration_ms: state.startup_duration_ms,
    }
}

pub async fn api_list(
    State(state): State<AppState>,
    Path(registry_type): Path<String>,
) -> Json<Vec<RepoInfo>> {
    let repos = state.repo_index.get(&registry_type, &state.storage).await;
    Json((*repos).clone())
}

pub async fn api_detail(
    State(state): State<AppState>,
    Path((registry_type, name)): Path<(String, String)>,
) -> Json<serde_json::Value> {
    match RegistryType::from_str_opt(&registry_type) {
        Some(RegistryType::Docker) => {
            let detail = get_docker_detail(&state, &name).await;
            Json(serde_json::to_value(detail).unwrap_or_default())
        }
        Some(RegistryType::Npm) => {
            let detail = get_npm_detail(&state.storage, &name, true, true).await;
            Json(serde_json::to_value(detail).unwrap_or_default())
        }
        Some(RegistryType::Cargo) => {
            let detail = get_cargo_detail(&state.storage, &name, true, true).await;
            Json(serde_json::to_value(detail).unwrap_or_default())
        }
        _ => Json(serde_json::json!({})),
    }
}

pub async fn api_search(
    State(state): State<AppState>,
    Path(registry_type): Path<String>,
    Query(params): Query<SearchQuery>,
) -> axum::response::Html<String> {
    let query = params.q.unwrap_or_default().to_lowercase();

    let repos = state.repo_index.get(&registry_type, &state.storage).await;

    let filtered: Vec<&RepoInfo> = if query.is_empty() {
        repos.iter().collect()
    } else {
        repos
            .iter()
            .filter(|r| r.name.to_lowercase().contains(&query))
            .collect()
    };

    // Return HTML fragment for HTMX
    let html = if filtered.is_empty() {
        r#"<tr><td colspan="4" class="px-6 py-12 text-center text-slate-500">
            <div class="text-4xl mb-2">🔍</div>
            <div>No matching repositories found</div>
        </td></tr>"#
            .to_string()
    } else {
        let folder_icon = r#"<svg class="w-4 h-4 flex-shrink-0 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"/></svg>"#;
        filtered
            .iter()
            .map(|repo| {
                let detail_url =
                    format!("/ui/{}/{}", registry_type, encode_uri_component(&repo.name));
                format!(
                    r#"
                <tr class="hover:bg-slate-700 cursor-pointer" onclick="window.location='{}'">
                    <td class="px-3 md:px-6 py-3 md:py-4">
                        <div class="flex items-center gap-3">{}<a href="{}" class="text-blue-400 hover:text-blue-300 font-medium">{}</a></div>
                    </td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-400 hidden md:table-cell">{}</td>
                    <td class="px-3 md:px-6 py-3 md:py-4 text-slate-500 text-sm hidden md:table-cell">{}</td>
                </tr>
            "#,
                    detail_url,
                    folder_icon,
                    detail_url,
                    html_escape(&repo.name),
                    repo.versions,
                    format_size(repo.size),
                    &repo.updated
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };

    axum::response::Html(html)
}

pub async fn get_docker_detail(state: &AppState, name: &str) -> DockerDetail {
    // List the bare-name manifests plus, for each configured upstream namespace,
    // this image's namespaced copy (docker/{ns}/{name}/manifests/). That is a
    // bounded number of listings — one per upstream — instead of scanning every
    // key under docker/, whose cost grew with the whole registry, not the
    // repository being viewed (#986).
    // A name behind a registry host is never stored bare: `docker/quay.io/…` is the copy an
    // upstream namespaced `quay.io` serves of another name. Its pushes are under `_/`.
    let host_first = name
        .split_once('/')
        .is_some_and(|(first, _)| first.contains('.'));
    let mut keys = if host_first {
        Vec::new()
    } else {
        state
            .storage
            .list(&format!("docker/{}/manifests/", name))
            .await
            .unwrap_or_default()
    };
    keys.extend(
        state
            .storage
            .list(&format!(
                "docker/{}/{}/manifests/",
                crate::config::QUALIFIED_PUSH_ROOT,
                name
            ))
            .await
            .unwrap_or_default(),
    );

    for upstream in &state.config.docker.upstreams {
        let ns = upstream.resolved_namespace();
        if ns.is_empty() {
            continue;
        }
        keys.extend(
            state
                .storage
                .list(&format!("docker/{}/{}/manifests/", ns, name))
                .await
                .unwrap_or_default(),
        );
    }
    keys.sort();
    keys.dedup();

    // Scheme-less host authority for `docker pull` commands.
    let registry_host = state.config.server.public_host();

    let mut tags = Vec::new();
    for key in &keys {
        // The tag is the segment after `/manifests/`, whatever the namespace
        // prefix (docker/{name}/... or docker/{ns}/{name}/...); sidecars and
        // digest copies are not tags.
        let tag_name = key
            .find("/manifests/")
            .map(|idx| &key[idx + "/manifests/".len()..])
            .and_then(crate::registry::docker::tag_from_manifest_file);

        if let Some(tag_name) = tag_name {
            // Load metadata from .meta.json file
            let meta_key = format!("{}.meta.json", key.trim_end_matches(".json"));
            let metadata = if let Ok(meta_data) = state.storage.get(&meta_key).await {
                serde_json::from_slice::<crate::registry::docker::ImageMetadata>(&meta_data)
                    .unwrap_or_default()
            } else {
                crate::registry::docker::ImageMetadata::default()
            };
            // #1114: downloads/last_pulled live in the pull-stats sidecar plus the
            // un-flushed in-memory delta, not the (now immutable after publish)
            // .meta.json. Other fields (push_timestamp, size, os/arch) stay in meta.
            let stats = crate::registry::docker::current_pull_stats(state, &meta_key).await;

            // Get file stats for created timestamp if metadata doesn't have push_timestamp
            let created = if metadata.push_timestamp > 0 {
                format_timestamp(metadata.push_timestamp)
            } else if let Some(file_meta) = state.storage.stat(key).await {
                format_timestamp(file_meta.modified)
            } else {
                "N/A".to_string()
            };

            // Calculate size from manifest layers (config + layers)
            let size = if metadata.size_bytes > 0 {
                metadata.size_bytes
            } else {
                // Parse manifest to get actual image size
                if let Ok(manifest_data) = state.storage.get(key).await {
                    if let Ok(manifest) =
                        serde_json::from_slice::<serde_json::Value>(&manifest_data)
                    {
                        let config_size = manifest
                            .get("config")
                            .and_then(|c| c.get("size"))
                            .and_then(|s| s.as_u64())
                            .unwrap_or(0);
                        let layers_size: u64 = manifest
                            .get("layers")
                            .and_then(|l| l.as_array())
                            .map(|layers| {
                                layers
                                    .iter()
                                    .filter_map(|l| l.get("size").and_then(|s| s.as_u64()))
                                    .sum()
                            })
                            .unwrap_or(0);
                        config_size + layers_size
                    } else {
                        0
                    }
                } else {
                    0
                }
            };

            // Format last_pulled (from the pull-stats sidecar + accumulator)
            let last_pulled = if stats.last_pulled > 0 {
                Some(format_timestamp(stats.last_pulled))
            } else {
                None
            };

            // Build pull command
            let pull_command = format!("docker pull {}/{}:{}", registry_host, name, tag_name);

            tags.push(TagInfo {
                name: tag_name.to_string(),
                size,
                created,
                downloads: stats.downloads,
                last_pulled,
                os: if metadata.os.is_empty() {
                    "unknown".to_string()
                } else {
                    metadata.os
                },
                arch: if metadata.arch.is_empty() {
                    "unknown".to_string()
                } else {
                    metadata.arch
                },
                layers_count: metadata.layers.len(),
                pull_command,
            });
        }
    }

    DockerDetail { tags }
}

/// The immediate children of a Maven directory, folded from the repository index (#1216):
/// no storage is walked on a page visit. Returns (entries, is_leaf); a leaf holds files but
/// no directories, as a version directory does. An index entry is a directory holding files,
/// carrying their count (sidecars and maven-metadata.xml not counted, as the dashboard counts
/// them), their bytes (sidecars included) and the newest of their times; a child adds up every
/// entry at or below it. Nothing at or below `path` is (vec![], false).
pub fn maven_dir_listing(index: &[RepoInfo], path: &str) -> (Vec<RepoInfo>, bool) {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    let mut holds_files = false;
    let mut groups: HashMap<&str, (usize, u64, u64)> = HashMap::new();
    for entry in index {
        if entry.name == path {
            holds_files = true;
            continue;
        }
        let Some(rest) = entry.name.strip_prefix(&prefix) else {
            continue;
        };
        let child = rest.split('/').next().unwrap_or(rest);
        let group = groups.entry(child).or_insert((0, 0, 0));
        group.0 += entry.versions;
        group.1 += entry.size;
        group.2 = group.2.max(entry.modified);
    }
    if groups.is_empty() {
        return (vec![], holds_files);
    }

    let mut result: Vec<RepoInfo> = groups
        .into_iter()
        .map(|(name, (count, size, modified))| RepoInfo {
            name: name.to_string(),
            versions: count,
            size,
            updated: format_timestamp(modified),
            modified,
            ..Default::default()
        })
        .collect();
    result.sort_by(|a, b| a.name.cmp(&b.name));

    (result, false)
}

/// The files of one Maven directory with their sizes, from one listing that carries them.
pub async fn get_maven_detail(storage: &Storage, path: &str) -> MavenDetail {
    let prefix = format!("maven/{}/", path);
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();

    let artifacts = entries
        .into_iter()
        .filter_map(|(key, meta)| {
            let filename = key.strip_prefix(&prefix)?;
            (!filename.contains('/')).then(|| MavenArtifact {
                filename: filename.to_string(),
                size: meta.size,
            })
        })
        .collect();

    MavenDetail { artifacts }
}

/// The files under one prefix with their size and time, from listings rather than a stat
/// per file — a HEAD per file on an object store (#1172).
struct Listed {
    /// Under the current form of their keys, named as reads find them.
    current: Vec<(String, crate::storage::FileMeta)>,
    /// Every file a read finds, by key: `current`, and the files stored under an older form
    /// of their key that reads still fall back to (`_at_`, NORA 0.9.2 and earlier, on S3), the
    /// current form first as a read tries it first.
    readable: HashMap<String, crate::storage::FileMeta>,
}

impl Listed {
    /// The files under `prefix`; `None` when a listing fails. A failed listing is not an
    /// empty one: the caller then asks per file, as before #1172, instead of showing what
    /// is stored as missing.
    async fn of(storage: &Storage, prefix: &str) -> Option<Listed> {
        let listed = match storage.list_with_meta_as_read(prefix).await {
            Ok(listed) => listed,
            Err(e) => {
                tracing::warn!(prefix, error = %e, "listing failed; the page reads each file's metadata instead");
                return None;
            }
        };
        let current = listed.current;
        let mut readable: HashMap<_, _> = listed.older.unwrap_or_default().into_iter().collect();
        readable.extend(current.iter().cloned());
        Some(Listed { current, readable })
    }
}

/// What a read finds of `key`: from `listed` when its listings answered, else a stat.
async fn stored_meta(
    storage: &Storage,
    listed: Option<&Listed>,
    key: &str,
) -> Option<crate::storage::FileMeta> {
    match listed {
        Some(files) => files.readable.get(key).cloned(),
        None => storage.stat(key).await,
    }
}

/// The versions a package's stored tarballs add to the ones its packument names (`listed`,
/// shown or not): each stored file curation's parser reads as a tarball of `name` — any
/// layout it reads — once, so one version stored in two layouts is one version, and none
/// the packument names. `stored` holds file names relative to `npm/<name>/tarballs/`.
fn stored_only_versions(
    name: &str,
    listed: &std::collections::HashSet<String>,
    stored: impl IntoIterator<Item = (String, crate::storage::FileMeta)>,
) -> Vec<(String, crate::storage::FileMeta)> {
    let mut seen = listed.clone();
    stored
        .into_iter()
        .filter_map(|(file, meta)| {
            let version = crate::curation::parse_npm_tarball_version(name, &file)?;
            seen.insert(version.clone()).then_some((version, meta))
        })
        .collect()
}

pub async fn get_npm_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let metadata_key = crate::registry::npm::packument_key_for_reading(storage, name).await;

    let mut stable_versions = Vec::new();
    let mut prerelease_count: usize = 0;
    // Every version the packument names, shown or not, so a stored tarball adds only the rest.
    let mut listed = std::collections::HashSet::new();

    // The package's stored tarballs with their sizes, from listings: whether a version the
    // packument names is cached is looked up there, not stat'ed per version (#1172).
    let tarballs = format!("npm/{}/tarballs/", name);
    let stored = Listed::of(storage, &tarballs).await;

    // Parse metadata.json for version info
    if let Ok(data) = storage.get(&metadata_key).await {
        if let Ok(metadata) = serde_json::from_slice::<serde_json::Value>(&data) {
            if let Some(versions_obj) = metadata.get("versions").and_then(|v| v.as_object()) {
                let time_obj = metadata.get("time").and_then(|t| t.as_object());

                for (version, info) in versions_obj {
                    listed.insert(version.clone());
                    let is_prerelease = version.contains('-');

                    let meta_size = info
                        .get("dist")
                        .and_then(|d| d.get("unpackedSize"))
                        .and_then(|s| s.as_u64())
                        .unwrap_or(0);

                    let published = time_obj
                        .and_then(|t| t.get(version))
                        .and_then(|p| p.as_str())
                        .map(|s| s.get(..10).unwrap_or(s).to_string())
                        .unwrap_or_else(|| "N/A".to_string());

                    // Count pre-release, skip unless toggled
                    if is_prerelease {
                        prerelease_count += 1;
                        if !show_prerelease {
                            continue;
                        }
                    }

                    // Check if tarball is actually cached on disk
                    // For scoped packages (@scope/name), tarball uses just the "name" part
                    let name_part = if name.contains('/') {
                        name.rsplit('/').next().unwrap_or(name)
                    } else {
                        name
                    };
                    let tarball_key =
                        format!("npm/{}/tarballs/{}-{}.tgz", name, name_part, version);
                    let (size, cached) =
                        match stored_meta(storage, stored.as_ref(), &tarball_key).await {
                            Some(meta) => (meta.size, true),
                            None => (meta_size, false),
                        };

                    stable_versions.push(VersionInfo {
                        version: version.clone(),
                        size,
                        published,
                        cached,
                        annotations: Annotations::default(),
                    });
                }
            }
        }
    }

    // A tarball stored without its packument is a stored version too: a lockfile install
    // fetches tarballs only, and with release dates off no packument is cached. List every
    // stored tarball of this package the packument does not name.
    if let Some(stored) = stored {
        let files = stored
            .current
            .into_iter()
            .filter_map(|(key, meta)| Some((key.strip_prefix(&tarballs)?.to_string(), meta)));
        for (version, meta) in stored_only_versions(name, &listed, files) {
            if version.contains('-') {
                prerelease_count += 1;
                if !show_prerelease {
                    continue;
                }
            }
            stable_versions.push(VersionInfo {
                version,
                size: meta.size,
                published: format_timestamp(meta.modified),
                cached: true,
                annotations: Annotations::default(),
            });
        }
    }

    // Sort by version (semver-like, newest first)
    stable_versions.sort_by(|a, b| {
        let a_parts: Vec<u32> = a
            .version
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|s| s.parse().ok())
            .collect();
        let b_parts: Vec<u32> = b
            .version
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|s| s.parse().ok())
            .collect();
        b_parts.cmp(&a_parts)
    });

    let total_stable = stable_versions
        .iter()
        .filter(|v| !v.version.contains('-'))
        .count();

    // Limit default view to 20 versions when not showing all
    if !show_prerelease && !show_all && stable_versions.len() > 20 {
        stable_versions.truncate(20);
    }

    // Extract package-level metadata from the same JSON
    let mut metadata = PackageMetadata::default();
    if let Ok(data) = storage.get(&metadata_key).await {
        if let Ok(meta_json) = serde_json::from_slice::<serde_json::Value>(&data) {
            metadata.description = meta_json
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            metadata.license = meta_json
                .get("license")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            metadata.author = meta_json.get("author").and_then(|v| {
                // author can be a string or { name: "..." }
                v.as_str().map(|s| s.to_string()).or_else(|| {
                    v.get("name")
                        .and_then(|n| n.as_str())
                        .map(|s| s.to_string())
                })
            });
            metadata.homepage = meta_json
                .get("homepage")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .filter(|s| sanitize_href(s).is_some())
                .map(|s| s.to_string());
            metadata.repository = meta_json
                .get("repository")
                .and_then(|v| {
                    // repository can be a string or { url: "..." }
                    v.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| v.get("url").and_then(|u| u.as_str()).map(|s| s.to_string()))
                })
                .map(|s| {
                    s.trim_start_matches("git+")
                        .trim_end_matches(".git")
                        .to_string()
                })
                .filter(|s| sanitize_href(s).is_some());
            metadata.keywords = meta_json
                .get("keywords")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
        }
    }

    PackageDetail {
        versions: stable_versions,
        prerelease_count,
        total_stable,
        metadata,
    }
}

pub async fn get_cargo_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let prefix = format!("cargo/{}/", name);
    // Size and time come with the listing, not a stat (a HEAD) per crate file (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();

    let mut versions = Vec::new();
    for (key, meta) in entries.iter().filter(|(k, _)| ends_with_ci(k, ".crate")) {
        if let Some(rest) = key.strip_prefix(&prefix) {
            let parts: Vec<_> = rest.split('/').collect();
            if !parts.is_empty() {
                versions.push(VersionInfo {
                    version: parts[0].to_string(),
                    size: meta.size,
                    published: format_timestamp(meta.modified),
                    cached: true,
                    annotations: Annotations::default(),
                });
            }
        }
    }

    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);

    // Extract crate metadata from cached metadata.json
    let mut metadata = PackageMetadata::default();
    let cargo_meta_key = format!("cargo/{}/metadata.json", name);
    if let Ok(data) = storage.get(&cargo_meta_key).await {
        if let Ok(meta_json) = serde_json::from_slice::<serde_json::Value>(&data) {
            let crate_obj = meta_json.get("crate").unwrap_or(&meta_json);
            metadata.description = crate_obj
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            metadata.homepage = crate_obj
                .get("homepage")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .filter(|s| sanitize_href(s).is_some())
                .map(|s| s.to_string());
            metadata.repository = crate_obj
                .get("repository")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .filter(|s| sanitize_href(s).is_some())
                .map(|s| s.to_string());
            // Cargo uses documentation field as well; use homepage fallback
            if metadata.homepage.is_none() {
                metadata.homepage = crate_obj
                    .get("documentation")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .filter(|s| sanitize_href(s).is_some())
                    .map(|s| s.to_string());
            }
            metadata.keywords = crate_obj
                .get("keywords")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            // Merge categories into keywords for cargo
            if let Some(cats) = crate_obj.get("categories").and_then(|v| v.as_array()) {
                for cat in cats {
                    if let Some(s) = cat.as_str() {
                        if !metadata.keywords.contains(&s.to_string()) {
                            metadata.keywords.push(s.to_string());
                        }
                    }
                }
            }
        }
    }

    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata,
    }
}

pub async fn get_pypi_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let prefix = format!("pypi/{}/", name);
    // Size and time come with the listing, not a stat (a HEAD) per file (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();

    let mut versions = Vec::new();
    for (key, meta) in &entries {
        if let Some(filename) = key.strip_prefix(&prefix) {
            if let Some(version) = extract_pypi_version(name, filename) {
                versions.push(VersionInfo {
                    version,
                    size: meta.size,
                    published: format_timestamp(meta.modified),
                    cached: true,
                    annotations: Annotations::default(),
                });
            }
        }
    }

    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// List immediate children of a Go namespace path for hierarchical browsing.
/// Returns (entries, is_leaf_module). A leaf module has an `@v/` subdirectory.
pub async fn get_go_dir_listing(storage: &Storage, path: &str) -> (Vec<RepoInfo>, bool) {
    let prefix = if path.is_empty() {
        "go/".to_string()
    } else {
        format!("go/{}/", path)
    };
    // Size and time come with the listing: a stat per file is a HEAD per file on an
    // object store (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();

    if entries.is_empty() {
        return (vec![], false);
    }

    // Leaf detection: if any key under this prefix contains /@v/ → this is a module
    let is_module = entries.iter().any(|(k, _)| {
        k.strip_prefix(&prefix)
            .is_some_and(|r| r.starts_with("@v/"))
    });
    if is_module {
        return (vec![], true);
    }

    // Group by immediate child segment (skip @latest and other direct files)
    let mut groups: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (key, meta) in &entries {
        if let Some(rest) = key.strip_prefix(&prefix) {
            if rest.is_empty() || !rest.contains('/') {
                continue;
            }
            let child_name = rest.split('/').next().unwrap_or(rest).to_string();
            // Skip @v and @latest markers — they are not namespace directories
            if child_name.starts_with('@') {
                continue;
            }
            let entry = groups.entry(child_name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            entry.2 = entry.2.max(meta.modified);
        }
    }

    let mut result: Vec<RepoInfo> = groups
        .into_iter()
        .map(|(name, (count, size, modified))| RepoInfo {
            name,
            versions: count,
            size,
            updated: format_timestamp(modified),
            ..Default::default()
        })
        .collect();
    result.sort_by(|a, b| a.name.cmp(&b.name));

    (result, false)
}

/// List Ansible Galaxy namespaces or collections within a namespace.
///
/// - `path == ""` → group all `ansible/download/*.tar.gz` by namespace, return `Vec<RepoInfo>`
///   where `name` = namespace, `versions` = collection count.
/// - `path == "community"` → filter by namespace, group by collection name, return `Vec<RepoInfo>`
///   where `name` = collection name, `versions` = version count.
///
/// Filenames follow the Galaxy convention: `{namespace}-{name}-{version}.tar.gz`.
/// Namespace and name are `[a-z0-9_]+`, so the first `-` is an unambiguous separator.
/// Does NOT call `storage.stat` — avoids latency on large collection counts.
pub async fn get_ansible_namespace_listing(storage: &Storage, path: &str) -> Vec<RepoInfo> {
    let keys = storage.list("ansible/download/").await.unwrap_or_default();

    if keys.is_empty() {
        return vec![];
    }

    // Parse filenames: {ns}-{name}-{version}.tar.gz
    // splitn(3, '-') → [ns, name, version_with_ext]
    struct Parsed {
        namespace: String,
        collection: String,
    }
    let mut parsed: Vec<Parsed> = Vec::new();
    for key in &keys {
        if let Some(filename) = key
            .strip_prefix("ansible/download/")
            .and_then(|f| f.strip_suffix(".tar.gz"))
        {
            let parts: Vec<&str> = filename.splitn(3, '-').collect();
            if parts.len() == 3 && !parts[0].is_empty() && !parts[1].is_empty() {
                parsed.push(Parsed {
                    namespace: parts[0].to_string(),
                    collection: parts[1].to_string(),
                });
            }
        }
    }

    if path.is_empty() {
        // Root: group by namespace, count distinct collections per namespace
        let mut ns_collections: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
        for p in &parsed {
            ns_collections
                .entry(p.namespace.clone())
                .or_default()
                .insert(p.collection.clone());
        }
        let mut result: Vec<RepoInfo> = ns_collections
            .into_iter()
            .map(|(ns, cols)| RepoInfo {
                name: ns,
                versions: cols.len(),
                ..Default::default()
            })
            .collect();
        result.sort_by(|a, b| a.name.cmp(&b.name));
        result
    } else {
        // Namespace level: filter by namespace, group by collection name, count versions
        let mut col_counts: HashMap<String, usize> = HashMap::new();
        for p in &parsed {
            if p.namespace == path {
                *col_counts.entry(p.collection.clone()).or_insert(0) += 1;
            }
        }
        let mut result: Vec<RepoInfo> = col_counts
            .into_iter()
            .map(|(col, count)| RepoInfo {
                name: col,
                versions: count,
                ..Default::default()
            })
            .collect();
        result.sort_by(|a, b| a.name.cmp(&b.name));
        result
    }
}

pub async fn get_go_detail(
    storage: &Storage,
    module: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let prefix = format!("go/{}/@v/", module);

    // Read version list file (populated by go proxy on list requests)
    let list_key = format!("{}list", prefix);
    let mut known_versions: Vec<String> = Vec::new();
    if let Ok(data) = storage.get(&list_key).await {
        if let Ok(text) = String::from_utf8(data.to_vec()) {
            for line in text.lines() {
                let v = line.trim();
                if !v.is_empty() {
                    known_versions.push(v.to_string());
                }
            }
        }
    }

    // Also scan for .zip files that might exist without being in the list. The listings
    // carry each file's size and time, so no version costs a stat (#1172).
    let stored = Listed::of(storage, &prefix).await;
    let current = stored
        .as_ref()
        .map(|l| l.current.as_slice())
        .unwrap_or_default();
    for (key, _) in current.iter().filter(|(k, _)| ends_with_ci(k, ".zip")) {
        if let Some(rest) = key.strip_prefix(&prefix) {
            if let Some(version) = rest.strip_suffix(".zip") {
                if !known_versions.iter().any(|v| v == version) {
                    known_versions.push(version.to_string());
                }
            }
        }
    }

    let list_ts = stored_meta(storage, stored.as_ref(), &list_key)
        .await
        .map(|m| format_timestamp(m.modified))
        .unwrap_or_else(|| "N/A".to_string());

    let mut versions = Vec::new();
    for v in &known_versions {
        let zip_key = format!("{}{}.zip", prefix, v);
        let (size, published, cached) =
            if let Some(meta) = stored_meta(storage, stored.as_ref(), &zip_key).await {
                (meta.size, format_timestamp(meta.modified), true)
            } else {
                (0, list_ts.clone(), false)
            };
        versions.push(VersionInfo {
            version: v.clone(),
            size,
            published,
            cached,
            annotations: Annotations::default(),
        });
    }

    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// Generic detail for new-format registries (NuGet, Gems, Terraform, Ansible, Pub, Conan).
/// Reads version info from storage using registry-specific paths.
pub async fn get_generic_detail(
    storage: &Storage,
    registry: &str,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let name_lower = name.to_lowercase();

    match RegistryType::from_str_opt(registry) {
        Some(RegistryType::Nuget) => {
            get_nuget_detail(storage, &name_lower, show_prerelease, show_all).await
        }
        Some(RegistryType::Conan) => {
            get_conan_detail(storage, &name_lower, show_prerelease, show_all).await
        }
        Some(RegistryType::Rpm) => get_rpm_detail(storage, name, show_all).await,
        Some(RegistryType::Deb) => get_deb_detail(storage, name, show_all).await,
        Some(RegistryType::Gems) => {
            get_gems_detail(storage, &name_lower, show_prerelease, show_all).await
        }
        Some(RegistryType::PubDart) => {
            get_pub_detail(storage, &name_lower, show_prerelease, show_all).await
        }
        Some(RegistryType::Ansible) => {
            get_ansible_detail(storage, &name_lower, show_prerelease, show_all).await
        }
        Some(RegistryType::Cpan) => {
            get_cpan_detail(storage, &name_lower, show_prerelease, show_all).await
        }
        _ => {
            get_storage_scan_detail(storage, registry, &name_lower, show_prerelease, show_all).await
        }
    }
}

async fn get_nuget_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    // Load registration index for real published dates from upstream metadata
    let reg_key = format!("nuget/registration/{}/index.json", name);
    let reg_meta = load_nuget_registration_meta(storage, &reg_key).await;

    // Extract package-level metadata from the registration index
    let metadata = load_nuget_package_metadata(storage, &reg_key).await;

    let key = format!("nuget/flatcontainer/{}/index.json", name);
    if let Ok(data) = storage.get(&key).await {
        if let Ok(index) = serde_json::from_slice::<serde_json::Value>(&data) {
            if let Some(versions) = index.get("versions").and_then(|v| v.as_array()) {
                let fallback_ts = storage
                    .stat(&key)
                    .await
                    .map(|m| format_timestamp(m.modified))
                    .unwrap_or_else(|| "N/A".to_string());

                let mut stable_versions = Vec::new();
                let mut prerelease_count: usize = 0;

                for v in versions.iter().rev().filter_map(|v| v.as_str()) {
                    let is_prerelease = v.contains('-');

                    // Get published date from registration metadata
                    let (published, _upstream_size) = reg_meta
                        .get(v)
                        .map(|(p, s)| (p.clone(), *s))
                        .unwrap_or_else(|| (fallback_ts.clone(), 0));

                    // Skip unlisted (NuGet convention: published=1900-01-01)
                    if published.starts_with("1900") {
                        continue;
                    }

                    // Count pre-release, skip unless toggled
                    if is_prerelease {
                        prerelease_count += 1;
                        if !show_prerelease {
                            continue;
                        }
                    }

                    // Check if .nupkg is cached locally
                    let nupkg_key =
                        format!("nuget/flatcontainer/{}/{}/{}.{}.nupkg", name, v, name, v);
                    let (size, cached) = if let Some(meta) = storage.stat(&nupkg_key).await {
                        (meta.size, true)
                    } else {
                        (0, false)
                    };

                    stable_versions.push(VersionInfo {
                        version: v.to_string(),
                        size,
                        published,
                        cached,
                        annotations: Annotations::default(),
                    });
                }

                let total_stable = stable_versions
                    .iter()
                    .filter(|v| !v.version.contains('-'))
                    .count();
                // Limit default view to 20 versions when not showing all
                if !show_prerelease && !show_all && stable_versions.len() > 20 {
                    stable_versions.truncate(20);
                }

                return PackageDetail {
                    versions: stable_versions,
                    prerelease_count,
                    total_stable,
                    metadata,
                };
            }
        }
    }
    PackageDetail {
        versions: vec![],
        prerelease_count: 0,
        total_stable: 0,
        metadata,
    }
}

/// Extract per-version (published, packageSize) from cached NuGet registration index.
async fn load_nuget_registration_meta(
    storage: &Storage,
    key: &str,
) -> HashMap<String, (String, u64)> {
    let mut map = HashMap::new();
    let data = match storage.get(key).await {
        Ok(d) => d,
        Err(_) => return map,
    };
    let json: serde_json::Value = match serde_json::from_slice(&data) {
        Ok(v) => v,
        Err(_) => return map,
    };
    if let Some(pages) = json.get("items").and_then(|v| v.as_array()) {
        for page in pages {
            if let Some(items) = page.get("items").and_then(|v| v.as_array()) {
                for item in items {
                    if let Some(entry) = item.get("catalogEntry") {
                        let ver = entry
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        let published = entry
                            .get("published")
                            .and_then(|v| v.as_str())
                            .map(|s| s.split('T').next().unwrap_or(s).to_string())
                            .unwrap_or_else(|| "N/A".to_string());
                        let size = entry
                            .get("packageSize")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        if !ver.is_empty() {
                            map.insert(ver.to_string(), (published, size));
                        }
                    }
                }
            }
        }
    }
    map
}

/// Extract package-level metadata (description, authors, tags) from NuGet registration index.
/// Uses the latest catalogEntry in the index.
async fn load_nuget_package_metadata(storage: &Storage, key: &str) -> PackageMetadata {
    let mut metadata = PackageMetadata::default();
    let data = match storage.get(key).await {
        Ok(d) => d,
        Err(_) => return metadata,
    };
    let json: serde_json::Value = match serde_json::from_slice(&data) {
        Ok(v) => v,
        Err(_) => return metadata,
    };
    // Walk pages → items → catalogEntry, take the last (newest) entry with data
    if let Some(pages) = json.get("items").and_then(|v| v.as_array()) {
        for page in pages.iter().rev() {
            if let Some(items) = page.get("items").and_then(|v| v.as_array()) {
                for item in items.iter().rev() {
                    if let Some(entry) = item.get("catalogEntry") {
                        if metadata.description.is_none() {
                            metadata.description = entry
                                .get("description")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string());
                        }
                        if metadata.author.is_none() {
                            metadata.author = entry
                                .get("authors")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string());
                        }
                        if metadata.keywords.is_empty() {
                            if let Some(tags) = entry.get("tags").and_then(|v| v.as_array()) {
                                metadata.keywords = tags
                                    .iter()
                                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                    .collect();
                            } else if let Some(tags_str) =
                                entry.get("tags").and_then(|v| v.as_str())
                            {
                                // NuGet sometimes stores tags as space-separated string
                                metadata.keywords =
                                    tags_str.split_whitespace().map(|s| s.to_string()).collect();
                            }
                        }
                        // Once we have all fields, stop iterating
                        if metadata.description.is_some() && metadata.author.is_some() {
                            return metadata;
                        }
                    }
                }
            }
        }
    }
    metadata
}

async fn get_conan_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    // Conan: conan/{name}/{version}/_/_/revisions.json (metadata)
    // Actual files: conan/{name}/{version}/_/_/{rrev}/export/* or /packages/*/
    let prefix = format!("conan/{}/", name);
    // Size and time come with the listing, not a stat (a HEAD) per file (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();
    let mut version_data: HashMap<String, (u64, u64, bool)> = HashMap::new(); // (size, mtime, has_content)

    for (key, meta) in &entries {
        if let Some(rest) = key.strip_prefix(&prefix) {
            if let Some(version) = rest.split('/').next() {
                let entry = version_data
                    .entry(version.to_string())
                    .or_insert((0, 0, false));
                if !ends_with_ci(key, "/revisions.json") {
                    entry.0 += meta.size;
                    entry.2 = true;
                }
                entry.1 = entry.1.max(meta.modified);
            }
        }
    }

    let mut versions: Vec<VersionInfo> = version_data
        .into_iter()
        .map(|(version, (size, modified, has_content))| VersionInfo {
            version,
            size,
            published: format_timestamp(modified),
            cached: has_content,
            annotations: Annotations::default(),
        })
        .collect();
    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// RPM: the UI "package" is a repository; each row is one stored package
/// (NEVRA). Reads the per-package metadata sidecars written at upload —
/// never the .rpm payloads. No prerelease filter: NEVRA strings always
/// contain '-' and would all be misclassified as prerelease.
async fn get_rpm_detail(storage: &Storage, repo: &str, show_all: bool) -> PackageDetail {
    let prefix = format!("rpm/{}/.nora-meta/", repo);
    let keys = storage.list(&prefix).await.unwrap_or_default();
    let mut versions = Vec::new();

    for key in &keys {
        let Ok(data) = storage.get(key).await else {
            continue;
        };
        let Ok(rec) = serde_json::from_slice::<serde_json::Value>(&data) else {
            continue;
        };
        let s = |f: &str| {
            rec.get(f)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        versions.push(VersionInfo {
            version: format!(
                "{}-{}-{}.{}",
                s("name"),
                s("version"),
                s("release"),
                s("arch")
            ),
            size: rec
                .get("size_package")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            published: format_timestamp(rec.get("file_time").and_then(|v| v.as_u64()).unwrap_or(0)),
            cached: true,
            annotations: Annotations::default(),
        });
    }

    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let total = versions.len();
    if !show_all && versions.len() > 20 {
        versions.truncate(20);
    }
    PackageDetail {
        versions,
        prerelease_count: 0,
        total_stable: total,
        metadata: PackageMetadata::default(),
    }
}

/// Debian: the UI "package" is a repository; each row is one stored package
/// (package_version_arch). Reads the per-package control sidecars written at
/// upload — never the .deb payloads. No prerelease filter: Debian versions
/// routinely contain '-' and would all be misclassified as prerelease.
async fn get_deb_detail(storage: &Storage, repo: &str, show_all: bool) -> PackageDetail {
    let prefix = format!("deb/{}/.nora-meta/", repo);
    let keys = storage.list(&prefix).await.unwrap_or_default();
    let mut versions = Vec::new();

    for key in &keys {
        let Ok(data) = storage.get(key).await else {
            continue;
        };
        let Ok(rec) = serde_json::from_slice::<serde_json::Value>(&data) else {
            continue;
        };
        let s = |f: &str| {
            rec.get(f)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let published = storage
            .stat(key)
            .await
            .map(|m| format_timestamp(m.modified))
            .unwrap_or_else(|| "N/A".to_string());
        versions.push(VersionInfo {
            version: format!("{}_{}_{}", s("package"), s("version"), s("arch")),
            size: rec.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
            published,
            cached: true,
            annotations: Annotations::default(),
        });
    }

    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let total = versions.len();
    if !show_all && versions.len() > 20 {
        versions.truncate(20);
    }
    PackageDetail {
        versions,
        prerelease_count: 0,
        total_stable: total,
        metadata: PackageMetadata::default(),
    }
}

async fn get_gems_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    // Read compact index: gems/info/{name}
    // Format: "VERSION DEPS|checksum:HEX" per line, first line is "---"
    let info_key = format!("gems/info/{}", name);
    let info_ts = storage
        .stat(&info_key)
        .await
        .map(|m| format_timestamp(m.modified))
        .unwrap_or_else(|| "N/A".to_string());

    let mut versions = Vec::new();

    if let Ok(data) = storage.get(&info_key).await {
        if let Ok(text) = String::from_utf8(data.to_vec()) {
            for line in text.lines() {
                if line.starts_with('-') || line.is_empty() {
                    continue;
                }
                // "1.3.0 deps...|checksum:..." — version is first token
                let version = match line.split_whitespace().next() {
                    Some(v) if !v.is_empty() => v.to_string(),
                    _ => continue,
                };

                // Check if .gem is cached
                let gem_key = format!("gems/gems/{}-{}.gem", name, version);
                let (size, published, cached) = if let Some(meta) = storage.stat(&gem_key).await {
                    (meta.size, format_timestamp(meta.modified), true)
                } else {
                    (0, info_ts.clone(), false)
                };

                versions.push(VersionInfo {
                    version,
                    size,
                    published,
                    cached,
                    annotations: Annotations::default(),
                });
            }
        }
    }

    // Reverse: newest first (compact index is chronological)
    versions.reverse();
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

async fn get_pub_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    // Pub: pub/packages/{name}/versions/{version}.tar.gz
    let prefix = format!("pub/packages/{}/versions/", name);
    // Size and time come with the listing, not a stat (a HEAD) per archive (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();
    let mut versions = Vec::new();

    for (key, meta) in &entries {
        if ends_with_ci(key, ".sha256") {
            continue;
        }
        if let Some(rest) = key.strip_prefix(&prefix) {
            let version = rest.trim_end_matches(".tar.gz").to_string();
            if !version.is_empty() {
                versions.push(VersionInfo {
                    version,
                    size: meta.size,
                    published: format_timestamp(meta.modified),
                    cached: true,
                    annotations: Annotations::default(),
                });
            }
        }
    }
    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// Ansible Galaxy collection detail: list versions of `{ns}.{name}`.
/// Files stored as `ansible/download/{ns}-{name}-{ver}.tar.gz`.
async fn get_ansible_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    // name comes as "community.general" → split to (ns, collection)
    let (ns, col) = match name.split_once('.') {
        Some(pair) => pair,
        None => {
            return PackageDetail {
                versions: vec![],
                prerelease_count: 0,
                total_stable: 0,
                metadata: PackageMetadata::default(),
            };
        }
    };

    // Size and time come with the listing, not a stat (a HEAD) per archive (#1172).
    let entries = storage
        .list_with_meta("ansible/download/")
        .await
        .unwrap_or_default();
    let prefix = format!("{}-{}-", ns, col);
    let mut versions = Vec::new();

    for (key, meta) in &entries {
        if let Some(filename) = key
            .strip_prefix("ansible/download/")
            .and_then(|f| f.strip_suffix(".tar.gz"))
        {
            if let Some(version) = filename.strip_prefix(&prefix) {
                if !version.is_empty() {
                    versions.push(VersionInfo {
                        version: version.to_string(),
                        size: meta.size,
                        published: format_timestamp(meta.modified),
                        cached: true,
                        annotations: Annotations::default(),
                    });
                }
            }
        }
    }

    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// List subdirectories/files at a CPAN path level under cpan/authors/id/
pub async fn get_cpan_dir_listing(storage: &Storage, path: &str) -> Vec<RepoInfo> {
    let prefix = if path.is_empty() {
        "cpan/authors/id/".to_string()
    } else {
        format!("cpan/authors/id/{}/", path.trim_end_matches('/'))
    };
    let keys = storage.list(&prefix).await.unwrap_or_default();
    if keys.is_empty() {
        return vec![];
    }

    // At the author level, collapse release archives into distributions. CPAN
    // stores every version in the same directory alongside CHECKSUMS, .meta and
    // .readme files; those sidecars are not separate artifacts in the UI.
    if path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .count()
        == 3
    {
        let mut distributions: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
        for key in &keys {
            let Some(filename) = key.strip_prefix(&prefix) else {
                continue;
            };
            if filename.contains('/') {
                continue;
            }
            if let Some((distribution, version)) =
                crate::registry::cpan::parse_dist_archive_filename(filename)
            {
                distributions
                    .entry(distribution.to_string())
                    .or_default()
                    .insert(version.to_string());
            }
        }

        let mut result: Vec<RepoInfo> = distributions
            .into_iter()
            .map(|(name, versions)| RepoInfo {
                name,
                versions: versions.len(),
                ..Default::default()
            })
            .collect();
        result.sort_by(|a, b| a.name.cmp(&b.name));
        return result;
    }

    let mut entries: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for key in &keys {
        if let Some(rest) = key.strip_prefix(&prefix) {
            let next_segment = rest.split('/').next().unwrap_or(rest);
            if next_segment.is_empty() {
                continue;
            }
            let entry = entries.entry(next_segment.to_string()).or_insert((0, 0, 0));
            entry.0 += 1;
        }
    }

    let mut result: Vec<RepoInfo> = entries
        .into_iter()
        .map(|(name, (count, _, _))| RepoInfo {
            name,
            versions: count,
            ..Default::default()
        })
        .collect();
    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

/// CPAN detail: list cached releases for one distribution.
/// `name` is the full relative path like `L/LC/LCONS/Net-STOMP-Client`.
pub async fn get_cpan_detail(
    storage: &Storage,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let Some((author_path, distribution)) = name.rsplit_once('/') else {
        return PackageDetail {
            versions: vec![],
            prerelease_count: 0,
            total_stable: 0,
            metadata: PackageMetadata::default(),
        };
    };
    let prefix = format!("cpan/authors/id/{author_path}/");
    let files = storage.list_with_meta(&prefix).await.unwrap_or_default();
    let mut by_version: HashMap<String, (u64, u64)> = HashMap::new();

    for (key, file_meta) in files {
        let Some(filename) = key.strip_prefix(&prefix) else {
            continue;
        };
        if filename.contains('/') {
            continue;
        }
        let Some((candidate, version)) =
            crate::registry::cpan::parse_dist_archive_filename(filename)
        else {
            continue;
        };
        if candidate != distribution {
            continue;
        }

        // A release can occasionally exist in more than one archive format.
        // Show one version row and retain the largest archive's size.
        let entry = by_version
            .entry(version.to_string())
            .or_insert((file_meta.size, file_meta.modified));
        if file_meta.size > entry.0 {
            entry.0 = file_meta.size;
        }
        entry.1 = entry.1.max(file_meta.modified);
    }

    let mut versions: Vec<VersionInfo> = by_version
        .into_iter()
        .map(|(version, (size, modified))| VersionInfo {
            version,
            size,
            published: format_timestamp(modified),
            cached: true,
            annotations: Annotations::default(),
        })
        .collect();
    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_cpan_release_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// Composer detail: the versions of `vendor/package` NORA holds an archive of, uploaded
/// and cached, newest first. `name` must be a valid package name; any other yields none.
pub async fn get_composer_detail(storage: &Storage, name: &str) -> ComposerDetail {
    let versions = crate::registry::composer::stored_versions(storage, name)
        .await
        .into_iter()
        .map(|v| ComposerVersion {
            version: v.version,
            size: v.size,
            published: format_timestamp(v.modified),
            hosted: v.hosted,
        })
        .collect();
    ComposerDetail { versions }
}

/// Hugging Face detail: the files cached for repository `repo` (`name` or `org/name`), each
/// under the digest it is stored by, newest first. `None` when `repo` is not a repository id
/// (one or two segments of letters, digits, `-`, `_` and `.`, starting with a letter or digit).
pub async fn get_hf_detail(storage: &Storage, repo: &str) -> Option<PackageDetail> {
    let segments: Vec<&str> = repo.split('/').collect();
    let valid = (1..=2).contains(&segments.len())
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
    if !valid {
        return None;
    }
    let prefix = format!("hf/models/{}/blobs/", repo.to_ascii_lowercase());
    let mut files: Vec<(String, u64, u64)> = storage
        .list_with_meta(&prefix)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(key, meta)| {
            let digest = key.strip_prefix(&prefix)?;
            (!digest.is_empty() && !digest.contains('/'))
                .then(|| (digest.to_string(), meta.size, meta.modified))
        })
        .collect();
    files.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let total_stable = files.len();
    let versions = files
        .into_iter()
        .map(|(digest, size, modified)| VersionInfo {
            version: digest,
            size,
            published: format_timestamp(modified),
            cached: true,
            annotations: Annotations::default(),
        })
        .collect();
    Some(PackageDetail {
        versions,
        prerelease_count: 0,
        total_stable,
        metadata: PackageMetadata::default(),
    })
}

/// Fallback: scan storage for files matching {registry}/{name}/*
async fn get_storage_scan_detail(
    storage: &Storage,
    registry: &str,
    name: &str,
    show_prerelease: bool,
    show_all: bool,
) -> PackageDetail {
    let prefix = format!("{}/{}/", registry, name);
    // Size and time come with the listing, not a stat (a HEAD) per file (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();
    let mut versions = Vec::new();
    for (key, meta) in &entries {
        if let Some(rest) = key.strip_prefix(&prefix) {
            let version = rest
                .trim_end_matches(".tar.gz")
                .trim_end_matches(".gem")
                .trim_end_matches(".zip")
                .trim_end_matches(".tgz")
                .to_string();
            if !version.is_empty() && !version.contains('/') {
                versions.push(VersionInfo {
                    version,
                    size: meta.size,
                    published: format_timestamp(meta.modified),
                    cached: true,
                    annotations: Annotations::default(),
                });
            }
        }
    }
    versions.sort_by(|a, b| b.version.cmp(&a.version));
    let (versions, prerelease_count, total_stable) =
        apply_prerelease_filter(versions, show_prerelease, show_all);
    PackageDetail {
        versions,
        prerelease_count,
        total_stable,
        metadata: PackageMetadata::default(),
    }
}

/// Detect pre-release versions across registry ecosystems.
/// Covers semver (`-alpha`), PyPI (`1.0a1`, `.dev`), and RubyGems (`.pre`).
fn is_prerelease_version(version: &str) -> bool {
    // Semver: 1.0.0-alpha.1 (cargo, npm, nuget, go)
    if version.contains('-') {
        return true;
    }
    let lower = version.to_lowercase();
    // RubyGems: 1.0.0.pre.1, 1.0.0.alpha, 1.0.0.beta, 1.0.0.rc1
    if lower.contains(".pre")
        || lower.contains(".alpha")
        || lower.contains(".beta")
        || lower.contains(".rc")
    {
        return true;
    }
    // PyPI PEP 440: 1.0a1, 1.0b2, 1.0rc1, 1.0.dev3
    if lower.contains(".dev") {
        return true;
    }
    // PyPI short: digit followed by 'a' or 'b' followed by digit (e.g., 1.0a1, 2.3b4)
    let bytes = lower.as_bytes();
    for window in bytes.windows(3) {
        if window[0].is_ascii_digit()
            && (window[1] == b'a' || window[1] == b'b')
            && window[2].is_ascii_digit()
        {
            return true;
        }
    }
    // PyPI: digit followed by 'rc' followed by digit (e.g., 1.0rc1)
    for window in bytes.windows(4) {
        if window[0].is_ascii_digit()
            && window[1] == b'r'
            && window[2] == b'c'
            && window[3].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

/// Apply prerelease filtering, counting, and pagination to a version list.
///
/// - `show_prerelease`: include pre-release versions in output
/// - `show_all`: disable top-20 truncation (show all stable versions)
///
/// Returns `(filtered_versions, prerelease_count, total_stable)`.
fn apply_prerelease_filter(
    mut versions: Vec<VersionInfo>,
    show_prerelease: bool,
    show_all: bool,
) -> (Vec<VersionInfo>, usize, usize) {
    let prerelease_count = versions
        .iter()
        .filter(|v| is_prerelease_version(&v.version))
        .count();

    if !show_prerelease {
        versions.retain(|v| !is_prerelease_version(&v.version));
    }

    let total_stable = versions
        .iter()
        .filter(|v| !is_prerelease_version(&v.version))
        .count();

    if !show_prerelease && !show_all && versions.len() > 20 {
        versions.truncate(20);
    }

    (versions, prerelease_count, total_stable)
}

/// CPAN developer releases follow different rules from semver prereleases.
/// This mirrors the general cases in CPAN::DistnameInfo: `-TRIAL` and a
/// developer underscore after a dotted/nonnumeric separator. Plain historical
/// versions such as `0_06` and release labels such as `1.30-OpenSource` remain
/// ordinary releases.
fn is_cpan_developer_version(version: &str) -> bool {
    if version.contains("-TRIAL") {
        return true;
    }

    let bytes = version.as_bytes();
    for start in 0..bytes.len() {
        if !bytes[start].is_ascii_digit() || start + 3 >= bytes.len() {
            continue;
        }
        let mut cursor = start + 1;
        if bytes[cursor].is_ascii_digit() {
            continue;
        }
        cursor += 1;
        let digits_start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if cursor > digits_start
            && cursor + 1 < bytes.len()
            && bytes[cursor] == b'_'
            && bytes[cursor + 1].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

fn apply_cpan_release_filter(
    mut versions: Vec<VersionInfo>,
    show_prerelease: bool,
    show_all: bool,
) -> (Vec<VersionInfo>, usize, usize) {
    let prerelease_count = versions
        .iter()
        .filter(|v| is_cpan_developer_version(&v.version))
        .count();
    if !show_prerelease {
        versions.retain(|v| !is_cpan_developer_version(&v.version));
    }
    let total_stable = versions
        .iter()
        .filter(|v| !is_cpan_developer_version(&v.version))
        .count();
    if !show_prerelease && !show_all && versions.len() > 20 {
        versions.truncate(20);
    }
    (versions, prerelease_count, total_stable)
}

fn extract_pypi_version(name: &str, filename: &str) -> Option<String> {
    // Handle both .tar.gz and .whl files
    let clean_name = name.replace('-', "_");

    if ends_with_ci(filename, ".tar.gz") {
        // package-1.0.0.tar.gz
        let base = filename.strip_suffix(".tar.gz")?;
        let version = base
            .strip_prefix(&format!("{}-", name))
            .or_else(|| base.strip_prefix(&format!("{}-", clean_name)))?;
        Some(version.to_string())
    } else if ends_with_ci(filename, ".whl") {
        // package-1.0.0-py3-none-any.whl
        let parts: Vec<_> = filename.split('-').collect();
        if parts.len() >= 2 {
            Some(parts[1].to_string())
        } else {
            None
        }
    } else {
        None
    }
}

pub async fn get_raw_detail(storage: &Storage, group: &str) -> PackageDetail {
    let prefix = format!("raw/{}/", group);
    // Size and time come with the listing, not a stat (a HEAD) per file (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();

    let mut versions = Vec::new();

    if entries.is_empty() {
        // Root-level file: "raw/myfile.txt" (no subdirectory)
        let direct_key = format!("raw/{}", group);
        if let Some(meta) = storage.stat(&direct_key).await {
            versions.push(VersionInfo {
                version: group.to_string(),
                size: meta.size,
                published: format_timestamp(meta.modified),
                cached: true,
                annotations: storage.recorded(&direct_key).await.annotations,
            });
            return PackageDetail {
                versions,
                prerelease_count: 0,
                total_stable: 0,
                metadata: PackageMetadata::default(),
            };
        }
    }

    for (key, meta) in &entries {
        if let Some(filename) = key.strip_prefix(&prefix) {
            versions.push(VersionInfo {
                version: filename.to_string(),
                size: meta.size,
                published: format_timestamp(meta.modified),
                cached: true,
                annotations: storage.recorded(key).await.annotations,
            });
        }
    }

    PackageDetail {
        versions,
        prerelease_count: 0,
        total_stable: 0,
        metadata: PackageMetadata::default(),
    }
}

/// List immediate children (subfolders + files) of a raw directory path.
/// Returns (entries, is_directory). If the path is a single file, returns empty vec + false.
pub async fn get_raw_dir_listing(storage: &Storage, path: &str) -> (Vec<RepoInfo>, bool) {
    let prefix = format!("raw/{}/", path);
    // Size and time come with the listing, not a stat (a HEAD) per file (#1172).
    let entries = storage.list_with_meta(&prefix).await.unwrap_or_default();

    if entries.is_empty() {
        // Check if it's a direct file
        let direct_key = format!("raw/{}", path);
        if storage.stat(&direct_key).await.is_some() {
            return (vec![], false); // It's a file, not a directory
        }
        return (vec![], true); // Empty directory
    }

    // Group by immediate child segment
    let mut groups: HashMap<String, (usize, u64, u64, bool)> = HashMap::new();

    for (key, meta) in &entries {
        if let Some(rest) = key.strip_prefix(&prefix) {
            if rest.is_empty() {
                continue;
            }
            let is_direct_file = !rest.contains('/');
            let child_name = rest.split('/').next().unwrap_or(rest).to_string();

            let entry = groups
                .entry(child_name)
                .or_insert((0, 0, 0, is_direct_file));
            entry.0 += 1;
            entry.1 += meta.size;
            entry.2 = entry.2.max(meta.modified);
        }
    }

    let mut result: Vec<RepoInfo> = groups
        .into_iter()
        .map(|(name, (count, size, modified, is_file))| RepoInfo {
            name,
            versions: count,
            size,
            updated: format_timestamp(modified),
            is_file,
            modified,
        })
        .collect();

    // Sort: directories first, then files, alphabetical within each group
    result.sort_by(|a, b| a.is_file.cmp(&b.is_file).then_with(|| a.name.cmp(&b.name)));

    (result, true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod raw_detail_tests {
    use super::get_raw_detail;
    use crate::Storage;
    use nora_registry::annotations::Annotations;
    use sha2::Digest;

    #[tokio::test]
    async fn a_raw_file_lists_its_annotations() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().join("s").to_str().unwrap());
        let tags =
            Annotations::try_from_pairs([("commit".to_string(), "abc".to_string())]).unwrap();
        for key in ["raw/dir/f.bin", "raw/root.bin"] {
            let staged = dir.path().join("staged");
            std::fs::write(&staged, b"x").unwrap();
            let sha = hex::encode(sha2::Sha256::digest(b"x"));
            storage
                .put_from_path(key, &staged, Some(&sha), &tags)
                .await
                .unwrap();
        }
        for group in ["dir", "root.bin"] {
            let detail = get_raw_detail(&storage, group).await;
            assert_eq!(detail.versions.len(), 1, "{group}");
            assert_eq!(detail.versions[0].annotations, tags, "{group}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod npm_card_tests {
    use super::get_npm_detail;
    use crate::Storage;
    use tempfile::TempDir;

    fn versions(detail: &super::PackageDetail) -> Vec<(String, bool)> {
        detail
            .versions
            .iter()
            .map(|v| (v.version.clone(), v.cached))
            .collect()
    }

    #[test]
    fn stored_tarballs_add_each_readable_version_once() {
        use crate::storage::FileMeta;
        let meta = |size| FileMeta { size, modified: 0 };
        let versions = |name, listed: &[&str], files: &[&str]| -> Vec<String> {
            let listed = listed.iter().map(|v| v.to_string()).collect();
            let stored = files.iter().map(|f| (f.to_string(), meta(1)));
            super::stored_only_versions(name, &listed, stored)
                .into_iter()
                .map(|(v, _)| v)
                .collect()
        };
        // One version in two layouts is one version.
        assert_eq!(
            versions("pkg", &[], &["pkg-1.0.0.tgz", "1.0.0/pkg-1.0.0.tgz"]),
            vec!["1.0.0"]
        );
        // A version the packument names is not added again.
        assert_eq!(
            versions("pkg", &["1.0.0"], &["pkg-1.0.0.tgz", "pkg-1.1.0.tgz"]),
            vec!["1.1.0"]
        );
        // A file curation does not read as this package's tarball is no version.
        assert!(versions(
            "@scope/pkg",
            &[],
            &[
                "@other/pkg-1.0.0.tgz",
                "9.9.9/pkg-2.0.0.tgz",
                "other-3.0.0.tgz",
                "pkg-4.0.0.tgz.part"
            ]
        )
        .is_empty());
        // Both scoped forms, a version directory, and a pre-release (the caller hides it).
        assert_eq!(
            versions(
                "@scope/pkg",
                &[],
                &[
                    "pkg-1.0.0.tgz",
                    "@scope/pkg-1.1.0.tgz",
                    "2.0.0/pkg-2.0.0.tgz",
                    "pkg-3.0.0-rc.1.tgz"
                ]
            ),
            vec!["1.0.0", "1.1.0", "2.0.0", "3.0.0-rc.1"]
        );
    }

    // A package whose tarballs were fetched without its packument (a lockfile install asks
    // for tarballs only, and with release dates off no packument is cached) lists them all.
    #[tokio::test]
    async fn a_package_without_a_packument_lists_its_stored_tarballs() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put("npm/pkg/tarballs/pkg-1.0.0.tgz", b"one")
            .await
            .unwrap();
        storage
            .put("npm/pkg/tarballs/pkg-1.1.0.tgz", b"eleven")
            .await
            .unwrap();
        let detail = get_npm_detail(&storage, "pkg", false, false).await;
        assert_eq!(
            versions(&detail),
            vec![("1.1.0".to_string(), true), ("1.0.0".to_string(), true)]
        );
        assert_eq!(detail.versions[0].size, 6);
        assert_eq!(detail.total_stable, 2);
    }

    // With a packument, its versions and the stored tarballs it does not list are merged,
    // each once.
    #[tokio::test]
    async fn a_packument_and_the_tarballs_it_misses_are_merged_once() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let packument = serde_json::json!({
            "versions": {"1.0.0": {}, "2.0.0": {}},
            "time": {"1.0.0": "2026-01-01T00:00:00Z", "2.0.0": "2026-02-01T00:00:00Z"}
        });
        storage
            .put("npm/pkg/metadata.json", packument.to_string().as_bytes())
            .await
            .unwrap();
        storage
            .put("npm/pkg/tarballs/pkg-1.0.0.tgz", b"one")
            .await
            .unwrap();
        storage
            .put("npm/pkg/tarballs/pkg-1.1.0.tgz", b"eleven")
            .await
            .unwrap();
        let detail = get_npm_detail(&storage, "pkg", false, false).await;
        assert_eq!(
            versions(&detail),
            vec![
                ("2.0.0".to_string(), false),
                ("1.1.0".to_string(), true),
                ("1.0.0".to_string(), true),
            ]
        );
        assert_eq!(detail.versions[2].published, "2026-01-01");
    }

    // A stored pre-release counts as one and shows only when asked for; a scoped package's
    // tarballs carry the unscoped name; a file that is not a tarball of this package is not a
    // version.
    #[tokio::test]
    async fn stored_tarballs_follow_the_prerelease_and_scope_rules() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "npm/@scope/pkg/tarballs/pkg-1.0.0.tgz",
            "npm/@scope/pkg/tarballs/pkg-2.0.0-beta.1.tgz",
            "npm/@scope/pkg/tarballs/other-3.0.0.tgz",
            "npm/@scope/pkg/tarballs/pkg-4.0.0.tgz.part",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let detail = get_npm_detail(&storage, "@scope/pkg", false, false).await;
        assert_eq!(versions(&detail), vec![("1.0.0".to_string(), true)]);
        assert_eq!(detail.prerelease_count, 1);
        let detail = get_npm_detail(&storage, "@scope/pkg", true, false).await;
        assert_eq!(
            versions(&detail),
            vec![
                ("2.0.0-beta.1".to_string(), true),
                ("1.0.0".to_string(), true)
            ]
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod npm_card_layouts_and_prereleases {
    use super::get_npm_detail;
    use crate::Storage;
    use tempfile::TempDir;

    // A pre-release the packument names and hides is counted once, even when its tarball
    // is stored too; shown, it is listed once.
    #[tokio::test]
    async fn a_hidden_packument_prerelease_with_a_stored_tarball_counts_once() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let packument = serde_json::json!({
            "versions": {"1.0.0": {}, "2.0.0-beta.1": {}},
            "time": {"1.0.0": "2026-01-01T00:00:00Z", "2.0.0-beta.1": "2026-02-01T00:00:00Z"}
        });
        storage
            .put("npm/pkg/metadata.json", packument.to_string().as_bytes())
            .await
            .unwrap();
        storage
            .put("npm/pkg/tarballs/pkg-2.0.0-beta.1.tgz", b"beta")
            .await
            .unwrap();
        let detail = get_npm_detail(&storage, "pkg", false, false).await;
        assert_eq!(detail.prerelease_count, 1);
        let detail = get_npm_detail(&storage, "pkg", true, false).await;
        assert_eq!(detail.prerelease_count, 1);
        let names: Vec<&str> = detail.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, vec!["2.0.0-beta.1", "1.0.0"]);
    }

    // The stored layouts curation reads are versions here too: a file under its version's
    // directory (Font Awesome) and a file carrying the full scoped name.
    #[tokio::test]
    async fn stored_tarballs_in_every_layout_curation_parses_are_listed() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "npm/@fortawesome/fontawesome-pro/tarballs/6.1.1/fontawesome-pro-6.1.1.tgz",
                b"fa",
            )
            .await
            .unwrap();
        let detail = get_npm_detail(&storage, "@fortawesome/fontawesome-pro", false, false).await;
        let names: Vec<&str> = detail.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, vec!["6.1.1"]);
        storage
            .put("npm/@vendor/a/tarballs/@vendor/a-1.0.0.tgz", b"a")
            .await
            .unwrap();
        let detail = get_npm_detail(&storage, "@vendor/a", false, false).await;
        let names: Vec<&str> = detail.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, vec!["1.0.0"]);
    }
}

/// One version in two layouts, and files curation does not read, on the npm card.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod npm_card_stored_layouts {
    use super::get_npm_detail;
    use crate::Storage;
    use tempfile::TempDir;

    // One version stored in two layouts curation reads (flat and under its version's
    // directory) is one version, also without a packument.
    #[tokio::test]
    async fn one_version_stored_in_two_layouts_is_listed_once() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "npm/pkg/tarballs/pkg-1.0.0.tgz",
            "npm/pkg/tarballs/1.0.0/pkg-1.0.0.tgz",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let detail = get_npm_detail(&storage, "pkg", true, true).await;
        let names: Vec<&str> = detail.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(names, vec!["1.0.0"]);
        assert_eq!(detail.total_stable, 1);
    }

    // A stored file curation does not read as this package's tarball is no version:
    // another scope's tarball, and a tarball under a directory that is not its version.
    #[tokio::test]
    async fn a_file_curation_does_not_read_is_not_a_version() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "npm/@scope/pkg/tarballs/@other/pkg-1.0.0.tgz",
            "npm/@scope/pkg/tarballs/9.9.9/pkg-2.0.0.tgz",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let detail = get_npm_detail(&storage, "@scope/pkg", true, true).await;
        let names: Vec<&str> = detail.versions.iter().map(|v| v.version.as_str()).collect();
        assert!(names.is_empty(), "{names:?}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod docker_detail_tests {
    /// the UI tag list does not show the .stats.json sidecar as a tag.
    #[tokio::test]
    async fn ui_tag_list_skips_the_stats_sidecar() {
        let ctx = crate::test_helpers::create_test_context();
        let st = &ctx.state.storage;
        st.put("docker/img/manifests/v1.json", b"{}").await.unwrap();
        st.put(
            "docker/img/manifests/v1.stats.json",
            b"{\"downloads\":4,\"last_pulled\":1}",
        )
        .await
        .unwrap();
        let d = super::get_docker_detail(&ctx.state, "img").await;
        let names: Vec<_> = d.tags.iter().map(|t| t.name.clone()).collect();
        assert_eq!(names, vec!["v1".to_string()]);
        assert_eq!(d.tags[0].downloads, 4);
    }
}

/// `/api/ui/stats` has a count for every registry, under the name the API uses for it: its
/// fields are written out by hand, and Hugging Face was missing from them.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod registry_stats_cover_every_registry {
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{body_bytes, create_test_context, send};
    use axum::http::Method;
    use std::collections::BTreeSet;

    #[tokio::test]
    async fn the_stats_name_every_registry() {
        let ctx = create_test_context();
        let resp = send(&ctx.app, Method::GET, "/api/ui/stats", "").await;
        let v: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let keys: BTreeSet<String> = v.as_object().unwrap().keys().cloned().collect();
        let names: BTreeSet<String> = RegistryType::all()
            .iter()
            .map(|rt| rt.as_str().to_string())
            .collect();
        assert_eq!(keys, names);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod userinfo_tests {
    use super::shown_address;

    /// Every spelling of an address is judged by the parser the proxy client sends with: what
    /// the dashboard shows has the host, port, path and query of the request reqwest builds
    /// from the configured address, and none of the credentials that request carries.
    #[test]
    fn an_address_shows_as_the_client_reads_it_without_its_credentials() {
        let forms = [
            "https://ci-bot:s3cr3t@mirror.example/simple",
            "https:///ci-bot:s3cr3t@mirror.example/simple",
            "https:/ci-bot:s3cr3t@mirror.example/simple",
            "https://ci-bot@mirror.example/simple",
            "https://ci%40bot:s3%40cr3t@mirror.example/simple",
            "https://ci-bot:s3@cr3t@mirror.example/x",
            "https://ci-bot:s3cr3t@[2001:db8::1]:8443/simple",
            "https://ci-bot:s3cr3t@mirror.example:8443/simple",
            "https://mirror.example\\@scope/pkg",
            "https://mirror.example/@scope/pkg",
            "https://mirror.example/simple?ref=a@b",
            "https://mirror.example/simple#a@b",
            "https://registry.npmjs.org",
        ];
        let client = reqwest::Client::new();
        for form in forms {
            let sent = client.get(form).build().unwrap();
            let shown = shown_address(form).unwrap_or_else(|| panic!("{form} parses"));
            let shown_url = reqwest::Url::parse(&shown).unwrap();
            let sent_url = sent.url();
            assert_eq!(shown_url.host_str(), sent_url.host_str(), "{form}: host");
            assert_eq!(
                shown_url.port_or_known_default(),
                sent_url.port_or_known_default(),
                "{form}"
            );
            assert_eq!(shown_url.path(), sent_url.path(), "{form}: path");
            assert_eq!(shown_url.query(), sent_url.query(), "{form}: query");
            assert_eq!(shown_url.username(), "", "{form}: no user");
            assert_eq!(shown_url.password(), None, "{form}: no password");
            for secret in [
                "ci-bot",
                "ci%40bot",
                "ci@bot",
                "s3cr3t",
                "s3%40cr3t",
                "cr3t",
            ] {
                assert!(!shown.contains(secret), "{form} shows {secret}: {shown}");
            }
        }
    }

    /// An address the client cannot parse is not shown at all, rather than as written.
    #[test]
    fn an_address_that_does_not_parse_is_not_shown() {
        for form in [
            "ci-bot:s3cr3t@mirror.example/simple",
            "ftp://ci-bot:s3cr3t@mirror.example/simple",
            "not an address",
            "",
        ] {
            assert_eq!(shown_address(form), None, "{form}");
        }
    }
}
