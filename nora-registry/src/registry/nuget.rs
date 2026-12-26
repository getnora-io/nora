// Copyright (c) 2026 The Nora Authors
// SPDX-License-Identifier: MIT

//! NuGet v3 registry proxy.
//!
//! Implements a caching proxy for api.nuget.org:
//!   GET /nuget/v3/index.json — service index (JSON, rewrite @id URLs)
//!   GET /nuget/v3/registration/{id}/index.json — package registration
//!   GET /nuget/v3/flatcontainer/{id}/index.json — version list
//!   GET /nuget/v3/flatcontainer/{id}/{ver}/{filename}.nupkg — package download (immutable)
//!   GET /nuget/v3/flatcontainer/{id}/{ver}/{filename}.nuspec — package spec (immutable)
//!
//! Client config:
//!   dotnet nuget add source http://nora:4000/nuget/v3/index.json -n nora

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::circuit_breaker::BreakerScope;
use crate::config::UpstreamAuth;
use crate::registry::{
    circuit_open_response, nora_base_url, proxy_fetch_conditional, proxy_fetch_on_429,
    proxy_fetch_text, read_validators, write_validators, ProxyError, Revalidation, Validators,
};
use crate::registry_type::RegistryType;
use crate::secrets::expose_opt;
use crate::validation::ends_with_ci;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

const UPSTREAM_DEFAULT: &str = "https://api.nuget.org";
const SEARCH_TIMEOUT_SECS: u64 = 5;
/// The most entries a search or autocomplete page holds, whatever `take` asks: nuget.org's limit
/// (it answers a larger `take` with its default page, measured 15.11.2026).
const SEARCH_TAKE_MAX: usize = 1000;
const DEFAULT_SEARCH: &str = "https://azuresearch-usnc.nuget.org/query";
const DEFAULT_AUTOCOMPLETE: &str = "https://azuresearch-usnc.nuget.org/autocomplete";

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
    skip: Option<usize>,
    take: Option<usize>,
    prerelease: Option<bool>,
    #[serde(rename = "semVerLevel")]
    sem_ver_level: Option<String>,
    /// Autocomplete's package-versions form: `?id=<package>` lists that package's versions.
    id: Option<String>,
    #[serde(rename = "packageType")]
    package_type: Option<String>,
    /// A target framework filter some self-hosted NuGet servers take: `net8.0`.
    framework: Option<String>,
}

/// The query string NORA sends a search or autocomplete host: only the parameters the NuGet search
/// and autocomplete protocols define, rebuilt from what NORA parsed, with values of the shape the
/// protocol gives them. Whatever else a client put in its query stays in NORA (#1329): a host is
/// never sent a term that was not checked against the internal namespaces. `id` is autocomplete's.
fn host_query(params: &HostQuery<'_>) -> String {
    let encode = |value: &str| {
        percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
    };
    let mut pairs = Vec::new();
    if !params.q.is_empty() {
        pairs.push(format!("q={}", encode(params.q)));
    }
    if let Some(id) = params.id {
        pairs.push(format!("id={}", encode(id)));
    }
    pairs.push(format!("skip={}", params.skip));
    pairs.push(format!("take={}", params.take));
    if params.prerelease {
        pairs.push("prerelease=true".to_string());
    }
    if let Some(level) = params.sem_ver_level.filter(|v| is_sem_ver_level(v)) {
        pairs.push(format!("semVerLevel={level}"));
    }
    if let Some(kind) = params.package_type.filter(|t| is_package_type(t)) {
        pairs.push(format!("packageType={kind}"));
    }
    if let Some(framework) = params.framework.filter(|f| is_package_type(f)) {
        pairs.push(format!("framework={}", encode(framework)));
    }
    pairs.join("&")
}

/// What [`host_query`] is built from.
struct HostQuery<'a> {
    q: &'a str,
    id: Option<&'a str>,
    skip: usize,
    take: usize,
    prerelease: bool,
    sem_ver_level: Option<&'a str>,
    package_type: Option<&'a str>,
    framework: Option<&'a str>,
}

/// A `semVerLevel` as the protocol writes it: `2.0.0`, `2`, `1.0`.
fn is_sem_ver_level(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() <= 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A `packageType` name (`Dependency`, `DotnetTool`, `Contoso-Extension`) or a framework
/// (`net8.0`): NuGet allows letters, digits, `.`, `_` and `-`, up to the id length.
fn is_package_type(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether any of `terms` that is not empty names an internal namespace: such a request is
/// answered from NORA's own records and never sent to a host (#68, #1329).
fn names_internal_namespace(state: &AppState, terms: &[Option<&str>]) -> bool {
    let curation = state.curation();
    terms
        .iter()
        .flatten()
        .filter(|t| !t.is_empty())
        .any(|term| {
            reserved_id(state, term)
                || crate::curation::is_internal_namespace(
                    &curation.curation_engine,
                    crate::curation::RegistryType::Nuget,
                    term,
                )
        })
}

/// The most id-shaped runs, and segments in one run, a search term is split into: a longer `q`
/// is answered locally rather than checked in part.
const Q_TERMS_MAX: usize = 64;

/// Every part of a search `q` that could name a package (#1330), or `None` when `q` has more than
/// [`Q_TERMS_MAX`] of them. A NuGet id is made of ASCII letters, digits, `.`, `_` and `-`
/// ([`is_valid_package_id`]), so any id written in `q` — after a field (`packageid:`, `id:`), in
/// quotes, among other words, with punctuation around it — lies within a maximal run of those
/// characters, as a sequence of its segments (split at `.`, `_`, `-`). The terms are `q` itself and
/// every such sequence of every run: what `q` says is not parsed as NuGet search syntax, everything
/// that could be a name in it is checked.
fn q_terms(q: &str) -> Option<Vec<&str>> {
    let mut terms = vec![q];
    let runs: Vec<&str> = q
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .filter(|run| !run.is_empty())
        .collect();
    if runs.len() > Q_TERMS_MAX {
        return None;
    }
    for run in runs {
        // The byte ranges of the run's segments; separators are one byte each.
        let mut segments = Vec::new();
        let mut start = 0;
        for (at, c) in run.char_indices() {
            if matches!(c, '.' | '_' | '-') {
                segments.push((start, at));
                start = at + 1;
            }
        }
        segments.push((start, run.len()));
        if segments.len() > Q_TERMS_MAX {
            return None;
        }
        for (first, &(from, _)) in segments.iter().enumerate() {
            for &(_, to) in &segments[first..] {
                if from < to {
                    terms.push(&run[from..to]);
                }
            }
        }
    }
    Some(terms)
}

/// What a local search matches ids against: the value of a leading `packageid:` or `id:` field
/// when `q` is one, `q` itself otherwise — trimmed and without the quotes around it (#1330).
fn local_query(q: &str) -> &str {
    let trimmed = q.trim();
    let value = trimmed.split_once(':').and_then(|(field, value)| {
        matches!(field.to_ascii_lowercase().as_str(), "packageid" | "id").then_some(value)
    });
    value.map_or(trimmed, str::trim).trim_matches('"')
}

/// Whether any of `terms` names a package NORA keeps to itself: an internal namespace, a reserved
/// id, or — exactly — a package NORA hosts by its records (an imported one). Such a request is answered
/// from NORA's own records and never sent to a host. `None` when the records could not be listed:
/// then nothing may be sent either.
async fn names_nora_own(state: &AppState, terms: &[Option<&str>]) -> Option<bool> {
    if names_internal_namespace(state, terms) {
        return Some(true);
    }
    let hosted = state.repo_index.nuget_hosted(&state.storage).await?;
    Some(
        terms
            .iter()
            .flatten()
            .map(|t| t.trim().to_lowercase())
            .any(|t| !t.is_empty() && hosted.contains_key(&t)),
    )
}

/// Whether `id` (in any case) is one `nuget.hosted_ids` names: NORA's own before anything of it
/// is stored (#1210).
fn reserved_id(state: &AppState, id: &str) -> bool {
    let id = id.to_lowercase();
    state
        .config
        .nuget
        .hosted_ids
        .iter()
        .any(|pattern| crate::curation::glob_match(&pattern.to_lowercase(), &id))
}

/// Storage prefix and file suffix for repo index scanning.
/// Count .nupkg files (not index.json) so size reflects actual packages.
pub const INDEX_PATTERN: (&str, &str) = ("nuget/flatcontainer/", ".nupkg");

/// Discover search and autocomplete endpoints from the upstream NuGet V3 service index.
///
/// When the proxy URL differs from the default (api.nuget.org), the hardcoded
/// Azure Search URLs won't work for private feeds. This function fetches the
/// feed's service index and extracts the correct SearchQueryService and
/// SearchAutocompleteService URLs.
///
/// Only runs if search_service/autocomplete are still at their default values
/// (user overrides via env vars take precedence). Falls back silently on error.
pub async fn discover_search_endpoints(
    client: &crate::upstream_client::UpstreamClient,
    config: &mut crate::config::NugetConfig,
) {
    let proxy_url = match &config.proxy {
        Some(url) => url.clone(),
        None => return, // no proxy configured
    };

    // Only discover if proxy is non-default AND search/autocomplete are at defaults
    let proxy_base = strip_url_path(&proxy_url);
    if proxy_base == UPSTREAM_DEFAULT {
        return; // using default upstream, Azure Search URLs are correct
    }
    let search_is_default = config.search_service == DEFAULT_SEARCH;
    let autocomplete_is_default = config.autocomplete == DEFAULT_AUTOCOMPLETE;
    if !search_is_default && !autocomplete_is_default {
        return; // user has overridden both, respect their config
    }

    // Fetch the upstream service index
    let index_url = format!("{}/v3/index.json", proxy_base);
    tracing::info!(
        url = %index_url,
        "NuGet: discovering search endpoints from upstream service index"
    );

    let resp = match client
        .get(&index_url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::warn!(
                status = %r.status(),
                url = %index_url,
                "NuGet: service index discovery failed, keeping defaults"
            );
            return;
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                url = %index_url,
                "NuGet: service index discovery failed, keeping defaults"
            );
            return;
        }
    };

    let body = match resp.text().await {
        Ok(t) if t.len() > 1_048_576 => {
            tracing::warn!(
                size = t.len(),
                "NuGet: service index too large, skipping discovery"
            );
            return;
        }
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "NuGet: failed to read service index body");
            return;
        }
    };

    let index: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "NuGet: failed to parse service index JSON");
            return;
        }
    };

    let resources = match index.get("resources").and_then(|r| r.as_array()) {
        Some(arr) => arr,
        None => {
            tracing::warn!("NuGet: service index has no 'resources' array");
            return;
        }
    };

    // Find SearchQueryService and SearchAutocompleteService
    for resource in resources {
        let rtype = resource.get("@type").and_then(|t| t.as_str()).unwrap_or("");
        let rid = resource.get("@id").and_then(|id| id.as_str()).unwrap_or("");
        if rid.is_empty() || !(rid.starts_with("https://") || rid.starts_with("http://")) {
            continue;
        }

        if search_is_default && rtype.starts_with("SearchQueryService") {
            tracing::info!(url = %rid, "NuGet: discovered search endpoint");
            config.search_service = rid.to_string();
        }
        if autocomplete_is_default && rtype.starts_with("SearchAutocompleteService") {
            tracing::info!(url = %rid, "NuGet: discovered autocomplete endpoint");
            config.autocomplete = rid.to_string();
        }
    }
}

pub fn routes() -> Router<AppState> {
    routes_with_prefix("nuget")
}

/// Alias routes for Chocolatey and PowerShell Gallery clients.
/// These serve the same NuGet V3 handlers under alternate path prefixes.
/// The service index points back to /nuget/ paths, so clients follow those
/// URLs after initial discovery — storage and caching stay unified.
pub fn alias_routes() -> Router<AppState> {
    routes_with_prefix("chocolatey").merge(routes_with_prefix("pwsh"))
}

/// Where the NuGet client pushes, under `/nuget`: the `@id` of `PackagePublish/2.0.0`. The client
/// appends a `/` to it, and deletes at `{id}/{version}` beneath it.
const PUSH_PATH: &str = "/api/v2/package";

/// The publish resource (#1210), routed only while push is on: with it off NORA has no such path,
/// as before push existed. `PUT` pushes; `DELETE` and `POST` — a delete, an unlist, a replace —
/// are 405, on the resource and beneath it: a pushed version is not removed or replaced.
pub fn push_routes() -> Router<AppState> {
    use axum::routing::{any, put};
    let refused = || async { StatusCode::METHOD_NOT_ALLOWED };
    Router::new()
        .route(
            &format!("/nuget{PUSH_PATH}"),
            put(push_package).delete(refused).post(refused),
        )
        .route(
            &format!("/nuget{PUSH_PATH}/"),
            put(push_package).delete(refused).post(refused),
        )
        .route(
            &format!("/nuget{PUSH_PATH}/{{*rest}}"),
            any(|method: axum::http::Method| async move {
                if method == axum::http::Method::GET || method == axum::http::Method::HEAD {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::METHOD_NOT_ALLOWED
                }
            }),
        )
}

fn routes_with_prefix(prefix: &str) -> Router<AppState> {
    Router::new()
        .route(&format!("/{prefix}/v3/index.json"), get(service_index))
        .route(&format!("/{prefix}/v3/query"), get(search_query))
        .route(
            &format!("/{prefix}/v3/autocomplete"),
            get(autocomplete_query),
        )
        .route(
            &format!("/{prefix}/v3/registration/{{id}}/index.json"),
            get(registration_index),
        )
        .route(
            &format!("/{prefix}/v3/registration/{{id}}/page/{{lower}}/{{*upper}}"),
            get(registration_page),
        )
        .route(
            &format!("/{prefix}/v3/flatcontainer/{{*path}}"),
            get(flatcontainer_handler),
        )
        .route(&format!("/{prefix}/v3/{{*path}}"), get(nuget_catchall))
}

// ── Service index ──────────────────────────────────────────────────────

async fn service_index(State(state): State<AppState>) -> Response {
    let base_url = nora_base_url(&state);
    let index = generate_service_index(&base_url, state.config.nuget.push);

    state.metrics.record_download("nuget");
    state.activity.push(ActivityEntry::new(
        ActionType::CacheHit,
        "service-index".to_string(),
        crate::registry_type::RegistryType::Nuget,
        "LOCAL",
    ));

    with_json(index.into_bytes())
}

// ── Search query (proxy to upstream SearchQueryService, local fallback) ──

async fn search_query(
    State(state): State<AppState>,
    _headers: HeaderMap,
    Query(params): Query<SearchParams>,
) -> Response {
    let query = params.q.unwrap_or_default();
    let skip = params.skip.unwrap_or(0);
    let take = params.take.unwrap_or(20).min(SEARCH_TAKE_MAX);
    let prerelease = params.prerelease.unwrap_or(false);
    let sem_ver_level = params.sem_ver_level;

    // No upstream proxy configured → local search directly
    if upstream_url(&state).is_none() {
        let data = local_search_results(
            &state,
            &query,
            skip,
            take,
            prerelease,
            sem_ver_level.as_deref(),
        )
        .await;
        return data.map_or_else(records_unavailable, with_json);
    }

    // #68 namespace isolation: never forward a search term that matches an internal
    // namespace, a reserved id or the exact id of a package NORA hosts (dependency confusion) —
    // serve local results only.
    // Every part of `q` that could be a package id is checked, not only `q` whole (#1330).
    let own = match q_terms(&query) {
        Some(terms) => {
            let mut checked: Vec<Option<&str>> = terms.into_iter().map(Some).collect();
            checked.push(params.package_type.as_deref());
            checked.push(params.framework.as_deref());
            names_nora_own(&state, &checked).await
        }
        None => Some(true),
    };
    if own != Some(false) {
        if own.is_none() {
            return records_unavailable();
        }
        let data = local_search_results(
            &state,
            &query,
            skip,
            take,
            prerelease,
            sem_ver_level.as_deref(),
        )
        .await;
        return data.map_or_else(records_unavailable, with_json);
    }

    // NORA's own packages first, the search host's after them: which ids are NORA's own must
    // be known before the host is asked, or a package NORA hosts is shown as the host has it.
    let Some(hosted) = state.repo_index.nuget_hosted(&state.storage).await else {
        return records_unavailable();
    };
    let shown = SearchFilter {
        prerelease,
        sem_ver_level: sem_ver_level.as_deref(),
    };
    let own = own_matches(&state, &hosted, &query, shown).await;
    let window = PageWindow::new(skip, take, own.len());

    // Try upstream with short timeout (UX-critical path)
    let qs = host_query(&HostQuery {
        q: &query,
        id: None,
        skip,
        take,
        prerelease,
        sem_ver_level: sem_ver_level.as_deref(),
        package_type: params.package_type.as_deref(),
        framework: params.framework.as_deref(),
    });

    let need = window.upstream_need();
    match read_search_host(
        &state,
        HostResource::Search,
        &hosted,
        &own,
        &qs,
        need,
        shown,
    )
    .await
    {
        Ok(host) => {
            let Some(merged) = merge_search_page(&own, host, window) else {
                return page_too_deep();
            };
            state.metrics.record_download("nuget");
            state.metrics.record_cache_miss("nuget");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("search?{}", qs.chars().take(50).collect::<String>()),
                crate::registry_type::RegistryType::Nuget,
                "PROXY",
            ));
            with_json(merged)
        }
        Err(ProxyError::NotFound) => {
            // The host knows nothing of the query: NORA's own packages may still match.
            let merged = merge_search_page(&own, HostRead::nothing(), window);
            merged.map_or_else(page_too_deep, with_json)
        }
        Err(
            e @ (ProxyError::CircuitOpen(_)
            | ProxyError::Network(_)
            | ProxyError::Upstream(_)
            | ProxyError::CredentialsRefused
            | ProxyError::RateLimited { .. }
            | ProxyError::Refused),
        ) => {
            if state.config.nuget.serve_stale {
                match local_search_results(
                    &state,
                    &query,
                    skip,
                    take,
                    prerelease,
                    sem_ver_level.as_deref(),
                )
                .await
                {
                    // NORA's own packages cannot be told apart: no answer is safe.
                    None => return records_unavailable(),
                    Some(data) if has_hits(&data) => {
                        tracing::info!("NuGet search: upstream unavailable, using local index");
                        return with_json_stale(data);
                    }
                    Some(_) => {}
                }
            }
            search_unavailable(&e)
        }
    }
}

// ── Autocomplete (proxy to upstream SearchAutocompleteService) ─────────

async fn autocomplete_query(
    State(state): State<AppState>,
    Query(params): Query<SearchParams>,
) -> Response {
    let query = params.q.unwrap_or_default();
    let skip = params.skip.unwrap_or(0);
    let take = params.take.unwrap_or(20).min(SEARCH_TAKE_MAX);
    let prerelease = params.prerelease.unwrap_or(false);
    let sem_ver_level = params.sem_ver_level;
    // An empty `?id=` is the package-ID form, not the versions form.
    let id = params.id.as_deref().filter(|s| !s.is_empty());

    // The versions of a hosted package are its own records, as its registration is: the upstream
    // is not asked, and the stored index (which may hold a stale upstream listing) is not read.
    if let Some(id_lower) = id.map(str::to_lowercase) {
        match hosted_versions(&state, &id_lower).await {
            None => {
                return crate::registry::storage_unavailable("nuget", &hosted_prefix(&id_lower))
            }
            Some(versions) if versions.hosted() => {
                let data = autocomplete_versions_answer(
                    versions.listed().to_vec(),
                    prerelease,
                    sem_ver_level.as_deref(),
                );
                return with_json(data);
            }
            Some(_) => {}
        }
    }

    // No upstream proxy configured → local autocomplete from cache
    if upstream_url(&state).is_none() {
        let data = local_autocomplete_results(
            &state,
            &query,
            id,
            skip,
            take,
            prerelease,
            sem_ver_level.as_deref(),
        )
        .await;
        return data.map_or_else(records_unavailable, with_json);
    }

    // #68 namespace isolation: don't forward an internal-namespace autocomplete term. Both terms are
    // checked: the versions form names the package in `id`, the package-ID form in `q`, and the
    // whole query string goes upstream, so a request carrying both stays local when either names
    // an internal namespace (#1329).
    // `id` names one package: one that is not shaped as an id is not sent (#1330). Every part of
    // `q` and of `id` that could be a package id is checked, not only each whole: an id with a `.`
    // at its end still names the id before it.
    let id_terms = id.map(q_terms);
    let own = match (id, q_terms(&query), id_terms) {
        (Some(id), _, _) if !is_valid_package_id(&id.to_lowercase()) => Some(true),
        (_, None, _) | (_, _, Some(None)) => Some(true),
        (_, Some(terms), id_terms) => {
            let mut checked: Vec<Option<&str>> = terms.into_iter().map(Some).collect();
            checked.extend(id_terms.flatten().into_iter().flatten().map(Some));
            checked.extend([params.package_type.as_deref(), params.framework.as_deref()]);
            names_nora_own(&state, &checked).await
        }
    };
    if own != Some(false) {
        if own.is_none() {
            return records_unavailable();
        }
        let data = local_autocomplete_results(
            &state,
            &query,
            id,
            skip,
            take,
            prerelease,
            sem_ver_level.as_deref(),
        )
        .await;
        return data.map_or_else(records_unavailable, with_json);
    }

    let qs = host_query(&HostQuery {
        q: &query,
        id,
        skip,
        take,
        prerelease,
        sem_ver_level: sem_ver_level.as_deref(),
        package_type: params.package_type.as_deref(),
        framework: params.framework.as_deref(),
    });
    let host = if id.is_some() {
        // The versions form of an id NORA does not host: the host's answer as it is.
        let url = format!("{}?{}", state.config.nuget.autocomplete, qs);
        proxy_fetch_text(
            &state.http_client,
            &url,
            Duration::from_secs(SEARCH_TIMEOUT_SECS),
            None, // autocomplete endpoint is public
            None,
            &state.circuit_breaker,
            BreakerScope::upstream(RegistryType::Nuget, &state.config.nuget.autocomplete),
        )
        .await
        .map(|text| {
            let base_url = nora_base_url(&state);
            rewrite_registration_urls(&text, &rewrite_host(&state), &base_url).into_bytes()
        })
    } else {
        // The package-id form: NORA's own ids first and the host's after them, as search.
        let Some(hosted) = state.repo_index.nuget_hosted(&state.storage).await else {
            return records_unavailable();
        };
        let shown = SearchFilter {
            prerelease,
            sem_ver_level: sem_ver_level.as_deref(),
        };
        let own: Vec<serde_json::Value> = own_matches(&state, &hosted, &query, shown)
            .await
            .into_iter()
            .map(|entry| HostResource::Autocomplete.own_entry(entry))
            .collect();
        let window = PageWindow::new(skip, take, own.len());
        let need = window.upstream_need();
        let resource = HostResource::Autocomplete;
        let read = match read_search_host(&state, resource, &hosted, &own, &qs, need, shown).await {
            Err(ProxyError::NotFound) => Ok(HostRead::nothing()),
            read => read,
        };
        match read.map(|read| merge_search_page(&own, read, window)) {
            Ok(None) => return page_too_deep(),
            Ok(Some(merged)) => Ok(merged),
            Err(e) => Err(e),
        }
    };

    match host {
        Ok(merged) => {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_miss("nuget");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("autocomplete?{}", qs.chars().take(50).collect::<String>()),
                crate::registry_type::RegistryType::Nuget,
                "PROXY",
            ));
            with_json(merged)
        }
        Err(ProxyError::NotFound) => with_json(br#"{"totalHits":0,"data":[]}"#.to_vec()),
        Err(
            e @ (ProxyError::CircuitOpen(_)
            | ProxyError::Network(_)
            | ProxyError::Upstream(_)
            | ProxyError::CredentialsRefused
            | ProxyError::RateLimited { .. }
            | ProxyError::Refused),
        ) => {
            if state.config.nuget.serve_stale {
                match local_autocomplete_results(
                    &state,
                    &query,
                    id,
                    skip,
                    take,
                    prerelease,
                    sem_ver_level.as_deref(),
                )
                .await
                {
                    // NORA's own packages cannot be told apart: no answer is safe.
                    None => return records_unavailable(),
                    Some(data) if has_hits(&data) => {
                        tracing::info!(
                            "NuGet autocomplete: upstream unavailable, using local index"
                        );
                        return with_json_stale(data);
                    }
                    Some(_) => {}
                }
            }
            search_unavailable(&e)
        }
    }
}

// ── Registration index ─────────────────────────────────────────────────

async fn registration_index(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let id_lower = id.to_lowercase();
    if !is_valid_package_id(&id_lower) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Curation check. #733 serve-local: an internal-namespace package is operator-owned — skip
    // curation and serve any local copy below; block the upstream branch separately.
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Nuget,
        &id_lower,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::Nuget,
            &id_lower,
            crate::curation::RequestVersion::Unspecified,
            None,
        ) {
            return response;
        }
    }

    let storage_key = format!("nuget/registration/{}/index.json", id_lower);

    // A hosted package's registration is built from its records; the upstream is not asked.
    match hosted_versions(&state, &id_lower).await {
        Some(versions) if versions.hosted() => {
            return hosted_registration(&state, &id_lower, &versions).await
        }
        Some(_) => {}
        None => return crate::registry::storage_unavailable("nuget", &hosted_prefix(&id_lower)),
    }

    let base_url = nora_base_url(&state);
    let upstream = rewrite_host(&state);

    // Read cache eagerly so stale data is available on upstream failure.
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);

    // TTL cache — rewrite URLs on read (cache may contain pre-fix entries)
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.nuget.metadata_ttl) {
                state.metrics.record_download("nuget");
                state.metrics.record_cache_hit("nuget");
                let text = String::from_utf8_lossy(data);
                let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
                return with_json_gzip(rewritten.into_bytes());
            }
        }
    }

    // #733: an internal-namespace package — serve any (stale) local registration, else block; never proxy.
    if internal {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_hit("nuget");
            let text = String::from_utf8_lossy(data);
            let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
            return with_json_gzip(rewritten.into_bytes());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("nuget", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Nuget,
            &id_lower,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    if upstream_url(&state).is_none() {
        return match cached_data {
            Some(data) => {
                let text = String::from_utf8_lossy(&data);
                with_json_gzip(rewrite_registration_urls(&text, &upstream, &base_url).into_bytes())
            }
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let url = format!(
        "{}/v3/registration5-gz-semver2/{}/index.json",
        upstream.trim_end_matches('/'),
        id_lower
    );

    // Revalidate stale metadata with a conditional request when enabled (a cheap
    // 304 — nuget.org returns validators) and fall back to a full fetch otherwise.
    let validators = if state.config.nuget.revalidate {
        read_validators(&state.storage, &storage_key)
            .await
            .unwrap_or_default()
    } else {
        Validators::default()
    };
    let had_validators = validators.is_some();

    match proxy_fetch_conditional(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.nuget.metadata_proxy_timeout),
        expose_opt(&state.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
        &validators,
        &state.circuit_breaker,
        RegistryType::Nuget,
    )
    .await
    {
        // Upstream unchanged — serve the cached body (rewritten on read) and bump
        // its freshness so we do not revalidate again until the next TTL window.
        Ok(Revalidation::NotModified) => {
            let body = match state.storage.get(&storage_key).await {
                Ok(b) => b,
                Err(_) => {
                    let rewrite = Some((upstream.as_str(), base_url.as_str()));
                    return serve_stale_or_not_found(
                        &state,
                        cached_data,
                        "registration_index",
                        rewrite,
                    );
                }
            };
            crate::metrics::PROXY_UPSTREAM_304_TOTAL
                .with_label_values(&["nuget"])
                .inc();
            crate::metrics::PROXY_REVALIDATION_BYTES_SAVED_TOTAL
                .with_label_values(&["nuget"])
                .inc_by(body.len() as u64);
            state.metrics.record_download("nuget");
            state.metrics.record_cache_hit("nuget");
            // Before the bump below rewrites the copy: a version it lists keeps the time NORA
            // first saw it, and a copy from before the ledger starts at its own write time.
            let replaced_at = state
                .storage
                .stat(&storage_key)
                .await
                .map(|m| m.modified as i64);
            record_registration_first_seen(
                &state,
                &id_lower,
                &body,
                replaced_at.map(|at| (&body[..], at)),
            )
            .await;
            let storage = state.storage.clone();
            let key_clone = storage_key.clone();
            let bump = body.clone();
            state.cache_writes.spawn("nuget", async move {
                let _ = storage.put(&key_clone, &bump).await;
            });
            let text = String::from_utf8_lossy(&body);
            let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
            with_json_gzip(rewritten.into_bytes())
        }
        // New body — cache the raw bytes first, then persist the fresh validators,
        // and serve the rewritten form.
        Ok(Revalidation::Modified { body, validators }) => {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_miss("nuget");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                id_lower.clone(),
                crate::registry_type::RegistryType::Nuget,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "nuget", ""));

            let raw = Bytes::from(body);
            // Before the write below replaces the copy (#1146): see the 304 path.
            let replaced_at = state
                .storage
                .stat(&storage_key)
                .await
                .map(|m| m.modified as i64);
            record_registration_first_seen(
                &state,
                &id_lower,
                &raw,
                cached_data.as_deref().zip(replaced_at),
            )
            .await;
            let storage = state.storage.clone();
            let key_clone = storage_key.clone();
            let raw_for_cache = raw.clone();
            state.cache_writes.spawn("nuget", async move {
                if let Err(e) = storage.put(&key_clone, &raw_for_cache).await {
                    tracing::warn!(key = %key_clone, error = ?e, "nuget proxy: failed to cache registration");
                    return;
                }
                write_validators(&storage, &key_clone, &validators).await;
            });
            let text = String::from_utf8_lossy(&raw);
            let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
            with_json_gzip(rewritten.into_bytes())
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        Err(e) => {
            if had_validators {
                crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                    .with_label_values(&["nuget"])
                    .inc();
            }
            tracing::debug!(error = ?e, "NuGet registration error");
            let rewrite = Some((upstream.as_str(), base_url.as_str()));
            serve_stale_or_not_found(&state, cached_data, "registration_index", rewrite)
        }
    }
}

// ── Registration page (paginated version ranges) ────────────────────────

async fn registration_page(
    State(state): State<AppState>,
    Path((id, lower, upper_raw)): Path<(String, String, String)>,
) -> Response {
    let id_lower = id.to_lowercase();
    if !is_valid_package_id(&id_lower) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let upper = upper_raw
        .strip_suffix(".json")
        .unwrap_or(&upper_raw)
        .to_string();
    if !is_valid_version(&lower) || !is_valid_version(&upper) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // A hosted package's registration lists every version inline: it has no pages, and the
    // upstream is not asked for one.
    match hosted_versions(&state, &id_lower).await {
        Some(versions) if versions.hosted() => return StatusCode::NOT_FOUND.into_response(),
        Some(_) => {}
        None => return crate::registry::storage_unavailable("nuget", &hosted_prefix(&id_lower)),
    }

    let base_url = nora_base_url(&state);
    let upstream = rewrite_host(&state);
    let storage_key = format!(
        "nuget/registration/{}/page/{}/{}.json",
        id_lower, lower, upper
    );

    // Read cache eagerly so stale data is available on upstream failure.
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);

    // TTL cache
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.nuget.metadata_ttl) {
                state.metrics.record_download("nuget");
                state.metrics.record_cache_hit("nuget");
                let text = String::from_utf8_lossy(data);
                let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
                return with_json_gzip(rewritten.into_bytes());
            }
        }
    }

    // #68 namespace isolation: an internal-namespace package's registration must
    // never be fetched upstream (dependency confusion). Serve any local copy
    // (hosted/cached; the fresh path returned above), else block — never proxy.
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Nuget,
        &id_lower,
    ) {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_hit("nuget");
            let text = String::from_utf8_lossy(data);
            let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
            return with_json_gzip(rewritten.into_bytes());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("nuget", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Nuget,
            &id_lower,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    if upstream_url(&state).is_none() {
        return match cached_data {
            Some(data) => {
                let text = String::from_utf8_lossy(&data);
                with_json_gzip(rewrite_registration_urls(&text, &upstream, &base_url).into_bytes())
            }
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let url = format!(
        "{}/v3/registration5-gz-semver2/{}/page/{}/{}.json",
        upstream.trim_end_matches('/'),
        id_lower,
        lower,
        upper
    );

    match proxy_fetch_text(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.nuget.metadata_proxy_timeout),
        expose_opt(&state.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
        None,
        &state.circuit_breaker,
        RegistryType::Nuget,
    )
    .await
    {
        Ok(text) => {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_miss("nuget");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/page/{}/{}", id_lower, lower, upper),
                crate::registry_type::RegistryType::Nuget,
                "PROXY",
            ));

            // Before the cache write below replaces the copy (#1146): see the registration index.
            let replaced_at = state
                .storage
                .stat(&storage_key)
                .await
                .map(|m| m.modified as i64);
            record_registration_first_seen(
                &state,
                &id_lower,
                text.as_bytes(),
                cached_data.as_deref().zip(replaced_at),
            )
            .await;
            state.spawn_cache("nuget", storage_key, Bytes::from(text.clone()));
            let rewritten = rewrite_registration_urls(&text, &upstream, &base_url);
            with_json_gzip(rewritten.into_bytes())
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        Err(e) => {
            tracing::debug!(error = ?e, "NuGet registration page error");
            let rewrite = Some((upstream.as_str(), base_url.as_str()));
            serve_stale_or_not_found(&state, cached_data, "registration_page", rewrite)
        }
    }
}

// ── Flat container dispatcher ───────────────────────────────────────────

async fn flatcontainer_handler(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(path): Path<String>,
) -> Response {
    // Path patterns:
    //   {id}/index.json              → version list
    //   {id}/{ver}/{filename}.nupkg  → package download
    //   {id}/{ver}/{filename}.nuspec → package spec
    let parts: Vec<&str> = path.splitn(3, '/').collect();
    match parts.len() {
        2 if parts[1] == "index.json" => version_list(state, parts[0]).await,
        3 => flatcontainer_download(state, headers, &path, parts[0], parts[1], parts[2]).await,
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

// ── Version list ───────────────────────────────────────────────────────

async fn version_list(state: AppState, id: &str) -> Response {
    let id = id.to_string();
    let id_lower = id.to_lowercase();
    if !is_valid_package_id(&id_lower) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let storage_key = format!("nuget/flatcontainer/{}/index.json", id_lower);

    // A hosted package's versions are its records — before any list an upstream gave for the id.
    match hosted_versions(&state, &id_lower).await {
        Some(versions) if versions.hosted() => {
            state.metrics.record_download("nuget");
            return with_json(
                serde_json::json!({ "versions": versions.listed() })
                    .to_string()
                    .into_bytes(),
            );
        }
        Some(_) => {}
        None => return crate::registry::storage_unavailable("nuget", &hosted_prefix(&id_lower)),
    }

    // Read cache eagerly so stale data is available on upstream failure.
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);

    // TTL cache
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.nuget.metadata_ttl) {
                state.metrics.record_download("nuget");
                state.metrics.record_cache_hit("nuget");
                return with_json(data.to_vec());
            }
        }
    }

    // #68 namespace isolation: serve any local version list for an internal package,
    // else block — never fetch upstream (dependency confusion).
    if crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Nuget,
        &id_lower,
    ) {
        if let Some(ref data) = cached_data {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_hit("nuget");
            return with_json(data.to_vec());
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("nuget", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Nuget,
            &id_lower,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    let Some(proxy_url) = upstream_url(&state) else {
        return match cached_data {
            Some(data) => with_json(data.to_vec()),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    };
    let url = format!(
        "{}/v3-flatcontainer/{}/index.json",
        proxy_url.trim_end_matches('/'),
        id_lower
    );

    // Revalidate stale metadata with a conditional request when enabled (a cheap
    // 304 — nuget.org returns validators) and fall back to a full fetch otherwise.
    // Empty validators ⇒ no conditional headers ⇒ always a 200, which is also how
    // the first fetch captures validators for next time.
    let validators = if state.config.nuget.revalidate {
        read_validators(&state.storage, &storage_key)
            .await
            .unwrap_or_default()
    } else {
        Validators::default()
    };
    let had_validators = validators.is_some();

    match proxy_fetch_conditional(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.nuget.metadata_proxy_timeout),
        expose_opt(&state.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
        &validators,
        &state.circuit_breaker,
        RegistryType::Nuget,
    )
    .await
    {
        // Upstream unchanged — serve the cached body and bump its freshness so we
        // do not revalidate again until the next TTL window. No body downloaded.
        Ok(Revalidation::NotModified) => {
            let body = match state.storage.get(&storage_key).await {
                Ok(b) => b,
                Err(_) => {
                    return serve_stale_or_not_found(&state, cached_data, "version_list", None)
                }
            };
            crate::metrics::PROXY_UPSTREAM_304_TOTAL
                .with_label_values(&["nuget"])
                .inc();
            crate::metrics::PROXY_REVALIDATION_BYTES_SAVED_TOTAL
                .with_label_values(&["nuget"])
                .inc_by(body.len() as u64);
            state.metrics.record_download("nuget");
            state.metrics.record_cache_hit("nuget");
            let storage = state.storage.clone();
            let key_clone = storage_key.clone();
            let bump = body.clone();
            state.cache_writes.spawn("nuget", async move {
                let _ = storage.put(&key_clone, &bump).await;
            });
            with_json(body.to_vec())
        }
        // New body — cache the raw bytes first, then persist the fresh validators.
        Ok(Revalidation::Modified { body, validators }) => {
            state.metrics.record_download("nuget");
            state.metrics.record_cache_miss("nuget");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/versions", id_lower),
                crate::registry_type::RegistryType::Nuget,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "nuget", ""));

            let raw = Bytes::from(body);
            let storage = state.storage.clone();
            let key_clone = storage_key.clone();
            let raw_for_cache = raw.clone();
            state.cache_writes.spawn("nuget", async move {
                if let Err(e) = storage.put(&key_clone, &raw_for_cache).await {
                    tracing::warn!(key = %key_clone, error = ?e, "nuget proxy: failed to cache version list");
                    return;
                }
                write_validators(&storage, &key_clone, &validators).await;
            });
            with_json(raw.to_vec())
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        Err(e) => {
            if had_validators {
                crate::metrics::PROXY_REVALIDATION_ERRORS_TOTAL
                    .with_label_values(&["nuget"])
                    .inc();
            }
            tracing::debug!(error = ?e, "NuGet version list error");
            serve_stale_or_not_found(&state, cached_data, "version_list", None)
        }
    }
}

// ── Flatcontainer download (nupkg/nuspec, immutable) ───────────────────
// LOCK-SAFE: cache-through proxy — get miss → fetch upstream → put; no RMW race
async fn flatcontainer_download(
    state: AppState,
    headers: axum::http::HeaderMap,
    path: &str,
    id: &str,
    ver: &str,
    filename: &str,
) -> Response {
    if !is_safe_path(path) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // The id, the version and the file name are each one the NuGet protocol allows. A byte the
    // upstream URL drops or cuts at (`%09`, `%3F`) would make it fetch another package.
    if !is_valid_package_id(&id.to_lowercase())
        || !is_valid_version(ver)
        || !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Only serve .nupkg and .nuspec files
    if !ends_with_ci(filename, ".nupkg") && !ends_with_ci(filename, ".nuspec") {
        return StatusCode::NOT_FOUND.into_response();
    }

    let id_lower = id.to_lowercase();

    // #733 serve-local: an internal-namespace package is operator-owned — skip curation and serve
    // any local copy below; block the upstream branch separately. Its .nuspec is held the same:
    // asking an upstream for it would hand over the internal name.
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Nuget,
        &id_lower,
    );

    let mut storage_key = format!("nuget/flatcontainer/{}", path.to_lowercase());

    // A hosted package serves the versions it has records of and nothing else: a version without
    // one is no version of it, whatever an upstream served under the id before it was imported.
    let Some(versions) = hosted_versions(&state, &id_lower).await else {
        return crate::registry::storage_unavailable("nuget", &hosted_prefix(&id_lower));
    };
    let hosted = match versions.version(&ver.to_lowercase()) {
        hosted::Version::Own => true,
        hosted::Version::Foreign => return StatusCode::NOT_FOUND.into_response(),
        hosted::Version::Proxied => false,
    };
    // The digest the record of a version stored under its digest names: such a version is served
    // only as bytes that hash to it, its .nuspec read from them (#1210).
    let mut recorded_sha256: Option<String> = None;
    if hosted && versions.in_digest_keys(&ver.to_lowercase()) {
        let (ver_lower, name) = (ver.to_lowercase(), filename.to_lowercase());
        if name != format!("{id_lower}.{ver_lower}.nupkg") && name != format!("{id_lower}.nuspec") {
            return StatusCode::NOT_FOUND.into_response();
        }
        let record_key = hosted_version_key(&id_lower, &ver_lower);
        let record: VersionRecord = match state.storage.get(&record_key).await {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(record) => record,
                Err(e) => {
                    tracing::error!(key = %record_key, error = %e, "nuget: hosted record not readable");
                    return crate::registry::storage_unavailable("nuget", &record_key);
                }
            },
            // Deleted since the listing: the version is no longer hosted.
            Err(crate::storage::StorageError::NotFound) => {
                return StatusCode::NOT_FOUND.into_response()
            }
            Err(e) => return crate::registry::local_copy_unreadable("nuget", &record_key, &e),
        };
        if record.sha256.len() != 64 || !record.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            tracing::error!(key = %record_key, "nuget: hosted record names no SHA-256");
            return crate::registry::storage_unavailable("nuget", &record_key);
        }
        storage_key = hosted_digest_key(&id_lower, &ver_lower, &record.sha256.to_ascii_lowercase());
        recorded_sha256 = Some(record.sha256.to_ascii_lowercase());
    } else if hosted {
        // Its own two files, from where they are stored, and nothing else (#1210).
        match hosted_file_key(&versions, &id_lower, &ver.to_lowercase(), filename) {
            Some(key) => storage_key = key,
            None => return StatusCode::NOT_FOUND.into_response(),
        }
    }

    // Hoisted to function scope for the digest-quarantine serve gate (#750).
    let mut publish_date: Option<i64> = None;
    // Curation check for .nupkg downloads
    if ends_with_ci(filename, ".nupkg") && !internal {
        // #754: the upstream is asked for a date only on a cache miss — a stored package's
        // digest is already recorded, and a cache hit pays no upstream round-trip. A hosted
        // package has no upstream date, and no cached registration of an upstream dates it.
        if !hosted {
            let ask_upstream = state.config.server.trust_upstream_dates
                && crate::registry::release_date_read(&state, RegistryType::Nuget)
                && state.storage.stat(&storage_key).await.is_none();
            publish_date = nuget_publish_date(&state, &id_lower, ver, ask_upstream).await;
        }

        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::Nuget,
            &id_lower,
            crate::curation::RequestVersion::Known(ver.to_string()),
            publish_date,
        ) {
            return response;
        }
    }

    // The quarantine takes a release date only when upstream dates are trusted (#750). Without
    // trust the date above is a cached registration's age — when NORA last wrote a listing, not
    // when it first fetched these bytes — so the quarantine keeps its own clock.
    let first_seen = crate::digest_quarantine::first_seen_seed(
        state.config.server.trust_upstream_dates,
        publish_date,
    );
    let content_type = if ends_with_ci(filename, ".nuspec") {
        "application/xml"
    } else {
        "application/octet-stream"
    };

    // Immutable cache. get_verified discharges the integrity witness at serve
    // (compile-time guarantee — see crate::verified). A version stored under its digest is
    // checked against the digest its record names instead, whatever pin this process holds.
    let (cached, read_failure) = match &recorded_sha256 {
        Some(sha256) => match recorded_bytes(&state, &storage_key, sha256, filename).await {
            Ok(data) => (Some(data), None),
            Err(response) => return response,
        },
        None => {
            use nora_registry::verified::{verified_body, GateOutcome};
            let (cached, failure) =
                crate::registry::cached_read(state.storage.get_verified(&storage_key).await);
            let data = cached.map(|outcome| match outcome {
                GateOutcome::Verified(blob) => verified_body(blob),
                GateOutcome::Unpinned(blob) => blob.into_inner(),
            });
            (data, failure)
        }
    };
    if let Some(data) = cached {
        if ends_with_ci(filename, ".nupkg") {
            if let Some(response) = crate::curation::verify_integrity(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Nuget,
                &id_lower,
                Some(ver),
                &data,
            ) {
                return response;
            }
        }

        state.metrics.record_download("nuget");
        state.metrics.record_cache_hit("nuget");
        state.activity.push(ActivityEntry::new(
            ActionType::CacheHit,
            format!("{}/{}", id_lower, filename),
            crate::registry_type::RegistryType::Nuget,
            "CACHE",
        ));

        // Track last download time for .nupkg files — of proxied packages only: a hosted one writes
        // nothing under the proxy's flat-container prefix.
        if ends_with_ci(filename, ".nupkg") && !hosted {
            let storage = state.storage.clone();
            let meta_key = format!("nuget/flatcontainer/{}/.nora-meta.json", id_lower);
            state.cache_writes.spawn("nuget", async move {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let meta = format!(r#"{{"last_downloaded_at":{}}}"#, now);
                let _ = storage.put(&meta_key, meta.as_bytes()).await;
            });
        }

        let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
            state.config.curation.nuget.quarantine.as_ref().or(state
                .config
                .curation
                .quarantine
                .as_ref()),
            state
                .config
                .curation
                .nuget
                .quarantine_ttl
                .as_deref()
                .or(state.config.curation.quarantine_ttl.as_deref()),
        );
        if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
            &state.digest_store,
            "nuget",
            &data,
            &q_mode,
            q_secs,
            "cache",
            first_seen,
        ) {
            return resp;
        }

        // Resume support: 206 for a `Range` request, 416 when the client asks past the
        // end. Only the .nupkg package — the .nuspec manifest is a metadata read. It
        // sits after the gates above because the quarantine digest check needs the whole
        // object. A partial body cannot be rehashed, so the serve relies on the package
        // hash the client verifies itself (docker did the same in #657). An
        // absent/malformed range falls through to the full 200.
        if ends_with_ci(filename, ".nupkg") {
            let extra = [(
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable".to_string(),
            )];
            // A version checked against its record: the range is cut from the bytes just checked,
            // not read again from the store (#1210).
            let ranged = if recorded_sha256.is_some() {
                crate::registry::range::range_of_bytes(&headers, &data, content_type, &extra)
            } else {
                crate::registry::range::range_response(
                    &state.storage,
                    &[&storage_key],
                    &headers,
                    data.len() as u64,
                    content_type,
                    &extra,
                )
                .await
            };
            if let Some(response) = ranged {
                return response;
            }
        }
        let mut response = (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            data.to_vec(),
        )
            .into_response();
        if ends_with_ci(filename, ".nupkg") {
            response
                .headers_mut()
                .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        return response;
    }

    // A hosted version NORA cannot read is unavailable, not absent; one it does not hold is not
    // asked of an upstream.
    if hosted {
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("nuget", &storage_key, e);
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    // #733: an internal-namespace .nupkg or .nuspec with no local copy is never proxied upstream.
    if internal {
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("nuget", &storage_key, e);
        }
        return crate::curation::check_namespace_isolation(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Nuget,
            &id_lower,
        )
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }

    // Fetch from upstream — none when the operator switched it off.
    let Some(proxy_url) = upstream_url(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let url = format!(
        "{}/v3-flatcontainer/{}/{}/{}",
        proxy_url.trim_end_matches('/'),
        id_lower,
        ver.to_lowercase(),
        filename.to_lowercase()
    );

    match proxy_fetch_on_429(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.nuget.proxy_timeout),
        expose_opt(&state.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
        &state.circuit_breaker,
        RegistryType::Nuget,
        on_429(&state),
    )
    .await
    {
        Ok(bytes) => {
            // The allowlist's pinned integrity holds on the first download too, before anything is cached:
            // the cache-hit branch checks the same rule.
            if ends_with_ci(filename, ".nupkg") {
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::Nuget,
                    &id_lower,
                    Some(ver),
                    &bytes,
                ) {
                    return response;
                }
            }
            state.metrics.record_download("nuget");
            state.metrics.record_cache_miss("nuget");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/{}", id_lower, filename),
                crate::registry_type::RegistryType::Nuget,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "nuget", ""));

            state.spawn_cache_immutable("nuget", storage_key, Bytes::from(bytes.clone()));

            // Best-effort: fetch flatcontainer index.json if missing (for local search). Not
            // while the store leaves this request unanswered: the task runs outside it and
            // would wait for the store as long as the client retries (#1182).
            if ends_with_ci(filename, ".nupkg")
                && !crate::storage::answer::unanswered_in_this_request()
            {
                let index_key = format!("nuget/flatcontainer/{}/index.json", id_lower);
                let state2 = state.clone();
                let proxy_url2 = proxy_url.clone();
                let id2 = id_lower.clone();
                state.cache_writes.spawn("nuget", async move {
                    if state2.storage.stat(&index_key).await.is_none() {
                        let url = format!(
                            "{}/v3-flatcontainer/{}/index.json",
                            proxy_url2.trim_end_matches('/'),
                            id2
                        );
                        if let Ok(text) = proxy_fetch_text(
                            &state2.http_client,
                            &url,
                            Duration::from_secs(state2.config.nuget.proxy_timeout),
                            expose_opt(&state2.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
                            None,
                            &state2.circuit_breaker,
                            RegistryType::Nuget,
                        )
                        .await
                        {
                            let _ = state2.storage.put(&index_key, text.as_bytes()).await;
                            state2.repo_index.invalidate("nuget");
                        }
                    }
                });

                // Track last download time
                let storage3 = state.storage.clone();
                let meta_key = format!("nuget/flatcontainer/{}/.nora-meta.json", id_lower);
                state.cache_writes.spawn("nuget", async move {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let meta = format!(r#"{{"last_downloaded_at":{}}}"#, now);
                    let _ = storage3.put(&meta_key, meta.as_bytes()).await;
                });
            }
            let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                state.config.curation.nuget.quarantine.as_ref().or(state
                    .config
                    .curation
                    .quarantine
                    .as_ref()),
                state
                    .config
                    .curation
                    .nuget
                    .quarantine_ttl
                    .as_deref()
                    .or(state.config.curation.quarantine_ttl.as_deref()),
            );
            if let Some(resp) = crate::digest_quarantine::proxy_gate_dated(
                &state.digest_store,
                "nuget",
                &bytes,
                &q_mode,
                q_secs,
                &url,
                first_seen,
            ) {
                return resp;
            }
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, content_type),
                    (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
                ],
                bytes.to_vec(),
            )
                .into_response()
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        // The upstream rate-limited NORA: a 429 with what is left of its window, which dotnet
        // retries; a 404 it would not (#1325).
        Err(e @ ProxyError::RateLimited { .. }) => {
            crate::registry::UpstreamMiss::of(&e).response("nuget", path)
        }
        Err(e) => {
            tracing::debug!(error = ?e, "NuGet download error");
            // Binary was not cached and upstream is unreachable — package not available here.
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

// ── Stale-while-error helper ──────────────────────────────────────────

/// Serve stale cached metadata when upstream is unreachable, or 404 if no cache.
///
/// If `rewrite_ctx` is `Some((upstream, base_url))`, registration URL rewriting
/// is applied to the stale response (for registration endpoints).
fn serve_stale_or_not_found(
    state: &AppState,
    cached: Option<Bytes>,
    label: &str,
    rewrite_ctx: Option<(&str, &str)>,
) -> Response {
    if let Some(data) = cached {
        if state.config.nuget.serve_stale {
            tracing::warn!(
                registry = "nuget",
                endpoint = label,
                "Upstream unreachable, serving stale cached metadata"
            );
            let body = if let Some((upstream, base_url)) = rewrite_ctx {
                let text = String::from_utf8_lossy(&data);
                rewrite_registration_urls(&text, upstream, base_url).into_bytes()
            } else {
                data.to_vec()
            };
            return (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ),
                    (
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=0, must-revalidate"),
                    ),
                    (
                        axum::http::header::HeaderName::from_static("x-nora-stale"),
                        axum::http::header::HeaderValue::from_static("true"),
                    ),
                ],
                body,
            )
                .into_response();
        }
    }
    // No cached data or serve_stale disabled — package not available here.
    StatusCode::NOT_FOUND.into_response()
}

// ── Helpers ────────────────────────────────────────────────────────────

/// NuGet's `published` for an unlisted version, 1900-01-01T00:00:00Z: the date is not known.
const UNLISTED_PUBLISHED: i64 = -2_208_988_800;

/// What a registration document — the index or one of its pages — says of a version.
#[derive(Debug, PartialEq)]
enum Registered {
    /// Listed; its `published` as Unix time, `None` when absent, unparsable or unlisted.
    Listed(Option<i64>),
    /// In the range of a page the index names without inlining it.
    OnPage { lower: String, upper: String },
    /// Not in the document.
    Absent,
}

/// Find `version` in a registration index or page:
/// ```json
/// { "items": [{ "lower": "1.0.0", "upper": "2.0.0", "items": [{ "catalogEntry": { "version": "1.0.0", "published": "2024-01-15T10:30:00Z" } }] }] }
/// ```
/// An index past 128 versions names its pages by bounds only (#535); a page lists its leaves
/// directly under `items`.
fn registered(doc: &[u8], version: &str) -> Registered {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(doc) else {
        return Registered::Absent;
    };
    let Some(items) = json.get("items").and_then(|i| i.as_array()) else {
        return Registered::Absent;
    };
    let leaves = |items: &[serde_json::Value]| {
        items.iter().find_map(|item| {
            let entry = item.get("catalogEntry")?;
            let listed = entry.get("version")?.as_str()?;
            nuget_version_order(listed, version)
                .map_or_else(|| listed.eq_ignore_ascii_case(version), |o| o.is_eq())
                .then(|| {
                    entry
                        .get("published")
                        .and_then(|d| d.as_str())
                        .and_then(crate::curation::parse_iso8601_to_unix)
                        .filter(|&published| published > UNLISTED_PUBLISHED)
                })
        })
    };
    if items.iter().any(|item| item.get("catalogEntry").is_some()) {
        return leaves(items).map_or(Registered::Absent, Registered::Listed);
    }
    for page in items {
        if let Some(inline) = page.get("items").and_then(|i| i.as_array()) {
            if let Some(published) = leaves(inline) {
                return Registered::Listed(published);
            }
            continue;
        }
        let bound = |name: &str| page.get(name).and_then(|b| b.as_str());
        let (Some(lower), Some(upper)) = (bound("lower"), bound("upper")) else {
            continue;
        };
        let above = nuget_version_order(version, lower).is_some_and(|o| o.is_ge());
        let below = nuget_version_order(version, upper).is_some_and(|o| o.is_le());
        if above && below {
            return Registered::OnPage {
                lower: lower.to_lowercase(),
                upper: upper.to_lowercase(),
            };
        }
    }
    Registered::Absent
}

/// The versions a registration document (index or page) lists directly, under its `items`.
fn registration_versions(doc: &[u8]) -> Vec<String> {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(doc) else {
        return Vec::new();
    };
    let Some(items) = json.get("items").and_then(|i| i.as_array()) else {
        return Vec::new();
    };
    let mut versions = Vec::new();
    let mut take = |leaves: &[serde_json::Value]| {
        for leaf in leaves {
            if let Some(v) = leaf
                .get("catalogEntry")
                .and_then(|e| e.get("version"))
                .and_then(|v| v.as_str())
            {
                versions.push(v.to_string());
            }
        }
    };
    if items.iter().any(|item| item.get("catalogEntry").is_some()) {
        take(items);
    }
    for page in items {
        if let Some(inline) = page.get("items").and_then(|i| i.as_array()) {
            take(inline);
        }
    }
    versions
}

/// The first-seen ledger of a package's registration: version → Unix time NORA first saw it
/// listed. It sits under npm's first-seen prefix, so backup and migrate carry it (#1140).
fn registration_ledger_key(id: &str) -> String {
    crate::registry::npm::first_seen_key(&format!("nuget/registration/{id}/index.json"))
}

/// Whether release ages come from the ledger: upstream dates are not trusted and curation runs.
fn registration_ledger_tracked(state: &AppState) -> bool {
    !state.config.server.trust_upstream_dates && state.curation().curation_engine.is_active()
}

/// Record when NORA first saw each version `doc` lists (#1146, as #1140 does for npm). A version
/// keeps the time it was first recorded, so a refetch, 200 or 304, does not make it younger; a
/// version the upstream adds later starts now.
///
/// `replaced`: the copy this document overwrites and its write time. A registration cached before
/// the ledger starts the versions it lists at that time, never later. Awaited before the overwrite,
/// so the overwrite cannot be what starts a clock.
async fn record_registration_first_seen(
    state: &AppState,
    id: &str,
    doc: &[u8],
    replaced: Option<(&[u8], i64)>,
) {
    use crate::storage::StorageError;
    if !registration_ledger_tracked(state) {
        return;
    }
    let versions = registration_versions(doc);
    if versions.is_empty() {
        return;
    }
    let key = registration_ledger_key(id);
    // LOCK-SAFE: the tokio mutex on this ledger key; it serializes the read-modify-write of the
    // ledger and nothing else is locked under it.
    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;
    let (mut ledger, existed): (std::collections::BTreeMap<String, i64>, bool) =
        match state.storage.get(&key).await {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(ledger) => (ledger, true),
                Err(e) => {
                    tracing::warn!(key = %key, error = %e, "nuget: unreadable first-seen ledger");
                    (Default::default(), false)
                }
            },
            Err(StorageError::NotFound) => {
                let seeded = replaced.map_or_else(Default::default, |(bytes, at)| {
                    registration_versions(bytes)
                        .into_iter()
                        .map(|v| (v, at))
                        .collect()
                });
                (seeded, false)
            }
            // A ledger that fails its pin is known bad: rewritten from now on. Every release then
            // starts young again, which holds more, never less.
            Err(StorageError::IntegrityViolation) => {
                tracing::warn!(key = %key, "nuget: first-seen ledger failed its pin; rewritten");
                (Default::default(), false)
            }
            Err(e) => {
                // Not written over a ledger that may exist: a later refetch records the rest.
                tracing::warn!(key = %key, error = ?e, "nuget: first-seen ledger unreadable");
                return;
            }
        };
    let now = crate::datetime::now_unix();
    let known = ledger.len();
    for version in versions {
        ledger.entry(version).or_insert(now);
    }
    if existed && ledger.len() == known {
        return;
    }
    match serde_json::to_vec(&ledger) {
        Ok(bytes) => {
            if let Err(e) = state.storage.put(&key, &bytes).await {
                tracing::warn!(key = %key, error = ?e, "nuget: failed to record first-seen times");
            }
        }
        Err(e) => tracing::warn!(key = %key, error = %e, "nuget: first-seen ledger not encoded"),
    }
}

/// When NORA first saw `version` of `id` listed, from the ledger.
async fn registration_first_seen(storage: &crate::Storage, id: &str, version: &str) -> Option<i64> {
    let bytes = storage.get(&registration_ledger_key(id)).await.ok()?;
    let ledger: std::collections::BTreeMap<String, i64> = serde_json::from_slice(&bytes).ok()?;
    ledger.get(version).copied()
}

/// When `version` of `id` was published: its release age, and with trusted dates the quarantine's
/// first-seen too.
///
/// Without trusted upstream dates (#513) a version is as old as NORA first saw it listed (#1146):
/// the first-seen ledger holds that time, and a refetch of the registration keeps it. Only a
/// version the ledger does not hold yet is dated by the cached document that lists it — NORA held
/// it listed since that document was written — and undated when no cached one lists it: a version
/// published after the index was cached was not seen by NORA then.
///
/// With trusted dates a version is as old as its `published`. One the cached registration does
/// not date is looked up upstream when `ask_upstream`: a `dotnet restore` reads only the flat
/// container, so nothing else brings its registration in. The unlisted marker dates nothing.
async fn nuget_publish_date(
    state: &AppState,
    id: &str,
    version: &str,
    ask_upstream: bool,
) -> Option<i64> {
    let trust = state.config.server.trust_upstream_dates;
    let storage = &state.storage;
    let dated = |key: String, published: Option<i64>| async move {
        match trust {
            true => published,
            false => match registration_first_seen(storage, id, version).await {
                Some(seen) => Some(seen),
                None => storage.stat(&key).await.map(|m| m.modified as i64),
            },
        }
    };
    let index_key = format!("nuget/registration/{}/index.json", id);
    let mut page = None;
    if let Ok(doc) = storage.get(&index_key).await {
        match registered(&doc, version) {
            Registered::Listed(published) => return dated(index_key, published).await,
            Registered::OnPage { lower, upper } => page = Some((lower, upper)),
            Registered::Absent => {}
        }
    }
    if let Some((lower, upper)) = &page {
        let page_key = format!("nuget/registration/{}/page/{}/{}.json", id, lower, upper);
        if let Ok(doc) = storage.get(&page_key).await {
            if let Registered::Listed(published) = registered(&doc, version) {
                return dated(page_key, published).await;
            }
        }
    }
    if !trust || !ask_upstream {
        return None;
    }
    // The page the cached index named first; when that one does not list the version, the
    // upstream index — its pages may have moved since — and the page it names.
    if let Some((lower, upper)) = &page {
        if let Some(published) = upstream_page_date(state, id, lower, upper, version).await {
            return published;
        }
    }
    let doc = nuget_registration_fetch(state, id, RegistrationDoc::Index).await?;
    match registered(&doc, version) {
        Registered::Listed(published) => published,
        Registered::OnPage { lower, upper } => {
            upstream_page_date(state, id, &lower, &upper, version)
                .await
                .flatten()
        }
        Registered::Absent => None,
    }
}

/// `version`'s date on the upstream registration page `lower`..`upper`: `None` when the page
/// does not list it or could not be read, `Some(None)` when it lists it undated.
async fn upstream_page_date(
    state: &AppState,
    id: &str,
    lower: &str,
    upper: &str,
    version: &str,
) -> Option<Option<i64>> {
    let doc = nuget_registration_fetch(state, id, RegistrationDoc::Page { lower, upper }).await?;
    match registered(&doc, version) {
        Registered::Listed(published) => Some(published),
        _ => None,
    }
}

/// A registration document of a package NORA reads a date from: the index, or the page with
/// these bounds. A document is named by what it is, never by a URL — not one a response gave.
#[derive(Debug, Clone, Copy)]
enum RegistrationDoc<'a> {
    Index,
    Page { lower: &'a str, upper: &'a str },
}

/// Where `doc` of `id` is on `upstream`: the registration path of the configured upstream,
/// with a package id and versions as its only segments. `None` for anything else, so no
/// segment can lead the request off that path or that host.
fn registration_url(upstream: &str, id: &str, doc: RegistrationDoc) -> Option<String> {
    if !is_valid_package_id(id) {
        return None;
    }
    let base = format!(
        "{}/v3/registration5-gz-semver2/{}",
        upstream.trim_end_matches('/'),
        id
    );
    match doc {
        RegistrationDoc::Index => Some(format!("{base}/index.json")),
        RegistrationDoc::Page { lower, upper } => (is_valid_version(lower)
            && is_valid_version(upper))
        .then(|| format!("{base}/page/{lower}/{upper}.json")),
    }
}

/// What an upstream `429` is to a NuGet download and the date read before it (#1325): a rate
/// limit, or with `nuget.upstream_429_retryable` off a "not found", as 1.4.14 answered it.
fn on_429(state: &AppState) -> crate::registry::On429 {
    if state.config.nuget.upstream_429_retryable {
        crate::registry::On429::RateLimited
    } else {
        crate::registry::On429::NotFound
    }
}

/// `doc` of `id` from the configured upstream, read for a date only: it is not cached, so the
/// registration endpoints' TTL and validators stay theirs. Nothing is asked when the upstream
/// is switched off.
async fn nuget_registration_fetch(
    state: &AppState,
    id: &str,
    doc: RegistrationDoc<'_>,
) -> Option<Vec<u8>> {
    let url = registration_url(&upstream_url(state)?, id, doc)?;
    // Inside a rate limit's window the upstream is not asked for the date either: the date is
    // unknown, as for any failed read, and the download that follows answers the 429 (#1325).
    proxy_fetch_on_429(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.nuget.metadata_proxy_timeout),
        expose_opt(&state.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
        &state.circuit_breaker,
        RegistryType::Nuget,
        on_429(state),
    )
    .await
    .map_err(|e| tracing::debug!(url = %url, error = ?e, "nuget: registration for a date not read"))
    .ok()
}

/// How NuGet orders two versions (`VersionComparer.Default`): by their numbers, then a
/// pre-release before its release, pre-release labels one by one — numbers by value and before
/// words, words without case — and a shorter run of equal labels first. Build metadata does not
/// count. `None` when either is not a NuGet version.
fn nuget_version_order(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    fn parts(version: &str) -> Option<(Vec<u64>, Option<String>)> {
        let key = crate::curation::nuget_version_key(version)?;
        let (release, pre) = match key.split_once('-') {
            Some((release, pre)) => (release.to_string(), Some(pre.to_string())),
            None => (key, None),
        };
        let mut numbers = release
            .split('.')
            .map(|n| n.parse().ok())
            .collect::<Option<Vec<u64>>>()?;
        numbers.resize(4, 0);
        Some((numbers, pre))
    }
    fn label(a: &str, b: &str) -> Ordering {
        let number = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
        match (number(a), number(b)) {
            (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => a.cmp(b),
        }
    }
    let ((a_numbers, a_pre), (b_numbers, b_pre)) = (parts(a)?, parts(b)?);
    Some(
        a_numbers
            .cmp(&b_numbers)
            .then_with(|| match (a_pre, b_pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => {
                    let (mut a, mut b) = (a.split('.'), b.split('.'));
                    loop {
                        match (a.next(), b.next()) {
                            (None, None) => break Ordering::Equal,
                            (None, Some(_)) => break Ordering::Less,
                            (Some(_), None) => break Ordering::Greater,
                            (Some(x), Some(y)) => match label(x, y) {
                                Ordering::Equal => continue,
                                other => break other,
                            },
                        }
                    }
                }
            }),
    )
}

/// The configured upstream (`scheme://authority`), or None when the operator switched it off with
/// an empty NORA_NUGET_PROXY: then nothing is asked of any upstream.
fn upstream_url(state: &AppState) -> Option<String> {
    crate::config::configured_upstream(&state.config.nuget.proxy).map(strip_url_path)
}

/// The host stored registration bodies are rewritten from: the configured upstream, else the
/// default one a cached body may still name.
fn rewrite_host(state: &AppState) -> String {
    upstream_url(state).unwrap_or_else(|| UPSTREAM_DEFAULT.to_string())
}

/// Keep only `scheme://authority` from a URL, stripping path/query/fragment.
///
/// Callers append their own paths (e.g. `/v3-flatcontainer/`, `/v3/registration5-gz-semver2/`),
/// so the path component (e.g. `/v3/index.json`) must be stripped.
fn strip_url_path(url: &str) -> String {
    if let Some(idx) = url.find("://") {
        let after_scheme = &url[idx + 3..];
        let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        url[..idx + 3 + authority_end].to_string()
    } else {
        url.to_string()
    }
}

use crate::cache_ttl::is_within_ttl;

fn with_json(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60, must-revalidate"),
            ),
        ],
        data,
    )
        .into_response()
}

/// Build a gzip-compressed JSON response for registration endpoints.
///
/// The service index advertises `RegistrationsBaseUrl/3.6.0`, which per NuGet spec
/// means responses are gzip-encoded.  Falls back to plain JSON if compression fails.
fn with_json_gzip(data: Vec<u8>) -> Response {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    match std::io::Write::write_all(&mut encoder, &data).and_then(|_| encoder.finish()) {
        Ok(compressed) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (header::CONTENT_ENCODING, HeaderValue::from_static("gzip")),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=60, must-revalidate"),
                ),
            ],
            compressed,
        )
            .into_response(),
        Err(_) => with_json(data), // fallback: plain JSON if gzip fails
    }
}

/// JSON response with `X-Nora-Stale: true` header indicating degraded/fallback data.
/// Whether the page of a local search or autocomplete result (`data`, after `skip` and `take`)
/// names anything: a page past what NORA holds of the query is no answer while the host is
/// down, though `totalHits` counts the matches before it.
fn has_hits(data: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(data)
        .ok()
        .and_then(|result| result["data"].as_array().map(|page| !page.is_empty()))
        .unwrap_or(false)
}

/// The answer of search or autocomplete when their host cannot answer and nothing local
/// does: unavailable (503, as restore answers), never an empty result that says no package
/// matches.
fn search_unavailable(e: &ProxyError) -> Response {
    match e {
        ProxyError::CircuitOpen(key) => circuit_open_response(key),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn with_json_stale(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=0, must-revalidate"),
            ),
            (
                axum::http::header::HeaderName::from_static("x-nora-stale"),
                HeaderValue::from_static("true"),
            ),
        ],
        data,
    )
        .into_response()
}
// ── Local search helpers ───────────────────────────────────────────────

/// The versions package `id` lists: a hosted package's records (`hosted`, from
/// [`crate::repo_index::RepoIndex::nuget_hosted`]), else the cached flatcontainer index.json an
/// upstream gave.
async fn get_cached_versions(
    storage: &crate::storage::Storage,
    hosted: &std::collections::HashMap<String, Vec<String>>,
    id: &str,
) -> Vec<String> {
    // A hosted package's versions are its records, as its flat container lists them: an import
    // writes no upstream list, and one an upstream gave for the id before is not its own.
    if let Some(versions) = hosted.get(&id.to_lowercase()) {
        return versions.clone();
    }
    let key = format!("nuget/flatcontainer/{}/index.json", id.to_lowercase());
    let data = match storage.get(&key).await {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };
    let json: serde_json::Value = match serde_json::from_slice(&data) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    json.get("versions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Build one NuGet V3 search result entry.
fn build_search_entry(
    base_url: &str,
    pkg: &crate::repo_index::RepoInfo,
    versions: &[String],
) -> serde_json::Value {
    let nora_nuget = format!("{}/nuget", base_url.trim_end_matches('/'));
    let id = &pkg.name;
    let latest = versions.last().map(|s| s.as_str()).unwrap_or("0.0.0");

    let version_entries: Vec<serde_json::Value> = versions
        .iter()
        .map(|v| {
            serde_json::json!({
                "version": v,
                "downloads": 0,
                "@id": format!("{}/v3/registration/{}/{}.json", nora_nuget, id.to_lowercase(), v)
            })
        })
        .collect();

    serde_json::json!({
        "id": id,
        "version": latest,
        "versions": version_entries,
        "description": "",
        "totalDownloads": 0,
        "packageTypes": [{"name": "Dependency"}],
        "registration": format!("{}/v3/registration/{}/index.json", nora_nuget, id.to_lowercase())
    })
}

/// Which versions a search shows.
#[derive(Clone, Copy)]
struct SearchFilter<'a> {
    /// Pre-release versions too.
    prerelease: bool,
    /// `semVerLevel`: SemVer 2.0 versions only when `"2.0.0"`.
    sem_ver_level: Option<&'a str>,
}

impl SearchFilter<'_> {
    fn shows(&self, version: &str) -> bool {
        (self.prerelease || !version.contains('-'))
            && (self.sem_ver_level == Some("2.0.0") || !is_semver2_version(version))
    }
}

/// The search entry of local package `pkg` with the versions `shown` lets through (a hosted
/// package's from its records), `None` when none is left.
async fn local_search_entry(
    state: &AppState,
    hosted: &std::collections::HashMap<String, Vec<String>>,
    base_url: &str,
    pkg: &crate::repo_index::RepoInfo,
    shown: SearchFilter<'_>,
) -> Option<serde_json::Value> {
    // A reserved id with no records has no version of its own: none from an old proxy listing.
    if reserved_id(state, &pkg.name) && !hosted.contains_key(&pkg.name.to_lowercase()) {
        return None;
    }
    let versions: Vec<String> = get_cached_versions(&state.storage, hosted, &pkg.name)
        .await
        .into_iter()
        .filter(|v| shown.shows(v))
        .collect();
    (!versions.is_empty()).then(|| build_search_entry(base_url, pkg, &versions))
}

/// 503 for a search while NORA does not know which packages are its own (the records could not
/// be listed): a result then could show the search host's versions of a package NORA hosts.
fn records_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("retry-after", "30")],
        "nuget: hosted packages temporarily not listed",
    )
        .into_response()
}

/// NORA's own packages the query matches, as search shows them, ordered by id: the hosted ones
/// whose id contains the query (case-insensitive) and that have a version `shown` lets through.
async fn own_matches(
    state: &AppState,
    hosted: &std::collections::HashMap<String, Vec<String>>,
    query: &str,
    shown: SearchFilter<'_>,
) -> Vec<serde_json::Value> {
    let packages = state.repo_index.get("nuget", &state.storage).await;
    let base_url = nora_base_url(state);
    let query = query.to_lowercase();
    let mut matched: Vec<&crate::repo_index::RepoInfo> = packages
        .iter()
        .filter(|pkg| {
            let id = pkg.name.to_lowercase();
            hosted.contains_key(&id) && id.contains(&query)
        })
        .collect();
    matched.sort_by_key(|pkg| pkg.name.to_lowercase());
    let mut entries = Vec::new();
    for pkg in matched {
        if let Some(entry) = local_search_entry(state, hosted, &base_url, pkg, shown).await {
            entries.push(entry);
        }
    }
    entries
}

/// Where a page (`skip`, `take`) of a merged search falls: NORA's own packages (`own` of them)
/// come first, the search host's after them, so the host is asked for its part of the page
/// only, at the offset past NORA's.
#[derive(Clone, Copy, Debug, PartialEq)]
struct PageWindow {
    /// NORA's own packages on the page: `own[own_from..own_from + own_take]`.
    own_from: usize,
    own_take: usize,
    /// Where the page starts among the host's entries NORA shows, and how many of them it has
    /// room for.
    upstream_skip: usize,
    upstream_room: usize,
    /// NORA's own packages in all.
    own_total: usize,
}

impl PageWindow {
    fn new(skip: usize, take: usize, own_total: usize) -> Self {
        let own_from = skip.min(own_total);
        let own_take = (own_total - own_from).min(take);
        let upstream_room = take - own_take;
        Self {
            own_from,
            own_take,
            upstream_skip: skip.saturating_sub(own_total),
            upstream_room,
            own_total,
        }
    }

    /// How many of the host's entries NORA shows must be read for the page: those before it
    /// and those on it. None when NORA's own packages fill the page; the host is still asked
    /// once, for its total.
    fn upstream_need(&self) -> usize {
        self.upstream_skip.saturating_add(self.upstream_room)
    }
}

/// A host result of at most this many entries is read whole, on every page, so that
/// `totalHits` counts exactly what the pages hold. Above it `totalHits` is NORA's own plus the
/// host's total: never fewer than the pages hold, more by the host's entries NORA does not show.
const SEARCH_HOST_READ_WHOLE: usize = 100;
/// The most entries asked of the search host in one request (nuget.org's `take` limit), and the
/// most requests one search makes.
const SEARCH_HOST_TAKE_MAX: usize = 1000;
const SEARCH_HOST_READS_MAX: usize = 6;

/// Which host a merged search reads: search answers entries (objects with an `id`),
/// autocomplete answers package ids.
#[derive(Clone, Copy, PartialEq)]
enum HostResource {
    Search,
    Autocomplete,
}

impl HostResource {
    fn url(self, state: &AppState) -> &str {
        match self {
            HostResource::Search => &state.config.nuget.search_service,
            HostResource::Autocomplete => &state.config.nuget.autocomplete,
        }
    }

    fn id_of(self, entry: &serde_json::Value) -> Option<&str> {
        match self {
            HostResource::Search => entry["id"].as_str(),
            HostResource::Autocomplete => entry.as_str(),
        }
    }

    /// The entry NORA shows for its own package, from its search entry.
    fn own_entry(self, search_entry: serde_json::Value) -> serde_json::Value {
        match self {
            HostResource::Search => search_entry,
            HostResource::Autocomplete => search_entry["id"].clone(),
        }
    }
}

/// What a merged search read of the search host.
enum HostRead {
    /// The host's entries NORA shows, in the host's order from its first, as NORA shows them;
    /// `total` is the host's part of `totalHits`; `envelope` is the host's result object.
    Entries {
        shown: Vec<serde_json::Value>,
        total: u64,
        envelope: serde_json::Value,
    },
    /// A host result that is not the search JSON, passed on as it is.
    Verbatim(String),
    /// The page lies deeper than NORA reads the host for: it cannot be told which entries are
    /// on it, and a short or empty page would read as the end of the results.
    TooDeep,
}

impl HostRead {
    fn nothing() -> Self {
        HostRead::Entries {
            shown: Vec::new(),
            total: 0,
            envelope: serde_json::json!({ "totalHits": 0, "data": [] }),
        }
    }
}

/// Reads the search host's result from its first entry, as many entries as it takes to have
/// `need` that NORA shows, and the whole result when it is small (see
/// [`SEARCH_HOST_READ_WHOLE`]). An entry of the host whose id is NORA's own — hosted, or in an
/// internal namespace — is never shown as the host has it: one NORA already shows among its own
/// (`own`) is dropped, another is replaced by NORA's entry of it, or dropped when NORA holds
/// none. A dropped entry takes no place: the page is cut from what NORA shows, so no page is
/// empty or short before the end. A request after the first asks for twice what was read
/// before it at least, so a run of dropped entries is read past; a page that
/// [`SEARCH_HOST_READS_MAX`] requests do not reach is [`HostRead::TooDeep`]. The first
/// request's failure is the search's; a later one fails the search too, since the page cannot
/// be told without it.
async fn read_search_host(
    state: &AppState,
    resource: HostResource,
    hosted: &std::collections::HashMap<String, Vec<String>>,
    own: &[serde_json::Value],
    qs: &str,
    need: usize,
    shown: SearchFilter<'_>,
) -> Result<HostRead, ProxyError> {
    let packages = state.repo_index.get("nuget", &state.storage).await;
    let engine = &state.curation().curation_engine;
    let base_url = nora_base_url(state);
    let upstream = rewrite_host(state);
    let mut seen: std::collections::HashSet<String> = own
        .iter()
        .filter_map(|entry| resource.id_of(entry).map(str::to_lowercase))
        .collect();
    let mut kept: Vec<serde_json::Value> = Vec::new();
    let mut envelope: Option<serde_json::Value> = None;
    let (mut read, mut host_total, mut whole) = (0usize, 0usize, false);

    for round in 0..SEARCH_HOST_READS_MAX {
        let take = if round == 0 {
            need
        } else if host_total <= SEARCH_HOST_READ_WHOLE {
            host_total - read
        } else {
            need.saturating_sub(kept.len()).max(read)
        }
        .clamp(1, SEARCH_HOST_TAKE_MAX);
        let url = format!("{}?{}", resource.url(state), with_page(qs, read, take));
        let text = match proxy_fetch_text(
            &state.http_client,
            &url,
            Duration::from_secs(SEARCH_TIMEOUT_SECS),
            None, // search and autocomplete endpoints are public
            None,
            &state.circuit_breaker,
            // Its own breaker: the search host is not the package source, and its failures
            // must not stop restore (nor the reverse).
            BreakerScope::upstream(RegistryType::Nuget, resource.url(state)),
        )
        .await
        {
            Ok(text) => rewrite_registration_urls(&text, &upstream, &base_url),
            // Past the first page, a failed read (any 4xx included, which proxy_fetch_text gives
            // as NotFound) leaves the rest of the result unread: the host is unavailable, not
            // at its end, which `totalHits` or a short page tells.
            Err(ProxyError::NotFound) if round > 0 => return Err(ProxyError::Upstream(503)),
            Err(e) => return Err(e),
        };
        let parsed = serde_json::from_str::<serde_json::Value>(&text).ok();
        let Some((mut result, entries)) = parsed.and_then(|mut result| {
            let entries = result
                .get_mut("data")
                .and_then(|data| data.as_array_mut())
                .map(std::mem::take)?;
            Some((result, entries))
        }) else {
            if round == 0 {
                return Ok(HostRead::Verbatim(text));
            }
            return Err(ProxyError::Upstream(502));
        };
        if round == 0 {
            let total = result["totalHits"].as_u64().unwrap_or(0);
            host_total = usize::try_from(total).unwrap_or(usize::MAX);
        }
        let got = entries.len();
        for entry in entries {
            let Some(id) = resource.id_of(&entry).map(str::to_lowercase) else {
                kept.push(entry);
                continue;
            };
            if !seen.insert(id.clone()) {
                // NORA's own, shown among NORA's, or the host's twice.
                continue;
            }
            let nora_own = hosted.contains_key(&id)
                || reserved_id(state, &id)
                || crate::curation::is_internal_namespace(
                    engine,
                    crate::curation::RegistryType::Nuget,
                    &id,
                );
            if !nora_own {
                kept.push(entry);
            } else if let Some(pkg) = packages.iter().find(|pkg| pkg.name.to_lowercase() == id) {
                if let Some(held) = local_search_entry(state, hosted, &base_url, pkg, shown).await {
                    kept.push(resource.own_entry(held));
                }
            }
        }
        read += got;
        if envelope.is_none() {
            result["data"] = serde_json::Value::Array(Vec::new());
            envelope = Some(result);
        }
        if got == 0 || read >= host_total {
            whole = true;
            break;
        }
        if kept.len() >= need && host_total > SEARCH_HOST_READ_WHOLE {
            break;
        }
    }
    if !whole && kept.len() < need {
        return Ok(HostRead::TooDeep);
    }
    let total = if whole && host_total <= SEARCH_HOST_READ_WHOLE {
        kept.len() as u64
    } else {
        u64::try_from(host_total).unwrap_or(u64::MAX)
    };
    Ok(HostRead::Entries {
        shown: kept,
        total,
        envelope: envelope.unwrap_or_else(|| serde_json::json!({})),
    })
}

/// The query string `qs` with `skip` and `take` set to these.
fn with_page(qs: &str, skip: usize, take: usize) -> String {
    let mut pairs: Vec<String> = qs
        .split('&')
        .filter(|pair| {
            let key = pair.split_once('=').map_or(*pair, |(key, _)| key);
            !pair.is_empty()
                && !key.eq_ignore_ascii_case("skip")
                && !key.eq_ignore_ascii_case("take")
        })
        .map(str::to_string)
        .collect();
    pairs.push(format!("skip={skip}"));
    pairs.push(format!("take={take}"));
    pairs.join("&")
}

/// One page of a merged search: NORA's own packages of the page (`own`, from [`own_matches`])
/// first, then the host's entries NORA shows (from [`read_search_host`]) of the window of
/// [`PageWindow`]. The page holds `take` entries at most; `totalHits` is NORA's own plus the
/// host's part, the same on every page. A host result that is not the search JSON is passed on
/// as it is; a page NORA could not read the host for is `None`.
fn merge_search_page(
    own: &[serde_json::Value],
    host: HostRead,
    window: PageWindow,
) -> Option<Vec<u8>> {
    let (shown, total, mut result) = match host {
        HostRead::TooDeep => return None,
        HostRead::Verbatim(text) => return Some(text.into_bytes()),
        HostRead::Entries {
            shown,
            total,
            envelope,
        } => (shown, total, envelope),
    };
    let mut page: Vec<serde_json::Value> = own
        .iter()
        .skip(window.own_from)
        .take(window.own_take)
        .cloned()
        .collect();
    page.extend(
        shown
            .into_iter()
            .skip(window.upstream_skip)
            .take(window.upstream_room),
    );
    result["totalHits"] = (window.own_total as u64).saturating_add(total).into();
    result["data"] = page.into();
    Some(serde_json::to_vec(&result).unwrap_or_else(|_| br#"{"totalHits":0,"data":[]}"#.to_vec()))
}

/// A merged search page NORA could not read the search host for ([`HostRead::TooDeep`]).
fn page_too_deep() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "nuget: this page lies deeper than NORA reads the search host for",
    )
        .into_response()
}

/// Build local search results from the in-memory repo index.
///
/// When `prerelease` is false, versions containing a hyphen (SemVer pre-release)
/// are excluded. When `sem_ver_level` is not `"2.0.0"`, SemVer 2.0 versions
/// (dot-separated pre-release or build metadata) are hidden.
/// Packages with zero remaining versions are omitted entirely.
async fn local_search_results(
    state: &AppState,
    query: &str,
    skip: usize,
    take: usize,
    prerelease: bool,
    sem_ver_level: Option<&str>,
) -> Option<Vec<u8>> {
    let packages = state.repo_index.get("nuget", &state.storage).await;
    let hosted = state.repo_index.nuget_hosted(&state.storage).await?;
    let base_url = nora_base_url(state);

    let query_lower = local_query(query).to_lowercase();
    let filtered: Vec<&crate::repo_index::RepoInfo> = packages
        .iter()
        .filter(|pkg| query_lower.is_empty() || pkg.name.to_lowercase().contains(&query_lower))
        .collect();

    let mut data = Vec::new();
    for pkg in &filtered {
        let shown = SearchFilter {
            prerelease,
            sem_ver_level,
        };
        if let Some(entry) = local_search_entry(state, &hosted, &base_url, pkg, shown).await {
            data.push(entry);
        }
    }

    let total_hits = data.len();
    let page: Vec<serde_json::Value> = data.into_iter().skip(skip).take(take).collect();

    let result = serde_json::json!({
        "totalHits": total_hits,
        "data": page,
    });
    Some(serde_json::to_vec(&result).unwrap_or_else(|_| br#"{"totalHits":0,"data":[]}"#.to_vec()))
}

/// Build local autocomplete results from the in-memory repo index.
/// Returns package name strings (not full search objects) per NuGet autocomplete spec.
///
/// When `prerelease` is false, packages that have only pre-release versions are omitted.
/// When `sem_ver_level` is not `"2.0.0"`, packages with only SemVer 2.0 versions are hidden.
/// Whether a version is listed for the autocomplete filters: pre-releases only when asked for,
/// SemVer 2.0 versions only when `semVerLevel=2.0.0` is asked for.
fn autocomplete_version_visible(
    version: &str,
    prerelease: bool,
    sem_ver_level: Option<&str>,
) -> bool {
    (prerelease || !version.contains('-'))
        && (sem_ver_level == Some("2.0.0") || !is_semver2_version(version))
}

/// Local answer to the autocomplete versions form (`?id=`): the versions of `id` the filters
/// allow, in index order. Shape per the NuGet Autocomplete resource: a root object with `data`
/// only, no `totalHits`.
async fn local_autocomplete_versions(
    state: &AppState,
    id: &str,
    prerelease: bool,
    sem_ver_level: Option<&str>,
) -> Option<Vec<u8>> {
    // An imported package's versions are its records: without them the id cannot be told apart
    // from an upstream's (None, a 503), as the other local answers.
    let hosted = state.repo_index.nuget_hosted(&state.storage).await?;
    Some(autocomplete_versions_answer(
        get_cached_versions(&state.storage, &hosted, id).await,
        prerelease,
        sem_ver_level,
    ))
}

/// The versions-form answer for `versions`, filtered as the autocomplete query asks.
fn autocomplete_versions_answer(
    versions: Vec<String>,
    prerelease: bool,
    sem_ver_level: Option<&str>,
) -> Vec<u8> {
    let data: Vec<String> = versions
        .into_iter()
        .filter(|v| autocomplete_version_visible(v, prerelease, sem_ver_level))
        .collect();
    serde_json::to_vec(&serde_json::json!({ "data": data }))
        .unwrap_or_else(|_| br#"{"data":[]}"#.to_vec())
}

async fn local_autocomplete_results(
    state: &AppState,
    query: &str,
    id: Option<&str>,
    skip: usize,
    take: usize,
    prerelease: bool,
    sem_ver_level: Option<&str>,
) -> Option<Vec<u8>> {
    if let Some(id) = id {
        return local_autocomplete_versions(state, id, prerelease, sem_ver_level).await;
    }
    let packages = state.repo_index.get("nuget", &state.storage).await;
    let hosted = state.repo_index.nuget_hosted(&state.storage).await?;

    let query_lower = local_query(query).to_lowercase();
    let mut matched: Vec<&str> = Vec::new();
    for pkg in packages.iter() {
        if !query_lower.is_empty() && !pkg.name.to_lowercase().contains(&query_lower) {
            continue;
        }
        let versions = get_cached_versions(&state.storage, &hosted, &pkg.name).await;
        // Apply prerelease filter
        let versions: Vec<&String> = if prerelease {
            versions.iter().collect()
        } else {
            versions.iter().filter(|v| !v.contains('-')).collect()
        };
        // Apply SemVer 2.0 filter
        let versions: Vec<&&String> = if sem_ver_level == Some("2.0.0") {
            versions.iter().collect()
        } else {
            versions.iter().filter(|v| !is_semver2_version(v)).collect()
        };
        if versions.is_empty() {
            continue;
        }
        matched.push(pkg.name.as_str());
    }

    let total_hits = matched.len();
    let names: Vec<&str> = matched.into_iter().skip(skip).take(take).collect();

    let result = serde_json::json!({
        "totalHits": total_hits,
        "data": names,
    });
    Some(serde_json::to_vec(&result).unwrap_or_else(|_| br#"{"totalHits":0,"data":[]}"#.to_vec()))
}

/// Generate NuGet v3 service index from scratch, advertising only resources
/// that NORA actually implements. This is the fail-closed approach: clients
/// only see resources with real handlers behind them. (#404)
///
/// `base_url` is the full NORA base URL including scheme (e.g. `https://artifact.company.local`).
/// The service index NORA serves. With `push` on (#1210) it names the publish resource as well;
/// with push off it is the document NORA served before push existed.
fn generate_service_index(base_url: &str, push: bool) -> String {
    let nora_nuget = format!("{}/nuget", base_url.trim_end_matches('/'));

    let mut resources = vec![
        serde_json::json!({
            "@id": format!("{}/v3/flatcontainer/", nora_nuget),
            "@type": "PackageBaseAddress/3.0.0",
            "comment": "Base URL of NuGet package storage"
        }),
        serde_json::json!({
            "@id": format!("{}/v3/registration/", nora_nuget),
            "@type": "RegistrationsBaseUrl/3.6.0",
            "comment": "Base URL of NuGet package registration info"
        }),
    ];
    // A client looks a service up by a versioned `@type` (NuGet.Client `ServiceTypes.cs`:
    // search by `/3.0.0-beta`, `/3.4.0` or `/Versioned`), so search and autocomplete are listed
    // under the bare name and the versions nuget.org lists them under, all on the same endpoint
    // (#1215). Not `/3.5.0`: it promises the packageType filter, which the local search lacks.
    for (service, path, comment) in [
        ("SearchQueryService", "query", "NuGet search endpoint"),
        (
            "SearchAutocompleteService",
            "autocomplete",
            "NuGet autocomplete endpoint",
        ),
    ] {
        for version in ["", "/3.0.0-beta", "/3.0.0-rc"] {
            resources.push(serde_json::json!({
                "@id": format!("{nora_nuget}/v3/{path}"),
                "@type": format!("{service}{version}"),
                "comment": comment,
            }));
        }
    }
    if push {
        resources.push(serde_json::json!({
            "@id": format!("{nora_nuget}{PUSH_PATH}"),
            "@type": "PackagePublish/2.0.0",
            "comment": "dotnet nuget push of a hosted package",
        }));
    }
    let index = serde_json::json!({ "version": "3.0.0", "resources": resources });

    serde_json::to_string_pretty(&index).expect("static JSON serialization cannot fail")
}

/// Catch-all handler for unhandled NuGet v3 resource paths.
/// Returns 404 with diagnostic logging so operators can see which resources
/// clients are requesting that NORA doesn't implement yet. (#404)
/// Catch-all under `/v3/`. Registration leaves (`registration/{id}/{version}.json`) come here:
/// a `{version}.json` segment cannot be a route of its own beside `index.json` and `page/…`.
async fn nuget_catchall(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(path): Path<String>,
) -> Response {
    if let Some((id, file)) = path
        .strip_prefix("registration/")
        .and_then(|rest| rest.split_once('/'))
    {
        if let Some(version) = file.strip_suffix(".json") {
            return registration_leaf(&state, &headers, id, version).await;
        }
    }
    tracing::debug!(path = %path, "NuGet: unhandled resource requested");
    StatusCode::NOT_FOUND.into_response()
}

/// `GET /v3/registration/{id}/{version}.json` — the registration leaf of one version: the
/// `@id` a search result gives for it. Shape per the NuGet registration resource (RegistrationLeaf):
/// `@id`, `listed`, `packageContent`, `registration`; `catalogEntry` is an optional URL we have no
/// catalog document for, so it is left out. A version NORA has is answered from its own index;
/// one it does not have is asked of the upstream, as the registration index is.
async fn registration_leaf(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    id: &str,
    version: &str,
) -> Response {
    let id_lower = id.to_lowercase();
    if !is_valid_package_id(&id_lower) || !is_valid_version(version) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Nuget,
        &id_lower,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            headers,
            crate::curation::RegistryType::Nuget,
            &id_lower,
            crate::curation::RequestVersion::Unspecified,
            None,
        ) {
            return response;
        }
    }

    let base_url = nora_base_url(state);
    let nuget = format!("{}/nuget/v3", base_url.trim_end_matches('/'));
    let leaf_for = |listed: bool| {
        serde_json::json!({
            "@id": format!("{nuget}/registration/{id_lower}/{version}.json"),
            "listed": listed,
            "packageContent": format!("{nuget}/flatcontainer/{id_lower}/{version}/{id_lower}.{version}.nupkg"),
            "registration": format!("{nuget}/registration/{id_lower}/index.json"),
        })
    };

    // A hosted package is its own: only its listed versions have a leaf, and no upstream is asked.
    // Records that cannot be listed decide nothing: 503, and the upstream is not asked (it may name
    // another package under this id), as the registration index does.
    let Some(hosted) = hosted_versions(state, &id_lower).await else {
        return crate::registry::storage_unavailable("nuget", &hosted_prefix(&id_lower));
    };
    if hosted.hosted() {
        return if hosted.listed().iter().any(|v| v == version) {
            with_json(serde_json::to_vec(&leaf_for(true)).unwrap_or_default())
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }

    // The version's own listing, as the registration NORA stored gives it — served without the
    // upstream, internal package or not. The flatcontainer index names the version but not whether
    // it is listed, so it decides nothing here.
    match stored_listing(state, &id_lower, version).await {
        Ok(Some(listed)) => {
            return with_json(serde_json::to_vec(&leaf_for(listed)).unwrap_or_default());
        }
        Ok(None) => {}
        // A stored registration that cannot be read decides nothing, and neither does the
        // upstream in its place: it may list the version otherwise.
        Err(UnreadableDocument(key)) => {
            return crate::registry::storage_unavailable("nuget", &key);
        }
    }

    // Not stored: asked of the upstream, as the registration index is — never for an
    // internal-namespace package.
    let Some(upstream) = upstream_url(state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if internal {
        return StatusCode::NOT_FOUND.into_response();
    }
    let url = format!(
        "{}/v3/registration5-gz-semver2/{}/{}.json",
        upstream.trim_end_matches('/'),
        id_lower,
        version
    );
    // The configured credential goes with it, as the registration index and pages send theirs.
    match proxy_fetch_text(
        &state.http_client,
        &url,
        Duration::from_secs(SEARCH_TIMEOUT_SECS),
        expose_opt(&state.config.nuget.proxy_auth).map(UpstreamAuth::Basic),
        None,
        &state.circuit_breaker,
        RegistryType::Nuget,
    )
    .await
    {
        Ok(text) => {
            let rewritten = rewrite_registration_urls(&text, &rewrite_host(state), &base_url);
            with_json(rewritten.into_bytes())
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Where a stored registration document (the index, or a page) gives version `version`'s leaf.
enum StoredLeaf {
    /// Inline in the document, with its `listed` flag.
    Inline(bool),
    /// On the page the index names for the version's bounds.
    OnPage { lower: String, upper: String },
    /// Not in the document.
    Absent,
}

/// The `listed` flag of `version` when the document holds its leaf inline. `catalogEntry.listed`
/// absent means listed (NuGet's registration resource).
fn inline_listing(doc: &[u8], version: &str) -> Option<bool> {
    let json = serde_json::from_slice::<serde_json::Value>(doc).ok()?;
    let items = json.get("items")?.as_array()?;
    let find = |leaves: &[serde_json::Value]| {
        leaves.iter().find_map(|item| {
            let entry = item.get("catalogEntry")?;
            let listed_version = entry.get("version")?.as_str()?;
            let same = nuget_version_order(listed_version, version).map_or_else(
                || listed_version.eq_ignore_ascii_case(version),
                |o| o.is_eq(),
            );
            same.then(|| {
                entry
                    .get("listed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true)
            })
        })
    };
    if items.iter().any(|item| item.get("catalogEntry").is_some()) {
        return find(items);
    }
    items
        .iter()
        .find_map(|page| find(page.get("items")?.as_array()?))
}

fn stored_leaf(doc: &[u8], version: &str) -> StoredLeaf {
    if let Some(listed) = inline_listing(doc, version) {
        return StoredLeaf::Inline(listed);
    }
    match registered(doc, version) {
        Registered::OnPage { lower, upper } => StoredLeaf::OnPage { lower, upper },
        _ => StoredLeaf::Absent,
    }
}

/// A stored document that exists but cannot be read, by its storage key.
struct UnreadableDocument(String);

/// The `listed` flag the registration NORA stored gives `version`: the index's leaf, or the leaf
/// on the page the index names for it. `Ok(None)` when nothing stored says it (no document, or
/// none naming the version); an error when a stored document cannot be read.
async fn stored_listing(
    state: &AppState,
    id_lower: &str,
    version: &str,
) -> Result<Option<bool>, UnreadableDocument> {
    let read = |key: String| async move {
        match state.storage.get(&key).await {
            Ok(doc) => Ok(Some(doc)),
            Err(crate::storage::StorageError::NotFound) => Ok(None),
            Err(_) => Err(UnreadableDocument(key)),
        }
    };
    let index_key = format!("nuget/registration/{id_lower}/index.json");
    let Some(doc) = read(index_key).await? else {
        return Ok(None);
    };
    Ok(match stored_leaf(&doc, version) {
        StoredLeaf::Inline(listed) => Some(listed),
        StoredLeaf::OnPage { lower, upper } => {
            let page_key = format!("nuget/registration/{id_lower}/page/{lower}/{upper}.json");
            match read(page_key).await? {
                Some(page) => match stored_leaf(&page, version) {
                    StoredLeaf::Inline(listed) => Some(listed),
                    _ => None,
                },
                None => None,
            }
        }
        StoredLeaf::Absent => None,
    })
}

/// Rewrite upstream registration URLs in NuGet registration index/page responses: registration5-*
/// and v3-flatcontainer URLs point through NORA, catalog0 `@id`s are left as they are. The rewrite
/// is [`nora_registry::upstream_rewrite::rewrite_registration_urls`], the one the fuzz target
/// drives; this name is where the server calls it.
fn rewrite_registration_urls(json_text: &str, upstream_url: &str, base_url: &str) -> String {
    nora_registry::upstream_rewrite::rewrite_registration_urls(json_text, upstream_url, base_url)
}

/// The bytes a client gets for the file `filename` of a version stored under its digest: its .nupkg
/// at `key` read whole and checked to hash to `sha256`, the digest its record names, or the .nuspec
/// read from that checked package. A copy that does not hash to it sends nothing (500), and a store
/// that cannot be read is unavailable (#1210).
async fn recorded_bytes(
    state: &AppState,
    key: &str,
    sha256: &str,
    filename: &str,
) -> Result<axum::body::Bytes, Response> {
    let stored = match state.storage.get(key).await {
        Ok(stored) => stored,
        // The version is recorded and its package is gone: not found, as before, and not asked of
        // an upstream.
        Err(crate::storage::StorageError::NotFound) => {
            tracing::error!(key = %key, "nuget: a recorded hosted package is missing from the store");
            return Err(StatusCode::NOT_FOUND.into_response());
        }
        Err(e) => return Err(crate::registry::local_copy_unreadable("nuget", key, &e)),
    };
    if hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&stored)) != sha256 {
        tracing::error!(key = %key, "nuget: a hosted package does not hash to the digest its record names; not served");
        return Err(crate::registry::local_copy_unreadable(
            "nuget",
            key,
            &crate::storage::StorageError::IntegrityViolation,
        ));
    }
    if !ends_with_ci(filename, ".nuspec") {
        return Ok(stored);
    }
    root_nuspec(std::io::Cursor::new(stored.as_ref()))
        .map(axum::body::Bytes::from)
        .map_err(|e| {
            tracing::error!(key = %key, error = %e, "nuget: the .nuspec of a hosted package cannot be read");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
}

// ── Hosted packages ─────────────────────────────────────────────────────
//
// NORA takes no push, but `nora import` brings packages in from the operator's own registry. An
// imported version is stored under its package's own prefix: the .nupkg under a key named by its
// SHA-256, `nuget/hosted/<id>/<version>/<sha256>/<id>.<version>.nupkg`, and one record,
// `nuget/hosted/<id>/<version>/version.json`, that names the digest. The record is created only
// where none is (`commit_imported_package`): the first writer of a version decides its bytes for
// good. Before it stores anything of a package the import writes the marker
// `nuget/hosted/<id>/imported`. A package with the marker or a record is NORA's own: its version
// list and registration are built from the records, a version without one is not served, and no
// upstream is asked for the id. Versions imported by earlier releases keep their records —
// `<version>/record.json` beside the files, or `<version>.json` with the files under the
// flat-container keys — and are served from there.

/// The flat-container key of the .nupkg of `id` at `version`, as a client asks for it: the id and
/// the normalized version, both in lowercase. `None` when either is not NuGet's. `nora import`
/// stores a package under this key (contract `import-key-format-equals-handler-key-format`).
pub(crate) fn package_key(id: &str, version: &str) -> Option<String> {
    let id = id.to_lowercase();
    let version = crate::curation::nuget_version_key(version)?;
    (is_valid_package_id(&id) && is_valid_version(&version))
        .then(|| format!("{}{version}/{id}.{version}.nupkg", hosted_prefix(&id)))
}

/// The id and version (lowercase, normalized) a [`package_key`] names.
fn package_key_parts(key: &str) -> Option<(&str, &str)> {
    let (id, rest) = key.strip_prefix("nuget/hosted/")?.split_once('/')?;
    let (version, file) = rest.split_once('/')?;
    (file == format!("{id}.{version}.nupkg")).then_some((id, version))
}

/// The record of a version stored under its digest: the one file whose creation makes the version
/// NORA's, and which names the bytes it is (#1210). Neither `<version>.json` nor `record.json`, so
/// a NORA of 1.4.12 or older does not take it for a version: after a rollback the version is not
/// served, rather than served from keys that release reads.
fn hosted_version_key(id_lower: &str, version: &str) -> String {
    format!("{}{version}/version.json", hosted_prefix(id_lower))
}

/// The key of the .nupkg of a version whose bytes hash to `sha256`.
fn hosted_digest_key(id_lower: &str, version: &str, sha256: &str) -> String {
    format!(
        "{}{version}/{sha256}/{id_lower}.{version}.nupkg",
        hosted_prefix(id_lower)
    )
}

fn hosted_prefix(id_lower: &str) -> String {
    format!("nuget/hosted/{id_lower}/")
}

/// The record of a version stored under the package's own prefix: beside its files, where an
/// older NORA, which reads `<version>.json` records only, does not see it (after a rollback the
/// version is not served rather than served from the flat-container keys).
fn hosted_record_key(id_lower: &str, version: &str) -> String {
    format!("{}{version}/record.json", hosted_prefix(id_lower))
}

/// Where the record of hosted version `version` is: beside its files, or, imported before,
/// `<version>.json`.
fn record_key_of(versions: &hosted::Versions, id_lower: &str, version: &str) -> String {
    if versions.in_digest_keys(version) {
        hosted_version_key(id_lower, version)
    } else if versions.in_own_keys(version) {
        hosted_record_key(id_lower, version)
    } else {
        format!("{}{version}.json", hosted_prefix(id_lower))
    }
}

/// The key a file of hosted version `version` is stored under: its own two files only — the
/// .nupkg and the .nuspec — under the package's prefix, or, imported before, under the
/// flat-container keys. `None` for any other file: it is no file of the version.
fn hosted_file_key(
    versions: &hosted::Versions,
    id_lower: &str,
    version: &str,
    filename: &str,
) -> Option<String> {
    let filename = filename.to_lowercase();
    if versions.in_digest_keys(version)
        || filename != format!("{id_lower}.{version}.nupkg")
            && filename != format!("{id_lower}.nuspec")
    {
        return None;
    }
    Some(if versions.in_own_keys(version) {
        format!("{}{version}/{filename}", hosted_prefix(id_lower))
    } else {
        format!("nuget/flatcontainer/{id_lower}/{version}/{filename}")
    })
}

/// The marker that makes package `id_lower` hosted: `nora import` writes it before it stores
/// anything of the package, so an import that stops after it leaves the package hosted and
/// empty, and its id is not asked of an upstream.
fn hosted_marker_key(id_lower: &str) -> String {
    format!("{}imported", hosted_prefix(id_lower))
}

/// What a package's records say of it and of each of its versions, read from one listing of
/// them. What a version is, is asked of [`hosted::Versions::version`] alone, and the list a
/// hosted package serves of [`hosted::Versions::listed`]: the records are private to the module,
/// so no handler decides by them otherwise.
mod hosted {
    /// What one version of a package is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Version {
        /// The package is not hosted: the version is what storage and the upstream hold.
        Proxied,
        /// The package is hosted and has a record of the version: it is served, and never asked
        /// of an upstream.
        Own,
        /// The package is hosted and has no record of the version: whatever an upstream served
        /// under the id before it was imported, it is no version of the package.
        Foreign,
    }

    /// Whether a package is hosted, and the versions it has records of (lowercase, normalized),
    /// in NuGet's order.
    pub(super) struct Versions {
        marker: bool,
        reserved: bool,
        listed: Vec<String>,
        /// The versions whose record is `<version>/record.json`: their files are under the
        /// package's own prefix, where the proxy never writes (#1210). The others were imported
        /// before, under the flat-container keys, with a `<version>.json` record.
        own_keys: Vec<String>,
        /// The versions whose record is `<version>/version.json`: their .nupkg is under a key
        /// named by the digest the record holds (#1210).
        digest_keys: Vec<String>,
    }

    impl Versions {
        /// A package nothing is recorded of.
        pub(super) fn none() -> Self {
            Self {
                marker: false,
                reserved: false,
                listed: Vec::new(),
                own_keys: Vec::new(),
                digest_keys: Vec::new(),
            }
        }
        /// The package as `nuget.hosted_ids` has it: a reserved id is hosted before anything of
        /// it is stored.
        pub(super) fn reserved(mut self, reserved: bool) -> Self {
            self.reserved = reserved;
            self
        }

        /// The records `names` name: the keys under the package's prefix, without it. The marker
        /// `imported` makes the package hosted, and so does a record of a version,
        /// `<version>.json`.
        pub(super) fn from_listing<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
            let names: Vec<&str> = names.into_iter().collect();
            let marker = names.contains(&"imported");
            let version = |v: &str| !v.is_empty() && !v.contains('/');
            let own_keys: Vec<String> = names
                .iter()
                .filter_map(|name| name.strip_suffix("/record.json"))
                .filter(|v| version(v))
                .map(str::to_string)
                .collect();
            let digest_keys: Vec<String> = names
                .iter()
                .filter_map(|name| name.strip_suffix("/version.json"))
                .filter(|v| version(v))
                .map(str::to_string)
                .collect();
            let mut listed: Vec<String> = names
                .iter()
                .filter_map(|name| name.strip_suffix(".json"))
                .filter(|v| version(v))
                .map(str::to_string)
                .chain(own_keys.iter().cloned())
                .chain(digest_keys.iter().cloned())
                .collect();
            listed.sort_by(|a, b| super::nuget_version_order(a, b).unwrap_or_else(|| a.cmp(b)));
            listed.dedup();
            Self {
                marker,
                reserved: false,
                listed,
                own_keys,
                digest_keys,
            }
        }

        /// Whether the package is hosted: its versions and registration are built from its
        /// records, and its id is not asked of an upstream.
        pub(super) fn hosted(&self) -> bool {
            self.reserved || self.marker || !self.listed.is_empty()
        }
        /// Whether version `version` of the package is stored under the package's own prefix.
        pub(super) fn in_own_keys(&self, version: &str) -> bool {
            self.own_keys.iter().any(|v| v == version)
        }

        /// Whether version `version` of the package is stored under its digest, by a
        /// `version.json` record.
        pub(super) fn in_digest_keys(&self, version: &str) -> bool {
            self.digest_keys.iter().any(|v| v == version)
        }

        /// The versions a hosted package serves: those it has records of, and no other.
        pub(super) fn listed(&self) -> &[String] {
            &self.listed
        }

        /// What version `version` (lowercase, normalized) of the package is.
        pub(super) fn version(&self, version: &str) -> Version {
            match (self.hosted(), self.listed.iter().any(|v| v == version)) {
                (false, _) => Version::Proxied,
                (true, true) => Version::Own,
                (true, false) => Version::Foreign,
            }
        }
    }
}

/// The records of package `id_lower`, or `None` when the listing failed: nothing is decided on a
/// guess.
async fn hosted_versions(state: &AppState, id_lower: &str) -> Option<hosted::Versions> {
    let reserved = reserved_id(state, id_lower);
    let prefix = hosted_prefix(id_lower);
    if crate::validation::validate_storage_key(crate::validation::listing_key(&prefix)).is_err() {
        return Some(hosted::Versions::none().reserved(reserved));
    }
    match state.storage.list(&prefix).await {
        Ok(keys) => Some(
            hosted::Versions::from_listing(keys.iter().filter_map(|k| k.strip_prefix(&prefix)))
                .reserved(reserved),
        ),
        Err(e) => {
            tracing::warn!(registry = "nuget", package = %id_lower, error = %e.operator_detail(), "nuget: hosted records not listed");
            None
        }
    }
}

/// Every package NORA hosts, by lowercase id, with the versions its records list (as
/// [`hosted_versions`] gives them for one package), from one listing of all records; `None`
/// when the listing failed. What the repository index keeps for search.
pub(crate) async fn hosted_index(
    storage: &crate::storage::Storage,
) -> Option<std::collections::HashMap<String, Vec<String>>> {
    const ROOT: &str = "nuget/hosted/";
    crate::validation::validate_storage_key(crate::validation::listing_key(ROOT)).ok()?;
    let keys = match storage.list(ROOT).await {
        Ok(keys) => keys,
        Err(e) => {
            tracing::warn!(registry = "nuget", error = %e.operator_detail(), "nuget: hosted records not listed");
            return None;
        }
    };
    let mut names: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
    for (id, name) in keys
        .iter()
        .filter_map(|key| key.strip_prefix(ROOT)?.split_once('/'))
    {
        names.entry(id).or_default().push(name);
    }
    Some(
        names
            .into_iter()
            .map(|(id, names)| (id, hosted::Versions::from_listing(names)))
            .filter(|(_, versions)| versions.hosted())
            .map(|(id, versions)| (id.to_string(), versions.listed().to_vec()))
            .collect(),
    )
}

/// What NORA records of a hosted version: the .nuspec's id and version (normalized, in the case
/// the package gives it) and what a registration leaf shows of it.
#[derive(serde::Serialize, serde::Deserialize, Default, Debug, PartialEq, Clone)]
struct HostedRecord {
    id: String,
    version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    authors: String,
    #[serde(rename = "dependencyGroups", default)]
    dependency_groups: Vec<DependencyGroup>,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, PartialEq, Clone)]
struct DependencyGroup {
    #[serde(
        rename = "targetFramework",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    target_framework: String,
    #[serde(default)]
    dependencies: Vec<Dependency>,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, PartialEq, Clone)]
struct Dependency {
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    range: String,
}

/// The record of a version stored under its digest, `<version>/version.json`: the SHA-256 of the
/// version's .nupkg and what a registration leaf shows of it.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
struct VersionRecord {
    sha256: String,
    #[serde(flatten)]
    record: HostedRecord,
}

/// An imported .nupkg read before anything of it is stored: the id and version its .nuspec names,
/// as NuGet reads them, and the record a registration leaf is built from.
pub(crate) struct ImportedPackage {
    id_lower: String,
    version: String,
    record: HostedRecord,
}

/// Why a .nupkg is not imported.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ImportedPackageError {
    #[error("not a NuGet package key: {0}")]
    NotAPackageKey(String),
    #[error("not a zip archive: {0}")]
    NotAZip(&'static str),
    #[error("the package has no .nuspec at its root")]
    NoNuspec,
    #[error("the package has more than one .nuspec at its root")]
    SeveralNuspecs,
    #[error("the .nuspec cannot be read: {0}")]
    Nuspec(&'static str),
    #[error("the .nuspec is not well-formed XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("the .nuspec is not well-formed XML: {0}")]
    Encoding(#[from] quick_xml::encoding::EncodingError),
    #[error("the .nuspec is not well-formed XML: {0}")]
    Escape(#[from] quick_xml::escape::EscapeError),
    #[error("the package is {found}, its key names {expected}")]
    Mismatch { found: String, expected: String },
    #[error("reading the package: {0}")]
    Io(#[from] std::io::Error),
}

/// The .nuspec and the record of the .nupkg read from `nupkg`, to be stored under `package_key`.
/// The .nuspec must name the id and version the key does: a package of another id or version
/// is not imported under this one.
pub(crate) fn imported_package(
    package_key: &str,
    nupkg: impl std::io::Read + std::io::Seek,
) -> Result<ImportedPackage, ImportedPackageError> {
    let (id_lower, version) = package_key_parts(package_key)
        .ok_or_else(|| ImportedPackageError::NotAPackageKey(package_key.to_string()))?;
    let nuspec = root_nuspec(nupkg)?;
    let record = parse_nuspec(&nuspec)?;
    let found = format!(
        "{}@{}",
        record.id.to_lowercase(),
        crate::curation::nuget_version_key(&record.version).unwrap_or_default()
    );
    let expected = format!("{id_lower}@{version}");
    if found != expected {
        return Err(ImportedPackageError::Mismatch { found, expected });
    }
    Ok(ImportedPackage {
        id_lower: id_lower.to_string(),
        version: version.to_string(),
        record,
    })
}

/// A pushed .nupkg read before anything of it is stored: the id and version are its .nuspec's,
/// whatever the form or the URL calls it, as a package key names them (#1210).
pub(crate) fn pushed_package<R: std::io::Read + std::io::Seek>(
    mut nupkg: R,
) -> Result<ImportedPackage, ImportedPackageError> {
    let record = parse_nuspec(&root_nuspec(&mut nupkg)?)?;
    let key = package_key(&record.id, &record.version).ok_or_else(|| {
        ImportedPackageError::NotAPackageKey(format!("{} {}", record.id, record.version))
    })?;
    nupkg.seek(std::io::SeekFrom::Start(0))?;
    imported_package(&key, nupkg)
}

/// Why a push is refused before anything of it is stored.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PushRefused {
    /// The caller has no role that writes, or no role at all.
    NoWriteRole,
    /// NORA does not host the id: a push never makes an id hosted.
    NotHosted,
    /// The caller's namespace scope does not hold the id.
    OutOfScope,
}

/// A pushed package its caller may write: made only by [`authorize_push`].
pub(crate) struct AuthorizedPush {
    package: ImportedPackage,
}

/// Whether a caller of `role` and `authority` may push `package`, of an id that is `hosted`
/// already: a role that writes, an id NORA hosts before the push, and a namespace scope that
/// holds the lowercase id — enforced, even where the provider of the identity only audits its
/// scope, since a pushed version is never replaced.
pub(crate) fn authorize_push(
    role: Option<&crate::tokens::Role>,
    authority: &crate::auth::NamespaceAuthority,
    hosted: bool,
    package: ImportedPackage,
) -> Result<AuthorizedPush, PushRefused> {
    if !role.is_some_and(crate::tokens::Role::can_write) {
        return Err(PushRefused::NoWriteRole);
    }
    if !hosted {
        return Err(PushRefused::NotHosted);
    }
    if crate::auth::enforce_namespace_scope(&authority.enforced(), &package.id_lower).is_err() {
        return Err(PushRefused::OutOfScope);
    }
    Ok(AuthorizedPush { package })
}

/// Leave `nuget.push` on only over a store a pushed version can be committed into: one whose
/// conditional create is known to hold and passes the probe ([`hosted_writes`]). Otherwise push
/// is turned off and the reason logged; NORA serves as it does without push. The server and the
/// tests settle it the same way, before the routes are built.
pub(crate) async fn settle_push(
    config: &mut crate::config::Config,
    storage: &crate::storage::Storage,
) {
    if !config.nuget.push || !config.nuget.enabled {
        return;
    }
    match hosted_writes(storage).await {
        Ok(()) => tracing::info!(registry = "nuget", "nuget: push is on"),
        Err(why) => {
            tracing::error!(registry = "nuget", reason = %why, "nuget: push is off: the store cannot hold a pushed version");
            config.nuget.push = false;
        }
    }
}

/// Where a push is spooled before it is committed, under the storage path: on a local store the
/// commit is then a rename on one filesystem.
const PUSH_TEMP_SUBDIR: &str = "tmp/nuget-pushes";

/// Idle age after which a spooled push is an orphan, as for streamed raw uploads.
const PUSH_TEMP_MAX_AGE: Duration = Duration::from_secs(4 * 60 * 60);

/// Remove spooled pushes a crash or a lost commit left behind. Called at startup and with the
/// other temp files; a push in progress keeps writing its file, so it is never this old.
pub fn cleanup_push_temp_dir(data_dir: &str) {
    let dir = std::path::PathBuf::from(data_dir).join(PUSH_TEMP_SUBDIR);
    let removed = super::remove_stale_temp_files(&dir, PUSH_TEMP_MAX_AGE);
    if removed > 0 {
        tracing::info!(removed, dir = %dir.display(), "Cleaned up stale NuGet push temp files");
    }
}

/// A push received whole into a temp file: the file, its SHA-256 and its size.
struct Spooled {
    guard: super::TempFileGuard,
    path: std::path::PathBuf,
    sha256: String,
}

/// Why a push was not received whole.
#[derive(Debug, thiserror::Error)]
enum SpoolError {
    #[error("the package is larger than {0} bytes")]
    TooLarge(u64),
    #[error("the push sent nothing for {0} s, or did not end within its deadline")]
    Timeout(u64),
    #[error("{0}")]
    Malformed(String),
    #[error("the push cannot be spooled: {0}")]
    Io(#[from] std::io::Error),
}

/// The most of a push's form NORA takes in outside the package: the preamble and the headers of
/// the first part, up to the end of those headers, and what follows the package. The NuGet client
/// sends a few hundred bytes of it.
const PUSH_FORM_HEAD_MAX: u64 = 64 * 1024;

/// Why a push's form is refused before the parser is given more of it.
fn form_head_too_large() -> std::io::Error {
    std::io::Error::other(format!(
        "the form sends more than {PUSH_FORM_HEAD_MAX} bytes outside the package"
    ))
}

/// Where [`FirstHead`] is in the first bytes of a form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadStage {
    /// Looking for `--<boundary>` from this offset on.
    Boundary { from: usize },
    /// Past the boundary, skipping the spaces and tabs from this offset on to its line's end.
    Padding { at: usize },
    /// Looking for the blank line that ends the first part's headers, which start at `start`,
    /// from `from` on.
    Headers { start: usize, from: usize },
    /// The head of the form is within the bound, or is one the parser refuses by itself.
    Passed,
}

/// The head of a push's form — the preamble, the first boundary and the headers of the first
/// part — judged by the bytes of the body as they come, whatever chunks they come in, the way the
/// multipart parser reads it: the first `--<boundary>`, any spaces and tabs, a line break, and the
/// first blank line after it. The head must end within [`PUSH_FORM_HEAD_MAX`] bytes of the start
/// of the body; until it ends, at most that and one byte of the body are kept, and each byte is
/// looked at a bounded number of times.
#[derive(Debug)]
struct FirstHead {
    needle: Vec<u8>,
    seen: Vec<u8>,
    stage: HeadStage,
    /// Where the first part's data starts in the chunk last taken, once, when its headers end
    /// in that chunk.
    data: Option<usize>,
}

impl FirstHead {
    /// The head of a form whose boundary is `boundary`; with none, the parser refuses the form,
    /// and the head is not looked at.
    fn new(boundary: Option<&str>) -> Self {
        let (needle, stage) = match boundary {
            Some(b) => (
                format!("--{b}").into_bytes(),
                HeadStage::Boundary { from: 0 },
            ),
            None => (Vec::new(), HeadStage::Passed),
        };
        Self {
            needle,
            seen: Vec::new(),
            stage,
            data: None,
        }
    }

    /// Take the next chunk of the body: `false` once the head is not over within the bound.
    fn take(&mut self, chunk: &[u8]) -> bool {
        const MAX: usize = PUSH_FORM_HEAD_MAX as usize;
        if self.stage == HeadStage::Passed {
            return true;
        }
        let room = (MAX + 1).saturating_sub(self.seen.len());
        // Where the chunk starts in the body: all the body before it is in `seen`, or the head
        // was refused before it came.
        let chunk_at = self.seen.len();
        self.seen.extend_from_slice(&chunk[..chunk.len().min(room)]);
        let seen = &self.seen[..];
        loop {
            self.stage = match self.stage {
                HeadStage::Passed => break,
                HeadStage::Boundary { from } => {
                    match memchr::memmem::find(&seen[from..], &self.needle) {
                        Some(i) => HeadStage::Padding {
                            at: from + i + self.needle.len(),
                        },
                        None => {
                            let from = from.max((seen.len() + 1).saturating_sub(self.needle.len()));
                            self.stage = HeadStage::Boundary { from };
                            break;
                        }
                    }
                }
                HeadStage::Padding { at } => {
                    let Some(i) = seen[at..].iter().position(|b| *b != b' ' && *b != b'\t') else {
                        self.stage = HeadStage::Padding { at: seen.len() };
                        break;
                    };
                    let at = at + i;
                    match seen.get(at..at + 2) {
                        None => {
                            self.stage = HeadStage::Padding { at };
                            break;
                        }
                        Some(b"\r\n") => HeadStage::Headers {
                            start: at + 2,
                            from: at + 2,
                        },
                        // The closing boundary, or a boundary line the parser refuses.
                        Some(_) => HeadStage::Passed,
                    }
                }
                HeadStage::Headers { start, from } => {
                    match memchr::memmem::find(&seen[from..], b"\r\n\r\n") {
                        Some(i) if from + i + 4 <= MAX => {
                            self.data = Some(from + i + 4 - chunk_at);
                            HeadStage::Passed
                        }
                        Some(_) => return false,
                        None => {
                            let from = from.max(start).max(seen.len().saturating_sub(3));
                            self.stage = HeadStage::Headers { start, from };
                            break;
                        }
                    }
                }
            };
        }
        if self.stage == HeadStage::Passed {
            self.seen = Vec::new();
            return true;
        }
        self.seen.len() <= MAX
    }
}

/// Why a push's form is refused for what follows its closing boundary.
fn form_goes_on() -> std::io::Error {
    std::io::Error::other("the form sends more than line breaks after its closing boundary")
}

/// Where [`FormEnd`] is in the body after the headers of the first part.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EndStage {
    /// The headers of the first part have not ended.
    Waiting,
    /// In the package, looking for `\r\n--<boundary>`; `carry` is the end of what came before,
    /// too short to hold it.
    Package { carry: Vec<u8> },
    /// Past `\r\n--<boundary>`, with this many of the `--` that closes the form.
    Closing { dashes: u8 },
    /// Past the closing boundary, `taken` bytes after it; `cr` when the last was a carriage
    /// return.
    Epilogue { cr: bool, taken: u64 },
    /// Another part, or a boundary line the parser refuses: the parser judges the rest.
    Other,
    /// A byte after the closing boundary that is not part of a line break, a space or a tab,
    /// or more than [`PUSH_FORM_HEAD_MAX`] bytes after it.
    Refused(EndRefused),
}

/// Why what follows the closing boundary of a push's form is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndRefused {
    /// A byte that is not part of a line break, a space or a tab.
    GoesOn,
    /// More than [`PUSH_FORM_HEAD_MAX`] bytes.
    Over,
}

/// The end of a push's form, judged by the bytes of the body as they come, whatever chunks they
/// come in: the package ends where the parser ends it, at the first `\r\n--<boundary>` after the
/// headers of its part; when `--` follows, the form is closed, and only line breaks (`\r\n`),
/// spaces and tabs may come after it until the body ends, at most [`PUSH_FORM_HEAD_MAX`] bytes
/// of them. At most the length of the delimiter is kept, and each byte is looked at a bounded
/// number of times.
#[derive(Debug)]
struct FormEnd {
    delimiter: Vec<u8>,
    stage: EndStage,
}

impl FormEnd {
    /// The end of a form whose boundary is `boundary`.
    fn new(boundary: &str) -> Self {
        Self {
            delimiter: format!("\r\n--{boundary}").into_bytes(),
            stage: EndStage::Waiting,
        }
    }

    /// The headers of the first part are over: what comes next is its data.
    fn start(&mut self) {
        self.stage = EndStage::Package { carry: Vec::new() };
    }

    /// Whether the form was closed and only line breaks, spaces and tabs came after it.
    fn ended(&self) -> bool {
        matches!(self.stage, EndStage::Epilogue { cr: false, .. })
    }

    /// Take the next bytes of the body: refused once what follows the closing boundary is more
    /// than line breaks, spaces and tabs, or more than the bound.
    fn take(&mut self, bytes: &[u8]) -> Result<(), EndRefused> {
        let mut rest = bytes;
        loop {
            self.stage = match std::mem::replace(&mut self.stage, EndStage::Waiting) {
                stage @ (EndStage::Waiting | EndStage::Other) => {
                    self.stage = stage;
                    return Ok(());
                }
                EndStage::Refused(why) => {
                    self.stage = EndStage::Refused(why);
                    return Err(why);
                }
                EndStage::Package { mut carry } => {
                    let d = &self.delimiter;
                    // A delimiter that starts in what came before ends within its length of here.
                    let mut joined = carry.clone();
                    joined.extend_from_slice(&rest[..rest.len().min(d.len() - 1)]);
                    let past = match memchr::memmem::find(&joined, d) {
                        Some(i) => Some(i + d.len() - carry.len()),
                        None => memchr::memmem::find(rest, d).map(|i| i + d.len()),
                    };
                    match past {
                        Some(past) => {
                            rest = &rest[past..];
                            EndStage::Closing { dashes: 0 }
                        }
                        None => {
                            carry.extend_from_slice(rest);
                            let keep = carry.len().saturating_sub(d.len() - 1);
                            carry.drain(..keep);
                            self.stage = EndStage::Package { carry };
                            return Ok(());
                        }
                    }
                }
                EndStage::Closing { dashes } => match rest.split_first() {
                    None => {
                        self.stage = EndStage::Closing { dashes };
                        return Ok(());
                    }
                    Some((b'-', more)) => {
                        rest = more;
                        match dashes + 1 {
                            2 => EndStage::Epilogue {
                                cr: false,
                                taken: 0,
                            },
                            dashes => EndStage::Closing { dashes },
                        }
                    }
                    Some(_) => EndStage::Other,
                },
                EndStage::Epilogue { mut cr, taken } => {
                    let taken = taken.saturating_add(rest.len() as u64);
                    if taken > PUSH_FORM_HEAD_MAX {
                        EndStage::Refused(EndRefused::Over)
                    } else {
                        for b in rest {
                            cr = match (cr, b) {
                                (true, b'\n') => false,
                                (false, b'\r') => true,
                                (false, b' ' | b'\t') => false,
                                _ => {
                                    self.stage = EndStage::Refused(EndRefused::GoesOn);
                                    return Err(EndRefused::GoesOn);
                                }
                            };
                        }
                        self.stage = EndStage::Epilogue { cr, taken };
                        return Ok(());
                    }
                }
            };
        }
    }
}

/// What follows the package in a push's form, as the multipart parser takes it: counted from
/// [`Self::look`] on. The parser keeps all it is given until it finds the next part or the end
/// of the form, so it is given no more once [`PUSH_FORM_HEAD_MAX`] bytes are taken after the
/// package: it holds at most that and the one chunk it takes as it ends the package's part, not a
/// request body's limit. It is given one chunk at a time ([`push_form`]), so what follows the
/// package is counted, not taken in while the package is read. The head of the form before the package is [`FirstHead`]'s,
/// and what follows its closing boundary [`FormEnd`]'s.
#[derive(Default)]
struct FormHead {
    looking: std::sync::atomic::AtomicBool,
    taken: std::sync::atomic::AtomicU64,
    refused: std::sync::atomic::AtomicBool,
    /// A byte after the closing boundary was not part of a line break, a space or a tab.
    went_on: std::sync::atomic::AtomicBool,
    /// The form was closed, and only line breaks, spaces and tabs came after it so far.
    ended: std::sync::atomic::AtomicBool,
}

impl FormHead {
    /// Count the body from here on.
    fn look(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        self.taken.store(0, SeqCst);
        self.looking.store(true, SeqCst);
    }

    /// Whether the parser was given no more of the body for the form being over the bound.
    fn over(&self) -> bool {
        self.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the parser was given no more of the body for what came after the closing boundary.
    fn went_on(&self) -> bool {
        self.went_on.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the form was closed and only line breaks, spaces and tabs came after it.
    fn ended(&self) -> bool {
        self.ended.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `chunk`, unless it takes the head of the form or what follows the package over the bound,
    /// or sends more than line breaks, spaces and tabs after the closing boundary.
    fn pass(
        &self,
        first: &mut FirstHead,
        end: &mut FormEnd,
        chunk: axum::body::Bytes,
    ) -> std::io::Result<axum::body::Bytes> {
        use std::sync::atomic::Ordering::SeqCst;
        let len = chunk.len() as u64;
        let over = !first.take(&chunk)
            || (self.looking.load(SeqCst)
                && self.taken.fetch_add(len, SeqCst).saturating_add(len) > PUSH_FORM_HEAD_MAX);
        if over {
            self.refused.store(true, SeqCst);
            return Err(form_head_too_large());
        }
        let data = first.data.take();
        if data.is_some() {
            end.start();
        }
        match end.take(&chunk[data.unwrap_or(0)..]) {
            Ok(()) => {}
            Err(EndRefused::Over) => {
                self.refused.store(true, SeqCst);
                return Err(form_head_too_large());
            }
            Err(EndRefused::GoesOn) => {
                self.went_on.store(true, SeqCst);
                return Err(form_goes_on());
            }
        }
        self.ended.store(end.ended(), SeqCst);
        Ok(chunk)
    }
}

/// Why a push's request is not a multipart form at all.
const NO_FORM_BOUNDARY: &str = "Invalid `boundary` for `multipart/form-data` request";

/// The body of a push's form and its boundary: the request body, within the server's body
/// limit, passed through `head` one chunk at a time. `None` when the request names no boundary.
fn push_form(
    request: axum::extract::Request,
    head: &Arc<FormHead>,
) -> Option<(
    impl futures::Stream<Item = std::io::Result<axum::body::Bytes>> + Send + Unpin,
    String,
)> {
    use axum::RequestExt;
    use futures::StreamExt;
    // The boundary as the parser takes it; with none, there is no form to parse.
    let boundary = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| multer::parse_boundary(v).ok())?;
    let mut first = FirstHead::new(Some(&boundary));
    let mut end = FormEnd::new(&boundary);
    let watch = Arc::clone(head);
    // The limit the multipart extractor puts on a body: the server's, unless a route lifts it.
    let body = request
        .with_limited_body()
        .into_body()
        .into_data_stream()
        .map(move |chunk| watch.pass(&mut first, &mut end, chunk.map_err(std::io::Error::other)?));
    let body = OneChunkPerPoll {
        inner: body,
        gave: false,
    };
    Some((body, boundary))
}

/// A stream that gives at most one item per poll: the poll after an item is answered pending, the
/// task woken at once. The multipart parser takes all a body has ready before it looks at any of
/// it; given one chunk per poll, it reads a part's data before it is given what follows, and
/// never a chunk and the end of the body at once.
struct OneChunkPerPoll<S> {
    inner: S,
    gave: bool,
}

impl<S: futures::Stream + Unpin> futures::Stream for OneChunkPerPoll<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<S::Item>> {
        if std::mem::take(&mut self.gave) {
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let next = std::pin::Pin::new(&mut self.inner).poll_next(cx);
        self.gave = matches!(next, std::task::Poll::Ready(Some(_)));
        next
    }
}

/// Receive the package of a push's form into a temp file, hashing it as it comes: at most
/// `nuget.push_limits.max_size` bytes, nothing for at most `nuget.push_limits.idle_timeout`
/// seconds, and all of the form within `nuget.push_limits.deadline` seconds. The form is the one
/// the NuGet client sends: one part, `package`, its closing boundary and at most line breaks,
/// spaces and tabs after it — the body read to its end before the push is taken as received, so
/// a body cut short, stalled or going on after the package is not a push.
async fn spool_push(
    state: &AppState,
    mut body: impl futures::Stream<Item = std::io::Result<axum::body::Bytes>> + Send + Unpin,
    boundary: String,
    head: &FormHead,
) -> Result<Spooled, SpoolError> {
    use futures::StreamExt;
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let mut form = multer::Multipart::new(&mut body, boundary);
    let config = &state.config.nuget;
    let idle = Duration::from_secs(config.push_limits.idle_timeout);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(config.push_limits.deadline);
    let timeout = || SpoolError::Timeout(config.push_limits.idle_timeout);
    // The next part of the body, within the idle time and the deadline.
    async fn within<T>(
        idle: Duration,
        deadline: tokio::time::Instant,
        next: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        // CANCEL-SAFETY: `next` reads the request body; dropped on a timeout, the push is
        // answered 408 and its body is never read again, so the bytes it would have read are lost
        // with it, and the temp file is removed by its guard.
        tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + idle), next)
            .await
            .ok()
    }
    let malformed = |what: &str, e: &dyn std::fmt::Display| {
        if head.over() {
            SpoolError::Malformed(form_head_too_large().to_string())
        } else if head.went_on() {
            SpoolError::Malformed(form_goes_on().to_string())
        } else {
            SpoolError::Malformed(format!("{what}: {e}"))
        }
    };

    let mut field = match within(idle, deadline, form.next_field()).await {
        None => return Err(timeout()),
        Some(Ok(Some(field))) => field,
        Some(Ok(None)) => return Err(SpoolError::Malformed("the form has no package".into())),
        Some(Err(e)) => return Err(malformed("the form", &e)),
    };
    if field.name() != Some("package") {
        return Err(SpoolError::Malformed(
            "the form's part is not named `package`".into(),
        ));
    }
    let dir = std::path::PathBuf::from(&state.config.storage.path).join(PUSH_TEMP_SUBDIR);
    tokio::fs::create_dir_all(&dir).await?;
    let path = dir.join(uuid::Uuid::new_v4().to_string());
    let guard = super::TempFileGuard::new(path.clone());
    let mut file = tokio::fs::File::create(&path).await?;
    let mut hasher = sha2::Sha256::new();
    let mut size: u64 = 0;
    loop {
        let chunk = match within(idle, deadline, field.chunk()).await {
            None => return Err(timeout()),
            Some(Ok(Some(chunk))) => chunk,
            Some(Ok(None)) => break,
            Some(Err(e)) => return Err(malformed("the package", &e)),
        };
        size += chunk.len() as u64;
        if size > config.push_limits.max_size {
            return Err(SpoolError::TooLarge(config.push_limits.max_size));
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    // The parser reads on only once the part it gave is gone.
    drop(field);
    head.look();
    match within(idle, deadline, form.next_field()).await {
        None => return Err(timeout()),
        Some(Ok(None)) => {}
        Some(Ok(Some(_))) => {
            return Err(SpoolError::Malformed(
                "the form has a part after the package".into(),
            ))
        }
        Some(Err(e)) => return Err(malformed("the form after the package", &e)),
    }
    // The parser stops at the closing boundary; the rest of the body is read here, to its end.
    drop(form);
    loop {
        match within(idle, deadline, body.next()).await {
            None => return Err(timeout()),
            Some(None) => break,
            Some(Some(Ok(_))) => {}
            Some(Some(Err(e))) => return Err(malformed("the form after its closing boundary", &e)),
        }
    }
    if !head.ended() {
        return Err(SpoolError::Malformed(form_goes_on().to_string()));
    }
    file.flush().await?;
    Ok(Spooled {
        guard,
        path,
        sha256: hex::encode(hasher.finalize()),
    })
}

/// `PUT /nuget/api/v2/package/` — `dotnet nuget push` (#1210). The caller's role must write; the
/// package is received whole and read; its .nuspec names the id and version, the id must be one
/// NORA hosts already, and the caller's namespace scope must hold it, enforced. The version is
/// then committed by the one writer of hosted versions, in a task of its own that a client gone
/// mid-push does not stop: 201 when this push recorded it, 200 when it was recorded before as
/// the same bytes, 409 when as other bytes, which stay. Every answer is audited.
async fn push_package(
    State(state): State<AppState>,
    role: Option<axum::Extension<crate::auth::AuthenticatedRole>>,
    user: Option<axum::Extension<crate::auth::AuthenticatedUser>>,
    authority: Option<axum::Extension<crate::auth::NamespaceAuthority>>,
    request: axum::extract::Request,
) -> Response {
    let actor = crate::auth::audit_actor(&user).to_string();
    let answer = Answer {
        state: &state,
        actor: &actor,
    };
    let role = role.map(|axum::Extension(crate::auth::AuthenticatedRole(role))| role);
    if !role.as_ref().is_some_and(crate::tokens::Role::can_write) {
        return answer.refused(StatusCode::FORBIDDEN, "", "", "no role that writes");
    }
    let head = Arc::new(FormHead::default());
    let Some((body, boundary)) = push_form(request, &head) else {
        return answer.refused(StatusCode::BAD_REQUEST, "", "", NO_FORM_BOUNDARY);
    };
    let Ok(slot) = Arc::clone(&state.nuget_push_slots).try_acquire_owned() else {
        let mut resp = answer.refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "",
            "",
            "every push slot is taken",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        return resp;
    };
    let spooled = match spool_push(&state, body, boundary, &head).await {
        Ok(spooled) => spooled,
        Err(e) => {
            let status = match e {
                SpoolError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
                SpoolError::Timeout(_) => StatusCode::REQUEST_TIMEOUT,
                SpoolError::Malformed(_) => StatusCode::BAD_REQUEST,
                SpoolError::Io(ref io) => {
                    tracing::error!(registry = "nuget", error = %io, "nuget: a push cannot be spooled");
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            };
            return answer.refused(status, "", "", &e.to_string());
        }
    };
    let sha256 = spooled.sha256.clone();
    let read = {
        let path = spooled.path.clone();
        tokio::task::spawn_blocking(move || pushed_package(std::fs::File::open(path)?)).await
    };
    let package = match read {
        Ok(Ok(package)) => package,
        Ok(Err(e)) => return answer.refused(StatusCode::BAD_REQUEST, "", &sha256, &e.to_string()),
        Err(e) => {
            tracing::error!(registry = "nuget", error = %e, "nuget: reading a pushed package failed");
            return answer.refused(StatusCode::INTERNAL_SERVER_ERROR, "", &sha256, "");
        }
    };
    let artifact = format!("{}@{}", package.id_lower, package.version);
    let Some(versions) = hosted_versions(&state, &package.id_lower).await else {
        return answer.refused(
            StatusCode::SERVICE_UNAVAILABLE,
            &artifact,
            &sha256,
            "the hosted records cannot be listed",
        );
    };
    let authority = authority
        .map(|axum::Extension(a)| a)
        .unwrap_or(crate::auth::NamespaceAuthority::Unrestricted);
    let authorized = match authorize_push(role.as_ref(), &authority, versions.hosted(), package) {
        Ok(authorized) => authorized,
        Err(refused) => {
            let why = match refused {
                PushRefused::NoWriteRole => "no role that writes",
                PushRefused::NotHosted => {
                    "NORA does not host this id; a push does not make it hosted"
                }
                PushRefused::OutOfScope => "the id is outside the caller's namespace scope",
            };
            return answer.refused(StatusCode::FORBIDDEN, &artifact, &sha256, why);
        }
    };

    // The commit runs in a task of its own, holding the version's lock and the slot: a client
    // gone mid-commit does not stop it, and its repeat then finds the version recorded.
    let (done, outcome) = tokio::sync::oneshot::channel();
    let task_state = state.clone();
    let lock = state.publish_lock(&format!("nuget/hosted/{artifact}"));
    state.cache_writes.spawn("nuget", async move {
        let _slot = slot;
        let spooled = spooled;
        let _locked = lock.lock().await;
        let result = commit_imported_package(
            &task_state.storage,
            &authorized.package,
            &spooled.path,
            &spooled.sha256,
        )
        .await;
        drop(spooled.guard);
        let answer = Answer {
            state: &task_state,
            actor: &actor,
        };
        let artifact = format!(
            "{}@{}",
            authorized.package.id_lower, authorized.package.version
        );
        let resp = answer.committed(&artifact, &spooled.sha256, result);
        let _ = done.send(resp);
    });
    match outcome.await {
        Ok(resp) => resp.into_response(),
        Err(_) => {
            tracing::error!(registry = "nuget", package = %artifact, "nuget: a push commit ended without an answer");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the push failed; see the server log",
            )
                .into_response()
        }
    }
}

/// The answer to a push, audited.
struct Answer<'a> {
    state: &'a AppState,
    actor: &'a str,
}

impl Answer<'_> {
    fn audit(&self, action: &str, status: StatusCode, artifact: &str, sha256: &str, why: &str) {
        let mut detail = format!("status={}", status.as_u16());
        if !sha256.is_empty() {
            detail.push_str(&format!(" sha256={sha256}"));
        }
        if !why.is_empty() {
            detail.push_str(&format!(" reason={why}"));
        }
        self.state.audit.log(AuditEntry::new(
            action, self.actor, artifact, "nuget", &detail,
        ));
    }

    /// A push refused with `status` before anything of it is stored.
    fn refused(&self, status: StatusCode, artifact: &str, sha256: &str, why: &str) -> Response {
        self.audit("push_refused", status, artifact, sha256, why);
        let body = if why.is_empty() {
            status.canonical_reason().unwrap_or_default().to_string()
        } else {
            why.to_string()
        };
        (status, body).into_response()
    }

    /// The answer to the commit of `artifact`: the index is rebuilt on any success, the one of a
    /// version recorded before included, since its first answer may have been lost.
    fn committed(
        &self,
        artifact: &str,
        sha256: &str,
        result: Result<Committed, CommitError>,
    ) -> (StatusCode, String) {
        let (status, why) = match &result {
            Ok(Committed::Recorded) => (StatusCode::CREATED, String::new()),
            Ok(Committed::AlreadyRecorded) => (StatusCode::OK, String::new()),
            Err(e @ CommitError::OtherBytes { .. }) => (StatusCode::CONFLICT, e.to_string()),
            Err(e @ (CommitError::StoredDamaged { .. } | CommitError::StoredOtherBytes { .. })) => {
                tracing::error!(registry = "nuget", package = %artifact, error = %e, "nuget: a pushed version's stored copy is damaged");
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            }
            Err(e @ CommitError::Storage(_)) => {
                tracing::error!(registry = "nuget", package = %artifact, error = %e, "nuget: a push was not committed");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the store failed; push again".to_string(),
                )
            }
        };
        if result.is_ok() {
            self.state.repo_index.invalidate("nuget");
            self.audit("push", status, artifact, sha256, "");
            if status == StatusCode::CREATED {
                self.state.metrics.record_upload("nuget");
                self.state.activity.push(ActivityEntry::new(
                    ActionType::Push,
                    artifact.to_string(),
                    RegistryType::Nuget,
                    "LOCAL",
                ));
            }
        } else {
            self.audit("push_refused", status, artifact, sha256, &why);
        }
        (status, why)
    }
}

/// What [`commit_imported_package`] did with a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Committed {
    /// The version is recorded now, as these bytes.
    Recorded,
    /// The version was recorded before as the very same bytes, which are stored whole and durable.
    AlreadyRecorded,
}

/// Why a version was not committed. Nothing a client can see changed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CommitError {
    #[error("version {version} is recorded as other bytes (sha256 {recorded}); a version's bytes are not replaced")]
    OtherBytes { version: String, recorded: String },
    #[error("version {version} is recorded, but the stored package no longer hashes to its record: restore it from a backup")]
    StoredDamaged { version: String },
    #[error("version {version}: the package stored under its digest does not hash to it, or the store pins it to another digest, so the version is not recorded; remove the damaged file {key} and import it again")]
    StoredOtherBytes { version: String, key: String },
    #[error("the store failed: {0}")]
    Storage(String),
}

impl From<crate::storage::StorageError> for CommitError {
    fn from(e: crate::storage::StorageError) -> Self {
        CommitError::Storage(e.operator_detail())
    }
}

/// Commit the .nupkg staged at `staged`, whose SHA-256 is `sha256`, as version `package` of a hosted
/// package — the one writer of a hosted version (#1210). The marker first, so the id is hosted
/// before any file of it is stored; then the .nupkg under its digest, created only where no file
/// is — a file there, another writer's of the same bytes, is never written over — and read back:
/// `version.json` is created, only where no record is, once the bytes stored under the digest
/// hash to it. The first writer of a version decides its bytes: a later commit of
/// other bytes changes nothing and fails, and one of the same bytes succeeds only once the stored
/// copy is read back whole as those bytes and made durable — so success never vouches for a
/// copy that is damaged or that another process has not made durable yet. A version an earlier
/// release recorded is compared the same way, and nothing is written for it.
pub(crate) async fn commit_imported_package(
    storage: &crate::storage::Storage,
    package: &ImportedPackage,
    staged: &std::path::Path,
    sha256: &str,
) -> Result<Committed, CommitError> {
    let (id, version) = (package.id_lower.as_str(), package.version.as_str());
    let sha256 = sha256.to_ascii_lowercase();
    storage.put_if_absent(&hosted_marker_key(id), b"").await?;

    let prefix = hosted_prefix(id);
    let names = storage.list(&prefix).await?;
    let versions =
        hosted::Versions::from_listing(names.iter().filter_map(|k| k.strip_prefix(&prefix)));
    if versions.in_digest_keys(version) {
        return same_as_recorded(storage, id, version, &sha256).await;
    }
    if matches!(versions.version(version), hosted::Version::Own) {
        // Recorded by an earlier release, beside its files or under the flat-container keys.
        let key = if versions.in_own_keys(version) {
            format!("{prefix}{version}/{id}.{version}.nupkg")
        } else {
            format!("nuget/flatcontainer/{id}/{version}/{id}.{version}.nupkg")
        };
        let stored = storage.get(&key).await.map_err(|e| match e {
            crate::storage::StorageError::IntegrityViolation => CommitError::StoredDamaged {
                version: version.to_string(),
            },
            other => other.into(),
        })?;
        let recorded = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&stored));
        if recorded != sha256 {
            return Err(CommitError::OtherBytes {
                version: version.to_string(),
                recorded,
            });
        }
        storage.sync_key(&key).await?;
        storage
            .sync_key(&record_key_of(&versions, id, version))
            .await?;
        return Ok(Committed::AlreadyRecorded);
    }

    let file = hosted_digest_key(id, version, &sha256);
    storage
        .put_from_path_if_absent(&file, staged, &sha256)
        .await?;
    storage.sync_key(&file).await?;
    if !stored_as(storage, &file, &sha256).await? {
        return Err(CommitError::StoredOtherBytes {
            version: version.to_string(),
            key: file,
        });
    }
    let record = serde_json::to_vec(&VersionRecord {
        sha256: sha256.clone(),
        record: package.record.clone(),
    })
    .map_err(|e| CommitError::Storage(format!("writing the record: {e}")))?;
    match storage
        .put_if_absent(&hosted_version_key(id, version), &record)
        .await?
    {
        crate::storage::Created::New => Ok(Committed::Recorded),
        // Another writer recorded the version first: its bytes are the version's.
        crate::storage::Created::Existing => same_as_recorded(storage, id, version, &sha256).await,
    }
}

/// Whether the object at `key` is stored as `sha256`: the pin the store gives back with it, if any,
/// is that digest — a read checks the bytes against it — and the bytes, read as they are now and
/// hashed as they stream, hash to it. A damaged object the store refuses to read, or one that is
/// gone, is not.
async fn stored_as(
    storage: &crate::storage::Storage,
    key: &str,
    sha256: &str,
) -> Result<bool, CommitError> {
    use sha2::Digest as _;
    use tokio::io::AsyncReadExt as _;
    let (_, recorded, mut reader) = match storage.get_reader(key).await {
        Ok(reader) => reader,
        Err(crate::storage::StorageError::IntegrityViolation)
        | Err(crate::storage::StorageError::NotFound) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if recorded
        .sha256
        .is_some_and(|pin| !pin.eq_ignore_ascii_case(sha256))
    {
        return Ok(false);
    }
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| CommitError::Storage(format!("reading {key} back: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()) == sha256)
}

/// Whether `sha256` is the version recorded under `version.json`, and its .nupkg is stored whole as
/// those bytes and durable: `AlreadyRecorded`, or why not.
async fn same_as_recorded(
    storage: &crate::storage::Storage,
    id: &str,
    version: &str,
    sha256: &str,
) -> Result<Committed, CommitError> {
    let record_key = hosted_version_key(id, version);
    let record: VersionRecord = serde_json::from_slice(&storage.get(&record_key).await?)
        .map_err(|e| CommitError::Storage(format!("{record_key}: {e}")))?;
    if record.sha256 != sha256 {
        return Err(CommitError::OtherBytes {
            version: version.to_string(),
            recorded: record.sha256,
        });
    }
    let file = hosted_digest_key(id, version, sha256);
    let damaged = || CommitError::StoredDamaged {
        version: version.to_string(),
    };
    let stored = match storage.get(&file).await {
        Ok(bytes) => bytes,
        Err(crate::storage::StorageError::IntegrityViolation)
        | Err(crate::storage::StorageError::NotFound) => return Err(damaged()),
        Err(e) => return Err(e.into()),
    };
    if hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&stored)) != sha256 {
        return Err(damaged());
    }
    storage.sync_key(&file).await?;
    storage.sync_key(&record_key).await?;
    Ok(Committed::AlreadyRecorded)
}

/// Whether NORA may write hosted NuGet packages into `storage`, and if not, why (#1210). Only a store
/// whose conditional create is known to hold may: the record of a version is created only where
/// none is, and a store that might replace it under a fault would let a later writer change the
/// bytes of a version clients already have. The store is then probed — writers at once creating
/// one key, exactly one of them must, and what is read back by the key and by a listing must be
/// that one — and a failed probe forbids writing too. A probe never allows a store that is not
/// known: it passes on a healthy store and says nothing of the same store under a fault.
pub(crate) async fn hosted_writes(
    storage: &crate::storage::Storage,
) -> Result<(), HostedWritesRefused> {
    if let crate::storage::ConditionalCreate::Unknown(why) = storage.conditional_create() {
        return Err(HostedWritesRefused(why));
    }
    const ROUNDS: usize = 3;
    const WRITERS: usize = 8;
    for _ in 0..ROUNDS {
        let key = format!("{PROBE_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let bodies: Vec<Vec<u8>> = (0..WRITERS)
            .map(|n| format!("{key} writer {n}").into_bytes())
            .collect();
        let outcomes =
            futures::future::join_all(bodies.iter().map(|body| storage.put_if_absent(&key, body)))
                .await;
        let verdict = probe_verdict(storage, &key, &bodies, &outcomes).await;
        if let Err(e) = storage.delete(&key).await {
            // The key lies outside every package's prefix and names nothing; it is left for the
            // operator to remove.
            tracing::warn!(key = %key, error = %e.operator_detail(), "nuget: a key of the conditional-create probe could not be deleted and is left in the store");
        }
        verdict?;
    }
    Ok(())
}

/// Why [`hosted_writes`] refuses a store: the reason, for the operator's log.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct HostedWritesRefused(pub(crate) String);

/// Where [`hosted_writes`] probes the store: under `nuget/`, outside every package's prefix.
const PROBE_PREFIX: &str = "nuget/.conditional-create-probe/";

/// Whether one round of the probe of [`hosted_writes`] found what a conditional create must do.
async fn probe_verdict(
    storage: &crate::storage::Storage,
    key: &str,
    bodies: &[Vec<u8>],
    outcomes: &[crate::storage::Result<crate::storage::Created>],
) -> Result<(), HostedWritesRefused> {
    let mut created = Vec::new();
    for (n, outcome) in outcomes.iter().enumerate() {
        match outcome {
            Ok(crate::storage::Created::New) => created.push(n),
            Ok(crate::storage::Created::Existing) => {}
            Err(e) => {
                return Err(HostedWritesRefused(format!(
                    "a conditional create failed: {}",
                    e.operator_detail()
                )))
            }
        }
    }
    let [winner] = created[..] else {
        return Err(HostedWritesRefused(format!(
            "{} of {} writers at once created one key; a conditional create lets exactly one",
            created.len(),
            bodies.len()
        )));
    };
    match storage.get(key).await {
        Ok(read) if read[..] == bodies[winner][..] => {}
        Ok(_) => {
            return Err(HostedWritesRefused(
                "the key holds other bytes than the one writer that created it".into(),
            ))
        }
        Err(e) => {
            return Err(HostedWritesRefused(format!(
                "the created key cannot be read: {}",
                e.operator_detail()
            )))
        }
    }
    match storage.list(PROBE_PREFIX).await {
        Ok(keys) if keys.iter().any(|k| k == key) => Ok(()),
        Ok(_) => Err(HostedWritesRefused(
            "a listing does not name the key just created".into(),
        )),
        Err(e) => Err(HostedWritesRefused(format!(
            "the probe cannot be listed: {}",
            e.operator_detail()
        ))),
    }
}

/// The largest .nuspec read from a package. NuGet itself refuses a manifest a fraction this size.
const NUSPEC_MAX: u64 = 1 << 20;
/// The largest central directory read from a package: a few hundred thousand entries.
const CENTRAL_DIRECTORY_MAX: u64 = 64 << 20;

fn le16(b: &[u8], at: usize) -> Option<u64> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?).into())
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?).into())
}

/// The bytes of the one .nuspec at the root of the zip archive `zip`, checked against the size and
/// CRC-32 the archive records for it. Stored and deflated entries are read; a zip64 archive is not.
fn root_nuspec(
    mut zip: impl std::io::Read + std::io::Seek,
) -> Result<Vec<u8>, ImportedPackageError> {
    use std::io::{Read, SeekFrom};
    use ImportedPackageError::{NotAZip, Nuspec};
    const END_OF_DIRECTORY: u64 = 0x0605_4b50;
    const DIRECTORY_ENTRY: u64 = 0x0201_4b50;
    const LOCAL_HEADER: u64 = 0x0403_4b50;

    let len = zip.seek(SeekFrom::End(0))?;
    if len < 22 {
        return Err(NotAZip("shorter than an empty archive"));
    }
    // The end-of-directory record is the last 22 bytes before a comment of up to 64 KiB.
    let tail_len = len.min(22 + 0xFFFF);
    zip.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0; tail_len as usize];
    zip.read_exact(&mut tail)?;
    let end = (0..=tail.len() - 22)
        .rev()
        .find(|&at| le32(&tail, at) == Some(END_OF_DIRECTORY))
        .ok_or(NotAZip("no end of central directory"))?;
    let field = |offset: usize| le16(&tail, end + offset).ok_or(NotAZip("truncated end record"));
    let (disk, directory_disk, entries_here, entries) =
        (field(4)?, field(6)?, field(8)?, field(10)?);
    let comment_len = field(20)?;
    let directory_len = le32(&tail, end + 12).ok_or(NotAZip("truncated end record"))?;
    let directory_at = le32(&tail, end + 16).ok_or(NotAZip("truncated end record"))?;
    if entries == 0xFFFF || directory_at == 0xFFFF_FFFF || directory_len == 0xFFFF_FFFF {
        return Err(NotAZip("zip64 archives are not read"));
    }
    // Only a plain one-disk archive is read, and only as a whole (#1210): .NET reads a central
    // directory to its end record and refuses one that holds other than the entries it counts, so
    // a count and a size that agree with each other but stop short of the end record would let NORA
    // read a .nuspec NuGet never reaches.
    if disk != 0 || directory_disk != 0 || entries_here != entries {
        return Err(NotAZip("multi-disk archives are not read"));
    }
    if end as u64 + 22 + comment_len != tail_len {
        return Err(NotAZip("the end record is not the last of the archive"));
    }
    let end_at = len - tail_len + end as u64;
    if directory_len > CENTRAL_DIRECTORY_MAX || directory_at + directory_len != end_at {
        return Err(NotAZip(
            "the central directory does not end at the end record",
        ));
    }
    zip.seek(SeekFrom::Start(directory_at))?;
    let mut directory = vec![0; directory_len as usize];
    zip.read_exact(&mut directory)?;

    let mut at = 0usize;
    let mut found = None;
    for _ in 0..entries {
        let entry = directory
            .get(at..)
            .ok_or(NotAZip("truncated central directory"))?;
        let read = |offset: usize, width: usize| {
            match width {
                2 => le16(entry, offset),
                _ => le32(entry, offset),
            }
            .ok_or(NotAZip("truncated central directory"))
        };
        if read(0, 4)? != DIRECTORY_ENTRY {
            return Err(NotAZip("bad central directory entry"));
        }
        let (method, crc, packed, size) = (read(10, 2)?, read(16, 4)?, read(20, 4)?, read(24, 4)?);
        // .NET reads the zip64 fields of every entry and refuses values out of range: an entry that
        // defers its sizes or offset to them is not read here (#1210).
        if packed == 0xFFFF_FFFF || size == 0xFFFF_FFFF || read(42, 4)? == 0xFFFF_FFFF {
            return Err(NotAZip("zip64 archives are not read"));
        }
        let name_len = read(28, 2)? as usize;
        let skip = (read(30, 2)? + read(32, 2)?) as usize;
        if read(34, 2)? != 0 {
            return Err(NotAZip("multi-disk archives are not read"));
        }
        let local = read(42, 4)?;
        let name = entry
            .get(46..46 + name_len)
            .ok_or(NotAZip("truncated central directory"))?;
        let lower = name.to_ascii_lowercase();
        // NuGet reads `\` as a separator and unescapes `%XX` in an entry name, so such a name may be
        // another path to it than to NORA: a .nuspec named that way is refused, not guessed.
        let escaped = name.contains(&b'\\') || name.contains(&b'%');
        if escaped
            && (lower.ends_with(b".nuspec")
                || unescape_percent(name)
                    .to_ascii_lowercase()
                    .ends_with(b".nuspec"))
        {
            return Err(Nuspec(
                "an entry name with `\\` or `%` names a .nuspec, which NuGet reads as another path",
            ));
        }
        if !escaped && !name.contains(&b'/') && lower.ends_with(b".nuspec") {
            if found.is_some() {
                return Err(ImportedPackageError::SeveralNuspecs);
            }
            found = Some((method, crc, packed, size, local));
        }
        at += 46 + name_len + skip;
    }
    if at != directory.len() {
        return Err(NotAZip("the central directory holds more than its entries"));
    }
    let (method, crc, packed, size, local) = found.ok_or(ImportedPackageError::NoNuspec)?;
    if size > NUSPEC_MAX {
        return Err(Nuspec("larger than 1 MiB"));
    }
    if local + 30 > directory_at {
        return Err(NotAZip("the .nuspec runs into the central directory"));
    }
    zip.seek(SeekFrom::Start(local))?;
    let mut header = [0u8; 30];
    zip.read_exact(&mut header)?;
    if le32(&header, 0) != Some(LOCAL_HEADER) {
        return Err(NotAZip("bad local header"));
    }
    let skip = le16(&header, 26).unwrap_or(0) + le16(&header, 28).unwrap_or(0);
    if local + 30 + skip + packed > directory_at {
        return Err(NotAZip("the .nuspec runs into the central directory"));
    }
    zip.seek(SeekFrom::Current(skip as i64))?;
    let packed_body = zip.take(packed);
    let mut nuspec = Vec::new();
    match method {
        0 => packed_body.take(NUSPEC_MAX + 1).read_to_end(&mut nuspec)?,
        8 => flate2::read::DeflateDecoder::new(packed_body)
            .take(NUSPEC_MAX + 1)
            .read_to_end(&mut nuspec)?,
        _ => return Err(Nuspec("compressed with a method other than deflate")),
    };
    let mut check = flate2::Crc::new();
    check.update(&nuspec);
    if nuspec.len() as u64 != size || u64::from(check.sum()) != crc {
        return Err(Nuspec(
            "its bytes do not match the size and CRC-32 the archive records",
        ));
    }
    Ok(nuspec)
}

/// `name` with each `%XX` replaced by the byte it stands for, as NuGet unescapes an archive entry
/// name; a `%` not followed by two hex digits stays as it is.
fn unescape_percent(name: &[u8]) -> Vec<u8> {
    let hex = |at: usize| name.get(at).and_then(|&b| char::from(b).to_digit(16));
    let mut out = Vec::with_capacity(name.len());
    let mut at = 0;
    while let Some(&b) = name.get(at) {
        match (b, hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                at += 3;
            }
            _ => {
                out.push(b);
                at += 1;
            }
        }
    }
    out
}

/// The record of a .nuspec: `package/metadata`'s id, version (normalized), description, authors
/// and dependency groups — a `<dependencies>` without groups is one group for every framework.
///
/// The id and version are the ones NuGet reads (#1210; measured with NuGet.Packaging 5.11–7.0,
/// `testdata/nuget/identity`): NuGet takes the first `metadata` child of the root whatever
/// its namespace, and in it the first `id` and `version` in the namespace an unprefixed name has
/// there. Where that could pick another package than this reading, the manifest is refused: a
/// second `metadata`, an `id` or `version` given twice or in another namespace, markup inside
/// them, a document type declaration, or a document that is not one well-formed element.
fn parse_nuspec(nuspec: &[u8]) -> Result<HostedRecord, ImportedPackageError> {
    use quick_xml::events::{BytesStart, Event};
    use quick_xml::name::{QName, ResolveResult};
    use ImportedPackageError::Nuspec;
    fn attribute(element: &BytesStart, name: &[u8]) -> String {
        element
            .attributes()
            .flatten()
            .find(|a| a.key.local_name().as_ref() == name)
            .and_then(|a| {
                let raw = String::from_utf8(a.value.to_vec()).ok()?;
                Some(quick_xml::escape::unescape(&raw).ok()?.into_owned())
            })
            .unwrap_or_default()
    }
    /// The namespace `name` has where the reader stands: `None` for none.
    fn namespace(
        reader: &quick_xml::NsReader<&[u8]>,
        name: QName,
    ) -> Result<Option<Vec<u8>>, ImportedPackageError> {
        match reader.resolver().resolve_element(name).0 {
            ResolveResult::Unbound => Ok(None),
            ResolveResult::Bound(ns) => Ok(Some(ns.as_ref().to_vec())),
            ResolveResult::Unknown(_) => Err(Nuspec("an element name has an undeclared prefix")),
        }
    }

    let mut reader = quick_xml::NsReader::from_reader(nuspec);
    reader.config_mut().check_comments = true;
    reader.config_mut().check_end_names = true;
    let mut record = HostedRecord::default();
    let mut path: Vec<Vec<u8>> = Vec::new();
    // The group the dependencies being read belong to, and the one of dependencies listed
    // without a group.
    let (mut group, mut flat): (Option<usize>, Option<usize>) = (None, None);
    // The namespace NuGet reads the fields of `metadata` in, once `metadata` is seen.
    let mut fields_namespace: Option<Option<Vec<u8>>> = None;
    let (mut roots, mut metadatas) = (0usize, 0usize);
    // For the id and for the version: how many `metadata` holds in any namespace, and the value of
    // the one in the fields' namespace.
    let mut identity: [(usize, Option<String>); 2] = Default::default();
    let mut first_event = true;
    loop {
        let event = reader.read_event()?;
        let at_start = std::mem::replace(&mut first_event, false);
        let (element, empty) = match &event {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(_) => {
                path.pop();
                continue;
            }
            // NuGet reads a .nuspec with DTD processing prohibited.
            Event::DocType(_) => return Err(Nuspec("a document type declaration is not read")),
            Event::Decl(_) if !at_start => {
                return Err(Nuspec("an XML declaration after the start"))
            }
            Event::Text(text) if path.is_empty() => {
                if !text
                    .iter()
                    .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
                {
                    return Err(Nuspec("text outside the root element"));
                }
                continue;
            }
            Event::CData(_) | Event::GeneralRef(_) if path.is_empty() => {
                return Err(Nuspec("text outside the root element"))
            }
            // A document that ends inside an element is cut short.
            Event::Eof if path.is_empty() => break,
            Event::Eof => return Err(Nuspec("not well-formed XML")),
            _ => continue,
        };
        for attr in element.attributes().with_checks(true) {
            attr.map_err(quick_xml::Error::InvalidAttr)?;
        }
        // An element whose prefix is not declared makes the document unreadable to NuGet.
        namespace(&reader, element.name())?;
        if path.is_empty() {
            roots += 1;
            if roots > 1 {
                return Err(Nuspec("more than one root element"));
            }
            if element.local_name().as_ref() != b"package" {
                return Err(Nuspec("the root element is not package"));
            }
        }
        let name = element.local_name().as_ref().to_vec();
        if path.len() == 1 && name == b"metadata" {
            metadatas += 1;
            if metadatas > 1 {
                return Err(Nuspec("more than one metadata element"));
            }
            // What an unprefixed name resolves to here is the default namespace at `metadata`.
            fields_namespace = Some(namespace(&reader, QName(b"id"))?);
        }
        let parents: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
        match (parents.as_slice(), name.as_slice()) {
            ([b"package", b"metadata"], field @ (b"id" | b"version")) => {
                let in_fields_namespace =
                    Some(namespace(&reader, element.name())?) == fields_namespace;
                let text = if empty {
                    String::new()
                } else {
                    let raw = reader.read_text(element.name())?.decode()?.into_owned();
                    // NuGet reads the text of every node inside; NORA reads text alone.
                    if raw.contains('<') {
                        return Err(Nuspec("the id or version holds markup"));
                    }
                    quick_xml::escape::unescape(&raw)?.into_owned()
                };
                let slot = &mut identity[usize::from(field == b"version")];
                slot.0 += 1;
                if in_fields_namespace {
                    slot.1 = Some(text);
                }
                // `read_text` consumed the end tag; an empty element has none.
                continue;
            }
            ([b"package", b"metadata"], field @ (b"description" | b"authors")) if !empty => {
                let text = reader.read_text(element.name())?.decode()?.into_owned();
                let text = quick_xml::escape::unescape(&text)?.trim().to_string();
                match field {
                    b"description" => record.description = text,
                    _ => record.authors = text,
                }
                continue;
            }
            ([b"package", b"metadata", b"dependencies"], b"group") => {
                record.dependency_groups.push(DependencyGroup {
                    target_framework: attribute(element, b"targetFramework"),
                    dependencies: Vec::new(),
                });
                group = Some(record.dependency_groups.len() - 1);
            }
            ([b"package", b"metadata", b"dependencies", b"group"], b"dependency") => {
                if let Some(group) = group.and_then(|at| record.dependency_groups.get_mut(at)) {
                    group.dependencies.push(Dependency {
                        id: attribute(element, b"id"),
                        range: attribute(element, b"version"),
                    });
                }
            }
            ([b"package", b"metadata", b"dependencies"], b"dependency") => {
                let at = *flat.get_or_insert_with(|| {
                    record.dependency_groups.push(DependencyGroup::default());
                    record.dependency_groups.len() - 1
                });
                record.dependency_groups[at].dependencies.push(Dependency {
                    id: attribute(element, b"id"),
                    range: attribute(element, b"version"),
                });
            }
            _ => {}
        }
        if !empty {
            path.push(name);
        }
    }
    let [(ids, id), (versions, version)] = identity;
    if ids != 1 || versions != 1 {
        return Err(Nuspec("names its id or its version other than once"));
    }
    let (Some(id), Some(version)) = (id, version) else {
        return Err(Nuspec("names its id or its version in another namespace"));
    };
    // NuGet keeps the id as written and trims the version.
    record.id = id;
    record.version = version
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        .to_string();
    let normalized = crate::curation::nuget_version_key(&record.version)
        .ok_or(Nuspec("names no NuGet version"))?;
    if record.id.is_empty() || !is_valid_package_id(&record.id.to_lowercase()) {
        return Err(Nuspec("names no valid package id"));
    }
    // The normalized numbers, and the pre-release labels in the case the package gives them.
    let numbers = normalized
        .split_once('-')
        .map_or(normalized.as_str(), |(n, _)| n);
    let labels = record
        .version
        .split('+')
        .next()
        .and_then(|release| release.split_once('-'))
        .map(|(_, labels)| labels.trim());
    record.version = match labels {
        Some(labels) => format!("{numbers}-{labels}"),
        None => numbers.to_string(),
    };
    Ok(record)
}

/// The registration of a hosted package, built from its records: one inline page that lists every
/// version with its .nupkg in NORA's flat container and its dependency groups.
async fn hosted_registration(
    state: &AppState,
    id_lower: &str,
    hosted: &hosted::Versions,
) -> Response {
    let versions = hosted.listed();
    let nuget = format!("{}/nuget/v3", nora_base_url(state).trim_end_matches('/'));
    let registration = format!("{nuget}/registration/{id_lower}/index.json");
    let mut leaves = Vec::with_capacity(versions.len());
    let mut range: Option<(String, String)> = None;
    for version in versions {
        let key = record_key_of(hosted, id_lower, version);
        let record: HostedRecord = match state.storage.get(&key).await {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(record) => record,
                Err(e) => {
                    tracing::warn!(key = %key, error = %e, "nuget: hosted record not readable");
                    return crate::registry::storage_unavailable("nuget", &key);
                }
            },
            // Deleted since the listing: the version is no longer hosted.
            Err(crate::storage::StorageError::NotFound) => continue,
            Err(_) => return crate::registry::storage_unavailable("nuget", &key),
        };
        let content =
            format!("{nuget}/flatcontainer/{id_lower}/{version}/{id_lower}.{version}.nupkg");
        let leaf = format!("{nuget}/registration/{id_lower}/{version}.json");
        let groups: Vec<serde_json::Value> = record
            .dependency_groups
            .iter()
            .map(|group| {
                let mut value = serde_json::json!({
                    "@type": "PackageDependencyGroup",
                    "dependencies": group.dependencies.iter().map(|d| serde_json::json!({
                        "@type": "PackageDependency",
                        "id": d.id,
                        "range": d.range,
                    })).collect::<Vec<_>>(),
                });
                if !group.target_framework.is_empty() {
                    value["targetFramework"] = group.target_framework.clone().into();
                }
                value
            })
            .collect();
        range = Some(match range {
            None => (record.version.clone(), record.version.clone()),
            Some((lower, _)) => (lower, record.version.clone()),
        });
        leaves.push(serde_json::json!({
            "@id": leaf,
            "@type": "Package",
            "catalogEntry": {
                "@id": leaf,
                "@type": "PackageDetails",
                "id": record.id,
                "version": record.version,
                "description": record.description,
                "authors": record.authors,
                "listed": true,
                "packageContent": content,
                "dependencyGroups": groups,
            },
            "packageContent": content,
            "registration": registration,
        }));
    }
    let Some((lower, upper)) = range else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let doc = serde_json::json!({
        "@id": registration,
        "@type": ["catalog:CatalogRoot", "PackageRegistration", "catalog:Permalink"],
        "count": 1,
        "items": [{
            "@id": format!("{registration}#page/{lower}/{upper}"),
            "@type": "catalog:CatalogPage",
            "count": leaves.len(),
            "lower": lower,
            "upper": upper,
            "parent": registration,
            "items": leaves,
        }],
    });
    state.metrics.record_download("nuget");
    with_json_gzip(doc.to_string().into_bytes())
}

/// Validate NuGet version string for use in URL path construction.
/// Allows: digits, dots, hyphens, plus, alphanumeric (SemVer 2.0 compatible).
fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 256
        && !version.contains('/')
        && !version.contains('\\')
        && !version.contains('\0')
        && !version.contains("..")
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
}

fn is_valid_package_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && !id.contains('/')
        && !id.contains('\0')
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}

/// Check if a version string uses SemVer 2.0.0 features.
///
/// SemVer 2.0 = dot-separated pre-release identifiers (`1.0.0-rc.1`)
/// OR build metadata (`1.0.0+build`).  NuGet V3 search/autocomplete hides
/// such versions unless `semVerLevel=2.0.0` is passed.
fn is_semver2_version(version: &str) -> bool {
    if version.contains('+') {
        return true;
    }
    if let Some(idx) = version.find('-') {
        return version[idx + 1..].contains('.');
    }
    false
}

fn is_safe_path(path: &str) -> bool {
    !path.contains("..")
        && !path.starts_with('/')
        && !path.contains("//")
        && !path.contains('\0')
        && !path.is_empty()
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Contract nuget-hosted-id-not-upstream: when NORA cannot list a package's records (or
    /// every record, for search), it cannot tell a hosted id from a proxied one, so it answers
    /// an error and asks no upstream: downloads, metadata, search and autocomplete.
    #[tokio::test]
    async fn an_unlisted_store_sends_no_id_upstream() {
        use crate::test_helpers::{
            create_test_context_with_storage_and_config, outage_storage, send,
        };
        use axum::http::Method;
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&upstream)
            .await;
        let (storage, outage) = outage_storage();
        let uri = upstream.uri();
        let ctx = create_test_context_with_storage_and_config(storage, move |c| {
            c.nuget.enabled = true;
            c.nuget.proxy = Some(uri.clone());
            c.nuget.search_service = format!("{uri}/query");
            c.nuget.autocomplete = format!("{uri}/autocomplete");
        });
        outage.fail_listings_of("nuget/hosted/corp.lib/");
        outage.fail_listings_of("nuget/hosted/");
        let mut wrong = Vec::new();
        for path in [
            "/nuget/v3/flatcontainer/corp.lib/index.json",
            "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
            "/nuget/v3/registration/corp.lib/index.json",
            "/nuget/v3/query?q=corp.lib",
            "/nuget/v3/autocomplete?q=corp.lib",
        ] {
            let status = send(&ctx.app, Method::GET, path, "").await.status();
            if !status.is_server_error() {
                wrong.push(format!("{path}: {status}, want an error"));
            }
        }
        let asked: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.to_string())
            .collect();
        if !asked.is_empty() {
            wrong.push(format!("the upstream was asked: {asked:?}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// What a package's records say of one of its versions, and the list it serves. A hosted
    /// package serves exactly the versions it has records of: with the marker and no record it
    /// serves none. A key under its prefix that is neither makes nothing hosted.
    #[test]
    fn a_hosted_package_serves_only_the_versions_it_records() {
        use super::hosted::{Version, Versions};
        // listing, hosted, served versions, version asked, what it is
        let rows: [(&[&str], bool, &[&str], &str, Version); 12] = [
            (&[], false, &[], "1.0.0", Version::Proxied),
            (&["1.0.0.json"], true, &["1.0.0"], "1.0.0", Version::Own),
            (&["1.0.0.json"], true, &["1.0.0"], "2.0.0", Version::Foreign),
            (
                &[
                    "10.0.0.json",
                    "2.0.0-beta.1.json",
                    "1.0.0.json",
                    "2.0.0.json",
                ],
                true,
                &["1.0.0", "2.0.0-beta.1", "2.0.0", "10.0.0"],
                "2.0.0-beta.1",
                Version::Own,
            ),
            // The marker alone: an import that stopped before the first version was stored.
            (&["imported"], true, &[], "1.0.0", Version::Foreign),
            (
                &["imported", "1.0.0.json"],
                true,
                &["1.0.0"],
                "1.0.0",
                Version::Own,
            ),
            (
                &["importedx", "x/imported"],
                false,
                &[],
                "1.0.0",
                Version::Proxied,
            ),
            (&["1.0.0.txt"], false, &[], "1.0.0", Version::Proxied),
            (&[".json"], false, &[], "", Version::Proxied),
            (&["x/1.0.0.json"], false, &[], "1.0.0", Version::Proxied),
            (
                &["x/1.0.0.json", "2.0.0.json"],
                true,
                &["2.0.0"],
                "1.0.0",
                Version::Foreign,
            ),
            (
                &["1.0.0.json.tmp", "1.0.0.json"],
                true,
                &["1.0.0"],
                "1.0.0.json",
                Version::Foreign,
            ),
        ];
        for (names, hosted, listed, version, want) in rows {
            let versions = Versions::from_listing(names.iter().copied());
            assert_eq!(versions.listed(), listed, "{names:?}");
            assert_eq!(versions.hosted(), hosted, "{names:?}");
            assert_eq!(versions.version(version), want, "{names:?} {version}");
        }
        assert!(!Versions::none().hosted());
        assert_eq!(Versions::none().version("1.0.0"), Version::Proxied);
    }

    /// #385: a slash-escaped upstream registration URL must not survive the
    /// raw-text rewrite — otherwise the client, after unescaping `\/`, is sent
    /// back to the origin past Nora (host leak + air-gap bypass).
    #[test]
    fn rewrite_nuget_registration_drops_upstream_host_plain_and_escaped() {
        const HOST: &str = "api.nuget.org";
        let upstream = "https://api.nuget.org";
        let base = "http://nora.test";

        let plain = rewrite_registration_urls(
            r#"{"@id":"https://api.nuget.org/v3/registration5-semver1/pkg/index.json"}"#,
            upstream,
            base,
        );
        assert!(
            !plain.contains(HOST),
            "plain registration host leaked: {plain}"
        );

        let escaped = rewrite_registration_urls(
            r#"{"@id":"https:\/\/api.nuget.org\/v3\/registration5-semver1\/pkg\/index.json"}"#,
            upstream,
            base,
        );
        assert!(
            !escaped.contains(HOST),
            "slash-escaped registration host leaked (#385): {escaped}"
        );
    }

    /// A host that only starts like the upstream's is another origin: its registration and
    /// package links are left as they are.
    #[test]
    fn a_host_that_only_starts_like_the_upstream_is_not_rewritten() {
        let upstream = "https://api.example.org";
        for other in [
            r#"{"@id":"https://api.example.org.evil.net/v3/registration5-semver1/pkg/index.json"}"#,
            r#"{"@id":"https://api.example.org:8443/v3-flatcontainer/pkg/1.0.0/pkg.1.0.0.nupkg"}"#,
            r#"{"@id":"https:\/\/api.example.org.evil.net\/v3-flatcontainer\/pkg\/x.nupkg"}"#,
        ] {
            assert_eq!(
                rewrite_registration_urls(other, upstream, "http://nora.test"),
                other
            );
        }
    }

    #[test]
    fn test_valid_package_ids() {
        assert!(is_valid_package_id("newtonsoft.json"));
        assert!(is_valid_package_id("system.text.json"));
        assert!(is_valid_package_id("microsoft.extensions.logging"));
        assert!(is_valid_package_id("xunit"));
    }

    #[test]
    fn test_invalid_package_ids() {
        assert!(!is_valid_package_id(""));
        assert!(!is_valid_package_id("../evil"));
        assert!(!is_valid_package_id("foo/bar"));
    }

    #[test]
    fn test_strip_url_path_with_index_json() {
        assert_eq!(
            strip_url_path("https://api.nuget.org/v3/index.json"),
            "https://api.nuget.org"
        );
    }

    #[test]
    fn test_strip_url_path_no_path() {
        assert_eq!(
            strip_url_path("https://api.nuget.org"),
            "https://api.nuget.org"
        );
    }

    #[test]
    fn test_strip_url_path_trailing_slash() {
        assert_eq!(
            strip_url_path("https://api.nuget.org/"),
            "https://api.nuget.org"
        );
    }

    #[test]
    fn test_strip_url_path_custom_port() {
        assert_eq!(
            strip_url_path("https://artifact.company.local:8443/nuget/v3/index.json"),
            "https://artifact.company.local:8443"
        );
    }

    #[test]
    fn test_strip_url_path_http() {
        assert_eq!(
            strip_url_path("http://localhost:4000/nuget/v3/index.json"),
            "http://localhost:4000"
        );
    }

    #[test]
    fn test_generate_service_index_http() {
        let result = generate_service_index("http://nora:4000", false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["version"], "3.0.0");
        let resources = json["resources"].as_array().unwrap();
        // Base address and registrations, then search and autocomplete under three types each.
        assert_eq!(resources.len(), 8);
        assert!(result.contains("http://nora:4000/nuget/v3/flatcontainer/"));
        assert!(result.contains("http://nora:4000/nuget/v3/registration/"));
        assert!(result.contains("http://nora:4000/nuget/v3/query"));
        assert!(result.contains("http://nora:4000/nuget/v3/autocomplete"));
    }

    #[test]
    fn test_generate_service_index_https() {
        let result = generate_service_index("https://artifact.company.local", false);
        assert!(result.contains("https://artifact.company.local/nuget/v3/flatcontainer/"));
        assert!(result.contains("https://artifact.company.local/nuget/v3/registration/"));
        assert!(!result.contains("http://artifact.company.local"));
    }

    #[test]
    fn test_generate_service_index_no_upstream_urls() {
        let result = generate_service_index("http://nora:4000", false);
        assert!(!result.contains("api.nuget.org"));
        assert!(!result.contains("azuresearch-usnc.nuget.org"));
        assert!(!result.contains("azuresearch-ussc.nuget.org"));
        assert!(!result.contains("www.nuget.org"));
        assert!(!result.contains("nuget.org"));
    }

    #[test]
    fn test_generate_service_index_only_implemented_resources() {
        let result = generate_service_index("http://nora:4000", false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        let types: Vec<&str> = json["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["@type"].as_str().unwrap())
            .collect();
        assert!(types.contains(&"PackageBaseAddress/3.0.0"));
        assert!(types.contains(&"RegistrationsBaseUrl/3.6.0"));
        assert!(types.contains(&"SearchQueryService"));
        assert!(types.contains(&"SearchAutocompleteService"));
        // Must NOT include unimplemented resources
        assert!(!types.iter().any(|t| t.contains("Catalog")));
        assert!(!types.iter().any(|t| t.contains("RepositorySignatures")));
        assert!(!types.iter().any(|t| t.contains("Vulnerability")));
    }

    /// A client finds each resource by one of the `@type`s it knows, not by the bare name:
    /// NuGet.Client `ServiceTypes.cs` (`SearchQueryService`, `SearchAutocompleteService`,
    /// `RegistrationsBaseUrl`, `PackageBaseAddress`). With only a bare `SearchQueryService`,
    /// `dotnet package search` and Visual Studio said "The source does not have a Search
    /// service!" while `/v3/query` answered (#1215).
    #[test]
    fn every_resource_resolves_by_a_type_the_client_knows() {
        let result = generate_service_index("http://nora:4000", false);
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        let resources: Vec<(&str, &str)> = json["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["@type"].as_str().unwrap(), r["@id"].as_str().unwrap()))
            .collect();
        let resolve = |known: &[&str]| -> Option<&str> {
            known
                .iter()
                .find_map(|k| resources.iter().find(|(t, _)| t == k).map(|(_, id)| *id))
        };
        let base = "http://nora:4000/nuget/v3";
        for (known, id) in [
            (
                &[
                    "SearchQueryService/Versioned",
                    "SearchQueryService/3.4.0",
                    "SearchQueryService/3.0.0-beta",
                ][..],
                format!("{base}/query"),
            ),
            (
                &[
                    "SearchAutocompleteService/Versioned",
                    "SearchAutocompleteService/3.0.0-beta",
                ][..],
                format!("{base}/autocomplete"),
            ),
            (
                &[
                    "RegistrationsBaseUrl/Versioned",
                    "RegistrationsBaseUrl/3.6.0",
                    "RegistrationsBaseUrl/3.4.0",
                    "RegistrationsBaseUrl/3.0.0-rc",
                    "RegistrationsBaseUrl/3.0.0-beta",
                    "RegistrationsBaseUrl",
                ][..],
                format!("{base}/registration/"),
            ),
            (
                &["PackageBaseAddress/Versioned", "PackageBaseAddress/3.0.0"][..],
                format!("{base}/flatcontainer/"),
            ),
        ] {
            assert_eq!(resolve(known), Some(id.as_str()), "{known:?}");
        }
        // 3.5.0 promises the packageType filter, which the local search does not apply.
        assert!(!resources.iter().any(|(t, _)| t.ends_with("/3.5.0")));
    }

    /// The whole index, type by type: what a client is told is a reviewed artifact.
    #[test]
    fn test_generated_service_index_resources_snapshot() {
        let generated = generate_service_index("http://nora:4000", false);
        let json: serde_json::Value = serde_json::from_str(&generated).unwrap();
        let resources: Vec<String> = json["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {}",
                    r["@type"].as_str().unwrap(),
                    r["@id"].as_str().unwrap()
                )
            })
            .collect();
        insta::assert_json_snapshot!("nuget_service_index_resources", resources);
    }

    #[test]
    fn test_generate_service_index_trailing_slash() {
        let result = generate_service_index("http://nora:4000/", false);
        // Should not produce double slashes
        assert!(!result.contains("http://nora:4000//"));
        assert!(result.contains("http://nora:4000/nuget/v3/flatcontainer/"));
    }

    #[test]
    fn test_rewrite_registration_urls_all_variants() {
        let input = r#"{"items":[{"@id":"https://api.nuget.org/v3/registration5-gz-semver2/foo/page/1.0.0/2.0.0.json"},{"@id":"https://api.nuget.org/v3/registration5-semver1/foo/index.json"},{"@id":"https://api.nuget.org/v3/registration5-gz-semver1/foo/page/1.0.0/2.0.0.json"}]}"#;
        let result = rewrite_registration_urls(input, "https://api.nuget.org", "http://nora:4000");
        assert!(!result.contains("api.nuget.org"));
        assert!(result.contains("http://nora:4000/nuget/v3/registration/foo/page/1.0.0/2.0.0.json"));
        assert!(result.contains("http://nora:4000/nuget/v3/registration/foo/index.json"));
    }

    #[test]
    fn test_rewrite_registration_urls_rewrites_flatcontainer() {
        let input = r#"{"packageContent":"https://api.nuget.org/v3-flatcontainer/foo/1.0.0/foo.1.0.0.nupkg"}"#;
        let result = rewrite_registration_urls(input, "https://api.nuget.org", "http://nora:4000");
        assert!(!result.contains("api.nuget.org/v3-flatcontainer"));
        assert!(
            result.contains("http://nora:4000/nuget/v3/flatcontainer/foo/1.0.0/foo.1.0.0.nupkg")
        );
    }

    #[test]
    fn test_rewrite_registration_urls_custom_upstream() {
        let input =
            r#"{"@id":"https://private.registry.corp/v3/registration5-gz-semver2/bar/index.json"}"#;
        let result =
            rewrite_registration_urls(input, "https://private.registry.corp", "http://nora:4000");
        assert!(!result.contains("private.registry.corp"));
        assert!(result.contains("http://nora:4000/nuget/v3/registration/bar/index.json"));
    }

    /// Deprecation fields survive URL rewriting — catalog0 @ids left as-is (#424)
    #[test]
    fn test_rewrite_preserves_deprecation_field() {
        let input = r#"{"items":[{"catalogEntry":{"@id":"https://api.nuget.org/v3/catalog0/data/2024.09.20/ef.4.1.json","version":"4.1.10311","deprecation":{"@id":"https://api.nuget.org/v3/catalog0/data/2024.09.20/ef.4.1.json#deprecation","@type":"deprecation","alternatePackage":{"@id":"https://api.nuget.org/v3/catalog0/data/2024.09.20/ef.4.1.json#deprecation/alternatePackage","@type":"alternatePackage","id":"EntityFramework","range":"[6.5.1, )"},"reasons":["Legacy"]},"packageContent":"https://api.nuget.org/v3-flatcontainer/entityframework/4.1.10311/entityframework.4.1.10311.nupkg"}}]}"#;
        let result = rewrite_registration_urls(input, "https://api.nuget.org", "http://nora:4000");
        // deprecation block preserved intact (catalog0 URLs stay as-is)
        assert!(result.contains(r#""deprecation":{""#));
        assert!(result.contains(r#""reasons":["Legacy"]"#));
        assert!(result.contains(r#""id":"EntityFramework""#));
        assert!(result.contains("https://api.nuget.org/v3/catalog0/data/2024.09.20"));
        assert!(!result.contains("nora:4000/nuget/v3/catalog0"));
        // packageContent rewritten to Nora
        assert!(result.contains("http://nora:4000/nuget/v3/flatcontainer/"));
    }

    /// Vulnerabilities array survives URL rewriting (#424)
    #[test]
    fn test_rewrite_preserves_vulnerabilities_field() {
        let input = r#"{"items":[{"catalogEntry":{"@id":"https://api.nuget.org/v3/catalog0/data/2024.01.01/log4net.1.2.10.json","version":"1.2.10","vulnerabilities":[{"advisoryUrl":"https://github.com/advisories/GHSA-2cwj-8chv-9pp9","severity":"3"},{"advisoryUrl":"https://github.com/advisories/GHSA-4f7c-pmjv-c25w","severity":"1"}],"packageContent":"https://api.nuget.org/v3-flatcontainer/log4net/1.2.10/log4net.1.2.10.nupkg"}}]}"#;
        let result = rewrite_registration_urls(input, "https://api.nuget.org", "http://nora:4000");
        // vulnerabilities array preserved intact (external advisory URLs, not upstream registry)
        assert!(result.contains(r#""vulnerabilities":[{"#));
        assert!(result.contains("GHSA-2cwj-8chv-9pp9"));
        assert!(result.contains("GHSA-4f7c-pmjv-c25w"));
        assert!(result.contains(r#""severity":"3""#));
        assert!(result.contains(r#""advisoryUrl":"https://github.com/advisories/"#));
        // packageContent rewritten to Nora
        assert!(result.contains("http://nora:4000/nuget/v3/flatcontainer/"));
    }

    #[test]
    fn test_valid_versions() {
        assert!(is_valid_version("1.0.0"));
        assert!(is_valid_version("1.0.0-alpha"));
        assert!(is_valid_version("1.0.0-beta.1"));
        assert!(is_valid_version("1.0.0+build.123"));
        assert!(is_valid_version("0.0.1-alpha"));
        assert!(is_valid_version("3.1.27"));
    }

    #[test]
    fn test_invalid_versions() {
        assert!(!is_valid_version(""));
        assert!(!is_valid_version("../evil"));
        assert!(!is_valid_version("1.0.0/../../etc/passwd"));
        assert!(!is_valid_version("foo\0bar"));
        assert!(!is_valid_version("1..0"));
        assert!(!is_valid_version("1.0.0\\evil"));
    }

    #[test]
    fn test_is_semver2_version() {
        // SemVer 2.0: dot-separated pre-release identifiers
        assert!(is_semver2_version("1.0.0-rc.1"));
        assert!(is_semver2_version("9.0.0-rc.1.24431.7"));
        assert!(is_semver2_version("1.0.0-beta.2.3"));

        // SemVer 2.0: build metadata
        assert!(is_semver2_version("1.0.0+build"));
        assert!(is_semver2_version("1.0.0-alpha+001"));

        // SemVer 1.0: simple pre-release (no dots after hyphen)
        assert!(!is_semver2_version("1.0.0-alpha"));
        assert!(!is_semver2_version("1.0.0-beta1"));
        assert!(!is_semver2_version("2.0.0-preview"));

        // Stable versions: not SemVer 2.0
        assert!(!is_semver2_version("1.0.0"));
        assert!(!is_semver2_version("13.0.3"));
    }

    #[test]
    fn test_registration_returns_gzip_content_encoding() {
        let resp = with_json_gzip(br#"{"count":1}"#.to_vec());
        let (parts, body) = resp.into_parts();
        assert_eq!(parts.status, StatusCode::OK);
        assert_eq!(
            parts.headers.get("content-encoding").map(|v| v.as_bytes()),
            Some(b"gzip".as_slice()),
        );
        assert_eq!(
            parts.headers.get("content-type").map(|v| v.as_bytes()),
            Some(b"application/json".as_slice()),
        );

        // Decompress body and verify round-trip
        use axum::body::Body;
        use flate2::read::GzDecoder;
        use std::io::Read;

        let body_bytes =
            futures::executor::block_on(axum::body::to_bytes(Body::new(body), 1 << 20)).unwrap();
        let mut decoder = GzDecoder::new(&body_bytes[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();
        assert_eq!(decompressed, r#"{"count":1}"#);
    }

    #[test]
    fn test_service_index_no_gzip() {
        let resp = with_json(br#"{"version":"3.0.0"}"#.to_vec());
        let (parts, _body) = resp.into_parts();
        assert!(
            parts.headers.get("content-encoding").is_none(),
            "service index (with_json) must NOT have Content-Encoding header"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    /// A .nuspec's record: its id, its version normalized with the labels in their own case, and
    /// its dependencies — in groups, or listed without one as a group for every framework.
    #[test]
    fn a_nuspec_record_keeps_its_id_version_and_dependencies() {
        let grouped = br#"<?xml version="1.0"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>
  <id>Corp.Lib</id><version>01.2-RC.1+sha.5</version><authors>a &amp; b</authors>
  <dependencies>
    <group targetFramework=".NETStandard2.0"><dependency id="A" version="[1.0,2.0)"/></group>
    <group targetFramework="net8.0"/>
  </dependencies>
</metadata></package>"#;
        let record = super::parse_nuspec(grouped).unwrap();
        assert_eq!(record.id, "Corp.Lib");
        assert_eq!(record.version, "1.2.0-RC.1");
        assert_eq!(record.authors, "a & b");
        assert_eq!(record.dependency_groups.len(), 2);
        assert_eq!(
            record.dependency_groups[0].target_framework,
            ".NETStandard2.0"
        );
        assert_eq!(record.dependency_groups[0].dependencies[0].id, "A");
        assert_eq!(
            record.dependency_groups[0].dependencies[0].range,
            "[1.0,2.0)"
        );
        assert!(record.dependency_groups[1].dependencies.is_empty());

        let flat = br#"<package><metadata><id>Flat</id><version>1.0.0</version>
  <dependencies><dependency id="A" version="1.0"/><dependency id="B"/></dependencies>
</metadata></package>"#;
        let record = super::parse_nuspec(flat).unwrap();
        assert_eq!(record.dependency_groups.len(), 1);
        assert_eq!(record.dependency_groups[0].target_framework, "");
        let ids: Vec<&str> = record.dependency_groups[0]
            .dependencies
            .iter()
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(ids, ["A", "B"]);

        for bad in [
            &b"<package><metadata><id>X</id></metadata></package>"[..],
            b"<package><metadata><version>1.0</version></metadata></package>",
            b"<package><metadata><id>a/b</id><version>1.0</version></metadata></package>",
            b"<package><metadata><id>X</id><version>1.0</version>",
        ] {
            assert!(
                super::parse_nuspec(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// What NuGet read from each file of `testdata/nuget/identity` (see its `expected.tsv`):
    /// `Some((id, version))`, or `None` where NuGet refused the file.
    fn nuget_reads() -> Vec<(String, Option<(String, String)>)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/nuget/identity");
        std::fs::read_to_string(dir.join("expected.tsv"))
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let (name, read) = line.split_once('\t').unwrap();
                let read = read.strip_prefix('[').map(|rest| {
                    let (id, rest) = rest.split_once("]|").unwrap();
                    let version = rest.split('|').next().unwrap();
                    (id.to_string(), version.to_string())
                });
                (name.to_string(), read)
            })
            .collect()
    }

    /// The identity NORA reads from fixture `name`: a manifest of `nuspec/`, or the manifest the
    /// archive of `nupkg/` carries.
    fn nora_reads(name: &str) -> Option<(String, String)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/nuget/identity");
        let record = if name.starts_with('z') {
            let file = std::fs::File::open(dir.join(format!("nupkg/{name}.nupkg"))).unwrap();
            super::root_nuspec(std::io::BufReader::new(file))
                .and_then(|nuspec| super::parse_nuspec(&nuspec))
        } else {
            super::parse_nuspec(&std::fs::read(dir.join(format!("nuspec/{name}.nuspec"))).unwrap())
        };
        record.ok().map(|r| (r.id, r.version))
    }

    /// A package's identity is the one NuGet reads from it (#1210): on every file NuGet was run on,
    /// NORA either refuses it or reads the same id, exactly, and the same version. Where NuGet would
    /// read another package than NORA authorizes — a second `metadata` or `id`, one in another
    /// namespace, a `\` or `%XX` in an archive entry name, a central directory that does not reach
    /// its end record — NORA refuses, also where the two happen to agree.
    #[test]
    fn a_package_identity_is_the_one_nuget_reads_or_none() {
        let reads = nuget_reads();
        assert!(reads.len() >= 64, "{}", reads.len());
        for (name, nuget) in &reads {
            if let Some(nora) = nora_reads(name) {
                assert_eq!(
                    Some(&nora),
                    nuget.as_ref(),
                    "{name}: NORA reads {nora:?}, NuGet {nuget:?}"
                );
            }
        }
        let ambiguous = [
            "04-two-metadata",
            "05-two-id",
            "06-id-other-ns",
            "18-two-version",
            "19-metadata-other-ns-first",
            "21-id-own-xmlns",
            "23-metadata-prefixed-root-default-other",
            "30-metadata-after-xmetadata-ns-same",
            "37-empty-other-metadata-first",
            "38-doctype-plain",
            "39-other-metadata-after",
            "z13-percent-slash",
            "z17-percent-ext",
            "z21-body-into-directory",
            "z22-percent-upper-ext",
            "z23-entries-more",
            "z24-zip64-neighbour",
            "40-root-undeclared-prefix",
        ];
        for name in ambiguous {
            assert!(reads.iter().any(|(n, _)| n == name), "{name}");
            assert_eq!(nora_reads(name), None, "{name}");
        }
        let plain = [
            "01-plain",
            "02-old-ns",
            "03-no-ns",
            "13-version-four",
            "20-id-attr-ns",
            "22-metadata-prefixed-default-same",
            "25-version-newline",
            "32-version-label-case",
            "z01-plain",
            "z03-sub-and-root",
            "z06-upper-ext",
            "z10-other-name",
            "z15-stored",
            "z16-local-name-differs",
        ];
        for name in plain {
            assert!(nora_reads(name).is_some(), "{name}");
        }
    }

    /// The key an imported package is stored under is its package's own (#1210), named as a client
    /// asks for it: id and normalized version in lowercase.
    #[test]
    fn a_package_key_is_the_one_a_client_asks_for() {
        assert_eq!(
            super::package_key("Corp.Lib", "01.2-RC.1+sha.5").as_deref(),
            Some("nuget/hosted/corp.lib/1.2.0-rc.1/corp.lib.1.2.0-rc.1.nupkg")
        );
        assert_eq!(super::package_key("a/b", "1.0"), None);
        assert_eq!(super::package_key("Corp.Lib", "latest"), None);
    }

    #[tokio::test]
    async fn test_nuget_disabled_returns_404() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = false;
        });
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/index.json", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_nuget_cached_nupkg() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
        });

        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                b"nupkg-data",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"nupkg-data");
    }

    #[tokio::test]
    #[doc = "No cache + unreachable upstream → 404 (not 502) since #410"]
    async fn test_nuget_unreachable_proxy() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/test-package/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// Stale cache + unreachable upstream + serve_stale=true → 200 with X-Nora-Stale header (#409)
    #[tokio::test]
    async fn test_serve_stale_version_list() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
            cfg.nuget.metadata_ttl = 0; // force TTL expiry
            cfg.nuget.serve_stale = true;
        });
        // Seed cache
        let versions = br#"{"versions":["1.0.0","2.0.0"]}"#;
        ctx.state
            .storage
            .put("nuget/flatcontainer/test-package/index.json", versions)
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/test-package/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-nora-stale").map(|v| v.as_bytes()),
            Some(b"true".as_slice())
        );
        let body = body_bytes(resp).await;
        assert!(body.starts_with(b"{\"versions\""));
    }

    /// Stale cache + unreachable upstream + serve_stale=false → 404 (#409)
    #[tokio::test]
    async fn test_serve_stale_disabled_returns_404() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
            cfg.nuget.metadata_ttl = 0;
            cfg.nuget.serve_stale = false;
        });
        // Seed cache
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/test-package/index.json",
                br#"{"versions":["1.0.0"]}"#,
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/test-package/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(resp.headers().get("x-nora-stale").is_none());
    }

    /// Uncached .nupkg + unreachable upstream → 404 (not 502) (#410)
    #[tokio::test]
    async fn test_uncached_nupkg_returns_404_not_502() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/nosuch-pkg/1.0.0/nosuch-pkg.1.0.0.nupkg",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// Stale registration index is served with URL rewriting (#409)
    #[tokio::test]
    async fn test_serve_stale_registration_index() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
            cfg.nuget.metadata_ttl = 0;
            cfg.nuget.serve_stale = true;
        });
        // Seed registration cache
        let reg_json =
            br#"{"items":[{"@id":"http://127.0.0.1:1/v3/registration/test-pkg/index.json"}]}"#;
        ctx.state
            .storage
            .put("nuget/registration/test-pkg/index.json", reg_json)
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/test-pkg/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-nora-stale").map(|v| v.as_bytes()),
            Some(b"true".as_slice())
        );
    }

    /// Trusted upstream dates and no upstream: a date is what the cache holds.
    fn trusted_without_upstream() -> crate::test_helpers::TestContext {
        create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
            cfg.server.trust_upstream_dates = true;
        })
    }

    #[tokio::test]
    async fn test_extract_nuget_publish_date_found() {
        let ctx = trusted_without_upstream();
        let storage = &ctx.state.storage;
        let meta = serde_json::json!({
            "items": [{
                "items": [{
                    "catalogEntry": {
                        "version": "6.0.0",
                        "published": "2023-11-14T10:30:00Z"
                    }
                }]
            }]
        });
        storage
            .put(
                "nuget/registration/newtonsoft.json/index.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let result = super::nuget_publish_date(&ctx.state, "newtonsoft.json", "6.0.0", true).await;
        assert!(result.is_some());
    }

    #[tokio::test]
    async fn test_extract_nuget_publish_date_version_not_found() {
        let ctx = trusted_without_upstream();
        let storage = &ctx.state.storage;
        let meta = serde_json::json!({
            "items": [{"items": [{"catalogEntry": {"version": "1.0.0", "published": "2023-01-01T00:00:00Z"}}]}]
        });
        storage
            .put(
                "nuget/registration/test/index.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        let result = super::nuget_publish_date(&ctx.state, "test", "9.9.9", true).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_extract_nuget_publish_date_no_metadata() {
        let ctx = trusted_without_upstream();

        let result = super::nuget_publish_date(&ctx.state, "nonexistent", "1.0.0", true).await;
        assert!(result.is_none());
    }

    /// Regression test for #535: pages without inline items must not abort
    /// date extraction for subsequent pages.
    #[tokio::test]
    async fn test_extract_nuget_publish_date_sparse_pages() {
        let ctx = trusted_without_upstream();
        let storage = &ctx.state.storage;
        // Page 0: non-inline (only @id, no items array).
        // Page 1: inline with the target version.
        let meta = serde_json::json!({
            "items": [
                { "@id": "https://upstream/page/0" },
                {
                    "items": [{
                        "catalogEntry": {
                            "version": "2.0.0",
                            "published": "2024-06-15T12:00:00Z"
                        }
                    }]
                }
            ]
        });
        storage
            .put(
                "nuget/registration/sparse-pkg/index.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();

        // Before #535 fix: this returned None because page 0 had no "items".
        let result = super::nuget_publish_date(&ctx.state, "sparse-pkg", "2.0.0", true).await;
        assert!(result.is_some(), "date must be found despite sparse page 0");
    }

    #[tokio::test]
    async fn test_local_search_empty_query() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        // Populate index for two packages (index.json + .nupkg)
        for id in &["packagea", "packageb"] {
            let index = serde_json::json!({"versions": ["1.0.0"]});
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{}/index.json", id),
                    serde_json::to_vec(&index).unwrap().as_slice(),
                )
                .await
                .unwrap();
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{}/1.0.0/{}.1.0.0.nupkg", id, id),
                    b"fake-nupkg",
                )
                .await
                .unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");

        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["totalHits"].as_u64().unwrap() >= 2);
        assert!(json["data"].as_array().unwrap().len() >= 2);
    }

    #[tokio::test]
    async fn test_local_search_substring_match() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        let index = serde_json::json!({"versions": ["13.0.1"]});
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/newtonsoft.json/index.json",
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                b"fake-nupkg",
            )
            .await
            .unwrap();
        ctx.state.repo_index.invalidate("nuget");

        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=Newton", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["totalHits"].as_u64().unwrap(), 1);
        assert_eq!(json["data"][0]["id"].as_str().unwrap(), "newtonsoft.json");
    }

    #[tokio::test]
    async fn test_local_search_case_insensitive() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        let index = serde_json::json!({"versions": ["13.0.1"]});
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/newtonsoft.json/index.json",
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                b"fake-nupkg",
            )
            .await
            .unwrap();
        ctx.state.repo_index.invalidate("nuget");

        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=newton", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["totalHits"].as_u64().unwrap(), 1);
    }

    #[tokio::test]
    async fn test_local_search_pagination() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        for id in &["alpha", "beta", "gamma"] {
            let index = serde_json::json!({"versions": ["1.0.0"]});
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{}/index.json", id),
                    serde_json::to_vec(&index).unwrap().as_slice(),
                )
                .await
                .unwrap();
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{}/1.0.0/{}.1.0.0.nupkg", id, id),
                    b"fake-nupkg",
                )
                .await
                .unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");

        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?skip=1&take=1", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["totalHits"].as_u64().unwrap(), 3);
        assert_eq!(json["data"].as_array().unwrap().len(), 1);
        // Sorted alphabetically: alpha, beta, gamma — skip 1 = beta
        assert_eq!(json["data"][0]["id"].as_str().unwrap(), "beta");
    }

    #[tokio::test]
    async fn test_search_response_format() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        let index = serde_json::json!({"versions": ["1.0.0", "2.0.0"]});
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/testpkg/index.json",
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        for ver in &["1.0.0", "2.0.0"] {
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/testpkg/{}/testpkg.{}.nupkg", ver, ver),
                    b"fake-nupkg",
                )
                .await
                .unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");

        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=testpkg", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        // Validate top-level structure
        assert!(json["totalHits"].is_number());
        assert!(json["data"].is_array());

        // Validate entry structure
        let entry = &json["data"][0];
        assert!(entry["id"].is_string());
        assert!(entry["version"].is_string());
        assert!(entry["versions"].is_array());
        assert_eq!(entry["version"].as_str().unwrap(), "2.0.0");
        assert_eq!(entry["versions"].as_array().unwrap().len(), 2);

        // A query that names the package by its id field finds it locally (#1330).
        for q in ["packageid:testpkg", "PackageId:%22TestPkg%22", "id:testpkg"] {
            let resp = send(&ctx.app, Method::GET, &format!("/nuget/v3/query?q={q}"), "").await;
            let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(json["data"][0]["version"], "2.0.0", "{q}: {json}");
        }
    }

    #[tokio::test]
    async fn test_local_search_sem_ver_level_filters_v2() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        // Package with SemVer 2.0 version (dot-separated pre-release)
        let index = serde_json::json!({"versions": ["1.0.0", "2.0.0-rc.1"]});
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/semver2pkg/index.json",
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/semver2pkg/1.0.0/semver2pkg.1.0.0.nupkg",
                b"fake-nupkg",
            )
            .await
            .unwrap();
        ctx.state.repo_index.invalidate("nuget");

        // Without semVerLevel → SemVer2 version hidden, only 1.0.0 visible
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=semver2pkg&prerelease=true",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entry = &json["data"][0];
        let versions = entry["versions"].as_array().unwrap();
        assert_eq!(
            versions.len(),
            1,
            "without semVerLevel, SemVer2 must be hidden"
        );
        assert_eq!(versions[0]["version"].as_str().unwrap(), "1.0.0");

        // With semVerLevel=2.0.0 → both versions visible
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=semver2pkg&prerelease=true&semVerLevel=2.0.0",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entry = &json["data"][0];
        let versions = entry["versions"].as_array().unwrap();
        assert_eq!(
            versions.len(),
            2,
            "with semVerLevel=2.0.0, SemVer2 must be visible"
        );
    }

    /// #1329: an internal name in either autocomplete term stays local, in either order of the
    /// parameters, with the other term naming a public package; public terms are forwarded.
    #[tokio::test]
    async fn an_internal_name_in_either_autocomplete_term_is_not_forwarded() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "totalHits": 0, "data": [] })),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = vec!["corp*".to_string()];
        });
        for path in [
            "/nuget/v3/autocomplete?id=public.pkg&q=corp.lib",
            "/nuget/v3/autocomplete?q=corp.lib&id=public.pkg",
            "/nuget/v3/autocomplete?id=corp.lib&q=public",
            "/nuget/v3/autocomplete?q=corp.lib",
            "/nuget/v3/autocomplete?q=public&packageType=corp.lib",
            "/nuget/v3/query?q=public&packageType=corp.lib",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let asked = upstream.received_requests().await.unwrap_or_default();
            assert!(asked.is_empty(), "{path} asked the upstream: {asked:?}");
        }
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?id=public.pkg&q=other",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let asked = upstream.received_requests().await.unwrap_or_default();
        assert_eq!(asked.len(), 1, "public terms are forwarded");
        // Only the parameters of the protocol go to the host, never a term NORA did not check.
        for path in [
            "/nuget/v3/autocomplete?id=public.pkg&semVerLevel=corp.lib&prefix=corp.lib",
            "/nuget/v3/autocomplete?q=public&extra=corp.lib",
            "/nuget/v3/query?q=public&id=corp.lib&semVerLevel=2.0.0",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
        }
        let asked = upstream.received_requests().await.unwrap_or_default();
        assert!(asked.len() >= 4, "each forwarded: {}", asked.len());
        for request in &asked {
            let query = request.url.query().unwrap_or_default();
            assert!(!query.contains("corp"), "{query}");
        }
        assert!(asked
            .last()
            .unwrap()
            .url
            .query()
            .unwrap()
            .contains("semVerLevel=2.0.0"));
    }

    /// A search names a package in the ways NuGet's search syntax allows — a field, a quoted value,
    /// one word among several — and every part of `q` that could be a package id is checked (#1330):
    /// an internal name written in any of them is answered locally and never reaches the host. That
    /// holds for a namespace pattern and for an exact reserved id, with punctuation around the name;
    /// a query of public words is still asked of the host.
    #[tokio::test]
    async fn an_internal_name_anywhere_in_q_is_not_sent_to_the_host() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "totalHits": 0, "data": [] })),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = vec!["corp*".to_string()];
            cfg.nuget.hosted_ids = vec!["acme.tools".to_string(), "kite.lib".to_string()];
        });
        let named = [
            "packageid:Kite.Lib",
            "KITE.LIB",
            "packageid:corp.lib",
            "id:corp.lib",
            "PackageId:Corp.Lib",
            "%22corp.lib%22",
            "json%20corp.lib",
            "corp.lib,json",
            "tags:x%20corp.lib",
            "(corp.lib)",
            "acme.tools",
            "acme.tools.",
            "id:acme.tools.",
            "_acme.tools",
            "acme.tools.extra",
            "my.acme.tools",
            "json%20%22acme.tools%22",
        ];
        for q in named {
            for endpoint in ["query", "autocomplete"] {
                let path = format!("/nuget/v3/{endpoint}?q={q}");
                let resp = send(&ctx.app, Method::GET, &path, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{path}");
                let asked = upstream.received_requests().await.unwrap_or_default();
                assert!(asked.is_empty(), "{path} asked the host: {asked:?}");
            }
        }
        // A `q` with more parts than are checked is not sent at all.
        let long = vec!["w"; super::Q_TERMS_MAX + 1].join("%20");
        for endpoint in ["query", "autocomplete"] {
            let path = format!("/nuget/v3/{endpoint}?q={long}");
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{endpoint}");
            let asked = upstream.received_requests().await.unwrap_or_default();
            assert!(asked.is_empty(), "a long q asked the host: {asked:?}");
        }
        // The versions form names one package: an id that is not one is not sent either.
        for id in [
            "%22corp.lib%22",
            "acme.tools.",
            "x%20acme.tools",
            "public%20pkg",
        ] {
            let path = format!("/nuget/v3/autocomplete?id={id}");
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let asked = upstream.received_requests().await.unwrap_or_default();
            assert!(asked.is_empty(), "{path} asked the host: {asked:?}");
        }
        for path in [
            "/nuget/v3/query?q=json",
            "/nuget/v3/query?q=newtonsoft.json%20packageid:serilog",
            "/nuget/v3/autocomplete?q=serilog",
            "/nuget/v3/autocomplete?id=serilog",
        ] {
            let before = upstream.received_requests().await.unwrap_or_default().len();
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let after = upstream.received_requests().await.unwrap_or_default().len();
            assert_eq!(
                after,
                before + 1,
                "{path} is a public search, asked of the host"
            );
        }
    }

    /// The parts of `q` checked are every run of id characters and every sequence of its segments;
    /// a `q` with too many of them is not split but kept local; a local search reads a leading
    /// `packageid:` or `id:` field as the id it names (#1330).
    #[test]
    fn q_terms_cover_every_id_a_query_can_hold() {
        let terms = super::q_terms("packageid:\"a.b-c\" x_y").unwrap();
        for expected in [
            "packageid:\"a.b-c\" x_y",
            "packageid",
            "a.b-c",
            "a.b",
            "b-c",
            "a",
            "b",
            "c",
            "x_y",
            "x",
            "y",
        ] {
            assert!(terms.contains(&expected), "{expected}: {terms:?}");
        }
        assert!(!terms.contains(&""), "{terms:?}");
        assert!(super::q_terms(&"a ".repeat(super::Q_TERMS_MAX + 1)).is_none());
        assert!(super::q_terms(&"a.".repeat(super::Q_TERMS_MAX + 1)).is_none());
        assert!(super::q_terms(&"a ".repeat(super::Q_TERMS_MAX)).is_some());
        assert_eq!(super::local_query("PackageId:\"Corp.Lib\""), "Corp.Lib");
        assert_eq!(super::local_query(" id:corp.lib "), "corp.lib");
        assert_eq!(super::local_query("tags:corp"), "tags:corp");
        assert_eq!(super::local_query("json"), "json");
        assert_eq!(super::local_query(" \"corp.lib\" "), "corp.lib");
    }

    /// Turning the isolation off by its own setting leaves the others: with no internal namespaces a
    /// reserved id still stays local, and without an upstream nothing is sent at all (#1330).
    #[tokio::test]
    async fn each_rule_keeps_a_name_local_on_its_own() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "totalHits": 0, "data": [] })),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = Vec::new();
            cfg.nuget.hosted_ids = vec!["acme.tools".to_string()];
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=packageid:acme.tools",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .is_empty());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=packageid:corp.lib",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            1
        );

        let offline = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        let resp = send(&offline.app, Method::GET, "/nuget/v3/query?q=json", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            1
        );
    }

    /// An empty pattern among the internal namespaces matches no absent term: the versions of a
    /// public package are still asked of the host (#1329).
    #[tokio::test]
    async fn an_empty_internal_pattern_does_not_keep_a_public_versions_request_local() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": ["1.0.0"] })),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.curation.internal_namespaces = vec!["corp*".to_string(), String::new()];
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?id=public.pkg",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            1
        );
    }

    #[test]
    fn the_host_query_carries_only_protocol_parameters_of_their_shape() {
        use super::{host_query, is_sem_ver_level, HostQuery};
        let q = |sem: Option<&'static str>, kind: Option<&'static str>| {
            host_query(&HostQuery {
                q: "json",
                id: None,
                skip: 0,
                take: 20,
                prerelease: true,
                sem_ver_level: sem,
                package_type: kind,
                framework: None,
            })
        };
        assert_eq!(
            q(Some("2.0.0"), Some("DotnetTool")),
            "q=json&skip=0&take=20&prerelease=true&semVerLevel=2.0.0&packageType=DotnetTool"
        );
        assert_eq!(
            q(Some("2.0.0&x=y"), Some("a b")),
            "q=json&skip=0&take=20&prerelease=true"
        );
        assert!(
            is_sem_ver_level("2")
                && is_sem_ver_level("1.0")
                && !is_sem_ver_level("1.0.0.0")
                && !is_sem_ver_level("")
        );
    }

    #[test]
    fn long_sem_ver_levels_and_package_type_names_of_every_allowed_character_are_kept() {
        use super::{is_package_type, is_sem_ver_level};
        assert!(is_sem_ver_level("2.0.10000"));
        assert!(is_package_type("Contoso-Extension_2.v1"));
        assert!(is_package_type(&"a".repeat(100)) && !is_package_type(&"a".repeat(101)));
        assert!(!is_package_type("a b") && !is_package_type("a&b=c"));
    }

    #[tokio::test]
    async fn test_autocomplete_no_upstream_returns_empty() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?q=Newtonsoft&take=5",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["totalHits"].as_u64().unwrap(), 0);
        assert!(json["data"].as_array().unwrap().is_empty());
    }

    /// Nothing local matches and the autocomplete host is unreachable: 503, not an empty
    /// list that says no package matches.
    #[tokio::test]
    async fn test_autocomplete_unreachable_upstream_with_nothing_local_is_503() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
            cfg.nuget.autocomplete = "http://127.0.0.1:1/autocomplete".to_string();
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?q=Newtonsoft&take=5",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_registration_page_rejects_path_traversal() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
        });

        // Path traversal in version
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/foo/page/1.0.0/../../etc/passwd.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Path traversal in package id — axum normalizes ../ so route doesn't match (404)
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/../evil/page/1.0.0/2.0.0.json",
            "",
        )
        .await;
        assert_ne!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    #[doc = "No cache + unreachable upstream → 404 (not 502) since #410"]
    async fn test_registration_page_unreachable_upstream() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/dotnet-ef/page/0.0.1-alpha/3.1.27.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// A package held locally under the id `test.pkg`, for the stale fallbacks.
    async fn seed_test_package(ctx: &crate::test_helpers::TestContext) {
        for (key, data) in [
            (
                "nuget/flatcontainer/test.pkg/1.0.0/test.pkg.1.0.0.nupkg",
                &b"nupkg"[..],
            ),
            (
                "nuget/flatcontainer/test.pkg/index.json",
                br#"{"versions":["1.0.0"]}"#,
            ),
        ] {
            ctx.state.storage.put(key, data).await.unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");
    }

    /// Search fallback adds X-Nora-Stale header when upstream is unreachable (#422)
    #[tokio::test]
    async fn test_search_fallback_has_stale_header() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.search_service = "http://127.0.0.1:1/query".to_string();
            cfg.nuget.serve_stale = true;
        });
        // What NORA holds of the query is what it answers with, marked stale.
        seed_test_package(&ctx).await;
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=test", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-nora-stale").map(|v| v.as_bytes()),
            Some(b"true".as_slice())
        );
    }

    /// Search returns 503 when serve_stale=false and upstream is down (#422)
    #[tokio::test]
    async fn test_search_serve_stale_disabled_returns_503() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.search_service = "http://127.0.0.1:1/query".to_string();
            cfg.nuget.serve_stale = false;
        });
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=test", "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().get("x-nora-stale").is_none());
    }

    /// Autocomplete fallback adds X-Nora-Stale header when upstream is unreachable (#422)
    #[tokio::test]
    async fn test_autocomplete_fallback_has_stale_header() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.autocomplete = "http://127.0.0.1:1/autocomplete".to_string();
            cfg.nuget.serve_stale = true;
        });
        // What NORA holds of the query is what it answers with, marked stale.
        seed_test_package(&ctx).await;
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/autocomplete?q=test", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-nora-stale").map(|v| v.as_bytes()),
            Some(b"true".as_slice())
        );
    }

    /// Autocomplete returns 503 when serve_stale=false and upstream is down (#422)
    #[tokio::test]
    async fn test_autocomplete_serve_stale_disabled_returns_503() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.autocomplete = "http://127.0.0.1:1/autocomplete".to_string();
            cfg.nuget.serve_stale = false;
        });
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/autocomplete?q=test", "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().get("x-nora-stale").is_none());
    }

    /// A cached .nupkg resumes: 206 for a satisfiable range, 416 once the client
    /// already holds the whole package, `Accept-Ranges` on the full 200.
    #[tokio::test]
    async fn test_nuget_nupkg_range_request() {
        use crate::test_helpers::send_with_headers;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
        });
        let nupkg = b"0123456789";
        ctx.state
            .storage
            .put("nuget/flatcontainer/rngpkg/1.0.0/rngpkg.1.0.0.nupkg", nupkg)
            .await
            .unwrap();
        let url = "/nuget/v3/flatcontainer/rngpkg/1.0.0/rngpkg.1.0.0.nupkg";

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=2-5")], "").await;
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

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=10-")], "").await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes */10"
        );

        let resp = send(&ctx.app, Method::GET, url, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(&body_bytes(resp).await[..], nupkg);
    }
}

// ── Spec conformance tests (#390) ─────────────────────────────────────
//
// Invariant: after URL rewriting, no upstream domains remain in the response.
// Uses golden fixtures from testdata/nuget/ to validate against realistic
// upstream payloads, not just synthetic test data.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod spec_conformance_tests {
    use super::*;

    /// Known upstream domains that MUST NOT appear in rewritten responses.
    const NUGET_UPSTREAM_DOMAINS: &[&str] = &[
        "api.nuget.org",
        "azuresearch-usnc.nuget.org",
        "azuresearch-ussc.nuget.org",
    ];

    /// Known URL patterns in NuGet responses that are NOT client-fetchable
    /// and intentionally left unrewritten. catalog0 URLs appear in
    /// catalogEntry.@id fields but NuGet clients never fetch them during restore.
    const NUGET_EXCLUDED_PATTERNS: &[&str] = &["/v3/catalog0/"];

    /// Assert that no upstream URLs remain in a rewritten response body,
    /// excluding known non-client-fetchable URL patterns.
    /// This is the core air-gap invariant: any leaked URL means the client
    /// tries to reach the internet and fails in air-gapped environments.
    fn assert_no_upstream_urls(body: &str, context: &str) {
        for line in body.lines() {
            if NUGET_EXCLUDED_PATTERNS.iter().any(|p| line.contains(p)) {
                continue;
            }
            for domain in NUGET_UPSTREAM_DOMAINS {
                assert!(
                    !line.contains(domain),
                    "upstream domain '{}' leaked in {} (line: {})",
                    domain,
                    context,
                    line.trim()
                );
            }
        }
    }

    /// Load a golden fixture from testdata/nuget/.
    fn load_fixture(name: &str) -> String {
        let path = format!("{}/testdata/nuget/{}", env!("CARGO_MANIFEST_DIR"), name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to load fixture {}: {}", path, e))
    }

    // ── Generated service index: air-gap invariants ──

    #[test]
    fn test_generated_service_index_no_upstream_leak() {
        let generated = generate_service_index("https://registry.airgap.local", false);
        assert_no_upstream_urls(&generated, "generated service-index");

        let json: serde_json::Value = serde_json::from_str(&generated).unwrap();
        assert!(json["resources"].is_array());
        assert!(!json["resources"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_generated_service_index_all_ids_point_to_nora() {
        let generated = generate_service_index("http://nora:4000", false);
        let json: serde_json::Value = serde_json::from_str(&generated).unwrap();
        let resources = json["resources"].as_array().unwrap();

        // Every @id must start with nora base — no exceptions (air-gap invariant)
        for res in resources {
            let id = res["@id"].as_str().unwrap();
            let res_type = res["@type"].as_str().unwrap_or("");
            assert!(
                id.starts_with("http://nora:4000/nuget/"),
                "resource @id not pointing to NORA: {} (type: {})",
                id,
                res_type
            );
        }
    }

    #[test]
    fn test_generated_service_index_snapshot() {
        let generated = generate_service_index("http://nora:4000", false);
        let json: serde_json::Value = serde_json::from_str(&generated).unwrap();

        let ids: Vec<&str> = json["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["@id"].as_str().unwrap())
            .collect();
        insta::assert_json_snapshot!("nuget_service_index_ids", ids);
    }

    #[test]
    fn test_search_response_registration_urls_rewritten() {
        let upstream_search = r#"{"totalHits":1,"data":[{"id":"Newtonsoft.Json","version":"13.0.3","registration":"https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json"}]}"#;
        let rewritten =
            rewrite_registration_urls(upstream_search, "https://api.nuget.org", "http://nora:4000");
        assert_no_upstream_urls(&rewritten, "search response rewrite");
        assert!(
            rewritten.contains("http://nora:4000/nuget/v3/registration/newtonsoft.json/index.json")
        );
    }

    #[test]
    fn test_autocomplete_response_no_leak() {
        // Autocomplete responses contain only package names, no URLs to rewrite
        let upstream =
            r#"{"totalHits":5,"data":["Newtonsoft.Json","NUnit","NLog","Nancy","Noda"]}"#;
        let rewritten =
            rewrite_registration_urls(upstream, "https://api.nuget.org", "http://nora:4000");
        assert_no_upstream_urls(&rewritten, "autocomplete response");
    }

    // ── Registration index rewrite: paginated fixture ──

    #[test]
    fn test_registration_paginated_golden_no_upstream_leak() {
        let fixture = load_fixture("registration-index-paginated.json");
        let rewritten = rewrite_registration_urls(
            &fixture,
            "https://api.nuget.org",
            "https://registry.airgap.local",
        );
        assert_no_upstream_urls(&rewritten, "registration-index-paginated rewrite");

        let json: serde_json::Value = serde_json::from_str(&rewritten).unwrap();
        assert_eq!(json["count"].as_u64().unwrap(), 2);

        // All page @id must point to NORA
        for item in json["items"].as_array().unwrap() {
            let id = item["@id"].as_str().unwrap();
            assert!(
                id.starts_with("https://registry.airgap.local/nuget/v3/registration/"),
                "page @id not rewritten: {}",
                id
            );
        }
    }

    #[test]
    fn test_registration_paginated_golden_snapshot() {
        let fixture = load_fixture("registration-index-paginated.json");
        let rewritten =
            rewrite_registration_urls(&fixture, "https://api.nuget.org", "http://nora:4000");
        let json: serde_json::Value = serde_json::from_str(&rewritten).unwrap();

        let page_ids: Vec<&str> = json["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["@id"].as_str().unwrap())
            .collect();
        insta::assert_json_snapshot!("nuget_registration_paginated_page_ids", page_ids);
    }

    // ── Registration index rewrite: inline fixture ──

    #[test]
    fn test_registration_inline_golden_no_upstream_leak() {
        let fixture = load_fixture("registration-index-inline.json");
        let rewritten =
            rewrite_registration_urls(&fixture, "https://api.nuget.org", "http://nora:4000");

        // registration5-gz-semver2 URLs must be rewritten
        assert!(!rewritten.contains("registration5-gz-semver2"));
        assert!(!rewritten.contains("registration5-semver1"));
        assert!(!rewritten.contains("registration5-gz-semver1"));

        let json: serde_json::Value = serde_json::from_str(&rewritten).unwrap();
        let page = &json["items"][0];
        let entry = &page["items"][0];

        // entry @id must be rewritten to NORA
        let entry_id = entry["@id"].as_str().unwrap();
        assert!(
            entry_id.starts_with("http://nora:4000/nuget/v3/registration/"),
            "inline entry @id not rewritten: {}",
            entry_id
        );
    }

    // ── Content-Type assertions ──

    #[tokio::test]
    async fn test_service_index_content_type_no_gzip() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::Method;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        // Generated service index — no upstream or fixture needed
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/index.json", "").await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let content_type = resp
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap_or(""))
            .unwrap_or("");
        assert!(
            content_type.contains("application/json"),
            "NuGet service index must return application/json, got: {}",
            content_type
        );

        // Service index must NOT be gzip-encoded (only registration endpoints are)
        assert!(
            resp.headers().get("content-encoding").is_none(),
            "service index must not have Content-Encoding header"
        );
    }

    #[tokio::test]
    async fn test_cached_registration_content_type_and_gzip() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::Method;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });

        let fixture = load_fixture("registration-index-inline.json");
        ctx.state
            .storage
            .put("nuget/registration/xunit/index.json", fixture.as_bytes())
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/xunit/index.json",
            "",
        )
        .await;

        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let content_type = resp
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap_or(""))
            .unwrap_or("");
        assert!(
            content_type.contains("application/json"),
            "NuGet registration index must return application/json, got: {}",
            content_type
        );

        // Registration must be gzip-encoded (RegistrationsBaseUrl/3.6.0 spec)
        let content_encoding = resp
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap_or(""))
            .unwrap_or("");
        assert_eq!(
            content_encoding, "gzip",
            "registration response must have Content-Encoding: gzip"
        );

        // Decompress and verify the rewritten body has no upstream URLs
        let body = body_bytes(resp).await;
        let mut decoder = flate2::read::GzDecoder::new(&body[..]);
        let mut decompressed = String::new();
        std::io::Read::read_to_string(&mut decoder, &mut decompressed).unwrap();
        assert_no_upstream_urls(&decompressed, "cached registration index response");
    }

    // ── Cache-Control assertions ──

    #[tokio::test]
    async fn test_nupkg_cache_control_immutable() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::Method;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
        });

        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/testpkg/1.0.0/testpkg.1.0.0.nupkg",
                b"fake-nupkg",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/testpkg/1.0.0/testpkg.1.0.0.nupkg",
            "",
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let cache_control = resp
            .headers()
            .get("cache-control")
            .map(|v| v.to_str().unwrap_or(""))
            .unwrap_or("");
        assert!(
            cache_control.contains("immutable"),
            "nupkg must have immutable cache-control, got: {}",
            cache_control
        );
    }

    /// #52 acceptance: with a cached flat-container version list + stored
    /// validators, a stale request revalidates with `If-None-Match`; on upstream
    /// 304 the cached body is served with no 200-body download. nuget.org returns
    /// validators on this endpoint, so this is a real revalidation.
    #[tokio::test]
    async fn test_nuget_revalidation_304_serves_cache_no_body_download() {
        use crate::registry::{write_validators, Validators};
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};
        use wiremock::matchers::{header_exists, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::builder().start().await;
        // Conditional request (has If-None-Match) → 304. A request WITHOUT it
        // would 404 (no other mount), so any full fetch would visibly fail.
        Mock::given(method("GET"))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(upstream.uri());
            cfg.nuget.metadata_ttl = 0; // always stale → always revalidate
            cfg.nuget.revalidate = true;
            cfg.nuget.serve_stale = false;
        });

        let key = "nuget/flatcontainer/test-package/index.json";
        ctx.state
            .storage
            .put(key, br#"{"versions":["1.0.0","2.0.0"]}"#)
            .await
            .unwrap();
        write_validators(
            &ctx.state.storage,
            key,
            &Validators {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                checked: None,
            },
        )
        .await;

        let before = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["nuget"])
            .get();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/test-package/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert!(
            String::from_utf8_lossy(&body).contains("2.0.0"),
            "must serve the cached version list"
        );

        let after = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["nuget"])
            .get();
        assert!(after > before, "a 304 revalidation must be recorded");
    }
}

/// A NuGet version is the version NuGet reads, not its spelling: clients put the normal form
/// in lowercase into flat-container URLs (`NuGetVersion.ToNormalizedString()`), so a rule or an
/// allowlist entry holds however it spells its version — `13.0` is `13.0.0`, `1.0.0.0` is
/// `1.0.0`, `2.0.0-Beta1` is `2.0.0-beta1`, build metadata does not count.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod nuget_version_curation {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream() -> MockServer {
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"NUPKG".to_vec()))
            .mount(&upstream)
            .await;
        upstream
    }

    fn write(dir: &tempfile::TempDir, file: &str, body: &str) -> String {
        let path = dir.path().join(file);
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn nupkg(id: &str, version: &str) -> String {
        format!("/nuget/v3/flatcontainer/{id}/{version}/{id}.{version}.nupkg")
    }

    #[tokio::test]
    async fn a_rule_holds_however_it_spells_its_version() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = write(
            &dir,
            "blocklist.json",
            r#"{"version": 1, "rules": [
                {"registry": "nuget", "name": "Evil.Lib", "version": "13.0", "reason": "malware"},
                {"registry": "nuget", "name": "Evil.Lib", "version": "2.0.0-Beta1+build.7", "reason": "malware"},
                {"registry": "nuget", "name": "Evil.Lib", "version": "3.0.0.0", "reason": "malware"}
            ]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });
        for version in ["13.0.0", "2.0.0-beta1", "3.0.0"] {
            let resp = send(&ctx.app, Method::GET, &nupkg("evil.lib", version), "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{version}");
        }
        for version in ["13.0.1", "2.0.0", "3.0.0.1"] {
            let resp = send(&ctx.app, Method::GET, &nupkg("evil.lib", version), "").await;
            assert_ne!(resp.status(), StatusCode::FORBIDDEN, "{version}");
        }
    }

    #[tokio::test]
    async fn an_allowlist_entry_admits_its_version_however_spelled() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let allowlist = write(
            &dir,
            "allowlist.json",
            r#"{"version": 1, "entries": [
                {"registry": "nuget", "name": "Newtonsoft.Json", "version": "13.0.1.0"},
                {"registry": "nuget", "name": "Newtonsoft.Json", "version": "14.0.0-Preview.2"}
            ]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        for version in ["13.0.1", "14.0.0-preview.2"] {
            let resp = send(
                &ctx.app,
                Method::GET,
                &nupkg("newtonsoft.json", version),
                "",
            )
            .await;
            assert_ne!(resp.status(), StatusCode::FORBIDDEN, "{version}");
        }
        let resp = send(
            &ctx.app,
            Method::GET,
            &nupkg("newtonsoft.json", "13.0.2"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

/// How a NuGet download is dated for release age and the quarantine clock. The flat-container
/// download a `dotnet restore` makes never reads the registration, so the date comes from what
/// NORA holds of it, and from the upstream registration when that does not date the version.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod nuget_release_dates {
    use crate::digest_quarantine::QuarantineMode;
    use crate::test_helpers::{
        create_test_context_with_config, put_written_days_ago, reload_curation, send,
        upstream_paths, TestContext,
    };
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ID: &str = "repro.pkg";
    const REGISTRATION: &str = "/v3/registration5-gz-semver2/repro.pkg/index.json";
    const UNLISTED: &str = "1900-01-01T00:00:00+00:00";

    fn minutes_ago(minutes: i64) -> String {
        crate::datetime::ago(minutes * 60).rfc3339()
    }

    fn leaf(version: &str, published: &str) -> serde_json::Value {
        serde_json::json!({"catalogEntry": {"version": version, "published": published}})
    }

    fn inline_page(lower: &str, upper: &str, leaves: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({"lower": lower, "upper": upper, "count": leaves.len(), "items": leaves})
    }

    /// A page the index names by its bounds only. Its `@id` is on `elsewhere`, a host that is
    /// not the configured upstream, at the path the page has there: the page is asked of the
    /// configured upstream, so `elsewhere` gets no request.
    fn remote_page(elsewhere: &str, lower: &str, upper: &str) -> serde_json::Value {
        serde_json::json!({
            "@id": format!("{elsewhere}/v3/registration5-gz-semver2/{ID}/page/{lower}/{upper}.json"),
            "lower": lower, "upper": upper, "count": 64
        })
    }

    /// A live host other than the configured upstream, which dates every version a page of it
    /// is asked about — both bounds — as old: a page fetched from it lets a new version pass.
    /// Tests count only its registration requests: wiremock hands a dropped server on to the
    /// next one started, and a background request of an earlier context may still reach it.
    async fn elsewhere() -> MockServer {
        let elsewhere = MockServer::builder().start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"/page/[^/]+/[^/]+\.json$"))
            .respond_with(|req: &wiremock::Request| {
                let bounds: Vec<&str> = req.url.path().rsplit('/').take(2).collect();
                let (upper, lower) = (bounds[0].trim_end_matches(".json"), bounds[1]);
                let page = serde_json::json!({
                    "lower": lower, "upper": upper,
                    "items": [leaf(lower, "2019-01-01T00:00:00Z"), leaf(upper, "2019-01-01T00:00:00Z")]
                });
                ResponseTemplate::new(200).set_body_string(page.to_string())
            })
            .mount(&elsewhere)
            .await;
        elsewhere
    }

    /// The prefixes a client reaches the NuGet routes by: its own and the aliases.
    const PREFIXES: [&str; 3] = ["nuget", "chocolatey", "pwsh"];

    fn registration(pages: Vec<serde_json::Value>) -> String {
        serde_json::json!({"count": pages.len(), "items": pages}).to_string()
    }

    /// An upstream whose every package is its own bytes: two versions never share a digest.
    async fn upstream() -> MockServer {
        let upstream = MockServer::builder().start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/v3-flatcontainer/[^/]+/[^/]+/[^/]+\.nupkg$"))
            .respond_with(|req: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_bytes(format!("NUPKG {}", req.url.path()))
            })
            .mount(&upstream)
            .await;
        upstream
    }

    async fn serve_registration(upstream: &MockServer, at: &str, body: String) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(upstream)
            .await;
    }

    fn context(
        upstream: &MockServer,
        trust: bool,
        customize: fn(&mut crate::config::Config),
    ) -> TestContext {
        let uri = upstream.uri();
        create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.server.trust_upstream_dates = trust;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            customize(cfg);
        })
    }

    fn quarantine_7d(cfg: &mut crate::config::Config) {
        cfg.curation.quarantine = Some(QuarantineMode::Enforce);
        cfg.curation.quarantine_ttl = Some("7d".to_string());
    }

    fn min_age_1h(cfg: &mut crate::config::Config) {
        cfg.curation.min_release_age = Some("1h".to_string());
        cfg.curation.quarantine = Some(QuarantineMode::Observe);
    }

    fn min_age_1h_quarantine_7d(cfg: &mut crate::config::Config) {
        cfg.curation.min_release_age = Some("1h".to_string());
        quarantine_7d(cfg);
    }

    /// The registration index as an earlier request cached it `days` ago.
    async fn cached_registration(ctx: &TestContext, body: &str, days: u64) {
        let key = format!("nuget/registration/{ID}/index.json");
        ctx.state.storage.put(&key, body.as_bytes()).await.unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86400);
        std::fs::File::options()
            .write(true)
            .open(std::path::Path::new(&ctx.state.config.storage.path).join(&key))
            .unwrap()
            .set_modified(then)
            .unwrap();
    }

    async fn download(ctx: &TestContext, version: &str) -> StatusCode {
        download_via(ctx, "nuget", version).await
    }

    async fn download_via(ctx: &TestContext, prefix: &str, version: &str) -> StatusCode {
        let uri = format!("/{prefix}/v3/flatcontainer/{ID}/{version}/{ID}.{version}.nupkg");
        send(&ctx.app, Method::GET, &uri, "").await.status()
    }

    async fn registration_requests(upstream: &MockServer) -> usize {
        upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.url.path().starts_with("/v3/registration5-gz-semver2/"))
            .count()
    }

    /// Without trusted dates the quarantine counts from NORA's own first sight of the bytes: a
    /// cached registration's age says when NORA last wrote a listing, not when it first fetched
    /// this package, and a month-old index would let a version first fetched now pass as mature.
    #[tokio::test]
    async fn without_trusted_dates_the_quarantine_counts_from_the_first_fetch() {
        let up = upstream().await;
        let ctx = context(&up, false, quarantine_7d);
        let listed = registration(vec![inline_page(
            "1.2.3",
            "1.2.4",
            vec![
                leaf("1.2.3", "2019-01-01T00:00:00Z"),
                leaf("1.2.4", "2019-01-02T00:00:00Z"),
            ],
        )]);
        cached_registration(&ctx, &listed, 30).await;
        for version in ["1.2.4", "1.2.5"] {
            assert_eq!(
                download(&ctx, version).await,
                StatusCode::FORBIDDEN,
                "{version}: first fetched now, held for 7d whatever the index's age"
            );
        }
    }

    /// A package cached before the quarantine recorded it is counted from now on the cache path
    /// too: without trusted dates neither the month-old registration that lists it nor the
    /// package's own age seeds first-seen.
    #[tokio::test]
    async fn a_package_cached_before_the_quarantine_saw_it_counts_from_now() {
        let up = upstream().await;
        let ctx = context(&up, false, quarantine_7d);
        let listed = registration(vec![inline_page(
            "1.2.4",
            "1.2.4",
            vec![leaf("1.2.4", "2019-01-01T00:00:00Z")],
        )]);
        cached_registration(&ctx, &listed, 30).await;
        put_written_days_ago(
            &ctx,
            &format!("nuget/flatcontainer/{ID}/1.2.4/{ID}.1.2.4.nupkg"),
            b"stored",
            30,
        )
        .await;
        assert_eq!(download(&ctx, "1.2.4").await, StatusCode::FORBIDDEN);
        assert!(
            upstream_paths(&up).await.is_empty(),
            "served from the cache"
        );
    }

    /// Without trusted dates release age is the cached registration's age for a version it
    /// lists (#513), and unknown for one it does not: a version published after the index was
    /// cached was not seen by NORA then.
    #[tokio::test]
    async fn without_trusted_dates_the_index_dates_only_the_versions_it_lists() {
        let up = upstream().await;
        let ctx = context(&up, false, quarantine_7d);
        let listed = registration(vec![inline_page(
            "1.2.3",
            "1.2.3",
            vec![leaf("1.2.3", "2019-01-01T00:00:00Z")],
        )]);
        cached_registration(&ctx, &listed, 30).await;
        let month_ago = crate::datetime::now_unix() - 30 * 86400;
        let listed = super::nuget_publish_date(&ctx.state, ID, "1.2.3", true).await;
        assert!(
            listed.is_some_and(|date| (date - month_ago).abs() < 60),
            "{listed:?}"
        );
        assert_eq!(
            super::nuget_publish_date(&ctx.state, ID, "1.2.4", true).await,
            None
        );
        assert_eq!(
            registration_requests(&up).await,
            0,
            "nothing asked upstream"
        );
    }

    /// Waits until the copy at `key` was written within the last minute and reads back: the
    /// registration handlers write a refetched document in the background, and between the file
    /// write and its pin a read is an integrity failure, not a copy.
    async fn wait_for_fresh_copy(ctx: &TestContext, key: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let fresh = ctx
                .state
                .storage
                .stat(key)
                .await
                .is_some_and(|m| m.modified as i64 >= crate::datetime::now_unix() - 60);
            if fresh && ctx.state.storage.get(key).await.is_ok() {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{key} was not rewritten"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// A refetch that rewrites a cached registration does not restart the age of a release that
    /// registration already listed (#1146). Without trusted dates a version's age is when NORA
    /// first saw it listed, as npm's is (#1140); a version the refetch adds starts at zero.
    #[tokio::test]
    async fn a_refetch_does_not_restart_the_age_of_a_listed_release() {
        let up = upstream().await;
        let cached = registration(vec![inline_page(
            "1.2.3",
            "1.2.3",
            vec![leaf("1.2.3", "2019-01-01T00:00:00Z")],
        )]);
        let fetched = registration(vec![inline_page(
            "1.2.3",
            "1.2.4",
            vec![
                leaf("1.2.3", "2019-01-01T00:00:00Z"),
                leaf("1.2.4", "2019-02-01T00:00:00Z"),
            ],
        )]);
        serve_registration(
            &up,
            &format!("/v3/registration5-gz-semver2/{ID}/index.json"),
            fetched,
        )
        .await;
        let ctx = context(&up, false, quarantine_7d);
        cached_registration(&ctx, &cached, 30).await;
        let month_ago = crate::datetime::now_unix() - 30 * 86400;

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/nuget/v3/registration/{ID}/index.json"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        wait_for_fresh_copy(&ctx, &format!("nuget/registration/{ID}/index.json")).await;

        let kept = super::nuget_publish_date(&ctx.state, ID, "1.2.3", true).await;
        assert!(
            kept.is_some_and(|d| (d - month_ago).abs() < 60),
            "a listed release restarted its age at the refetch: {kept:?}"
        );
        let added = super::nuget_publish_date(&ctx.state, ID, "1.2.4", true).await;
        assert!(
            added.is_some_and(|d| (crate::datetime::now_unix() - d).abs() < 60),
            "a release the refetch added starts at zero: {added:?}"
        );
        // The ledger sits under the internal prefix, which backup and migrate carry (#1140).
        let internal = ctx
            .state
            .storage
            .list_internal(crate::registry::npm::FIRST_SEEN_PREFIX)
            .await
            .unwrap();
        assert!(
            internal.contains(&format!(
                "{}nuget/registration/{ID}/index.json",
                crate::registry::npm::FIRST_SEEN_PREFIX
            )),
            "the ledger is not under the internal prefix: {internal:?}"
        );
    }

    /// The same on the revalidation path: a 304 rewrites the cached copy, and the age of a release
    /// it lists stays the age NORA first saw it with (#1146).
    #[tokio::test]
    async fn a_304_revalidation_does_not_restart_the_age_of_a_listed_release() {
        use crate::registry::{write_validators, Validators};
        use wiremock::matchers::header_exists;

        let up = upstream().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v3/registration5-gz-semver2/{ID}/index.json"
            )))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&up)
            .await;
        let cached = registration(vec![inline_page(
            "1.2.3",
            "1.2.3",
            vec![leaf("1.2.3", "2019-01-01T00:00:00Z")],
        )]);
        let ctx = context(&up, false, quarantine_7d);
        let key = format!("nuget/registration/{ID}/index.json");
        cached_registration(&ctx, &cached, 30).await;
        write_validators(
            &ctx.state.storage,
            &key,
            &Validators {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                checked: None,
            },
        )
        .await;
        let month_ago = crate::datetime::now_unix() - 30 * 86400;

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/nuget/v3/registration/{ID}/index.json"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(registration_requests(&up).await, 1, "revalidated upstream");
        wait_for_fresh_copy(&ctx, &key).await;

        let kept = super::nuget_publish_date(&ctx.state, ID, "1.2.3", true).await;
        assert!(
            kept.is_some_and(|d| (d - month_ago).abs() < 60),
            "a 304 restarted the age of a listed release: {kept:?}"
        );
    }

    /// A refetched registration page keeps the age of a release it lists (#1146): the index names
    /// the page by its bounds only, so the release's age is the page's, and it is when NORA first
    /// saw the release listed, not when the page was last written.
    #[tokio::test]
    async fn a_refetched_registration_page_keeps_the_age_of_a_listed_release() {
        let up = upstream().await;
        let page_path = format!("/v3/registration5-gz-semver2/{ID}/page/1.2.3/1.2.4.json");
        let fetched = serde_json::json!({"count": 2, "items": [
            leaf("1.2.3", "2019-01-01T00:00:00Z"),
            leaf("1.2.4", "2019-02-01T00:00:00Z"),
        ]})
        .to_string();
        serve_registration(&up, &page_path, fetched).await;
        let ctx = context(&up, false, quarantine_7d);
        let index = registration(vec![
            serde_json::json!({"lower": "1.2.3", "upper": "1.2.4", "count": 2}),
        ]);
        cached_registration(&ctx, &index, 1).await;
        let cached_page = serde_json::json!({"count": 1, "items": [
            leaf("1.2.3", "2019-01-01T00:00:00Z"),
        ]})
        .to_string();
        let page_key = format!("nuget/registration/{ID}/page/1.2.3/1.2.4.json");
        put_written_days_ago(&ctx, &page_key, cached_page.as_bytes(), 30).await;
        let month_ago = crate::datetime::now_unix() - 30 * 86400;

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/nuget/v3/registration/{ID}/page/1.2.3/1.2.4.json"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        wait_for_fresh_copy(&ctx, &page_key).await;

        let kept = super::nuget_publish_date(&ctx.state, ID, "1.2.3", true).await;
        assert!(
            kept.is_some_and(|d| (d - month_ago).abs() < 60),
            "a refetched page restarted the age of a listed release: {kept:?}"
        );
        let added = super::nuget_publish_date(&ctx.state, ID, "1.2.4", true).await;
        assert!(
            added.is_some_and(|d| (crate::datetime::now_unix() - d).abs() < 60),
            "a release the refetched page added starts at zero: {added:?}"
        );
    }

    /// Release age without trusted dates is NORA's own: a version the registration listed when
    /// NORA cached it minutes ago is minutes old, one it did not list is undated and left to the
    /// quarantine.
    #[tokio::test]
    async fn without_trusted_dates_release_age_is_the_listing_age() {
        let up = upstream().await;
        let ctx = context(&up, false, min_age_1h);
        let listed = registration(vec![inline_page(
            "1.2.3",
            "1.2.3",
            vec![leaf("1.2.3", "2019-01-01T00:00:00Z")],
        )]);
        cached_registration(&ctx, &listed, 0).await;
        assert_eq!(
            download(&ctx, "1.2.3").await,
            StatusCode::FORBIDDEN,
            "listed when NORA cached it just now"
        );
        assert_eq!(download(&ctx, "1.2.4").await, StatusCode::OK, "undated");
    }

    /// With trusted dates a version the cache has no date for is dated by the upstream
    /// registration: `dotnet restore` reads only the flat container, so a package published
    /// minutes ago would otherwise pass `min_release_age` undated.
    #[tokio::test]
    async fn an_undated_version_is_dated_by_the_upstream_registration() {
        let up = upstream().await;
        serve_registration(
            &up,
            REGISTRATION,
            registration(vec![inline_page(
                "1.0.0",
                "2.0.0",
                vec![
                    leaf("1.0.0", "2019-01-01T00:00:00Z"),
                    leaf("2.0.0", &minutes_ago(10)),
                ],
            )]),
        )
        .await;
        let ctx = context(&up, true, min_age_1h);
        assert_eq!(
            download(&ctx, "2.0.0").await,
            StatusCode::FORBIDDEN,
            "published 10 minutes ago, younger than 1h"
        );
        assert_eq!(download(&ctx, "1.0.0").await, StatusCode::OK);
    }

    /// A release-age rule of NuGet's own reads the date as the global one does: without a
    /// global rule or a quarantine, the upstream registration still dates the version.
    #[tokio::test]
    async fn a_release_age_rule_of_nuget_alone_asks_the_upstream_for_the_date() {
        let up = upstream().await;
        serve_registration(
            &up,
            REGISTRATION,
            registration(vec![inline_page(
                "1.0.0",
                "2.0.0",
                vec![
                    leaf("1.0.0", "2019-01-01T00:00:00Z"),
                    leaf("2.0.0", &minutes_ago(10)),
                ],
            )]),
        )
        .await;
        let ctx = context(&up, true, |cfg| {
            cfg.curation.nuget.min_release_age = Some("1h".to_string());
        });
        assert_eq!(
            download(&ctx, "2.0.0").await,
            StatusCode::FORBIDDEN,
            "published 10 minutes ago, younger than NuGet's 1h"
        );
        assert_eq!(download(&ctx, "1.0.0").await, StatusCode::OK);
    }

    /// A cached registration that predates the version does not date it either: the
    /// upstream one, which lists it, does.
    #[tokio::test]
    async fn a_version_newer_than_the_cached_registration_is_dated_by_the_upstream() {
        let up = upstream().await;
        serve_registration(
            &up,
            REGISTRATION,
            registration(vec![inline_page(
                "1.0.0",
                "2.0.0",
                vec![
                    leaf("1.0.0", "2019-01-01T00:00:00Z"),
                    leaf("2.0.0", &minutes_ago(10)),
                ],
            )]),
        )
        .await;
        let ctx = context(&up, true, min_age_1h);
        let stale = registration(vec![inline_page(
            "1.0.0",
            "1.0.0",
            vec![leaf("1.0.0", "2019-01-01T00:00:00Z")],
        )]);
        cached_registration(&ctx, &stale, 1).await;
        assert_eq!(download(&ctx, "2.0.0").await, StatusCode::FORBIDDEN);
        assert_eq!(download(&ctx, "1.0.0").await, StatusCode::OK);
    }

    /// Past 128 versions the registration index carries only page bounds: the version's date
    /// is on the page whose range holds it, its bounds included.
    #[tokio::test]
    async fn a_version_on_a_page_the_index_does_not_inline_is_dated_by_that_page() {
        let up = upstream().await;
        let elsewhere = elsewhere().await;
        serve_registration(
            &up,
            REGISTRATION,
            registration(vec![
                remote_page(&elsewhere.uri(), "1.0.0", "1.0.128"),
                remote_page(&elsewhere.uri(), "1.0.129", "1.0.140"),
            ]),
        )
        .await;
        serve_registration(
            &up,
            "/v3/registration5-gz-semver2/repro.pkg/page/1.0.129/1.0.140.json",
            serde_json::json!({
                "lower": "1.0.129", "upper": "1.0.140", "count": 3,
                "items": [
                    leaf("1.0.129", &minutes_ago(10)),
                    leaf("1.0.130", "2019-01-01T00:00:00Z"),
                    leaf("1.0.140", &minutes_ago(10))
                ]
            })
            .to_string(),
        )
        .await;
        let ctx = context(&up, true, min_age_1h);
        assert_eq!(
            download(&ctx, "1.0.129").await,
            StatusCode::FORBIDDEN,
            "lower bound"
        );
        assert_eq!(download(&ctx, "1.0.130").await, StatusCode::OK);
        assert_eq!(
            download(&ctx, "1.0.140").await,
            StatusCode::FORBIDDEN,
            "upper bound"
        );
        let pages: Vec<String> = up
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .filter(|p| p.contains("/page/"))
            .collect();
        assert!(
            pages
                .iter()
                .all(|p| p.ends_with("/page/1.0.129/1.0.140.json")),
            "only the page whose range holds the version is asked for: {pages:?}"
        );
        assert_eq!(registration_requests(&elsewhere).await, 0);
    }

    /// A page holds the versions from its lower bound to its upper bound, both included; a
    /// version outside every page's range — a pre-release between two pages too — is on none.
    #[test]
    fn a_page_holds_the_versions_between_its_bounds_inclusive() {
        use super::{registered, Registered};
        let index = registration(vec![
            remote_page("https://elsewhere.example", "1.0.0", "1.0.128"),
            remote_page("https://elsewhere.example", "1.0.129", "1.0.140"),
        ]);
        let on = |lower: &str, upper: &str| Registered::OnPage {
            lower: lower.to_string(),
            upper: upper.to_string(),
        };
        for (version, want) in [
            ("0.9.9", Registered::Absent),
            ("1.0.0", on("1.0.0", "1.0.128")),
            ("1.0.64", on("1.0.0", "1.0.128")),
            ("1.0.128", on("1.0.0", "1.0.128")),
            ("1.0.129-beta", Registered::Absent),
            ("1.0.129", on("1.0.129", "1.0.140")),
            ("1.0.140-rc.1", on("1.0.129", "1.0.140")),
            ("1.0.140", on("1.0.129", "1.0.140")),
            ("1.0.140.1", Registered::Absent),
            ("1.0.141", Registered::Absent),
        ] {
            assert_eq!(registered(index.as_bytes(), version), want, "{version}");
        }
    }

    /// NuGet publishes an unlisted version as `1900-01-01`: that marks the date unknown, it
    /// does not make the version 126 years old, nor as old as the cached document carrying the
    /// marker — the index or the page that lists it.
    #[tokio::test]
    async fn the_unlisted_marker_does_not_date_a_version() {
        let leaves = || {
            vec![
                leaf("0.9.0", "2019-01-01T00:00:00Z"),
                leaf("1.0.0", UNLISTED),
            ]
        };
        for on_page in [false, true] {
            let up = upstream().await;
            let elsewhere = elsewhere().await;
            let ctx = context(&up, true, min_age_1h_quarantine_7d);
            if on_page {
                let index = registration(vec![remote_page(&elsewhere.uri(), "0.9.0", "1.0.0")]);
                cached_registration(&ctx, &index, 30).await;
                let page =
                    serde_json::json!({"lower": "0.9.0", "upper": "1.0.0", "items": leaves()});
                put_written_days_ago(
                    &ctx,
                    &format!("nuget/registration/{ID}/page/0.9.0/1.0.0.json"),
                    page.to_string().as_bytes(),
                    30,
                )
                .await;
            } else {
                let index = registration(vec![inline_page("0.9.0", "1.0.0", leaves())]);
                cached_registration(&ctx, &index, 30).await;
            }
            assert_eq!(
                download(&ctx, "1.0.0").await,
                StatusCode::FORBIDDEN,
                "on a page: {on_page}; an undated version is held on NORA's own clock"
            );
            assert_eq!(
                download(&ctx, "0.9.0").await,
                StatusCode::OK,
                "on a page: {on_page}"
            );
            assert_eq!(registration_requests(&up).await, 0, "on a page: {on_page}");
            assert_eq!(
                registration_requests(&elsewhere).await,
                0,
                "on a page: {on_page}"
            );
        }
    }

    /// A package NORA already stores asks the upstream for no date, whatever case the client
    /// spells its path in and whichever prefix it comes by: its digest is recorded, and a cache
    /// hit does not pay an upstream round-trip.
    #[tokio::test]
    async fn a_stored_package_asks_the_upstream_for_no_date() {
        let up = upstream().await;
        let ctx = context(&up, true, min_age_1h);
        for version in ["3.0.0", "3.0.1-beta"] {
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{ID}/{version}/{ID}.{version}.nupkg"),
                    b"stored",
                )
                .await
                .unwrap();
        }
        for uri in [
            "/nuget/v3/flatcontainer/repro.pkg/3.0.0/repro.pkg.3.0.0.nupkg",
            "/nuget/v3/flatcontainer/Repro.Pkg/3.0.0/Repro.Pkg.3.0.0.nupkg",
            "/nuget/v3/flatcontainer/repro.pkg/3.0.0/REPRO.PKG.3.0.0.NUPKG",
            "/nuget/v3/flatcontainer/Repro.Pkg/3.0.1-Beta/Repro.Pkg.3.0.1-Beta.nupkg",
            "/chocolatey/v3/flatcontainer/Repro.Pkg/3.0.0/Repro.Pkg.3.0.0.nupkg",
            "/pwsh/v3/flatcontainer/REPRO.PKG/3.0.1-BETA/repro.pkg.3.0.1-beta.nupkg",
        ] {
            assert_eq!(
                send(&ctx.app, Method::GET, uri, "").await.status(),
                StatusCode::OK,
                "{uri}"
            );
            assert_eq!(registration_requests(&up).await, 0, "{uri}");
        }
        assert!(
            upstream_paths(&up).await.is_empty(),
            "served from the cache"
        );
    }

    /// With trusted dates the quarantine takes the release date too (#750): a version published
    /// years ago is not held as new to this mirror, also when only the upstream dates it.
    #[tokio::test]
    async fn with_trusted_dates_an_old_version_matures_in_the_quarantine() {
        let up = upstream().await;
        serve_registration(
            &up,
            REGISTRATION,
            registration(vec![inline_page(
                "1.0.0",
                "2.0.0",
                vec![
                    leaf("1.0.0", "2019-01-01T00:00:00Z"),
                    leaf("2.0.0", &minutes_ago(10)),
                ],
            )]),
        )
        .await;
        let ctx = context(&up, true, quarantine_7d);
        assert_eq!(download(&ctx, "1.0.0").await, StatusCode::OK);
        assert_eq!(download(&ctx, "2.0.0").await, StatusCode::FORBIDDEN);
    }

    /// Nothing reads a date without a release-age rule or the quarantine: the upstream is not
    /// asked for one.
    #[tokio::test]
    async fn no_date_is_asked_for_when_nothing_reads_it() {
        let up = upstream().await;
        let uri = up.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.server.trust_upstream_dates = true;
        });
        assert_eq!(download(&ctx, "4.0.0").await, StatusCode::OK);
        assert_eq!(registration_requests(&up).await, 0);
    }

    /// A release-age rule a reload brings in asks the upstream for the date from then on: the
    /// engine the reload installs is what curation decides with, not the configuration NORA
    /// started with — the global rule and NuGet's own alike.
    #[tokio::test]
    async fn a_release_age_rule_a_reload_brings_in_asks_the_upstream_for_the_date() {
        let rules: [(&str, fn(&mut crate::config::Config)); 2] = [
            ("global", min_age_1h),
            ("NuGet's own", |cfg| {
                cfg.curation.nuget.min_release_age = Some("1h".to_string());
                cfg.curation.quarantine = Some(QuarantineMode::Observe);
            }),
        ];
        for (rule, add) in rules {
            let up = upstream().await;
            serve_registration(
                &up,
                REGISTRATION,
                registration(vec![inline_page(
                    "1.0.0",
                    "2.0.0",
                    vec![
                        leaf("1.0.0", "2019-01-01T00:00:00Z"),
                        leaf("2.0.0", &minutes_ago(10)),
                    ],
                )]),
            )
            .await;
            let ctx = context(&up, true, |_| {});
            reload_curation(&ctx, add);
            assert_eq!(
                download(&ctx, "2.0.0").await,
                StatusCode::FORBIDDEN,
                "{rule}: published 10 minutes ago, younger than 1h"
            );
            assert_eq!(download(&ctx, "1.0.0").await, StatusCode::OK, "{rule}");
        }
    }

    /// A quarantine switched off reads no date, and neither does a release-age rule while
    /// curation is off: the upstream is not asked for one. NuGet's own `off` overrides a global
    /// quarantine.
    #[tokio::test]
    async fn a_policy_switched_off_asks_for_no_date() {
        let switched_off: [(&str, fn(&mut crate::config::Config)); 3] = [
            ("quarantine off", |cfg| {
                cfg.curation.quarantine = Some(QuarantineMode::Off);
            }),
            ("NuGet's quarantine off", |cfg| {
                cfg.curation.quarantine = Some(QuarantineMode::Enforce);
                cfg.curation.nuget.quarantine = Some(QuarantineMode::Off);
            }),
            ("curation off", |cfg| {
                cfg.curation.mode = crate::config::CurationMode::Off;
                cfg.curation.min_release_age = Some("1h".to_string());
                cfg.curation.nuget.min_release_age = Some("1h".to_string());
            }),
        ];
        for (policy, customize) in switched_off {
            let up = upstream().await;
            let ctx = context(&up, true, customize);
            assert_eq!(download(&ctx, "4.0.0").await, StatusCode::OK, "{policy}");
            assert_eq!(registration_requests(&up).await, 0, "{policy}");
        }
    }

    /// The date is asked of the configured upstream only: with the upstream switched off —
    /// absent or blank — no request leaves NORA for a date, the public default host included.
    #[tokio::test]
    async fn the_date_is_asked_of_the_configured_upstream_only() {
        use crate::test_helpers::{create_test_context_with_egress_proxy, EgressRecorder};
        for proxy in [None, Some("  ".to_string())] {
            let recorder = EgressRecorder::start().await;
            let switched_off = proxy.clone();
            let ctx = create_test_context_with_egress_proxy(&recorder.url, move |cfg| {
                cfg.nuget.enabled = true;
                cfg.nuget.proxy = switched_off;
                cfg.nuget.metadata_proxy_timeout = 2;
                cfg.server.trust_upstream_dates = true;
                cfg.circuit_breaker.enabled = true;
                min_age_1h_quarantine_7d(cfg);
            });
            assert_eq!(
                download(&ctx, "1.0.0").await,
                StatusCode::NOT_FOUND,
                "{proxy:?}"
            );
            // The breaker is asked before every upstream request; the recorder sees any request.
            assert!(
                ctx.state.circuit_breaker.keys().is_empty(),
                "{proxy:?}: {:?}",
                ctx.state.circuit_breaker.keys()
            );
            assert!(
                recorder.seen().await.is_empty(),
                "{proxy:?}: {:?}",
                recorder.seen().await
            );
        }
    }

    /// What a registration document says of a version, decided from the document alone: the
    /// version's own leaf dates it, on whichever inline page lists it — the first, a later one,
    /// the last — and never a leaf whose version merely begins with it; a version within the
    /// bounds of a page the index does not inline, both bounds included, is on that page; the
    /// unlisted marker dates nothing. Versions compare as NuGet compares them: case, a missing
    /// trailing zero and build metadata do not count.
    #[test]
    fn a_registration_document_dates_a_version_by_its_own_leaf() {
        use super::{registered, Registered};
        const Y2019: &str = "2019-01-01T00:00:00Z";
        const Y2023: &str = "2023-01-01T00:00:00Z";
        const Y2024: &str = "2024-01-01T00:00:00Z";
        const MID2024: &str = "2024-06-01T00:00:00Z";
        const Y2025: &str = "2025-01-01T00:00:00Z";
        let y2019 = || Registered::Listed(Some(1_546_300_800));
        let y2023 = || Registered::Listed(Some(1_672_531_200));
        let y2024 = || Registered::Listed(Some(1_704_067_200));
        let mid2024 = || Registered::Listed(Some(1_717_200_000));
        let y2025 = || Registered::Listed(Some(1_735_689_600));
        let unlisted = || Registered::Listed(None);
        let on = |lower: &str, upper: &str| Registered::OnPage {
            lower: lower.to_string(),
            upper: upper.to_string(),
        };
        let index = registration(vec![
            inline_page(
                "1.0.0",
                "1.0.10",
                vec![
                    leaf("1.0.10", Y2019),
                    leaf("1.0.1", MID2024),
                    leaf("1.0.1-beta", Y2023),
                    leaf("1.0.0", Y2024),
                ],
            ),
            inline_page(
                "2.0.0",
                "2.0.5",
                vec![leaf("2.0.0", Y2025), leaf("2.0.5-RC.1", Y2023)],
            ),
            remote_page("https://elsewhere.example", "3.0.0", "3.0.9"),
            inline_page("4.0.0", "4.0.0", vec![leaf("4.0.0", UNLISTED)]),
            inline_page("5.0.0", "5.0.0", vec![leaf("5.0.0", Y2024)]),
        ]);
        let page = serde_json::json!({
            "lower": "3.0.0", "upper": "3.0.9",
            "items": [
                leaf("3.0.0", UNLISTED),
                leaf("3.0.1-beta", Y2019),
                leaf("3.0.1", Y2023),
                leaf("3.0.9", Y2025)
            ]
        })
        .to_string();
        for (doc, version, want) in [
            (&index, "1.0.1", mid2024()),
            (&index, "1.0.1-beta", y2023()),
            (&index, "1.0.1-BETA", y2023()),
            (&index, "1.0", y2024()),
            (&index, "1.0.0+build", y2024()),
            (&index, "1.0.10", y2019()),
            (&index, "1.0.2", Registered::Absent),
            (&index, "2.0.0", y2025()),
            (&index, "2.0.5-rc.1", y2023()),
            (&index, "2.0.5", Registered::Absent),
            (&index, "2.9.9", Registered::Absent),
            (&index, "3.0.0", on("3.0.0", "3.0.9")),
            (&index, "3.0.1", on("3.0.0", "3.0.9")),
            (&index, "3.0.9", on("3.0.0", "3.0.9")),
            (&index, "3.0.9.1", Registered::Absent),
            (&index, "4.0.0", unlisted()),
            (&index, "5.0.0", y2024()),
            (&index, "5.0", y2024()),
            (&index, "5.0.0-alpha", Registered::Absent),
            (&page, "3.0.0", unlisted()),
            (&page, "3.0.1", y2023()),
            (&page, "3.0.1-beta", y2019()),
            (&page, "3.0.9", y2025()),
            (&page, "3.0.2", Registered::Absent),
            (&page, "3.0", unlisted()),
        ] {
            assert_eq!(registered(doc.as_bytes(), version), want, "{version}");
        }
    }

    /// The upstream index dates a version on whichever of its inline pages lists it, through
    /// every prefix a client comes by: one on the second page, published minutes ago, is held.
    #[tokio::test]
    async fn a_version_on_a_later_inline_page_of_the_upstream_index_is_dated() {
        for prefix in PREFIXES {
            let up = upstream().await;
            serve_registration(
                &up,
                REGISTRATION,
                registration(vec![
                    inline_page(
                        "1.0.0",
                        "1.0.0",
                        vec![leaf("1.0.0", "2019-01-01T00:00:00Z")],
                    ),
                    inline_page("2.0.0", "2.0.0", vec![leaf("2.0.0", &minutes_ago(10))]),
                ]),
            )
            .await;
            let ctx = context(&up, true, min_age_1h);
            assert_eq!(
                download_via(&ctx, prefix, "2.0.0").await,
                StatusCode::FORBIDDEN,
                "{prefix}: on the second page, published 10 minutes ago"
            );
            assert_eq!(
                download_via(&ctx, prefix, "1.0.0").await,
                StatusCode::OK,
                "{prefix}"
            );
        }
    }

    /// A version is dated by its own leaf, not one whose version begins with it: listed after
    /// a 2019 `1.0.10` and a 2019 `1.0.1-beta`, a `1.0.1` published minutes ago is held.
    #[tokio::test]
    async fn a_version_is_not_dated_by_one_it_prefixes() {
        for prefix in PREFIXES {
            let up = upstream().await;
            serve_registration(
                &up,
                REGISTRATION,
                registration(vec![inline_page(
                    "1.0.1-beta",
                    "1.0.10",
                    vec![
                        leaf("1.0.10", "2019-01-01T00:00:00Z"),
                        leaf("1.0.1-beta", "2019-01-01T00:00:00Z"),
                        leaf("1.0.1", &minutes_ago(10)),
                    ],
                )]),
            )
            .await;
            let ctx = context(&up, true, min_age_1h);
            assert_eq!(
                download_via(&ctx, prefix, "1.0.1").await,
                StatusCode::FORBIDDEN,
                "{prefix}: 1.0.1 is not 1.0.10 nor 1.0.1-beta"
            );
            assert_eq!(
                download_via(&ctx, prefix, "1.0.10").await,
                StatusCode::OK,
                "{prefix}"
            );
        }
    }

    /// The page a version is on is asked of the configured upstream, never of the host the
    /// upstream index names in the page's `@id`: that host, live and dating the version as
    /// old, gets no request, and the version published minutes ago is held.
    #[tokio::test]
    async fn the_page_is_asked_of_the_configured_upstream_not_the_index_s_at_id() {
        for prefix in PREFIXES {
            let up = upstream().await;
            let elsewhere = elsewhere().await;
            serve_registration(
                &up,
                REGISTRATION,
                registration(vec![remote_page(&elsewhere.uri(), "1.0.129", "1.0.140")]),
            )
            .await;
            serve_registration(
                &up,
                "/v3/registration5-gz-semver2/repro.pkg/page/1.0.129/1.0.140.json",
                serde_json::json!({
                    "lower": "1.0.129", "upper": "1.0.140",
                    "items": [leaf("1.0.129", &minutes_ago(10))]
                })
                .to_string(),
            )
            .await;
            let ctx = context(&up, true, min_age_1h);
            assert_eq!(
                download_via(&ctx, prefix, "1.0.129").await,
                StatusCode::FORBIDDEN,
                "{prefix}"
            );
            assert_eq!(
                registration_requests(&elsewhere).await,
                0,
                "{prefix}: the host of the page's @id was asked"
            );
        }
    }

    /// The URL a registration document is asked at is built from the configured upstream
    /// alone, with a package id and versions as its only segments: a segment that would leave
    /// the registration path or the host — a slash, `..`, a query, a scheme — names no URL.
    #[test]
    fn a_registration_document_is_asked_of_the_configured_upstream_only() {
        use super::{registration_url, RegistrationDoc};
        const UP: &str = "https://feed.internal";
        let page = |lower, upper| RegistrationDoc::Page { lower, upper };
        let base = "https://feed.internal/v3/registration5-gz-semver2/repro.pkg";
        for (upstream, id, doc, want) in [
            (
                UP,
                ID,
                RegistrationDoc::Index,
                Some(format!("{base}/index.json")),
            ),
            (
                "https://feed.internal/",
                ID,
                RegistrationDoc::Index,
                Some(format!("{base}/index.json")),
            ),
            (
                UP,
                ID,
                page("1.0.0", "2.0.0-rc.1+b"),
                Some(format!("{base}/page/1.0.0/2.0.0-rc.1+b.json")),
            ),
            (UP, "a/b", RegistrationDoc::Index, None),
            (UP, "..", RegistrationDoc::Index, None),
            (UP, "x?y", RegistrationDoc::Index, None),
            (UP, "", RegistrationDoc::Index, None),
            (UP, ID, page("1.0.0", "https://elsewhere.example/x"), None),
            (UP, ID, page("../../x", "2.0.0"), None),
            (UP, ID, page("1.0.0", "2.0.0?at=elsewhere"), None),
            (UP, ID, page("1.0.0", "2.0.0#x"), None),
            (UP, ID, page("1.0.0", "2.0.0\\x"), None),
            (UP, ID, page("", "2.0.0"), None),
            (UP, ID, page("1.0.0", "@elsewhere.example"), None),
        ] {
            let url = registration_url(upstream, id, doc);
            assert_eq!(url, want, "{upstream} {id} {doc:?}");
            if let Some(url) = url {
                assert!(url.starts_with("https://feed.internal/v3/registration5-gz-semver2/"));
            }
        }
    }

    #[test]
    fn nuget_versions_order_as_nuget_orders_them() {
        use super::nuget_version_order;
        use std::cmp::Ordering::{Equal, Greater, Less};
        for (a, b, want) in [
            ("1.0.0", "1.0.0", Equal),
            ("1.0", "1.0.0.0", Equal),
            ("1.0.0+build", "1.0.0", Equal),
            ("1.0.0-Beta", "1.0.0-beta", Equal),
            ("1.0.9", "1.0.10", Less),
            ("1.0.0.1", "1.0.0", Greater),
            ("1.0.0-alpha", "1.0.0", Less),
            ("1.0.0-alpha", "1.0.0-alpha.1", Less),
            ("1.0.0-alpha.2", "1.0.0-alpha.10", Less),
            ("1.0.0-2", "1.0.0-alpha", Less),
            ("1.0.0-beta", "1.0.0-alpha", Greater),
            ("2.0.0", "10.0.0", Less),
        ] {
            assert_eq!(nuget_version_order(a, b), Some(want), "{a} vs {b}");
        }
        assert_eq!(nuget_version_order("not.a.version.x", "1.0.0"), None);
    }
}

#[cfg(test)]
mod url_fold {
    //! A name or version holding a byte the upstream URL drops or cuts at (`%09`, `%0A`, `%0D`,
    //! `%3F`, `%23`) is refused by this handler with a 400 before curation, storage or the upstream
    //! sees it, and the upstream is never asked. Legitimate names of the format still reach it.
    use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};

    fn nuget_proxy(cfg: &mut crate::config::Config, up: &str) {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = Some(up.to_string());
    }

    #[tokio::test]
    async fn id_or_file_with_a_smuggled_byte_is_refused() {
        let mut uris = Vec::new();
        for s in SMUGGLED {
            uris.push(format!(
                "/nuget/v3/flatcontainer/ev{s}il/1.0.0/evil.1.0.0.nupkg"
            ));
            uris.push(format!(
                "/nuget/v3/flatcontainer/evil/1.0.0{s}/evil.1.0.0.nupkg"
            ));
            uris.push(format!(
                "/nuget/v3/flatcontainer/evil/1.0.0/ev{s}il.1.0.0.nupkg"
            ));
        }
        assert_refused("nuget", &uris, nuget_proxy).await;
    }

    #[tokio::test]
    async fn legitimate_id_still_reaches_upstream() {
        assert_served_upstream(
            "nuget",
            "/nuget/v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
            nuget_proxy,
        )
        .await;
    }

    /// Both normalized spellings of every version the measured NuGet corpus
    /// (`NuGet.Versioning` 6.14.0, `testdata/nuget/versions/normal-forms.tsv`) accepts are
    /// versions a client puts in a flatcontainer path: none may be refused.
    #[test]
    fn every_corpus_normal_form_is_accepted() {
        let corpus = include_str!("../../testdata/nuget/versions/normal-forms.tsv");
        let refused: Vec<&str> = corpus
            .lines()
            .filter(|line| !line.starts_with('#') && !line.contains("INVALID"))
            .flat_map(|line| line.split('\t').skip(1))
            .filter(|version| !super::is_valid_version(version))
            .collect();
        assert!(
            refused.is_empty(),
            "legitimate versions refused: {refused:?}"
        );
    }
}

/// Search and autocomplete go to their own hosts (`nuget.search_service`, `nuget.autocomplete`,
/// for nuget.org not `api.nuget.org`), so each reports to the breaker of that host, not to the
/// one restore goes through: a failing search host does not stop restore from a healthy
/// package source, and the reverse.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod search_breaker {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{Method, StatusCode};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A NuGet proxy on `source` (package source) and `search` (search and autocomplete
    /// host), with the breaker on and slow to close.
    fn ctx(source: String, search: String) -> TestContext {
        let autocomplete = format!("{search}/autocomplete");
        ctx_with(source, format!("{search}/query"), autocomplete)
    }

    /// The same with search and autocomplete on hosts of their own.
    fn ctx_with(source: String, search: String, autocomplete: String) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(source);
            cfg.nuget.search_service = search;
            cfg.nuget.autocomplete = autocomplete;
            cfg.nuget.serve_stale = true;
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.reset_timeout = 3600;
        })
    }

    async fn answering(status: u16) -> MockServer {
        let server = MockServer::builder().start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(serde_json::json!({ "versions": ["1.0.0"], "data": [] })),
            )
            .mount(&server)
            .await;
        server
    }

    async fn status(ctx: &TestContext, path: &str) -> StatusCode {
        send(&ctx.app, Method::GET, path, "").await.status()
    }

    async fn asked(server: &MockServer) -> usize {
        server.received_requests().await.unwrap().len()
    }

    /// Searches and autocompletes that fail against a dead search host leave restore from a
    /// healthy package source alone. Before, they counted toward the one `nuget` breaker and
    /// restore answered 503 for `reset_timeout` while the package source was up.
    #[tokio::test]
    async fn failed_searches_do_not_open_the_restore_breaker() {
        for search_path in ["/nuget/v3/query?q=anything", "/nuget/v3/autocomplete?q=any"] {
            let source = answering(200).await;
            let ctx = ctx(source.uri(), "http://127.0.0.1:1".to_string());
            let restore = "/nuget/v3/flatcontainer/before.pkg/index.json";
            assert_eq!(status(&ctx, restore).await, StatusCode::OK, "control");
            for _ in 0..ctx.state.config.circuit_breaker.failure_threshold {
                // Nothing local to answer with: the search is unavailable, not empty.
                assert_eq!(
                    status(&ctx, search_path).await,
                    StatusCode::SERVICE_UNAVAILABLE
                );
            }
            let restore = "/nuget/v3/flatcontainer/after.pkg/index.json";
            assert_eq!(
                status(&ctx, restore).await,
                StatusCode::OK,
                "restore after failed {search_path}"
            );
            let registration = "/nuget/v3/registration/after.pkg/index.json";
            assert_ne!(
                status(&ctx, registration).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "registration after failed {search_path}"
            );
        }
    }

    /// The search host still has a breaker: once it has failed `failure_threshold` times it is
    /// not asked again until the breaker lets a probe through, and searches are served from
    /// the local index meanwhile. One breaker for it, whatever the query.
    #[tokio::test]
    async fn a_failing_search_host_has_its_own_breaker() {
        let source = answering(200).await;
        let search = answering(500).await;
        let ctx = ctx(source.uri(), search.uri());
        let threshold = ctx.state.config.circuit_breaker.failure_threshold as usize;
        for i in 0..threshold * 2 {
            let path = format!("/nuget/v3/query?q=term{i}");
            assert_eq!(status(&ctx, &path).await, StatusCode::SERVICE_UNAVAILABLE);
        }
        // A failure is two attempts (one retry after a 5xx), then the breaker holds.
        assert_eq!(
            asked(&search).await,
            threshold * 2,
            "asked past an open breaker"
        );
        let search_keys: Vec<String> = ctx
            .state
            .circuit_breaker
            .keys()
            .into_iter()
            .filter(|key| key.starts_with("nuget:"))
            .collect();
        assert_eq!(
            search_keys,
            [format!("nuget:{}/query", search.uri())],
            "one breaker for the search host, not one per query"
        );
        // The package source is still asked.
        let restore = "/nuget/v3/flatcontainer/pkg/index.json";
        assert_eq!(status(&ctx, restore).await, StatusCode::OK);
        assert_eq!(asked(&source).await, 1);
    }

    /// Search and autocomplete on different hosts each have their own breaker: a dead
    /// autocomplete host does not stop search, and the reverse.
    #[tokio::test]
    async fn search_and_autocomplete_hosts_have_breakers_of_their_own() {
        let source = answering(200).await;
        let alive = answering(200).await;
        let dead = "http://127.0.0.1:1".to_string();
        for (dead_path, alive_path, search, autocomplete) in [
            (
                "/nuget/v3/autocomplete?q=x",
                "/nuget/v3/query?q=x",
                format!("{}/query", alive.uri()),
                format!("{dead}/autocomplete"),
            ),
            (
                "/nuget/v3/query?q=x",
                "/nuget/v3/autocomplete?q=x",
                format!("{dead}/query"),
                format!("{}/autocomplete", alive.uri()),
            ),
        ] {
            let ctx = ctx_with(source.uri(), search, autocomplete);
            for _ in 0..ctx.state.config.circuit_breaker.failure_threshold {
                assert_eq!(
                    status(&ctx, dead_path).await,
                    StatusCode::SERVICE_UNAVAILABLE
                );
            }
            let before = asked(&alive).await;
            assert_eq!(status(&ctx, alive_path).await, StatusCode::OK);
            assert_eq!(
                asked(&alive).await,
                before + 1,
                "{alive_path} not asked after {dead_path} failed"
            );
        }
    }

    /// While the search host cannot answer — failing, or its breaker open — search and
    /// autocomplete answer with what NORA holds of the query (`serve_stale`), and 503 when it
    /// holds nothing of it or `serve_stale` is off: never an empty result that says the
    /// packages do not exist.
    #[tokio::test]
    async fn an_unavailable_search_host_is_503_unless_something_local_answers() {
        for serve_stale in [true, false] {
            let source = answering(200).await;
            let search = answering(500).await;
            let ctx = create_test_context_with_config({
                let (source, search) = (source.uri(), search.uri());
                move |cfg| {
                    cfg.nuget.enabled = true;
                    cfg.nuget.proxy = Some(source);
                    cfg.nuget.search_service = format!("{search}/query");
                    cfg.nuget.autocomplete = format!("{search}/autocomplete");
                    cfg.nuget.serve_stale = serve_stale;
                    cfg.circuit_breaker.enabled = true;
                    cfg.circuit_breaker.reset_timeout = 3600;
                }
            });
            for (key, data) in [
                (
                    "nuget/flatcontainer/held.pkg/1.0.0/held.pkg.1.0.0.nupkg",
                    &b"nupkg"[..],
                ),
                (
                    "nuget/flatcontainer/held.pkg/index.json",
                    br#"{"versions":["1.0.0"]}"#,
                ),
            ] {
                ctx.state.storage.put(key, data).await.unwrap();
            }
            ctx.state.repo_index.invalidate("nuget");
            let threshold = ctx.state.config.circuit_breaker.failure_threshold;
            // Failing, then with the breaker open.
            for round in 0..threshold + 2 {
                for (path, held) in [
                    ("/nuget/v3/query?q=held", true),
                    ("/nuget/v3/autocomplete?q=held", true),
                    ("/nuget/v3/query?q=missing", false),
                    ("/nuget/v3/autocomplete?q=missing", false),
                ] {
                    let resp = send(&ctx.app, Method::GET, path, "").await;
                    let got = resp.status();
                    if held && serve_stale {
                        assert_eq!(got, StatusCode::OK, "round {round}: {path}");
                        let body: serde_json::Value =
                            serde_json::from_slice(&body_bytes(resp).await).unwrap();
                        assert_eq!(body["totalHits"], 1, "round {round}: {path}: {body}");
                    } else {
                        assert_eq!(
                            got,
                            StatusCode::SERVICE_UNAVAILABLE,
                            "round {round}: {path}, serve_stale {serve_stale}"
                        );
                    }
                }
            }
        }
    }

    /// The local index answers for the page asked: a page past what it holds of the query is
    /// not an empty end of the result while the search host is down, it is 503.
    #[tokio::test]
    async fn a_page_past_the_local_matches_is_503_while_the_search_host_is_down() {
        let source = answering(200).await;
        let ctx = ctx(source.uri(), "http://127.0.0.1:1".to_string());
        for (key, data) in [
            (
                "nuget/flatcontainer/held.pkg/1.0.0/held.pkg.1.0.0.nupkg",
                &b"nupkg"[..],
            ),
            (
                "nuget/flatcontainer/held.pkg/index.json",
                br#"{"versions":["1.0.0"]}"#,
            ),
        ] {
            ctx.state.storage.put(key, data).await.unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");
        for (path, want) in [
            ("/nuget/v3/query?q=held&skip=0&take=20", StatusCode::OK),
            (
                "/nuget/v3/query?q=held&skip=1&take=20",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                "/nuget/v3/autocomplete?q=held&skip=0&take=20",
                StatusCode::OK,
            ),
            (
                "/nuget/v3/autocomplete?q=held&skip=1&take=20",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            assert_eq!(status(&ctx, path).await, want, "{path}");
        }
    }

    /// The reverse: a dead package source does not stop search from a healthy search host.
    #[tokio::test]
    async fn a_failing_package_source_does_not_open_the_search_breaker() {
        let search = answering(200).await;
        let ctx = ctx("http://127.0.0.1:1".to_string(), search.uri());
        let threshold = ctx.state.config.circuit_breaker.failure_threshold;
        for i in 0..threshold {
            let path = format!("/nuget/v3/flatcontainer/pkg{i}/index.json");
            assert_ne!(status(&ctx, &path).await, StatusCode::OK);
        }
        let before = asked(&search).await;
        assert_eq!(status(&ctx, "/nuget/v3/query?q=x").await, StatusCode::OK);
        assert_eq!(
            status(&ctx, "/nuget/v3/autocomplete?q=x").await,
            StatusCode::OK
        );
        assert_eq!(asked(&search).await, before + 2, "search host not asked");
    }
}

/// Проверка находок ревью #1233 (session-3): каждый тест описывает ожидаемое поведение и падает,
/// если находка верна.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod review_1233_findings {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    async fn seed(ctx: &crate::test_helpers::TestContext, id: &str, versions: &[&str]) {
        let index = serde_json::json!({ "versions": versions });
        ctx.state
            .storage
            .put(
                &format!("nuget/flatcontainer/{id}/index.json"),
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        for ver in versions {
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{id}/{ver}/{id}.{ver}.nupkg"),
                    b"fake-nupkg",
                )
                .await
                .unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");
    }

    /// The stored registration of `testpkg` listing `versions` as listed leaves: the state a
    /// registration index leaves behind, which the leaf reads its `listed` from.
    async fn store_registration(ctx: &crate::test_helpers::TestContext, versions: &[&str]) {
        let items: Vec<_> = versions
            .iter()
            .map(|v| serde_json::json!({ "catalogEntry": { "version": v, "listed": true } }))
            .collect();
        let doc = serde_json::json!({ "count": items.len(), "items": items });
        ctx.state
            .storage
            .put(
                "nuget/registration/testpkg/index.json",
                serde_json::to_vec(&doc).unwrap().as_slice(),
            )
            .await
            .unwrap();
    }

    /// F3: `?id=` on the autocomplete resource enumerates the versions of that package.
    #[tokio::test]
    async fn f3_autocomplete_by_id_enumerates_versions() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        seed(&ctx, "testpkg", &["1.0.0", "2.0.0"]).await;
        seed(&ctx, "otherpkg", &["3.0.0"]).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?id=testpkg&prerelease=true",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(
            json["data"],
            serde_json::json!(["1.0.0", "2.0.0"]),
            "{json}"
        );
    }

    /// F4: the `@id` a search result gives for a version answers.
    #[tokio::test]
    async fn f4_search_version_id_resolves() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        seed(&ctx, "testpkg", &["1.0.0", "2.0.0"]).await;
        store_registration(&ctx, &["1.0.0", "2.0.0"]).await;
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=testpkg", "").await;
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let id = json["data"][0]["versions"][0]["@id"]
            .as_str()
            .unwrap()
            .to_string();
        let path = id.strip_prefix("http://nora.example").unwrap().to_string();
        let resp = send(&ctx.app, Method::GET, &path, "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{id}");
    }

    /// F3 shape: the versions form is `{"data": [...]}` only, and a pre-release is listed only
    /// when `prerelease=true` asks for it.
    #[tokio::test]
    async fn f3_autocomplete_versions_shape_and_prerelease_filter() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        seed(&ctx, "testpkg", &["1.0.0", "2.0.0-beta"]).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?id=testpkg",
            "",
        )
        .await;
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(json, serde_json::json!({ "data": ["1.0.0"] }));
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?id=testpkg&prerelease=true",
            "",
        )
        .await;
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(json, serde_json::json!({ "data": ["1.0.0", "2.0.0-beta"] }));
    }

    /// F4 negative: a leaf for a version NORA does not have is not found (no upstream here), and
    /// a leaf for a version it has carries the RegistrationLeaf fields with URLs that resolve.
    #[tokio::test]
    async fn f4_registration_leaf_known_and_unknown_versions() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        seed(&ctx, "testpkg", &["1.0.0"]).await;
        store_registration(&ctx, &["1.0.0"]).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/9.9.9.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/1.0.0.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(
            json["@id"],
            "http://nora.example/nuget/v3/registration/testpkg/1.0.0.json"
        );
        assert_eq!(json["listed"], true);
        assert!(json.get("catalogEntry").is_none(), "{json}");
        let content = json["packageContent"].as_str().unwrap().to_string();
        let path = content
            .strip_prefix("http://nora.example")
            .unwrap()
            .to_string();
        let resp = send(&ctx.app, Method::GET, &path, "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{content}");
    }
}

/// Second pass over #1233 (review of f5b3fbe): autocomplete versions of a hosted package, the leaf
/// when hosted records cannot be listed, the leaf's upstream auth, and the upstream leaf branch.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod review_1233_second_pass {
    use crate::secrets::ProtectedString;
    use crate::storage::{FileMeta, Storage, StorageBackend, StorageError};
    use crate::test_helpers::{
        body_bytes, create_test_context_with_config, create_test_context_with_storage_and_config,
        send,
    };
    use axum::http::{Method, StatusCode};
    use std::path::Path;
    use std::sync::Arc;
    use wiremock::matchers::{any, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A storage whose listing of hosted records fails; every other operation is the real one.
    struct HostedListingFails {
        inner: Storage,
    }

    #[async_trait::async_trait]
    impl StorageBackend for HostedListingFails {
        fn conditional_create(&self) -> crate::storage::ConditionalCreate {
            self.inner.conditional_create()
        }
        async fn put_if_absent(
            &self,
            key: &str,
            data: &[u8],
            _sha256: &str,
        ) -> crate::storage::Result<crate::storage::Created> {
            self.inner.put_if_absent(key, data).await
        }
        async fn sync_key(&self, key: &str) -> crate::storage::Result<()> {
            self.inner.sync_key(key).await
        }
        async fn put(
            &self,
            key: &str,
            data: &[u8],
            _sha256: &str,
            _annotations: &nora_registry::annotations::Annotations,
        ) -> crate::storage::Result<()> {
            self.inner.put(key, data).await
        }
        async fn get(
            &self,
            key: &str,
        ) -> crate::storage::Result<(axum::body::Bytes, crate::storage::Recorded)> {
            Ok((
                self.inner.get(key).await?,
                crate::storage::Recorded::default(),
            ))
        }
        async fn recorded(&self, key: &str) -> crate::storage::Recorded {
            self.inner.recorded(key).await
        }
        async fn delete(&self, key: &str) -> crate::storage::Result<()> {
            self.inner.delete(key).await
        }
        async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
            if prefix.starts_with("nuget/hosted/") {
                return Err(StorageError::Network("hosted listing unavailable".into()));
            }
            self.inner.list(prefix).await
        }
        async fn stat(&self, key: &str) -> Option<FileMeta> {
            self.inner.stat(key).await
        }
        async fn health_check(&self) -> bool {
            self.inner.health_check().await
        }
        async fn total_size(&self) -> u64 {
            self.inner.total_size().await
        }
        fn backend_name(&self) -> &'static str {
            "hosted-listing-fails"
        }
        async fn put_from_path(
            &self,
            key: &str,
            src: &Path,
            sha256: Option<&str>,
            annotations: &nora_registry::annotations::Annotations,
        ) -> crate::storage::Result<()> {
            self.inner
                .put_from_path(key, src, sha256, annotations)
                .await
        }
        async fn copy(
            &self,
            src: &str,
            dst: &str,
            sha256: Option<&str>,
        ) -> crate::storage::Result<()> {
            self.inner.copy(src, dst, sha256).await
        }
        async fn get_reader(
            &self,
            key: &str,
        ) -> crate::storage::Result<(
            u64,
            crate::storage::Recorded,
            std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        )> {
            self.inner.get_reader(key).await
        }
    }

    fn leaf_body(upstream: &str, id: &str, version: &str) -> serde_json::Value {
        serde_json::json!({
            "@id": format!("{upstream}/v3/registration5-gz-semver2/{id}/{version}.json"),
            "listed": true,
            "packageContent": format!("{upstream}/v3-flatcontainer/{id}/{version}/{id}.{version}.nupkg"),
            "registration": format!("{upstream}/v3/registration5-gz-semver2/{id}/index.json"),
        })
    }

    /// Finding 1: a hosted package's autocomplete versions are its own records. The stale upstream
    /// index names 9.0.0, which must not appear, and the upstream must not be asked.
    #[tokio::test]
    async fn s2_f1_autocomplete_versions_of_a_hosted_package_are_its_own() {
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": ["9.0.0"] })),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.autocomplete = format!("{uri}/v3/autocomplete");
        });
        ctx.state
            .storage
            .put(
                "nuget/hosted/corp.lib/1.0.0.json",
                br#"{"id":"corp.lib","version":"1.0.0"}"#,
            )
            .await
            .unwrap();
        let index = serde_json::json!({ "versions": ["9.0.0"] });
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.lib/index.json",
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        ctx.state.repo_index.invalidate("nuget");

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?id=corp.lib&prerelease=true",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(json["data"], serde_json::json!(["1.0.0"]), "{json}");
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            0
        );
    }

    /// Finding 2: hosted records that cannot be listed give 503 for the leaf, and the upstream is
    /// not asked — a foreign package must not be served as this one.
    #[tokio::test]
    async fn s2_f2_leaf_with_unlistable_hosted_records_is_503_without_upstream() {
        let upstream = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(leaf_body(
                &upstream.uri(),
                "testpkg",
                "1.0.0",
            )))
            .mount(&upstream)
            .await;
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::from_backend(Arc::new(HostedListingFails {
            inner: Storage::new_local(dir.path().to_str().unwrap()),
        }));
        let uri = upstream.uri();
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/1.0.0.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            0
        );
    }

    /// Finding 3: the leaf's upstream request carries the configured proxy credential, as the
    /// registration index and pages do.
    #[tokio::test]
    async fn s2_f3_leaf_upstream_request_carries_proxy_auth() {
        let upstream = MockServer::builder().start().await;
        Mock::given(method("GET"))
            .and(path("/v3/registration5-gz-semver2/testpkg/1.0.0.json"))
            .and(header("authorization", "Basic dXNlcjpwYXNz"))
            .respond_with(ResponseTemplate::new(200).set_body_json(leaf_body(
                &upstream.uri(),
                "testpkg",
                "1.0.0",
            )))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.nuget.proxy_auth = Some(ProtectedString::from("user:pass"));
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/1.0.0.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Branch B(a): a cold miss goes to the upstream leaf and comes back with its URLs rewritten
    /// to NORA — no upstream host survives in the body.
    #[tokio::test]
    async fn s2_b_leaf_cold_miss_is_rewritten_to_nora() {
        let upstream = MockServer::builder().start().await;
        let up = upstream.uri();
        Mock::given(method("GET"))
            .and(path("/v3/registration5-gz-semver2/testpkg/1.0.0.json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(leaf_body(&up, "testpkg", "1.0.0")),
            )
            .mount(&upstream)
            .await;
        let uri = up.clone();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/1.0.0.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(!text.contains(&up), "upstream host leaked: {text}");
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(
            json["packageContent"]
                .as_str()
                .unwrap()
                .starts_with("http://nora.example/nuget/v3/"),
            "{json}"
        );
    }

    /// Branch B(a): an upstream failure is not a missing version — 500 gives 503, 404 gives 404.
    #[tokio::test]
    async fn s2_b_leaf_upstream_error_is_503_and_not_found_is_404() {
        let upstream = MockServer::builder().start().await;
        Mock::given(method("GET"))
            .and(path("/v3/registration5-gz-semver2/testpkg/1.0.0.json"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/v3/registration5-gz-semver2/testpkg/2.0.0.json"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/1.0.0.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/testpkg/2.0.0.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

/// Third pass over #1233 (review of f8a5d87): the leaf's `listed` comes from the registration
/// NORA has stored or the upstream's leaf, not from the flatcontainer index; a stored registration
/// serves its leaf without the flatcontainer index or the proxy.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod review_1233_third_pass {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A stored registration index with one version inline in a page, as the upstream writes it.
    fn stored_registration(version: &str, listed: bool) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "count": 1,
            "items": [{
                "@id": "https://api.nuget.org/v3/registration5-gz-semver2/testpkg/index.json#page",
                "count": 1,
                "lower": version,
                "upper": version,
                "items": [{
                    "@id": format!("https://api.nuget.org/v3/registration5-gz-semver2/testpkg/{version}.json"),
                    "catalogEntry": {
                        "@id": "https://api.nuget.org/v3/catalog0/data/x.json",
                        "id": "testpkg",
                        "version": version,
                        "listed": listed
                    },
                    "packageContent": format!("https://api.nuget.org/v3-flatcontainer/testpkg/{version}/testpkg.{version}.nupkg"),
                    "registration": "https://api.nuget.org/v3/registration5-gz-semver2/testpkg/index.json"
                }]
            }]
        }))
        .unwrap()
    }

    async fn put_flatcontainer(
        ctx: &crate::test_helpers::TestContext,
        id: &str,
        versions: &[&str],
    ) {
        let index = serde_json::json!({ "versions": versions });
        ctx.state
            .storage
            .put(
                &format!("nuget/flatcontainer/{id}/index.json"),
                serde_json::to_vec(&index).unwrap().as_slice(),
            )
            .await
            .unwrap();
        for ver in versions {
            ctx.state
                .storage
                .put(
                    &format!("nuget/flatcontainer/{id}/{ver}/{id}.{ver}.nupkg"),
                    b"fake-nupkg",
                )
                .await
                .unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");
    }

    async fn put_stored_registration(
        ctx: &crate::test_helpers::TestContext,
        version: &str,
        listed: bool,
    ) {
        ctx.state
            .storage
            .put(
                "nuget/registration/testpkg/index.json",
                &stored_registration(version, listed),
            )
            .await
            .unwrap();
    }

    async fn leaf(
        ctx: &crate::test_helpers::TestContext,
        version: &str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/nuget/v3/registration/testpkg/{version}.json"),
            "",
        )
        .await;
        let status = resp.status();
        let json =
            serde_json::from_slice(&body_bytes(resp).await).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// Finding 1, stored registration: the flatcontainer index is warm and the stored registration
    /// says 1.0.0 is unlisted — the leaf says so, and the upstream is not asked.
    #[tokio::test]
    async fn t3_f1_stored_unlisted_version_is_not_listed() {
        let upstream = MockServer::builder().start().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        put_flatcontainer(&ctx, "testpkg", &["1.0.0"]).await;
        put_stored_registration(&ctx, "1.0.0", false).await;
        let (status, json) = leaf(&ctx, "1.0.0").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["listed"], false, "{json}");
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            0
        );
    }

    /// Finding 1, upstream leaf: the flatcontainer index is warm but nothing is stored; the leaf is
    /// the upstream's, so an unlisted version stays unlisted.
    #[tokio::test]
    async fn t3_f1_upstream_unlisted_version_after_warm_flatcontainer() {
        let upstream = MockServer::builder().start().await;
        let up = upstream.uri();
        Mock::given(method("GET"))
            .and(path("/v3/registration5-gz-semver2/testpkg/1.0.0.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "@id": format!("{up}/v3/registration5-gz-semver2/testpkg/1.0.0.json"),
                "listed": false,
                "packageContent": format!("{up}/v3-flatcontainer/testpkg/1.0.0/testpkg.1.0.0.nupkg"),
                "registration": format!("{up}/v3/registration5-gz-semver2/testpkg/index.json"),
            })))
            .mount(&upstream)
            .await;
        let uri = up.clone();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        put_flatcontainer(&ctx, "testpkg", &["1.0.0"]).await;
        let (status, json) = leaf(&ctx, "1.0.0").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["listed"], false, "{json}");
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            1
        );
    }

    /// Finding 2: a stored registration with no flatcontainer index and no proxy serves its leaf.
    #[tokio::test]
    async fn t3_f2_stored_registration_serves_leaf_without_flatcontainer_or_proxy() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        put_stored_registration(&ctx, "1.0.0", true).await;
        let (status, json) = leaf(&ctx, "1.0.0").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["listed"], true);
        assert_eq!(
            json["@id"],
            "http://nora.example/nuget/v3/registration/testpkg/1.0.0.json"
        );
    }

    /// A stored registration (index, or the page the index names for the version) that cannot
    /// be read decides nothing: the leaf is a 503, not a 404 that tells the client the version
    /// does not exist.
    #[tokio::test]
    async fn a_stored_registration_that_cannot_be_read_is_not_a_missing_leaf() {
        use crate::test_helpers::{create_test_context_with_storage_and_config, outage_storage};

        let paged = serde_json::to_vec(&serde_json::json!({
            "count": 1,
            "items": [{
                "@id": "https://api.nuget.org/v3/registration5-gz-semver2/testpkg/page/1.0.0/2.0.0.json",
                "lower": "1.0.0",
                "upper": "2.0.0",
                "count": 2,
            }],
        }))
        .unwrap();
        let page = stored_registration("1.0.0", true);
        for (failing, index) in [
            (
                "nuget/registration/testpkg/index.json",
                stored_registration("1.0.0", true),
            ),
            ("nuget/registration/testpkg/page/1.0.0/2.0.0.json", paged),
        ] {
            let (storage, outage) = outage_storage();
            let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
                cfg.nuget.enabled = true;
                cfg.nuget.proxy = None;
                cfg.curation.internal_namespaces = vec!["testpkg*".to_string()];
            });
            for (key, doc) in [
                ("nuget/registration/testpkg/index.json", &index),
                ("nuget/registration/testpkg/page/1.0.0/2.0.0.json", &page),
            ] {
                ctx.state.storage.put(key, doc).await.unwrap();
            }
            let (status, json) = leaf(&ctx, "1.0.0").await;
            assert_eq!(status, StatusCode::OK, "{failing} readable: {json}");
            outage.fail_reads_of(failing);
            let (status, _) = leaf(&ctx, "1.0.0").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failing}");
        }
    }

    /// Finding 2 for an internal package: the stored registration serves the leaf, the upstream
    /// is never asked.
    #[tokio::test]
    async fn t3_f2_internal_stored_registration_serves_leaf_without_upstream() {
        let upstream = MockServer::builder().start().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["testpkg*".to_string()];
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        put_stored_registration(&ctx, "1.0.0", true).await;
        let (status, json) = leaf(&ctx, "1.0.0").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["listed"], true);
        assert_eq!(
            upstream.received_requests().await.unwrap_or_default().len(),
            0
        );
    }
}

/// `dotnet nuget push` (#1210): `PUT /nuget/api/v2/package/` with the package as the one
/// `package` field of a multipart form, as the NuGet client sends it. A version is pushed only
/// into an id NORA already hosts, by a caller whose role writes and whose namespace scope holds
/// the id; the first bytes of a version are its bytes for good.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod push {
    use crate::test_helpers::{
        body_bytes, create_test_context_with_auth_and_config, send_with_headers, TestContext,
    };
    use crate::tokens::Role;
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    pub(super) const PUSH: &str = "/nuget/api/v2/package/";
    const BOUNDARY: &str = "nuget-push-boundary";
    const FILE: &str = "/nuget/v3/flatcontainer/acme.tools/1.0.0/acme.tools.1.0.0.nupkg";

    /// A zip archive of `entries`, stored (not deflated).
    pub(super) fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let offset = out.len() as u32;
            let mut common = Vec::new();
            common.extend_from_slice(&20u16.to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            common.extend_from_slice(&[0; 4]);
            common.extend_from_slice(&crc.sum().to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(name.len() as u16).to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&common);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&common);
            central.extend_from_slice(&[0; 10]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let (cd_offset, cd_size) = (out.len() as u32, central.len() as u32);
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// A .nupkg whose .nuspec names `id` at `version`, with `content` as its one library file.
    pub(super) fn nupkg(id: &str, version: &str, content: &[u8]) -> Vec<u8> {
        let nuspec = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{id}</id>
    <version>{version}</version>
    <authors>Acme</authors>
    <description>Acme tools</description>
  </metadata>
</package>"#
        );
        zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            (&format!("{id}.nuspec"), nuspec.as_bytes()),
            ("lib/net8.0/x.txt", content),
        ])
    }

    /// The multipart form the NuGet client sends: one `package` field, named `package.nupkg`
    /// whatever the package is.
    pub(super) fn form(filename: &str, package: &[u8]) -> Vec<u8> {
        let mut body = format!(
            "--{BOUNDARY}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: form-data; name=package; filename={filename}; filename*=utf-8''{filename}\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(package);
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        body
    }

    pub(super) fn content_type() -> String {
        format!("multipart/form-data; boundary=\"{BOUNDARY}\"")
    }

    /// An upstream that answers everything 404, to count what is asked of it.
    pub(super) async fn upstream() -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        upstream
    }

    /// NuGet with push on, authentication on (user `alice`, password `secret`), `acme.tools`
    /// and `acme.other` hosted, and `upstream` as every upstream.
    pub(super) fn configure(cfg: &mut crate::config::Config, upstream: &str) {
        cfg.nuget.enabled = true;
        cfg.nuget.push = true;
        cfg.nuget.proxy = Some(upstream.to_string());
        cfg.nuget.search_service = format!("{upstream}/query");
        cfg.nuget.autocomplete = format!("{upstream}/autocomplete");
        cfg.nuget.hosted_ids = vec!["acme.tools".to_string(), "acme.other".to_string()];
    }

    fn context(upstream: &MockServer) -> TestContext {
        let uri = upstream.uri();
        create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri)
        })
    }

    pub(super) fn token(ctx: &TestContext, role: Role) -> String {
        ctx.state
            .tokens
            .as_ref()
            .unwrap()
            .create_token("ci", 30, None, role)
            .unwrap()
    }

    /// `PUT` of `package` as `filename` with `headers`.
    pub(super) async fn push_as(
        app: &axum::Router,
        headers: Vec<(&str, &str)>,
        filename: &str,
        package: &[u8],
    ) -> axum::http::Response<axum::body::Body> {
        let ct = content_type();
        let mut all = vec![("content-type", ct.as_str())];
        all.extend(headers);
        send_with_headers(app, Method::PUT, PUSH, all, form(filename, package)).await
    }

    /// `PUT` of `package` with `key` as `X-NuGet-ApiKey`.
    pub(super) async fn push(app: &axum::Router, key: &str, package: &[u8]) -> StatusCode {
        push_as(app, vec![("x-nuget-apikey", key)], "package.nupkg", package)
            .await
            .status()
    }

    async fn nuget_keys(ctx: &TestContext) -> Vec<String> {
        let mut keys = ctx.state.storage.list("nuget/").await.unwrap();
        keys.sort();
        keys
    }

    async fn get(ctx: &TestContext, path: &str) -> (StatusCode, Vec<u8>) {
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            path,
            vec![("authorization", "Basic YWxpY2U6c2VjcmV0")],
            "",
        )
        .await;
        (resp.status(), body_bytes(resp).await.to_vec())
    }

    /// Readiness 1: a write token pushes a version of a hosted id, 201; the version is then
    /// served as the bytes pushed, listed in the version list, and the service index names the
    /// publish resource. No upstream is asked anything.
    #[tokio::test]
    async fn a_pushed_version_is_served_as_the_bytes_pushed() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");

        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::CREATED);

        let (status, body) = get(&ctx, FILE).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, package);
        let (status, body) = get(&ctx, "/nuget/v3/flatcontainer/acme.tools/index.json").await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("\"1.0.0\""));
        let (_, index) = get(&ctx, "/nuget/v3/index.json").await;
        let index: serde_json::Value = serde_json::from_slice(&index).unwrap();
        let publish: Vec<&serde_json::Value> = index["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["@type"] == "PackagePublish/2.0.0")
            .collect();
        assert_eq!(publish.len(), 1, "{index}");
        assert!(publish[0]["@id"]
            .as_str()
            .unwrap()
            .ends_with("/nuget/api/v2/package"));
        assert!(upstream.received_requests().await.unwrap().is_empty());
    }

    /// Readiness 2: the same bytes again are answered 200 and change nothing; other bytes of the
    /// same version are answered 409 and the version keeps its first bytes.
    #[tokio::test]
    async fn a_version_keeps_the_bytes_first_pushed() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let first = nupkg("Acme.Tools", "1.0.0", b"one");

        assert_eq!(push(&ctx.app, &key, &first).await, StatusCode::CREATED);
        let stored = nuget_keys(&ctx).await;
        assert_eq!(push(&ctx.app, &key, &first).await, StatusCode::OK);
        assert_eq!(nuget_keys(&ctx).await, stored);

        let other = nupkg("Acme.Tools", "1.0.0", b"two");
        assert_eq!(push(&ctx.app, &key, &other).await, StatusCode::CONFLICT);
        assert_eq!(nuget_keys(&ctx).await, stored);
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, first));
    }

    /// Readiness 3: a push does not make an id hosted. A version of an id NORA does not host is
    /// refused 403; nothing is stored and no upstream is asked.
    #[tokio::test]
    async fn a_push_of_an_id_not_hosted_is_refused_and_stores_nothing() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let before = nuget_keys(&ctx).await;

        let package = nupkg("Newtonsoft.Json", "99.0.0", b"mine now");
        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::FORBIDDEN);

        assert_eq!(nuget_keys(&ctx).await, before);
        assert!(upstream.received_requests().await.unwrap().is_empty());
    }

    /// Readiness 4: the id and version are the .nuspec's, never the file name's. A form named
    /// as another package is stored as what its .nuspec says; a package whose .nuspec names an
    /// id NORA does not host is refused whatever the form calls it.
    #[tokio::test]
    async fn the_nuspec_names_what_is_pushed() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let header = vec![("x-nuget-apikey", key.as_str())];

        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let resp = push_as(&ctx.app, header.clone(), "public.lib.9.9.9.nupkg", &package).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, package));

        let foreign = nupkg("Public.Lib", "9.9.9", b"x");
        let resp = push_as(&ctx.app, header, "acme.tools.2.0.0.nupkg", &foreign).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let keys = nuget_keys(&ctx).await;
        assert!(
            keys.iter()
                .all(|k| !k.contains("public.lib") && !k.contains("2.0.0")),
            "{keys:?}"
        );
    }

    /// Readiness 5: credentials as the NuGet client sends them. `X-NuGet-ApiKey` carries a token;
    /// a read token is refused 403 and an unknown one 401. Without credentials the answer is 401
    /// with a Basic challenge, and Basic credentials then push. `DELETE` and `POST` of the
    /// publish resource are 405: a version is never removed or replaced through it.
    #[tokio::test]
    async fn a_push_takes_the_credentials_nuget_sends() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");

        let read = token(&ctx, Role::Read);
        assert_eq!(push(&ctx.app, &read, &package).await, StatusCode::FORBIDDEN);
        assert_eq!(
            push(&ctx.app, "nra_00000000000000000000000000000000", &package).await,
            StatusCode::UNAUTHORIZED
        );

        let resp = push_as(&ctx.app, vec![], "package.nupkg", &package).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp.headers()["www-authenticate"].to_str().unwrap();
        assert!(challenge.starts_with("Basic"), "{challenge}");
        assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new());

        let basic = vec![("authorization", "Basic YWxpY2U6c2VjcmV0")];
        let resp = push_as(&ctx.app, basic.clone(), "package.nupkg", &package).await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        for (method, path) in [
            (Method::DELETE, "/nuget/api/v2/package/acme.tools/1.0.0"),
            (Method::DELETE, "/nuget/api/v2/package/Acme.Tools/1.0.0/"),
            (Method::DELETE, PUSH),
            (Method::DELETE, "/nuget/api/v2/package"),
            (Method::POST, PUSH),
            (Method::POST, "/nuget/api/v2/package"),
            (Method::POST, "/nuget/api/v2/package/acme.tools/1.0.0"),
            (Method::PUT, "/nuget/api/v2/package/acme.tools/1.0.0"),
        ] {
            let resp = send_with_headers(&ctx.app, method.clone(), path, basic.clone(), "").await;
            assert_eq!(
                resp.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
        }
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, package));
    }

    /// Readiness 6: a request that reaches the push without a role that writes — as with
    /// authentication off, which NORA does not start with push on — is refused 403 and stores
    /// nothing.
    #[tokio::test]
    async fn a_push_without_a_role_is_refused() {
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx =
            crate::test_helpers::create_test_context_with_config(move |cfg| configure(cfg, &uri));
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let resp = push_as(&ctx.app, vec![], "package.nupkg", &package).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new());
    }

    /// Readiness 9 (server): push is on only over a store whose conditional create is known to
    /// hold and passes the probe. Over any other store NORA serves as without push: the index
    /// names no publish resource and the publish path is not there.
    #[tokio::test]
    async fn push_is_off_over_a_store_whose_conditional_create_is_not_known() {
        let upstream = upstream().await;
        for (verdict, on) in [
            (
                crate::storage::ConditionalCreate::Unknown("not on the list".to_string()),
                false,
            ),
            (crate::storage::ConditionalCreate::Known, true),
        ] {
            let (storage, _, _) =
                crate::test_helpers::list_counting_storage_with("s3", verdict.clone());
            let uri = upstream.uri();
            let ctx = crate::test_helpers::create_test_context_with_auth_storage_and_config(
                &[("alice", "secret")],
                storage,
                move |cfg| configure(cfg, &uri),
            );
            let basic = vec![("authorization", "Basic YWxpY2U6c2VjcmV0")];
            let package = nupkg("Acme.Tools", "1.0.0", b"one");
            let status = push_as(&ctx.app, basic, "package.nupkg", &package)
                .await
                .status();
            let (_, index) = get(&ctx, "/nuget/v3/index.json").await;
            let named = String::from_utf8_lossy(&index).contains("PackagePublish");
            if on {
                assert_eq!(status, StatusCode::CREATED, "{verdict:?}");
                assert!(named, "{verdict:?}");
            } else {
                assert_eq!(status, StatusCode::NOT_FOUND, "{verdict:?}");
                assert!(!named, "{verdict:?}");
                assert_eq!(
                    ctx.state.storage.list("nuget/").await.unwrap(),
                    Vec::<String>::new()
                );
            }
        }
    }

    /// Readiness 12: a push whose client is gone before the answer is still recorded whole, and
    /// the repeat the client makes is answered 200; search then finds the version.
    #[tokio::test]
    async fn a_push_whose_answer_is_lost_is_recorded_and_its_repeat_is_200() {
        let upstream = upstream().await;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let uri = upstream.uri();
        let ctx = crate::test_helpers::create_test_context_with_auth_storage_and_config(
            &[("alice", "secret")],
            storage,
            move |cfg| configure(cfg, &uri),
        );
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");

        let hold = outage.hold_write_of("/version.json", b"sha256");
        let (app, owned_key, owned_package) = (ctx.app.clone(), key.clone(), package.clone());
        let first = tokio::spawn(async move { push(&app, &owned_key, &owned_package).await });
        // CANCEL-SAFETY: `reached` only waits on a notification; dropping it on the deadline
        // fails the test and leaves nothing behind.
        tokio::time::timeout(std::time::Duration::from_secs(20), hold.reached())
            .await
            .expect("the push never reached its record");
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        hold.release();
        ctx.state.cache_writes.settled().await;

        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::OK);
        let (status, body) = get(&ctx, "/nuget/v3/query?q=acme.tools").await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("1.0.0"), "{body:?}");
        assert!(upstream.received_requests().await.unwrap().is_empty());
    }

    /// Readiness 12: a version another writer recorded — `nora import` in a process of its own —
    /// is unknown to the server's search until the server rebuilds its index; a push of the same
    /// bytes is answered 200 and makes search find it.
    #[tokio::test]
    async fn a_repeat_of_a_version_another_writer_recorded_makes_search_find_it() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let search = || get(&ctx, "/nuget/v3/query?q=acme.tools");
        let (_, before) = search().await;
        assert!(!String::from_utf8_lossy(&before).contains("1.0.0"));

        let staged = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(staged.path(), &package).unwrap();
        let sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&package));
        let imported = super::pushed_package(std::io::Cursor::new(package.clone())).unwrap();
        super::commit_imported_package(&ctx.state.storage, &imported, staged.path(), &sha256)
            .await
            .unwrap();
        let (_, stale) = search().await;
        assert!(!String::from_utf8_lossy(&stale).contains("1.0.0"));

        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::OK);
        let (_, after) = search().await;
        assert!(
            String::from_utf8_lossy(&after).contains("1.0.0"),
            "{after:?}"
        );
    }

    /// Readiness 13: with push off the service index is the one NORA served before push existed,
    /// byte for byte; with push on it names the publish resource besides.
    #[tokio::test]
    async fn the_service_index_names_the_publish_resource_only_with_push_on() {
        let upstream = upstream().await;
        for push in [false, true] {
            let uri = upstream.uri();
            let ctx =
                create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
                    configure(cfg, &uri);
                    cfg.nuget.push = push;
                });
            let (status, index) = get(&ctx, "/nuget/v3/index.json").await;
            assert_eq!(status, StatusCode::OK);
            let index = String::from_utf8(index).unwrap();
            if push {
                insta::assert_snapshot!("nuget_service_index_push_on", index);
            } else {
                insta::assert_snapshot!("nuget_service_index_push_off", index);
            }
        }
    }

    /// Readiness 13: the flags, one by one. Push off — whatever the role or id — answers a push
    /// as NORA did before push and stores nothing: `X-NuGet-ApiKey` is not read (401), and with
    /// Basic credentials the publish path is not there (404). Push on answers as the caller and
    /// the id decide.
    #[tokio::test]
    async fn push_answers_as_its_flags_decide() {
        let upstream = upstream().await;
        for push_on in [false, true] {
            for (role, id, expected_on) in [
                (Role::Write, "Acme.Tools", StatusCode::CREATED),
                (Role::Admin, "Acme.Other", StatusCode::CREATED),
                (Role::Read, "Acme.Tools", StatusCode::FORBIDDEN),
                (Role::Write, "Not.Hosted", StatusCode::FORBIDDEN),
            ] {
                let uri = upstream.uri();
                let ctx =
                    create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
                        configure(cfg, &uri);
                        cfg.nuget.push = push_on;
                    });
                let key = token(&ctx, role.clone());
                let status = push(&ctx.app, &key, &nupkg(id, "1.0.0", b"one")).await;
                // With push off `X-NuGet-ApiKey` is not read, as before push: no credentials.
                let expected = if push_on {
                    expected_on
                } else {
                    StatusCode::UNAUTHORIZED
                };
                assert_eq!(status, expected, "push={push_on} {role:?} {id}");
                if !push_on {
                    let basic = vec![("authorization", "Basic YWxpY2U6c2VjcmV0")];
                    let package = nupkg(id, "1.0.0", b"one");
                    let resp = push_as(&ctx.app, basic, "package.nupkg", &package).await;
                    assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{id}");
                }
                if expected != StatusCode::CREATED {
                    assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new());
                }
            }
        }
    }

    /// Readiness 15: every answer to a push leaves one audit entry naming who pushed, the id and
    /// version the .nuspec gives, the answer, and the digest of what was sent.
    #[tokio::test]
    async fn every_push_answer_is_audited() {
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.audit.mode = crate::audit::AuditMode::File;
            cfg.nuget.push_limits.max_size = 4096;
            cfg.nuget.push_limits.idle_timeout = 1;
        });
        let key = token(&ctx, Role::Write);
        let first = nupkg("Acme.Tools", "1.0.0", b"one");
        let other = nupkg("Acme.Tools", "1.0.0", b"two");
        let foreign = nupkg("Public.Lib", "1.0.0", b"one");
        let large = nupkg("Acme.Tools", "2.0.0", &[7u8; 8192]);
        assert_eq!(push(&ctx.app, &key, &first).await, StatusCode::CREATED);
        assert_eq!(push(&ctx.app, &key, &first).await, StatusCode::OK);
        assert_eq!(push(&ctx.app, &key, &other).await, StatusCode::CONFLICT);
        assert_eq!(push(&ctx.app, &key, &foreign).await, StatusCode::FORBIDDEN);
        assert_eq!(
            push(&ctx.app, &key, &large).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let stalled = stalled_push(&ctx.app, &key).await;
        assert_eq!(stalled, StatusCode::REQUEST_TIMEOUT);
        ctx.state.cache_writes.settled().await;

        let path = ctx.state.audit.path().clone();
        ctx.state.audit.shutdown().await;
        let entries: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|e: &serde_json::Value| e["registry"] == "nuget")
            .collect();
        let sha = |b: &[u8]| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b));
        for (status, artifact, digest) in [
            ("201", "acme.tools@1.0.0", Some(sha(&first))),
            ("200", "acme.tools@1.0.0", Some(sha(&first))),
            ("409", "acme.tools@1.0.0", Some(sha(&other))),
            ("403", "public.lib@1.0.0", Some(sha(&foreign))),
            ("413", "", None),
            ("408", "", None),
        ] {
            let found = entries.iter().filter(|e| {
                let detail = e["detail"].as_str().unwrap_or_default();
                detail.contains(&format!("status={status}"))
                    && e["artifact"] == artifact
                    && e["actor"] == "ci"
                    && digest
                        .as_ref()
                        .is_none_or(|d| detail.contains(&format!("sha256={d}")))
            });
            assert_eq!(found.count(), 1, "{status} {artifact}: {entries:#?}");
        }
    }

    /// The server's request body limit (`server.body_limit_mb`) holds for a push as for any other
    /// request: a form over it is refused and stores nothing, though its package is within
    /// `nuget.push_limits.max_size`; a form within it pushes.
    #[tokio::test]
    async fn a_push_over_the_server_body_limit_is_refused_and_stores_nothing() {
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.server.body_limit_mb = 1;
        });
        let key = token(&ctx, Role::Write);
        let large = nupkg("Acme.Tools", "1.0.0", &vec![7u8; 1536 * 1024]);
        assert!(large.len() as u64 <= ctx.state.config.nuget.push_limits.max_size);
        assert_eq!(push(&ctx.app, &key, &large).await, StatusCode::BAD_REQUEST);
        ctx.state.cache_writes.settled().await;
        assert!(
            records(&ctx).await.is_empty(),
            "{:?}",
            nuget_keys(&ctx).await
        );

        let small = nupkg("Acme.Tools", "1.0.0", b"small");
        assert_eq!(push(&ctx.app, &key, &small).await, StatusCode::CREATED);
    }

    /// A push whose form starts and then sends nothing more.
    async fn stalled_push(app: &axum::Router, key: &str) -> StatusCode {
        let head = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=package; filename=package.nupkg\r\n\r\nPK"
        );
        use futures::StreamExt;
        let stream =
            futures::stream::once(
                async move { Ok::<_, std::io::Error>(axum::body::Bytes::from(head)) },
            )
            .chain(futures::stream::pending());
        let ct = content_type();
        send_with_headers(
            app,
            Method::PUT,
            PUSH,
            vec![("content-type", ct.as_str()), ("x-nuget-apikey", key)],
            axum::body::Body::from_stream(stream),
        )
        .await
        .status()
    }

    /// Readiness 16: pushes that send nothing hold their slots only until the idle timeout, are
    /// answered 408, and the next push takes a freed slot. While every slot is held, one more is
    /// answered 503 with `Retry-After`.
    #[tokio::test]
    async fn pushes_that_send_nothing_free_their_slots() {
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.nuget.push_limits.slots = 2;
            cfg.nuget.push_limits.idle_timeout = 1;
        });
        let key = token(&ctx, Role::Write);
        let mut stalled = tokio::task::JoinSet::new();
        for _ in 0..2 {
            let (app, key) = (ctx.app.clone(), key.clone());
            stalled.spawn(async move { stalled_push(&app, &key).await });
        }
        // Both slots are held once each stalled push has started its form.
        let mut waited = 0;
        while ctx.state.nuget_push_slots.available_permits() > 0 {
            assert!(waited < 500, "the stalled pushes never took their slots");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            waited += 1;
        }
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let busy = push_as(
            &ctx.app,
            vec![("x-nuget-apikey", key.as_str())],
            "package.nupkg",
            &package,
        )
        .await;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(busy.headers().contains_key("retry-after"));
        while let Some(stalled) = stalled.join_next().await {
            assert_eq!(stalled.unwrap(), StatusCode::REQUEST_TIMEOUT);
        }
        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::CREATED);
    }

    /// The authorization of a push, one rule at a time: a role that writes, an id already
    /// hosted, and the caller's namespace scope holding the id — enforced even where the
    /// provider only audits its scope.
    #[test]
    fn a_push_is_authorized_by_role_hosting_and_scope() {
        use crate::auth::NamespaceAuthority;
        use crate::config::ScopeEnforcement;
        let package = || {
            super::pushed_package(std::io::Cursor::new(nupkg("Acme.Tools", "1.0.0", b"one")))
                .unwrap()
        };
        let scoped = |scope: &str, mode| {
            NamespaceAuthority::from_oidc_scopes("ci", [&[scope.to_string()][..]], mode)
        };
        let free = NamespaceAuthority::Unrestricted;
        let refused = |r: Result<super::AuthorizedPush, super::PushRefused>| r.err();
        use super::PushRefused::*;
        for (role, authority, hosted, expected) in [
            (Some(Role::Write), free.clone(), true, None),
            (Some(Role::Admin), free.clone(), true, None),
            (Some(Role::Read), free.clone(), true, Some(NoWriteRole)),
            (None, free.clone(), true, Some(NoWriteRole)),
            (Some(Role::Write), free.clone(), false, Some(NotHosted)),
            (
                Some(Role::Write),
                scoped("acme.*", ScopeEnforcement::Enforce),
                true,
                None,
            ),
            (
                Some(Role::Write),
                scoped("other.*", ScopeEnforcement::Enforce),
                true,
                Some(OutOfScope),
            ),
            (
                Some(Role::Write),
                scoped("other.*", ScopeEnforcement::Audit),
                true,
                Some(OutOfScope),
            ),
            (
                Some(Role::Write),
                scoped("acme.*", ScopeEnforcement::Audit),
                true,
                None,
            ),
        ] {
            let got = refused(super::authorize_push(
                role.as_ref(),
                &authority,
                hosted,
                package(),
            ));
            assert_eq!(got, expected, "{role:?} {authority:?} hosted={hosted}");
        }
    }

    /// The SHA-256 of `bytes`, as a record names it.
    fn sha(bytes: &[u8]) -> String {
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes))
    }

    /// `PUT` of `body` as it is, with `key` as `X-NuGet-ApiKey`.
    async fn push_body(app: &axum::Router, key: &str, body: axum::body::Body) -> StatusCode {
        let ct = content_type();
        send_with_headers(
            app,
            Method::PUT,
            PUSH,
            vec![("content-type", ct.as_str()), ("x-nuget-apikey", key)],
            body,
        )
        .await
        .status()
    }

    /// A body of `head`, then — after a pause — `middle`, and then `times` chunks of 64 KiB of
    /// `filler`, counting the bytes the server has taken of it.
    fn counted_body(
        head: Vec<u8>,
        middle: Vec<u8>,
        filler: u8,
        times: usize,
    ) -> (
        axum::body::Body,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use futures::StreamExt;
        let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&taken);
        let chunk = axum::body::Bytes::from(vec![filler; 64 * 1024]);
        let middle = futures::stream::once(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            axum::body::Bytes::from(middle)
        });
        let stream = futures::stream::once(async move { axum::body::Bytes::from(head) })
            .chain(middle)
            .chain(futures::stream::iter(0..times).map(move |_| chunk.clone()))
            .map(move |bytes| {
                counter.fetch_add(bytes.len(), std::sync::atomic::Ordering::SeqCst);
                Ok::<_, std::io::Error>(bytes)
            });
        (axum::body::Body::from_stream(stream), taken)
    }

    /// The form around the package, outside it: a preamble with no boundary, or the headers of
    /// the part that never end, is refused once it is larger than any client sends — before the
    /// server has taken in more than a little of it, not at the limit of a request body. Nothing
    /// is stored.
    #[tokio::test]
    async fn a_form_head_larger_than_a_client_sends_is_refused_early() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let part = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=package; filename=package.nupkg\r\n"
        );
        // The package's part whole, and the headers of another after it, sent once the package
        // is being read.
        let mut after = nupkg("Acme.Tools", "1.0.0", b"one");
        after.extend_from_slice(format!("\r\n--{BOUNDARY}\r\nX-Padding: ").as_bytes());
        for (case, head, middle) in [
            ("preamble", b"x".to_vec(), b"x".to_vec()),
            (
                "part headers",
                part.clone().into_bytes(),
                b"X-Padding: ".to_vec(),
            ),
            (
                "headers of a part after the package",
                format!("{part}\r\n").into_bytes(),
                after,
            ),
        ] {
            // Then 32 MiB that never holds a boundary or the end of the headers.
            let (body, taken) = counted_body(head, middle, b'a', 512);
            assert_eq!(
                push_body(&ctx.app, &key, body).await,
                StatusCode::BAD_REQUEST,
                "{case}"
            );
            let taken = taken.load(std::sync::atomic::Ordering::SeqCst);
            assert!(taken <= 1024 * 1024, "{case}: {taken} bytes taken in");
        }
        assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new());

        // The bound is on what comes outside the package: a whole form of a package larger than
        // it, sent in one chunk, pushes.
        let large = nupkg("Acme.Tools", "1.0.0", &[7u8; 1024 * 1024]);
        assert_eq!(push(&ctx.app, &key, &large).await, StatusCode::CREATED);
    }

    /// `PUT` of `chunks`, one chunk of the body each, with `key` as `X-NuGet-ApiKey`: the status
    /// and the body of the answer.
    async fn push_chunks(
        app: &axum::Router,
        key: &str,
        chunks: Vec<Vec<u8>>,
    ) -> (StatusCode, String) {
        use futures::StreamExt;
        let stream = futures::stream::iter(chunks)
            .map(|chunk| Ok::<_, std::io::Error>(axum::body::Bytes::from(chunk)));
        let ct = content_type();
        let resp = send_with_headers(
            app,
            Method::PUT,
            PUSH,
            vec![("content-type", ct.as_str()), ("x-nuget-apikey", key)],
            axum::body::Body::from_stream(stream),
        )
        .await;
        let status = resp.status();
        let body = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
        (status, body)
    }

    /// The files left in the push spool.
    fn spooled(ctx: &TestContext) -> Vec<std::path::PathBuf> {
        let spool =
            std::path::Path::new(&ctx.state.config.storage.path).join(super::PUSH_TEMP_SUBDIR);
        std::fs::read_dir(&spool)
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default()
    }

    /// The head of a push's form — up to the end of the headers of its first part — is judged by
    /// its bytes, not by how the body is cut: the first boundary cut in two with the headers and
    /// a MiB of the package in the next chunk, and a form sent a byte at a time, push as the same
    /// form in one chunk does, and the package is served as its bytes.
    #[tokio::test]
    async fn a_form_head_pushes_however_the_body_is_cut() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);

        let package = nupkg("Acme.Tools", "1.0.0", &[7u8; 1024 * 1024]);
        let body = form("package.nupkg", &package);
        let head_end = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let half = BOUNDARY.len() / 2;
        let cut = vec![
            body[..half].to_vec(),
            body[half..head_end + 1024 * 1024].to_vec(),
            body[head_end + 1024 * 1024..].to_vec(),
        ];
        let (status, why) = push_chunks(&ctx.app, &key, cut).await;
        assert_eq!(status, StatusCode::CREATED, "{why}");
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, package));

        let small = nupkg("Acme.Tools", "2.0.0", b"two");
        let bytes = form("package.nupkg", &small)
            .into_iter()
            .map(|b| vec![b])
            .collect();
        let pushed = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            push_chunks(&ctx.app, &key, bytes),
        )
        .await
        .expect("a form a byte at a time pushes within 30 s");
        assert_eq!(pushed.0, StatusCode::CREATED, "{}", pushed.1);
        assert_eq!(
            get(
                &ctx,
                "/nuget/v3/flatcontainer/acme.tools/2.0.0/acme.tools.2.0.0.nupkg"
            )
            .await,
            (StatusCode::OK, small)
        );
    }

    /// The head of a form, judged by its bytes alone: the same verdict whatever chunks it comes
    /// in, the bound counted to the end of the first part's headers from the start of the body,
    /// and the head read as the parser reads it — blank lines before the first boundary, and a
    /// blank line right after it, do not end the headers.
    #[test]
    fn a_form_head_is_the_same_however_it_is_cut() {
        const MAX: usize = super::PUSH_FORM_HEAD_MAX as usize;
        // The verdict on `body` sent in chunks of `size`, and whether the head was passed.
        let judge = |body: &[u8], size: usize| {
            let mut head = super::FirstHead::new(Some(BOUNDARY));
            let within = body.chunks(size).all(|chunk| head.take(chunk));
            (within, head.stage == super::HeadStage::Passed)
        };
        let part = format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=package\r\n\r\n");
        let headers_end = |filler: usize| {
            // A preamble of `filler` bytes of blank lines, then the part's head.
            let mut body = b"\r\n".repeat(filler / 2);
            body.extend_from_slice(&b"x".repeat(filler % 2));
            body.extend_from_slice(part.as_bytes());
            body
        };
        let exact = headers_end(MAX - part.len());
        assert_eq!(exact.len(), MAX);
        let past = headers_end(MAX - part.len() + 1);
        assert_eq!(past.len(), MAX + 1);
        let over = headers_end(MAX - part.len() + 2);
        let mut with_package = exact.clone();
        with_package.extend_from_slice(&[7u8; 200 * 1024]);
        let mut padded = format!("--{BOUNDARY} \t \r\nX: y\r\n\r\n").into_bytes();
        padded.extend_from_slice(&[7u8; 100]);
        // A blank line right after the boundary is the parser's empty first header line only
        // if another follows: it does not end the headers.
        let mut blank_then = format!("--{BOUNDARY}\r\n\r\n").into_bytes();
        blank_then.extend_from_slice(&[b'a'; MAX]);
        for (case, body, expected) in [
            ("a client's head", part.clone().into_bytes(), (true, true)),
            ("a head ending at the bound", exact, (true, true)),
            ("a head ending a byte past the bound", past, (false, false)),
            ("a head ending past the bound", over, (false, false)),
            (
                "a head and a package past the bound",
                with_package,
                (true, true),
            ),
            ("padding after the boundary", padded, (true, true)),
            (
                "a blank line right after the boundary",
                blank_then,
                (false, false),
            ),
            (
                "a boundary the parser refuses",
                format!("--{BOUNDARY}x\r\n").into_bytes(),
                (true, true),
            ),
            ("no boundary", vec![b'x'; MAX + 1], (false, false)),
        ] {
            for size in [1, 2, 3, 7, BOUNDARY.len(), 4096, 64 * 1024, body.len()] {
                assert_eq!(judge(&body, size), expected, "{case}, chunks of {size}");
            }
        }
        // With no boundary the parser refuses the form; the head is not looked at.
        assert!(super::FirstHead::new(None).take(&vec![b'x'; 2 * MAX]));
    }

    /// The end of a form, judged by its bytes alone: the same verdict whatever chunks it comes in.
    /// The package ends at the first `\r\n--<boundary>`, however much of one comes before it; after
    /// the closing boundary only line breaks, spaces and tabs come, at most the bound of them;
    /// another part or a broken boundary line is left to the parser.
    #[test]
    fn the_end_of_a_form_is_the_same_however_it_is_cut() {
        use super::EndRefused::{GoesOn, Over};
        const MAX: usize = super::PUSH_FORM_HEAD_MAX as usize;
        let judge = |body: &[u8], size: usize| {
            let mut end = super::FormEnd::new(BOUNDARY);
            end.start();
            let verdict = body
                .chunks(size)
                .map(|chunk| end.take(chunk))
                .find(Result::is_err)
                .unwrap_or(Ok(()));
            (verdict, end.ended())
        };
        let closed = |package: &str, tail: &[u8]| {
            let mut body = format!("{package}\r\n--{BOUNDARY}--").into_bytes();
            body.extend_from_slice(tail);
            body
        };
        let half = &BOUNDARY[..BOUNDARY.len() / 2];
        let near = format!("PK\r\n--{half}\r\n-\r\r\n-\r\n--x--{BOUNDARY}--");
        for (case, body, expected) in [
            (
                "the closing boundary alone",
                closed("PK", b""),
                (Ok(()), true),
            ),
            (
                "the client's line break",
                closed("PK", b"\r\n"),
                (Ok(()), true),
            ),
            (
                "line breaks, spaces and tabs",
                closed("PK", b"\r\n\r\n  \t\r\n"),
                (Ok(()), true),
            ),
            (
                "the bound of line breaks",
                closed("PK", &b"\r\n".repeat(MAX / 2)),
                (Ok(()), true),
            ),
            (
                "a byte past the bound",
                closed("PK", &b" ".repeat(MAX + 1)),
                (Err(Over), false),
            ),
            ("an empty package", closed("", b"\r\n"), (Ok(()), true)),
            // Near misses of the delimiter in the package do not end it.
            (
                "near misses in the package",
                closed(&near, b"\r\n"),
                (Ok(()), true),
            ),
            // The first delimiter decides: a closing boundary after another part's is not the end.
            (
                "a closing boundary after the first delimiter",
                format!("PK\r\n--{BOUNDARY}x\r\n--{BOUNDARY}--\r\n").into_bytes(),
                (Ok(()), false),
            ),
            ("a byte after it", closed("PK", b"x"), (Err(GoesOn), false)),
            (
                "a byte after its line break",
                closed("PK", b"\r\nx"),
                (Err(GoesOn), false),
            ),
            (
                "a line feed alone",
                closed("PK", b"\n"),
                (Err(GoesOn), false),
            ),
            (
                "a carriage return then a byte",
                closed("PK", b"\r "),
                (Err(GoesOn), false),
            ),
            (
                "a carriage return the body ends on",
                closed("PK", b"\r\n\r"),
                (Ok(()), false),
            ),
            (
                "another part",
                format!("PK\r\n--{BOUNDARY}\r\nX: y\r\n\r\nmore").into_bytes(),
                (Ok(()), false),
            ),
            (
                "a boundary line the parser refuses",
                format!("PK\r\n--{BOUNDARY}-x").into_bytes(),
                (Ok(()), false),
            ),
            ("no closing boundary", b"PK".to_vec(), (Ok(()), false)),
        ] {
            for size in [
                1,
                2,
                3,
                7,
                BOUNDARY.len(),
                BOUNDARY.len() + 4,
                4096,
                body.len(),
            ] {
                assert_eq!(judge(&body, size), expected, "{case}, chunks of {size}");
            }
        }
        // Before the headers of the first part end, nothing is judged.
        assert_eq!(super::FormEnd::new(BOUNDARY).take(b"x"), Ok(()));
    }

    /// More than the bound outside the package is refused wherever it is: a preamble of empty
    /// lines before the first boundary, a header line of the package's part, and the headers of
    /// a part after the package — each in one chunk with the rest of the form, and the preamble
    /// cut too. Nothing is stored or left in the spool.
    #[tokio::test]
    async fn a_form_head_over_the_bound_is_refused_in_any_chunk() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let whole = form("package.nupkg", &package);
        let padding = "a".repeat(100 * 1024);

        let mut preamble = b"\r\n\r\n".repeat(25 * 1024);
        preamble.extend_from_slice(&whole);

        let mut header = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=package; filename=package.nupkg\r\nX-Padding: {padding}\r\n\r\n"
        )
        .into_bytes();
        header.extend_from_slice(&package);
        header.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());

        // The package's part up to the next boundary, then the headers of a part after it: the
        // parser takes the chunk after the package as it ends the package's part, so the headers
        // come in a chunk after that one, counted, and the chunk that takes them over the bound
        // is refused itself.
        let mut after = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=package; filename=package.nupkg\r\n\r\n"
        )
        .into_bytes();
        after.extend_from_slice(&package);
        after.extend_from_slice(format!("\r\n--{BOUNDARY}").as_bytes());
        let tail =
            format!("\r\nX-Padding: {padding}\r\n\r\nmore\r\n--{BOUNDARY}--\r\n").into_bytes();

        let preamble_cut = preamble.chunks(48 * 1024).map(<[u8]>::to_vec).collect();
        for (case, chunks) in [
            ("a preamble of empty lines", vec![preamble]),
            ("a preamble of empty lines, cut", preamble_cut),
            ("a header line of the package's part", vec![header]),
            (
                "the headers of a part after the package",
                vec![after, tail[..4].to_vec(), tail[4..].to_vec()],
            ),
        ] {
            let (status, why) = push_chunks(&ctx.app, &key, chunks).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {why}");
            assert!(why.contains("outside the package"), "{case}: {why}");
            assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new(), "{case}");
            assert_eq!(spooled(&ctx), Vec::<std::path::PathBuf>::new(), "{case}");
        }
    }

    /// A push is a form of one part, `package`, that ends. A part under another name, a form
    /// whose closing boundary never comes — the body ending or stalling after the package — and
    /// a form with a part after the package are refused, 400 or 408, and store nothing. The
    /// whole form then pushes.
    #[tokio::test]
    async fn a_push_is_a_whole_form_of_one_package_part() {
        use futures::StreamExt;
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.nuget.push_limits.idle_timeout = 1;
        });
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let part = |name: &str, tail: &str| {
            let mut body = format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name={name}; filename=package.nupkg\r\n\r\n"
            )
            .into_bytes();
            body.extend_from_slice(&package);
            body.extend_from_slice(tail.replace("{B}", BOUNDARY).as_bytes());
            body
        };
        let open = part("package", "\r\n--{B}");
        let stalled =
            futures::stream::once(
                async move { Ok::<_, std::io::Error>(axum::body::Bytes::from(open)) },
            )
            .chain(futures::stream::pending());
        for (case, body, expected) in [
            (
                "a part not named package",
                axum::body::Body::from(part("file", "\r\n--{B}--\r\n")),
                StatusCode::BAD_REQUEST,
            ),
            (
                "a body that ends inside the package",
                axum::body::Body::from(part("package", "")),
                StatusCode::BAD_REQUEST,
            ),
            (
                "a body that ends before the closing boundary",
                axum::body::Body::from(part("package", "\r\n--{B}")),
                StatusCode::BAD_REQUEST,
            ),
            (
                "a part after the package",
                axum::body::Body::from(part(
                    "package",
                    "\r\n--{B}\r\nContent-Disposition: form-data; name=extra\r\n\r\nmore\r\n--{B}--\r\n",
                )),
                StatusCode::BAD_REQUEST,
            ),
            (
                "a body that stalls before the closing boundary",
                axum::body::Body::from_stream(stalled),
                StatusCode::REQUEST_TIMEOUT,
            ),
        ] {
            assert_eq!(push_body(&ctx.app, &key, body).await, expected, "{case}");
            assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new(), "{case}");
        }
        // The name as RFC 7578 writes it, quoted, is the same part.
        let quoted = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"package\"; filename=\"package.nupkg\"\r\n\r\n"
        );
        let mut body = quoted.into_bytes();
        body.extend_from_slice(&package);
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        assert_eq!(
            push_body(&ctx.app, &key, axum::body::Body::from(body)).await,
            StatusCode::CREATED
        );
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, package));
    }

    /// The package's part up to its closing boundary, `--` and all, as the NuGet client sends it.
    fn closed_form(package: &[u8]) -> Vec<u8> {
        let mut body = form("package.nupkg", package);
        body.truncate(body.len() - 2);
        assert!(body.ends_with(format!("--{BOUNDARY}--").as_bytes()));
        body
    }

    /// A push is taken as received only once its body has ended, and after the closing boundary
    /// only line breaks, spaces and tabs come: bytes after it in the chunk that ends the package
    /// or in a chunk of their own — sent at once or once the parser has had the whole form —
    /// the closing boundary cut between chunks before them, line breaks past the bound, and a
    /// body that fails after the closing boundary are refused, 400, and store nothing; the
    /// version is not served, the spool is empty, and the push of the form alone is then 201.
    #[tokio::test]
    async fn a_push_whose_body_goes_on_after_its_closing_boundary_is_refused() {
        use futures::StreamExt;
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let closed = closed_form(&package);
        let with = |tail: &[u8]| {
            let mut body = closed.clone();
            body.extend_from_slice(tail);
            body
        };
        let cut = closed.len() - 1;
        let mut padded = with(&b"\r\n".repeat(33 * 1024));
        padded.extend_from_slice(b"\r\n");
        for (case, chunks, why) in [
            (
                "bytes after it in the chunk that ends the package",
                vec![with(b"\r\njunk")],
                "after its closing boundary",
            ),
            (
                "bytes right after it",
                vec![with(b"x")],
                "after its closing boundary",
            ),
            (
                "bytes in a chunk of their own",
                vec![with(b"\r\n"), b"junk".to_vec()],
                "after its closing boundary",
            ),
            (
                "the closing boundary cut, then bytes",
                vec![closed[..cut].to_vec(), with(b"junk")[cut..].to_vec()],
                "after its closing boundary",
            ),
            (
                "a line feed alone",
                vec![with(b"\n")],
                "after its closing boundary",
            ),
            (
                "a carriage return the body ends on",
                vec![with(b"\r\n\r")],
                "after its closing boundary",
            ),
            (
                "line breaks past the bound",
                vec![padded],
                "outside the package",
            ),
        ] {
            let (status, answer) = push_chunks(&ctx.app, &key, chunks).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {answer}");
            assert!(answer.contains(why), "{case}: {answer}");
            ctx.state.cache_writes.settled().await;
            assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new(), "{case}");
            assert_eq!(spooled(&ctx), Vec::<std::path::PathBuf>::new(), "{case}");
            assert_eq!(get(&ctx, FILE).await.0, StatusCode::NOT_FOUND, "{case}");
        }

        // The form whole at once, then — once the parser has had all of it — bytes, or the body
        // failing: a request cut short is not a push.
        let reset = || Err(std::io::Error::other("the connection was reset"));
        for (case, then, why) in [
            (
                "bytes sent later",
                Ok(axum::body::Bytes::from_static(b"junk")),
                "after its closing boundary",
            ),
            (
                "line breaks past the bound sent later",
                Ok(axum::body::Bytes::from(b"\r\n".repeat(33 * 1024))),
                "outside the package",
            ),
            // Refused while the package or after it is read, as the body fails.
            ("the body failing", reset(), ""),
        ] {
            for later in [false, true] {
                let first = futures::stream::once({
                    let form = with(b"\r\n");
                    async move { Ok(axum::body::Bytes::from(form)) }
                });
                let then = futures::stream::once({
                    let then = match &then {
                        Ok(bytes) => Ok(bytes.clone()),
                        Err(_) => reset(),
                    };
                    async move {
                        if later {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        then
                    }
                });
                let body = axum::body::Body::from_stream(first.chain(then));
                let resp = send_with_headers(
                    &ctx.app,
                    Method::PUT,
                    PUSH,
                    vec![
                        ("content-type", content_type().as_str()),
                        ("x-nuget-apikey", &key),
                    ],
                    body,
                )
                .await;
                let status = resp.status();
                let answer = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "{case}, later {later}: {answer}"
                );
                assert!(answer.contains(why), "{case}, later {later}: {answer}");
                ctx.state.cache_writes.settled().await;
                assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new(), "{case}");
                assert_eq!(spooled(&ctx), Vec::<std::path::PathBuf>::new(), "{case}");
            }
        }

        let (status, answer) = push_chunks(&ctx.app, &key, vec![with(b"\r\n")]).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, package));
    }

    /// After the closing boundary a form may end at once, with the line break the NuGet client
    /// sends, or with more line breaks, spaces and tabs, in one chunk or many, and before the
    /// first boundary may come a preamble of line breaks: each pushes, and the package is served
    /// as its bytes.
    #[tokio::test]
    async fn a_closing_boundary_followed_by_line_breaks_pushes() {
        let upstream = upstream().await;
        let ctx = context(&upstream);
        let key = token(&ctx, Role::Write);
        let padding = b"\r\n\r\n  \t\r\n".to_vec();
        for (n, (case, tail, bytewise)) in [
            ("nothing", Vec::new(), false),
            ("the client's line break", b"\r\n".to_vec(), false),
            ("line breaks, spaces and tabs", padding.clone(), false),
            ("the same a byte at a time", padding.clone(), true),
            (
                "the bound of line breaks",
                b"\r\n".repeat(32 * 1024 - 1),
                false,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let version = format!("1.0.{n}");
            let package = nupkg("Acme.Tools", &version, case.as_bytes());
            let closed = closed_form(&package);
            let chunks = if bytewise {
                let mut chunks = vec![closed];
                chunks.extend(tail.iter().map(|b| vec![*b]));
                chunks
            } else {
                let mut body = closed;
                body.extend_from_slice(&tail);
                vec![body]
            };
            let (status, answer) = push_chunks(&ctx.app, &key, chunks).await;
            assert_eq!(status, StatusCode::CREATED, "{case}: {answer}");
            let file =
                format!("/nuget/v3/flatcontainer/acme.tools/{version}/acme.tools.{version}.nupkg");
            assert_eq!(get(&ctx, &file).await, (StatusCode::OK, package), "{case}");
        }
        // A preamble of line breaks before the first boundary is not the end of the package.
        let package = nupkg("Acme.Tools", "2.0.0", b"preamble");
        let mut body = b"\r\n\r\n".to_vec();
        body.extend_from_slice(&form("package.nupkg", &package));
        let (status, answer) = push_chunks(&ctx.app, &key, vec![body]).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        assert_eq!(
            get(
                &ctx,
                "/nuget/v3/flatcontainer/acme.tools/2.0.0/acme.tools.2.0.0.nupkg"
            )
            .await,
            (StatusCode::OK, package)
        );
    }

    /// A body that stalls after its closing boundary is answered 408 once the idle timeout has
    /// passed: nothing is stored, the spool is empty and the slot is free.
    #[tokio::test]
    async fn a_body_that_stalls_after_its_closing_boundary_is_408() {
        use futures::StreamExt;
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.nuget.push_limits.slots = 1;
            cfg.nuget.push_limits.idle_timeout = 1;
        });
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let mut body = closed_form(&package);
        body.extend_from_slice(b"\r\n");
        let stalled =
            futures::stream::once(
                async move { Ok::<_, std::io::Error>(axum::body::Bytes::from(body)) },
            )
            .chain(futures::stream::pending());
        let started = std::time::Instant::now();
        let status = push_body(&ctx.app, &key, axum::body::Body::from_stream(stalled)).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        ctx.state.cache_writes.settled().await;
        assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new());
        assert_eq!(spooled(&ctx), Vec::<std::path::PathBuf>::new());
        assert_eq!(ctx.state.nuget_push_slots.available_permits(), 1);
        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::CREATED);
    }

    /// Readiness 10: the store failing to write the record of a version answers 503, and the
    /// version is not served; once the store is back, the push again is 201 and the version is
    /// served as its bytes.
    #[tokio::test]
    async fn a_record_the_store_cannot_write_is_503_and_the_push_again_201() {
        let upstream = upstream().await;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let uri = upstream.uri();
        let ctx = crate::test_helpers::create_test_context_with_auth_storage_and_config(
            &[("alice", "secret")],
            storage,
            move |cfg| configure(cfg, &uri),
        );
        let key = token(&ctx, Role::Write);
        let package = nupkg("Acme.Tools", "1.0.0", b"one");

        outage.fail_writes_of("/version.json");
        assert_eq!(
            push(&ctx.app, &key, &package).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(get(&ctx, FILE).await.0, StatusCode::NOT_FOUND);
        let (_, listed) = get(&ctx, "/nuget/v3/flatcontainer/acme.tools/index.json").await;
        assert!(!String::from_utf8_lossy(&listed).contains("1.0.0"));

        outage.end();
        assert_eq!(push(&ctx.app, &key, &package).await, StatusCode::CREATED);
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, package));
        assert!(upstream.received_requests().await.unwrap().is_empty());
    }

    /// The records of versions stored, one per version.
    async fn records(ctx: &TestContext) -> Vec<String> {
        let mut keys = nuget_keys(ctx).await;
        keys.retain(|k| k.ends_with("/version.json"));
        keys
    }

    /// Readiness 11: two pushes of one version as other bytes at once — the first held at its
    /// record while the second has passed its checks. One is recorded (201), the other refused
    /// 409, and the version is served as the bytes of the one recorded.
    #[tokio::test]
    async fn concurrent_pushes_of_one_version_record_one_of_them() {
        let upstream = upstream().await;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let uri = upstream.uri();
        let ctx = crate::test_helpers::create_test_context_with_auth_storage_and_config(
            &[("alice", "secret")],
            storage,
            move |cfg| configure(cfg, &uri),
        );
        let key = token(&ctx, Role::Write);
        let first = nupkg("Acme.Tools", "1.0.0", b"one");
        let second = nupkg("Acme.Tools", "1.0.0", b"two");
        let hold = outage.hold_write_of("/version.json", sha(&first).as_bytes());
        let one = push(&ctx.app, &key, &first);
        let rest = async {
            // CANCEL-SAFETY: `reached` only waits on a notification; dropping it on the deadline
            // fails the test and leaves nothing behind.
            tokio::time::timeout(std::time::Duration::from_secs(20), hold.reached())
                .await
                .expect("the first push never reached its record");
            let two = push(&ctx.app, &key, &second);
            tokio::pin!(two);
            // The second has passed its checks once it holds the version's lock as well (the
            // lock's table, the first push, the second and this test), or has ended: a commit not
            // under the lock is still judged by what is recorded.
            let lock = ctx.state.publish_lock("nuget/hosted/acme.tools@1.0.0");
            let mut ended = None;
            let mut waited = 0;
            while std::sync::Arc::strong_count(&lock) < 4 {
                assert!(waited < 2000, "the second push never reached the version");
                // CANCEL-SAFETY: the sleep is dropped when the second push ends first; the push is
                // polled through `&mut`, so it is not dropped, and once ended it is not polled again.
                tokio::select! {
                    answer = &mut two => {
                        ended = Some(answer);
                        break;
                    }
                    () = tokio::time::sleep(std::time::Duration::from_millis(10)) => {}
                }
                waited += 1;
            }
            hold.release();
            match ended {
                Some(answer) => answer,
                None => two.await,
            }
        };
        let (one, two) = futures::future::join(one, rest).await;
        let answers = [one, two];

        let winner = match answers {
            [StatusCode::CREATED, StatusCode::CONFLICT] => first,
            [StatusCode::CONFLICT, StatusCode::CREATED] => second,
            other => panic!("one push recorded and one refused, not {other:?}"),
        };
        assert_eq!(get(&ctx, FILE).await, (StatusCode::OK, winner));
        assert_eq!(records(&ctx).await.len(), 1);
    }

    /// Readiness 11: a push and an import of other bytes of one version at once — the import a
    /// process of its own, outside the server's lock. Whichever records first decides the
    /// version's bytes; the other is refused, and the version is served as the first one's.
    #[tokio::test]
    async fn a_push_and_an_import_of_one_version_at_once_record_one() {
        for import_first in [true, false] {
            let upstream = upstream().await;
            let (storage, outage) = crate::test_helpers::outage_storage();
            let uri = upstream.uri();
            let ctx = crate::test_helpers::create_test_context_with_auth_storage_and_config(
                &[("alice", "secret")],
                storage,
                move |cfg| configure(cfg, &uri),
            );
            let key = token(&ctx, Role::Write);
            let pushed = nupkg("Acme.Tools", "1.0.0", b"pushed");
            let imported = nupkg("Acme.Tools", "1.0.0", b"imported");
            let import = |package: Vec<u8>| {
                let storage = ctx.state.storage.clone();
                async move {
                    let staged = tempfile::NamedTempFile::new().unwrap();
                    std::fs::write(staged.path(), &package).unwrap();
                    let read =
                        super::pushed_package(std::io::Cursor::new(package.clone())).unwrap();
                    super::commit_imported_package(&storage, &read, staged.path(), &sha(&package))
                        .await
                }
            };
            let winner = if import_first {
                // The push holds at its record; the import records meanwhile.
                let hold = outage.hold_write_of("/version.json", sha(&pushed).as_bytes());
                let (app, owned_key, owned) = (ctx.app.clone(), key.clone(), pushed.clone());
                let push_task = tokio::spawn(async move { push(&app, &owned_key, &owned).await });
                // CANCEL-SAFETY: as above, a notification only.
                tokio::time::timeout(std::time::Duration::from_secs(20), hold.reached())
                    .await
                    .expect("the push never reached its record");
                assert_eq!(
                    import(imported.clone()).await.unwrap(),
                    super::Committed::Recorded
                );
                hold.release();
                assert_eq!(push_task.await.unwrap(), StatusCode::CONFLICT);
                imported
            } else {
                // The import holds at its record; the push records meanwhile.
                let hold = outage.hold_write_of("/version.json", sha(&imported).as_bytes());
                let import_task = tokio::spawn(import(imported.clone()));
                // CANCEL-SAFETY: as above, a notification only.
                tokio::time::timeout(std::time::Duration::from_secs(20), hold.reached())
                    .await
                    .expect("the import never reached its record");
                assert_eq!(push(&ctx.app, &key, &pushed).await, StatusCode::CREATED);
                hold.release();
                let refused = import_task.await.unwrap();
                assert!(
                    matches!(refused, Err(super::CommitError::OtherBytes { .. })),
                    "{refused:?}"
                );
                pushed
            };
            assert_eq!(
                get(&ctx, FILE).await,
                (StatusCode::OK, winner),
                "import first: {import_first}"
            );
            assert_eq!(records(&ctx).await.len(), 1, "import first: {import_first}");
        }
    }

    /// Readiness 4, through the server's own layers: a JWT whose provider only audits its
    /// namespace scope, sent as `dotnet nuget push -k` sends a key, pushes no id outside the
    /// scope of its rule — 403 and no key stored — and pushes the one inside it.
    #[tokio::test]
    async fn an_oidc_push_outside_its_scope_is_refused_by_the_server() {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let upstream = upstream().await;
        let issuer = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                crate::auth::oidc_integration_tests::TEST_JWKS_JSON,
                "application/json",
            ))
            .mount(&issuer)
            .await;
        let (uri, iss) = (upstream.uri(), issuer.uri());
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.auth.oidc = crate::config::OidcConfig {
                enabled: true,
                leeway_secs: 60,
                jwks_cache_secs: 300,
                providers: vec![crate::config::OidcProvider {
                    name: "ci".to_string(),
                    issuer: iss.clone(),
                    jwks_uri: Some(format!("{iss}/jwks")),
                    audience: "nora".to_string(),
                    any_audience: false,
                    algorithms: vec!["RS256".to_string()],
                    max_token_lifetime_secs: 900,
                    namespace_scope: vec!["*".to_string()],
                    namespace_scope_enforcement: crate::config::ScopeEnforcement::Audit,
                    enabled: true,
                    role_rules: vec![crate::config::OidcRoleRule {
                        pattern: "repo:acme/*".to_string(),
                        role: "write".to_string(),
                        namespace_scope: Some(vec!["acme.other".to_string()]),
                    }],
                }],
            };
        });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key-1".to_string());
        let claims = serde_json::json!({
            "iss": issuer.uri(), "sub": "repo:acme/tools", "aud": "nora", "iat": now, "exp": now + 600,
        });
        let pem = crate::auth::oidc_integration_tests::TEST_RSA_PRIVATE_KEY;
        let jwt = encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        )
        .unwrap();

        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        assert_eq!(push(&ctx.app, &jwt, &package).await, StatusCode::FORBIDDEN);
        assert_eq!(nuget_keys(&ctx).await, Vec::<String>::new());
        let inside = nupkg("Acme.Other", "1.0.0", b"one");
        assert_eq!(push(&ctx.app, &jwt, &inside).await, StatusCode::CREATED);
        assert!(nuget_keys(&ctx)
            .await
            .iter()
            .all(|k| !k.contains("acme.tools")));
    }

    /// Readiness 9 (server): a store whose conditional create is known but that fails the probe
    /// leaves push off, as one not known does — even once the store is healthy again.
    #[tokio::test]
    async fn push_is_off_over_a_known_store_that_fails_the_probe() {
        let upstream = upstream().await;
        let (storage, outage) = crate::test_helpers::outage_storage();
        outage.fail_writes_of("");
        let uri = upstream.uri();
        let ctx = crate::test_helpers::create_test_context_with_auth_storage_and_config(
            &[("alice", "secret")],
            storage,
            move |cfg| configure(cfg, &uri),
        );
        outage.end();
        let basic = vec![("authorization", "Basic YWxpY2U6c2VjcmV0")];
        let package = nupkg("Acme.Tools", "1.0.0", b"one");
        let status = push_as(&ctx.app, basic, "package.nupkg", &package)
            .await
            .status();
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (_, index) = get(&ctx, "/nuget/v3/index.json").await;
        assert!(!String::from_utf8_lossy(&index).contains("PackagePublish"));
        assert_eq!(records(&ctx).await, Vec::<String>::new());
    }

    /// Readiness 16: a push that keeps sending, each part sooner than the idle timeout, but has
    /// not ended by its deadline is answered 408; its slot is free again and its spooled file
    /// gone.
    #[tokio::test]
    async fn a_push_that_outlasts_its_deadline_is_408_and_leaves_nothing() {
        use futures::StreamExt;
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_auth_and_config(&[("alice", "secret")], move |cfg| {
            configure(cfg, &uri);
            cfg.nuget.push_limits.slots = 2;
            cfg.nuget.push_limits.idle_timeout = 2;
            cfg.nuget.push_limits.deadline = 1;
        });
        let key = token(&ctx, Role::Write);
        let head = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=package; filename=package.nupkg\r\n\r\nPK"
        );
        // A byte every 300 ms for 6 s, then the body ends without its closing boundary.
        let trickle = futures::stream::iter(0..20).then(|_| async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            axum::body::Bytes::from_static(b"x")
        });
        let stream = futures::stream::once(async move { axum::body::Bytes::from(head) })
            .chain(trickle)
            .map(Ok::<_, std::io::Error>);
        let started = std::time::Instant::now();
        let status = push_body(&ctx.app, &key, axum::body::Body::from_stream(stream)).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        assert_eq!(ctx.state.nuget_push_slots.available_permits(), 2);
        let spool =
            std::path::Path::new(&ctx.state.config.storage.path).join(super::PUSH_TEMP_SUBDIR);
        let left: Vec<_> = std::fs::read_dir(&spool)
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "{left:?}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod upstream_429 {
    //! #1325: an upstream `429` on a `.nupkg` or `.nuspec` NORA holds no copy for is a rate
    //! limit, not a missing package.
    use crate::digest_quarantine::QuarantineMode;
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{header, Method, StatusCode};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const NUPKG: &str = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg";
    const NUSPEC: &str = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.nuspec";

    /// An upstream that answers every request `429` with `retry_after`, and a body naming it.
    async fn limiting(retry_after: &str) -> MockServer {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("Retry-After", retry_after)
                    .set_body_string("You have been rate limited by mirror.internal.example"),
            )
            .mount(&up)
            .await;
        up
    }

    fn context(up: &MockServer, on: bool, dates: bool) -> TestContext {
        let uri = up.uri();
        create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.nuget.proxy_timeout = 5;
            cfg.nuget.upstream_429_retryable = on;
            if dates {
                // A release date is read before a download: the registration is asked first.
                cfg.server.trust_upstream_dates = true;
                cfg.curation.quarantine = Some(QuarantineMode::Observe);
            }
        })
    }

    async fn asked(up: &MockServer) -> usize {
        up.received_requests().await.map_or(0, |r| r.len())
    }

    async fn registration_asked(up: &MockServer) -> usize {
        up.received_requests().await.map_or(0, |r| {
            r.iter()
                .filter(|q| q.url.path().contains("/registration"))
                .count()
        })
    }

    /// `(status, Retry-After, body)` of a GET.
    async fn get(ctx: &TestContext, path: &str) -> (StatusCode, Option<u64>, String) {
        let resp = send(&ctx.app, Method::GET, path, "").await;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let body = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
        (status, retry_after, body)
    }

    /// Switch on: `429` with what is left of the upstream's window, a body naming no upstream,
    /// and inside the window no request reaches the upstream — the registration read for a
    /// release date included. Switch off: `404` and the upstream asked on every request, as
    /// 1.4.14 did.
    #[tokio::test]
    async fn an_upstream_429_on_a_cold_download_is_a_rate_limit() {
        let mut wrong = Vec::new();
        // (file, release date read, switch on)
        for (path, dates, on) in [
            (NUPKG, false, true),
            (NUSPEC, false, true),
            (NUPKG, true, true),
            (NUPKG, false, false),
            (NUSPEC, false, false),
            (NUPKG, true, false),
        ] {
            let row = format!("{path} dates={dates} on={on}");
            let up = limiting("17").await;
            let ctx = context(&up, on, dates);
            let (status, retry_after, body) = get(&ctx, path).await;
            let after_first = asked(&up).await;
            let (again, again_secs, _) = get(&ctx, path).await;
            let after_second = asked(&up).await;
            let registration = registration_asked(&up).await;
            if on {
                match retry_after {
                    Some(secs @ 1..=17) if status == StatusCode::TOO_MANY_REQUESTS => {
                        if body != crate::registry::rate_limited_body(secs) {
                            wrong.push(format!("{row}: body {body:?}"));
                        }
                    }
                    _ => wrong.push(format!("{row}: {status} Retry-After {retry_after:?}")),
                }
                if again != StatusCode::TOO_MANY_REQUESTS || !matches!(again_secs, Some(1..=17)) {
                    wrong.push(format!("{row}: repeat {again} Retry-After {again_secs:?}"));
                }
                // With a release date read, the one request is the registration's: the download
                // met its window and was not sent.
                let want_registration = usize::from(dates);
                if registration != want_registration {
                    wrong.push(format!(
                        "{row}: registration asked {registration} times, want {want_registration}"
                    ));
                }
                if after_first != 1 || after_second != 1 {
                    wrong.push(format!(
                        "{row}: upstream asked {after_first} then {after_second} times, want 1 and 1"
                    ));
                }
            } else {
                if status != StatusCode::NOT_FOUND || again != StatusCode::NOT_FOUND {
                    wrong.push(format!("{row}: {status} then {again}, want 404 twice"));
                }
                if after_second != 2 * after_first || after_first == 0 {
                    wrong.push(format!(
                        "{row}: upstream asked {after_first} then {after_second} times, want every request"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A stored copy is served while the upstream rate-limits NORA, and the upstream is not
    /// asked.
    #[tokio::test]
    async fn a_stored_copy_is_served_while_the_upstream_rate_limits() {
        let up = limiting("17").await;
        let ctx = context(&up, true, false);
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
                b"nupkg-data",
            )
            .await
            .unwrap();
        let (status, _, body) = get(&ctx, NUPKG).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "nupkg-data"));
        assert_eq!(asked(&up).await, 0);
    }

    /// Outside the slice nothing changes: an upstream `404`, `500` or none reachable is still
    /// `404` (#410).
    #[tokio::test]
    async fn other_upstream_failures_stay_404() {
        for code in [404u16, 500] {
            let up = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(code))
                .mount(&up)
                .await;
            let ctx = context(&up, true, false);
            assert_eq!(get(&ctx, NUPKG).await.0, StatusCode::NOT_FOUND, "{code}");
        }
        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.nuget.proxy_timeout = 1;
        });
        assert_eq!(get(&ctx, NUPKG).await.0, StatusCode::NOT_FOUND);
    }

    /// The window ends when the upstream said: the next request asks it again. `Retry-After`
    /// is the normalized window: `0` is one second, a date the default.
    #[tokio::test]
    async fn the_window_ends_and_is_normalized() {
        let up = limiting("0").await;
        let ctx = context(&up, true, false);
        let (status, secs, _) = get(&ctx, NUPKG).await;
        assert_eq!((status, secs), (StatusCode::TOO_MANY_REQUESTS, Some(1)));
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        get(&ctx, NUPKG).await;
        assert_eq!(
            asked(&up).await,
            2,
            "the window ended, the upstream is asked again"
        );

        let up = limiting("Wed, 21 Oct 2037 07:28:00 GMT").await;
        let ctx = context(&up, true, false);
        let (status, secs, _) = get(&ctx, NUPKG).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            matches!(secs, Some(s) if (1..=crate::circuit_breaker::RATE_LIMIT_DEFAULT_SECS).contains(&s)),
            "{secs:?}"
        );
    }
}
