// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! OpenAPI documentation and Swagger UI
//!
//! Functions in this module are stubs used only for generating OpenAPI documentation.

#![allow(dead_code)] // utoipa doc stubs — not called at runtime, used by derive macros

use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use utoipa::OpenApi;

use crate::activity_log::ActivityEntry;
use crate::auth::{MintedTokenResponse, TokenListItem, TokenListResponse};
use crate::health::StorageHealth;
use crate::ui::api::{DashboardResponse, GlobalStats, MountPoint, RegistryCardStats};
use crate::AppState;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Nora",
        version = "1.4.16",
        description = "Multi-protocol package registry supporting Docker, Maven, npm, Cargo, PyPI, Go, Raw, RubyGems, Terraform, Ansible, NuGet, pub.dev, Conan, RPM, Debian, CPAN, and Composer",
        license(name = "MIT"),
        contact(name = "The NORA Authors", url = "https://getnora.dev")
    ),
    servers(
        (url = "/", description = "Current server")
    ),
    tags(
        (name = "health", description = "Health check endpoints"),
        (name = "metrics", description = "Prometheus metrics"),
        (name = "dashboard", description = "Dashboard & Metrics API"),
        (name = "docker", description = "Docker Registry v2 API"),
        (name = "maven", description = "Maven Repository API"),
        (name = "npm", description = "npm Registry API"),
        (name = "cargo", description = "Cargo Registry API"),
        (name = "pypi", description = "PyPI Simple API"),
        (name = "go", description = "Go Module Proxy API"),
        (name = "raw", description = "Raw File Storage API"),
        (name = "gems", description = "RubyGems Proxy API"),
        (name = "terraform", description = "Terraform Registry Proxy API"),
        (name = "ansible", description = "Ansible Galaxy Proxy API"),
        (name = "nuget", description = "NuGet v3 Registry Proxy API"),
        (name = "pub", description = "Dart/Flutter Pub Registry Proxy API"),
        (name = "conan", description = "Conan V2 Registry Proxy API (C/C++)"),
        (name = "rpm", description = "RPM (yum/dnf) Hosted & Pull-Through Repository API"),
        (name = "deb", description = "Debian (APT) Hosted & Pull-Through Repository API"),
        (name = "cpan", description = "CPAN (Perl Archive) Proxy API"),
        (name = "composer", description = "Composer (PHP) Registry API"),
        (name = "hf", description = "Hugging Face Hub Pull-Through Proxy API (opt-in: NORA_HF_ENABLED=true)"),
        (name = "auth", description = "Authentication & API Tokens")
    ),
    paths(
        // Health
        crate::openapi::health_check,
        crate::openapi::readiness_check,
        // Metrics
        crate::openapi::prometheus_metrics,
        // Dashboard
        crate::openapi::dashboard_metrics,
        // Docker - Read
        crate::openapi::docker_version,
        crate::openapi::docker_catalog,
        crate::openapi::docker_tags,
        crate::openapi::docker_manifest_get,
        crate::openapi::docker_blob_head,
        crate::openapi::docker_blob_get,
        // Docker - Write
        crate::openapi::docker_manifest_put,
        crate::openapi::docker_manifest_delete,
        crate::openapi::docker_blob_upload_start,
        crate::openapi::docker_blob_upload_patch,
        crate::openapi::docker_blob_upload_put,
        // Maven
        crate::openapi::maven_artifact_get,
        crate::openapi::maven_artifact_put,
        // npm
        crate::openapi::npm_package,
        crate::openapi::npm_publish,
        // Cargo
        crate::openapi::cargo_index_config,
        crate::openapi::cargo_sparse_index,
        crate::openapi::cargo_metadata,
        crate::openapi::cargo_download,
        crate::openapi::cargo_publish,
        // PyPI
        crate::openapi::pypi_simple,
        crate::openapi::pypi_package,
        crate::openapi::pypi_upload,
        // Go
        crate::openapi::go_module_latest,
        crate::openapi::go_module_info,
        crate::openapi::go_module_mod,
        crate::openapi::go_module_zip,
        // Raw
        crate::openapi::raw_file_get,
        crate::openapi::raw_file_head,
        crate::openapi::raw_file_put,
        // RubyGems
        crate::openapi::gems_info,
        crate::openapi::gems_download,
        // Terraform
        crate::openapi::terraform_service_discovery,
        crate::openapi::terraform_provider_versions,
        // Ansible Galaxy
        crate::openapi::ansible_collection_list,
        crate::openapi::ansible_download,
        // NuGet
        crate::openapi::nuget_service_index,
        crate::openapi::nuget_download,
        crate::openapi::nuget_push,
        // Pub (Dart/Flutter)
        crate::openapi::pub_package_list,
        crate::openapi::pub_archive_download,
        // Conan (C/C++)
        crate::openapi::conan_ping,
        crate::openapi::conan_recipe_file,
        // RPM (yum/dnf)
        crate::openapi::rpm_repomd,
        crate::openapi::rpm_pinned_repomd,
        crate::openapi::rpm_pinned_download,
        crate::openapi::rpm_upload,
        crate::openapi::rpm_download,
        crate::openapi::rpm_delete,
        crate::openapi::rpm_pubkey,
        crate::openapi::rpm_reindex,
        // Debian (APT)
        crate::openapi::deb_release,
        crate::openapi::deb_dist_release,
        crate::openapi::deb_pinned_inrelease,
        crate::openapi::deb_pinned_download,
        crate::openapi::deb_upload,
        crate::openapi::deb_download,
        crate::openapi::deb_delete,
        crate::openapi::deb_pubkey,
        crate::openapi::deb_reindex,
        // CPAN
        crate::openapi::cpan_index,
        crate::openapi::cpan_download,
        // Composer (PHP)
        crate::openapi::composer_root,
        crate::openapi::composer_metadata,
        crate::openapi::composer_dist,
        crate::openapi::composer_advisories_get,
        crate::openapi::composer_advisories_post,
        crate::openapi::composer_upload,
        // Hugging Face
        crate::openapi::hf_models_api,
        crate::openapi::hf_resolve,
        crate::openapi::hf_resolve_head,
        crate::openapi::hf_datasets,
        // Tokens
        crate::openapi::create_token,
        crate::openapi::list_tokens,
        crate::openapi::revoke_token,
        // Admin
        crate::openapi::admin_reindex,
        crate::openapi::admin_create_token,
        crate::openapi::admin_raw_unpin,
    ),
    components(
        schemas(
            HealthResponse,
            StorageHealth,
            UpstreamHealthSchema,
            DashboardResponse,
            GlobalStats,
            RegistryCardStats,
            MountPoint,
            ActivityEntry,
            DockerVersion,
            DockerCatalog,
            DockerTags,
            TokenRequest,
            AdminTokenRequest,
            MintedTokenResponse,
            TokenListResponse,
            TokenListItem,
            ErrorResponse
        )
    )
)]
pub struct ApiDoc;

// ============ Schemas ============

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Serialize, ToSchema)]
pub struct HealthResponse {
    /// Current health status
    pub status: String,
    /// Application version
    pub version: String,
    /// Uptime in seconds
    pub uptime_seconds: u64,
    /// Storage backend health
    pub storage: StorageHealth,
    /// Health of each *enabled* registry, keyed by registry name. The set of
    /// keys is a subset of `RegistryType::all()` (only enabled formats appear),
    /// so this is an open string map, not a fixed set of fields (#987).
    pub registries: std::collections::HashMap<String, String>,
    /// Per-upstream circuit-breaker state, keyed by registry name. Read from
    /// cached state — `/health` never performs a live upstream probe.
    pub upstreams: std::collections::HashMap<String, UpstreamHealthSchema>,
}

/// Circuit-breaker state for a single upstream registry, as surfaced in
/// `/health`.
#[derive(Serialize, ToSchema)]
pub struct UpstreamHealthSchema {
    /// `closed` (healthy), `open` (failing fast), `half_open` (probing
    /// recovery), or `disabled` (circuit breaker turned off).
    pub status: String,
    /// Consecutive-failure count (resets to 0 on a successful fetch).
    pub failure_count: u32,
    /// Seconds since the most recent recorded failure, or `null` if the
    /// upstream has not failed since startup.
    pub last_failure_seconds_ago: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct DockerVersion {
    /// API version
    #[serde(rename = "Docker-Distribution-API-Version")]
    pub version: String,
}

#[derive(Serialize, ToSchema)]
pub struct DockerCatalog {
    /// List of repository names
    pub repositories: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct DockerTags {
    /// Repository name
    pub name: String,
    /// List of tags
    pub tags: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct TokenRequest {
    /// Username for authentication
    pub username: String,
    /// Password for authentication
    pub password: String,
    /// Token TTL in days (default: 30)
    #[serde(default = "default_ttl")]
    pub ttl_days: u32,
    /// Optional description
    pub description: Option<String>,
}

/// Body of `POST /api/v1/admin/tokens` (#746): an admin mints a token for any subject.
#[derive(Deserialize, ToSchema)]
pub struct AdminTokenRequest {
    /// Subject the token is minted for (a service or user identity; no password is checked)
    pub username: String,
    /// Token TTL in days (default: 30)
    pub ttl_days: Option<u64>,
    /// Optional description
    pub description: Option<String>,
    /// Role of the token: read (default), write or admin
    pub role: Option<String>,
}

fn default_ttl() -> u32 {
    30
}

#[derive(Serialize, ToSchema)]
pub struct ErrorResponse {
    /// Error message
    pub error: String,
}

// ============ Path Operations (documentation only) ============

// -------------------- Health --------------------

/// Health check endpoint
#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses(
        (status = 200, description = "Process is up; `status` field reports `healthy` or `degraded` (storage unreachable)", body = HealthResponse)
    )
)]
pub async fn health_check() {}

/// Readiness probe
#[utoipa::path(
    get,
    path = "/ready",
    tag = "health",
    responses(
        (status = 200, description = "Service is ready"),
        (status = 503, description = "Service is not ready")
    )
)]
pub async fn readiness_check() {}

// -------------------- Metrics --------------------

/// Prometheus metrics endpoint
///
/// Returns metrics in Prometheus text format for scraping.
#[utoipa::path(
    get,
    path = "/metrics",
    tag = "metrics",
    responses(
        (status = 200, description = "Prometheus metrics", content_type = "text/plain")
    )
)]
pub async fn prometheus_metrics() {}

// -------------------- Dashboard --------------------

/// Dashboard metrics and activity
///
/// Returns comprehensive metrics including downloads, uploads, cache statistics,
/// per-registry stats, mount points configuration, and recent activity log.
#[utoipa::path(
    get,
    path = "/api/ui/dashboard",
    tag = "dashboard",
    responses(
        (status = 200, description = "Dashboard metrics", body = DashboardResponse)
    )
)]
pub async fn dashboard_metrics() {}

// -------------------- Docker Registry v2 - Read Operations --------------------

/// Docker Registry version check
#[utoipa::path(
    get,
    path = "/v2/",
    tag = "docker",
    responses(
        (status = 200, description = "Registry is available", body = DockerVersion),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Authentication required"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_version() {}

/// List all repositories
#[utoipa::path(
    get,
    path = "/v2/_catalog",
    tag = "docker",
    responses(
        (status = 200, description = "Repository list", body = DockerCatalog),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_catalog() {}

/// List tags for a repository
#[utoipa::path(
    get,
    path = "/v2/{name}/tags/list",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name (e.g., 'alpine' or 'library/nginx')")
    ),
    responses(
        (status = 200, description = "Tag list", body = DockerTags),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Repository not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_tags() {}

/// Get manifest
#[utoipa::path(
    get,
    path = "/v2/{name}/manifests/{reference}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("reference" = String, Path, description = "Tag or digest (sha256:...)")
    ),
    responses(
        (status = 200, description = "Manifest content"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Manifest not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_manifest_get() {}

/// Check if blob exists
#[utoipa::path(
    head,
    path = "/v2/{name}/blobs/{digest}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("digest" = String, Path, description = "Blob digest (sha256:...)")
    ),
    responses(
        (status = 200, description = "Blob exists, Content-Length header contains size"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Blob not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_blob_head() {}

/// Get blob
#[utoipa::path(
    get,
    path = "/v2/{name}/blobs/{digest}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("digest" = String, Path, description = "Blob digest (sha256:...)")
    ),
    responses(
        (status = 200, description = "Blob content"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Blob not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_blob_get() {}

// -------------------- Docker Registry v2 - Write Operations --------------------

/// Push manifest
#[utoipa::path(
    put,
    path = "/v2/{name}/manifests/{reference}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("reference" = String, Path, description = "Tag or digest")
    ),
    responses(
        (status = 201, description = "Manifest created, Docker-Content-Digest header contains digest"),
        (status = 400, description = "Invalid manifest"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_manifest_put() {}

/// Delete manifest
#[utoipa::path(
    delete,
    path = "/v2/{name}/manifests/{reference}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("reference" = String, Path, description = "Tag or digest (sha256:...)")
    ),
    responses(
        (status = 202, description = "Manifest deleted"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Manifest not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_manifest_delete() {}

/// Start blob upload
///
/// Initiates a resumable blob upload. Returns a Location header with the upload URL.
/// With `mount` + `from`, links a blob the source repository already holds instead;
/// if it cannot be mounted, an upload session is started as usual.
#[utoipa::path(
    post,
    path = "/v2/{name}/blobs/uploads/",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("mount" = Option<String>, Query, description = "Digest of an existing blob to mount (sha256:...)"),
        ("from" = Option<String>, Query, description = "Repository that holds the blob to mount")
    ),
    responses(
        (status = 201, description = "Blob mounted, Location header contains the blob URL"),
        (status = 202, description = "Upload started, Location header contains upload URL"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_blob_upload_start() {}

/// Upload blob chunk (chunked upload)
///
/// Uploads a chunk of data to an in-progress upload session.
#[utoipa::path(
    patch,
    path = "/v2/{name}/blobs/uploads/{uuid}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("uuid" = String, Path, description = "Upload session UUID")
    ),
    responses(
        (status = 202, description = "Chunk accepted, Range header indicates bytes received"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_blob_upload_patch() {}

/// Complete blob upload
///
/// Finalizes the blob upload. Can include final chunk data in the body.
#[utoipa::path(
    put,
    path = "/v2/{name}/blobs/uploads/{uuid}",
    tag = "docker",
    params(
        ("name" = String, Path, description = "Repository name"),
        ("uuid" = String, Path, description = "Upload session UUID"),
        ("digest" = String, Query, description = "Expected blob digest (sha256:...)")
    ),
    responses(
        (status = 201, description = "Blob created"),
        (status = 400, description = "Digest mismatch or missing"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn docker_blob_upload_put() {}

// -------------------- Maven --------------------

/// Get Maven artifact
#[utoipa::path(
    get,
    path = "/maven2/{path}",
    tag = "maven",
    params(
        ("path" = String, Path, description = "Artifact path (e.g., org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar)")
    ),
    responses(
        (status = 200, description = "Artifact content"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Artifact not found, trying upstream proxies"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn maven_artifact_get() {}

/// Upload Maven artifact
#[utoipa::path(
    put,
    path = "/maven2/{path}",
    tag = "maven",
    params(
        ("path" = String, Path, description = "Artifact path")
    ),
    responses(
        (status = 201, description = "Artifact uploaded"),
        (status = 400, description = "Invalid path (non-ASCII characters)"),
        (status = 409, description = "Version already exists (immutable releases)"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 500, description = "Storage error")
    )
)]
pub async fn maven_artifact_put() {}

// -------------------- npm --------------------

/// Get npm package metadata
#[utoipa::path(
    get,
    path = "/npm/{name}",
    tag = "npm",
    params(
        ("name" = String, Path, description = "Package name (e.g., 'lodash' or '@scope/package')")
    ),
    responses(
        (status = 200, description = "Package metadata (JSON)"),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn npm_package() {}

/// Publish npm package
///
/// Accepts a full npm publish payload (packument with attachments).
#[utoipa::path(
    put,
    path = "/npm/{name}",
    tag = "npm",
    params(
        ("name" = String, Path, description = "Package name (e.g., 'lodash' or '@scope/package')")
    ),
    responses(
        (status = 200, description = "Package published"),
        (status = 409, description = "Version already exists"),
        (status = 400, description = "Invalid package data"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn npm_publish() {}

// -------------------- Cargo --------------------

/// Cargo sparse index configuration
///
/// Returns the registry configuration for sparse index protocol (RFC 2789).
#[utoipa::path(
    get,
    path = "/cargo/index/config.json",
    tag = "cargo",
    responses(
        (status = 200, description = "Sparse index configuration (JSON)"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn cargo_index_config() {}

/// Cargo sparse index lookup
///
/// Returns crate index entries for the sparse index protocol.
/// Path structure depends on crate name length (1/, 2/, 3/first-two/, etc.).
#[utoipa::path(
    get,
    path = "/cargo/index/{path}",
    tag = "cargo",
    params(
        ("path" = String, Path, description = "Sparse index path (e.g., 'se/rd/serde')")
    ),
    responses(
        (status = 200, description = "Crate index entries (one JSON per line)"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Crate not found in index"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn cargo_sparse_index() {}

/// Get Cargo crate metadata
#[utoipa::path(
    get,
    path = "/cargo/api/v1/crates/{crate_name}",
    tag = "cargo",
    params(
        ("crate_name" = String, Path, description = "Crate name")
    ),
    responses(
        (status = 200, description = "Crate metadata (JSON)"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Crate not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn cargo_metadata() {}

/// Download Cargo crate
#[utoipa::path(
    get,
    path = "/cargo/api/v1/crates/{crate_name}/{version}/download",
    tag = "cargo",
    params(
        ("crate_name" = String, Path, description = "Crate name"),
        ("version" = String, Path, description = "Crate version")
    ),
    responses(
        (status = 200, description = "Crate file (.crate)"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Crate version not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn cargo_download() {}

/// Publish Cargo crate
///
/// Accepts a crate publish payload (metadata + .crate tarball).
#[utoipa::path(
    put,
    path = "/cargo/api/v1/crates/new",
    tag = "cargo",
    responses(
        (status = 200, description = "Crate published"),
        (status = 409, description = "Version already exists"),
        (status = 400, description = "Invalid crate data"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn cargo_publish() {}

// -------------------- PyPI --------------------

/// PyPI Simple index
#[utoipa::path(
    get,
    path = "/simple/",
    tag = "pypi",
    responses(
        (status = 200, description = "HTML list of packages"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn pypi_simple() {}

/// PyPI package page
#[utoipa::path(
    get,
    path = "/simple/{name}/",
    tag = "pypi",
    params(
        ("name" = String, Path, description = "Package name")
    ),
    responses(
        (status = 200, description = "HTML list of package files"),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn pypi_package() {}

/// Upload Python package
///
/// Accepts a multipart form upload (twine-compatible).
#[utoipa::path(
    post,
    path = "/simple/",
    tag = "pypi",
    responses(
        (status = 200, description = "Package uploaded"),
        (status = 409, description = "Version already exists"),
        (status = 400, description = "Invalid upload data"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn pypi_upload() {}

// -------------------- Go Modules --------------------

/// Get latest version of a Go module
#[utoipa::path(
    get,
    path = "/go/{module}/@latest",
    tag = "go",
    params(
        ("module" = String, Path, description = "Module path (e.g., 'golang.org/x/text')")
    ),
    responses(
        (status = 200, description = "Latest version info (JSON)"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Module not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn go_module_latest() {}

/// Get Go module version info
#[utoipa::path(
    get,
    path = "/go/{module}/@v/{version}.info",
    tag = "go",
    params(
        ("module" = String, Path, description = "Module path"),
        ("version" = String, Path, description = "Module version (e.g., 'v1.14.0')")
    ),
    responses(
        (status = 200, description = "Version info (JSON)"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Version not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn go_module_info() {}

/// Get Go module go.mod file
#[utoipa::path(
    get,
    path = "/go/{module}/@v/{version}.mod",
    tag = "go",
    params(
        ("module" = String, Path, description = "Module path"),
        ("version" = String, Path, description = "Module version")
    ),
    responses(
        (status = 200, description = "go.mod file content"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Version not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn go_module_mod() {}

/// Download Go module zip
#[utoipa::path(
    get,
    path = "/go/{module}/@v/{version}.zip",
    tag = "go",
    params(
        ("module" = String, Path, description = "Module path"),
        ("version" = String, Path, description = "Module version")
    ),
    responses(
        (status = 200, description = "Module zip archive"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Version not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn go_module_zip() {}

// -------------------- Raw Files --------------------

/// Get raw file
#[utoipa::path(
    get,
    path = "/raw/{path}",
    tag = "raw",
    params(
        ("path" = String, Path, description = "File path (e.g., 'myproject/config.yaml')")
    ),
    responses(
        (status = 200, description = "File content; under a `[raw.proxies]` prefix, fetched from the upstream on the first request and stored", headers(
            ("ETag" = String, description = "Quoted SHA-256 of the file, when it has an integrity pin"),
            ("X-Nora-Meta-{key}" = String, description = "One header per annotation stored with the file")
        )),
        (status = 206, description = "Byte range of the file, with the headers of a 200"),
        (status = 304, description = "If-None-Match matches the ETag, which does not cover the annotations", headers(
            ("ETag" = String, description = "Quoted SHA-256 of the file"),
            ("X-Nora-Meta-{key}" = String, description = "One header per annotation stored with the file")
        )),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "File not found (here, or at the upstream of a `[raw.proxies]` prefix)"),
        (status = 413, description = "Upstream file larger than raw.max_file_size; not stored"),
        (status = 429, description = "Rate limit exceeded, by NORA or by the upstream. Retry-After header indicates wait time"),
        (status = 502, description = "The upstream of a `[raw.proxies]` prefix failed, or serves a file whose sha-256 differs from the one recorded at its first download"),
        (status = 503, description = "The circuit breaker of the upstream is open")
    )
)]
pub async fn raw_file_get() {}

/// Size, ETag and annotations of a raw file, without its content
#[utoipa::path(
    head,
    path = "/raw/{path}",
    tag = "raw",
    params(
        ("path" = String, Path, description = "File path (e.g., 'myproject/config.yaml')")
    ),
    responses(
        (status = 200, description = "File exists", headers(
            ("Content-Length" = u64, description = "File size in bytes"),
            ("ETag" = String, description = "Quoted SHA-256 of the file, when it has an integrity pin"),
            ("X-Nora-Meta-{key}" = String, description = "One header per annotation stored with the file")
        )),
        (status = 400, description = "Invalid input"),
        (status = 404, description = "File not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn raw_file_head() {}

/// Upload raw file
#[utoipa::path(
    put,
    path = "/raw/{path}",
    tag = "raw",
    params(
        ("path" = String, Path, description = "File path"),
        ("X-Nora-Meta-{key}" = Option<String>, Header, description = "Annotation stored with the file and sent back by GET and HEAD; one header per key. The key is 1 to 64 characters from a-z, 0-9 and - (not sha256), the value 1 to 1024 printable ASCII characters. At most 32 annotations and 1978 bytes of keys and values. Only the PUT that writes the file sets them; a file under a `[raw.proxies]` prefix has those its upstream sent.")
    ),
    responses(
        (status = 200, description = "File written (created, overwritten with If-Match, or re-PUT of identical bytes and annotations)"),
        (status = 400, description = "Invalid path (non-ASCII characters) or annotation"),
        (status = 409, description = "File already exists with different content or annotations (immutable), or the path is under a `[raw.proxies]` prefix"),
        (status = 412, description = "Precondition failed (ETag mismatch or resource state)"),
        (status = 413, description = "File too large"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 500, description = "Storage error")
    )
)]
pub async fn raw_file_put() {}

// -------------------- RubyGems --------------------

/// Get gem compact index
#[utoipa::path(
    get,
    path = "/gems/info/{name}",
    tag = "gems",
    params(
        ("name" = String, Path, description = "Gem name (e.g., 'rails')")
    ),
    responses(
        (status = 200, description = "Compact index for gem"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Gem not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn gems_info() {}

/// Download gem file
#[utoipa::path(
    get,
    path = "/gems/gems/{filename}",
    tag = "gems",
    params(
        ("filename" = String, Path, description = "Gem file (e.g., 'rails-7.0.0.gem')")
    ),
    responses(
        (status = 200, description = "Gem binary"),
        (status = 404, description = "Gem not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn gems_download() {}

// -------------------- Terraform --------------------

/// Terraform service discovery
#[utoipa::path(
    get,
    path = "/terraform/.well-known/terraform.json",
    tag = "terraform",
    responses(
        (status = 200, description = "Service discovery JSON"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn terraform_service_discovery() {}

/// List Terraform provider versions
#[utoipa::path(
    get,
    path = "/terraform/v1/providers/{ns}/{ptype}/versions",
    tag = "terraform",
    params(
        ("ns" = String, Path, description = "Provider namespace"),
        ("ptype" = String, Path, description = "Provider type")
    ),
    responses(
        (status = 200, description = "Version list"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Provider not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn terraform_provider_versions() {}

// -------------------- Ansible Galaxy --------------------

/// List Ansible Galaxy collections
#[utoipa::path(
    get,
    path = "/ansible/api/v3/plugin/ansible/content/published/collections/index/",
    tag = "ansible",
    responses(
        (status = 200, description = "Collection list"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 502, description = "Upstream unreachable")
    )
)]
pub async fn ansible_collection_list() {}

/// Download Ansible collection tarball
#[utoipa::path(
    get,
    path = "/ansible/download/{filename}",
    tag = "ansible",
    params(
        ("filename" = String, Path, description = "Collection tarball (e.g., 'community-general-7.0.0.tar.gz')")
    ),
    responses(
        (status = 200, description = "Collection tarball"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Collection not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn ansible_download() {}

// -------------------- NuGet --------------------

/// NuGet v3 service index
#[utoipa::path(
    get,
    path = "/nuget/v3/index.json",
    tag = "nuget",
    responses(
        (status = 200, description = "Service index JSON with @id URLs rewritten"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn nuget_service_index() {}

/// Download NuGet package
#[utoipa::path(
    get,
    path = "/nuget/v3/flatcontainer/{path}",
    tag = "nuget",
    params(
        ("path" = String, Path, description = "Package path (e.g., 'newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg')")
    ),
    responses(
        (status = 200, description = "Package file (.nupkg or .nuspec)"),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn nuget_download() {}

/// Push a NuGet package
///
/// `dotnet nuget push`: a multipart form whose one field is the `.nupkg`. Served only with
/// `nuget.push = true`; the key of `-k` is read from `X-NuGet-ApiKey`, and without one the answer
/// is 401 with a Basic challenge. The id and version are the package's `.nuspec`'s, and the id
/// must be one NORA already hosts. `DELETE` and `POST` answer 405.
#[utoipa::path(
    put,
    path = "/nuget/api/v2/package/",
    tag = "nuget",
    responses(
        (status = 201, description = "Version recorded as these bytes"),
        (status = 200, description = "Version already recorded as these same bytes"),
        (status = 400, description = "Not a NuGet package, or not a multipart form"),
        (status = 401, description = "No credentials, or a key NORA does not know"),
        (status = 403, description = "No role that writes, an id NORA does not host, or one outside the caller's namespace scope"),
        (status = 405, description = "DELETE or POST: a pushed version is never removed or replaced"),
        (status = 408, description = "The package was not sent within `nuget.push_limits`"),
        (status = 409, description = "Version already recorded as other bytes, which stay"),
        (status = 413, description = "Package larger than `nuget.push_limits.max_size`"),
        (status = 503, description = "Every push slot is taken (Retry-After), or the store failed")
    )
)]
pub async fn nuget_push() {}

// -------------------- Pub (Dart/Flutter) --------------------

/// List or search pub packages
#[utoipa::path(
    get,
    path = "/pub/api/packages/{package}",
    tag = "pub",
    params(
        ("package" = String, Path, description = "Package name")
    ),
    responses(
        (status = 200, description = "Package metadata with versions"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn pub_package_list() {}

/// Download pub package archive
#[utoipa::path(
    get,
    path = "/pub/packages/{package}/versions/{archive}",
    tag = "pub",
    params(
        ("package" = String, Path, description = "Package name"),
        ("archive" = String, Path, description = "Version archive (e.g., '1.2.0.tar.gz')")
    ),
    responses(
        (status = 200, description = "Package archive (.tar.gz)"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn pub_archive_download() {}

// -------------------- Conan --------------------

/// Conan v2 ping (capabilities check)
#[utoipa::path(
    get,
    path = "/conan/v2/ping",
    tag = "conan",
    responses(
        (status = 200, description = "Ping response with X-Conan-Server-Capabilities header"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn conan_ping() {}

/// Download a Conan recipe or package file
#[utoipa::path(
    get,
    path = "/conan/v2/conans/{name}/{ver}/{user}/{chan}/revisions/{rrev}/files/{filename}",
    tag = "conan",
    params(
        ("name" = String, Path, description = "Package name"),
        ("ver" = String, Path, description = "Package version"),
        ("user" = String, Path, description = "User (or _ for default)"),
        ("chan" = String, Path, description = "Channel (or _ for default)"),
        ("rrev" = String, Path, description = "Recipe revision hash"),
        ("filename" = String, Path, description = "File name (e.g., conanfile.py)")
    ),
    responses(
        (status = 200, description = "File content"),
        (status = 400, description = "Invalid input", body = ErrorResponse),
        (status = 404, description = "File not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn conan_recipe_file() {}

// -------------------- RPM (yum/dnf) --------------------

/// Repository metadata index (dnf/yum entry point)
#[utoipa::path(
    get,
    path = "/rpm/{repo}/repodata/repomd.xml",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Repository name")
    ),
    responses(
        (status = 200, description = "repomd.xml referencing primary/filelists/other metadata. For a proxied repo, Content-Location names its pinned path when NORA kept this copy by its sha256", headers(
            ("Content-Location" = String, description = "/rpm/{repo}/@sha256:{digest}/repodata/repomd.xml (proxied repo only)")
        )),
        (status = 404, description = "Repository not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_repomd() {}

/// Proxied repo: repomd.xml as it was when its sha256 was served
#[utoipa::path(
    get,
    path = "/rpm/{repo}/@sha256:{digest}/repodata/repomd.xml",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Proxied repository name"),
        ("digest" = String, Path, description = "sha256 of a repomd.xml NORA served, 64 lowercase hex")
    ),
    responses(
        (status = 200, description = "The kept repomd.xml, unchanged; every file it names is stored. Cache-Control: max-age=31536000, immutable"),
        (status = 400, description = "Malformed digest"),
        (status = 404, description = "NORA kept no repomd.xml with this sha256"),
        (status = 500, description = "The kept copy does not match its sha256"),
        (status = 502, description = "A file the index names could not be fetched or stored; the files stored so far stay, so a retry goes on from there"),
        (status = 503, description = "Upstream circuit breaker open"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_pinned_repomd() {}

/// Proxied repo: any other path under a pinned repomd.xml
#[utoipa::path(
    get,
    path = "/rpm/{repo}/@sha256:{digest}/{path}",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Proxied repository name"),
        ("digest" = String, Path, description = "sha256 of a repomd.xml, 64 lowercase hex"),
        ("path" = String, Path, description = "Package or repodata path")
    ),
    responses(
        (status = 200, description = "The answer of GET /rpm/{repo}/{path}"),
        (status = 400, description = "Malformed digest or empty path"),
        (status = 404, description = "File not found; repodata/repomd.xml.asc is always 404, no signature is kept by digest"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_pinned_download() {}

/// Publish an .rpm package (repodata is regenerated server-side)
#[utoipa::path(
    put,
    path = "/rpm/{repo}/{path}",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("path" = String, Path, description = "Package path, must end in .rpm")
    ),
    responses(
        (status = 201, description = "Package stored and repodata regenerated"),
        (status = 400, description = "Invalid path or not a valid RPM", body = ErrorResponse),
        (status = 413, description = "File exceeds rpm.max_file_size"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_upload() {}

/// Download a package or repodata file
#[utoipa::path(
    get,
    path = "/rpm/{repo}/{path}",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("path" = String, Path, description = "Package or repodata path")
    ),
    responses(
        (status = 200, description = "File content"),
        (status = 404, description = "File not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_download() {}

/// Delete a package (repodata is regenerated server-side)
#[utoipa::path(
    delete,
    path = "/rpm/{repo}/{path}",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("path" = String, Path, description = "Package path, must end in .rpm")
    ),
    responses(
        (status = 204, description = "Package deleted and repodata regenerated"),
        (status = 400, description = "Invalid path", body = ErrorResponse),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_delete() {}

/// Armored public key for repodata signature verification (dnf `gpgkey=`)
#[utoipa::path(
    get,
    path = "/rpm/{repo}/repodata/repomd.xml.key",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Repository name")
    ),
    responses(
        (status = 200, description = "Armored OpenPGP public key"),
        (status = 404, description = "Index signing is disabled"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_pubkey() {}

/// Reconcile the repository with storage and rebuild (re-sign) its repodata
#[utoipa::path(
    post,
    path = "/rpm/{repo}/-/reindex",
    tag = "rpm",
    params(
        ("repo" = String, Path, description = "Repository name")
    ),
    responses(
        (status = 200, description = "Reconciled; JSON counts of packages, adopted sidecars, removed orphans"),
        (status = 404, description = "No such repository"),
        (status = 422, description = "A stored file is not a valid package"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn rpm_reindex() {}

// -------------------- Debian (APT) --------------------

/// Repository index metadata (apt entry point for a flat repo)
#[utoipa::path(
    get,
    path = "/deb/{repo}/Release",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name")
    ),
    responses(
        (status = 200, description = "Release file with Packages checksums"),
        (status = 404, description = "Repository not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_release() {}

/// Distribution index metadata (apt entry point for a structured repo)
#[utoipa::path(
    get,
    path = "/deb/{repo}/dists/{distribution}/Release",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("distribution" = String, Path, description = "Distribution (suite) name")
    ),
    responses(
        (status = 200, description = "Release file listing per-component/arch Packages checksums"),
        (status = 404, description = "Distribution not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_dist_release() {}

/// Proxied repo: InRelease as it was when its sha256 was served
#[utoipa::path(
    get,
    path = "/deb/{repo}/@sha256:{digest}/dists/{distribution}/InRelease",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Proxied repository name"),
        ("digest" = String, Path, description = "sha256 of an InRelease NORA served at this path, 64 lowercase hex"),
        ("distribution" = String, Path, description = "Distribution (suite) name")
    ),
    responses(
        (status = 200, description = "The kept InRelease, unchanged; no upstream request. Cache-Control: max-age=31536000, immutable"),
        (status = 400, description = "Malformed digest"),
        (status = 404, description = "NORA kept no InRelease with this sha256 at this path"),
        (status = 500, description = "The kept copy does not match its sha256"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_pinned_inrelease() {}

/// Proxied repo: any other path under a pinned InRelease
#[utoipa::path(
    get,
    path = "/deb/{repo}/@sha256:{digest}/{path}",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Proxied repository name"),
        ("digest" = String, Path, description = "sha256 of an InRelease, 64 lowercase hex"),
        ("path" = String, Path, description = "Package or index path")
    ),
    responses(
        (status = 200, description = "An index file the kept InRelease lists in its SHA256 section: the bytes with that sha256, Cache-Control: max-age=31536000, immutable. Any other path: the answer of GET /deb/{repo}/{path}"),
        (status = 400, description = "Malformed digest or empty path"),
        (status = 404, description = "File not found; Release and Release.gpg are always 404, apt uses InRelease"),
        (status = 500, description = "The kept InRelease does not match its sha256"),
        (status = 502, description = "A listed index file could not be fetched, did not match its sha256, or could not be stored"),
        (status = 503, description = "Upstream circuit breaker open"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_pinned_download() {}

/// Publish a .deb package (indexes are regenerated server-side)
#[utoipa::path(
    put,
    path = "/deb/{repo}/{path}",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("path" = String, Path, description = "Package path, must end in .deb"),
        ("distribution" = Option<String>, Query, description = "Publish into the structured layout under dists/{distribution}/ (omit for a flat repository)"),
        ("component" = Option<String>, Query, description = "Component within the distribution (default: main; requires distribution)")
    ),
    responses(
        (status = 201, description = "Package stored and indexes regenerated"),
        (status = 400, description = "Invalid path, placement, or not a valid deb", body = ErrorResponse),
        (status = 413, description = "File exceeds deb.max_file_size"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_upload() {}

/// Download a package or index file
#[utoipa::path(
    get,
    path = "/deb/{repo}/{path}",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("path" = String, Path, description = "Package or index path")
    ),
    responses(
        (status = 200, description = "File content. For an InRelease of a proxied repo, Content-Location names its pinned path when NORA kept this copy by its sha256", headers(
            ("Content-Location" = String, description = "/deb/{repo}/@sha256:{digest}/{path} (InRelease of a proxied repo only)")
        )),
        (status = 404, description = "File not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_download() {}

/// Delete a package (indexes are regenerated server-side)
#[utoipa::path(
    delete,
    path = "/deb/{repo}/{path}",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name"),
        ("path" = String, Path, description = "Package path, must end in .deb")
    ),
    responses(
        (status = 204, description = "Package deleted and indexes regenerated"),
        (status = 400, description = "Invalid path", body = ErrorResponse),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_delete() {}

/// Armored public key for InRelease/Release.gpg verification (apt `signed-by`)
#[utoipa::path(
    get,
    path = "/deb/{repo}/pubkey.gpg",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name")
    ),
    responses(
        (status = 200, description = "Armored OpenPGP public key"),
        (status = 404, description = "Index signing is disabled"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_pubkey() {}

/// Reconcile the repository with storage and rebuild (re-sign) its indexes
#[utoipa::path(
    post,
    path = "/deb/{repo}/-/reindex",
    tag = "deb",
    params(
        ("repo" = String, Path, description = "Repository name")
    ),
    responses(
        (status = 200, description = "Reconciled; JSON counts of packages, adopted sidecars, removed orphans"),
        (status = 404, description = "No such repository"),
        (status = 422, description = "A stored file is not a valid package"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn deb_reindex() {}

// -------------------- CPAN --------------------

/// CPAN package index (02packages.details.txt.gz)
#[utoipa::path(
    get,
    path = "/cpan/modules/02packages.details.txt.gz",
    tag = "cpan",
    responses(
        (status = 200, description = "Package index (gzipped)", content_type = "application/gzip"),
        (status = 502, description = "Upstream unavailable"),
    ),
)]
pub async fn cpan_index() {}

/// Download CPAN distribution file
#[utoipa::path(
    get,
    path = "/cpan/authors/id/{path}",
    tag = "cpan",
    params(
        ("path" = String, Path, description = "Distribution path"),
    ),
    responses(
        (status = 200, description = "Distribution file", content_type = "application/octet-stream"),
        (status = 404, description = "Not found"),
    ),
)]
pub async fn cpan_download() {}

// -------------------- Composer (PHP) --------------------

/// Composer repository root (`packages.json`), generated by NORA
///
/// Points Composer 2 at NORA's own `metadata-url` (`p2/%package%.json`) and security
/// advisories API. With no upstream configured it also lists the hosted packages as
/// `available-packages`.
#[utoipa::path(
    get,
    path = "/composer/packages.json",
    tag = "composer",
    responses(
        (status = 200, description = "Repository root", content_type = "application/json"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn composer_root() {}

/// Composer package metadata (Composer 2 `p2` format)
///
/// Tagged versions at `{package}.json`, branch (dev) versions at `{package}~dev.json`. Every
/// `dist.url` points at NORA. Honours `If-Modified-Since` (304).
#[utoipa::path(
    get,
    path = "/composer/p2/{vendor}/{package}.json",
    tag = "composer",
    params(
        ("vendor" = String, Path, description = "Vendor, lowercase"),
        ("package" = String, Path, description = "Package, lowercase; append `~dev` for the branch versions")
    ),
    responses(
        (status = 200, description = "Package metadata", content_type = "application/json"),
        (status = 304, description = "Not modified since If-Modified-Since"),
        (status = 400, description = "Invalid package name", body = ErrorResponse),
        (status = 403, description = "Refused by curation"),
        (status = 404, description = "Package not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 502, description = "Upstream unavailable")
    )
)]
pub async fn composer_metadata() {}

/// Download a Composer package archive (uploaded to NORA, or cached from an upstream)
///
/// A proxied archive is fetched only from the URL the upstream's metadata lists for this
/// exact version and reference. Supports `Range`.
#[utoipa::path(
    get,
    path = "/composer/dists/{vendor}/{package}/{version}/{reference}.{type}",
    tag = "composer",
    params(
        ("vendor" = String, Path, description = "Vendor, lowercase"),
        ("package" = String, Path, description = "Package, lowercase"),
        ("version" = String, Path, description = "Version as the metadata names it"),
        ("reference" = String, Path, description = "Source reference (commit) the archive was built from"),
        ("type" = String, Path, description = "Archive type, `zip`")
    ),
    responses(
        (status = 200, description = "Archive", content_type = "application/zip"),
        (status = 206, description = "Range of the archive"),
        (status = 400, description = "Invalid archive path", body = ErrorResponse),
        (status = 403, description = "Refused by curation"),
        (status = 404, description = "Archive not found"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 502, description = "Upstream unavailable")
    )
)]
pub async fn composer_dist() {}

/// Security advisories for `composer audit` (GET)
///
/// Forwarded to the upstream's advisories API. Hosted and internal package names are never
/// forwarded; with no advisories API upstream the answer is an empty `advisories` object.
#[utoipa::path(
    get,
    path = "/composer/api/security-advisories/",
    tag = "composer",
    params(
        ("packages[]" = Vec<String>, Query, description = "Package names, `vendor/name`"),
        ("updatedSince" = Option<i64>, Query, description = "Only advisories updated since this Unix time")
    ),
    responses(
        (status = 200, description = "Advisories by package", content_type = "application/json"),
        (status = 400, description = "Unreadable query", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 502, description = "Upstream unavailable")
    )
)]
pub async fn composer_advisories_get() {}

/// Security advisories for `composer audit` (POST)
///
/// The same query as the GET, as an `application/x-www-form-urlencoded` body
/// (`packages[]=vendor/name`), which is how Composer sends it.
#[utoipa::path(
    post,
    path = "/composer/api/security-advisories/",
    tag = "composer",
    request_body(content = String, content_type = "application/x-www-form-urlencoded", description = "`packages[]=vendor/name` pairs, optionally `updatedSince`"),
    responses(
        (status = 200, description = "Advisories by package", content_type = "application/json"),
        (status = 400, description = "Unreadable query", body = ErrorResponse),
        (status = 413, description = "Query too large"),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 502, description = "Upstream unavailable")
    )
)]
pub async fn composer_advisories_post() {}

/// Upload a Composer package version (zip archive as the request body)
///
/// `composer.json` is read from the zip root or its single top-level directory; its `name`
/// must match the path, and its `version`, when present, the path's. A version is immutable.
/// Branch (dev) versions cannot be uploaded.
#[utoipa::path(
    put,
    path = "/composer/packages/upload/{vendor}/{package}/{version}",
    tag = "composer",
    params(
        ("vendor" = String, Path, description = "Vendor, lowercase"),
        ("package" = String, Path, description = "Package, lowercase"),
        ("version" = String, Path, description = "Release version, such as `1.0.0`")
    ),
    request_body(content_type = "application/zip", description = "The package as a zip archive"),
    responses(
        (status = 201, description = "Version stored; JSON with `name`, `version` and `dist` (`type`, `url`, `shasum`)", content_type = "application/json"),
        (status = 400, description = "Invalid name, version or archive, `composer.json` name or version mismatch, or a dev version", body = ErrorResponse),
        (status = 403, description = "Outside the token's namespace scope"),
        (status = 409, description = "Version already exists", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn composer_upload() {}

// -------------------- Hugging Face --------------------

/// Hugging Face model metadata (model info, `revision/{rev}`, `tree/{rev}[/{path}]`), without Xet
#[utoipa::path(
    get,
    path = "/hf/api/models/{path}",
    tag = "hf",
    params(
        ("path" = String, Path, description = "Repository id, optionally followed by `revision/{rev}` or `tree/{rev}[/{path}]`; a revision such as `refs%2Fpr%2F1` stays one encoded segment"),
    ),
    responses(
        (status = 200, description = "Metadata as JSON, `xetHash` removed; `Link rel=\"next\"` under /hf", content_type = "application/json"),
        (status = 400, description = "Not a metadata path NORA forwards"),
        (status = 401, description = "The Hub's refusal, with its X-Error-Code"),
        (status = 404, description = "Not on the upstream, a Xet token route, or no upstream configured"),
        (status = 429, description = "The Hub's rate limit, with Retry-After / RateLimit / RateLimit-Policy"),
        (status = 502, description = "Upstream unavailable, or an answer NORA cannot hand on"),
    ),
)]
pub async fn hf_models_api() {}

/// Download a Hugging Face model file through the proxy (cached by its digest)
#[utoipa::path(
    get,
    path = "/hf/{repo}/resolve/{revision}/{file}",
    tag = "hf",
    params(
        ("repo" = String, Path, description = "Repository id (`org/name`, or a legacy one-segment id)"),
        ("revision" = String, Path, description = "Branch, tag, commit or `refs%2Fpr%2FN`"),
        ("file" = String, Path, description = "Path of the file in the repository"),
    ),
    responses(
        (status = 200, description = "File, with X-Repo-Commit and X-Linked-Etag", content_type = "application/octet-stream"),
        (status = 206, description = "Range of the file"),
        (status = 401, description = "The Hub's refusal (a gated repository), with its X-Error-Code"),
        (status = 403, description = "Refused by curation"),
        (status = 404, description = "Not on the upstream, or no upstream configured"),
        (status = 429, description = "The Hub's rate limit, with Retry-After / RateLimit / RateLimit-Policy"),
        (status = 502, description = "Upstream unavailable"),
    ),
)]
pub async fn hf_resolve() {}

/// File metadata (commit, digest, size) from the Hub's resolve answer
#[utoipa::path(
    head,
    path = "/hf/{repo}/resolve/{revision}/{file}",
    tag = "hf",
    params(
        ("repo" = String, Path, description = "Repository id"),
        ("revision" = String, Path, description = "Branch, tag, commit or `refs%2Fpr%2FN`"),
        ("file" = String, Path, description = "Path of the file in the repository"),
    ),
    responses(
        (status = 200, description = "X-Repo-Commit, X-Linked-Etag, X-Linked-Size"),
        (status = 404, description = "Not on the upstream"),
    ),
)]
pub async fn hf_resolve_head() {}

/// Hugging Face datasets are not served in this release
#[utoipa::path(
    get,
    path = "/hf/api/datasets/{path}",
    tag = "hf",
    params(("path" = String, Path, description = "Dataset id and route")),
    responses((status = 501, description = "Datasets are not implemented: only models are in scope")),
)]
pub async fn hf_datasets() {}

// -------------------- Auth / Tokens --------------------

/// Create API token
#[utoipa::path(
    post,
    path = "/api/tokens",
    tag = "auth",
    request_body = TokenRequest,
    responses(
        (status = 200, description = "Token created", body = MintedTokenResponse),
        (status = 401, description = "Invalid credentials", body = ErrorResponse),
        (status = 422, description = "Missing required fields", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 503, description = "Auth not configured", body = ErrorResponse)
    )
)]
pub async fn create_token() {}

/// List user's tokens
#[utoipa::path(
    post,
    path = "/api/tokens/list",
    tag = "auth",
    request_body = TokenRequest,
    responses(
        (status = 200, description = "Token list", body = TokenListResponse),
        (status = 401, description = "Invalid credentials", body = ErrorResponse),
        (status = 422, description = "Invalid request body", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn list_tokens() {}

/// Revoke a token
#[utoipa::path(
    post,
    path = "/api/tokens/revoke",
    tag = "auth",
    responses(
        (status = 200, description = "Token revoked"),
        (status = 401, description = "Invalid credentials", body = ErrorResponse),
        (status = 404, description = "Token not found", body = ErrorResponse),
        (status = 415, description = "Unsupported Content-Type"),
        (status = 422, description = "Invalid request body", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time")
    )
)]
pub async fn revoke_token() {}

/// Mint an API token of any role (admin only)
///
/// Requires an `Admin`-role token; a namespace-scoped identity is refused, since the minted
/// token is not namespace-scoped (#746).
#[utoipa::path(
    post,
    path = "/api/v1/admin/tokens",
    tag = "admin",
    request_body = AdminTokenRequest,
    responses(
        (status = 200, description = "Token created", body = MintedTokenResponse),
        (status = 400, description = "Invalid role or ttl_days"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Not an admin, a namespace-scoped identity, or an expired credential"),
        (status = 415, description = "Unsupported Content-Type"),
        (status = 422, description = "Invalid request body", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded. Retry-After header indicates wait time"),
        (status = 503, description = "Token storage not configured")
    )
)]
pub async fn admin_create_token() {}

/// Trigger an in-memory index rebuild from storage (admin only)
///
/// Marks index(es) dirty and warms them in the background so the UI reflects
/// artifacts copied in out-of-band (rsync, BTRFS send/receive, S3 sync) without
/// a restart or dummy client pull. Optional `registry` query scopes to one
/// registry; absent reindexes all. Requires an `Admin`-role token.
///
/// On a large S3-backed store, prefer scoping to the synced registry
/// (`?registry=<name>`): an unscoped reindex rebuilds every registry, and each
/// rebuild currently issues one HEAD per object on S3. Local storage is cheap
/// (a metadata `stat` per key).
#[utoipa::path(
    post,
    path = "/api/v1/admin/reindex",
    tag = "admin",
    params(
        ("registry" = Option<String>, Query, description = "Single registry to reindex; all if omitted")
    ),
    responses(
        (status = 202, description = "Reindex accepted; rebuild runs in background"),
        (status = 400, description = "Unknown registry name"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin role required"),
        (status = 429, description = "Reindex debounced. Retry-After header indicates wait time")
    )
)]
pub async fn admin_reindex() {}

/// Remove the recorded sha-256 of a raw proxied path (admin only)
///
/// A file under a `[raw.proxies]` prefix keeps the sha-256 it had at its first download, and a
/// later download with another sha-256 is refused. This removes the record only, not a stored
/// copy, so the next download stores what the upstream serves then.
#[utoipa::path(
    post,
    path = "/api/v1/admin/raw/unpin",
    tag = "admin",
    params(
        ("path" = String, Query, description = "Raw path under a `[raw.proxies]` prefix (e.g. 'github/owner/repo/releases/download/v1/x.tar.gz')")
    ),
    responses(
        (status = 204, description = "Record removed"),
        (status = 400, description = "Invalid path"),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Admin role required"),
        (status = 404, description = "No record, the path is not under a `[raw.proxies]` prefix, or raw is disabled")
    )
)]
pub async fn admin_raw_unpin() {}

// ============ Routes ============

/// Swagger UI 5.17.14: the page at `/api-docs` and the files it loads, from
/// `ui/static/swagger-ui/` (where they come from and how to update them: the README
/// there), with the content type each is served under. `swagger-initializer.js`
/// already names `/api-docs/openapi.json`.
const SWAGGER_UI: &[(&str, &str, &[u8])] = &[
    (
        "index.html",
        "text/html",
        include_bytes!("ui/static/swagger-ui/index.html"),
    ),
    (
        "index.css",
        "text/css",
        include_bytes!("ui/static/swagger-ui/index.css"),
    ),
    (
        "swagger-ui.css",
        "text/css",
        include_bytes!("ui/static/swagger-ui/swagger-ui.css"),
    ),
    (
        "swagger-ui-bundle.js",
        "text/javascript",
        include_bytes!("ui/static/swagger-ui/swagger-ui-bundle.js"),
    ),
    (
        "swagger-ui-standalone-preset.js",
        "text/javascript",
        include_bytes!("ui/static/swagger-ui/swagger-ui-standalone-preset.js"),
    ),
    (
        "swagger-initializer.js",
        "text/javascript",
        include_bytes!("ui/static/swagger-ui/swagger-initializer.js"),
    ),
    (
        "favicon-32x32.png",
        "image/png",
        include_bytes!("ui/static/swagger-ui/favicon-32x32.png"),
    ),
    (
        "favicon-16x16.png",
        "image/png",
        include_bytes!("ui/static/swagger-ui/favicon-16x16.png"),
    ),
    (
        "oauth2-redirect.html",
        "text/html",
        include_bytes!("ui/static/swagger-ui/oauth2-redirect.html"),
    ),
];

/// The file of [`SWAGGER_UI`] named `name`, matched exactly; 404 for any other name.
fn swagger_ui_file(name: &str) -> Response {
    match SWAGGER_UI.iter().find(|(file, _, _)| *file == name) {
        Some((_, content_type, bytes)) => {
            ([(header::CONTENT_TYPE, *content_type)], *bytes).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `/api-docs`: the Swagger UI page (`/api-docs` redirects to `/api-docs/`), the files it
/// loads, and the OpenAPI document at `/api-docs/openapi.json`.
pub fn routes() -> Router<AppState> {
    let spec = ApiDoc::openapi();
    Router::new()
        .route("/api-docs", get(|| async { Redirect::to("/api-docs/") }))
        .route(
            "/api-docs/",
            get(|| async { swagger_ui_file("index.html") }),
        )
        .route(
            "/api-docs/openapi.json",
            get(move || {
                let spec = spec.clone();
                async move { Json(spec) }
            }),
        )
        .route(
            "/api-docs/{file}",
            get(|Path(file): Path<String>| async move { swagger_ui_file(&file) }),
        )
}

#[cfg(test)]
mod tests {
    use super::{ApiDoc, MintedTokenResponse};
    use utoipa::OpenApi;

    /// #1348: what a token route answers to a body it cannot read is in the spec. Each route is
    /// sent `{}` as JSON, with auth off and with auth on and no credentials; every status it
    /// answers must be one the spec lists for that path and method (a client generated from the
    /// spec handles only those).
    #[tokio::test]
    async fn a_token_route_answers_only_documented_codes() {
        use crate::test_helpers::{
            create_test_context, create_test_context_with_auth, send_with_headers,
        };
        use axum::http::Method;

        let doc = serde_json::to_value(ApiDoc::openapi()).expect("serialize openapi");
        let mut wrong = Vec::new();
        for (label, ctx) in [
            ("auth off", create_test_context()),
            (
                "auth on",
                create_test_context_with_auth(&[("admin", "secret")]),
            ),
        ] {
            for path in ["/api/tokens", "/api/tokens/revoke", "/api/v1/admin/tokens"] {
                let resp = send_with_headers(
                    &ctx.app,
                    Method::POST,
                    path,
                    vec![("Content-Type", "application/json")],
                    "{}",
                )
                .await;
                let code = resp.status().as_u16().to_string();
                let documented = doc["paths"][path]["post"]["responses"].get(&code).is_some();
                if !documented {
                    wrong.push(format!(
                        "{label}: POST {path} {{}} -> {code}, not in the spec"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Swagger UI comes from the files in `ui/static/swagger-ui/`, embedded in the binary,
    /// as `utoipa-swagger-ui` served them before: `/api-docs` redirects to the page, each
    /// file has its content type and its bytes, the spec is the document, and a name the
    /// page does not load is 404 — a source map, another bundle, a path out of the folder.
    #[tokio::test]
    async fn swagger_ui_is_served_from_the_files_in_the_repository() {
        use super::SWAGGER_UI;
        use crate::test_helpers::{body_bytes, create_test_context, send};
        use axum::http::{Method, StatusCode};

        let ctx = create_test_context();
        let app = super::routes().with_state(ctx.state.clone());
        let header = |resp: &axum::response::Response, name: &str| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };

        let resp = send(&app, Method::GET, "/api-docs", "").await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(header(&resp, "location"), "/api-docs/");

        let page = SWAGGER_UI.iter().find(|(f, _, _)| *f == "index.html");
        let served = SWAGGER_UI
            .iter()
            .map(|(file, content_type, bytes)| (format!("/api-docs/{file}"), *content_type, *bytes))
            .chain(page.map(|(_, t, b)| ("/api-docs/".to_string(), *t, *b)));
        for (path, content_type, bytes) in served {
            let resp = send(&app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            assert_eq!(header(&resp, "content-type"), content_type, "{path}");
            assert_eq!(body_bytes(resp).await.as_ref(), bytes, "{path}");
        }

        let resp = send(&app, Method::GET, "/api-docs/openapi.json", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "content-type"), "application/json");
        let spec: serde_json::Value =
            serde_json::from_slice(&body_bytes(resp).await).expect("the spec is JSON");
        assert_eq!(spec, serde_json::to_value(ApiDoc::openapi()).unwrap());

        for path in [
            "/api-docs/swagger-ui-bundle.js.map",
            "/api-docs/swagger-ui-es-bundle.js",
            "/api-docs/README.md",
            "/api-docs/..%2FLICENSE",
            "/api-docs/INDEX.HTML",
            "/api-docs/a-index.html",
            "/api-docs/index.html.bak",
        ] {
            let resp = send(&app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    /// Every file the page loads is one NORA serves, so an updated `index.html` that names
    /// a new file fails here rather than in a browser; and the initializer names the spec at
    /// the path the UI's base-path rewrite (`ui::rewrite_ui_base_path`) prefixes.
    #[test]
    fn swagger_ui_page_loads_only_served_files() {
        use super::SWAGGER_UI;
        let file = |name: &str| {
            SWAGGER_UI
                .iter()
                .find(|(f, _, _)| *f == name)
                .map(|(_, _, b)| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default()
        };
        let page = file("index.html");
        let mut loaded = Vec::new();
        for attr in ["href=\"", "src=\""] {
            for (i, _) in page.match_indices(attr) {
                let rest = &page[i + attr.len()..];
                let target = &rest[..rest.find('"').expect("the attribute value is quoted")];
                loaded.push(target.trim_start_matches("./").to_string());
            }
        }
        assert_eq!(loaded.len(), 7, "{loaded:?}");
        for target in &loaded {
            assert!(
                SWAGGER_UI.iter().any(|(f, _, _)| f == target),
                "index.html loads {target}, which is not served"
            );
        }
        assert!(file("swagger-initializer.js").contains("\"url\": \"/api-docs/openapi.json\""));
    }

    /// The files are Swagger UI 5.17.14's as its npm package `swagger-ui-dist` ships them,
    /// and the initializer is the release's with NORA's configuration block; each is served
    /// under the content type `utoipa-swagger-ui` gave it (a wrong one is refused under
    /// `nosniff`). A file changes only together with its pin here (see
    /// `ui/static/swagger-ui/README.md`).
    #[test]
    fn swagger_ui_files_are_pinned() {
        use super::SWAGGER_UI;
        use sha2::{Digest, Sha256};
        let pins = [
            (
                "index.html",
                "text/html",
                "bb9928afd0ea8c12e124c42fef58fb080f36770389684badb2a4dcf548624eeb",
            ),
            (
                "index.css",
                "text/css",
                "9324807d424565a1639bb29f3754c8d4d45c1009c67674e996e33355f6929ce7",
            ),
            (
                "swagger-ui.css",
                "text/css",
                "40170f0ee859d17f92131ba707329a88a070e4f66874d11365e9a77d232f6117",
            ),
            (
                "swagger-ui-bundle.js",
                "text/javascript",
                "c2e4a9ef08144839ff47c14202063ecfe4e59e70a4e7154a26bd50d880c88ba1",
            ),
            (
                "swagger-ui-standalone-preset.js",
                "text/javascript",
                "33b7a6f5afcac4902fdf93281be2d2e12db15f241d384606e6e6d17745b7f86f",
            ),
            (
                "swagger-initializer.js",
                "text/javascript",
                "b3f050cda277c970e7e0b7378ee7566125feb8c7b13a373e5bf8a667e68abf53",
            ),
            (
                "favicon-32x32.png",
                "image/png",
                "3ed612f41e050ca5e7000cad6f1cbe7e7da39f65fca99c02e99e6591056e5837",
            ),
            (
                "favicon-16x16.png",
                "image/png",
                "af24ad604dd7b3bcda8f975ab973075f4a2f70a4087944a12f8ef8b63a3e07c2",
            ),
            (
                "oauth2-redirect.html",
                "text/html",
                "397fd30a2499cd2c5f3411ade0ca7fbd786d5011639ca78a06824d580b83c122",
            ),
        ];
        let mut served: Vec<(&str, &str)> = SWAGGER_UI.iter().map(|(f, t, _)| (*f, *t)).collect();
        let mut pinned: Vec<(&str, &str)> = pins.iter().map(|(f, t, _)| (*f, *t)).collect();
        served.sort_unstable();
        pinned.sort_unstable();
        assert_eq!(served, pinned);
        for (file, _, bytes) in SWAGGER_UI {
            let pin = pins.iter().find(|(f, _, _)| f == file).map(|(_, _, p)| *p);
            assert_eq!(
                Some(hex::encode(Sha256::digest(bytes)).as_str()),
                pin,
                "{file}"
            );
        }
    }

    /// #987 — the OpenAPI `/health` `registries` field must be documented as a
    /// string-keyed map, matching the runtime `HealthStatus.registries:
    /// HashMap<String, String>` of the *enabled* registries. The old
    /// `RegistriesHealth` struct froze `docker,maven,npm,cargo,pypi,go,raw`
    /// while 9+ formats existed, so clients generated from the document got the
    /// wrong shape and every new registry drifted the doc. RED before the fix
    /// (`registries` `$ref`s a fixed struct); GREEN once it is an open map.
    #[test]
    fn openapi_health_registries_is_open_map() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("serialize openapi");
        let schemas = &doc["components"]["schemas"];

        assert!(
            schemas.get("RegistriesHealth").is_none(),
            "RegistriesHealth (fixed 7-field struct) must be gone — `registries` is an open map",
        );

        let registries = &schemas["HealthResponse"]["properties"]["registries"];
        assert!(
            registries.get("$ref").is_none(),
            "`registries` must not $ref a fixed struct: {registries}",
        );
        assert!(
            registries["additionalProperties"].is_object(),
            "`registries` must be an open string map (additionalProperties): {registries}",
        );
    }

    /// The documented answer of a token mint has the fields a mint answers, the
    /// lifetime in seconds among them, and `/api/tokens` documents that answer.
    #[test]
    fn openapi_token_response_is_what_a_mint_answers() {
        let doc = serde_json::to_value(ApiDoc::openapi()).expect("serialize openapi");
        let schema = &doc["components"]["schemas"]["TokenResponse"];
        let documented: std::collections::BTreeSet<&str> = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("TokenResponse has no properties: {schema}"))
            .keys()
            .map(String::as_str)
            .collect();
        let answer = serde_json::to_value(MintedTokenResponse {
            token: "nra_x".to_string(),
            expires_in_days: 0,
            expires_in_secs: 600,
        })
        .unwrap();
        let answered: std::collections::BTreeSet<&str> = answer
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(documented, answered);
        assert!(documented.contains("expires_in_secs"), "{schema}");
        assert_eq!(
            doc["paths"]["/api/tokens"]["post"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["$ref"],
            "#/components/schemas/TokenResponse"
        );
    }
}
