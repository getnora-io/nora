// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Shared test infrastructure for integration tests.
//!
//! Provides `TestContext` that builds a full axum Router backed by a
//! tempdir-based local storage with all upstream proxies disabled.

#![allow(clippy::unwrap_used)] // tests may use .unwrap() freely

use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit},
    http::Request,
    Router,
};
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

use crate::activity_log::ActivityLog;
use crate::audit::AuditLog;
use crate::auth::HtpasswdAuth;
use crate::config::*;
use crate::dashboard_metrics::DashboardMetrics;
use crate::registry;
use crate::repo_index::RepoIndex;
use crate::storage::Storage;
use crate::tokens::TokenStore;
use crate::AppState;

use parking_lot::RwLock;

/// Everything a test needs: tempdir (must stay alive), shared state, and the router.
pub struct TestContext {
    pub state: AppState,
    pub app: Router,
    pub _tempdir: TempDir,
    /// Holds the signing key outside the storage root, so storage-size
    /// assertions see only artifact bytes.
    pub _signing_dir: TempDir,
}

/// Build a test context with auth **disabled** and all proxies off.
pub fn create_test_context() -> TestContext {
    build_context(false, &[], false, |_| {})
}

/// Build a test context with auth **enabled** (bcrypt cost=4 for speed).
pub fn create_test_context_with_auth(users: &[(&str, &str)]) -> TestContext {
    build_context(true, users, false, |_| {})
}

/// Build a test context with auth + anonymous_read.
pub fn create_test_context_with_anonymous_read(users: &[(&str, &str)]) -> TestContext {
    build_context(true, users, true, |_| {})
}

/// Build a test context with auth + `docker_anon_pull` (general
/// `anonymous_read` left OFF, to prove Docker is governed by its own switch).
pub fn create_test_context_with_docker_anon_pull(users: &[(&str, &str)]) -> TestContext {
    build_context(true, users, false, |cfg| {
        cfg.auth.docker_anon_pull = true;
    })
}

/// Build a test context with raw storage **disabled**.
pub fn create_test_context_with_raw_disabled() -> TestContext {
    build_context(false, &[], false, |cfg| cfg.raw.enabled = false)
}

/// Build a test context over a caller-supplied backend, so handler tests can
/// run against an object store instead of the local filesystem.
pub fn create_test_context_with_storage(storage: Storage) -> TestContext {
    build_context_with(false, &[], false, |_| {}, Some(storage))
}

/// Build a test context with custom config tweaks.
pub fn create_test_context_with_config(customize: impl FnOnce(&mut Config)) -> TestContext {
    build_context(false, &[], false, customize)
}

/// Build a test context over a caller-supplied backend **and** custom config tweaks —
/// what a proxy-path test needs when it also has to observe backend round-trips.
pub fn create_test_context_with_storage_and_config(
    storage: Storage,
    customize: impl FnOnce(&mut Config),
) -> TestContext {
    build_context_with(false, &[], false, customize, Some(storage))
}

/// Build a test context over a store in memory, with custom config tweaks: for a test whose
/// subject is what lands in the store, which a local store's fsync of every write only slows
/// down (by seconds on a loaded disk).
pub fn create_test_context_in_memory(customize: impl FnOnce(&mut Config)) -> TestContext {
    let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::in_memory()));
    create_test_context_with_storage_and_config(storage, customize)
}

/// A Docker upstream at `url` with nothing else set: no credentials, prefix, namespace or
/// bound namespaces.
pub fn docker_upstream(url: impl Into<String>) -> DockerUpstream {
    DockerUpstream {
        url: url.into(),
        auth: None,
        namespace: None,
        prefix: None,
        namespaces: Vec::new(),
        metadata_ttl: None,
    }
}

/// Build a test context with auth + anonymous_read + custom config tweaks.
/// Auth required for every request (no anonymous read), plus a custom config.
pub fn create_test_context_with_auth_and_config(
    users: &[(&str, &str)],
    customize: impl FnOnce(&mut Config),
) -> TestContext {
    build_context(true, users, false, customize)
}

/// [`create_test_context_with_auth_and_config`] over `storage`.
pub fn create_test_context_with_auth_storage_and_config(
    users: &[(&str, &str)],
    storage: Storage,
    customize: impl FnOnce(&mut Config),
) -> TestContext {
    build_context_with(true, users, false, customize, Some(storage))
}

pub fn create_test_context_with_anonymous_read_and_config(
    users: &[(&str, &str)],
    customize: impl FnOnce(&mut Config),
) -> TestContext {
    build_context(true, users, true, customize)
}

fn build_context(
    auth_enabled: bool,
    users: &[(&str, &str)],
    anonymous_read: bool,
    customize: impl FnOnce(&mut Config),
) -> TestContext {
    build_context_with(auth_enabled, users, anonymous_read, customize, None)
}

/// A context whose outbound HTTP clients send every request through the forward proxy at
/// `egress_proxy` (an [`EgressRecorder`]): whatever host a handler asks, the proxy sees it.
pub fn create_test_context_with_egress_proxy(
    egress_proxy: &str,
    customize: impl FnOnce(&mut Config),
) -> TestContext {
    build_context_full(false, &[], false, customize, None, Some(egress_proxy))
}

fn build_context_with(
    auth_enabled: bool,
    users: &[(&str, &str)],
    anonymous_read: bool,
    customize: impl FnOnce(&mut Config),
    storage: Option<Storage>,
) -> TestContext {
    build_context_full(
        auth_enabled,
        users,
        anonymous_read,
        customize,
        storage,
        None,
    )
}

fn build_context_full(
    auth_enabled: bool,
    users: &[(&str, &str)],
    anonymous_read: bool,
    customize: impl FnOnce(&mut Config),
    storage: Option<Storage>,
    egress_proxy: Option<&str>,
) -> TestContext {
    let tempdir = TempDir::new().expect("failed to create tempdir");
    let storage_path = tempdir.path().to_str().unwrap().to_string();

    let mut config = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            public_url: None,
            body_limit_mb: 2048,
            proxy_coalesce: true,
            // Permissive test fixture: trust upstream dates so existing handler
            // tests exercise the upstream-date path (prod default is false/secure;
            // the trust=false path has its own dedicated tests).
            shutdown_timeout: 15,
            header_read_timeout: 30,
            keep_alive_timeout: 120,
            max_connections: 4096,
            maintenance_stall_secs: 300,
            trust_upstream_dates: true,
            upstream_inside: "refuse".to_string(),
            upstream_connect_timeout: 5,
            upstream_inside_hosts: Vec::new(),
            nat64_prefixes: Vec::new(),
        },
        storage: StorageConfig {
            mode: StorageMode::Local,
            path: storage_path.clone(),
            s3_url: String::new(),
            bucket: String::new(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_region: String::new(),
            s3_virtual_hosted: false,
            gcs_service_account_path: None,
            gcs_base_url: None,
            answer_timeout_secs: 10,
        },
        maven: MavenConfig {
            enabled: true,
            proxies: vec![],
            proxy_timeout: 5,
            checksum_verify: true,
            immutable_releases: true,
            metadata_ttl: 300,
            upstream_429_retryable: true,
        },
        npm: NpmConfig {
            enabled: true,
            proxy: None,
            proxy_auth: None,
            proxies: Vec::new(),
            proxy_timeout: 5,
            metadata_ttl: -1,
            serve_stale: true,
            revalidate: true,
            import_embedded: Vec::new(),
        },
        pypi: PypiConfig {
            enabled: true,
            proxy: None,
            proxy_auth: None,
            proxies: Vec::new(),
            proxy_timeout: 5,
            cached_index_wait: 10,
        },
        go: GoConfig {
            enabled: true,
            proxy: None,
            proxy_auth: None,
            proxy_timeout: 5,
            proxy_timeout_zip: 30,
            max_zip_size: 10_485_760,
            metadata_ttl: 300,
        },
        cargo: CargoConfig {
            enabled: true,
            proxy: None,
            proxy_auth: None,
            proxy_timeout: 5,
            metadata_ttl: 300,
            import_embedded: Vec::new(),
        },
        docker: DockerConfig {
            enabled: true,
            proxy_timeout: 5,
            read_timeout: 60,
            metadata_ttl: -1,
            miss_ttl: 30,
            serve_stale: true,
            head_tag_rate_limited_as_404: true,
            default_action: crate::config::DefaultAction::Allow,
            upstreams: vec![],
        },
        raw: RawConfig {
            enabled: true,
            max_file_size: 1_048_576, // 1 MB
            cache_control: "no-cache".to_string(),
        },
        gems: GemsConfig::default(),
        terraform: TerraformConfig::default(),
        ansible: AnsibleConfig::default(),
        nuget: NugetConfig::default(),
        pub_dart: crate::config::PubDartConfig::default(),
        conan: crate::config::ConanConfig::default(),
        rpm: crate::config::RpmConfig {
            enabled: true,
            ..crate::config::RpmConfig::default()
        },
        deb: crate::config::DebConfig {
            enabled: true,
            ..crate::config::DebConfig::default()
        },
        cpan: crate::config::CpanConfig::default(),
        // Off, and no upstream: a test turns it on and names its own.
        composer: crate::config::ComposerConfig {
            proxy: None,
            proxy_timeout: 5,
            ..crate::config::ComposerConfig::default()
        },
        hf: crate::config::HfConfig::default(),
        auth: AuthConfig {
            enabled: auth_enabled,
            anonymous_read,
            docker_anon_pull: false,
            htpasswd_file: String::new(),
            token_storage: tempdir.path().join("tokens").to_str().unwrap().to_string(),
            token_cache_ttl: 300,
            trusted_proxies: crate::config::TrustedProxies::default_loopback(),
            oidc: crate::config::OidcConfig::default(),
            admin_users: Vec::new(),
            public_web_ui: false,
            public_metrics: true,
        },
        rate_limit: RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        },
        secrets: SecretsConfig::default(),
        gc: crate::config::GcConfig::default(),
        retention: crate::config::RetentionConfig::default(),
        curation: CurationConfig::default(),
        circuit_breaker: crate::config::CircuitBreakerConfig::default(),
        tls: crate::config::TlsConfig::default(),
        // Off unless a test opts in (`cfg.audit.mode = AuditMode::File`); the state
        // below builds its audit log from this mode, as main.rs does.
        audit: crate::config::AuditConfig {
            mode: crate::audit::AuditMode::Off,
        },
        registries: None,
        signing: crate::config::SigningConfig::default(),
    };

    // Apply any custom config tweaks
    customize(&mut config);

    let storage = storage.unwrap_or_else(|| Storage::new_local(&storage_path));
    // NuGet push as the server settles it at startup, on a runtime of its own: the probe of the
    // store is async, and this builder is not.
    if config.nuget.push {
        std::thread::scope(|s| {
            s.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("probe runtime")
                    .block_on(crate::registry::nuget::settle_push(&mut config, &storage))
            })
            .join()
            .expect("push settled")
        });
    }
    let nuget_push_slots = config.nuget.push_limits.slots;

    let auth = if auth_enabled && !users.is_empty() {
        let htpasswd_path = tempdir.path().join("users.htpasswd");
        let mut content = String::new();
        for (username, password) in users {
            let hash = bcrypt::hash(password, 4).expect("bcrypt hash");
            content.push_str(&format!("{}:{}\n", username, hash));
        }
        std::fs::write(&htpasswd_path, &content).expect("write htpasswd");
        config.auth.htpasswd_file = htpasswd_path.to_str().unwrap().to_string();
        HtpasswdAuth::from_file(&htpasswd_path)
    } else {
        None
    };

    let tokens = if auth_enabled {
        Some(TokenStore::new(tempdir.path().join("tokens").as_path()))
    } else {
        None
    };
    let docker_tokens = (auth_enabled && config.auth.docker_anon_pull).then(|| {
        let dir = tempdir.path().join("tokens");
        std::fs::create_dir_all(&dir).expect("token dir");
        Arc::new(
            crate::auth::docker_token::DockerTokens::load_or_create(&dir)
                .expect("docker token key"),
        )
    });

    // The curation engine is the one the server builds (main.rs `build_curation_engine`), so a
    // test sees exactly the filters production installs. A list that does not parse fails the
    // test in every mode: main.rs refuses it only in enforce, and a test that silently runs
    // without its list checks nothing.
    if let Some(ref path) = config.curation.blocklist_path {
        crate::curation::BlocklistFilter::from_file(path)
            .unwrap_or_else(|e| panic!("test blocklist {path}: {e}"));
    }
    if let Some(ref path) = config.curation.allowlist_path {
        crate::curation::AllowlistFilter::from_file(path, config.curation.require_integrity)
            .unwrap_or_else(|e| panic!("test allowlist {path}: {e}"));
    }
    let curation_engine = crate::build_curation_engine(&config)
        .unwrap_or_else(|e| panic!("test curation engine: {e}"));

    let enabled_registries = config.enabled_registries();
    let cb_config = config.circuit_breaker.clone();
    let audit_mode = config.audit.mode.clone();

    let bypass_token = config.curation.bypass_token.clone();
    let reloadable = Arc::new(arc_swap::ArcSwap::from_pointee(crate::ReloadableConfig {
        curation_engine,
        bypass_token,
        loaded_at: crate::datetime::now_unix(),
    }));

    let leak_finders = crate::metrics::LeakFinders::new(config.upstream_hostnames());

    let enabled_registries = Arc::new(enabled_registries);
    let signing_dir = TempDir::new().expect("signing tempdir");
    let signer = if config.signing.enabled {
        Some(Arc::new(
            crate::signing::RepoSigner::load_or_generate(&signing_dir.path().join("signing.key"))
                .expect("test signing key"),
        ))
    } else {
        None
    };
    // The very clients `nora serve` builds: the guard on, and the test servers on loopback
    // literals named as the operator's own, as a test's upstream is.
    let egress = egress_proxy.is_some();
    let clients = crate::upstream_client::upstream_clients(
        &config,
        match egress_proxy {
            Some(url) => crate::upstream_client::ProxySource::All(url.to_string()),
            None => crate::upstream_client::ProxySource::Env,
        },
        &["127.0.0.0/8", "::1/128"],
        |redirect| {
            let builder = crate::serve_upstream_builder(&config, redirect);
            // No idle connections: every request opens its own, so the recorder sees each one.
            if egress {
                builder.pool_max_idle_per_host(0)
            } else {
                builder
            }
        },
    )
    .expect("test upstream clients");
    let (http_client, http_client_no_redirect, http_client_same_origin) =
        (clients.follow, clients.no_redirect, clients.same_origin);
    let docker_auth = registry::DockerAuth::new(http_client.clone(), config.docker.proxy_timeout);
    let (tasks, maintenance) = crate::supervision(&config.server);
    // As `nora serve` builds it: a validator only when OIDC is on, over the same client.
    let oidc = config.auth.oidc.enabled.then(|| {
        Arc::new(crate::auth::OidcValidator::new(
            config.auth.oidc.clone(),
            http_client.clone(),
        ))
    });
    let state = AppState {
        storage,
        config: Arc::new(config),
        enabled_registries: enabled_registries.clone(),
        start_time: Instant::now(),
        startup_duration_ms: 0,
        auth: auth.map(Arc::new),
        tokens,
        metrics: Arc::new(DashboardMetrics::new()),
        activity: Arc::new(ActivityLog::new(50)),
        audit: Arc::new(AuditLog::new(
            &storage_path,
            audit_mode,
            crate::supervise::recorded_exit(),
        )),
        docker_auth: Arc::new(docker_auth),
        docker_tokens,
        repo_index: Arc::new(RepoIndex::new()),
        http_client,
        http_client_no_redirect,
        http_client_same_origin,
        hf_canonical_ids: Arc::default(),
        upload_sessions: Arc::new(RwLock::new(HashMap::new())),
        publish_locks: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        reloadable,
        auth_failures: Arc::new(crate::auth::AuthFailureTracker::new(5, 900)),
        oidc,
        circuit_breaker: Arc::new(crate::circuit_breaker::CircuitBreakerRegistry::new(
            cb_config,
        )),
        proxy_coalesce: crate::proxy_coalesce::InflightMap::new(),
        blob_flights: crate::proxy_coalesce::InflightMap::new(),
        package_fills: crate::proxy_coalesce::InflightMap::new(),
        manifest_flights: crate::proxy_coalesce::InflightMap::new(),
        manifest_misses: std::sync::Arc::new(crate::registry::docker::MissCache::default()),
        digest_store: Arc::new(crate::digest_quarantine::DigestStore::empty(&storage_path)),
        signer,
        leak_finders,
        cancel_token: tokio_util::sync::CancellationToken::new(),
        pull_stats: std::sync::Arc::new(crate::registry::docker::PullStatsAccumulator::default()),
        tasks,
        maintenance,
        cache_writes: crate::cache_writes::CacheWrites::default(),
        nuget_push_slots: Arc::new(tokio::sync::Semaphore::new(nuget_push_slots)),
    };

    // Build router identical to run_server() but without TcpListener / rate-limiting
    // Dynamic route merging based on enabled registries
    // The server's own assembly of the registry routes (main.rs `registry_routes`).
    let registry_routes = crate::registry_routes(&enabled_registries, state.config.nuget.push);

    let public_routes = Router::new()
        .merge(crate::health::routes())
        .merge(crate::metrics::routes());

    let app_routes = Router::new()
        .merge(crate::auth::token_routes())
        .merge(crate::ui::routes())
        .merge(registry_routes);

    let routes = Router::new()
        .merge(public_routes)
        .merge(app_routes)
        .merge(crate::admin::routes())
        .layer(DefaultBodyLimit::max(
            state.config.server.body_limit_mb * 1024 * 1024,
        ));
    // The server's own request layers (auth, request id, audit, …), so tests run its order.
    let app = crate::request_layers(routes, &state).with_state(state.clone());

    TestContext {
        state,
        app,
        _tempdir: tempdir,
        _signing_dir: signing_dir,
    }
}

// ---------------------------------------------------------------------------
// Convenience helpers
// ---------------------------------------------------------------------------

/// Send a request through the router and return the response.
pub async fn send(
    app: &Router,
    method: axum::http::Method,
    uri: &str,
    body: impl Into<Body>,
) -> axum::http::Response<Body> {
    use tower::ServiceExt;

    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(body.into())
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));

    app.clone().oneshot(request).await.unwrap()
}

/// Send a request with custom headers.
pub async fn send_with_headers(
    app: &Router,
    method: axum::http::Method,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: impl Into<Body>,
) -> axum::http::Response<Body> {
    use tower::ServiceExt;

    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let mut request = builder.body(body.into()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));

    app.clone().oneshot(request).await.unwrap()
}

/// Read the full response body into bytes.
pub async fn body_bytes(response: axum::http::Response<Body>) -> axum::body::Bytes {
    response
        .into_body()
        .collect()
        .await
        .expect("failed to read body")
        .to_bytes()
}

// ── Storage round-trip counting ─────────────────────────────────────────────

/// Backend methods an [`OpCountingBackend`] counts, in reporting order.
const COUNTED_METHODS: [&str; 12] = [
    "put",
    "get",
    "recorded",
    "delete",
    "list",
    "stat",
    "list_with_meta",
    "list_with_meta_as_read",
    "put_from_path",
    "copy",
    "get_reader",
    "get_range",
];

/// Per-method count of backend round-trips observed by an [`OpCountingBackend`].
///
/// The counters are atomics: backend methods run in async code, where a blocking
/// lock does not belong.
#[derive(Default)]
pub struct OpCounts {
    counts: [AtomicUsize; COUNTED_METHODS.len()],
    /// Keys the listings returned: a listing is one round-trip, but its cost grows with what
    /// it enumerates (an object store pages it, a local store walks it).
    listed: AtomicUsize,
}

impl OpCounts {
    fn hit(&self, method: &'static str) {
        let slot = COUNTED_METHODS
            .iter()
            .position(|counted| *counted == method)
            .expect("every counted backend method is listed in COUNTED_METHODS");
        self.counts[slot].fetch_add(1, Ordering::Relaxed);
    }

    /// Forget everything counted so far. Call it after seeding, right before the
    /// request under test.
    pub fn reset(&self) {
        for count in &self.counts {
            count.store(0, Ordering::Relaxed);
        }
        self.listed.store(0, Ordering::Relaxed);
    }

    /// Keys every listing since the last [`reset`](Self::reset) returned, together.
    pub fn listed_keys(&self) -> usize {
        self.listed.load(Ordering::Relaxed)
    }

    fn enumerated(&self, keys: usize) {
        self.listed.fetch_add(keys, Ordering::Relaxed);
    }

    /// Round-trips counted since the last [`reset`](Self::reset).
    pub fn total(&self) -> usize {
        self.counts
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum()
    }

    /// Per-method counts since the last reset, leaving out methods that were not
    /// called, for assertion messages.
    pub fn snapshot(&self) -> std::collections::BTreeMap<&'static str, usize> {
        COUNTED_METHODS
            .iter()
            .zip(&self.counts)
            .map(|(method, count)| (*method, count.load(Ordering::Relaxed)))
            .filter(|(_, calls)| *calls > 0)
            .collect()
    }
}

/// Storage backend that counts every round-trip and delegates to an in-memory
/// object store.
///
/// Each counted call is one request on S3/GCS, so the count is what a handler
/// costs against a real object store. `list_with_meta` and `get_range` forward to
/// the object store's own implementations (one LIST, one ranged GET) rather than
/// the trait defaults, so the counts match production.
pub struct OpCountingBackend {
    inner: crate::storage::ObjectStorage,
    counts: Arc<OpCounts>,
}

/// An in-memory object-store [`Storage`] whose backend round-trips are counted.
///
/// Used by the index-cost tests: an index or metadata response must cost the same
/// number of round-trips whether it lists 1 item or 100.
pub fn op_counting_storage() -> (Storage, Arc<OpCounts>) {
    let counts = Arc::new(OpCounts::default());
    // As a store whose conditional create holds, as the in-memory one's does.
    let backend = OpCountingBackend {
        inner: crate::storage::ObjectStorage::in_memory()
            .with_conditional_create(crate::storage::ConditionalCreate::Known),
        counts: Arc::clone(&counts),
    };
    (Storage::from_backend(Arc::new(backend)), counts)
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for OpCountingBackend {
    fn conditional_create(&self) -> crate::storage::ConditionalCreate {
        self.inner.conditional_create()
    }
    async fn put_if_absent(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
    ) -> crate::storage::Result<crate::storage::Created> {
        self.counts.hit("put");
        self.inner.put_if_absent(key, data, sha256).await
    }
    async fn sync_key(&self, key: &str) -> crate::storage::Result<()> {
        self.inner.sync_key(key).await
    }
    async fn put(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
        annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        self.counts.hit("put");
        self.inner.put(key, data, sha256, annotations).await
    }

    async fn get(
        &self,
        key: &str,
    ) -> crate::storage::Result<(axum::body::Bytes, crate::storage::Recorded)> {
        self.counts.hit("get");
        self.inner.get(key).await
    }

    async fn recorded(&self, key: &str) -> crate::storage::Recorded {
        self.counts.hit("recorded");
        self.inner.recorded(key).await
    }

    async fn delete(&self, key: &str) -> crate::storage::Result<()> {
        self.counts.hit("delete");
        self.inner.delete(key).await
    }

    async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
        self.counts.hit("list");
        let keys = self.inner.list(prefix).await?;
        self.counts.enumerated(keys.len());
        Ok(keys)
    }

    async fn stat(&self, key: &str) -> Option<crate::storage::FileMeta> {
        self.counts.hit("stat");
        self.inner.stat(key).await
    }

    async fn list_with_meta(
        &self,
        prefix: &str,
    ) -> crate::storage::Result<Vec<(String, crate::storage::FileMeta)>> {
        self.counts.hit("list_with_meta");
        let keys = self.inner.list_with_meta(prefix).await?;
        self.counts.enumerated(keys.len());
        Ok(keys)
    }

    async fn list_with_meta_as_read(
        &self,
        prefix: &str,
    ) -> crate::storage::Result<crate::storage::ListedAsRead> {
        // One count per listing the store is asked for: the current key form, and the older
        // form where the store keeps one for `prefix`.
        self.counts.hit("list_with_meta_as_read");
        let listed = self.inner.list_with_meta_as_read(prefix).await?;
        self.counts.enumerated(listed.current.len());
        if let Some(older) = &listed.older {
            self.counts.hit("list_with_meta_as_read");
            self.counts.enumerated(older.len());
        }
        Ok(listed)
    }

    async fn health_check(&self) -> bool {
        self.inner.health_check().await
    }

    async fn total_size(&self) -> u64 {
        self.inner.total_size().await
    }

    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    async fn refresh_reachability(&self) {
        self.inner.refresh_reachability().await
    }

    async fn refresh_total_size(&self) {
        self.inner.refresh_total_size().await
    }

    async fn put_from_path(
        &self,
        key: &str,
        src: &std::path::Path,
        sha256: Option<&str>,
        annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        self.counts.hit("put_from_path");
        self.inner
            .put_from_path(key, src, sha256, annotations)
            .await
    }

    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> crate::storage::Result<()> {
        self.counts.hit("copy");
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
        self.counts.hit("get_reader");
        self.inner.get_reader(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> crate::storage::Result<(
        u64,
        Option<String>,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    )> {
        self.counts.hit("get_range");
        self.inner.get_range(key, start, end).await
    }
}

// ── Storage outage ──────────────────────────────────────────────────────────

/// The switch of an [`outage_storage`]: up, down, silent, failing object reads only, or failing
/// the reads of some keys, each with its own [`ReadFault`], and the listings of some prefixes.
#[derive(Clone)]
pub struct StorageOutage(
    Arc<std::sync::atomic::AtomicU8>,
    Arc<std::sync::Mutex<Faults>>,
);

/// The keys and prefixes an [`outage_storage`] fails.
#[derive(Default)]
struct Faults {
    /// Key suffixes whose reads fail, and how.
    reads: Vec<(String, ReadFault)>,
    /// Prefixes whose listings fail.
    listings: Vec<String>,
    /// Prefixes whose listings under an older key encoding fail.
    older_listings: Vec<String>,
    /// Key suffixes whose writes fail.
    writes: Vec<String>,
    deletes: Vec<String>,
    /// Key suffixes `stat` cannot answer for.
    stats: Vec<String>,
    /// Key suffixes whose writes land but report a failure.
    landed_writes: Vec<String>,
    /// Writes held at the store until released, each once.
    held: Vec<WriteHold>,
    /// Reads watched until they have been answered, each once.
    watched_reads: Vec<ReadWatch>,
    /// Keys opened for streaming once already ([`ReadFault::ChangedOnReopen`],
    /// [`ReadFault::BreaksOnReopen`]).
    opened: std::collections::HashSet<String>,
}

/// Reads of a key [`StorageOutage::watch_reads_of`] reports once the store has answered so many
/// of them (`get` and `stat` both count): for a test that has to know a concurrent task has read
/// what it needs of a key before the key changes.
#[derive(Clone)]
pub struct ReadWatch {
    suffix: String,
    left: Arc<std::sync::atomic::AtomicUsize>,
    answered: Arc<tokio::sync::Notify>,
}

impl ReadWatch {
    /// Wait until the watched reads have been answered.
    pub async fn answered(&self) {
        self.answered.notified().await;
    }
}

/// A write [`StorageOutage::hold_write_of`] stops at the store, before anything is stored,
/// until it is released: for a test that orders the writes of concurrent requests by the
/// writes themselves, not by timing them.
#[derive(Clone)]
pub struct WriteHold {
    suffix: String,
    containing: Vec<u8>,
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl WriteHold {
    /// Wait until the held write has reached the store.
    pub async fn reached(&self) {
        self.reached.notified().await;
    }

    /// Let the held write go on.
    pub fn release(&self) {
        self.release.notify_one();
    }

    fn holds(&self, key: &str, data: &[u8]) -> bool {
        key.ends_with(self.suffix.as_str())
            && data
                .windows(self.containing.len().max(1))
                .any(|w| w == self.containing.as_slice())
    }
}

/// How the read of a key fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadFault {
    /// The store cannot be asked: a network error.
    Network,
    /// The store answers with bytes that are not the ones written (changed on disk), under the
    /// pin of the bytes written, so the read fails its integrity check as a tampered copy does.
    /// Applies to the buffered read the integrity gate checks; streamed reads are left alone.
    Tampered,
    /// The first streamed open of the key reads the bytes written; every later one streams other
    /// bytes of the same length, with no pin, as an object replaced between two reads does.
    ChangedOnReopen,
    /// The first streamed open of the key reads the bytes written; every later one breaks off
    /// half-way with a network error, as a read the store drops does.
    BreaksOnReopen,
}

/// A stream that fails on its first read: the tail of a read the store drops.
struct BrokenRead;

impl tokio::io::AsyncRead for BrokenRead {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset",
        )))
    }
}

const STORE_UP: u8 = 0;
const STORE_DOWN: u8 = 1;
const STORE_READS_FAIL: u8 = 2;
const STORE_READS_OF_FAIL: u8 = 3;
const STORE_SILENT: u8 = 4;
const STORE_SIZE_PANICS: u8 = 5;

impl StorageOutage {
    /// Take the store down: every read, listing and write fails from now on.
    pub fn begin(&self) {
        self.0.store(STORE_DOWN, Ordering::SeqCst);
    }

    /// Fail object reads only: listings and `stat` still answer, as a store that throttles its
    /// GETs does.
    pub fn fail_reads(&self) {
        self.0.store(STORE_READS_FAIL, Ordering::SeqCst);
    }

    /// Fail the reads of the keys ending with `suffix` with a network error; other keys read.
    pub fn fail_reads_of(&self, suffix: &str) {
        self.fault_reads_of(suffix, ReadFault::Network);
    }

    /// Fail the reads of the keys ending with `suffix` with `fault`; other keys read. Faults
    /// add up: each key fails with the first fault whose suffix it ends with.
    pub fn fault_reads_of(&self, suffix: &str, fault: ReadFault) {
        self.faults().reads.push((suffix.to_string(), fault));
        self.0.store(STORE_READS_OF_FAIL, Ordering::SeqCst);
    }

    /// Make the store silent: every operation waits, as on a store that accepted the
    /// connection and never answers, until [`Self::end`].
    pub fn silence(&self) {
        self.0.store(STORE_SILENT, Ordering::SeqCst);
    }

    /// Make every count of the store's size panic after a while (a bug that shows late);
    /// everything else answers.
    pub fn panic_counting_size(&self) {
        self.0.store(STORE_SIZE_PANICS, Ordering::SeqCst);
    }

    /// Fail the listings of `prefix` exactly with a network error; other listings and every
    /// read answer.
    pub fn fail_listings_of(&self, prefix: &str) {
        self.faults().listings.push(prefix.to_string());
    }

    /// Fail only the listing of `prefix` under an older key encoding
    /// (the second listing of [`Storage::list_with_meta_as_read`]) with a network error; its
    /// current listing and every read answer.
    pub fn fail_older_listings_of(&self, prefix: &str) {
        self.faults().older_listings.push(prefix.to_string());
    }

    /// Fail the writes of the keys ending with `suffix` with a network error; other writes and
    /// every read answer.
    pub fn fail_writes_of(&self, suffix: &str) {
        self.faults().writes.push(suffix.to_string());
    }

    pub fn fail_delete_of(&self, key: &str) {
        self.faults().deletes.push(key.to_string());
    }

    /// Store the writes of the keys ending with `suffix`, then report a network error — as
    /// `LocalStorage::put` does when the rename published the body and the directory sync or
    /// the pin after it fails: the caller cannot tell the write landed.
    pub fn fail_writes_after_landing_of(&self, suffix: &str) {
        self.faults().landed_writes.push(suffix.to_string());
    }

    /// Make `stat` of the keys ending with `suffix` find nothing, as a backend that cannot ask
    /// the store answers; other keys and every read answer.
    pub fn fail_stats_of(&self, suffix: &str) {
        self.faults().stats.push(suffix.to_string());
    }

    /// Hold the next write of a key ending with `suffix` whose bytes contain `containing`: it
    /// waits at the store until [`WriteHold::release`], and [`WriteHold::reached`] tells the
    /// test it is there. Other writes go on.
    pub fn hold_write_of(&self, suffix: &str, containing: &[u8]) -> WriteHold {
        let hold = WriteHold {
            suffix: suffix.to_string(),
            containing: containing.to_vec(),
            reached: Arc::default(),
            release: Arc::default(),
        };
        self.faults().held.push(hold.clone());
        hold
    }

    /// Report once the store has answered the next `reads` reads (`get` or `stat`) of a key
    /// ending with `suffix` ([`ReadWatch::answered`]); the reads themselves go on as usual.
    pub fn watch_reads_of(&self, suffix: &str, reads: usize) -> ReadWatch {
        let watch = ReadWatch {
            suffix: suffix.to_string(),
            left: Arc::new(reads.into()),
            answered: Arc::default(),
        };
        self.faults().watched_reads.push(watch.clone());
        watch
    }

    /// Count an answered read of `key` against the watch it meets; the last one it waits for
    /// reports, and the watch is dropped.
    fn read_answered(&self, key: &str) {
        let mut faults = self.faults();
        let Some(at) = faults
            .watched_reads
            .iter()
            .position(|w| key.ends_with(w.suffix.as_str()))
        else {
            return;
        };
        if faults.watched_reads[at].left.fetch_sub(1, Ordering::SeqCst) == 1 {
            faults.watched_reads.remove(at).answered.notify_one();
        }
    }

    /// The hold the write of `key` with `data` meets, taken so it holds once.
    fn take_hold(&self, key: &str, data: &[u8]) -> Option<WriteHold> {
        let mut faults = self.faults();
        let at = faults.held.iter().position(|h| h.holds(key, data))?;
        Some(faults.held.remove(at))
    }

    /// Bring the store back and clear every fault: operations waiting on a silent store go on,
    /// and every later one is answered.
    pub fn end(&self) {
        *self.faults() = Faults::default();
        self.0.store(STORE_UP, Ordering::SeqCst);
    }

    /// The faults set; held for one statement, never across an await.
    fn faults(&self) -> std::sync::MutexGuard<'_, Faults> {
        self.1.lock().unwrap()
    }

    /// Whether this is the first streamed open of `key`; records it.
    fn first_open(&self, key: &str) -> bool {
        self.faults().opened.insert(key.to_string())
    }

    fn mode(&self) -> u8 {
        self.0.load(Ordering::SeqCst)
    }

    /// Wait while the store is silent.
    async fn wait_answer(&self) {
        while self.mode() == STORE_SILENT {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Whether a write of `key` fails now.
    fn write_fails(&self, key: &str) -> bool {
        self.faults()
            .writes
            .iter()
            .any(|suffix| key.ends_with(suffix.as_str()))
    }

    /// Whether a write of `key` lands and then reports a failure.
    fn write_lands_then_fails(&self, key: &str) -> bool {
        self.faults()
            .landed_writes
            .iter()
            .any(|suffix| key.ends_with(suffix.as_str()))
    }

    /// Whether `stat` of `key` fails now.
    fn stat_fails(&self, key: &str) -> bool {
        self.faults()
            .stats
            .iter()
            .any(|suffix| key.ends_with(suffix.as_str()))
    }

    /// Whether a listing of `prefix` fails now.
    fn listing_fails(&self, prefix: &str) -> bool {
        self.mode() == STORE_DOWN || self.faults().listings.iter().any(|p| p == prefix)
    }

    /// The fault an object read of `key` meets now, if any.
    fn read_fault(&self, key: &str) -> Option<ReadFault> {
        match self.mode() {
            STORE_UP => None,
            STORE_READS_OF_FAIL => self
                .faults()
                .reads
                .iter()
                .find(|(suffix, _)| key.ends_with(suffix.as_str()))
                .map(|(_, fault)| *fault),
            _ => Some(ReadFault::Network),
        }
    }
}

/// An in-memory object store that can be taken down. While down, every read, listing and write
/// fails with a network error and `stat` finds nothing, as an object store behind a dropped
/// connection answers: the store holds what was written, but cannot say so.
pub struct OutageBackend {
    inner: Arc<dyn crate::storage::StorageBackend>,
    outage: StorageOutage,
}

/// An in-memory [`Storage`] to seed while it is up, and its outage switch.
pub fn outage_storage() -> (Storage, StorageOutage) {
    let outage = StorageOutage(Arc::default(), Arc::default());
    // As a store whose conditional create holds, as the in-memory one's does.
    let backend = OutageBackend {
        inner: Arc::new(
            crate::storage::ObjectStorage::in_memory()
                .with_conditional_create(crate::storage::ConditionalCreate::Known),
        ),
        outage: outage.clone(),
    };
    (Storage::from_backend(Arc::new(backend)), outage)
}

/// A local [`Storage`] at `path` with the same outage switch: for a test that needs what only
/// a filesystem has, such as a file's modification time ([`put_written_days_ago`] — the
/// context's `storage.path` must be `path`).
pub fn local_outage_storage(path: &str) -> (Storage, StorageOutage) {
    let outage = StorageOutage(Arc::default(), Arc::default());
    let backend = OutageBackend {
        inner: Arc::new(crate::storage::LocalStorage::new(path)),
        outage: outage.clone(),
    };
    (Storage::from_backend(Arc::new(backend)), outage)
}

fn network_error() -> crate::storage::StorageError {
    crate::storage::StorageError::Network("connection refused".into())
}

impl OutageBackend {
    /// For a listing, `stat`, `pin` or a write: fails while the store is down.
    fn check(&self) -> crate::storage::Result<()> {
        match self.outage.mode() {
            STORE_DOWN => Err(network_error()),
            _ => Ok(()),
        }
    }

    /// For a streamed read of `key`: fails with a network error while the store is down,
    /// failing reads, or failing the reads of keys like this one with one.
    fn check_read(&self, key: &str) -> crate::storage::Result<()> {
        match self.outage.read_fault(key) {
            Some(ReadFault::Network) => Err(network_error()),
            Some(ReadFault::Tampered | ReadFault::ChangedOnReopen | ReadFault::BreaksOnReopen)
            | None => Ok(()),
        }
    }
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for OutageBackend {
    fn conditional_create(&self) -> crate::storage::ConditionalCreate {
        self.inner.conditional_create()
    }
    async fn put_if_absent(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
    ) -> crate::storage::Result<crate::storage::Created> {
        self.outage.wait_answer().await;
        self.check()?;
        if let Some(hold) = self.outage.take_hold(key, data) {
            hold.reached.notify_one();
            hold.release.notified().await;
        }
        if self.outage.write_fails(key) {
            return Err(network_error());
        }
        self.inner.put_if_absent(key, data, sha256).await
    }
    async fn sync_key(&self, key: &str) -> crate::storage::Result<()> {
        self.check()?;
        self.inner.sync_key(key).await
    }
    async fn put(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
        annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        self.outage.wait_answer().await;
        self.check()?;
        if let Some(hold) = self.outage.take_hold(key, data) {
            hold.reached.notify_one();
            hold.release.notified().await;
        }
        if self.outage.write_fails(key) {
            return Err(network_error());
        }
        self.inner.put(key, data, sha256, annotations).await?;
        if self.outage.write_lands_then_fails(key) {
            return Err(network_error());
        }
        Ok(())
    }

    async fn get(
        &self,
        key: &str,
    ) -> crate::storage::Result<(axum::body::Bytes, crate::storage::Recorded)> {
        self.outage.wait_answer().await;
        self.check_read(key)?;
        let (data, recorded) = self.inner.get(key).await?;
        self.outage.read_answered(key);
        if self.outage.read_fault(key) != Some(ReadFault::Tampered) {
            return Ok((data, recorded));
        }
        // The pin of the bytes written, whether or not the inner store keeps one.
        use sha2::Digest;
        let sha256 = recorded
            .sha256
            .unwrap_or_else(|| hex::encode(sha2::Sha256::digest(&data)));
        let mut changed = data.to_vec();
        changed.extend_from_slice(b" changed on disk");
        Ok((
            changed.into(),
            crate::storage::Recorded {
                sha256: Some(sha256),
                annotations: recorded.annotations,
            },
        ))
    }

    async fn recorded(&self, key: &str) -> crate::storage::Recorded {
        self.outage.wait_answer().await;
        if self.check().is_err() {
            return crate::storage::Recorded::default();
        }
        self.inner.recorded(key).await
    }

    async fn delete(&self, key: &str) -> crate::storage::Result<()> {
        self.outage.wait_answer().await;
        self.check()?;
        if self.outage.faults().deletes.iter().any(|k| k == key) {
            return Err(network_error());
        }
        self.inner.delete(key).await
    }

    async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
        self.outage.wait_answer().await;
        if self.outage.listing_fails(prefix) {
            return Err(network_error());
        }
        self.inner.list(prefix).await
    }

    async fn stat(&self, key: &str) -> Option<crate::storage::FileMeta> {
        self.outage.wait_answer().await;
        self.check().ok()?;
        if self.outage.stat_fails(key) {
            return None;
        }
        let meta = self.inner.stat(key).await;
        self.outage.read_answered(key);
        meta
    }

    async fn list_with_meta(
        &self,
        prefix: &str,
    ) -> crate::storage::Result<Vec<(String, crate::storage::FileMeta)>> {
        self.outage.wait_answer().await;
        if self.outage.listing_fails(prefix) {
            return Err(network_error());
        }
        self.inner.list_with_meta(prefix).await
    }

    async fn list_with_meta_as_read(
        &self,
        prefix: &str,
    ) -> crate::storage::Result<crate::storage::ListedAsRead> {
        self.outage.wait_answer().await;
        if self.outage.listing_fails(prefix) {
            return Err(network_error());
        }
        // A fault of the older form meets only a listing the store is asked for: where it
        // keeps no older form for `prefix` it is not asked.
        let listed = self.inner.list_with_meta_as_read(prefix).await?;
        let older_refused = self
            .outage
            .faults()
            .older_listings
            .iter()
            .any(|p| p == prefix);
        if listed.older.is_some() && older_refused {
            return Err(network_error());
        }
        Ok(listed)
    }

    async fn health_check(&self) -> bool {
        self.check().is_ok() && self.inner.health_check().await
    }

    async fn total_size(&self) -> u64 {
        self.inner.total_size().await
    }

    /// A store that is down refreshes nothing: its cached reachability goes stale.
    async fn refresh_reachability(&self) {
        self.outage.wait_answer().await;
        if self.check().is_ok() {
            self.inner.refresh_reachability().await;
        }
    }

    async fn refresh_total_size(&self) {
        self.outage.wait_answer().await;
        if self.outage.mode() == STORE_SIZE_PANICS {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            panic!("a bug in counting the store's size");
        }
        if self.check().is_ok() {
            self.inner.refresh_total_size().await;
        }
    }

    fn backend_name(&self) -> &'static str {
        "outage-test-store"
    }

    async fn put_from_path(
        &self,
        key: &str,
        src: &std::path::Path,
        sha256: Option<&str>,
        annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        self.outage.wait_answer().await;
        self.check()?;
        if self.outage.write_fails(key) {
            return Err(network_error());
        }
        self.inner
            .put_from_path(key, src, sha256, annotations)
            .await
    }

    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> crate::storage::Result<()> {
        self.outage.wait_answer().await;
        self.check()?;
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
        self.outage.wait_answer().await;
        self.check_read(key)?;
        let fault = self.outage.read_fault(key);
        if matches!(
            fault,
            Some(ReadFault::ChangedOnReopen | ReadFault::BreaksOnReopen)
        ) {
            let opened = self.inner.get_reader(key).await?;
            if self.outage.first_open(key) {
                return Ok(opened);
            }
            let (data, _) = self.inner.get(key).await?;
            let len = data.len() as u64;
            let mut data = data.to_vec();
            let reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>> =
                if fault == Some(ReadFault::ChangedOnReopen) {
                    data.iter_mut().for_each(|b| *b ^= 0x5a);
                    Box::pin(std::io::Cursor::new(data))
                } else {
                    data.truncate(data.len() / 2);
                    Box::pin(tokio::io::AsyncReadExt::chain(
                        std::io::Cursor::new(data),
                        BrokenRead,
                    ))
                };
            return Ok((len, crate::storage::Recorded::default(), reader));
        }
        if fault != Some(ReadFault::Tampered) {
            return self.inner.get_reader(key).await;
        }
        // A tampered copy streams other bytes under the pin of the bytes written, as `get` does.
        let (data, pin) = self.get(key).await?;
        let len = data.len() as u64;
        Ok((len, pin, Box::pin(std::io::Cursor::new(data.to_vec()))))
    }

    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> crate::storage::Result<(
        u64,
        Option<String>,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    )> {
        self.outage.wait_answer().await;
        self.check_read(key)?;
        self.inner.get_range(key, start, end).await
    }
}

// ── A size count that never ends ────────────────────────────────────────────

/// How often a [`long_count_storage`] was asked what.
#[derive(Default)]
pub struct LongCount {
    /// Readiness requests made.
    pub probes: std::sync::atomic::AtomicU64,
    /// Size counts started.
    pub counting: std::sync::atomic::AtomicU64,
    /// The most size counts running at once.
    pub most_counting: std::sync::atomic::AtomicU64,
}

/// A store whose size count never ends (a bucket too large to list in the test's time)
/// and whose first readiness request panics (a bug that shows once); nothing is stored.
struct LongCountBackend(Arc<LongCount>);

/// A [`Storage`] whose size count never ends and whose first readiness request panics,
/// and what it was asked.
pub fn long_count_storage() -> (Storage, Arc<LongCount>) {
    let counts = Arc::new(LongCount::default());
    let backend = LongCountBackend(Arc::clone(&counts));
    (Storage::from_backend(Arc::new(backend)), counts)
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for LongCountBackend {
    async fn put(
        &self,
        _k: &str,
        _d: &[u8],
        _sha256: &str,
        _annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        Err(crate::storage::StorageError::NotFound)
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
        Err(crate::storage::StorageError::NotFound)
    }
    async fn list(&self, _prefix: &str) -> crate::storage::Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn stat(&self, _k: &str) -> Option<crate::storage::FileMeta> {
        None
    }
    async fn health_check(&self) -> bool {
        true
    }
    async fn total_size(&self) -> u64 {
        0
    }
    fn backend_name(&self) -> &'static str {
        "long-count-test"
    }
    async fn refresh_reachability(&self) {
        if self.0.probes.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("a bug in the first readiness request");
        }
    }
    async fn refresh_total_size(&self) {
        let now = self.0.counting.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.most_counting.fetch_max(now, Ordering::SeqCst);
        std::future::pending::<()>().await;
    }
    async fn put_from_path(
        &self,
        _k: &str,
        _src: &std::path::Path,
        _sha256: Option<&str>,
        _annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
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
}

// ── A large bucket ──────────────────────────────────────────────────────────

/// An in-memory object store whose listing answers its first object at once and each later
/// one after `delay`, as a large bucket listed page by page over a slow link: one page is
/// quick, the whole listing is not. The n-th write may wait n × `put_delay` first, as uploads
/// over the same link, each later one slower: a wait that covers one write does not cover the
/// next. Everything else is the in-memory store as is.
#[derive(Debug)]
pub struct SlowListing {
    inner: object_store::memory::InMemory,
    delay: std::time::Duration,
    put_delay: std::time::Duration,
    puts: std::sync::atomic::AtomicU32,
}

impl std::fmt::Display for SlowListing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SlowListing")
    }
}

#[async_trait::async_trait]
impl object_store::ObjectStore for SlowListing {
    async fn put_opts(
        &self,
        location: &object_store::path::Path,
        payload: object_store::PutPayload,
        opts: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        let nth = self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        tokio::time::sleep(self.put_delay * nth).await;
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &object_store::path::Path,
        opts: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &object_store::path::Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            object_store::Result<object_store::path::Path>,
        >,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        use futures::StreamExt;
        let delay = self.delay;
        self.inner
            .list(prefix)
            .enumerate()
            .then(move |(n, item)| async move {
                if n > 0 {
                    tokio::time::sleep(delay).await;
                }
                item
            })
            .boxed()
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> object_store::Result<object_store::ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &object_store::path::Path,
        to: &object_store::path::Path,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

/// While this file is in a storage directory, its disk "does not answer": the local
/// backend's write probe under it waits. See [`hang_health_probe`].
const DISK_HANGS: &str = ".nora-test-disk-hangs";

/// Called by the local backend's write probe: wait while `base` holds the
/// [`hang_health_probe`] marker, as a write does on a disk that stopped answering.
pub fn wait_while_disk_hangs(base: &std::path::Path) {
    while base.join(DISK_HANGS).exists() {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// A local disk that stopped answering, for the health probe: see [`hang_health_probe`].
pub struct HungProbe(std::path::PathBuf);

impl HungProbe {
    /// The disk answers again: every probe waiting on it goes on and ends.
    pub fn answer(self) {}
}

impl Drop for HungProbe {
    fn drop(&mut self) {
        // Also on a failed assertion: a probe still waiting would keep the runtime from
        // shutting down and hang the test instead of failing it.
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Make the local backend's write probe under `base` wait, as on a disk that stopped
/// answering, until the returned guard answers or is dropped.
pub fn hang_health_probe(base: &std::path::Path) -> HungProbe {
    let marker = base.join(DISK_HANGS);
    std::fs::write(&marker, b"").unwrap();
    HungProbe(marker)
}

/// An in-memory object store that counts the listings it is asked for.
pub struct ListCounting {
    inner: Arc<object_store::memory::InMemory>,
    listings: Arc<Listings>,
}

/// The listings a [`list_counting_storage`] store was asked for.
#[derive(Default)]
pub struct Listings {
    all: AtomicUsize,
    old_form: AtomicUsize,
}

impl Listings {
    /// Forget the listings counted so far.
    pub fn reset(&self) {
        self.all.store(0, Ordering::Relaxed);
        self.old_form.store(0, Ordering::Relaxed);
    }

    /// Listings asked for since the last reset, and of them those under a prefix in the old
    /// `_at_` key form (#534).
    pub fn counts(&self) -> (usize, usize) {
        (
            self.all.load(Ordering::Relaxed),
            self.old_form.load(Ordering::Relaxed),
        )
    }

    fn asked(&self, prefix: Option<&object_store::path::Path>) {
        self.all.fetch_add(1, Ordering::Relaxed);
        if prefix.is_some_and(|p| p.as_ref().contains("_at_")) {
            self.old_form.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// An in-memory object store standing for `backend` (`"s3"` or `"gcs"`): its [`Storage`], the
/// raw store (to write objects NORA itself would not write today), and the listings the
/// store has been asked for.
pub fn list_counting_storage(
    backend: &'static str,
) -> (Storage, Arc<object_store::memory::InMemory>, Arc<Listings>) {
    list_counting(backend, None)
}

/// [`list_counting_storage`] whose conditional create is taken to be `verdict`.
pub fn list_counting_storage_with(
    backend: &'static str,
    verdict: crate::storage::ConditionalCreate,
) -> (Storage, Arc<object_store::memory::InMemory>, Arc<Listings>) {
    list_counting(backend, Some(verdict))
}

fn list_counting(
    backend: &'static str,
    verdict: Option<crate::storage::ConditionalCreate>,
) -> (Storage, Arc<object_store::memory::InMemory>, Arc<Listings>) {
    let inner = Arc::new(object_store::memory::InMemory::new());
    let listings = Arc::new(Listings::default());
    let store = ListCounting {
        inner: Arc::clone(&inner),
        listings: Arc::clone(&listings),
    };
    let mut backend = crate::storage::ObjectStorage::over_named(Box::new(store), backend);
    if let Some(verdict) = verdict {
        backend = backend.with_conditional_create(verdict);
    }
    (Storage::from_backend(Arc::new(backend)), inner, listings)
}

impl std::fmt::Display for ListCounting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ListCounting")
    }
}

impl std::fmt::Debug for ListCounting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ListCounting")
    }
}

#[async_trait::async_trait]
impl object_store::ObjectStore for ListCounting {
    async fn put_opts(
        &self,
        location: &object_store::path::Path,
        payload: object_store::PutPayload,
        opts: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &object_store::path::Path,
        opts: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &object_store::path::Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            object_store::Result<object_store::path::Path>,
        >,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        self.listings.asked(prefix);
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> object_store::Result<object_store::ListResult> {
        self.listings.asked(prefix);
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &object_store::path::Path,
        to: &object_store::path::Path,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

/// A [`Storage`] over a [`SlowListing`] store with `delay` between listed objects.
pub fn slow_listing_storage(delay: std::time::Duration) -> Storage {
    let store = SlowListing {
        inner: object_store::memory::InMemory::new(),
        delay,
        put_delay: std::time::Duration::ZERO,
        puts: std::sync::atomic::AtomicU32::new(0),
    };
    Storage::from_backend(Arc::new(crate::storage::ObjectStorage::over(Box::new(
        store,
    ))))
}

/// A [`Storage`] over an in-memory store whose n-th write takes n × `delay`: a write that runs
/// after its response is still running when the test looks, and waiting for one write does not
/// wait for a later one.
pub fn slow_write_storage(delay: std::time::Duration) -> Storage {
    let store = SlowListing {
        inner: object_store::memory::InMemory::new(),
        delay: std::time::Duration::ZERO,
        put_delay: delay,
        puts: std::sync::atomic::AtomicU32::new(0),
    };
    Storage::from_backend(Arc::new(crate::storage::ObjectStorage::over(Box::new(
        store,
    ))))
}

// ── Per-registry artifact counts, each read from its real source ────────────

/// The three per-registry artifact counts an operator can read for one store.
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactCounts {
    /// Dashboard card: `/api/ui/dashboard` → `registry_stats[].artifact_count`
    /// (the HTML dashboard renders the same `build_dashboard_response`).
    pub dashboard: usize,
    /// `/api/ui/stats` → the registry's field.
    pub stats: usize,
    /// `nora_artifacts_total{registry}`: the 60 s tick in `main.rs` sets the gauge
    /// verbatim from `repo_index.counts()`, read here after the two endpoints above
    /// rebuilt the index. Read directly rather than through the process-global
    /// gauge, which parallel tests would race on.
    pub metric: usize,
}

/// Read [`ArtifactCounts`] for `registry` through the router and the shared index.
pub async fn artifact_counts(ctx: &TestContext, registry: &str) -> ArtifactCounts {
    use axum::http::{Method, StatusCode};

    let resp = send(&ctx.app, Method::GET, "/api/ui/dashboard", "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let dashboard: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    let card = dashboard["registry_stats"]
        .as_array()
        .unwrap()
        .iter()
        .find(|card| card["name"] == registry)
        .unwrap_or_else(|| panic!("no dashboard card for {registry}: {dashboard}"));
    let dashboard = card["artifact_count"].as_u64().unwrap() as usize;

    let resp = send(&ctx.app, Method::GET, "/api/ui/stats", "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let stats: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    let stats = stats[registry].as_u64().unwrap() as usize;

    let rt = crate::registry_type::RegistryType::from_str_opt(registry).unwrap();
    let metric = ctx.state.repo_index.counts().get(&rt).copied().unwrap_or(0);

    ArtifactCounts {
        dashboard,
        stats,
        metric,
    }
}

/// Store `body` at `key` as NORA would have written it `days` ago: a cache an earlier request
/// filled, as a reader of its modification time sees it. Local storage only.
pub async fn put_written_days_ago(ctx: &TestContext, key: &str, body: &[u8], days: u64) {
    ctx.state.storage.put(key, body).await.unwrap();
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86400);
    std::fs::File::options()
        .write(true)
        .open(std::path::Path::new(&ctx.state.config.storage.path).join(key))
        .unwrap()
        .set_modified(then)
        .unwrap();
}

/// Wait until no more handles share `storage` than the `holders` it had before the requests
/// under test ([`Storage::holders`]). A write those requests left running holds a clone of the
/// store until it ends, so after this none of them can still land. Panics after 30 s.
pub async fn background_writes_done(storage: &Storage, holders: usize) {
    let done = async {
        while storage.holders() > holders {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    // CANCEL-SAFETY: the loop only reads a count; dropping it on the deadline leaves nothing.
    tokio::time::timeout(std::time::Duration::from_secs(30), done)
        .await
        .expect("a background task still holds the store after 30 s");
}

/// A SIGHUP on `ctx`: the configuration NORA started with, changed by `customize`, is written
/// to a file, and the server's own reload reads that file and installs the engine it describes.
/// The state keeps the configuration NORA started with, as it does in the server.
pub fn reload_curation(ctx: &TestContext, customize: impl FnOnce(&mut Config)) {
    let (_dir, file) = reload_file(ctx, customize);
    // The reload applies the env overrides, so no other test may change them meanwhile.
    let _lock = crate::test_env::env_lock();
    let held = crate::HeldQuarantine::of(&ctx.state.config.curation);
    crate::reload_curation(&ctx.state.reloadable, &held, &[], Some(file))
        .expect("the reloaded curation builds");
}

/// The file a SIGHUP on `ctx` would read: the configuration NORA started with, changed by
/// `customize`. It lives as long as the returned directory.
pub fn reload_file(
    ctx: &TestContext,
    customize: impl FnOnce(&mut Config),
) -> (tempfile::TempDir, String) {
    let mut config = (*ctx.state.config).clone();
    customize(&mut config);
    // The test server listens on no port; a file the server loads names one, and the reload
    // does not read it.
    config.server.port = crate::config::ServerConfig::default().port;
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        toml::to_string(&config).expect("the configuration serializes"),
    )
    .unwrap();
    let file = path.to_string_lossy().into_owned();
    (dir, file)
}

/// Quarantine every proxied artifact for 7 days, curation on.
pub fn quarantine_7d(cfg: &mut Config) {
    cfg.curation.mode = crate::config::CurationMode::Enforce;
    cfg.curation.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
    cfg.curation.quarantine_ttl = Some("7d".to_string());
}

/// An upstream that sends `body` in one chunk with no `Content-Length`.
pub async fn chunked_upstream(body: &'static [u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let chunk = format!("{:x}\r\n", body.len());
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(chunk.as_bytes()).await;
            let _ = socket.write_all(body).await;
            let _ = socket.write_all(b"\r\n0\r\n\r\n").await;
        }
    });
    format!("http://{addr}")
}

/// An upstream that declares `body` whole with `Content-Length`, then closes the first connection
/// after half of it; later connections get it whole.
pub async fn breaking_upstream(body: &'static [u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut sent = body.len() / 2;
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&body[..sent]).await;
            sent = body.len();
        }
    });
    format!("http://{addr}")
}

/// An upstream that declares `length` body bytes for one request and sends them until the
/// connection fails; the receiver gets the count of bytes it sent.
pub async fn counting_upstream(length: u64) -> (String, tokio::sync::oneshot::Receiver<u64>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (count, counted) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
        socket.write_all(head.as_bytes()).await.unwrap();
        let chunk = [0u8; 64 * 1024];
        let mut sent = 0u64;
        while sent < length {
            let n = chunk.len().min(usize::try_from(length - sent).unwrap());
            if socket.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            sent += n as u64;
        }
        let _ = count.send(sent);
    });
    (format!("http://{addr}"), counted)
}

/// The path of every request an upstream mock has received, in order.
pub async fn upstream_paths(upstream: &wiremock::MockServer) -> Vec<String> {
    upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_string())
        .collect()
}

/// A curation blocklist file refusing every version of `name` in `registry`. Keep the
/// directory alive while a context uses the path.
pub fn blocklist_file(registry: &str, name: &str) -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("blocklist.json");
    std::fs::write(
        &path,
        format!(r#"{{"version": 1, "rules": [{{"registry": "{registry}", "name": "{name}", "version": "*", "reason": "malware"}}]}}"#),
    )
    .unwrap();
    (dir, path.to_string_lossy().into_owned())
}

/// Readers of a source file for white-list teeth: which functions hold a call, and the body of a
/// function. They read production code only — everything before the first test module.
pub mod source_reader {
    /// Production code: everything before the first `#[cfg(test)]` at the start of a line.
    pub fn production(source: &str) -> &str {
        &source[..source.find("\n#[cfg(test)]").unwrap_or(source.len())]
    }

    /// The name a top-level function's signature line declares (`fn`, `async fn`, `pub fn`,
    /// `pub(crate) async fn`, …), if the line is one.
    fn declares(line: &str) -> Option<&str> {
        let mut rest = line;
        for prefix in ["pub(crate) ", "pub "] {
            rest = rest.strip_prefix(prefix).unwrap_or(rest);
        }
        rest = rest.strip_prefix("async ").unwrap_or(rest);
        let rest = rest.strip_prefix("fn ")?;
        Some(&rest[..rest.find(['(', '<']).unwrap_or(rest.len())])
    }

    /// The body of the top-level function `name`, from its signature to its closing brace.
    pub fn body<'a>(source: &'a str, name: &str) -> Option<&'a str> {
        let mut offset = 0;
        for line in source.split_inclusive('\n') {
            if declares(line) == Some(name) {
                let end = source[offset..].find("\n}\n").map(|end| offset + end)?;
                return Some(&source[offset..end]);
            }
            offset += line.len();
        }
        None
    }

    /// The top-level functions whose bodies contain `needle`, a call on the signature's own line
    /// included; `fn needle(` itself is no call.
    pub fn holders(source: &str, needle: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut current = String::new();
        for line in source.lines() {
            if let Some(name) = declares(line) {
                current = name.to_string();
            }
            // An occurrence that names the function being declared (`fn needle(`) is not a call.
            if line
                .match_indices(needle)
                .any(|(at, _)| !line[..at].ends_with("fn "))
            {
                found.push(current.clone());
            }
        }
        found.sort();
        found.dedup();
        found
    }
}

/// A forward proxy that answers every request 403 and records its first line — `CONNECT host:443`
/// for https, the absolute URL for http. A context built with
/// [`create_test_context_with_egress_proxy`] sends all its outbound requests here, so an empty
/// record proves nothing left NORA, whatever host a handler meant to ask. Connections are answered
/// one at a time; the accepting task ends when the recorder is dropped.
pub struct EgressRecorder {
    pub url: String,
    seen: Arc<tokio::sync::Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl EgressRecorder {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind egress recorder");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("recorder address")
        );
        let seen: Arc<tokio::sync::Mutex<Vec<String>>> = Arc::default();
        let record = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let line = Self::answer(socket).await;
                record.lock().await.push(line);
            }
        });
        Self { url, seen, task }
    }

    /// Read a request head (up to 2 s), answer 403, and return its first line.
    async fn answer(mut socket: tokio::net::TcpStream) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        let read = async {
            while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16384 {
                match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
        };
        // CANCEL-SAFETY: on timeout the partial head is still recorded; the socket is dropped.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), read).await;
        let _ = socket
            .write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n")
            .await;
        String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    /// The first line of every request the recorder received so far.
    pub async fn seen(&self) -> Vec<String> {
        self.seen.lock().await.clone()
    }
}

impl Drop for EgressRecorder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What the current thread logs while a capture runs, as the text the server's `fmt` layer
/// writes, for tests that prove what an event says.
///
/// Every capture writes through one subscriber, installed once as the global default, which
/// keeps each event of a thread that captures in that thread's buffer. A subscriber set per
/// thread is not enough in a test binary that runs tests side by side: while it is the only one
/// registered, tracing asks the calling thread's subscriber when another thread first meets a
/// callsite or rebuilds the interest cache, finds none there, and turns the event off for every
/// thread — globally, by its level, or for that one callsite.
#[derive(Clone, Default)]
pub struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

thread_local! {
    /// The capture running on this thread, if any.
    static CAPTURING: std::cell::RefCell<Option<LogCapture>> = const { std::cell::RefCell::new(None) };
}

/// Ends the capture of its thread when dropped.
pub struct LogCaptureGuard(std::marker::PhantomData<*const ()>);

impl Drop for LogCaptureGuard {
    fn drop(&mut self) {
        CAPTURING.with(|c| c.borrow_mut().take());
    }
}

/// Where the shared subscriber writes an event: the capture of the thread that emitted it.
#[derive(Clone, Copy)]
struct ThreadCapture;

impl std::io::Write for ThreadCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURING.with(|c| {
            if let Some(capture) = c.borrow().as_ref() {
                capture.0.lock().unwrap().extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadCapture {
    type Writer = ThreadCapture;
    fn make_writer(&'a self) -> Self::Writer {
        *self
    }
}

impl LogCapture {
    /// Capture what this thread logs, at every level, until the guard is dropped. A
    /// current-thread runtime polls its tasks here too.
    pub fn start() -> (Self, LogCaptureGuard) {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            use tracing_subscriber::layer::SubscriberExt as _;
            use tracing_subscriber::Layer as _;
            // Only threads that capture have their events formatted. The filter is asked per
            // event and every callsite stays "sometimes": one met first on a thread that does
            // not capture is not cached as wanted by nobody.
            let capturing = tracing_subscriber::filter::dynamic_filter_fn(|_, _| {
                CAPTURING.with(|c| c.borrow().is_some())
            })
            .with_callsite_filter(|_| tracing::subscriber::Interest::sometimes());
            let subscriber = tracing_subscriber::registry().with(
                tracing_subscriber::fmt::layer()
                    .with_writer(ThreadCapture)
                    .with_ansi(false)
                    .with_filter(capturing),
            );
            // A test binary that already set a global subscriber keeps it; captures then see
            // nothing, and the test that relies on one fails at once rather than now and then.
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
        let capture = Self::default();
        CAPTURING.with(|c| *c.borrow_mut() = Some(capture.clone()));
        (capture, LogCaptureGuard(std::marker::PhantomData))
    }

    /// Everything captured so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[cfg(test)]
mod log_capture_tests {
    use super::LogCapture;

    #[inline(never)]
    fn met_first_on_another_thread() {
        tracing::warn!("a callsite another thread met first");
    }

    /// A capture keeps what its thread logs while another thread meets a callsite first and
    /// rebuilds the interest cache: neither turns the capture's events off.
    #[test]
    fn a_capture_survives_what_another_thread_does_with_tracing() {
        let (log, _guard) = LogCapture::start();
        std::thread::spawn(|| {
            met_first_on_another_thread();
            tracing::callsite::rebuild_interest_cache();
        })
        .join()
        .unwrap();
        met_first_on_another_thread();
        tracing::info!("logged after another thread rebuilt the interest cache");
        let text = log.text();
        assert!(
            text.contains("a callsite another thread met first"),
            "{text:?}"
        );
        assert!(text.contains("after another thread rebuilt"), "{text:?}");
    }

    /// What another thread logs is not in this thread's capture, before or after this thread
    /// logged.
    #[test]
    fn a_capture_keeps_only_its_own_thread() {
        let (log, _guard) = LogCapture::start();
        tracing::info!("from the capturing thread");
        std::thread::spawn(|| tracing::warn!("from a thread that does not capture"))
            .join()
            .unwrap();
        let text = log.text();
        assert!(text.contains("from the capturing thread"), "{text:?}");
        assert!(
            !text.contains("from a thread that does not capture"),
            "{text:?}"
        );
    }
}

/// For each of `needles`, the functions of `source` that contain it on a line
/// that is not a comment, its `#[cfg(test)]` modules left out: what a white
/// list over a source file compares with the places a kind of call may be in.
/// A line outside any function is under the function before it, or `""`.
pub fn functions_containing(
    source: &str,
    needles: &[String],
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    let mut found: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        Default::default();
    let mut function = String::new();
    let mut after_cfg_test = false;
    let mut skipping: Option<i64> = None;
    for line in source.lines() {
        let trimmed = line.trim();
        let braces = line.matches('{').count() as i64 - line.matches('}').count() as i64;
        if let Some(depth) = skipping.as_mut() {
            *depth += braces;
            if *depth <= 0 {
                skipping = None;
            }
            continue;
        }
        if trimmed == "#[cfg(test)]" {
            after_cfg_test = true;
            continue;
        }
        if after_cfg_test && trimmed.starts_with("#[") {
            continue;
        }
        if std::mem::take(&mut after_cfg_test)
            && trimmed
                .split("mod ")
                .next()
                .is_some_and(|before| ["", "pub ", "pub(crate) ", "pub(super) "].contains(&before))
            && trimmed.contains("mod ")
            && braces > 0
        {
            skipping = Some(braces);
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some((_, rest)) = line.split_once("fn ") {
            function = rest
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("")
                .to_string();
        }
        for needle in needles {
            if line.contains(needle.as_str()) {
                found
                    .entry(needle.clone())
                    .or_default()
                    .insert(function.clone());
            }
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Smuggled-byte matrix (shared by the per-format `url_fold` test modules)
// ---------------------------------------------------------------------------

/// The bytes a name must not carry into an upstream URL, as they stand in a path: control bytes
/// the URL parser drops (`%09`, `%0A`, `%0D`) and the delimiters it cuts at (`%3F` = `?`, `%23` = `#`).
pub const SMUGGLED: [&str; 5] = ["%09", "%0A", "%0D", "%3F", "%23"];

/// An upstream that answers every request with 200 and keeps what it was asked.
pub async fn answering_upstream() -> wiremock::MockServer {
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let up = MockServer::builder().start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"UP".to_vec()))
        .mount(&up)
        .await;
    up
}

/// Every `uri` is refused with `status` (the handler's own refusal), and the upstream is never asked.
pub async fn assert_refused_as(
    label: &str,
    status: axum::http::StatusCode,
    uris: &[String],
    configure: impl Fn(&mut Config, &str),
) {
    for uri in uris {
        let up = answering_upstream().await;
        let ctx = create_test_context_with_config(|cfg| configure(cfg, &up.uri()));
        let resp = send(&ctx.app, axum::http::Method::GET, uri, "").await;
        assert_eq!(resp.status(), status, "{label}: {uri}");
        let asked = upstream_paths(&up).await;
        assert!(
            asked.is_empty(),
            "{label}: {uri} reached upstream as {asked:?}"
        );
    }
}

/// Refused with 400, the status of a name or version the handler rejects.
pub async fn assert_refused(label: &str, uris: &[String], configure: impl Fn(&mut Config, &str)) {
    assert_refused_as(label, axum::http::StatusCode::BAD_REQUEST, uris, configure).await;
}

/// `uri` is a legitimate name: it is not refused, and the upstream is asked for it.
pub async fn assert_served_upstream(label: &str, uri: &str, configure: impl Fn(&mut Config, &str)) {
    let up = answering_upstream().await;
    let ctx = create_test_context_with_config(|cfg| configure(cfg, &up.uri()));
    let resp = send(&ctx.app, axum::http::Method::GET, uri, "").await;
    assert_ne!(
        resp.status(),
        axum::http::StatusCode::BAD_REQUEST,
        "{label}: {uri} refused"
    );
    assert!(
        !upstream_paths(&up).await.is_empty(),
        "{label}: {uri} never reached upstream"
    );
}

/// A listing fault of a [`MutationProbe`]: listings of exactly `prefix` fail — every one when
/// `nth` is 0, else only the `nth` (counting from 1).
struct ListingFault {
    prefix: String,
    nth: usize,
    seen: usize,
}

/// What a [`MutationProbe`] store records and fails, shared with the test.
#[derive(Clone, Default)]
pub struct ProbeHandle {
    mutations: Arc<tokio::sync::Mutex<Vec<(&'static str, String)>>>,
    faults: Arc<tokio::sync::Mutex<Vec<ListingFault>>>,
}

impl ProbeHandle {
    /// Fail every listing of exactly `prefix` with an I/O error.
    pub async fn fail_listings_of(&self, prefix: &str) {
        self.fail_nth_listing_of(prefix, 0).await;
    }

    /// Fail only the `nth` listing (from 1) of exactly `prefix`; the others answer.
    pub async fn fail_nth_listing_of(&self, prefix: &str, nth: usize) {
        self.faults.lock().await.push(ListingFault {
            prefix: prefix.to_string(),
            nth,
            seen: 0,
        });
    }

    /// How many listings of exactly `prefix` the faults set on it have met so far: a test that
    /// fails the `nth` sees here whether a request listed it that many times at all.
    pub async fn listings_of(&self, prefix: &str) -> usize {
        let faults = self.faults.lock().await;
        let seen = faults.iter().filter(|f| f.prefix == prefix).map(|f| f.seen);
        seen.max().unwrap_or(0)
    }

    /// Clear every fault: the store answers again.
    pub async fn heal(&self) {
        self.faults.lock().await.clear();
    }

    /// Every change asked of the store so far (`put`, `delete`, `copy`, `put_from_path`), with
    /// its key, in order — attempts, whether or not they succeeded.
    pub async fn mutations(&self) -> Vec<(&'static str, String)> {
        self.mutations.lock().await.clone()
    }

    /// Forget the changes recorded so far (call it after seeding).
    pub async fn forget_mutations(&self) {
        self.mutations.lock().await.clear();
    }

    async fn mutated(&self, op: &'static str, key: &str) {
        self.mutations.lock().await.push((op, key.to_string()));
    }

    async fn listing(&self, prefix: &str) -> crate::storage::Result<()> {
        let mut faults = self.faults.lock().await;
        for fault in faults.iter_mut().filter(|f| f.prefix == prefix) {
            fault.seen += 1;
            if fault.nth == 0 || fault.nth == fault.seen {
                return Err(crate::storage::StorageError::Io(std::io::Error::other(
                    "injected listing failure",
                )));
            }
        }
        Ok(())
    }
}

/// A local store that records every change asked of it and fails the listings a test names:
/// for proving that an operation whose input listing failed attempts no change at all.
pub struct MutationProbe {
    inner: Arc<dyn crate::storage::StorageBackend>,
    probe: ProbeHandle,
}

/// A local [`Storage`] at `path` behind a [`MutationProbe`].
pub fn mutation_probe(path: &str) -> (Storage, ProbeHandle) {
    let probe = ProbeHandle::default();
    let backend = MutationProbe {
        inner: Arc::new(crate::storage::LocalStorage::new(path)),
        probe: probe.clone(),
    };
    (Storage::from_backend(Arc::new(backend)), probe)
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for MutationProbe {
    fn conditional_create(&self) -> crate::storage::ConditionalCreate {
        self.inner.conditional_create()
    }
    async fn put_if_absent(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
    ) -> crate::storage::Result<crate::storage::Created> {
        self.inner.put_if_absent(key, data, sha256).await
    }
    async fn sync_key(&self, key: &str) -> crate::storage::Result<()> {
        self.inner.sync_key(key).await
    }
    async fn put(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
        annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        self.probe.mutated("put", key).await;
        self.inner.put(key, data, sha256, annotations).await
    }
    async fn get(
        &self,
        key: &str,
    ) -> crate::storage::Result<(axum::body::Bytes, crate::storage::Recorded)> {
        self.inner.get(key).await
    }
    async fn recorded(&self, key: &str) -> crate::storage::Recorded {
        self.inner.recorded(key).await
    }
    async fn delete(&self, key: &str) -> crate::storage::Result<()> {
        self.probe.mutated("delete", key).await;
        self.inner.delete(key).await
    }
    async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
        self.probe.listing(prefix).await?;
        self.inner.list(prefix).await
    }
    async fn stat(&self, key: &str) -> Option<crate::storage::FileMeta> {
        self.inner.stat(key).await
    }
    async fn list_with_meta(
        &self,
        prefix: &str,
    ) -> crate::storage::Result<Vec<(String, crate::storage::FileMeta)>> {
        self.probe.listing(prefix).await?;
        self.inner.list_with_meta(prefix).await
    }
    async fn list_with_meta_as_read(
        &self,
        prefix: &str,
    ) -> crate::storage::Result<crate::storage::ListedAsRead> {
        self.probe.listing(prefix).await?;
        self.inner.list_with_meta_as_read(prefix).await
    }
    async fn health_check(&self) -> bool {
        self.inner.health_check().await
    }
    async fn require_present(&self) -> crate::storage::Result<()> {
        self.inner.require_present().await
    }
    async fn total_size(&self) -> u64 {
        self.inner.total_size().await
    }
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }
    async fn prepare(&self) {
        self.inner.prepare().await
    }
    async fn put_from_path(
        &self,
        key: &str,
        src: &std::path::Path,
        sha256: Option<&str>,
        annotations: &nora_registry::annotations::Annotations,
    ) -> crate::storage::Result<()> {
        self.probe.mutated("put_from_path", key).await;
        self.inner
            .put_from_path(key, src, sha256, annotations)
            .await
    }
    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> crate::storage::Result<()> {
        self.probe.mutated("copy", dst).await;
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
    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> crate::storage::Result<(
        u64,
        Option<String>,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    )> {
        self.inner.get_range(key, start, end).await
    }
}
