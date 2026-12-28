// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use async_trait::async_trait;
use axum::body::Bytes;
use futures::{StreamExt, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::path::Path;
use object_store::{
    Attribute, AttributeValue, Attributes, GetOptions, ObjectMeta, ObjectStore, ObjectStoreExt,
    PutMultipartOptions, PutOptions, PutPayload, UpdateVersion, WriteMultipart,
};
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{
    FileMeta, ListedAsRead, ObjectVersion, Replaced, Result, StorageBackend, StorageError,
    VersionForm,
};

/// Downloads stream store -> server -> client under backpressure, so a slow
/// download client paces the store read. object_store's request timeout covers
/// the whole body of an attempt, and its retry deadline runs from the FIRST
/// request while gating every transparent ranged resume of a streamed body —
/// with the defaults (30 s attempt, 180 s deadline) any transfer slower than
/// object-size / 180 s is reset mid-stream. Size both for the slowest
/// tolerated download instead.
const STREAM_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

const PART_SIZE: usize = 5 * 1024 * 1024;

/// Parts of one multipart upload that upload in parallel; the next read waits for one to end.
const PARTS_IN_FLIGHT: usize = 4;

fn streaming_client_options() -> object_store::ClientOptions {
    object_store::ClientOptions::new().with_timeout(STREAM_ATTEMPT_TIMEOUT)
}

/// Why the bundle `[tls] ca_cert` names cannot be trusted by the object store client.
#[derive(Debug, thiserror::Error)]
pub enum CaBundleError {
    #[error("tls.ca_cert {path} is not readable: {source}")]
    Unreadable {
        path: String,
        source: std::io::Error,
    },
    #[error("tls.ca_cert {path} is not a PEM certificate bundle: {source}")]
    Pem {
        path: String,
        source: rustls::pki_types::pem::Error,
    },
    #[error("tls.ca_cert {path} holds a certificate that cannot be a trust anchor: {source}")]
    Anchor { path: String, source: rustls::Error },
    #[error("tls.ca_cert {path} holds a certificate the storage client cannot take: {source}")]
    Client {
        path: String,
        source: object_store::Error,
    },
    #[error("tls.ca_cert {path} holds no certificate")]
    Empty { path: String },
}

/// The certificates of the `[tls] ca_cert` bundle, for the S3 and GCS clients to trust next to
/// the system trust store (#1186); none when the setting is unset. Each one is checked here, as
/// a trust anchor, so a bundle the client could not take stops the start with its path instead
/// of failing every request later with nothing about the certificate.
pub fn root_certificates(
    ca_cert: Option<&str>,
) -> std::result::Result<Vec<object_store::Certificate>, CaBundleError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    let Some(path) = ca_cert else {
        return Ok(Vec::new());
    };
    let pem = std::fs::read(path).map_err(|source| CaBundleError::Unreadable {
        path: path.to_string(),
        source,
    })?;
    let at = || path.to_string();
    let mut anchors = rustls::RootCertStore::empty();
    let mut roots = Vec::new();
    for der in CertificateDer::pem_slice_iter(&pem) {
        let der = der.map_err(|source| CaBundleError::Pem { path: at(), source })?;
        anchors
            .add(der.clone())
            .map_err(|source| CaBundleError::Anchor { path: at(), source })?;
        roots.push(
            object_store::Certificate::from_der(&der)
                .map_err(|source| CaBundleError::Client { path: at(), source })?,
        );
    }
    if roots.is_empty() {
        return Err(CaBundleError::Empty {
            path: path.to_string(),
        });
    }
    Ok(roots)
}

/// `options` trusting `roots` as well. The system trust store stays: object_store verifies
/// with it plus the roots added here, unless told `with_no_system_certificates`.
fn trusting(
    options: object_store::ClientOptions,
    roots: &[object_store::Certificate],
) -> object_store::ClientOptions {
    roots
        .iter()
        .cloned()
        .fold(options, |options, root| options.with_root_certificate(root))
}

/// The client options `GoogleCloudStorageBuilder::from_env` holds for `env`: the builder's own
/// default (plain HTTP allowed, for the metadata server) and every `GOOGLE_*` client key, plus
/// the streaming timeout unless `GOOGLE_TIMEOUT` sets one. Root certificates can only be added
/// by replacing the builder's options, and this keeps what the environment put there.
fn gcs_env_client_options(
    env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> object_store::ClientOptions {
    use object_store::gcp::GoogleConfigKey;
    let mut options = object_store::ClientOptions::new().with_allow_http(true);
    let mut timeout_set = false;
    for (key, value) in env {
        let (Some(key), Some(value)) = (key.to_str(), value.to_str()) else {
            continue;
        };
        if !key.starts_with("GOOGLE_") {
            continue;
        }
        if let Ok(GoogleConfigKey::Client(client_key)) = key.to_ascii_lowercase().parse() {
            timeout_set |= client_key == object_store::ClientConfigKey::Timeout;
            options = options.with_config(client_key, value);
        }
    }
    if timeout_set {
        options
    } else {
        options.with_config(
            object_store::ClientConfigKey::Timeout,
            format!("{}s", STREAM_ATTEMPT_TIMEOUT.as_secs()),
        )
    }
}

/// object_store's reqwest 0.13 has no built-in TLS provider (`rustls-no-provider` keeps
/// aws-lc-rs out), so install ring; an install Err means a concurrent caller installed it.
/// Every object_store client must be built after this call: reqwest panics when it builds a
/// client with no process default provider. Each constructor calls it, so a deployment that
/// only uses one backend still installs it.
fn install_ring_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

fn streaming_retry_config() -> object_store::RetryConfig {
    object_store::RetryConfig {
        retry_timeout: STREAM_ATTEMPT_TIMEOUT.saturating_mul(2),
        ..Default::default()
    }
}

/// Object-store backend (S3-compatible or Google Cloud Storage) using the
/// `object_store` crate. Everything past construction goes through the
/// [`ObjectStore`] trait, so both providers share one implementation.
pub struct ObjectStorage {
    /// Every call except the maintenance probes waits for the store's answer as long as
    /// `[storage] answer_timeout_secs` allows (#1182).
    store: super::answer::Answering,
    /// "s3" or "gcs" — surfaced in /health.
    name: &'static str,
    /// Cached total size in bytes, refreshed by background task.
    cached_total_size: std::sync::atomic::AtomicU64,
    /// Whether cached_total_size has been initialized at least once.
    size_cache_initialized: std::sync::atomic::AtomicBool,
    /// Outcome of the last background refresh, served by `health_check()`.
    /// Starts `false` so readiness gates until the boot refresh confirms the
    /// store — a live probe here would list the whole bucket on every kubelet
    /// and LB health check, and slow listings under load mark the backend
    /// unhealthy exactly when it is busiest (#869).
    cached_reachable: std::sync::atomic::AtomicBool,
    /// Unix seconds of the last background refresh (`0` = never refreshed). Paired with
    /// `cached_reachable`, which is only ever written by the maintenance loop (one cheap
    /// request every 30 s tick, `refresh_reachability`): if that
    /// task stalls or dies, the stale flag would otherwise pin readiness forever. A refresh
    /// older than `HEALTH_MAX_STALE_SECS` is treated as unreachable (#872).
    last_refresh_unix: std::sync::atomic::AtomicU64,
    /// Whether this store's conditional writes are known to hold, decided by what the store is
    /// (AWS S3 and Google Cloud Storage by their endpoints), never by a probe (#1210).
    conditional_write: super::ConditionalWrite,
}

/// The host of an `https` endpoint, in lower case; `None` for any other address.
fn https_host(endpoint: &str) -> Option<String> {
    let url = reqwest::Url::parse(endpoint.trim()).ok()?;
    let host = url.host_str().filter(|_| url.scheme() == "https")?;
    Some(host.to_ascii_lowercase())
}

/// Whether `endpoint` is AWS S3 itself, whose `If-None-Match: *` create is atomic and answers an
/// error when it cannot be decided: an `https` endpoint under `amazonaws.com` (or
/// `amazonaws.com.cn`) naming the `s3` service. Any other S3-compatible store is not known to
/// hold under a fault — MinIO before its fix of quorum-less conditional writes replaced an object,
/// and its version cannot be told reliably from outside — however well a probe goes.
fn is_aws_s3_endpoint(endpoint: &str) -> bool {
    let Some(host) = https_host(endpoint) else {
        return false;
    };
    let aws = host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn");
    aws && host
        .split('.')
        .any(|label| label == "s3" || label.starts_with("s3-"))
}

/// What an S3 endpoint's conditional writes are known to be ([`is_aws_s3_endpoint`]).
fn s3_conditional_write(endpoint: &str) -> super::ConditionalWrite {
    if is_aws_s3_endpoint(endpoint) {
        super::ConditionalWrite::Known
    } else {
        super::ConditionalWrite::Unknown(
            "an S3-compatible store other than AWS S3: its conditional writes are not known to \
             hold when the store cannot reach its quorum"
                .to_string(),
        )
    }
}

/// Whether `endpoint` is Google Cloud Storage itself: an `https` endpoint at `googleapis.com` or
/// below it. Google documents strong global consistency for object read-after-write, atomicity for
/// uploading and overwriting an object (<https://cloud.google.com/storage/docs/consistency>), and
/// that a request with `x-goog-if-generation-match` proceeds only if the generation matches, `0`
/// standing for no live object, and fails with 412 if not
/// (<https://cloud.google.com/storage/docs/request-preconditions>). An emulator at another
/// address promises none of that.
fn is_google_endpoint(endpoint: &str) -> bool {
    https_host(endpoint)
        .is_some_and(|host| host == "googleapis.com" || host.ends_with(".googleapis.com"))
}

/// Whether the service account key `builder` was given names an endpoint, which the client uses
/// when nothing else does. A key that cannot be read is taken for one that does.
fn key_names_endpoint(builder: &GoogleCloudStorageBuilder) -> bool {
    use object_store::gcp::GoogleConfigKey::{ServiceAccount, ServiceAccountKey};
    let key = match builder.get_config_value(&ServiceAccount) {
        Some(path) => std::fs::read_to_string(path).ok(),
        None => match builder.get_config_value(&ServiceAccountKey) {
            Some(key) => Some(key),
            None => return false,
        },
    };
    key.and_then(|key| serde_json::from_str::<serde_json::Value>(&key).ok())
        .is_none_or(|key| key.get("gcs_base_url").is_some_and(|url| !url.is_null()))
}

/// What the conditional writes of the Google Cloud Storage client that `builder` makes are known
/// to be, by the endpoint it will use ([`is_google_endpoint`]).
fn gcs_conditional_write(builder: &GoogleCloudStorageBuilder) -> super::ConditionalWrite {
    match builder.get_config_value(&object_store::gcp::GoogleConfigKey::BaseUrl) {
        Some(endpoint) if is_google_endpoint(&endpoint) => super::ConditionalWrite::Known,
        Some(_) => super::ConditionalWrite::Unknown(
            "a Google Cloud Storage endpoint that is not https at googleapis.com: its conditional \
             writes are not known to hold"
                .to_string(),
        ),
        None if key_names_endpoint(builder) => super::ConditionalWrite::Unknown(
            "the service account key names the Google Cloud Storage endpoint (gcs_base_url), and \
             NORA does not judge that one: set gcs_base_url in the [storage] section of the NORA \
             configuration"
                .to_string(),
        ),
        None => super::ConditionalWrite::Known,
    }
}

impl ObjectStorage {
    /// Create new S3 storage with optional credentials.
    ///
    /// `virtual_hosted` selects the request addressing style: `false` (default) appends
    /// the bucket to the endpoint path (`<endpoint>/<bucket>/<key>`); `true` uses the
    /// endpoint VERBATIM (`<endpoint>/<key>`), so the endpoint itself must include the
    /// bucket host (e.g. `https://<bucket>.oss-<region>.aliyuncs.com`). Needed for
    /// providers that reject signed path-style requests, e.g. Alibaba Cloud OSS.
    pub fn new(
        s3_url: &str,
        bucket: &str,
        region: &str,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        virtual_hosted: bool,
        roots: &[object_store::Certificate],
    ) -> Self {
        install_ring_provider();
        let url = s3_url.trim_end_matches('/');
        let allow_http = url.starts_with("http://");

        let mut builder = AmazonS3Builder::new()
            .with_endpoint(url)
            .with_bucket_name(bucket)
            .with_region(region)
            // One combined ClientOptions: with_client_options REPLACES the
            // options with_allow_http would have accumulated.
            .with_client_options(trusting(
                streaming_client_options().with_allow_http(allow_http),
                roots,
            ))
            .with_virtual_hosted_style_request(virtual_hosted)
            .with_retry(streaming_retry_config());

        match (access_key, secret_key) {
            (Some(ak), Some(sk)) => {
                builder = builder.with_access_key_id(ak).with_secret_access_key(sk);
            }
            _ => {
                builder = builder.with_skip_signature(true);
            }
        }

        let store = builder.build().expect("Failed to build S3 client");

        Self {
            store: super::answer::Answering::new(Box::new(store)),
            name: "s3",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(false),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
            conditional_write: s3_conditional_write(url),
        }
    }

    /// Create new Google Cloud Storage backend.
    ///
    /// Credentials resolve in order: explicit `service_account_path` (JSON key
    /// file), ambient `GOOGLE_*` environment (`GOOGLE_SERVICE_ACCOUNT`,
    /// `GOOGLE_APPLICATION_CREDENTIALS`, ...), then the instance metadata
    /// server — so GKE Workload Identity and GCE service accounts work with no
    /// key material at all. `base_url` overrides the endpoint for emulators
    /// or private access endpoints; an `http://` base_url also skips request
    /// signing (emulators don't verify signatures). object_store still asks the
    /// credential provider for a token on writes, so an emulator needs a key
    /// file with `"disable_oauth": true` (see `StorageConfig::gcs_base_url`).
    pub fn new_gcs(
        bucket: &str,
        service_account_path: Option<&str>,
        base_url: Option<&str>,
        roots: &[object_store::Certificate],
    ) -> Self {
        install_ring_provider();
        let mut builder = GoogleCloudStorageBuilder::from_env()
            .with_bucket_name(bucket)
            .with_retry(streaming_retry_config());
        // `with_client_options` would replace every env-derived client option
        // (`GOOGLE_PROXY_URL`, ...), so merge only the timeout — and only when
        // the operator has not set `GOOGLE_TIMEOUT` themselves.
        if std::env::var_os("GOOGLE_TIMEOUT").is_none() {
            builder = builder.with_config(
                object_store::gcp::GoogleConfigKey::Client(object_store::ClientConfigKey::Timeout),
                format!("{}s", STREAM_ATTEMPT_TIMEOUT.as_secs()),
            );
        }
        if let Some(path) = service_account_path {
            builder = builder.with_service_account_path(path);
        }
        if let Some(url) = base_url {
            let allow_http = url.starts_with("http://");
            builder = builder.with_base_url(url).with_client_options(trusting(
                streaming_client_options().with_allow_http(allow_http),
                roots,
            ));
            if allow_http {
                builder = builder.with_skip_signature(true);
            }
        } else if !roots.is_empty() {
            builder = builder
                .with_client_options(trusting(gcs_env_client_options(std::env::vars_os()), roots));
        }
        let conditional_write = gcs_conditional_write(&builder);
        let store = builder.build().expect("Failed to build GCS client");

        Self {
            store: super::answer::Answering::new(Box::new(store)),
            name: "gcs",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(false),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
            conditional_write,
        }
    }

    /// In-process object store for tests: same code path as S3/GCS, including
    /// user-metadata round-trips and store-side copy.
    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self {
            store: super::answer::Answering::new(Box::new(object_store::memory::InMemory::new())),
            name: "s3",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(true),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
            conditional_write: s3_conditional_write("http://127.0.0.1:9000"),
        }
    }

    /// Over a store a test supplies (one that answers slowly, say), on the same code path as
    /// S3/GCS. Reachability is unknown until the first refresh, as on a real store.
    #[cfg(test)]
    pub(crate) fn over(store: Box<dyn ObjectStore>) -> Self {
        Self::over_named(store, "s3")
    }

    /// [`over`](Self::over), as the backend `name` (`"s3"` or `"gcs"`) the store stands for.
    #[cfg(test)]
    pub(crate) fn over_named(store: Box<dyn ObjectStore>, name: &'static str) -> Self {
        Self {
            store: super::answer::Answering::new(store),
            name,
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(false),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
            conditional_write: s3_conditional_write("http://127.0.0.1:9000"),
        }
    }

    /// Test-only: the store taken for one whose conditional writes are `verdict`, as AWS S3 is.
    #[cfg(test)]
    pub(crate) fn with_conditional_write(mut self, verdict: super::ConditionalWrite) -> Self {
        self.conditional_write = verdict;
        self
    }

    /// Test-only handle on the answer policy of the store (#1182).
    #[cfg(test)]
    pub(crate) fn answer_policy(&self) -> &super::answer::AnswerPolicy {
        self.store.policy()
    }

    /// Test-only handle on the raw store, for writing objects NORA itself would
    /// never write (e.g. one with no pin metadata).
    #[cfg(test)]
    pub(crate) fn store(&self) -> &dyn ObjectStore {
        self.store.unbounded()
    }

    /// Refuses a conditional write on a store that is not known to hold it.
    fn require_conditional_write(&self, key: &str) -> Result<()> {
        match &self.conditional_write {
            super::ConditionalWrite::Known => Ok(()),
            super::ConditionalWrite::Unknown(why) => Err(super::unsupported(key, why)),
        }
    }

    /// What a conditional replace whose condition failed left at `path`. The client sends a
    /// request again when the store answered it with an error, so the condition can fail because
    /// the first request was applied: an object pinned to `sha256` is the data of this call.
    async fn after_failed_match(&self, path: &Path, sha256: &str) -> Result<Replaced> {
        let head = GetOptions {
            head: true,
            ..Default::default()
        };
        match self.store.get_opts(path, head).await {
            Ok(found) if read_pin(&found.attributes) == Some(sha256.to_ascii_lowercase()) => {
                Ok(Replaced::Done(version_read(&found.meta)))
            }
            Ok(_) | Err(object_store::Error::NotFound { .. }) => Ok(Replaced::Changed),
            Err(e) => Err(map_err(e)),
        }
    }

    /// Serve `reachable` to the probes from now on.
    fn record_reachability(&self, reachable: bool) {
        self.cached_reachable
            .store(reachable, std::sync::atomic::Ordering::Relaxed);
        // Stamp every run (success or failure): this marks the maintenance loop as alive so
        // `health_check` can expire the cached verdict if the loop stops (#872).
        self.last_refresh_unix.store(
            crate::cache_ttl::now_unix(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Records the store unreachable when dropped still holding it: a reachability request
/// dropped before the store answered, see `refresh_reachability`.
struct Unanswered<'a>(Option<&'a ObjectStorage>);

impl Drop for Unanswered<'_> {
    fn drop(&mut self) {
        if let Some(storage) = self.0 {
            storage.record_reachability(false);
        }
    }
}

/// Encode `@` in object keys to `%40` for SeaweedFS compatibility (shared by
/// every object-store backend so all providers use one key scheme).
///
/// SeaweedFS returns 500 on GET/PUT for keys containing `@`
/// (e.g. npm scoped packages like `npm/@babel/core/...`).
///
/// Uses `%40` (URL-encoding style) instead of `_at_` to avoid roundtrip
/// collisions with keys containing literal `_at_` (e.g. `look_at_this`) (#534).
fn encode_object_key(key: &str) -> String {
    key.replace('@', "%40")
}

/// Legacy encoding: `@` → `_at_` (used before #534).
/// Only needed for fallback reads of pre-migration data.
fn encode_object_key_legacy(key: &str) -> String {
    key.replace('@', "_at_")
}

/// Decode S3 keys back to original form.
///
/// `encode_object_key` maps `@` -> `%40`, but `object_store::path::Path` percent-
/// encodes the `%` we introduced (its INVALID set includes `%`, not `@`), so the
/// byte actually written — and returned by `list()`/`list_with_meta()` in
/// `meta.location` — is DOUBLE-encoded `%2540`, not `%40`. Reversing only `%40`
/// left the double form intact, so a follow-up `get()` on the listed key encoded a
/// third time (`%252540`) and 404'd. Net effect: scoped npm packages (`@scope/name`)
/// listed as if they had no versions, so scan-regenerate wrote an EMPTY packument on
/// every publish and `npm install` failed `ENOVERSIONS` (#878, S3/object_store only —
/// local FS has no `%` re-encoding). Reverse the double form FIRST, then the single
/// form (a backend that does not re-encode, e.g. an in-memory mock). Non-scoped keys
/// carry no `%` and are untouched by either replace.
///
/// Legacy `_at_` keys from pre-#534 data are still NOT decoded here — they are
/// handled by fallback reads in `get()`/`stat()`, avoiding the roundtrip collision
/// where a literal `_at_` (e.g. `cargo/look_at_this/`) would be wrongly decoded.
fn decode_object_key(key: &str) -> String {
    key.replace("%2540", "@").replace("%40", "@")
}

/// `object_store` path parts, percent-decoded once: `Path::from` encodes `%`, `~`, `^`, `#`
/// and the rest of its set in each part. `None` for a part that decodes to a `/` or to bytes
/// that are not UTF-8 — no key a NORA write names.
fn part_as_read(location: &str) -> Option<String> {
    let parts: Option<Vec<String>> = location
        .split('/')
        .map(|part| {
            let decoded = percent_encoding::percent_decode_str(part)
                .decode_utf8()
                .ok()?;
            (!decoded.contains('/')).then(|| decoded.into_owned())
        })
        .collect();
    Some(parts?.join("/"))
}

/// The key a read finds the object at `location` under: the inverse of
/// `Path::from(encode_object_key(key))` — the parts decoded, then `%40` back to `@`.
/// [`decode_object_key`] reverses only the `@`, so a listed key holding another encoded
/// character (`~` as `%7E`) is not the key a `get` or `stat` of it reads (#1172).
fn key_as_read(location: &str) -> Option<String> {
    Some(part_as_read(location)?.replace("%40", "@"))
}

/// User-defined object metadata carrying the SHA-256 integrity pin — written
/// atomically with the object and returned with every GET/HEAD, so the pin
/// travels with the bytes (`x-amz-meta-sha256` / `x-goog-meta-sha256`).
const PIN_METADATA_KEY: &str = "sha256";

fn pin_attribute() -> Attribute {
    Attribute::Metadata(PIN_METADATA_KEY.into())
}

fn pin_attributes(sha256: &str) -> Attributes {
    [(
        pin_attribute(),
        AttributeValue::from(sha256.to_ascii_lowercase()),
    )]
    .into_iter()
    .collect()
}

fn read_pin(attributes: &Attributes) -> Option<String> {
    attributes
        .get(&pin_attribute())
        .map(|v| v.as_ref().to_string())
}

fn version_read(meta: &ObjectMeta) -> ObjectVersion {
    ObjectVersion(VersionForm::ObjectStore(UpdateVersion {
        e_tag: meta.e_tag.clone(),
        version: meta.version.clone(),
    }))
}

/// A listing of `prefix` that stopped before its last page: incomplete, as a local listing that
/// cannot read a directory is, with what the store answered. Nothing listed before the
/// failure is returned.
fn list_err(prefix: &str, e: object_store::Error) -> StorageError {
    let kind = match &e {
        object_store::Error::NotFound { .. } => std::io::ErrorKind::NotFound,
        _ => std::io::ErrorKind::Other,
    };
    let answered = map_err(e);
    let kind = match answered {
        StorageError::Unavailable(_) => std::io::ErrorKind::TimedOut,
        _ => kind,
    };
    StorageError::ListIncomplete {
        dir: if prefix.is_empty() {
            ".".to_string()
        } else {
            prefix.to_string()
        },
        kind,
        cause: Some(answered.to_string()),
    }
}

/// Map object_store errors to StorageError.
fn map_err(e: object_store::Error) -> StorageError {
    match e {
        object_store::Error::NotFound { .. } => StorageError::NotFound,
        other => match super::answer::unanswered_of(other) {
            Ok(why) => StorageError::Unavailable(why),
            Err(other) => StorageError::Network(other.to_string()),
        },
    }
}

async fn write_parts(file: &mut tokio::fs::File, writer: &mut WriteMultipart) -> Result<()> {
    let mut buf = vec![0u8; PART_SIZE];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        writer.write(&buf[..n]);
        writer
            .wait_for_capacity(PARTS_IN_FLIGHT)
            .await
            .map_err(map_err)?;
    }
}

#[async_trait]
impl StorageBackend for ObjectStorage {
    async fn put(&self, key: &str, data: &[u8], sha256: &str) -> Result<()> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let payload = PutPayload::from(data.to_vec());
        let opts = PutOptions {
            attributes: pin_attributes(sha256),
            ..Default::default()
        };
        self.store
            .put_opts(&path, payload, opts)
            .await
            .map_err(map_err)?;
        Ok(())
    }

    fn conditional_write(&self) -> super::ConditionalWrite {
        self.conditional_write.clone()
    }

    /// `PutMode::Create`: `If-None-Match: *` on S3, `ifGenerationMatch=0` on GCS. The store
    /// answers that an object is there with a failed precondition; that is `Existing`.
    async fn put_if_absent(&self, key: &str, data: &[u8], sha256: &str) -> Result<super::Created> {
        self.require_conditional_write(key)?;
        let path = Path::from(encode_object_key(key));
        let opts = PutOptions {
            mode: object_store::PutMode::Create,
            attributes: pin_attributes(sha256),
            ..Default::default()
        };
        match self
            .store
            .put_opts(&path, PutPayload::from(data.to_vec()), opts)
            .await
        {
            Ok(_) => Ok(super::Created::New),
            Err(object_store::Error::AlreadyExists { .. }) => Ok(super::Created::Existing),
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get_versioned(&self, key: &str) -> Result<(Bytes, Option<String>, ObjectVersion)> {
        let path = Path::from(encode_object_key(key));
        let found = self.store.get(&path).await.map_err(map_err)?;
        let version = version_read(&found.meta);
        let pin = read_pin(&found.attributes);
        let bytes = found.bytes().await.map_err(map_err)?;
        Ok((bytes, pin, version))
    }

    /// `PutMode::Update`: `If-Match` with the `ETag` on S3, `x-goog-if-generation-match` with the
    /// generation on GCS.
    async fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
        version: &ObjectVersion,
    ) -> Result<Replaced> {
        self.require_conditional_write(key)?;
        let VersionForm::ObjectStore(version) = &version.0 else {
            return Err(super::foreign_version(key));
        };
        let path = Path::from(encode_object_key(key));
        let opts = PutOptions {
            mode: object_store::PutMode::Update(version.clone()),
            attributes: pin_attributes(sha256),
            ..Default::default()
        };
        match self
            .store
            .put_opts(&path, PutPayload::from(data.to_vec()), opts)
            .await
        {
            Ok(written) => Ok(Replaced::Done(ObjectVersion(VersionForm::ObjectStore(
                written.into(),
            )))),
            Err(
                object_store::Error::Precondition { .. } | object_store::Error::NotFound { .. },
            ) => self.after_failed_match(&path, sha256).await,
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get(&self, key: &str) -> Result<(Bytes, Option<String>)> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let result = match self.store.get(&path).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) if key.contains('@') => {
                // Fallback: try legacy _at_ encoding for pre-#534 data.
                // Only needed when key contains @, since otherwise both schemes produce the same output.
                let legacy_path = Path::from(encode_object_key_legacy(key));
                self.store.get(&legacy_path).await.map_err(map_err)?
            }
            Err(e) => return Err(map_err(e)),
        };
        let pin = read_pin(&result.attributes);
        let bytes = result.bytes().await.map_err(map_err)?;
        Ok((bytes, pin))
    }

    async fn pin(&self, key: &str) -> Option<String> {
        let head = || GetOptions {
            head: true,
            ..Default::default()
        };
        let path = Path::from(encode_object_key(key));
        let result = match self.store.get_opts(&path, head()).await {
            Ok(r) => r,
            Err(_) if key.contains('@') => {
                // Fallback: try legacy _at_ encoding for pre-#534 data.
                let legacy_path = Path::from(encode_object_key_legacy(key));
                self.store.get_opts(&legacy_path, head()).await.ok()?
            }
            Err(_) => return None,
        };
        read_pin(&result.attributes)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        // An object store answers a delete of an absent object with success. The local backend
        // answers NotFound, and callers rely on it: to fall back to a second copy, or to answer
        // 404. So the object is looked up first, under the legacy `_at_` encoding too, as `get`
        // and `stat` do, and an absent one is NotFound here as well.
        let path = Path::from(encode_object_key(key));
        let target = match self.store.head(&path).await {
            Ok(_) => path,
            Err(object_store::Error::NotFound { .. }) if key.contains('@') => {
                let legacy = Path::from(encode_object_key_legacy(key));
                self.store.head(&legacy).await.map_err(map_err)?;
                legacy
            }
            Err(e) => return Err(map_err(e)),
        };
        self.store.delete(&target).await.map_err(map_err)?;
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let encoded = encode_object_key(prefix);
        let prefix_path = Path::from(encoded);
        let list_prefix = if prefix.is_empty() {
            None
        } else {
            Some(&prefix_path)
        };

        // Collect all objects from the listing stream.
        let objects: Vec<_> = self
            .store
            .list(list_prefix)
            .try_collect()
            .await
            .map_err(|e| list_err(prefix, e))?;

        Ok(objects
            .into_iter()
            .map(|meta| decode_object_key(meta.location.as_ref()))
            // The signing key is a secret, never an artifact — keep it out of
            // backup/migrate/GC/UI enumeration (see storage::SIGNING_KEY_PREFIX).
            .filter(|key| !super::is_reserved_signing_key(key))
            .collect())
    }

    async fn list_with_meta(&self, prefix: &str) -> Result<Vec<(String, FileMeta)>> {
        let encoded = encode_object_key(prefix);
        let prefix_path = Path::from(encoded);
        let list_prefix = if prefix.is_empty() {
            None
        } else {
            Some(&prefix_path)
        };

        let objects: Vec<_> = self
            .store
            .list(list_prefix)
            .try_collect()
            .await
            .map_err(|e| list_err(prefix, e))?;

        // The LIST response already carries size/last_modified — reuse it
        // instead of issuing a HEAD per key (#738).
        Ok(objects
            .into_iter()
            .map(|meta| {
                let modified = meta.last_modified.timestamp().try_into().unwrap_or(0u64);
                (
                    decode_object_key(meta.location.as_ref()),
                    FileMeta {
                        size: meta.size,
                        modified,
                    },
                )
            })
            .filter(|(key, _)| !super::is_reserved_signing_key(key))
            .collect())
    }

    async fn list_with_meta_as_read(&self, prefix: &str) -> Result<ListedAsRead> {
        let modified =
            |meta: &ObjectMeta| meta.last_modified.timestamp().try_into().unwrap_or(0u64);
        let current_prefix = Path::from(encode_object_key(prefix));
        let current = self
            .store
            .list((!prefix.is_empty()).then_some(&current_prefix))
            .try_collect::<Vec<_>>()
            .await
            .map_err(|e| list_err(prefix, e))?
            .into_iter()
            .filter_map(|meta| {
                let name = key_as_read(meta.location.as_ref())?;
                let file = FileMeta {
                    size: meta.size,
                    modified: modified(&meta),
                };
                Some((name, file))
            })
            .filter(|(key, _)| !super::is_reserved_signing_key(key))
            .collect();

        // Only the S3 backend wrote `@` as `_at_` (NORA 0.9.2 and earlier, before #534); the
        // GCS backend came in 1.0.1 (#842) and never did. Without `@` both forms are one key.
        if self.name != "s3" || !prefix.contains('@') {
            return Ok(ListedAsRead {
                current,
                older: None,
            });
        }
        let older_prefix = Path::from(encode_object_key_legacy(prefix));
        let objects: Vec<_> = self
            .store
            .list(Some(&older_prefix))
            .try_collect()
            .await
            .map_err(|e| list_err(prefix, e))?;

        // Named as a read finds them: the prefix as asked, then the rest of the stored key
        // decoded. `stat`/`get` of that name miss the current form and fall back to this
        // object. The old form wrote every `@` as `_at_`, so a rest that decodes to an encoded
        // `@` belongs to an object of the current form under another key.
        let base = prefix.trim_end_matches('/');
        let older = objects
            .into_iter()
            .filter_map(|meta| {
                let rest = meta
                    .location
                    .as_ref()
                    .strip_prefix(older_prefix.as_ref())?
                    .strip_prefix('/')?;
                let rest = part_as_read(rest)?;
                if rest.contains("%40") {
                    return None;
                }
                let file = FileMeta {
                    size: meta.size,
                    modified: modified(&meta),
                };
                Some((format!("{base}/{rest}"), file))
            })
            .filter(|(key, _)| !super::is_reserved_signing_key(key))
            .collect();
        Ok(ListedAsRead {
            current,
            older: Some(older),
        })
    }

    async fn stat(&self, key: &str) -> Option<FileMeta> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let meta = match self.store.head(&path).await {
            Ok(m) => m,
            Err(_) if key.contains('@') => {
                // Fallback: try legacy _at_ encoding for pre-#534 data
                let legacy_path = Path::from(encode_object_key_legacy(key));
                self.store.head(&legacy_path).await.ok()?
            }
            Err(_) => return None,
        };

        let modified = meta.last_modified.timestamp().try_into().unwrap_or(0u64);

        Some(FileMeta {
            size: meta.size,
            modified,
        })
    }

    async fn stat_exact(&self, key: &str) -> Option<FileMeta> {
        // A listed key is the object under its current encoding: a pre-#534 `_at_` copy lists
        // under its own name (`decode_object_key` leaves `_at_` alone), so a failed HEAD here
        // says nothing about it, and reading the copy's age instead would date another object.
        let meta = self
            .store
            .head(&Path::from(encode_object_key(key)))
            .await
            .ok()?;
        Some(FileMeta {
            size: meta.size,
            modified: meta.last_modified.timestamp().try_into().unwrap_or(0u64),
        })
    }

    async fn health_check(&self) -> bool {
        // Cached outcome of the last background refresh (#869) — probes must never hit the
        // store. False until the boot refresh succeeds, so readiness still gates a
        // misconfigured store at rollout. Self-expiring (#872): the flag is only written by
        // the maintenance loop, so a stalled or dead loop lets the staleness window lapse
        // and un-readies the pod rather than pinning a stale `true` forever.
        self.cached_reachable
            .load(std::sync::atomic::Ordering::Relaxed)
            && crate::cache_ttl::is_within_ttl(
                self.last_refresh_unix
                    .load(std::sync::atomic::Ordering::Relaxed),
                super::HEALTH_MAX_STALE_SECS,
            )
    }

    async fn total_size(&self) -> u64 {
        self.cached_total_size
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn backend_name(&self) -> &'static str {
        self.name
    }

    async fn refresh_reachability(&self) {
        // A request dropped before the store answers, as a maintenance tick cut at its
        // deadline drops it, records the store unreachable: one that has not answered by the
        // deadline is not ready, and the last verdict would keep `/ready` up until it expires.
        let mut unanswered = Unanswered(Some(self));
        // One request whatever the bucket holds: the first page of its listing (the listing
        // is fetched page by page, and only the first is asked for). An empty bucket answers
        // with an empty page, which is an answer.
        // Asked of the store itself, with the maintenance deadline, not the answer timeout:
        // `/ready` is decided as before #1182. An answer lets writes through again.
        let reachable = self
            .store
            .unbounded()
            .list(None)
            .next()
            .await
            .is_none_or(|first| first.is_ok());
        unanswered.0 = None;
        if reachable {
            self.store.policy().answered();
        }
        self.record_reachability(reachable);
    }

    fn set_answer_timeout(&self, limit: Option<std::time::Duration>) {
        self.store.policy().set_limit(limit);
    }

    async fn refresh_total_size(&self) {
        // The whole listing, as long as it takes; readiness does not wait for it.
        let result: std::result::Result<Vec<_>, _> =
            self.store.unbounded().list(None).try_collect().await;
        if let Ok(objects) = result {
            let total: u64 = objects.iter().map(|m| m.size).sum();
            self.cached_total_size
                .store(total, std::sync::atomic::Ordering::Relaxed);
            self.size_cache_initialized
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    async fn put_from_path(
        &self,
        key: &str,
        src: &std::path::Path,
        sha256: Option<&str>,
    ) -> Result<()> {
        let encoded = encode_object_key(key);
        let s3_path = Path::from(encoded);

        // Streaming multipart upload: read the file one part at a time and
        // upload at most PARTS_IN_FLIGHT parts in parallel. Never loads the
        // entire file into RAM (#580).
        let mut file = tokio::fs::File::open(src).await?;

        // CANCEL-SAFETY: if dropped between put_multipart and finish,
        // S3 does NOT automatically abort orphaned parts. Cleanup depends
        // on S3 lifecycle policy (AbortIncompleteMultipartUpload rule).
        // No partial objects are visible to readers (upload never completed).
        // finish() calls abort() on its own errors; cancellation (future
        // dropped) relies on lifecycle policy only.
        // The pin rides on the multipart init, so it lands with the object or
        // not at all — no window where the bytes exist unpinned.
        let opts = PutMultipartOptions {
            attributes: sha256.map(pin_attributes).unwrap_or_default(),
            ..Default::default()
        };
        let upload = self
            .store
            .put_multipart_opts(&s3_path, opts)
            .await
            .map_err(map_err)?;
        let mut writer = WriteMultipart::new_with_chunk_size(upload, PART_SIZE);
        if let Err(e) = write_parts(&mut file, &mut writer).await {
            let _ = writer.abort().await;
            return Err(e);
        }
        writer.finish().await.map_err(map_err)?;

        let _ = tokio::fs::remove_file(src).await;
        Ok(())
    }

    async fn copy(&self, src: &str, dst: &str, _sha256: Option<&str>) -> Result<()> {
        // Store-side copy (S3 CopyObject / GCS rewrite) — no bytes cross the
        // network through this process. A store-side copy carries the source's
        // user metadata, so `dst` inherits the pin without re-writing it.
        let from_path = Path::from(encode_object_key(src));
        let to_path = Path::from(encode_object_key(dst));
        self.store.copy(&from_path, &to_path).await.map_err(map_err)
    }

    async fn get_reader(
        &self,
        key: &str,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let result = match self.store.get(&path).await {
            Ok(r) => r,
            Err(object_store::Error::NotFound { .. }) if key.contains('@') => {
                let legacy_path = Path::from(encode_object_key_legacy(key));
                self.store.get(&legacy_path).await.map_err(map_err)?
            }
            Err(e) => return Err(map_err(e)),
        };
        let size = result.meta.size;
        let pin = read_pin(&result.attributes);
        let stream = result.into_stream().map_err(std::io::Error::other);
        let reader = tokio_util::io::StreamReader::new(stream);
        Ok((size as u64, pin, Box::pin(reader)))
    }

    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        let make_opts = || GetOptions {
            range: Some(object_store::GetRange::Bounded(start..(end + 1))),
            ..Default::default()
        };
        let path = Path::from(encode_object_key(key));
        let result = match self.store.get_opts(&path, make_opts()).await {
            Ok(r) => r,
            Err(object_store::Error::NotFound { .. }) if key.contains('@') => {
                let legacy_path = Path::from(encode_object_key_legacy(key));
                self.store
                    .get_opts(&legacy_path, make_opts())
                    .await
                    .map_err(map_err)?
            }
            Err(e) => return Err(map_err(e)),
        };
        let size = result.meta.size;
        // The ranged GET answers with the object's attributes: the pin of the version read.
        let pin = read_pin(&result.attributes);
        let stream = result.into_stream().map_err(std::io::Error::other);
        let reader = tokio_util::io::StreamReader::new(stream);
        Ok((size as u64, pin, Box::pin(reader)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    /// A delete answers as the local backend does: an absent object is NotFound, a present one
    /// goes, and one written under the pre-#534 `_at_` encoding goes too. An object store
    /// answers a delete of an absent object with success, which callers took for "deleted".
    #[tokio::test]
    async fn a_delete_answers_not_found_for_an_absent_object_as_local_does() {
        let object = ObjectStorage::in_memory();
        let dir = tempfile::tempdir().unwrap();
        let local = crate::storage::LocalStorage::new(dir.path().to_str().unwrap());
        let backends: [&dyn StorageBackend; 2] = [&object, &local];
        for backend in backends {
            let name = backend.backend_name();
            assert!(
                matches!(
                    backend.delete("raw/absent.bin").await,
                    Err(StorageError::NotFound)
                ),
                "{name}: an absent object"
            );
            let data = b"bytes";
            let sha = hex::encode(sha2::Sha256::digest(data));
            backend.put("raw/present.bin", data, &sha).await.unwrap();
            backend.delete("raw/present.bin").await.unwrap();
            assert!(
                backend.stat("raw/present.bin").await.is_none(),
                "{name}: deleted"
            );
            assert!(
                matches!(
                    backend.delete("raw/present.bin").await,
                    Err(StorageError::NotFound)
                ),
                "{name}: a second delete"
            );
        }
        // An object under the legacy encoding, as a pre-#534 store holds it.
        let key = "npm/@scope/pkg/metadata.json";
        object
            .store()
            .put(
                &Path::from(encode_object_key_legacy(key)),
                object_store::PutPayload::from_static(b"{}"),
            )
            .await
            .unwrap();
        assert!(
            object.stat(key).await.is_some(),
            "readable under the legacy encoding"
        );
        object.delete(key).await.unwrap();
        assert!(
            object.stat(key).await.is_none(),
            "deleted under the legacy encoding"
        );
    }

    /// #1172: the as-read listing names every object by the key a read finds it under — a
    /// `stat` of the name returns that object — in the current form whatever characters
    /// `object_store` encodes in the key, and in the old `_at_` form on S3 only; and leaves out
    /// of the old form an object of the current form whose key starts the same way.
    #[tokio::test]
    async fn the_as_read_listing_names_each_object_as_a_read_finds_it() {
        let sha = hex::encode(sha2::Sha256::digest(b"current"));
        for (name, object) in [
            ("s3", ObjectStorage::in_memory()),
            (
                "gcs",
                ObjectStorage::over_named(Box::new(object_store::memory::InMemory::new()), "gcs"),
            ),
        ] {
            let put_raw = |path: &str, data: &'static [u8]| {
                let path = Path::from(path);
                let store = object.store();
                async move {
                    store
                        .put(&path, object_store::PutPayload::from_static(data))
                        .await
                        .unwrap();
                }
            };
            // As 0.9.2 wrote `go/example.com/m/@v/...`, and a file of the current form under
            // another key that starts with the same old-form prefix.
            put_raw("go/example.com/m/_at_v/v1.0.0.zip", b"legacy").await;
            put_raw("go/example.com/m/_at_v/list", b"v1.0.0\n").await;
            put_raw("go/example.com/m/_at_v/v~1.zip", b"tilde").await;
            object
                .put("go/example.com/m/@v/v1.1.0.zip", b"current", &sha)
                .await
                .unwrap();
            object
                .put("go/example.com/m/_at_v/@v/v9.zip", b"current", &sha)
                .await
                .unwrap();
            // The current form under every character `object_store` encodes in a key part.
            let mut written = vec!["go/example.com/m/@v/v1.1.0.zip".to_string()];
            for c in "\\{^}%`]\"><[~#|*?".chars() {
                let key = format!("go/example.com/m/@v/v{c}x.zip");
                object.put(&key, b"current", &sha).await.unwrap();
                written.push(key);
            }
            written.sort_unstable();

            let listed = object
                .list_with_meta_as_read("go/example.com/m/@v/")
                .await
                .unwrap();
            let mut current: Vec<_> = listed.current.iter().map(|(k, _)| k.clone()).collect();
            current.sort_unstable();
            assert_eq!(
                current, written,
                "{name}: current names are the keys written"
            );
            let older: Option<Vec<_>> = listed.older.as_ref().map(|older| {
                let mut names: Vec<_> = older.iter().map(|(k, m)| (k.as_str(), m.size)).collect();
                names.sort_unstable();
                names
            });
            let expected = (name == "s3").then(|| {
                vec![
                    ("go/example.com/m/@v/list", 7),
                    ("go/example.com/m/@v/v1.0.0.zip", 6),
                    ("go/example.com/m/@v/v~1.zip", 5),
                ]
            });
            assert_eq!(older, expected, "{name}: the old form");
            for (key, meta) in listed.current.iter().chain(listed.older.iter().flatten()) {
                let read = object
                    .stat(key)
                    .await
                    .unwrap_or_else(|| panic!("{name}: a read finds {key}"));
                assert_eq!(
                    (read.size, read.modified),
                    (meta.size, meta.modified),
                    "{name}: {key}"
                );
            }
            assert!(object
                .list_with_meta_as_read("go/example.com/plain/")
                .await
                .unwrap()
                .older
                .is_none());
        }
        let dir = tempfile::tempdir().unwrap();
        let local = crate::storage::LocalStorage::new(dir.path().to_str().unwrap());
        assert!(local
            .list_with_meta_as_read("go/example.com/m/@v/")
            .await
            .unwrap()
            .older
            .is_none());
    }

    #[derive(Debug, Default)]
    struct UploadLog {
        parts_now: std::sync::atomic::AtomicUsize,
        most_parts_at_once: std::sync::atomic::AtomicUsize,
        aborts: std::sync::atomic::AtomicUsize,
    }

    /// On a paused clock the time of a part passes only when no task can run and no file read is
    /// open, so a part ends only when the writer waits for it: a store slower than the disk.
    #[derive(Debug, Default)]
    struct SlowParts {
        inner: object_store::memory::InMemory,
        log: std::sync::Arc<UploadLog>,
        failing_part: Option<usize>,
    }

    impl std::fmt::Display for SlowParts {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "SlowParts")
        }
    }

    #[async_trait]
    impl ObjectStore for SlowParts {
        async fn put_opts(
            &self,
            location: &Path,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &Path,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            let inner = self.inner.put_multipart_opts(location, opts).await?;
            Ok(Box::new(SlowPartUpload {
                inner,
                log: std::sync::Arc::clone(&self.log),
                failing_part: self.failing_part,
                parts: 0,
            }))
        }

        async fn get_opts(
            &self,
            location: &Path,
            options: GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            self.inner.get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<'static, object_store::Result<Path>>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<Path>> {
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.inner.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&Path>,
        ) -> object_store::Result<object_store::ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &Path,
            to: &Path,
            options: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, options).await
        }
    }

    #[derive(Debug)]
    struct SlowPartUpload {
        inner: Box<dyn object_store::MultipartUpload>,
        log: std::sync::Arc<UploadLog>,
        failing_part: Option<usize>,
        parts: usize,
    }

    #[async_trait]
    impl object_store::MultipartUpload for SlowPartUpload {
        fn put_part(&mut self, data: PutPayload) -> object_store::UploadPart {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.log.parts_now.fetch_add(1, SeqCst) + 1;
            self.log.most_parts_at_once.fetch_max(now, SeqCst);
            self.parts += 1;
            let fails = self.failing_part == Some(self.parts);
            let longer_than_the_part_before = std::time::Duration::from_secs(self.parts as u64);
            let part = self.inner.put_part(data);
            let log = std::sync::Arc::clone(&self.log);
            Box::pin(async move {
                tokio::time::sleep(longer_than_the_part_before).await;
                log.parts_now.fetch_sub(1, SeqCst);
                if fails {
                    return Err(object_store::Error::Generic {
                        store: "SlowParts",
                        source: "the part is refused".into(),
                    });
                }
                part.await
            })
        }

        async fn complete(&mut self) -> object_store::Result<object_store::PutResult> {
            self.inner.complete().await
        }

        async fn abort(&mut self) -> object_store::Result<()> {
            self.log
                .aborts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.abort().await
        }
    }

    /// A file of many parts uploads to a store slower than the disk with no more than
    /// `PARTS_IN_FLIGHT` parts at once, so its parts do not collect in memory; the object
    /// holds the file, in part order, and its pin.
    #[tokio::test(start_paused = true)]
    async fn a_large_file_uploads_with_at_most_four_parts_in_flight() {
        let log = std::sync::Arc::new(UploadLog::default());
        let storage = ObjectStorage::over(Box::new(SlowParts {
            log: std::sync::Arc::clone(&log),
            ..Default::default()
        }));
        let mut data = vec![0u8; 13 * PART_SIZE + 1];
        for (n, part) in data.chunks_mut(PART_SIZE).enumerate() {
            part.fill(n as u8);
        }
        let sha = hex::encode(sha2::Sha256::digest(&data));
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("large.bin");
        std::fs::write(&src, &data).unwrap();

        storage
            .put_from_path("raw/large.bin", &src, Some(&sha))
            .await
            .unwrap();

        let most = log
            .most_parts_at_once
            .load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(most, 4, "parts in flight at once");
        let (stored, pin) = storage.get("raw/large.bin").await.unwrap();
        assert!(stored == data, "the object holds the file");
        assert_eq!(pin, Some(sha));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_multipart_upload_is_aborted_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("large.bin");
        std::fs::write(&file, vec![0u8; 6 * PART_SIZE + 1]).unwrap();
        let opens_but_does_not_read = dir.path();
        for (case, src, failing_part) in [
            ("an early part", file.as_path(), Some(2)),
            ("the last part", file.as_path(), Some(7)),
            ("a read of the file", opens_but_does_not_read, None),
        ] {
            let log = std::sync::Arc::new(UploadLog::default());
            let storage = ObjectStorage::over(Box::new(SlowParts {
                log: std::sync::Arc::clone(&log),
                failing_part,
                ..Default::default()
            }));

            let written = storage.put_from_path("raw/large.bin", src, None).await;

            assert!(written.is_err(), "{case} fails, and so does the write");
            assert!(
                matches!(
                    storage.get("raw/large.bin").await,
                    Err(StorageError::NotFound)
                ),
                "{case} fails: no object"
            );
            assert_eq!(
                log.aborts.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{case} fails: one abort"
            );
        }
    }

    #[test]
    fn test_backend_name() {
        let storage = ObjectStorage::new(
            "http://localhost:9000",
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        assert_eq!(storage.backend_name(), "s3");
    }

    /// `health_check` is a cached signal (#869): false at construction (probes do no
    /// store I/O), and still false after a refresh against an unreachable endpoint.
    /// The true-path is the background refresh loop against a live store.
    #[tokio::test]
    async fn test_health_check_cached_not_live() {
        let storage = ObjectStorage::new("http://127.0.0.1:1", "b", "r", None, None, false, &[]);
        assert!(!storage.health_check().await);
        storage.refresh_reachability().await;
        assert!(!storage.health_check().await);
    }

    /// Reachability costs one request however large the bucket: against a store whose
    /// every listing page says there is another, `refresh_reachability` asks for the first
    /// page only, and that answer makes the store reachable.
    #[tokio::test]
    async fn reachability_is_one_request_on_a_bucket_of_many_pages() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(ENDLESS_LIST_XML, "application/xml"),
            )
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.refresh_reachability(),
        )
        .await
        .expect("one page, not the whole listing");
        assert!(storage.health_check().await);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// A store that does not answer within the tick's deadline is not ready: the refresh cut
    /// there (dropped at its request, as `run_maintenance` drops a cut tick) records the store
    /// unreachable instead of leaving the last verdict up until it expires.
    #[tokio::test]
    async fn a_reachability_request_cut_at_the_deadline_unreadies_the_store() {
        use std::sync::atomic::Ordering::Relaxed;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(ENDLESS_LIST_XML, "application/xml")
                    .set_delay(std::time::Duration::from_secs(60)),
            )
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        storage.cached_reachable.store(true, Relaxed);
        storage
            .last_refresh_unix
            .store(crate::cache_ttl::now_unix(), Relaxed);
        assert!(storage.health_check().await, "ready before the store hangs");
        let cut = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            storage.refresh_reachability(),
        )
        .await;
        assert!(cut.is_err(), "the request waits on the store");
        assert!(
            !storage.health_check().await,
            "a store that did not answer by the deadline keeps the pod ready"
        );
    }

    /// Counting the size does not decide reachability: a whole listing that fails leaves the
    /// verdict of the last reachability request as it was.
    #[tokio::test]
    async fn a_failed_size_count_leaves_reachability_alone() {
        use std::sync::atomic::Ordering::Relaxed;
        let storage = ObjectStorage::new("http://127.0.0.1:1", "b", "r", None, None, false, &[]);
        storage.cached_reachable.store(true, Relaxed);
        storage
            .last_refresh_unix
            .store(crate::cache_ttl::now_unix(), Relaxed);
        storage.refresh_total_size().await;
        assert!(storage.health_check().await);
    }

    /// Cached reachability self-expires (#872): a `true` verdict whose last refresh is older
    /// than `HEALTH_MAX_STALE_SECS` (a stalled or dead maintenance loop) must NOT keep the pod
    /// ready. Only a recent refresh keeps `health_check` true.
    #[tokio::test]
    async fn test_health_check_expires_when_refresh_stalls() {
        use std::sync::atomic::Ordering::Relaxed;
        let storage = ObjectStorage::new("http://127.0.0.1:1", "b", "r", None, None, false, &[]);
        let now = crate::cache_ttl::now_unix();

        // A since-dead refresh loop: reachable was true, but the last refresh is ancient.
        storage.cached_reachable.store(true, Relaxed);
        storage
            .last_refresh_unix
            .store(now.saturating_sub(10_000), Relaxed);
        assert!(
            !storage.health_check().await,
            "stale reachability must not keep readiness up"
        );

        // A fresh refresh timestamp → reachable again.
        storage.last_refresh_unix.store(now, Relaxed);
        assert!(storage.health_check().await);
    }

    /// #878 unit guard: `decode_object_key` must reverse the DOUBLE-encoded `%2540`
    /// that `object_store::path::Path` produces from our `%40`, the single `%40`
    /// (a non-re-encoding backend), and must NOT touch a literal `_at_`.
    #[test]
    fn decode_reverses_double_encoded_at() {
        assert_eq!(
            decode_object_key("npm/%2540scope/pkg/metadata.json"),
            "npm/@scope/pkg/metadata.json"
        );
        assert_eq!(decode_object_key("npm/%40scope/x"), "npm/@scope/x");
        assert_eq!(
            decode_object_key("cargo/look_at_this/x"),
            "cargo/look_at_this/x"
        );
    }

    /// #878 regression through the REAL scan-regenerate call path (list -> get) against a
    /// live object_store. The `%`-re-encoding lives in `Path`, not the S3 backend, so the
    /// in-memory store reproduces the double-encoding faithfully — no MinIO needed. Before
    /// the `decode_object_key` fix, `list()` returned the `%2540` key, the follow-up `get()`
    /// re-encoded a third time and 404'd, and every scoped npm publish regenerated an empty
    /// packument (`npm install` -> ENOVERSIONS).
    #[tokio::test]
    async fn scoped_key_lists_and_gets_through_path_encoding() {
        let storage = ObjectStorage::in_memory();

        let body = br#"{"version":"1.0.0"}"#;
        let hash = hex::encode(sha2::Sha256::digest(body));
        let key = "npm/@scope/pkg/versions/1.0.0.json";
        storage.put(key, body, &hash).await.unwrap();

        // Control: a non-scoped key (no `@`, no `%`) is unaffected.
        let plain = "npm/plainpkg/versions/1.0.0.json";
        storage.put(plain, body, &hash).await.unwrap();

        // list() must return the ORIGINAL logical key (with `@`), not the `%2540` form.
        let listed = storage.list("npm/@scope/pkg/versions/").await.unwrap();
        assert_eq!(
            listed,
            vec![key.to_string()],
            "list must decode %2540 back to @ so scan-regenerate can read it"
        );

        // The listed key must be directly get-able — the exact scan-regenerate step that
        // silently dropped scoped versions before the fix.
        let (got, pin) = storage
            .get(&listed[0])
            .await
            .expect("get on the listed key must succeed");
        assert_eq!(&got[..], body);
        assert_eq!(pin.as_deref(), Some(hash.as_str()));

        let listed_plain = storage.list("npm/plainpkg/versions/").await.unwrap();
        assert_eq!(listed_plain, vec![plain.to_string()]);
        assert!(storage.get(&listed_plain[0]).await.is_ok());
    }

    #[test]
    fn test_s3_storage_creation_anonymous() {
        let storage = ObjectStorage::new(
            "http://localhost:9000",
            "test-bucket",
            "us-east-1",
            None,
            None,
            false,
            &[],
        );
        assert_eq!(storage.backend_name(), "s3");
    }

    /// GCS construction with no credentials and an emulator base_url — the
    /// builder resolves credentials lazily (no build-time I/O), same contract
    /// as the anonymous S3 construction test above.
    #[test]
    fn test_gcs_storage_creation_emulator() {
        let _lock = crate::test_env::env_lock();
        let storage =
            ObjectStorage::new_gcs("test-bucket", None, Some("http://localhost:4443"), &[]);
        assert_eq!(storage.backend_name(), "gcs");
    }

    /// GCS construction against the real endpoint (no base_url, no explicit
    /// service account) — the ambient-credential ladder must also be lazy.
    #[test]
    fn test_gcs_storage_creation_default_endpoint() {
        let _lock = crate::test_env::env_lock();
        let storage = ObjectStorage::new_gcs("test-bucket", None, None, &[]);
        assert_eq!(storage.backend_name(), "gcs");
    }

    /// A ListObjectsV2 page that always says another follows: a bucket too large to list.
    const ENDLESS_LIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>test-bucket</Name><KeyCount>1</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>true</IsTruncated><NextContinuationToken>more</NextContinuationToken><Contents><Key>a</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>"x"</ETag><Size>1</Size></Contents></ListBucketResult>"#;

    /// Empty ListObjectsV2 body so the reachability request's `list(None)` succeeds against
    /// the mock.
    const EMPTY_LIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>test-bucket</Name><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#;

    /// Run one `refresh_reachability` (a ListObjectsV2) against a mock server and return the
    /// request path the client actually used. Also covers the cached-reachability true
    /// path (#869): a successful refresh flips `health_check()` to true.
    async fn observed_list_path(virtual_hosted: bool) -> String {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(EMPTY_LIST_XML, "application/xml"),
            )
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            virtual_hosted,
            &[],
        );
        assert!(!storage.health_check().await);
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);
        let requests = server.received_requests().await.unwrap();
        requests[0].url.path().to_string()
    }

    /// Path-style (default): the bucket is addressed in the URL path.
    #[tokio::test]
    async fn test_path_style_addresses_bucket_in_path() {
        assert_eq!(observed_list_path(false).await, "/test-bucket");
    }

    /// Virtual-hosted: `object_store` uses the configured endpoint VERBATIM — the bucket is
    /// not injected into host or path, so the endpoint itself must carry the bucket host
    /// (e.g. `https://<bucket>.oss-<region>.aliyuncs.com`). This is the contract the docs
    /// describe; if `object_store` ever changes it, this test flags the doc drift.
    #[tokio::test]
    async fn test_virtual_hosted_uses_endpoint_verbatim() {
        assert_eq!(observed_list_path(true).await, "/");
    }

    #[test]
    fn test_s3_total_size_returns_zero_before_init() {
        let storage = ObjectStorage::new(
            "http://localhost:9000",
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        assert!(!storage
            .size_cache_initialized
            .load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn test_error_mapping_not_found() {
        let err = object_store::Error::NotFound {
            path: "test/key".to_string(),
            source: "not found".into(),
        };
        match map_err(err) {
            StorageError::NotFound => {}
            other => panic!("Expected NotFound, got: {:?}", other),
        }
    }

    #[test]
    fn test_error_mapping_network() {
        let err = object_store::Error::Generic {
            store: "S3",
            source: "connection refused".into(),
        };
        match map_err(err) {
            StorageError::Network(msg) => {
                assert!(msg.contains("connection refused"));
            }
            other => panic!("Expected Network, got: {:?}", other),
        }
    }

    #[test]
    fn test_encode_object_key() {
        assert_eq!(encode_object_key("npm/@scope/pkg"), "npm/%40scope/pkg");
        assert_eq!(
            encode_object_key("npm/@babel/core/metadata.json"),
            "npm/%40babel/core/metadata.json"
        );
    }

    #[test]
    fn test_decode_object_key_new_encoding() {
        assert_eq!(decode_object_key("npm/%40scope/pkg"), "npm/@scope/pkg");
        assert_eq!(
            decode_object_key("npm/%40babel/core/metadata.json"),
            "npm/@babel/core/metadata.json"
        );
    }

    #[test]
    fn test_decode_object_key_legacy_not_decoded() {
        // Legacy _at_ keys are NOT decoded by decode_object_key (avoids #534 collision).
        // They are handled by fallback reads in get()/stat() instead.
        assert_eq!(decode_object_key("npm/_at_scope/pkg"), "npm/_at_scope/pkg");
        assert_eq!(
            decode_object_key("npm/_at_babel/core/metadata.json"),
            "npm/_at_babel/core/metadata.json"
        );
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let keys = [
            "npm/@scope/pkg",
            "npm/@babel/core/metadata.json",
            "simple/key/no-at",
            "raw/@org/file.txt",
            "cargo/look_at_this/1.0.crate", // #534: was broken with _at_ encoding
            "npm/some_at_pkg/metadata.json", // literal _at_ in name
        ];
        for key in keys {
            assert_eq!(
                decode_object_key(&encode_object_key(key)),
                key,
                "roundtrip failed for: {key}"
            );
        }
    }

    /// Regression test for #534: keys with literal `_at_` must not collide.
    #[test]
    fn test_no_roundtrip_collision_with_literal_at() {
        let key = "cargo/look_at_this/1.0.crate";
        let encoded = encode_object_key(key);
        // Must NOT contain _at_ substitution — key has no @
        assert_eq!(encoded, key);
        assert_eq!(decode_object_key(&encoded), key);
    }

    #[test]
    fn test_encode_no_at() {
        let key = "npm/chalk/metadata.json";
        assert_eq!(encode_object_key(key), key);
    }

    #[test]
    fn test_legacy_encode_for_fallback() {
        assert_eq!(
            encode_object_key_legacy("npm/@scope/pkg"),
            "npm/_at_scope/pkg"
        );
        // Key without @ is unchanged in both schemes
        assert_eq!(
            encode_object_key_legacy("npm/chalk/metadata.json"),
            "npm/chalk/metadata.json"
        );
    }
}

/// `[tls] ca_cert` reaches the S3 and GCS clients (#1186), over a TLS store whose certificate a
/// private CA signed.
#[cfg(test)]
mod ca_cert_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // Test-only material (tests/fixtures/storage-ca): a private CA, the certificate it signed for
    // 127.0.0.1 and localhost with its key, and a CA unrelated to both.
    const STORE_CA: &str = include_str!("../../tests/fixtures/storage-ca/ca.pem");
    const OTHER_CA: &str = include_str!("../../tests/fixtures/storage-ca/other-ca.pem");
    const STORE_CERT: &str = include_str!("../../tests/fixtures/storage-ca/store.pem");
    const STORE_KEY: &str = include_str!("../../tests/fixtures/storage-ca/store-key.pem");

    /// What the store saw: HTTP requests read after a handshake, and handshakes refused.
    #[derive(Default)]
    struct Seen {
        requests: AtomicUsize,
        refused: AtomicUsize,
    }

    /// A store over TLS with [`STORE_CERT`] that answers every request 404 (`NoSuchKey`), as S3
    /// and GCS answer a key they do not hold. Returns its `https://` address.
    fn private_ca_store() -> (String, Arc<Seen>) {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(STORE_CERT.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(STORE_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let seen = Arc::new(Seen::default());
        let counts = seen.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                let (config, counts) = (config.clone(), counts.clone());
                std::thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(config).unwrap();
                    let mut tls = rustls::StreamOwned::new(connection, tcp);
                    loop {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            match tls.read(&mut byte) {
                                Ok(1) => head.push(byte[0]),
                                Ok(_) => return,
                                Err(_) => {
                                    if tls.conn.is_handshaking() {
                                        counts.refused.fetch_add(1, Ordering::SeqCst);
                                    }
                                    return;
                                }
                            }
                        }
                        counts.requests.fetch_add(1, Ordering::SeqCst);
                        let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code><Message>none</Message></Error>";
                        let answer = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if tls
                            .write_all(answer.as_bytes())
                            .and_then(|()| tls.flush())
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (address, seen)
    }

    fn bundle(pems: &[&str]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for pem in pems {
            writeln!(file, "{pem}").unwrap();
        }
        file
    }

    fn roots_of(pems: &[&str]) -> Vec<object_store::Certificate> {
        let file = bundle(pems);
        root_certificates(Some(file.path().to_str().unwrap())).unwrap()
    }

    /// A GCS key file for a store that takes no token (`disable_oauth`): the client asks for
    /// one on every request, and the fields must be there though nothing reads them.
    // the macOS verifier refuses a server certificate valid for more than 825 days
    #[cfg(not(target_vendor = "apple"))]
    fn no_oauth_key() -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(
            file,
            r#"{{"disable_oauth": true, "private_key": "unused", "private_key_id": "unused", "client_email": "nora@test"}}"#
        )
        .unwrap();
        file
    }

    /// What a store said to a key it does not hold.
    #[derive(Debug, PartialEq)]
    enum Answer {
        /// The store's own answer: not found.
        NotFound,
        /// Anything else, including no answer within a few seconds: a client that does not
        /// trust the store retries the handshake for minutes.
        Otherwise(String),
    }

    async fn ask(storage: &ObjectStorage) -> Answer {
        // CANCEL-SAFETY: a read of a key; dropped at the deadline, it leaves nothing behind.
        match tokio::time::timeout(std::time::Duration::from_secs(5), storage.get("absent")).await {
            Ok(Err(StorageError::NotFound)) => Answer::NotFound,
            Ok(other) => Answer::Otherwise(format!("{:?}", other.map(|_| ()))),
            Err(_) => Answer::Otherwise("no answer".into()),
        }
    }

    #[cfg(not(target_vendor = "apple"))]
    #[tokio::test]
    async fn an_s3_store_signed_by_a_private_ca_is_trusted_through_ca_cert() {
        let (address, seen) = private_ca_store();
        // The store's CA second in the bundle: every certificate of it is trusted, not the first.
        let roots = roots_of(&[OTHER_CA, STORE_CA]);
        assert_eq!(roots.len(), 2);
        let storage = ObjectStorage::new(&address, "b", "r", None, None, false, &roots);
        assert_eq!(ask(&storage).await, Answer::NotFound);
        assert!(seen.requests.load(Ordering::SeqCst) >= 1);
        assert_eq!(seen.refused.load(Ordering::SeqCst), 0);
    }

    /// The control: the same store without the CA is not trusted, and the store sees the
    /// handshake refused, not a request.
    #[tokio::test]
    async fn an_s3_store_signed_by_a_private_ca_is_refused_without_it() {
        let (address, seen) = private_ca_store();
        for roots in [Vec::new(), roots_of(&[OTHER_CA])] {
            let storage = ObjectStorage::new(&address, "b", "r", None, None, false, &roots);
            assert_ne!(ask(&storage).await, Answer::NotFound);
        }
        assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
        assert!(seen.refused.load(Ordering::SeqCst) >= 1);
    }

    #[cfg(not(target_vendor = "apple"))]
    #[test]
    fn a_gcs_store_signed_by_a_private_ca_is_trusted_through_ca_cert() {
        // The GCS client reads the environment while it is built.
        let _lock = crate::test_env::env_lock();
        let (address, seen) = private_ca_store();
        let key = no_oauth_key();
        let key = key.path().to_str().unwrap();
        let refused = ObjectStorage::new_gcs("b", Some(key), Some(&address), &[]);
        let trusted =
            ObjectStorage::new_gcs("b", Some(key), Some(&address), &roots_of(&[STORE_CA]));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert_ne!(ask(&refused).await, Answer::NotFound);
            assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
            assert_eq!(ask(&trusted).await, Answer::NotFound);
            assert!(seen.requests.load(Ordering::SeqCst) >= 1);
        });
    }

    #[test]
    fn a_bundle_that_cannot_be_trusted_is_refused_with_its_path() {
        assert!(root_certificates(None).unwrap().is_empty());
        let missing = root_certificates(Some("/nonexistent/ca.pem")).unwrap_err();
        assert!(
            matches!(missing, CaBundleError::Unreadable { .. }),
            "{missing}"
        );
        assert!(
            missing.to_string().contains("/nonexistent/ca.pem"),
            "{missing}"
        );

        let text = bundle(&["not a certificate"]);
        let empty = root_certificates(Some(text.path().to_str().unwrap())).unwrap_err();
        assert!(matches!(empty, CaBundleError::Empty { .. }), "{empty}");

        let broken = bundle(&[
            STORE_CA,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        ]);
        let invalid = root_certificates(Some(broken.path().to_str().unwrap())).unwrap_err();
        assert!(matches!(invalid, CaBundleError::Anchor { .. }), "{invalid}");

        // A key is not a certificate: a bundle of the key alone holds none.
        let key = bundle(&[STORE_KEY]);
        let keyonly = root_certificates(Some(key.path().to_str().unwrap())).unwrap_err();
        assert!(matches!(keyonly, CaBundleError::Empty { .. }), "{keyonly}");
    }

    /// The roots are added to the system trust store, not put in its place.
    #[test]
    fn the_system_trust_store_stays() {
        let options = trusting(streaming_client_options(), &roots_of(&[STORE_CA]));
        assert_eq!(
            options
                .get_config_value(&object_store::ClientConfigKey::NoSystemCertificates)
                .as_deref(),
            Some("false")
        );
    }

    /// Without a base URL the GCS client options come from the environment; adding the roots
    /// replaces them, so they are rebuilt as `GoogleCloudStorageBuilder` reads them.
    #[test]
    fn gcs_options_rebuilt_from_the_environment_hold_what_the_builder_reads() {
        use object_store::gcp::{GoogleCloudStorageBuilder, GoogleConfigKey};
        use object_store::ClientConfigKey as K;
        let keys = [
            K::AllowHttp,
            K::AllowInvalidCertificates,
            K::ConnectTimeout,
            K::ProxyUrl,
            K::ProxyExcludes,
            K::Timeout,
            K::UserAgent,
            K::PoolIdleTimeout,
        ];
        let os = |k: &str, v: &str| (std::ffi::OsString::from(k), std::ffi::OsString::from(v));
        for env in [
            vec![
                os("GOOGLE_PROXY_URL", "http://proxy.example:3128"),
                os("GOOGLE_PROXY_EXCLUDES", "metadata.google.internal"),
                os("GOOGLE_CONNECT_TIMEOUT", "2s"),
                os("GOOGLE_TIMEOUT", "7s"),
                os("GOOGLE_BUCKET", "elsewhere"),
                os("AWS_TIMEOUT", "1s"),
                os("PATH", "/bin"),
            ],
            vec![os("GOOGLE_USER_AGENT", "nora-test")],
        ] {
            let ours = gcs_env_client_options(env.clone());
            // What `new_gcs` holds without roots: `from_env` over this environment, plus the
            // streaming timeout when the environment sets none.
            let mut builder = GoogleCloudStorageBuilder::default();
            for (key, value) in &env {
                let key = key.to_str().unwrap();
                if key.starts_with("GOOGLE_") {
                    if let Ok(config_key) = key.to_ascii_lowercase().parse::<GoogleConfigKey>() {
                        builder = builder.with_config(config_key, value.to_str().unwrap());
                    }
                }
            }
            if !env.iter().any(|(k, _)| k == "GOOGLE_TIMEOUT") {
                builder = builder.with_config(
                    GoogleConfigKey::Client(K::Timeout),
                    format!("{}s", STREAM_ATTEMPT_TIMEOUT.as_secs()),
                );
            }
            for key in &keys {
                assert_eq!(
                    ours.get_config_value(key).map(|v| v.replace(' ', "")),
                    builder
                        .get_config_value(&GoogleConfigKey::Client(*key))
                        .map(|v| v.replace(' ', "")),
                    "{key:?} for {env:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// For any key containing @, _, or other ASCII chars, roundtrip must hold (#534).
        #[test]
        fn object_key_roundtrip(key in "[a-z0-9@_./-]{1,100}") {
            prop_assert_eq!(decode_object_key(&encode_object_key(&key)), key);
        }
    }
}

#[cfg(test)]
mod listing_fails_on_a_later_page {
    //! An object store whose listing answers its first page and fails on the second: `list` and
    //! `list_with_meta` fail, for S3 and for GCS, rather than answer with the first page.
    use super::*;
    use std::io::Write;

    const FIRST_PAGE: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>b</Name><KeyCount>1</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>true</IsTruncated><NextContinuationToken>page2</NextContinuationToken><Contents><Key>raw/a.txt</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>"x"</ETag><Size>1</Size></Contents></ListBucketResult>"#;
    const DENIED: &str = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>denied</Message></Error>"#;

    async fn store_failing_on_page_two() -> wiremock::MockServer {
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
        server
    }

    /// A listing that failed part way: incomplete, naming what it listed and the store's answer,
    /// with nothing about the directories of a local store.
    fn incomplete<T: std::fmt::Debug>(got: Result<T>, name: &str, method: &str) {
        match got {
            Err(e @ StorageError::ListIncomplete { .. }) => {
                let detail = e.operator_detail();
                assert!(
                    detail.contains("raw/") && !detail.contains("lost+found"),
                    "{name} {method}: {detail}"
                );
            }
            other => panic!("{name} {method}: expected ListIncomplete, got {other:?}"),
        }
    }

    /// Every listing method fails as incomplete, and the second page was asked for.
    async fn both_methods_fail(storage: &ObjectStorage, server: &wiremock::MockServer, name: &str) {
        incomplete(storage.list("raw/").await, name, "list");
        incomplete(storage.list_with_meta("raw/").await, name, "list_with_meta");
        incomplete(
            storage.list_with_meta_as_read("raw/").await,
            name,
            "list_with_meta_as_read",
        );
        let asked = server.received_requests().await.unwrap();
        assert!(
            asked
                .iter()
                .filter(|r| r
                    .url
                    .query()
                    .unwrap_or("")
                    .contains("continuation-token=page2"))
                .count()
                >= 3,
            "{name}: the second page was asked for by every method: {asked:?}"
        );
    }

    #[tokio::test]
    async fn s3() {
        let server = store_failing_on_page_two().await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "b",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        both_methods_fail(&storage, &server, "s3").await;
    }

    #[test]
    fn gcs() {
        // The GCS client reads the environment while it is built.
        let _lock = crate::test_env::env_lock();
        let mut key = tempfile::NamedTempFile::new().unwrap();
        write!(
            key,
            r#"{{"disable_oauth": true, "private_key": "unused", "private_key_id": "unused", "client_email": "nora@test"}}"#
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let server = store_failing_on_page_two().await;
            let storage = ObjectStorage::new_gcs(
                "b",
                Some(key.path().to_str().unwrap()),
                Some(&server.uri()),
                &[],
            );
            both_methods_fail(&storage, &server, "gcs").await;
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod conditional_write {
    //! Which object stores NORA takes for ones whose conditional writes hold (#1210), what
    //! `put_if_absent` and `put_if_match` do on each side of that list, and what a replace sends
    //! and makes of the answer.
    use super::*;
    use crate::storage::{ConditionalWrite, Created};

    fn sha(bytes: &[u8]) -> String {
        crate::storage::sha256_hex(bytes)
    }

    /// AWS S3 endpoints over https are on the list; any other address — a self-hosted S3, AWS
    /// over plain http, a host that only looks like AWS — is not.
    #[test]
    fn only_aws_s3_over_https_is_on_the_list() {
        for endpoint in [
            "https://s3.amazonaws.com",
            "https://s3.eu-central-1.amazonaws.com",
            "https://bucket.s3.us-east-1.amazonaws.com/",
            "https://s3-eu-west-1.amazonaws.com",
            "https://s3.cn-north-1.amazonaws.com.cn",
            "https://S3.EU-WEST-1.AMAZONAWS.COM",
            " https://s3.amazonaws.com ",
        ] {
            assert!(is_aws_s3_endpoint(endpoint), "{endpoint}");
            assert_eq!(s3_conditional_write(endpoint), ConditionalWrite::Known);
        }
        for endpoint in [
            "http://127.0.0.1:9000",
            "http://minio:9000",
            "https://minio.example.com",
            "http://s3.amazonaws.com",
            "https://storage.googleapis.com",
            "https://s3.amazonaws.com.evil.example",
            "https://amazonaws.com",
            "https://ec2.us-east-1.amazonaws.com",
            "https://s3.amazonaws.com@minio.example.com",
            "s3.amazonaws.com",
            "",
        ] {
            assert!(!is_aws_s3_endpoint(endpoint), "{endpoint}");
            assert!(
                matches!(s3_conditional_write(endpoint), ConditionalWrite::Unknown(_)),
                "{endpoint}"
            );
        }
    }

    /// Google's endpoints over https are on the list; an emulator, Google over plain http and a
    /// host that only looks like Google are not.
    #[test]
    fn only_google_over_https_is_a_google_endpoint() {
        for endpoint in [
            "https://storage.googleapis.com",
            "https://storage.googleapis.com/",
            "https://private.googleapis.com",
            "https://restricted.googleapis.com",
            "https://storage-nora.p.googleapis.com",
            "https://googleapis.com",
            "https://STORAGE.GOOGLEAPIS.COM",
            " https://storage.googleapis.com ",
        ] {
            assert!(is_google_endpoint(endpoint), "{endpoint}");
        }
        for endpoint in [
            "http://127.0.0.1:4443",
            "https://localhost:4443",
            "http://storage.googleapis.com",
            "https://storage.googleapis.com.evil.example",
            "https://evilgoogleapis.com",
            "https://storage.googleapis.com@emulator.example",
            "https://s3.amazonaws.com",
            "storage.googleapis.com",
            "",
        ] {
            assert!(!is_google_endpoint(endpoint), "{endpoint}");
        }
    }

    /// The verdict follows the endpoint the client uses: `gcs_base_url`, else `GOOGLE_BASE_URL`,
    /// else Google's own. One that only the service account key names is not judged, and the
    /// reason tells where to set it.
    #[test]
    fn the_verdict_of_gcs_follows_the_endpoint_of_its_client() {
        const GOOGLE: &str = "https://storage.googleapis.com";
        const EMULATOR: &str = "https://emulator.example";
        #[derive(Debug, PartialEq)]
        enum Verdict {
            Known,
            NotGoogle,
            InKey,
        }
        use Verdict::{InKey, Known, NotGoogle};
        let _lock = crate::test_env::env_lock();
        for (configured, environment, in_key, expected) in [
            (None, None, None, Known),
            (Some(GOOGLE), None, None, Known),
            (Some(EMULATOR), None, None, NotGoogle),
            (None, Some(GOOGLE), None, Known),
            (None, Some(EMULATOR), None, NotGoogle),
            (Some(GOOGLE), Some(EMULATOR), None, Known),
            (Some(EMULATOR), Some(GOOGLE), None, NotGoogle),
            (None, None, Some(EMULATOR), InKey),
            (None, None, Some(GOOGLE), InKey),
            (Some(GOOGLE), None, Some(EMULATOR), Known),
            (None, Some(GOOGLE), Some(EMULATOR), Known),
        ] {
            let key = serde_json::json!({
                "disable_oauth": true,
                "private_key": "unused",
                "private_key_id": "unused",
                "client_email": "nora@test",
                "gcs_base_url": in_key,
            })
            .to_string();
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), &key).unwrap();
            for key_in_environment in [false, true] {
                if let Some(url) = environment {
                    std::env::set_var("GOOGLE_BASE_URL", url);
                }
                if key_in_environment {
                    std::env::set_var("GOOGLE_SERVICE_ACCOUNT_KEY", &key);
                }
                let path = (!key_in_environment).then(|| file.path().to_str().unwrap());
                let storage = ObjectStorage::new_gcs("b", path, configured, &[]);
                std::env::remove_var("GOOGLE_BASE_URL");
                std::env::remove_var("GOOGLE_SERVICE_ACCOUNT_KEY");
                let verdict = match storage.conditional_write() {
                    ConditionalWrite::Known => Known,
                    ConditionalWrite::Unknown(why) if why.contains("set gcs_base_url") => InKey,
                    ConditionalWrite::Unknown(_) => NotGoogle,
                };
                assert_eq!(
                    verdict, expected,
                    "{configured:?} {environment:?} {in_key:?} {key_in_environment}"
                );
            }
        }
    }

    /// A store off the list refuses a create-if-absent and writes nothing; one on it creates a
    /// key once and tells a later writer the key is there, leaving the first bytes.
    #[tokio::test]
    async fn a_conditional_write_is_made_only_on_a_store_on_the_list() {
        let off = ObjectStorage::in_memory();
        assert!(matches!(
            off.conditional_write(),
            ConditionalWrite::Unknown(_)
        ));
        assert!(off.put_if_absent("raw/k", b"a", &sha(b"a")).await.is_err());
        assert!(off.list("").await.unwrap().is_empty());

        let on = ObjectStorage::in_memory().with_conditional_write(ConditionalWrite::Known);
        assert_eq!(
            on.put_if_absent("raw/k", b"a", &sha(b"a")).await.unwrap(),
            Created::New
        );
        assert_eq!(
            on.put_if_absent("raw/k", b"b", &sha(b"b")).await.unwrap(),
            Created::Existing
        );
        assert_eq!(&on.get("raw/k").await.unwrap().0[..], b"a");
    }

    #[tokio::test]
    async fn a_store_off_the_list_refuses_a_replace_and_writes_nothing() {
        let off = ObjectStorage::in_memory();
        off.put("raw/k", b"old", &sha(b"old")).await.unwrap();
        let (_, _, version) = off.get_versioned("raw/k").await.unwrap();
        for key in ["raw/k", "raw/absent"] {
            let replaced = off.put_if_match(key, b"new", &sha(b"new"), &version).await;
            assert!(
                matches!(&replaced, Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::Unsupported),
                "{replaced:?}"
            );
        }
        assert_eq!(off.list("").await.unwrap(), vec!["raw/k".to_string()]);
        let (bytes, pin) = off.get("raw/k").await.unwrap();
        assert_eq!((&bytes[..], pin), (&b"old"[..], Some(sha(b"old"))));
    }

    /// `get` finds an object stored under the older `_at_` spelling of its key. A replace writes
    /// the key as it is spelled now, so a versioned read finds nothing there.
    #[tokio::test]
    async fn a_versioned_read_does_not_fall_back_to_the_older_spelling_of_a_key() {
        let storage = ObjectStorage::in_memory();
        storage
            .store()
            .put(
                &Path::from("npm/_at_scope/k"),
                PutPayload::from_static(b"old"),
            )
            .await
            .unwrap();
        assert_eq!(&storage.get("npm/@scope/k").await.unwrap().0[..], b"old");
        assert!(matches!(
            storage.get_versioned("npm/@scope/k").await,
            Err(StorageError::NotFound)
        ));
    }

    /// The version a provider's object is at, as the header of a conditional PUT names it.
    struct Provider {
        name: &'static str,
        condition: &'static str,
        first: &'static str,
        second: &'static str,
    }

    const PROVIDERS: [Provider; 2] = [
        Provider {
            name: "s3",
            condition: "if-match",
            first: "\"v1\"",
            second: "\"v2\"",
        },
        Provider {
            name: "gcs",
            condition: "x-goog-if-generation-match",
            first: "1",
            second: "2",
        },
    ];

    /// An answer that describes three bytes at version `n`, pinned to `pin`, as both providers
    /// send it.
    fn described(n: u8, pin: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(200)
            .insert_header("ETag", format!("\"v{n}\"").as_str())
            .insert_header("x-goog-generation", n.to_string().as_str())
            .insert_header("Last-Modified", "Sun, 01 Nov 2026 00:00:00 GMT")
            .insert_header("Content-Length", "3")
            .insert_header("x-amz-meta-sha256", pin)
            .insert_header("x-goog-meta-sha256", pin)
    }

    async fn answer(
        server: &wiremock::MockServer,
        method: &str,
        answer: wiremock::ResponseTemplate,
    ) {
        wiremock::Mock::given(wiremock::matchers::method(method))
            .respond_with(answer)
            .mount(server)
            .await;
    }

    /// A store of `provider` whose object is `old` at its first version, as read from it.
    async fn read_from(
        provider: &Provider,
    ) -> (wiremock::MockServer, ObjectStorage, ObjectVersion) {
        use std::io::Write as _;
        let server = wiremock::MockServer::start().await;
        answer(
            &server,
            "GET",
            described(1, &sha(b"old")).set_body_string("old"),
        )
        .await;
        let storage = if provider.name == "s3" {
            ObjectStorage::new(
                &server.uri(),
                "b",
                "us-east-1",
                Some("access"),
                Some("secret"),
                false,
                &[],
            )
        } else {
            let mut key = tempfile::NamedTempFile::new().unwrap();
            write!(
                key,
                r#"{{"disable_oauth": true, "private_key": "unused", "private_key_id": "unused", "client_email": "nora@test"}}"#
            )
            .unwrap();
            // The GCS client reads the environment while it is built.
            let _lock = crate::test_env::env_lock();
            ObjectStorage::new_gcs(
                "b",
                Some(key.path().to_str().unwrap()),
                Some(&server.uri()),
                &[],
            )
        }
        .with_conditional_write(ConditionalWrite::Known);
        let (bytes, pin, version) = storage.get_versioned("raw/k").await.unwrap();
        assert_eq!((&bytes[..], pin), (&b"old"[..], Some(sha(b"old"))));
        (server, storage, version)
    }

    /// What each PUT that `server` received named as its condition.
    async fn conditions(server: &wiremock::MockServer, provider: &Provider) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .map(|r| {
                r.headers
                    .get(provider.condition)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[tokio::test]
    async fn a_replace_names_the_version_read_and_a_412_over_other_bytes_is_changed() {
        for provider in &PROVIDERS {
            let (server, storage, version) = read_from(provider).await;
            answer(&server, "PUT", wiremock::ResponseTemplate::new(412)).await;
            answer(&server, "HEAD", described(2, &sha(b"two"))).await;
            let replaced = storage
                .put_if_match("raw/k", b"new", &sha(b"new"), &version)
                .await;
            assert!(
                matches!(replaced, Ok(Replaced::Changed)),
                "{}: {replaced:?}",
                provider.name
            );
            assert_eq!(conditions(&server, provider).await, [provider.first]);
        }
    }

    #[tokio::test]
    async fn a_replace_the_store_answers_with_not_found_is_changed() {
        for provider in &PROVIDERS {
            let (server, storage, version) = read_from(provider).await;
            answer(&server, "PUT", wiremock::ResponseTemplate::new(404)).await;
            answer(&server, "HEAD", wiremock::ResponseTemplate::new(404)).await;
            let replaced = storage
                .put_if_match("raw/k", b"new", &sha(b"new"), &version)
                .await;
            assert!(
                matches!(replaced, Ok(Replaced::Changed)),
                "{}: {replaced:?}",
                provider.name
            );
        }
    }

    /// The store applies a PUT and answers 500. The client sends it again, and the condition fails
    /// over the bytes the first one wrote: `Done`, at the version they are at.
    #[tokio::test]
    async fn a_replace_sent_again_over_its_own_bytes_is_done() {
        for provider in &PROVIDERS {
            let (server, storage, version) = read_from(provider).await;
            wiremock::Mock::given(wiremock::matchers::method("PUT"))
                .respond_with(wiremock::ResponseTemplate::new(500))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            answer(&server, "PUT", wiremock::ResponseTemplate::new(412)).await;
            answer(&server, "HEAD", described(2, &sha(b"new"))).await;
            let replaced = storage
                .put_if_match("raw/k", b"new", &sha(b"new"), &version)
                .await;
            let Ok(Replaced::Done(now)) = replaced else {
                panic!("{}: {replaced:?}", provider.name);
            };
            storage
                .put_if_match("raw/k", b"end", &sha(b"end"), &now)
                .await
                .unwrap();
            assert_eq!(
                conditions(&server, provider).await,
                [provider.first, provider.first, provider.second]
            );
        }
    }

    #[tokio::test]
    async fn a_412_over_an_object_that_cannot_be_read_is_an_error() {
        for provider in &PROVIDERS {
            let (server, storage, version) = read_from(provider).await;
            answer(&server, "PUT", wiremock::ResponseTemplate::new(412)).await;
            answer(&server, "HEAD", wiremock::ResponseTemplate::new(403)).await;
            let replaced = storage
                .put_if_match("raw/k", b"new", &sha(b"new"), &version)
                .await;
            assert!(replaced.is_err(), "{}: {replaced:?}", provider.name);
        }
    }
}
