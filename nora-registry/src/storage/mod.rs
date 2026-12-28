// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

pub mod answer;
mod local;
mod object;

#[cfg(test)]
pub(crate) use local::sync_faults;
pub(crate) use local::NameTaken;
pub use local::{create_store_dir, LocalStorage};
pub use object::{root_certificates, ObjectStorage};

/// A certificate the S3 or GCS client trusts besides the system trust store (`[tls] ca_cert`).
pub type RootCertificate = object_store::Certificate;

use crate::metrics::{STORAGE_GET_BYTES, STORAGE_OPERATIONS, STORAGE_VERIFY_DURATION_SECONDS};
use crate::validation::{listing_key, validate_storage_key, ValidationError};
use async_trait::async_trait;
use axum::body::Bytes;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::AsyncRead;

/// Reserved storage prefix for the repository signing key
/// (`<storage.path>/.signing/nora.key`, see `main.rs` / [`crate::config::SigningConfig`]).
/// The key is a SECRET, persisted owner-only (0600, `signing.rs`), not an artifact:
/// every [`StorageBackend`] enumeration (`list` / `list_with_meta`) MUST skip it, so
/// backup (tar), migrate (→ object store), GC, retention and the browse UI can never
/// leak it (a 0644 tar entry / a plaintext object) or delete the signing identity.
/// Mirrors how the local pin sidecar is excluded. #891-class guard: key-creation mode
/// was enforced, the export path was not.
pub(crate) const SIGNING_KEY_PREFIX: &str = ".signing/";

/// Whether `key` names the repository signing key (anything under `.signing/`), which
/// storage enumeration must never surface. See [`SIGNING_KEY_PREFIX`].
pub(crate) fn is_reserved_signing_key(key: &str) -> bool {
    key.starts_with(SIGNING_KEY_PREFIX)
}

/// A storage verdict (reachable, writable) older than this is treated as unknown →
/// unreachable. Five 30 s maintenance ticks: tolerates missed refreshes + jitter without
/// flapping, but a stalled or dead maintenance loop un-readies the pod within the window
/// instead of pinning a stale `true` (#872). Shared by every backend whose `health_check`
/// serves a verdict the maintenance loop took.
pub(crate) const HEALTH_MAX_STALE_SECS: i64 = 150;

/// File metadata
#[derive(Debug, Clone)]
pub struct FileMeta {
    pub size: u64,
    pub modified: u64, // Unix timestamp
}

/// The objects under one prefix, each named by the key a read finds it under (#1172).
#[derive(Debug, Default)]
pub struct ListedAsRead {
    /// Stored under the current encoding of their keys.
    pub current: Vec<(String, FileMeta)>,
    /// Stored under an older encoding that reads still fall back to — on S3, `@` spelled
    /// `_at_` by NORA 0.9.2 and earlier (#534). `None` when the store holds no such form for
    /// the prefix and was not asked.
    pub older: Option<Vec<(String, FileMeta)>>,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Network error: {0}")]
    Network(String),

    #[error("Object not found")]
    NotFound,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Validation error: {0}")]
    Validation(#[from] ValidationError),

    /// Stored artifact failed hash-pin verification — tampering or on-disk
    /// corruption detected. Fail-closed: the tampered bytes are never served
    /// (handlers map this to 5xx). See #582.
    #[error("Integrity violation: artifact failed hash-pin verification")]
    IntegrityViolation,

    /// The object store did not answer within `[storage] answer_timeout_secs`, or a write was
    /// refused because it has not answered since it last failed to (#1182).
    #[error("Storage unavailable: {0}")]
    Unavailable(#[from] answer::Unanswered),

    /// A listing could not read part of what it walks — a directory, a directory entry or an
    /// entry's metadata — so what it would return is not every key under the prefix. A listing
    /// never answers in part. The message names no path, so an HTTP body built from it
    /// shows none; [`StorageError::operator_detail`] names the directory for logs and the CLI.
    #[error("Storage listing incomplete: a directory in the store could not be read ({kind})")]
    ListIncomplete {
        /// The directory or entry, relative to the store root (`.` for the root itself); for an
        /// object store, the prefix listed.
        dir: String,
        kind: std::io::ErrorKind,
        /// What an object store answered when its listing stopped before the last page; `None`
        /// for a local store, whose directories `dir` names.
        cause: Option<String>,
    },

    /// The store itself is not there to be read in full: its directory does not exist, is a
    /// dangling link, is not a directory, or cannot be examined. An operation that stands for
    /// "everything stored" (backup, migrate) refuses on it rather than take it for an empty
    /// store. The message names no path; [`StorageError::operator_detail`] does.
    #[error("Storage not found: the store directory is missing or not a directory ({kind})")]
    StoreAbsent {
        /// The store's path as configured.
        path: String,
        kind: std::io::ErrorKind,
    },
}

impl StorageError {
    /// The error as the operator reads it in a log or on the command line: for a listing that
    /// could not read part of the store, the directory and what to do about it. Not for an
    /// HTTP body, which names no path.
    pub fn operator_detail(&self) -> String {
        match self {
            StorageError::ListIncomplete {
                dir,
                cause: Some(cause),
                ..
            } => format!(
                "the listing of {dir} on the object store stopped before its last page \
                 ({cause}); nothing of that listing is used"
            ),
            StorageError::ListIncomplete { dir, kind, .. } => format!(
                "the store directory {dir} could not be read ({kind}); the whole store must be \
                 readable by the user the service runs as. If it is lost+found or another \
                 directory of the volume itself, move the store into a subdirectory of the volume"
            ),
            StorageError::StoreAbsent { path, kind } => format!(
                "the store {path} is missing or not a directory ({kind}); check storage.path and \
                 that its volume is mounted"
            ),
            other => other.to_string(),
        }
    }
}

pub type Result<T> = std::result::Result<T, StorageError>;

/// Registry prefix of a storage key, for metric labelling only
/// (`npm/lodash/metadata.json` → `npm`). Storage stays format-agnostic: this
/// reads the first path segment as an opaque label, with no registry-protocol
/// knowledge. Cardinality is bounded — an empty, oversized, or non-lowercase
/// first segment collapses to `other`, so a pathological key cannot explode the
/// label set.
fn registry_label(key: &str) -> &str {
    let segment = key.split('/').next().unwrap_or("");
    if !segment.is_empty() && segment.len() <= 16 && segment.bytes().all(|b| b.is_ascii_lowercase())
    {
        segment
    } else {
        "other"
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn integrity_violation(key: &str, expected: &str, actual: &str) -> StorageError {
    STORAGE_OPERATIONS
        .with_label_values(&["get", "integrity_fail"])
        .inc();
    tracing::error!(
        key = %key,
        expected = %expected,
        actual = %actual,
        "INTEGRITY VIOLATION: refusing to serve tampered artifact"
    );
    StorageError::IntegrityViolation
}

/// Whether another NORA server is running on this storage, as a maintenance command run
/// beside it can tell (#988). The command's deletions take its own publish locks, not the
/// server's, so they are not serialized with that server's publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerPresence {
    /// Another process holds a server's instance lock on this storage.
    Running,
    /// No other process holds one: no server is running, or only dead ones left their
    /// staging behind. A server that started without a staging directory holds none and
    /// reads as this too (its log says so at start).
    NotRunning,
    /// The backend cannot tell: an object store keeps no instance lock, and a local lock
    /// that cannot be tested says nothing either way.
    Unknown,
}

/// Outcome of [`Storage::repin`] — an operator integrity-recovery action (#601).
#[derive(Debug, PartialEq, Eq)]
pub enum RepinOutcome {
    /// The disk matched `expected` and the pin was updated from `old` to `new`.
    Updated { old: Option<String>, new: String },
    /// Dry run: the disk matched `expected` and the pin would change.
    WouldUpdate { old: Option<String>, new: String },
    /// The disk already matched `expected` and the pin already equalled it —
    /// nothing to do.
    AlreadyPinned { hash: String },
    /// Refused: the on-disk bytes hash to `disk`, not `expected`. The artifact
    /// is genuinely corrupt/tampered — re-pin cannot heal it; restore from
    /// backup. The pin is left unchanged.
    DiskMismatch { disk: String, expected: String },
}

/// Whether a store's conditional writes are known to hold: an object written only when none is
/// at its key, or only while the one there is at the version given, atomically against any other
/// writer, and an error — never a write — when the store cannot tell. Known for the local disk,
/// AWS S3 and Google Cloud Storage; any other store is `Unknown` with the reason, whatever a probe
/// of it shows: a probe passes on a healthy store and says nothing of the same store under a fault
/// (#1210).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalWrite {
    Known,
    Unknown(String),
}

/// What a create-if-absent ([`StorageBackend::put_if_absent`]) found at its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// Nothing was there: the object written is the one at the key.
    New,
    /// An object was there already, and was left as it is.
    Existing,
}

/// One stored state of an object, as its store names it: read with the bytes
/// ([`StorageBackend::get_versioned`]) and named by a later replace
/// ([`StorageBackend::put_if_match`]). It means something only to the store that gave it, so a
/// caller keeps it and hands it back, and cannot look inside. A store may name two states that
/// hold the same bytes alike.
#[derive(Debug, Clone)]
pub struct ObjectVersion(VersionForm);

#[derive(Debug, Clone)]
enum VersionForm {
    /// The `ETag` and the version an object store answered with: S3 compares the first, Google
    /// Cloud Storage the second (the generation).
    ObjectStore(object_store::UpdateVersion),
    /// The SHA-256 of the bytes on the local disk, computed from them and not taken from the pin.
    Local(String),
}

/// What a conditional replace ([`StorageBackend::put_if_match`]) left at its key.
#[derive(Debug, Clone)]
pub enum Replaced {
    /// The object is the data of this call, at this version.
    Done(ObjectVersion),
    /// The object is not the data of this call: it is at a version other than the one given, or
    /// absent. The write of this call may still have been made and then replaced by a later
    /// writer. While every writer of the key uses `put_if_match` no update is lost by that, since
    /// the later writer read this one's version; a plain `put` replaces without a read.
    Changed,
}

fn unsupported(key: &str, why: &str) -> StorageError {
    StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("{key}: {why}"),
    ))
}

/// A version handed to a store of another kind than the one that gave it.
fn foreign_version(key: &str) -> StorageError {
    StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("{key}: the version given is not one of this kind of store"),
    ))
}

/// Storage backend trait.
///
/// Every backend owns the SHA-256 integrity pin of the artifacts it stores and
/// keeps it beside the bytes — an NDJSON sidecar on the local filesystem,
/// user-defined object metadata on an object store. `sha256` arguments are
/// lowercase hex (64 chars).
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// Store `data` under `key`, pinned to `sha256`. Fails closed: a body whose
    /// pin cannot be recorded is reported as a failed write (#582/#604).
    async fn put(&self, key: &str, data: &[u8], sha256: &str) -> Result<()>;
    /// Whether the conditional writes of this store ([`put_if_absent`](Self::put_if_absent),
    /// [`put_if_match`](Self::put_if_match)) are known to hold ([`ConditionalWrite`]). A backend
    /// that does not say is `Unknown`.
    fn conditional_write(&self) -> ConditionalWrite {
        ConditionalWrite::Unknown(format!(
            "the {} store is not one whose conditional writes are known to hold",
            self.backend_name()
        ))
    }
    /// Store `data` under `key`, pinned to `sha256`, only if no object is at `key`: an existing
    /// object is left as it is ([`Created::Existing`]). Once `New` is returned the object is
    /// durable, as after [`sync_key`](Self::sync_key). A store without conditional writes
    /// refuses.
    async fn put_if_absent(&self, key: &str, _data: &[u8], _sha256: &str) -> Result<Created> {
        Err(unsupported(key, "this store has no conditional writes"))
    }
    /// The bytes, the recorded pin (`None`: open-world, as in [`get`](Self::get)) and the version
    /// of one stored state, from one read: the version a later
    /// [`put_if_match`](Self::put_if_match) names. It reads the key that
    /// [`put_if_absent`](Self::put_if_absent) and `put_if_match` write, and never falls back to an
    /// older encoding of it: a version of another physical object could not be replaced. A store
    /// without versions refuses.
    async fn get_versioned(&self, key: &str) -> Result<(Bytes, Option<String>, ObjectVersion)> {
        Err(unsupported(key, "this store has no object versions"))
    }
    /// Replace the object at `key` with `data`, pinned to `sha256`, only while it is at
    /// `version`. An absent object is [`Replaced::Changed`], and none is created. An object that is
    /// `data` already is [`Replaced::Done`], whatever its version: the request may have reached the
    /// store before, and writers of the same bytes are all `Done`. Once `Done` is returned the
    /// object is durable. After an error the caller cannot know whether the object was replaced,
    /// and must read it again. A store without conditional writes refuses, and writes nothing.
    async fn put_if_match(
        &self,
        key: &str,
        _data: &[u8],
        _sha256: &str,
        _version: &ObjectVersion,
    ) -> Result<Replaced> {
        Err(unsupported(key, "this store has no conditional writes"))
    }
    /// Store the file at `src` under `key`, pinned to `sha256`, only if no object is at `key`, as
    /// [`put_if_absent`](Self::put_if_absent) does: an object that is there is left as it is
    /// ([`Created::Existing`]) and no byte of `src` reaches it. Once `New` is returned the object
    /// is durable. The local disk links the file under its name and holds no copy in memory; any
    /// other store reads the file whole and creates the object from it. The caller removes `src`.
    async fn put_from_path_if_absent(
        &self,
        key: &str,
        src: &Path,
        sha256: &str,
    ) -> Result<Created> {
        let data = tokio::fs::read(src).await?;
        self.put_if_absent(key, &data, sha256).await
    }
    /// Make the object at `key`, as it is now, survive a power loss: on the local disk its data
    /// and every directory entry from it up to the store's root, which may have been written by
    /// another process that has not made them durable yet. A no-op where a write the store
    /// acknowledged is already durable (an object store).
    async fn sync_key(&self, _key: &str) -> Result<()> {
        Ok(())
    }
    /// Bytes plus the recorded pin, from ONE backend round-trip. `None` means
    /// the object carries no pin (open-world).
    async fn get(&self, key: &str) -> Result<(Bytes, Option<String>)>;
    /// The recorded pin for `key` without reading the bytes.
    async fn pin(&self, key: &str) -> Option<String>;
    async fn delete(&self, key: &str) -> Result<()>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>>;
    async fn stat(&self, key: &str) -> Option<FileMeta>;
    /// The size/mtime of exactly the object a listing names `key`, never of another physical
    /// object a read would fall back to (an object store's pre-#534 `_at_` copy). `None` when
    /// the store says it is absent or does not answer: for a caller that acts on an age, both
    /// mean the age is unknown. Backends without such a fallback answer as [`stat`](Self::stat).
    async fn stat_exact(&self, key: &str) -> Option<FileMeta> {
        self.stat(key).await
    }
    /// List keys under `prefix` together with their size/mtime.
    ///
    /// Returns the metadata the listing already carries instead of forcing a
    /// per-key `stat()` — an extra HEAD per key on S3 (#738). The default impl
    /// falls back to `list()` + per-key `stat()`, so backends that do not
    /// override stay correct; Local and S3 override to reuse the metadata the
    /// listing itself produces.
    async fn list_with_meta(&self, prefix: &str) -> Result<Vec<(String, FileMeta)>> {
        let keys = self.list(prefix).await?;
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(meta) = self.stat(&key).await {
                out.push((key, meta));
            }
        }
        Ok(out)
    }
    /// Every object under `prefix` with its size/mtime, each named by the key a read finds it
    /// under — for a caller that looks keys up in the listing rather than stat each one (#1172).
    /// Backends whose listing names are those keys use [`list_with_meta`](Self::list_with_meta).
    async fn list_with_meta_as_read(&self, prefix: &str) -> Result<ListedAsRead> {
        Ok(ListedAsRead {
            current: self.list_with_meta(prefix).await?,
            older: None,
        })
    }
    async fn health_check(&self) -> bool;
    /// Whether the store itself is there to be read in full, for an operation that stands for
    /// "everything stored" — a backup that replaces the last archive, a migration that fills a
    /// destination. The local backend requires its directory to exist and be a directory (a
    /// missing one, a dangling link, a file are refusals, not an empty store); backends
    /// whose listing already fails on a missing store (an object store's bucket) answer Ok.
    async fn require_present(&self) -> Result<()> {
        Ok(())
    }
    /// Total size of all stored artifacts in bytes
    async fn total_size(&self) -> u64;
    fn backend_name(&self) -> &'static str;
    /// Ask the store whether it answers, with one cheap request (the object store: the first
    /// page of its listing; the local disk: a write probe), and keep the outcome for
    /// `health_check`, so a probe never waits on the store. No-op for backends whose
    /// `health_check` asks the store itself.
    async fn refresh_reachability(&self) {}
    /// How long a read waits for the store's answer (`None`: as long as the client retries).
    /// No-op for backends that do not wait on a remote store (#1182).
    fn set_answer_timeout(&self, _limit: Option<std::time::Duration>) {}
    /// Refresh any cached size data. No-op for backends without caching. It may take as
    /// long as listing the whole store, and does not say whether the store answers.
    async fn refresh_total_size(&self) {}
    /// Housekeeping at server start, before serving. The local backend opens this
    /// instance's staging directory and removes what dead instances left there; a
    /// no-op for backends without local staging.
    async fn prepare(&self) {}
    /// Whether another server is running on this storage (#988). The local backend tests
    /// the instance lock each server holds on its staging directory from start to exit;
    /// backends without one cannot tell.
    async fn server_presence(&self) -> ServerPresence {
        ServerPresence::Unknown
    }
    /// Move or copy a file from `src` into storage under `key`, pinned to
    /// `sha256` when the caller computed one (streaming paths do; legacy
    /// callers that verified integrity separately pass `None`, leaving the
    /// object open-world).
    ///
    /// Local backend: atomic `rename`, with streaming copy fallback on EXDEV.
    /// Object store: multipart upload from file.
    /// The caller is responsible for deleting `src` on error.
    async fn put_from_path(&self, key: &str, src: &Path, sha256: Option<&str>) -> Result<()>;

    /// Server-side copy of `src` to `dst` inside the backend — the bytes never
    /// transit this process. `sha256` is the digest of the copied bytes when the
    /// caller knows it; otherwise `dst` inherits the pin of `src`, and a `src`
    /// without a pin leaves `dst` without one. An object store copies the
    /// source's attributes and cannot set others, so there `dst` always carries
    /// the pin of `src`: a digest given for an unpinned source is not recorded.
    ///
    /// Returns [`StorageError::NotFound`] when `src` does not exist; an existing
    /// `dst` is overwritten.
    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> Result<()>;

    /// Open an artifact for streaming read without loading it into memory (#580).
    ///
    /// Returns `(size_bytes, pin, reader)`. The caller converts the reader to a
    /// streaming HTTP response via `ReaderStream` + `Body::from_stream()`, and
    /// checks the pin as it streams.
    ///
    /// Local backend: `tokio::fs::File::open` + metadata.
    /// Object store: `object_store::get` → byte-stream wrapped in `StreamReader`.
    async fn get_reader(
        &self,
        key: &str,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)>;

    /// Stream the inclusive byte range `[start, end]` of an object, returning the object's
    /// total size, its pin and a reader over exactly those bytes — size, pin and bytes of one
    /// version, as [`get_reader`](Self::get_reader) returns them, so a caller can tell whether
    /// the range came from the version it described (#1153). The default reads from the start
    /// and discards the prefix; backends override with an efficient seek / ranged GET.
    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        use tokio::io::AsyncReadExt;
        let (size, pin, mut reader) = self.get_reader(key).await?;
        let mut to_skip = start;
        let mut buf = [0u8; 64 * 1024];
        while to_skip > 0 {
            let want = to_skip.min(buf.len() as u64) as usize;
            let n = reader.read(&mut buf[..want]).await?;
            if n == 0 {
                break;
            }
            to_skip -= n as u64;
        }
        let len = end.saturating_sub(start) + 1;
        Ok((size, pin, Box::pin(reader.take(len))))
    }
}

/// Storage wrapper for dynamic dispatch with integrity verification.
///
/// Owns key validation, metrics and the fail-closed verify gate; the pin itself
/// belongs to the backend, which stores it beside the bytes.
#[derive(Clone)]
pub struct Storage {
    inner: Arc<dyn StorageBackend>,
}

/// Counts a streamed pin mismatch in the integrity-failure metric, as a buffered read counts it
/// (registered with the verifying stream on the first storage built; GHSA-x5jx-6r5j-hjj9).
fn count_streamed_mismatch() {
    STORAGE_OPERATIONS
        .with_label_values(&["get", "integrity_fail"])
        .inc();
}

impl Storage {
    pub fn new_local(path: &str) -> Self {
        nora_registry::verified::on_streamed_mismatch(count_streamed_mismatch);
        Self {
            inner: Arc::new(LocalStorage::new(path)),
        }
    }

    pub fn new_s3(
        s3_url: &str,
        bucket: &str,
        region: &str,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        virtual_hosted: bool,
        roots: &[RootCertificate],
    ) -> Self {
        nora_registry::verified::on_streamed_mismatch(count_streamed_mismatch);
        Self {
            inner: Arc::new(ObjectStorage::new(
                s3_url,
                bucket,
                region,
                access_key,
                secret_key,
                virtual_hosted,
                roots,
            )),
        }
    }

    pub fn new_gcs(
        bucket: &str,
        service_account_path: Option<&str>,
        base_url: Option<&str>,
        roots: &[RootCertificate],
    ) -> Self {
        nora_registry::verified::on_streamed_mismatch(count_streamed_mismatch);
        Self {
            inner: Arc::new(ObjectStorage::new_gcs(
                bucket,
                service_account_path,
                base_url,
                roots,
            )),
        }
    }

    /// Test-only: wrap an arbitrary backend so unit tests can inject behaviour
    /// the real backends can't easily produce — e.g. a `stat`-failing backend
    /// driving GC's fail-closed "age unknown → keep and count" branch (#610).
    #[cfg(test)]
    pub(crate) fn from_backend(inner: Arc<dyn StorageBackend>) -> Self {
        nora_registry::verified::on_streamed_mismatch(count_streamed_mismatch);
        Self { inner }
    }

    /// Test-only: how many handles share this store. Every clone is one, so a task that may
    /// still write to the store is counted until it ends.
    #[cfg(test)]
    pub(crate) fn holders(&self) -> usize {
        Arc::strong_count(&self.inner)
    }

    pub async fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        validate_storage_key(key)?;
        // A buffered body can be large; hashing it inline would stall the tokio
        // worker for the hash duration, so the digest is computed on the
        // blocking pool. The backend records it together with the bytes, so a
        // completed `put()` is never readable-but-unpinned (#604).
        let buffered = data.to_vec();
        let hash = match tokio::task::spawn_blocking(move || sha256_hex(&buffered)).await {
            Ok(h) => h,
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["put", "error"])
                    .inc();
                tracing::error!(error = %e, key = %key, "hash task for put failed");
                return Err(StorageError::Io(std::io::Error::other(format!(
                    "hash task failed: {e}"
                ))));
            }
        };
        match self.inner.put(key, data, &hash).await {
            Ok(()) => {
                STORAGE_OPERATIONS.with_label_values(&["put", "ok"]).inc();
                Ok(())
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["put", "error"])
                    .inc();
                Err(e)
            }
        }
    }

    /// Buffered read through the fail-closed integrity gate, returning the bytes
    /// and the pin they were checked against (`None` = open-world key).
    async fn get_pinned(&self, key: &str) -> Result<(Bytes, Option<String>)> {
        validate_storage_key(key)?;
        let (data, pin) = match self.inner.get(key).await {
            Ok(v) => v,
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["get", "error"])
                    .inc();
                return Err(e);
            }
        };
        STORAGE_OPERATIONS.with_label_values(&["get", "ok"]).inc();
        Self::checked(key, data, pin).await
    }

    /// The fail-closed integrity gate of a buffered read: `data` is returned only if it hashes to
    /// `pin`, or if there is none (open-world key).
    async fn checked(
        key: &str,
        data: Bytes,
        pin: Option<String>,
    ) -> Result<(Bytes, Option<String>)> {
        let label = registry_label(key);
        STORAGE_GET_BYTES
            .with_label_values(&[label])
            .observe(data.len() as f64);

        let Some(expected) = pin else {
            return Ok((data, None));
        };

        // SHA-256 verification — offloaded from the tokio worker for the same
        // reason as `put`. The panic path is handled fail-closed below (#582).
        //
        // INVARIANT (#582): a *positive* verify result is NEVER cached — the
        // hash is recomputed on every read. Caching "verified" by mtime/size
        // would re-open the bypass #582 closed (bit-rot does not bump mtime; an
        // at-rest tamperer can forge it via `utimes`). The recompute is the
        // deliberate cost of fail-closed delivery; #602 instruments that cost
        // via STORAGE_VERIFY_DURATION_SECONDS rather than weakening the
        // guarantee.
        let bytes = data.clone();
        let verify_start = std::time::Instant::now();
        let outcome = tokio::task::spawn_blocking(move || sha256_hex(&bytes)).await;
        STORAGE_VERIFY_DURATION_SECONDS
            .with_label_values(&[label])
            .observe(verify_start.elapsed().as_secs_f64());
        match outcome {
            Ok(actual) if actual == expected => Ok((data, Some(expected))),
            // Genuine hash mismatch — tampering or at-rest corruption.
            // Fail-closed: never serve the tampered bytes (#582).
            Ok(actual) => Err(integrity_violation(key, &expected, &actual)),
            // Verification task itself panicked. We cannot prove the bytes are
            // intact, so fail closed too — a crashed verifier must not become an
            // integrity bypass (#582).
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["get", "verify_error"])
                    .inc();
                tracing::error!(
                    error = %e,
                    key = %key,
                    "hash verification task failed: refusing to serve unverified artifact"
                );
                Err(StorageError::IntegrityViolation)
            }
        }
    }

    pub async fn get(&self, key: &str) -> Result<Bytes> {
        // Validate locally as the first act, like every Storage wrapper method: a choke point
        // that does not depend on the transitive get_pinned() validation below surviving a future
        // refactor (trust-boundary invariant — mirrors get_verified).
        validate_storage_key(key)?;
        self.get_pinned(key).await.map(|(data, _)| data)
    }

    /// Buffered, integrity-gated read returning a compile-time integrity
    /// witness (typestate pilot — see [`crate::verified`]).
    ///
    /// Runs the same fail-closed gate as [`get`](Self::get): on tamper or a
    /// verify-task panic it returns [`StorageError::IntegrityViolation`] and
    /// yields no witness. It then reflects the outcome in the type:
    ///
    /// - a pin existed and the bytes matched it → [`GateOutcome::Verified`]
    ///   carrying a `Blob<Verified>` (a proof the bytes hash to the recorded
    ///   pin);
    /// - the object carries no pin (written before pins, or stored without a
    ///   digest) → [`GateOutcome::Unpinned`], so a caller cannot mistake the
    ///   open-world case for a verified read.
    ///
    /// [`GateOutcome::Verified`]: nora_registry::verified::GateOutcome::Verified
    /// [`GateOutcome::Unpinned`]: nora_registry::verified::GateOutcome::Unpinned
    ///
    /// The witness is minted by the sound smart-constructor
    /// [`Blob::<Verified>::verify`](nora_registry::verified::Blob::verify), which
    /// re-hashes the bytes — one extra SHA-256 over [`get`] on the pinned path.
    /// The pilot accepts that cost to keep the witness sound-by-construction
    /// without duplicating the security-critical gate; folding the witness into
    /// `get` so the hash runs once is the rollout step.
    pub async fn get_verified(&self, key: &str) -> Result<nora_registry::verified::GateOutcome> {
        // Validate locally as the first act, like every Storage wrapper method:
        // a choke point that does not depend on the transitive get() validation
        // below surviving a future refactor (trust-boundary invariant).
        validate_storage_key(key)?;
        use nora_registry::verified::{Blob, GateOutcome};
        // Reuse the fail-closed gate: it returns Ok only after a digest match or
        // on the open-world / no-pin branch.
        let (data, pin) = self.get_pinned(key).await?;
        match pin {
            Some(pin) => match Blob::verify(data, &pin) {
                Ok(blob) => Ok(GateOutcome::Verified(blob)),
                // The gate already verified these bytes against the same pin, so
                // a mismatch here is unreachable in practice; treat it as a
                // tamper signal and fail closed rather than downgrade.
                Err(_) => Err(StorageError::IntegrityViolation),
            },
            None => Ok(GateOutcome::Unpinned(Blob::raw(data))),
        }
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        validate_storage_key(key)?;
        match self.inner.delete(key).await {
            Ok(()) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["delete", "ok"])
                    .inc();
                Ok(())
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["delete", "error"])
                    .inc();
                Err(e)
            }
        }
    }

    pub async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        // Empty prefix is valid for listing all
        if !prefix.is_empty() {
            validate_storage_key(listing_key(prefix))?;
        }
        let keys = match self.inner.list(prefix).await {
            Ok(keys) => {
                STORAGE_OPERATIONS.with_label_values(&["list", "ok"]).inc();
                keys
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["list", "error"])
                    .inc();
                return Err(e);
            }
        };
        Ok(keys
            .into_iter()
            .filter(|k| !k.starts_with(".nora-"))
            .collect())
    }

    /// Internal (`.nora-`) keys under `prefix` — exactly what [`list`](Self::list) hides
    /// from every registry walk. For walks over internal state such as npm cache
    /// provenance (#1055).
    pub async fn list_internal(&self, prefix: &str) -> Result<Vec<String>> {
        validate_storage_key(listing_key(prefix))?;
        let keys = match self.inner.list(prefix).await {
            Ok(keys) => {
                STORAGE_OPERATIONS.with_label_values(&["list", "ok"]).inc();
                keys
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["list", "error"])
                    .inc();
                return Err(e);
            }
        };
        Ok(keys
            .into_iter()
            .filter(|k| k.starts_with(".nora-"))
            .collect())
    }

    /// List keys under `prefix` with their size/mtime, applying the same
    /// `.nora-` internal-file filter as [`list`]. Backends carry the metadata
    /// from the listing itself, avoiding a per-key `stat()` (#738).
    pub async fn list_with_meta(&self, prefix: &str) -> Result<Vec<(String, FileMeta)>> {
        if !prefix.is_empty() {
            validate_storage_key(listing_key(prefix))?;
        }
        let entries = match self.inner.list_with_meta(prefix).await {
            Ok(entries) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["list_with_meta", "ok"])
                    .inc();
                entries
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["list_with_meta", "error"])
                    .inc();
                return Err(e);
            }
        };
        Ok(entries
            .into_iter()
            .filter(|(k, _)| !k.starts_with(".nora-"))
            .collect())
    }

    /// Every object under `prefix`, named by the key a read finds it under, see
    /// [`StorageBackend::list_with_meta_as_read`], with the `.nora-` filter of
    /// [`list`](Self::list). Each listing the store does counts as one `list_with_meta`.
    pub async fn list_with_meta_as_read(&self, prefix: &str) -> Result<ListedAsRead> {
        if !prefix.is_empty() {
            validate_storage_key(listing_key(prefix))?;
        }
        let listed = match self.inner.list_with_meta_as_read(prefix).await {
            Ok(listed) => listed,
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["list_with_meta", "error"])
                    .inc();
                return Err(e);
            }
        };
        let listings = if listed.older.is_some() { 2 } else { 1 };
        STORAGE_OPERATIONS
            .with_label_values(&["list_with_meta", "ok"])
            .inc_by(listings);
        let visible = |entries: Vec<(String, FileMeta)>| -> Vec<(String, FileMeta)> {
            entries
                .into_iter()
                .filter(|(k, _)| !k.starts_with(".nora-"))
                .collect()
        };
        Ok(ListedAsRead {
            current: visible(listed.current),
            older: listed.older.map(visible),
        })
    }

    pub async fn stat(&self, key: &str) -> Option<FileMeta> {
        if validate_storage_key(key).is_err() {
            return None;
        }
        let meta = self.inner.stat(key).await;
        // `status` distinguishes a found object from an absent one: the backend
        // collapses "not there" and "call failed" into `None`, so labelling a miss
        // as `error` would poison error-rate alerting with ordinary 404s.
        STORAGE_OPERATIONS
            .with_label_values(&["stat", if meta.is_some() { "ok" } else { "miss" }])
            .inc();
        meta
    }

    /// The size/mtime of exactly the listed object `key`, see [`StorageBackend::stat_exact`].
    /// A modification time of 0 is no time: S3's client puts the Unix epoch in place of a
    /// `Last-Modified` the answer lacks, so such an answer is `None`, as an unanswered one.
    pub async fn stat_exact(&self, key: &str) -> Option<FileMeta> {
        if validate_storage_key(key).is_err() {
            return None;
        }
        let meta = self.inner.stat_exact(key).await.filter(|m| m.modified > 0);
        STORAGE_OPERATIONS
            .with_label_values(&["stat", if meta.is_some() { "ok" } else { "miss" }])
            .inc();
        meta
    }

    /// Startup housekeeping, see [`StorageBackend::prepare`].
    pub async fn prepare(&self) {
        self.inner.prepare().await
    }

    /// Whether another server is running on this storage, see
    /// [`StorageBackend::server_presence`].
    pub async fn server_presence(&self) -> ServerPresence {
        self.inner.server_presence().await
    }

    pub async fn health_check(&self) -> bool {
        self.inner.health_check().await
    }

    pub async fn total_size(&self) -> u64 {
        self.inner.total_size().await
    }

    pub fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    /// The store is there to be read in full, see [`StorageBackend::require_present`].
    pub async fn require_present(&self) -> Result<()> {
        self.inner.require_present().await
    }

    /// The recorded SHA-256 pin for a storage key, or `None` when the object
    /// carries no pin (written before pins, or stored without a digest).
    pub async fn pin(&self, key: &str) -> Option<String> {
        if validate_storage_key(key).is_err() {
            return None;
        }
        let pin = self.inner.pin(key).await;
        // `miss` is the open-world case (no pin recorded) as well as an absent key —
        // the backend cannot tell them apart, and neither is an error.
        STORAGE_OPERATIONS
            .with_label_values(&["pin", if pin.is_some() { "ok" } else { "miss" }])
            .inc();
        pin
    }

    /// Operator recovery for an artifact whose hash pin no longer matches its
    /// stored bytes (#601). Reads the raw bytes *bypassing* verification — the
    /// whole point, since [`Storage::get`] fails closed on the very mismatch we
    /// are recovering from — and updates the pin to `expected` **only if the
    /// stored bytes already hash to `expected`**.
    ///
    /// `expected` is the SHA-256 the operator independently knows to be
    /// canonical for this key (from a CI manifest, upstream checksum, lockfile,
    /// …). Requiring it is the security guard that keeps this from becoming an
    /// integrity bypass: a plain "recompute the hash from disk" would let
    /// corrupted or tampered bytes silently re-bless themselves, re-opening the
    /// hole #582 closed. By demanding `disk == expected`, re-pin can only ever
    /// set the pin to a hash the stored bytes *already* have **and** the
    /// operator has vouched for. If the bytes are genuinely corrupt
    /// (`disk != expected`) it refuses — re-pin cannot heal corruption; the
    /// operator must restore from backup first.
    ///
    /// `apply == false` is a dry run (computes and compares, writes nothing).
    /// A pin travels with the bytes, and object metadata cannot be changed
    /// without re-writing the object, so applying a re-pin rewrites the
    /// artifact: the file and its sidecar entry on the local backend, the whole
    /// object on an object store.
    pub async fn repin(&self, key: &str, expected: &str, apply: bool) -> Result<RepinOutcome> {
        validate_storage_key(key)?;
        let expected = expected.to_ascii_lowercase();
        // Raw read — deliberately bypasses `Storage::get()`'s verification,
        // which would fail closed on the mismatch we are recovering from.
        let (data, old) = self.inner.get(key).await?;
        let disk = sha256_hex(&data);
        if disk != expected {
            // The stored bytes are not the ones the operator vouched for —
            // genuine corruption/tampering. Re-pin must NOT bless them.
            return Ok(RepinOutcome::DiskMismatch { disk, expected });
        }
        if old.as_deref() == Some(expected.as_str()) {
            return Ok(RepinOutcome::AlreadyPinned { hash: expected });
        }
        if !apply {
            return Ok(RepinOutcome::WouldUpdate { old, new: expected });
        }
        self.inner.put(key, &data, &expected).await?;
        Ok(RepinOutcome::Updated { old, new: expected })
    }

    /// See [`StorageBackend::set_answer_timeout`].
    pub fn set_answer_timeout(&self, limit: Option<std::time::Duration>) {
        self.inner.set_answer_timeout(limit);
    }

    /// See [`StorageBackend::refresh_reachability`].
    pub async fn refresh_reachability(&self) {
        self.inner.refresh_reachability().await;
    }

    /// Recount the size `total_size` serves, walking the whole store.
    pub async fn refresh_total_size_cache(&self) {
        self.inner.refresh_total_size().await;
    }

    /// Move or copy a file from `src` into storage under `key`.
    ///
    /// When `sha256` is `Some`, the backend pins the object to that digest
    /// without re-reading the file — used by streaming paths where the hash was
    /// computed incrementally (#580). When it is `None` the object is stored
    /// unpinned (legacy behaviour for callers that verified integrity
    /// separately).
    pub async fn put_from_path(&self, key: &str, src: &Path, sha256: Option<&str>) -> Result<()> {
        validate_storage_key(key)?;
        let sha256 = sha256.map(str::to_ascii_lowercase);
        match self.inner.put_from_path(key, src, sha256.as_deref()).await {
            Ok(()) => {
                STORAGE_OPERATIONS.with_label_values(&["put", "ok"]).inc();
                Ok(())
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["put", "error"])
                    .inc();
                Err(e)
            }
        }
    }

    /// Whether the store's conditional writes are known to hold ([`ConditionalWrite`]).
    pub fn conditional_write(&self) -> ConditionalWrite {
        self.inner.conditional_write()
    }

    /// Store `data` under `key` only if no object is there ([`StorageBackend::put_if_absent`]),
    /// pinned to its SHA-256.
    pub async fn put_if_absent(&self, key: &str, data: &[u8]) -> Result<Created> {
        validate_storage_key(key)?;
        let hash = sha256_hex(data);
        let result = self.inner.put_if_absent(key, data, &hash).await;
        let outcome = if result.is_ok() { "ok" } else { "error" };
        STORAGE_OPERATIONS
            .with_label_values(&["put", outcome])
            .inc();
        result
    }

    /// The object and the version that a later [`put_if_match`](Self::put_if_match) names
    /// ([`StorageBackend::get_versioned`]), through the integrity gate of [`get`](Self::get): bytes
    /// that do not match their pin are not returned, so a caller cannot store them again under a
    /// pin that does.
    pub async fn get_versioned(&self, key: &str) -> Result<(Bytes, ObjectVersion)> {
        validate_storage_key(key)?;
        let result = self.inner.get_versioned(key).await;
        let outcome = if result.is_ok() { "ok" } else { "error" };
        STORAGE_OPERATIONS
            .with_label_values(&["get", outcome])
            .inc();
        let (data, pin, version) = result?;
        let (data, _) = Self::checked(key, data, pin).await?;
        Ok((data, version))
    }

    /// Replace the object at `key` with `data`, pinned to its SHA-256, only while it is at
    /// `version` ([`StorageBackend::put_if_match`]).
    pub async fn put_if_match(
        &self,
        key: &str,
        data: &[u8],
        version: &ObjectVersion,
    ) -> Result<Replaced> {
        validate_storage_key(key)?;
        let hash = sha256_hex(data);
        let result = self.inner.put_if_match(key, data, &hash, version).await;
        let outcome = if result.is_ok() { "ok" } else { "error" };
        STORAGE_OPERATIONS
            .with_label_values(&["put", outcome])
            .inc();
        result
    }

    /// Store the file at `src` under `key` only if no object is there
    /// ([`StorageBackend::put_from_path_if_absent`]), pinned to `expected`: the file's SHA-256,
    /// computed as it was staged.
    pub async fn put_from_path_if_absent(
        &self,
        key: &str,
        src: &Path,
        expected: &str,
    ) -> Result<Created> {
        validate_storage_key(key)?;
        let expected = expected.to_ascii_lowercase();
        let result = self
            .inner
            .put_from_path_if_absent(key, src, &expected)
            .await;
        let outcome = if result.is_ok() { "ok" } else { "error" };
        STORAGE_OPERATIONS
            .with_label_values(&["put", outcome])
            .inc();
        result
    }

    /// Make the object at `key` durable as it is now ([`StorageBackend::sync_key`]).
    pub async fn sync_key(&self, key: &str) -> Result<()> {
        validate_storage_key(key)?;
        self.inner.sync_key(key).await
    }

    /// Server-side copy of `src` to `dst` (see [`StorageBackend::copy`]).
    ///
    /// `sha256` is the lowercase hex digest of the copied bytes; when present it
    /// pins `dst` without reading the object back. When it is `None`, `dst`
    /// inherits the pin of `src` if `src` carries one, and otherwise stays
    /// open-world — as [`put_from_path`](Self::put_from_path) does.
    pub async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> Result<()> {
        validate_storage_key(src)?;
        validate_storage_key(dst)?;
        let sha256 = sha256.map(str::to_ascii_lowercase);
        match self.inner.copy(src, dst, sha256.as_deref()).await {
            Ok(()) => {
                STORAGE_OPERATIONS.with_label_values(&["copy", "ok"]).inc();
                Ok(())
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["copy", "error"])
                    .inc();
                Err(e)
            }
        }
    }

    /// Open an artifact for streaming read without loading it into memory (#580).
    ///
    /// Returns `(size_bytes, pin, reader)`. The bytes are NOT verified here —
    /// streaming prevents a full-body hash before the first frame — so callers
    /// hash the stream and check it against `pin` at EOF (see raw's
    /// `verify_while_streaming`), or rely on a content-addressed digest.
    pub async fn get_reader(
        &self,
        key: &str,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        validate_storage_key(key)?;
        match self.inner.get_reader(key).await {
            Ok(reader) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["get_reader", "ok"])
                    .inc();
                Ok(reader)
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["get_reader", "error"])
                    .inc();
                Err(e)
            }
        }
    }

    /// Stream the inclusive byte range `[start, end]` of an object (see the trait method).
    pub async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        validate_storage_key(key)?;
        match self.inner.get_range(key, start, end).await {
            Ok(r) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["get_range", "ok"])
                    .inc();
                Ok(r)
            }
            Err(e) => {
                STORAGE_OPERATIONS
                    .with_label_values(&["get_range", "error"])
                    .inc();
                Err(e)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::TempDir;

    /// The GCS wrapper constructs without credentials or network.
    #[test]
    fn test_new_gcs_wrapper() {
        let storage = Storage::new_gcs("test-bucket", None, Some("http://localhost:4443"), &[]);
        assert_eq!(storage.backend_name(), "gcs");
    }

    /// Wait until the pin record from `put()` is visible. Since #604 `put()`
    /// awaits the pin, so this returns on the first poll; kept for robustness.
    async fn await_pin(storage: &Storage, key: &str) {
        for _ in 0..200 {
            if storage.pin(key).await.is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("pin for {key} was never recorded");
    }

    fn object_storage() -> (Arc<ObjectStorage>, Storage) {
        let backend = Arc::new(ObjectStorage::in_memory());
        let storage = Storage::from_backend(backend.clone());
        (backend, storage)
    }

    /// The local disk under `dir`, and an object store taken for one whose conditional writes hold.
    fn stores_with_conditional_writes(dir: &TempDir) -> [(&'static str, Storage); 2] {
        let object = ObjectStorage::in_memory().with_conditional_write(ConditionalWrite::Known);
        [
            (
                "local",
                Storage::new_local(dir.path().join("s").to_str().unwrap()),
            ),
            ("object", Storage::from_backend(Arc::new(object))),
        ]
    }

    fn done(replaced: Result<Replaced>) -> ObjectVersion {
        match replaced {
            Ok(Replaced::Done(version)) => version,
            other => panic!("not done: {other:?}"),
        }
    }

    /// The object at `key` is `bytes`, and its pin is theirs.
    async fn holds(storage: &Storage, key: &str, bytes: &[u8], name: &str) {
        use nora_registry::verified::GateOutcome;
        assert_eq!(&storage.get(key).await.unwrap()[..], bytes, "{name}");
        assert_eq!(storage.pin(key).await, Some(sha256_hex(bytes)), "{name}");
        assert!(
            matches!(
                storage.get_verified(key).await,
                Ok(GateOutcome::Verified(_))
            ),
            "{name}"
        );
    }

    #[tokio::test]
    async fn a_replace_at_the_version_read_is_done_and_the_next_read_gives_the_new_bytes() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            let key = "npm/@scope/k";
            storage.put(key, b"old").await.unwrap();
            let (read, version) = storage.get_versioned(key).await.unwrap();
            assert_eq!(&read[..], b"old", "{name}");
            done(storage.put_if_match(key, b"new", &version).await);
            holds(&storage, key, b"new", name).await;
        }
    }

    #[tokio::test]
    async fn a_replace_at_an_old_version_leaves_the_bytes_and_the_pin() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            storage.put("raw/k", b"first").await.unwrap();
            let (_, old) = storage.get_versioned("raw/k").await.unwrap();
            storage.put("raw/k", b"second").await.unwrap();
            let replaced = storage.put_if_match("raw/k", b"third", &old).await;
            assert!(
                matches!(replaced, Ok(Replaced::Changed)),
                "{name}: {replaced:?}"
            );
            holds(&storage, "raw/k", b"second", name).await;
        }
    }

    #[tokio::test]
    async fn a_replace_of_an_absent_key_creates_nothing() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            storage.put("raw/k", b"old").await.unwrap();
            let (_, version) = storage.get_versioned("raw/k").await.unwrap();
            storage.delete("raw/k").await.unwrap();
            for key in ["raw/k", "raw/never/stored"] {
                let replaced = storage.put_if_match(key, b"new", &version).await;
                assert!(
                    matches!(replaced, Ok(Replaced::Changed)),
                    "{name}: {replaced:?}"
                );
            }
            assert_eq!(
                storage.list("").await.unwrap(),
                Vec::<String>::new(),
                "{name}"
            );
            assert!(
                matches!(
                    storage.get_versioned("raw/k").await,
                    Err(StorageError::NotFound)
                ),
                "{name}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn of_many_replaces_at_once_with_one_version_exactly_one_is_done() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            for round in 0..8 {
                let key = format!("raw/{round}");
                storage.put(&key, b"old").await.unwrap();
                let (_, version) = storage.get_versioned(&key).await.unwrap();
                let writers: Vec<_> = (0..8)
                    .map(|n| {
                        let (storage, key, version) =
                            (storage.clone(), key.clone(), version.clone());
                        tokio::spawn(async move {
                            let body = format!("writer {n}");
                            storage.put_if_match(&key, body.as_bytes(), &version).await
                        })
                    })
                    .collect();
                let mut winners = Vec::new();
                for (n, writer) in writers.into_iter().enumerate() {
                    match writer.await.unwrap() {
                        Ok(Replaced::Done(_)) => winners.push(n),
                        Ok(Replaced::Changed) => {}
                        Err(e) => panic!("{name}: writer {n}: {e}"),
                    }
                }
                assert_eq!(winners.len(), 1, "{name}: {winners:?}");
                let body = format!("writer {}", winners[0]);
                holds(&storage, &key, body.as_bytes(), name).await;
            }
        }
    }

    #[tokio::test]
    async fn the_version_in_done_names_the_new_state() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            storage.put("raw/k", b"first").await.unwrap();
            let (_, first) = storage.get_versioned("raw/k").await.unwrap();
            let second = done(storage.put_if_match("raw/k", b"second", &first).await);
            let replaced = storage.put_if_match("raw/k", b"late", &first).await;
            assert!(
                matches!(replaced, Ok(Replaced::Changed)),
                "{name}: {replaced:?}"
            );
            done(storage.put_if_match("raw/k", b"third", &second).await);
            holds(&storage, "raw/k", b"third", name).await;
        }
    }

    #[tokio::test]
    async fn a_replace_with_the_bytes_already_there_is_done_at_any_version() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            storage.put("raw/k", b"first").await.unwrap();
            let (_, old) = storage.get_versioned("raw/k").await.unwrap();
            storage.put("raw/k", b"second").await.unwrap();
            let now = done(storage.put_if_match("raw/k", b"second", &old).await);
            holds(&storage, "raw/k", b"second", name).await;
            done(storage.put_if_match("raw/k", b"third", &now).await);
        }
    }

    #[tokio::test]
    async fn a_versioned_read_refuses_bytes_that_do_not_match_their_pin() {
        let dir = TempDir::new().unwrap();
        for (name, storage) in stores_with_conditional_writes(&dir) {
            let of_other_bytes = sha256_hex(b"other");
            storage
                .inner
                .put("raw/k", b"tampered", &of_other_bytes)
                .await
                .unwrap();
            assert!(
                matches!(
                    storage.get_versioned("raw/k").await,
                    Err(StorageError::IntegrityViolation)
                ),
                "{name}"
            );

            let src = dir.path().join("unpinned");
            std::fs::write(&src, b"unpinned").unwrap();
            storage.put_from_path("raw/u", &src, None).await.unwrap();
            let (read, version) = storage.get_versioned("raw/u").await.unwrap();
            assert_eq!(&read[..], b"unpinned", "{name}");
            done(storage.put_if_match("raw/u", b"pinned", &version).await);
            holds(&storage, "raw/u", b"pinned", name).await;
        }
    }

    #[tokio::test]
    async fn a_version_of_another_kind_of_store_is_an_error_and_replaces_nothing() {
        let dir = TempDir::new().unwrap();
        let [(_, local), (_, object)] = stores_with_conditional_writes(&dir);
        for storage in [&local, &object] {
            storage.put("raw/k", b"old").await.unwrap();
        }
        let (_, of_local) = local.get_versioned("raw/k").await.unwrap();
        let (_, of_object) = object.get_versioned("raw/k").await.unwrap();
        for (name, storage, foreign) in [
            ("local", &local, &of_object),
            ("object", &object, &of_local),
        ] {
            let replaced = storage.put_if_match("raw/k", b"new", foreign).await;
            assert!(
                matches!(&replaced, Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput),
                "{name}: {replaced:?}"
            );
            holds(storage, "raw/k", b"old", name).await;
        }
    }

    /// A key is an object, never a directory: every read, copy and delete of a key that only
    /// prefixes other keys (`raw/dir`, the registry root `raw`), that a delete left behind as
    /// an empty directory (`raw/e`), or that runs through a stored file (`raw/file.txt/x`)
    /// answers as for a key that was never stored, on both backends. On the local backend
    /// these are directories or ENOTDIR paths on disk, and must not pass for objects.
    #[tokio::test]
    async fn a_key_that_is_only_a_directory_is_a_missing_key() {
        fn outcome<T>(r: &Result<T>) -> String {
            match r {
                Ok(_) => "ok".into(),
                Err(StorageError::NotFound) => "not found".into(),
                Err(e) => format!("error: {e}"),
            }
        }
        let dir = TempDir::new().unwrap();
        let local = Storage::new_local(dir.path().to_str().unwrap());
        let (_, object) = object_storage();
        for (backend, storage) in [("local", &local), ("object", &object)] {
            storage.put("raw/dir/f.txt", b"hello").await.unwrap();
            storage.put("raw/file.txt", b"x").await.unwrap();
            storage.put("raw/e/f.txt", b"x").await.unwrap();
            storage.delete("raw/e/f.txt").await.unwrap();
            for (key, missing) in [
                ("raw/dir", "raw/none"),
                ("raw", "none"),
                ("raw/e", "raw/none"),
                ("raw/file.txt/x", "raw/none/x"),
            ] {
                let ctx = format!("{backend} {key}");
                assert!(storage.stat(missing).await.is_none(), "{ctx}");
                assert!(storage.stat(key).await.is_none(), "{ctx} stat");
                assert_eq!(
                    outcome(&storage.get(key).await),
                    outcome(&storage.get(missing).await),
                    "{ctx} get"
                );
                assert_eq!(
                    outcome(&storage.get_reader(key).await),
                    outcome(&storage.get_reader(missing).await),
                    "{ctx} get_reader"
                );
                assert_eq!(
                    outcome(&storage.get_range(key, 0, 9).await),
                    outcome(&storage.get_range(missing, 0, 9).await),
                    "{ctx} get_range"
                );
                assert_eq!(
                    outcome(&storage.copy(key, "raw/copy-a", None).await),
                    outcome(&storage.copy(missing, "raw/copy-b", None).await),
                    "{ctx} copy"
                );
                assert_eq!(
                    outcome(&storage.delete(key).await),
                    outcome(&storage.delete(missing).await),
                    "{ctx} delete"
                );
            }
            assert_eq!(&storage.get("raw/dir/f.txt").await.unwrap()[..], b"hello");
            assert_eq!(&storage.get("raw/file.txt").await.unwrap()[..], b"x");
        }
    }

    /// a key whose path runs through a stored file is missing at any depth below
    /// it, not only directly under it.
    #[tokio::test]
    async fn a_key_any_depth_under_a_file_is_missing() {
        let dir = TempDir::new().unwrap();
        let local = Storage::new_local(dir.path().to_str().unwrap());
        local.put("raw/file.txt", b"x").await.unwrap();
        for key in ["raw/file.txt/a/b", "raw/file.txt/a/b/c"] {
            assert!(
                matches!(local.get(key).await, Err(StorageError::NotFound)),
                "{key} get"
            );
            assert!(
                matches!(local.get_reader(key).await, Err(StorageError::NotFound)),
                "{key} get_reader"
            );
            assert!(
                matches!(
                    local.get_range(key, 0, 9).await,
                    Err(StorageError::NotFound)
                ),
                "{key} get_range"
            );
        }
    }

    /// Regression for #604: `put()` must record the hash-pin BEFORE it returns,
    /// so there is no window where a completed put leaves the artifact readable
    /// but unpinned (which a later `get()` would serve unverified). Exercises
    /// the real call path `Storage::put()` → `pin()` — the pin is
    /// observable synchronously, with no polling.
    #[tokio::test]
    async fn put_records_pin_before_returning() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());

        storage.put("raw/x/app.bin", b"payload").await.unwrap();

        assert!(
            storage.pin("raw/x/app.bin").await.is_some(),
            "put() must record the hash-pin before returning (#604)"
        );
        // And the recorded pin must match the bytes (a subsequent get verifies).
        assert_eq!(&storage.get("raw/x/app.bin").await.unwrap()[..], b"payload");
    }

    /// A cross-repo copy must land the same bytes AND arrive pinned, so the
    /// destination is served verified rather than open-world.
    #[tokio::test]
    async fn copy_duplicates_bytes_and_pins_destination() {
        use nora_registry::verified::GateOutcome;

        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let hash = hex::encode(Sha256::digest(b"layer"));

        storage.put("docker/src/blobs/x", b"layer").await.unwrap();
        storage
            .copy("docker/src/blobs/x", "docker/dst/blobs/x", Some(&hash))
            .await
            .unwrap();

        assert_eq!(
            &storage.get("docker/dst/blobs/x").await.unwrap()[..],
            b"layer"
        );
        assert_eq!(
            storage.pin("docker/dst/blobs/x").await.as_deref(),
            Some(hash.as_str())
        );
        assert!(matches!(
            storage.get_verified("docker/dst/blobs/x").await.unwrap(),
            GateOutcome::Verified(_)
        ));
    }

    #[tokio::test]
    async fn copy_missing_source_is_not_found() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());

        assert!(matches!(
            storage
                .copy("docker/src/blobs/gone", "docker/dst/blobs/gone", None)
                .await,
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn registry_label_extracts_prefix_and_bounds_cardinality() {
        assert_eq!(registry_label("npm/lodash/metadata.json"), "npm");
        assert_eq!(
            registry_label("docker/library/nginx/blobs/sha256:ab"),
            "docker"
        );
        assert_eq!(registry_label("raw/x/app.bin"), "raw");
        // Defensive collapses to "other" — never an unbounded label.
        assert_eq!(registry_label(""), "other");
        assert_eq!(registry_label("/leading-slash"), "other");
        assert_eq!(registry_label("UPPER/x"), "other");
        assert_eq!(registry_label("averylongsegmentname/x"), "other"); // >16 chars
                                                                       // Filter is strictly [a-z] — digits/hyphens collapse to "other" so a
                                                                       // future "allow [a-z0-9]" change can't silently explode cardinality.
        assert_eq!(registry_label("v2/x"), "other");
        assert_eq!(registry_label("a-b/x"), "other");
        assert_eq!(registry_label("npm"), "npm"); // no slash, whole key is prefix
    }

    /// #602: a buffered `get()` of a pinned artifact records both the body-size
    /// and the verify-duration histograms (the data that decides whether the
    /// hash-on-read cost warrants a fix). Exercises the real `Storage::get()`.
    #[tokio::test]
    async fn get_observes_size_and_verify_duration_metrics() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let key = "raw/metrics/app.bin";
        storage.put(key, b"observe-me").await.unwrap();

        let bytes_before = STORAGE_GET_BYTES
            .with_label_values(&["raw"])
            .get_sample_count();
        let verify_before = STORAGE_VERIFY_DURATION_SECONDS
            .with_label_values(&["raw"])
            .get_sample_count();

        let data = storage.get(key).await.unwrap();
        assert_eq!(&data[..], b"observe-me");

        // `>=` not `==`: these are global metrics and other tests share the
        // `raw` label under parallel execution; our get() contributes at least
        // one observation to each.
        assert!(
            STORAGE_GET_BYTES
                .with_label_values(&["raw"])
                .get_sample_count()
                >= bytes_before + 1,
            "get() must observe the body size"
        );
        assert!(
            STORAGE_VERIFY_DURATION_SECONDS
                .with_label_values(&["raw"])
                .get_sample_count()
                >= verify_before + 1,
            "get() of a pinned key must observe the verify duration"
        );
    }

    /// Regression for #604: the streaming write path `put_from_path()` — the one
    /// that handles Docker blobs — must record its pin BEFORE returning, so the
    /// pin is observable the moment the call completes. Exercises the real call
    /// path.
    #[tokio::test]
    async fn put_from_path_records_pin_before_returning() {
        use sha2::{Digest, Sha256};
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().join("store").to_str().unwrap());

        let src = dir.path().join("incoming.bin");
        std::fs::write(&src, b"streamed-bytes").unwrap();
        let sha = hex::encode(Sha256::digest(b"streamed-bytes"));

        let key = "docker/x/blobs/sha256:abc";
        storage.put_from_path(key, &src, Some(&sha)).await.unwrap();

        assert_eq!(
            storage.pin(key).await.as_deref(),
            Some(sha.as_str()),
            "put_from_path must record the hash-pin before returning (#604)"
        );
    }

    /// #1154: after a write, a key's pin is the digest the write gave; a copy without one
    /// carries the source's pin, or none — never the pin of the bytes it replaced. Both
    /// backends agree, and a write that changes no pin appends nothing to the pin file.
    #[tokio::test]
    async fn a_write_without_a_digest_leaves_no_pin_of_the_bytes_it_replaced() {
        use sha2::{Digest, Sha256};
        let sha = |b: &[u8]| hex::encode(Sha256::digest(b));
        let dir = TempDir::new().unwrap();
        let store = dir.path().join("store");
        let local = Storage::new_local(store.to_str().unwrap());
        let (_, object) = object_storage();
        let pin_lines = || {
            std::fs::read_to_string(store.join(".nora-pins.ndjson"))
                .map(|s| s.lines().count())
                .unwrap_or(0)
        };
        for (backend, storage) in [("local", &local), ("object", &object)] {
            let src = |name: &str, bytes: &[u8]| {
                let path = dir.path().join(format!("{backend}-{name}"));
                std::fs::write(&path, bytes).unwrap();
                path
            };
            // P1, P2: a pinned key written again without a digest is unpinned.
            storage
                .put_from_path("raw/p", &src("p1", b"v1"), Some(&sha(b"v1")))
                .await
                .unwrap();
            assert_eq!(storage.pin("raw/p").await, Some(sha(b"v1")), "{backend} P1");
            storage
                .put_from_path("raw/p", &src("p2", b"v2"), None)
                .await
                .unwrap();
            assert_eq!(storage.pin("raw/p").await, None, "{backend} P2");
            assert_eq!(
                &storage.get("raw/p").await.unwrap()[..],
                b"v2",
                "{backend} P2"
            );
            // P3: a key without a pin written without a digest stays without one.
            let before = pin_lines();
            storage
                .put_from_path("raw/q", &src("p3", b"q"), None)
                .await
                .unwrap();
            assert_eq!(storage.pin("raw/q").await, None, "{backend} P3");
            assert_eq!(pin_lines(), before, "{backend} P3: nothing appended");
            // C1: a copy with a digest is pinned to it.
            storage.put("raw/s", b"s").await.unwrap();
            await_pin(storage, "raw/s").await;
            storage
                .copy("raw/s", "raw/c1", Some(&sha(b"s")))
                .await
                .unwrap();
            assert_eq!(storage.pin("raw/c1").await, Some(sha(b"s")), "{backend} C1");
            // A store-side copy cannot set attributes: on an object store the copy of an
            // unpinned source stays unpinned even with a digest, as its source is.
            storage
                .copy("raw/q", "raw/c1q", Some(&sha(b"q")))
                .await
                .unwrap();
            let expected = (backend == "local").then(|| sha(b"q"));
            assert_eq!(storage.pin("raw/c1q").await, expected, "{backend} C1q");
            // C2: a copy without a digest carries the source's pin over a pinned target.
            storage.put("raw/c2", b"old").await.unwrap();
            await_pin(storage, "raw/c2").await;
            storage.copy("raw/s", "raw/c2", None).await.unwrap();
            assert_eq!(storage.pin("raw/c2").await, Some(sha(b"s")), "{backend} C2");
            // C3: a copy of an unpinned source over a pinned target leaves it unpinned.
            storage.put("raw/c3", b"old").await.unwrap();
            await_pin(storage, "raw/c3").await;
            storage.copy("raw/q", "raw/c3", None).await.unwrap();
            assert_eq!(storage.pin("raw/c3").await, None, "{backend} C3");
            assert_eq!(
                &storage.get("raw/c3").await.unwrap()[..],
                b"q",
                "{backend} C3"
            );
            // C4: a copy of an unpinned source onto a new key appends nothing.
            let before = pin_lines();
            storage.copy("raw/q", "raw/c4", None).await.unwrap();
            assert_eq!(storage.pin("raw/c4").await, None, "{backend} C4");
            assert_eq!(pin_lines(), before, "{backend} C4: nothing appended");
        }
    }

    /// Regression for #582: a pinned artifact corrupted on disk must NOT be
    /// served. Exercises the real call path `Storage::get()` — not `verify()`
    /// in isolation (PM-4). The bug was that `get()` computed the verification
    /// result and then returned `Ok(data)` regardless.
    #[tokio::test]
    async fn get_fails_closed_on_integrity_mismatch() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());

        let key = "raw/example/app.bin";
        storage.put(key, b"genuine-bytes").await.unwrap();
        await_pin(&storage, key).await;

        // Sanity: an untampered read returns the bytes.
        assert_eq!(&storage.get(key).await.unwrap()[..], b"genuine-bytes");

        // Tamper with the artifact directly on disk, bypassing NORA — exactly
        // the threat the pin store exists to catch.
        let before = STORAGE_OPERATIONS
            .with_label_values(&["get", "integrity_fail"])
            .get();
        std::fs::write(dir.path().join(key), b"TAMPERED").unwrap();

        // get() must refuse to serve the tampered bytes.
        let result = storage.get(key).await;
        assert!(
            matches!(result, Err(StorageError::IntegrityViolation)),
            "expected IntegrityViolation, got {result:?}"
        );

        // ...and the failure must be recorded (acceptance criterion).
        let after = STORAGE_OPERATIONS
            .with_label_values(&["get", "integrity_fail"])
            .get();
        assert!(after > before, "integrity_fail metric must increment");
    }

    /// Every backend round-trip must be counted. `stat`, `pin`, `list` and
    /// `list_with_meta` were the only wrapper methods that reached the backend
    /// without touching `nora_storage_operations_total`, so a handler issuing one
    /// of them per file — the shape of #969, tens of thousands of HEADs on a single
    /// request — produced no metric movement at all and could only be found by
    /// reading code. A miss is labelled `miss`, not `error`: the backend collapses
    /// "absent" and "failed" into `None`, and an ordinary 404 must not inflate an
    /// error-rate alert.
    #[tokio::test]
    async fn round_trip_methods_are_counted() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let count =
            |op: &str, status: &str| STORAGE_OPERATIONS.with_label_values(&[op, status]).get();

        let key = "raw/metered/file.bin";
        storage.put(key, b"bytes").await.unwrap();
        await_pin(&storage, key).await;

        // The counters are process-global and the suite runs in parallel, so these are
        // "moved", not "moved by exactly one". The `error` statuses are the exception:
        // nothing on these paths ever emits them, so they must stay put.
        let b_stat_ok = count("stat", "ok");
        let b_stat_miss = count("stat", "miss");
        let b_stat_err = count("stat", "error");
        let b_pin_ok = count("pin", "ok");
        let b_pin_err = count("pin", "error");
        let b_list = count("list", "ok");
        let b_list_meta = count("list_with_meta", "ok");

        assert!(storage.stat(key).await.is_some());
        assert!(storage.stat("raw/metered/absent.bin").await.is_none());
        assert!(storage.pin(key).await.is_some());
        storage.list("raw/").await.unwrap();
        storage.list_with_meta("raw/").await.unwrap();

        assert!(count("stat", "ok") > b_stat_ok, "a hit counts as stat/ok");
        assert!(
            count("stat", "miss") > b_stat_miss,
            "an absent key counts as stat/miss"
        );
        assert!(count("pin", "ok") > b_pin_ok, "pin() is a round-trip too");
        assert!(count("list", "ok") > b_list, "list() is a round-trip");
        assert!(
            count("list_with_meta", "ok") > b_list_meta,
            "list_with_meta() is a round-trip"
        );
        // The load-bearing half: a miss must never be an error, or every ordinary 404
        // inflates error-rate alerting built on this metric.
        assert_eq!(
            count("stat", "error"),
            b_stat_err,
            "a stat miss must never be recorded as stat/error"
        );
        assert_eq!(
            count("pin", "error"),
            b_pin_err,
            "an unpinned key must never be recorded as pin/error"
        );
    }

    /// #1172: each listing an as-read listing makes is a round-trip, counted as a
    /// `list_with_meta` — one where the store keeps no older key form for the prefix, two where
    /// it does — and a refused one is an error.
    #[tokio::test]
    async fn as_read_listings_are_counted() {
        let count =
            |op: &str, status: &str| STORAGE_OPERATIONS.with_label_values(&[op, status]).get();
        let (storage, outage) = crate::test_helpers::outage_storage();
        let ok = count("list_with_meta", "ok");
        let listed = storage
            .list_with_meta_as_read("npm/@scope/pkg/tarballs/")
            .await
            .unwrap();
        assert!(listed.older.is_some(), "an S3 store keeps the older form");
        assert!(
            count("list_with_meta", "ok") >= ok + 2,
            "both listings counted"
        );

        let listed = storage
            .list_with_meta_as_read("npm/pkg/tarballs/")
            .await
            .unwrap();
        assert!(listed.older.is_none(), "no `@`: no older form, not asked");

        outage.fail_older_listings_of("npm/@scope/pkg/tarballs/");
        let error = count("list_with_meta", "error");
        assert!(storage
            .list_with_meta_as_read("npm/@scope/pkg/tarballs/")
            .await
            .is_err());
        assert!(
            count("list_with_meta", "error") > error,
            "refused: an error"
        );
    }

    /// The failing half of the same contract: a listing that the backend refuses must
    /// land on `list`/`error`, so an operator can tell "the store is answering with
    /// nothing" from "the store is not answering".
    #[tokio::test]
    async fn failed_listings_are_counted_as_errors() {
        /// Refuses both listing calls; every other method is unused by this test.
        struct ListFails;

        #[async_trait]
        impl StorageBackend for ListFails {
            async fn list(&self, _prefix: &str) -> Result<Vec<String>> {
                Err(StorageError::Network("listing refused".into()))
            }
            async fn list_with_meta(&self, _prefix: &str) -> Result<Vec<(String, FileMeta)>> {
                Err(StorageError::Network("listing refused".into()))
            }
            async fn put(&self, _k: &str, _d: &[u8], _sha256: &str) -> Result<()> {
                Err(StorageError::NotFound)
            }
            async fn get(&self, _k: &str) -> Result<(Bytes, Option<String>)> {
                Err(StorageError::NotFound)
            }
            async fn pin(&self, _k: &str) -> Option<String> {
                None
            }
            async fn delete(&self, _k: &str) -> Result<()> {
                Err(StorageError::NotFound)
            }
            async fn stat(&self, _k: &str) -> Option<FileMeta> {
                None
            }
            async fn health_check(&self) -> bool {
                false
            }
            async fn total_size(&self) -> u64 {
                0
            }
            fn backend_name(&self) -> &'static str {
                "list-fails-test"
            }
            async fn put_from_path(
                &self,
                _k: &str,
                _src: &Path,
                _sha256: Option<&str>,
            ) -> Result<()> {
                Err(StorageError::NotFound)
            }
            async fn copy(&self, _src: &str, _dst: &str, _sha256: Option<&str>) -> Result<()> {
                Err(StorageError::NotFound)
            }
            async fn get_reader(
                &self,
                _k: &str,
            ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
                Err(StorageError::NotFound)
            }
        }

        let storage = Storage::from_backend(Arc::new(ListFails));
        let count =
            |op: &str, status: &str| STORAGE_OPERATIONS.with_label_values(&[op, status]).get();
        let before = (count("list", "error"), count("list_with_meta", "error"));

        assert!(storage.list("raw/").await.is_err());
        assert!(storage.list_with_meta("raw/").await.is_err());

        assert!(
            count("list", "error") > before.0,
            "a refused list is an error"
        );
        assert!(
            count("list_with_meta", "error") > before.1,
            "a refused list_with_meta is an error"
        );
    }

    /// The fix must not break legitimate reads: a matching hash still returns
    /// the bytes, and an unpinned key (open-world) passes through.
    #[tokio::test]
    async fn get_succeeds_for_matching_and_unpinned() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());

        // Pinned + matching → served.
        let key = "raw/ok/file.bin";
        storage.put(key, b"hello").await.unwrap();
        await_pin(&storage, key).await;
        assert_eq!(&storage.get(key).await.unwrap()[..], b"hello");

        // Unpinned key (written straight to disk, no pin) → open-world pass.
        let unpinned = "raw/ok/unpinned.bin";
        std::fs::write(dir.path().join(unpinned), b"no-pin").unwrap();
        assert_eq!(&storage.get(unpinned).await.unwrap()[..], b"no-pin");
    }

    /// `get_verified` reflects the gate outcome in the type: a pinned key yields
    /// `GateOutcome::Verified`, an unpinned (open-world) key yields `Unpinned`,
    /// and a tampered pinned artifact still fails closed — no witness is minted
    /// for bytes that fail the gate (the typestate cannot launder tampered data).
    #[tokio::test]
    async fn get_verified_reflects_pin_state_and_fails_closed() {
        use nora_registry::verified::GateOutcome;
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());

        // Pinned + matching → Verified, bytes intact.
        let key = "raw/v/app.bin";
        storage.put(key, b"verified-bytes").await.unwrap();
        match storage.get_verified(key).await.unwrap() {
            GateOutcome::Verified(blob) => assert_eq!(&blob.into_inner()[..], b"verified-bytes"),
            GateOutcome::Unpinned(_) => panic!("pinned key must yield Verified"),
        }

        // Unpinned key (written straight to disk, no pin) → Unpinned (open-world).
        let unpinned = "raw/v/unpinned.bin";
        std::fs::write(dir.path().join(unpinned), b"no-pin").unwrap();
        match storage.get_verified(unpinned).await.unwrap() {
            GateOutcome::Unpinned(blob) => assert_eq!(&blob.into_inner()[..], b"no-pin"),
            GateOutcome::Verified(_) => panic!("unpinned key must yield Unpinned"),
        }

        // Tamper the pinned artifact on disk → fail closed, no witness produced.
        std::fs::write(dir.path().join(key), b"TAMPERED").unwrap();
        assert!(matches!(
            storage.get_verified(key).await,
            Err(StorageError::IntegrityViolation)
        ));
    }

    fn sha_hex(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    /// #601 happy path: an artifact legitimately replaced out-of-band (disk now
    /// holds new canonical bytes, pin still references the old ones) fails
    /// closed, then `re-pin --expected <hash-of-new>` restores service because
    /// the disk already matches `expected`. Exercises the real `repin()` +
    /// `get()` call path (PM-4).
    #[tokio::test]
    async fn repin_fixes_stale_pin_when_disk_matches_expected() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let key = "raw/app/release.bin";

        storage.put(key, b"v1-bytes").await.unwrap();
        await_pin(&storage, key).await;

        // Operator replaces the file out-of-band with new canonical bytes.
        std::fs::write(dir.path().join(key), b"v2-canonical").unwrap();
        // Now the pin (hash of v1) no longer matches the disk → fail-closed.
        assert!(matches!(
            storage.get(key).await,
            Err(StorageError::IntegrityViolation)
        ));

        let expected = sha_hex(b"v2-canonical");

        // Dry run reports the change without writing.
        assert_eq!(
            storage.repin(key, &expected, false).await.unwrap(),
            RepinOutcome::WouldUpdate {
                old: Some(sha_hex(b"v1-bytes")),
                new: expected.clone(),
            }
        );
        // ...and the pin is untouched, so it still fails closed.
        assert!(storage.get(key).await.is_err());

        // Apply: the disk matches `expected`, so the pin is updated.
        assert_eq!(
            storage.repin(key, &expected, true).await.unwrap(),
            RepinOutcome::Updated {
                old: Some(sha_hex(b"v1-bytes")),
                new: expected,
            }
        );
        // Service restored — the new canonical bytes are served.
        assert_eq!(&storage.get(key).await.unwrap()[..], b"v2-canonical");
    }

    /// #601 security guard: re-pin must NOT bless corrupt/tampered bytes. When
    /// the disk does not match `--expected`, it refuses and leaves the pin
    /// unchanged, so the artifact keeps failing closed (no integrity bypass).
    #[tokio::test]
    async fn repin_refuses_when_disk_does_not_match_expected() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let key = "raw/app/payload.bin";

        storage.put(key, b"genuine").await.unwrap();
        await_pin(&storage, key).await;

        // Disk is tampered; operator (correctly) supplies the genuine hash.
        std::fs::write(dir.path().join(key), b"TAMPERED").unwrap();
        let genuine = sha_hex(b"genuine");

        // disk (hash of TAMPERED) != expected (hash of genuine) → refuse.
        assert_eq!(
            storage.repin(key, &genuine, true).await.unwrap(),
            RepinOutcome::DiskMismatch {
                disk: sha_hex(b"TAMPERED"),
                expected: genuine.clone(),
            }
        );
        // The pin was not changed to the tampered bytes — still fails closed.
        assert!(matches!(
            storage.get(key).await,
            Err(StorageError::IntegrityViolation)
        ));
        assert_eq!(storage.pin(key).await.as_deref(), Some(genuine.as_str()));
    }

    /// Re-pinning a key whose pin already equals `expected` is a no-op.
    #[tokio::test]
    async fn repin_already_pinned_is_noop() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let key = "raw/app/ok.bin";
        storage.put(key, b"stable").await.unwrap();
        await_pin(&storage, key).await;

        assert_eq!(
            storage.repin(key, &sha_hex(b"stable"), true).await.unwrap(),
            RepinOutcome::AlreadyPinned {
                hash: sha_hex(b"stable")
            }
        );
    }

    /// Documents the recovery contract for the immutable-publish unpin trap:
    /// when a `put()` body write succeeds but the pin write fails (now surfaced
    /// as `StorageError::Io` instead of swallowed), the artifact is left durably
    /// on disk *unpinned* (open-world). On an immutable registry the client
    /// cannot self-heal — its retry hits the 409 guard — so that orphaned state
    /// must be recoverable via operator `repin`. Models the orphaned state with
    /// `put_from_path(.., None)`, which stores the body without recording a pin.
    #[tokio::test]
    async fn orphaned_unpinned_body_is_repin_recoverable() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().join("store").to_str().unwrap());
        let key = "raw/app/orphan.bin";

        // Stage the post-failure state: body on disk, no pin recorded.
        let src = dir.path().join("incoming.bin");
        std::fs::write(&src, b"orphan-bytes").unwrap();
        storage.put_from_path(key, &src, None).await.unwrap();
        assert_eq!(
            storage.pin(key).await,
            None,
            "precondition: the orphaned body must be stored without a pin"
        );

        // Operator re-pins with the independently-known canonical hash; the disk
        // already matches it, so the pin is set and service verifies again.
        let expected = sha_hex(b"orphan-bytes");
        assert_eq!(
            storage.repin(key, &expected, true).await.unwrap(),
            RepinOutcome::Updated {
                old: None,
                new: expected.clone(),
            }
        );
        assert_eq!(storage.pin(key).await.as_deref(), Some(expected.as_str()));
        assert_eq!(&storage.get(key).await.unwrap()[..], b"orphan-bytes");
    }

    // --- Object-store backend: the pin is user-defined object metadata ---

    /// A pinned object round-trips its pin through the store's metadata, so the
    /// gate verifies it exactly as it does on the local backend.
    #[tokio::test]
    async fn object_put_pins_and_verifies() {
        use nora_registry::verified::GateOutcome;
        let (_, storage) = object_storage();
        let key = "raw/obj/app.bin";

        storage.put(key, b"object-bytes").await.unwrap();

        assert_eq!(&storage.get(key).await.unwrap()[..], b"object-bytes");
        assert_eq!(
            storage.pin(key).await.as_deref(),
            Some(sha_hex(b"object-bytes").as_str())
        );
        assert!(matches!(
            storage.get_verified(key).await.unwrap(),
            GateOutcome::Verified(_)
        ));
    }

    /// The streaming write path pins when the caller computed a digest, and
    /// leaves the object open-world when it did not.
    #[tokio::test]
    async fn object_put_from_path_pins_only_with_a_digest() {
        use nora_registry::verified::GateOutcome;
        let (_, storage) = object_storage();
        let dir = TempDir::new().unwrap();

        let src = dir.path().join("pinned.bin");
        std::fs::write(&src, b"streamed").unwrap();
        let sha = sha_hex(b"streamed");
        storage
            .put_from_path("raw/obj/pinned.bin", &src, Some(&sha))
            .await
            .unwrap();
        assert_eq!(
            storage.pin("raw/obj/pinned.bin").await.as_deref(),
            Some(sha.as_str())
        );

        let src = dir.path().join("unpinned.bin");
        std::fs::write(&src, b"streamed").unwrap();
        storage
            .put_from_path("raw/obj/unpinned.bin", &src, None)
            .await
            .unwrap();
        assert_eq!(storage.pin("raw/obj/unpinned.bin").await, None);
        assert!(matches!(
            storage.get_verified("raw/obj/unpinned.bin").await.unwrap(),
            GateOutcome::Unpinned(_)
        ));
    }

    /// A store-side copy carries the source's user metadata, so the destination
    /// inherits the pin without the wrapper re-writing it.
    #[tokio::test]
    async fn object_copy_inherits_the_source_pin() {
        let (_, storage) = object_storage();
        storage.put("docker/src/blobs/x", b"layer").await.unwrap();

        storage
            .copy("docker/src/blobs/x", "docker/dst/blobs/x", None)
            .await
            .unwrap();

        assert_eq!(
            storage.pin("docker/dst/blobs/x").await.as_deref(),
            Some(sha_hex(b"layer").as_str())
        );
        assert_eq!(
            &storage.get("docker/dst/blobs/x").await.unwrap()[..],
            b"layer"
        );
    }

    /// Regression for #582 on an object store: bytes replaced under an unchanged
    /// pin must not be served. Writes through the backend directly, bypassing
    /// the wrapper — exactly the out-of-band tamper the pin exists to catch.
    #[tokio::test]
    async fn object_get_fails_closed_on_integrity_mismatch() {
        let (backend, storage) = object_storage();
        let key = "raw/obj/tampered.bin";

        storage.put(key, b"genuine-bytes").await.unwrap();
        backend
            .put(key, b"TAMPERED", &sha_hex(b"genuine-bytes"))
            .await
            .unwrap();

        assert!(matches!(
            storage.get(key).await,
            Err(StorageError::IntegrityViolation)
        ));
    }

    /// Objects written before pins existed carry no metadata: they stay
    /// readable and open-world, with no migration.
    #[tokio::test]
    async fn object_without_metadata_is_open_world() {
        use object_store::{ObjectStoreExt, PutPayload};
        let (backend, storage) = object_storage();
        let key = "raw/obj/legacy.bin";

        backend
            .store()
            .put(
                &object_store::path::Path::from(key),
                PutPayload::from_static(b"pre-existing"),
            )
            .await
            .unwrap();

        assert_eq!(&storage.get(key).await.unwrap()[..], b"pre-existing");
        assert_eq!(storage.pin(key).await, None);
    }

    /// #601 on an object store: re-pin still refuses bytes the operator did not
    /// vouch for, and applying it rewrites the object with the new pin.
    #[tokio::test]
    async fn object_repin_refuses_mismatch_and_pins_on_match() {
        let (_, storage) = object_storage();
        let dir = TempDir::new().unwrap();
        let key = "raw/obj/repin.bin";

        // An unpinned object (streamed in without a digest) is the recoverable
        // orphan case.
        let src = dir.path().join("orphan.bin");
        std::fs::write(&src, b"orphan-bytes").unwrap();
        storage.put_from_path(key, &src, None).await.unwrap();

        let wrong = sha_hex(b"something-else");
        assert_eq!(
            storage.repin(key, &wrong, true).await.unwrap(),
            RepinOutcome::DiskMismatch {
                disk: sha_hex(b"orphan-bytes"),
                expected: wrong,
            }
        );

        let expected = sha_hex(b"orphan-bytes");
        assert_eq!(
            storage.repin(key, &expected, true).await.unwrap(),
            RepinOutcome::Updated {
                old: None,
                new: expected.clone(),
            }
        );
        assert_eq!(storage.pin(key).await.as_deref(), Some(expected.as_str()));
        assert_eq!(&storage.get(key).await.unwrap()[..], b"orphan-bytes");
    }

    // ── Keys with an empty segment ────────────────────────────────────────────
    //
    // On both backends `a//b` and `a/b/` would name the file of `a/b`; every
    // wrapper method refuses them, and these tests pin what that protects.

    /// A key with an empty segment never reaches the object stored under another key. Local:
    /// `base.join("raw/a//b")` is the file of `raw/a/b`. Object store:
    /// `object_store::path::Path::from` drops empty parts, so `raw/a//b` and `raw/a/b/` are
    /// `raw/a/b` there too.
    #[tokio::test]
    async fn an_empty_segment_key_never_reaches_another_keys_object() {
        let dir = TempDir::new().unwrap();
        let local = Storage::new_local(dir.path().to_str().unwrap());
        let (_backend, object) = object_storage();
        let mut aliased = Vec::new();
        for (name, storage) in [("local", &local), ("object", &object)] {
            storage.put("raw/a/b", b"canonical").await.unwrap();
            for alias in ["raw/a//b", "raw//a/b", "raw/a/b/"] {
                if let Ok(bytes) = storage.get(alias).await {
                    aliased.push(format!("{name}: `{alias}` -> {bytes:?}"));
                }
            }
        }
        assert!(aliased.is_empty(), "alias keys read `raw/a/b`: {aliased:?}");
    }

    /// A write under an empty segment is refused: it would replace the canonical file's bytes
    /// and record their pin under another string, and every later read of the canonical key
    /// would fail closed with IntegrityViolation.
    #[tokio::test]
    async fn a_write_never_splits_canonical_bytes_from_their_pin() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage.put("raw/a/b", b"v1").await.unwrap();
        // Whatever the store does with the alias write, the canonical key must
        // stay readable afterwards.
        let _ = storage.put("raw/a//b", b"v2").await;
        let got = storage.get("raw/a/b").await;
        assert!(
            got.is_ok(),
            "canonical key unreadable after a write to its alias: {got:?}"
        );
    }

    /// A trailing-slash key is refused on both backends — on an object store it would be a
    /// second name for `raw/a/b` (`Path::from` drops the empty last part) and a write to it
    /// would replace that object — and the object stays as it was.
    #[tokio::test]
    async fn a_trailing_slash_key_is_refused_on_both_backends() {
        let dir = TempDir::new().unwrap();
        let local = Storage::new_local(dir.path().to_str().unwrap());
        let (_backend, object) = object_storage();
        for (backend, storage) in [("local", &local), ("object", &object)] {
            storage.put("raw/a/b", b"canonical").await.unwrap();
            assert!(
                matches!(
                    storage.get("raw/a/b/").await,
                    Err(StorageError::Validation(ValidationError::EmptySegment))
                ),
                "{backend} get"
            );
            assert!(
                matches!(
                    storage.put("raw/a/b/", b"other").await,
                    Err(StorageError::Validation(ValidationError::EmptySegment))
                ),
                "{backend} put"
            );
            assert_eq!(
                &storage.get("raw/a/b").await.unwrap()[..],
                b"canonical",
                "{backend}"
            );
        }
    }

    /// Every method of `impl Storage` that takes a key or a listing prefix.
    const KEY_METHODS: &[&str] = &[
        "copy",
        "delete",
        "get",
        "get_range",
        "get_reader",
        "get_verified",
        "get_versioned",
        "list",
        "list_internal",
        "list_with_meta",
        "list_with_meta_as_read",
        "pin",
        "put",
        "put_from_path",
        "put_from_path_if_absent",
        "put_if_absent",
        "put_if_match",
        "repin",
        "stat",
        "stat_exact",
        "sync_key",
    ];

    /// Every key- or prefix-taking wrapper method refuses an empty segment on both backends
    /// and leaves the stored objects as they were: on an object store `raw/a/b/` IS `raw/a/b`,
    /// and on the local backend `raw/a//b` is its file. A prefix with one trailing `/` still
    /// lists; one with a leading `/` is refused.
    #[tokio::test]
    async fn every_wrapper_method_refuses_an_empty_segment() {
        fn refused<T>(r: &Result<T>) -> bool {
            matches!(
                r,
                Err(StorageError::Validation(ValidationError::EmptySegment))
            )
        }
        let dir = TempDir::new().unwrap();
        let local = Storage::new_local(dir.path().join("s").to_str().unwrap());
        let (_backend, object) = object_storage();
        let src_file = dir.path().join("src.bin");
        std::fs::write(&src_file, b"other").unwrap();
        for (b, s) in [("local", &local), ("object", &object)] {
            s.put("raw/a/b", b"canonical").await.unwrap();
            s.put("raw/src", b"other").await.unwrap();
            let mut driven = std::collections::BTreeSet::new();
            let (_, version) = s.get_versioned("raw/a/b").await.unwrap();
            for key in ["raw/a/b/", "raw/a//b", "raw//a/b"] {
                let copy_to = refused(&s.copy("raw/src", key, None).await);
                let copy_from = refused(&s.copy(key, "raw/c", None).await);
                let checks = [
                    ("put", refused(&s.put(key, b"x").await)),
                    ("put_if_absent", refused(&s.put_if_absent(key, b"x").await)),
                    (
                        "put_if_match",
                        refused(&s.put_if_match(key, b"x", &version).await),
                    ),
                    ("get_versioned", refused(&s.get_versioned(key).await)),
                    ("sync_key", refused(&s.sync_key(key).await)),
                    ("get", refused(&s.get(key).await)),
                    ("get_verified", refused(&s.get_verified(key).await)),
                    ("get_reader", refused(&s.get_reader(key).await)),
                    ("get_range", refused(&s.get_range(key, 0, 0).await)),
                    ("delete", refused(&s.delete(key).await)),
                    ("repin", refused(&s.repin(key, "00", false).await)),
                    (
                        "put_from_path",
                        refused(&s.put_from_path(key, &src_file, None).await),
                    ),
                    (
                        "put_from_path_if_absent",
                        refused(&s.put_from_path_if_absent(key, &src_file, "00").await),
                    ),
                    ("copy", copy_to && copy_from),
                    ("stat", s.stat(key).await.is_none()),
                    ("stat_exact", s.stat_exact(key).await.is_none()),
                    ("pin", s.pin(key).await.is_none()),
                ];
                for (method, ok) in checks {
                    assert!(ok, "{b} {method} {key}");
                    driven.insert(method);
                }
            }
            for prefix in ["raw//a/", "raw/a//", "/raw/a/", "/raw/"] {
                let checks = [
                    ("list", s.list(prefix).await.is_err()),
                    ("list_internal", s.list_internal(prefix).await.is_err()),
                    ("list_with_meta", s.list_with_meta(prefix).await.is_err()),
                    (
                        "list_with_meta_as_read",
                        s.list_with_meta_as_read(prefix).await.is_err(),
                    ),
                ];
                for (method, ok) in checks {
                    assert!(ok, "{b} {method} {prefix}");
                    driven.insert(method);
                }
            }
            let driven: Vec<&str> = driven.into_iter().collect();
            assert_eq!(driven, KEY_METHODS, "{b}: methods driven");
            assert_eq!(&s.get("raw/a/b").await.unwrap()[..], b"canonical", "{b}");
            assert_eq!(&s.get("raw/src").await.unwrap()[..], b"other", "{b}");
            assert!(s.stat("raw/c").await.is_none(), "{b}: a copy was written");
            let listed = s.list("raw/a/").await.unwrap();
            assert_eq!(listed, vec!["raw/a/b".to_string()], "{b} control");
        }
    }

    /// The methods of `impl Storage` taking `&self` and a `&str` are exactly `KEY_METHODS`,
    /// so a new key-taking method cannot miss the test above.
    #[test]
    fn every_key_taking_method_is_driven_with_an_empty_segment() {
        let src = include_str!("mod.rs");
        let body = &src[src.find("\nimpl Storage {\n").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let mut found = Vec::new();
        for (at, _) in body.match_indices("\n    pub") {
            let mut decl = &body[at + "\n    pub".len()..];
            if let Some(rest) = decl.strip_prefix('(') {
                decl = &rest[rest.find(')').unwrap() + 1..];
            }
            let decl = decl.trim_start();
            let decl = decl.strip_prefix("async ").unwrap_or(decl);
            let Some(decl) = decl.strip_prefix("fn ") else {
                continue;
            };
            let name: String = decl
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let params = &decl[..decl.find(')').unwrap()];
            if params.contains("&self") && params.contains(": &str") {
                found.push(name);
            }
        }
        found.sort();
        assert_eq!(found, KEY_METHODS);
    }
}
