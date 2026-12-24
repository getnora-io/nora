// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use async_trait::async_trait;
use axum::body::Bytes;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::fs;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::{
    ConditionalCreate, Created, FileMeta, Recorded, Result, ServerPresence, StorageBackend,
    StorageError,
};
use crate::hash_pin_store::HashPinStore;
use nora_registry::annotations::Annotations;

/// The hash-pin sidecar is backend bookkeeping, not a stored artifact: it is
/// held out of listings and the size gauge, like the `tmp/` staging directory.
const PIN_FILE: &str = ".nora-pins.ndjson";

/// Monotonic counter for unique temp file names (atomic — no collisions).
static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The next temp-name sequence number, unique in this process. Relaxed ordering: the
/// counter only makes names unique, it orders nothing.
fn next_tmp_seq() -> u64 {
    #[cfg(test)]
    if let Some(seq) = tests::NEXT_TMP_SEQ.with(|next| next.replace(None)) {
        tests::NEXT_TMP_SEQ.with(|next| next.set(Some(seq + 1)));
        return seq;
    }
    TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A temp path beside `path`, `<name>.tmp.<pid>.<seq>`: where a write stages when it
/// cannot use the staging directory.
fn tmp_path_with_seq(path: &Path, seq: u64) -> PathBuf {
    path.with_extension(format!("tmp.{}.{}", std::process::id(), seq))
}

/// How many temp names a write tries before giving up: a name is skipped when a file
/// already has it (see [`LocalStorage::create_tmp`]).
const TMP_CREATE_ATTEMPTS: u32 = 8;

/// The lock file of an instance's staging directory.
const STAGING_LOCK_FILE: &str = "lock";
/// Name prefix of a staging directory that is still being created.
const STAGING_NEW_PREFIX: &str = ".new-";
/// A staging directory still named `.new-*` after this long was abandoned half-created:
/// creating one takes a few syscalls.
const STAGING_NEW_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3600);
/// `EXDEV`: a rename across filesystems.
const EXDEV: i32 = 18;

/// Name of a temp file in a staging directory.
fn staging_tmp_name(seq: u64) -> String {
    format!("{seq}.tmp")
}

/// Where a write creates its temp file.
#[derive(Debug, Clone, Copy)]
enum TmpPlace {
    /// This instance's staging directory; beside the key while it is unavailable.
    Staging,
    /// Beside the key: the rename out of staging crossed a filesystem.
    BesideKey,
}

/// One instance's staging directory, `<root>/.nora-staging/<id>/`.
///
/// Writes in progress live here rather than beside their key, where a temp file that
/// outlived its process (SIGKILL, OOM, a power cut: no `Drop` ran) looks like a key
/// and nothing ever removes it. The instance holds an exclusive `flock` on the `lock`
/// file inside for its whole life; the kernel drops that lock with the process's last
/// file descriptor, however it ends. A starting instance removes every staging
/// directory whose lock it can take: no live process owns it. A PID could not tell
/// owners apart — every container's process is PID 1. Two instances on one volume
/// (a rolling update) each keep their own directory and never remove the other's.
///
/// The directory is created as `.new-<id>` with its lock already held and only then
/// renamed to `<id>`, so a directory under its final name always has a held lock or
/// a dead owner. A directory without a lock file has a dead owner too (it was being
/// removed). The staging directory is not a storage key: `validate_storage_key`
/// refuses it.
#[derive(Debug)]
struct Staging {
    dir: PathBuf,
    _lock: std::fs::File,
}

/// Opened on the first write, which also removes dead instances' staging; `None` when
/// it cannot be opened, and writes then stage beside the key as before.
type StagingCell = Arc<std::sync::OnceLock<Option<Staging>>>;

/// Take an exclusive `flock` on `file` without waiting: `Ok(false)` when another open
/// file description holds it, in this process or another.
#[cfg(unix)]
fn try_lock_exclusive(file: &std::fs::File) -> std::io::Result<bool> {
    use rustix::fs::{flock, FlockOperation};
    match flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(e) if e == rustix::io::Errno::WOULDBLOCK => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Create this instance's staging directory under `root`, after removing the ones
/// dead instances left. See [`Staging`].
#[cfg(unix)]
fn open_staging(root: &Path) -> std::io::Result<Staging> {
    let staging_root = root.join(crate::validation::STAGING_DIR);
    std::fs::create_dir_all(&staging_root)?;
    remove_dead_staging(&staging_root);
    let id = uuid::Uuid::new_v4().simple().to_string();
    let new = staging_root.join(format!("{STAGING_NEW_PREFIX}{id}"));
    std::fs::create_dir(&new)?;
    let created = (|| {
        let lock = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(new.join(STAGING_LOCK_FILE))?;
        if !try_lock_exclusive(&lock)? {
            return Err(std::io::Error::other("a new staging lock is already held"));
        }
        let dir = staging_root.join(&id);
        std::fs::rename(&new, &dir)?;
        Ok(Staging { dir, _lock: lock })
    })();
    if created.is_err() {
        let _ = std::fs::remove_dir_all(&new);
    }
    created
}

#[cfg(not(unix))]
fn open_staging(_root: &Path) -> std::io::Result<Staging> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "staging needs flock",
    ))
}

/// A listing that could not read `path` (under `base`): it fails, naming the directory to the
/// operator but not in its message.
fn listing_incomplete(path: &Path, base: &Path, e: &std::io::Error) -> StorageError {
    let rel = path
        .strip_prefix(base)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    StorageError::ListIncomplete {
        dir: if rel.is_empty() { ".".to_string() } else { rel },
        kind: e.kind(),
        cause: None,
    }
}

/// Walk the store at `base` for the keys that start with `prefix` ([`walk_listing`] from the
/// directory the prefix names). The store must be there: a store directory that is missing,
/// unresolvable (a dangling link, however the path is spelled) or not a directory fails every
/// listing rather than read as an empty store. The server creates its store directory at
/// start, so a missing one is a fault here, not a fresh install. A missing directory under the
/// store is nothing to list, as before.
fn walk_store(
    base: &Path,
    prefix: &str,
    found: &mut dyn FnMut(String, &std::fs::Metadata),
) -> std::result::Result<(), StorageError> {
    match std::fs::metadata(base) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(StorageError::ListIncomplete {
                dir: ".".to_string(),
                kind: std::io::ErrorKind::NotADirectory,
                cause: None,
            })
        }
        Err(e) => return Err(listing_incomplete(base, base, &e)),
    }
    match list_root(base, prefix) {
        Some(root) => walk_listing(&root, base, prefix, found),
        None => Ok(()),
    }
}

/// Walk `dir` (`base` or a directory under it) for the stored keys that start with `prefix`,
/// handing each to `found` with its metadata. The walk is the check: a directory it enters
/// that cannot be read, an entry that cannot be read, and the metadata of an entry it returns or
/// descends into that cannot be read all fail the listing rather than leave out what may be
/// stored there. Only what is not there is nothing: a missing directory, a path through a
/// stored file, an entry gone between being read and examined.
///
/// What the prefix rules out by name is passed before any I/O and never examined: an entry that
/// can neither be a key under `prefix` nor a directory holding one (a neighbour of a partial
/// prefix's last segment). So is what is not a key: the staging directory at the root, the pin
/// file and the signing key — whose directory (`.signing/`, not a file named `.signing`) is not
/// entered, so a listing never reads the secret's directory.
fn walk_listing(
    dir: &Path,
    base: &Path,
    prefix: &str,
    found: &mut dyn FnMut(String, &std::fs::Metadata),
) -> std::result::Result<(), StorageError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // A missing directory under the store is nothing to list. The store itself is not: it
        // was checked before the walk, and may be gone since (a link replaced by its operator).
        Err(e) if is_missing(&e) => {
            if dir != base && std::fs::metadata(base).is_ok_and(|m| m.is_dir()) {
                return Ok(());
            }
            return Err(listing_incomplete(base, base, &e));
        }
        Err(e) => return Err(listing_incomplete(dir, base, &e)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| listing_incomplete(dir, base, &e))?;
        let path = entry.path();
        if is_staging_dir(&path, base) {
            continue;
        }
        let Ok(rel_path) = path.strip_prefix(base) else {
            continue;
        };
        let key = rel_path.to_string_lossy().replace('\\', "/");
        if key == PIN_FILE || super::is_reserved_signing_key(&key) {
            continue;
        }
        let is_key = prefix.is_empty() || key.starts_with(prefix);
        let holds_keys = is_key || prefix.starts_with(&format!("{key}/"));
        if !holds_keys {
            continue;
        }
        // Symlink-following, as `stat` is.
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) if is_missing(&e) => continue,
            Err(e) => return Err(listing_incomplete(&path, base, &e)),
        };
        if metadata.is_file() {
            if is_key {
                found(key, &metadata);
            }
        } else if metadata.is_dir() {
            // The signing key's own directory is not entered; a file of that name is a key.
            if super::is_reserved_signing_key(&format!("{key}/")) {
                continue;
            }
            walk_listing(&path, base, prefix, found)?;
        }
    }
    Ok(())
}

/// Remove the staging directories of dead instances: those whose lock can be taken,
/// those without a lock file, and `.new-*` ones abandoned half-created. A directory
/// whose lock is held belongs to a live instance and is left alone, and so is any
/// entry that is not a directory (a symlink included).
#[cfg(unix)]
fn remove_dead_staging(staging_root: &Path) {
    let Ok(entries) = std::fs::read_dir(staging_root) else {
        return;
    };
    let mut removed = 0u32;
    for entry in entries.flatten() {
        // `DirEntry::metadata` does not follow symlinks.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let dir = entry.path();
        let name = entry.file_name();
        // Held until the directory is gone, so no other starting instance races us.
        let mut held = None;
        let dead = if name.to_string_lossy().starts_with(STAGING_NEW_PREFIX) {
            meta.modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age >= STAGING_NEW_MAX_AGE)
        } else {
            match std::fs::File::open(dir.join(STAGING_LOCK_FILE)) {
                Ok(lock) => match try_lock_exclusive(&lock) {
                    Ok(true) => {
                        held = Some(lock);
                        true
                    }
                    Ok(false) => false,
                    Err(e) => {
                        tracing::warn!(dir = %dir.display(), error = %e, "cannot test a staging lock; leaving it");
                        false
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            }
        };
        if dead && std::fs::remove_dir_all(&dir).is_ok() {
            removed += 1;
        }
        drop(held);
    }
    if removed > 0 {
        tracing::info!(removed, dir = %staging_root.display(), "Removed the staging directories of dead instances");
    }
}

/// Whether a process other than this one holds the lock of a staging directory under
/// `root` (#988). Every server holds its own from start to exit (see [`Staging`]) and the
/// kernel drops it with the process, so a server killed by SIGKILL leaves a directory whose
/// lock anyone can take: a dead server never reads as running, and no heartbeat can go
/// stale. `own` is this process's staging directory, whose lock it holds itself.
///
/// The probe takes a shared lock and drops it at once; it never removes anything. `.new-*`
/// directories are skipped: one belongs to a server between creating its lock file and
/// locking it, and a probe holding that lock then would make the server start without
/// staging. A starting server's sweep can find a dead directory's lock held by a probe for
/// that instant and leave the directory for its next start. A lock that cannot be tested
/// makes the answer [`ServerPresence::Unknown`] unless another one is held.
#[cfg(unix)]
fn staging_presence(root: &Path, own: Option<&Path>) -> ServerPresence {
    use rustix::fs::{flock, FlockOperation};
    let entries = match std::fs::read_dir(root.join(crate::validation::STAGING_DIR)) {
        Ok(entries) => entries,
        // No staging at all: no server started here. A staging path that is not a directory
        // says nothing: a server whose staging failed runs without one.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ServerPresence::NotRunning,
        Err(_) => return ServerPresence::Unknown,
    };
    let mut presence = ServerPresence::NotRunning;
    for entry in entries {
        let Ok(entry) = entry else {
            presence = ServerPresence::Unknown;
            continue;
        };
        // `DirEntry::metadata` does not follow symlinks.
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            // Removed since the listing: a dead owner's (see [`Staging`]).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                presence = ServerPresence::Unknown;
                continue;
            }
        };
        let dir = entry.path();
        if !meta.is_dir()
            || entry
                .file_name()
                .to_string_lossy()
                .starts_with(STAGING_NEW_PREFIX)
            || own == Some(dir.as_path())
        {
            continue;
        }
        match std::fs::File::open(dir.join(STAGING_LOCK_FILE)) {
            Ok(lock) => match flock(&lock, FlockOperation::NonBlockingLockShared) {
                // A dead owner's; dropping `lock` releases it.
                Ok(()) => {}
                Err(e) if e == rustix::io::Errno::WOULDBLOCK => return ServerPresence::Running,
                Err(_) => presence = ServerPresence::Unknown,
            },
            // Being removed: a dead owner's (see [`Staging`]).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => presence = ServerPresence::Unknown,
        }
    }
    presence
}

#[cfg(not(unix))]
fn staging_presence(_root: &Path, _own: Option<&Path>) -> ServerPresence {
    ServerPresence::Unknown
}

/// This instance's staging directory, opening it on first use.
fn staging_dir_sync<'a>(
    cell: &'a std::sync::OnceLock<Option<Staging>>,
    root: &Path,
) -> Option<&'a Path> {
    cell.get_or_init(|| match open_staging(root) {
        Ok(staging) => Some(staging),
        Err(e) => {
            tracing::warn!(root = %root.display(), error = %e, "No staging directory; writes stage their temp file beside the key");
            None
        }
    })
    .as_ref()
    .map(|staging| staging.dir.as_path())
}

/// The directory a listing for `prefix` can start from: the one its last `/` names, so
/// `npm/pkg/versions/` walks that directory and not the whole store. `None` for a prefix
/// inside the staging area, which a listing never returns. A prefix with a `.` or `..`
/// component starts from the root, as every listing did before.
fn list_root(base: &Path, prefix: &str) -> Option<PathBuf> {
    let dir = prefix.rfind('/').map_or("", |i| &prefix[..i]);
    if dir.is_empty()
        || dir
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Some(base.to_path_buf());
    }
    if dir.split('/').next() == Some(crate::validation::STAGING_DIR) {
        return None;
    }
    // The signing key's directory and what is under it hold no listed key and are not read
    //; a file named `.signing` is listed from the root.
    if super::is_reserved_signing_key(&format!("{dir}/")) {
        return None;
    }
    Some(base.join(dir))
}

/// Whether an I/O error on a key's path says there is no object there: the path does not
/// exist, or runs through a stored file (`raw/f.txt/x` while `raw/f.txt` is stored, ENOTDIR)
/// — a key an object store reports as missing.
fn is_missing(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// Opens the object stored at `path`, with its metadata. A directory is not an object: a
/// key whose path is a directory (`raw/a` while `raw/a/b` is stored, or left empty by
/// deletes) is `NotFound`, as an object store reports it, not an object of the directory's
/// size whose read then fails.
async fn open_object(path: &Path) -> Result<(fs::File, std::fs::Metadata)> {
    let file = fs::File::open(path).await.map_err(|e| {
        if is_missing(&e) {
            StorageError::NotFound
        } else {
            StorageError::Io(e)
        }
    })?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(StorageError::NotFound);
    }
    Ok((file, meta))
}

/// Marks the I/O error of a write the local store cannot hold because the name is taken
/// the other way round (see [`name_taken_on_disk`]). It rides inside `StorageError::Io`,
/// so callers that care (raw answers 409) can tell it from any other write failure, and
/// an object store, which holds both names, never produces it.
#[derive(Debug)]
pub(crate) struct NameTaken;

impl std::fmt::Display for NameTaken {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("the name is taken by another stored file or directory")
    }
}

impl std::error::Error for NameTaken {}

/// Whether the local store already uses the name of `path` (under the storage root `base`)
/// the other way round: a directory sits at `path` — with files under it or left empty by
/// deletes — or a file sits at one of its parent names, at any depth.
async fn name_taken_on_disk(base: &Path, path: &Path) -> bool {
    if fs::metadata(path).await.is_ok_and(|m| m.is_dir()) {
        return true;
    }
    for parent in path.ancestors().skip(1) {
        if parent == base || !parent.starts_with(base) {
            break;
        }
        if fs::metadata(parent).await.is_ok_and(|m| m.is_file()) {
            return true;
        }
    }
    false
}

/// The error of a write to `path` that failed with `e`: [`NameTaken`] when the name is
/// taken on disk, `e` as it was otherwise.
async fn write_failure(base: &Path, path: &Path, e: std::io::Error) -> StorageError {
    if name_taken_on_disk(base, path).await {
        StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            NameTaken,
        ))
    } else {
        StorageError::Io(e)
    }
}

/// Whether `path` is the staging directory of the storage root `base`.
fn is_staging_dir(path: &Path, base: &Path) -> bool {
    path.parent() == Some(base)
        && path.file_name() == Some(std::ffi::OsStr::new(crate::validation::STAGING_DIR))
}

fn create_tmp_sync(
    candidates: impl IntoIterator<Item = PathBuf>,
) -> std::io::Result<(TmpFileGuard, std::fs::File)> {
    for tmp in candidates {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => return Ok((TmpFileGuard::new(tmp), file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("no free temp name after {TMP_CREATE_ATTEMPTS} attempts"),
    ))
}

/// Removes a write's temp file unless the write published it. The removal lives in
/// `Drop` because a write can stop at any `.await`: a SIGTERM ends `main`, and the
/// runtime it drops cancels every task still running, proxy-cache writes included.
/// Cleanup written after an `.await` never runs then, and the temp file stays beside
/// a real key for good. Removes exactly its own path, nothing that merely looks like
/// a temp file: a stored key may have that shape too.
struct TmpFileGuard {
    path: PathBuf,
    published: bool,
}

impl TmpFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            published: false,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// The temp file was renamed into place: nothing left to remove.
    fn published(mut self) {
        self.published = true;
    }
}

impl Drop for TmpFileGuard {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// fsync the parent directory of `path` so the directory entry written by a
/// just-completed `rename` is durable across power-loss. The file's own data is
/// fsync'd (`sync_all`) before the rename; the rename only becomes crash-durable
/// once the *parent directory* is also fsync'd. Without this, a power-loss after
/// `Ok` was returned can leave the file missing (or the old version) — violating
/// the "Ok implies durable" contract (L3 durability). Fails closed: a parent that
/// cannot be fsync'd means durability is not guaranteed, so we return Err.
async fn sync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        let dir = fs::File::open(parent).await?;
        dir.sync_all().await?;
    }
    Ok(())
}

/// fsync a directory or file: its data, and for a directory the entries in it.
fn sync_path(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(injected) = sync_faults::intercept(path) {
        return injected;
    }
    std::fs::File::open(path)?.sync_all()
}

/// Test-only: fsyncs of the store seen and failed under a directory a test watches. A test
/// watching its own temporary directory sees and fails only its own fsyncs, whatever runs beside
/// it; a path outside every watched directory is fsync'd as always.
#[cfg(test)]
pub(crate) mod sync_faults {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    /// What a watch has seen and what it fails.
    #[derive(Default)]
    pub(crate) struct Seen {
        /// Every path fsync'd under the watched directory, in order.
        pub(crate) synced: Vec<PathBuf>,
        /// Paths whose fsync fails.
        pub(crate) failing: Vec<PathBuf>,
    }

    type Watches = Vec<(PathBuf, Arc<Mutex<Seen>>)>;

    fn watches() -> &'static Mutex<Watches> {
        static WATCHES: std::sync::OnceLock<Mutex<Watches>> = std::sync::OnceLock::new();
        WATCHES.get_or_init(Mutex::default)
    }

    /// Watching `dir` (and fsyncs of `dir` itself) until the guard drops.
    pub(crate) struct Watch {
        dir: PathBuf,
        pub(crate) seen: Arc<Mutex<Seen>>,
    }

    impl Watch {
        /// Fail every later fsync of `path`.
        pub(crate) fn fail(&self, path: &Path) {
            self.seen.lock().unwrap().failing.push(path.to_path_buf());
        }
        /// Let every fsync through again.
        pub(crate) fn heal(&self) {
            self.seen.lock().unwrap().failing.clear();
        }
        /// The paths fsync'd so far, and forget them.
        pub(crate) fn take_synced(&self) -> Vec<PathBuf> {
            std::mem::take(&mut self.seen.lock().unwrap().synced)
        }
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            watches().lock().unwrap().retain(|(d, _)| d != &self.dir);
        }
    }

    /// Watch the fsyncs of `dir` and of everything under it.
    pub(crate) fn watch(dir: &Path) -> Watch {
        let dir = std::fs::canonicalize(dir).unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let mut all = watches().lock().unwrap();
        all.push((dir.clone(), Arc::clone(&seen)));
        drop(all);
        Watch { dir, seen }
    }

    /// The injected answer for an fsync of `path`, if a watch covers it: an error where the watch
    /// fails it, else `None` and the fsync is made as always.
    pub(super) fn intercept(path: &Path) -> Option<std::io::Result<()>> {
        let absolute = std::path::absolute(path).ok()?;
        let watches = watches().lock().unwrap();
        let (_, seen) = watches.iter().find(|(d, _)| absolute.starts_with(d))?;
        let mut seen = seen.lock().unwrap();
        seen.synced.push(absolute.clone());
        if seen.failing.iter().any(|f| f == &absolute) {
            return Some(Err(std::io::Error::other("fsync failed (injected)")));
        }
        None
    }
}

/// The directory `path` names, `.` for an empty relative path (the parent of `data` is `.`).
fn as_dir(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

/// Create `dir` and any missing directory above it so that their names survive a power loss: after
/// the directories are made, the parent of every new one is fsync'd, up to the nearest directory
/// that was there already — the first that was not made now, whose own entry is as durable as
/// whatever made it. Fails closed: a parent that cannot be fsync'd is an error, and a caller that
/// acknowledges what it writes under `dir` must not do so.
fn create_dir_all_durable(
    dir: &Path,
    sync: &mut dyn FnMut(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut at = dir;
    loop {
        match std::fs::symlink_metadata(as_dir(at)) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(at.to_path_buf());
                match at.parent() {
                    Some(parent) => at = parent,
                    None => break,
                }
            }
            Err(e) => return Err(e),
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    // Outermost first: the entry of each new directory, in the directory above it.
    for new in missing.iter().rev() {
        sync(as_dir(new.parent().unwrap_or_else(|| Path::new(""))))?;
    }
    Ok(())
}

/// Create the store's directory `dir` so that its name, and the name of every directory made above
/// it, survive a power loss, before anything is written under it ([`prepare_store_root`]).
pub fn create_store_dir(dir: &Path) -> std::io::Result<()> {
    prepare_store_root(dir, &mut |at| sync_path(at))
}

/// `e` with what was being done to `path`, for the operator: the path is the one to look at.
fn at_path(e: std::io::Error, what: &str, path: &Path) -> std::io::Error {
    std::io::Error::new(e.kind(), format!("{what} {}: {e}", path.display()))
}

/// Create `dir` with any missing directory above it, so that the name of every directory made
/// survives a power loss: the directory holding each one made is fsync'd, outermost first, and one
/// that cannot be — whatever the reason, a directory NORA may not open included — is an error
/// naming it, before anything is written under `dir`. Directories that were there already are not
/// this call's to vouch for: an operator may keep the store under a directory NORA can search but
/// not read (0711, 0730). They are fsync'd as far as they can be — an earlier call may have made
/// them and failed — from `dir` up to the root of its filesystem; one that cannot be is logged and
/// ends the walk, and the call goes on.
fn prepare_store_root(
    dir: &Path,
    sync: &mut dyn FnMut(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut made = Vec::new();
    let mut at = dir;
    loop {
        match std::fs::symlink_metadata(as_dir(at)) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                made.push(at.to_path_buf());
                match at.parent() {
                    Some(parent) => at = parent,
                    None => break,
                }
            }
            Err(e) => return Err(at_path(e, "looking at", as_dir(at))),
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| at_path(e, "creating", dir))?;
    for new in made.iter().rev() {
        let holder = as_dir(new.parent().unwrap_or_else(|| Path::new("")));
        sync(holder).map_err(|e| at_path(e, "fsync of the directory naming a new one,", holder))?;
    }
    // What was there already: the outermost directory made is named in a directory synced above.
    let first_kept = match made.last() {
        Some(outermost) => as_dir(outermost.parent().unwrap_or_else(|| Path::new(""))),
        None => dir,
    };
    sync_kept_dirs(first_kept, made.is_empty(), sync);
    Ok(())
}

/// fsync, as far as they can be, the directories from `from` (itself only when `with_self`) up to
/// the root of its filesystem; a mount point's name belongs to the filesystem above, which mounts
/// it whatever its state. One that cannot be is logged and ends the walk.
fn sync_kept_dirs(
    from: &Path,
    with_self: bool,
    sync: &mut dyn FnMut(&Path) -> std::io::Result<()>,
) {
    use std::os::unix::fs::MetadataExt as _;
    let attempt = |sync: &mut dyn FnMut(&Path) -> std::io::Result<()>, at: &Path| match sync(at) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(dir = %at.display(), error = %e, "a directory above the store was not fsync'd; it was there before NORA started");
            false
        }
    };
    let Ok(real) = std::fs::canonicalize(from) else {
        return;
    };
    let Ok(device) = std::fs::metadata(&real).map(|m| m.dev()) else {
        return;
    };
    if with_self && !attempt(sync, &real) {
        return;
    }
    let mut at = real.as_path();
    while let Some(parent) = at.parent() {
        if std::fs::metadata(parent).map(|m| m.dev()).ok() != Some(device) {
            break;
        }
        if !attempt(sync, parent) {
            break;
        }
        at = parent;
    }
}

/// fsync `file` and every directory from its parent up to and including `root`: every entry on the
/// way to it inside the store. `file` must lie under `root`.
fn sync_up_to_root(
    root: &Path,
    file: &Path,
    sync: &mut dyn FnMut(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if !file.starts_with(root) || file == root {
        return Err(std::io::Error::other(format!(
            "{} is not under the store root {}",
            file.display(),
            root.display()
        )));
    }
    sync(file)?;
    let mut dir = file.parent();
    while let Some(at) = dir {
        sync(as_dir(at))?;
        if at == root {
            break;
        }
        dir = at.parent();
    }
    Ok(())
}

/// Local filesystem storage backend (zero-config default). Hash pins live in an
/// NDJSON sidecar next to the artifacts.
pub struct LocalStorage {
    base_path: PathBuf,
    pins: Arc<HashPinStore>,
    /// Per-key commit locks, see [`Self::commit_lock`].
    commit_locks: crate::PublishLocks,
    /// This instance's staging directory, see [`Staging`].
    staging: StagingCell,
    /// Outcome of the last write probe, served by `health_check()`. Starts `false`, so
    /// readiness gates until the maintenance loop's first tick has probed the disk; a
    /// probe per health request would put disk I/O, and a disk that hangs, on the probe.
    cached_reachable: AtomicBool,
    /// Unix seconds of the last probe (`0` = never). A verdict older than
    /// `HEALTH_MAX_STALE_SECS` is treated as unreachable, so a maintenance loop that stops
    /// un-readies the instance instead of pinning a stale `true`.
    last_refresh_unix: AtomicU64,
    /// Set while a write probe runs, see `refresh_reachability`.
    probing: Arc<AtomicBool>,
    /// Bytes stored, as last counted by `refresh_total_size`.
    cached_total_size: AtomicU64,
}

/// Clears the probe-running flag when the probe ends, however it ends.
struct ProbeDone(Arc<AtomicBool>);

impl Drop for ProbeDone {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Name prefix of the write probe's file, in the storage root.
const HEALTH_PROBE_PREFIX: &str = ".nora-health-probe.";

/// A step of the local write probe, in the order [`probe`] takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeStep {
    /// Create the storage directory if it is not there.
    Directory,
    /// Create a new probe file: one that exists already passes on a read-only directory.
    Create,
    Write,
    /// fsync the file: a disk that takes a write into the page cache and fails to flush it
    /// takes no artifact either.
    Sync,
    Remove,
}

/// What the write probe does on a disk, one call per step.
trait ProbeDisk {
    fn run(&mut self, step: ProbeStep) -> std::io::Result<()>;
}

/// Take the probe's steps on `disk`: the directory, a new file, a write, an fsync, the file
/// removed. The disk takes writes only if every step succeeds; once the file is created it
/// is removed whatever fails after.
fn probe(disk: &mut impl ProbeDisk) -> bool {
    if disk.run(ProbeStep::Directory).is_err() || disk.run(ProbeStep::Create).is_err() {
        return false;
    }
    let written = disk.run(ProbeStep::Write).is_ok() && disk.run(ProbeStep::Sync).is_ok();
    let removed = disk.run(ProbeStep::Remove).is_ok();
    written && removed
}

/// The probe's steps on the local disk, on the file `path` under `base`.
struct OnDisk<'a> {
    base: &'a Path,
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl OnDisk<'_> {
    fn file(&mut self) -> std::io::Result<&mut std::fs::File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("no probe file"))
    }
}

impl ProbeDisk for OnDisk<'_> {
    fn run(&mut self, step: ProbeStep) -> std::io::Result<()> {
        use std::io::Write as _;
        match step {
            ProbeStep::Directory => std::fs::create_dir_all(self.base),
            ProbeStep::Create => {
                self.file = Some(std::fs::File::create_new(&self.path)?);
                Ok(())
            }
            ProbeStep::Write => self.file()?.write_all(b"ok"),
            ProbeStep::Sync => self.file()?.sync_all(),
            ProbeStep::Remove => {
                self.file = None;
                std::fs::remove_file(&self.path)
            }
        }
    }
}

/// The write probe under `base` ([`probe`]): only a store that takes a durable write passes.
/// `base.exists()` is not a health signal — a read-only mount or a full disk where the
/// directory already exists would still pass.
fn write_probe(base: &Path) -> bool {
    #[cfg(test)]
    crate::test_helpers::wait_while_disk_hangs(base);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = base.join(format!(
        "{HEALTH_PROBE_PREFIX}{}.{}",
        std::process::id(),
        seq
    ));
    probe(&mut OnDisk {
        base,
        path,
        file: None,
    })
}

/// Bytes of the stored artifacts under `path`, walking the whole tree. At the root it
/// leaves out the pin sidecar, a write probe in flight (the count runs beside it), `tmp/` (in-flight streamed uploads — transient staging,
/// not stored artifacts; counting it makes the storage gauge sawtooth during pushes) and
/// the staging directory (writes in progress, see `Staging`).
fn dir_size(path: &Path, is_root: bool) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if is_root
                    && path.file_name().is_some_and(|n| {
                        n == PIN_FILE || n.to_string_lossy().starts_with(HEALTH_PROBE_PREFIX)
                    })
                {
                    continue;
                }
                total += entry.metadata().map(|m| m.len()).unwrap_or(0);
            } else if path.is_dir() {
                if is_root
                    && path
                        .file_name()
                        .is_some_and(|n| n == "tmp" || n == crate::validation::STAGING_DIR)
                {
                    continue;
                }
                total += dir_size(&path, false);
            }
        }
    }
    total
}

impl LocalStorage {
    pub fn new(path: &str) -> Self {
        // One spelling of the store root for every check of it: without trailing separators,
        // `store/` naming a dangling link would read as missing (stat and lstat both follow a
        // trailing slash) where `store` reads as the link it is.
        let trimmed = path.trim_end_matches('/');
        let base_path = PathBuf::from(if trimmed.is_empty() && !path.is_empty() {
            "/"
        } else {
            trimmed
        });
        let pins = Arc::new(HashPinStore::new(base_path.join(PIN_FILE)));
        Self {
            base_path,
            pins,
            commit_locks: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            staging: Arc::new(std::sync::OnceLock::new()),
            cached_reachable: AtomicBool::new(false),
            last_refresh_unix: AtomicU64::new(0),
            probing: Arc::new(AtomicBool::new(false)),
            cached_total_size: AtomicU64::new(0),
        }
    }

    /// Serialize the two durable steps of a write to one key: publishing the body
    /// (the `rename`) and recording its hash pin (the NDJSON append).
    ///
    /// They are separate artifacts, so without this two writers of one key
    /// interleave into "body from A, last pin from B", and the next read fails
    /// hash-pin verification on bytes nobody tampered with — `INTEGRITY VIOLATION:
    /// refusing to serve tampered artifact` on a healthy object (#1041, surfaced by
    /// `nora migrate` on a Docker pull-through cache: 1 of 4039 keys). The object
    /// backends are unaffected, since there the pin travels in the object's own
    /// metadata, written in the same request as the body.
    ///
    /// The lock lives in the backend and not in a caller, so no future writer can
    /// reintroduce the split by forgetting to take `AppState::publish_lock` — which
    /// is exactly how the docker proxy-cache fill produced it.
    ///
    /// It narrows the crash window rather than closing it: a process that dies
    /// between the rename and the append still leaves the pair diverged, and an
    /// operator repairs that by rewriting the key (the body is intact, only the pin
    /// is stale).
    fn commit_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        crate::acquire_publish_lock(&self.commit_locks, key)
    }

    /// Open `key` with its pin, both of one version (#1153). A write publishes body and pin
    /// under the key's commit lock, renaming the body first; a read in between would pair the
    /// new body with the old pin. A key written by this process has a lock, and the read waits
    /// for it. A key without one is read without waiting, then asked again: a write that began
    /// meanwhile created its lock before its rename, and the read is done again under it.
    /// Reads never add locks, so they cost the lock map nothing.
    async fn open_version(&self, key: &str) -> Result<(fs::File, std::fs::Metadata, Recorded)> {
        let path = self.key_to_path(key);
        let held = || self.commit_locks.lock().get(key).cloned();
        if held().is_none() {
            let (file, meta) = open_object(&path).await?;
            let recorded = self.pins.get(key);
            if held().is_none() {
                return Ok((file, meta, recorded));
            }
        }
        let lock = self.commit_lock(key);
        let _commit = lock.lock().await;
        let (file, meta) = open_object(&path).await?;
        Ok((file, meta, self.pins.get(key)))
    }

    /// Record `sha256` for `key`, on the blocking pool (the append is
    /// filesystem I/O). Fails closed: an artifact whose pin did not reach the
    /// disk would silently downgrade to open-world after the next restart — the
    /// #582/#604 bypass — so the write reports failure instead.
    ///
    /// On an immutable registry the client's retry hits the 409 guard and never
    /// re-runs this, so the orphaned body stays unpinned until an operator
    /// `repin`s it — still strictly better than a silent success.
    async fn record(&self, key: &str, sha256: &str, annotations: &Annotations) -> Result<()> {
        let pins = Arc::clone(&self.pins);
        let key_owned = key.to_string();
        let hash = sha256.to_ascii_lowercase();
        let annotations = annotations.clone();
        tokio::task::spawn_blocking(move || pins.record(&key_owned, &hash, &annotations))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
            .map_err(|e| {
                tracing::error!(error = %e, key = %key, "hash-pin record failed");
                StorageError::Io(std::io::Error::other(format!(
                    "hash-pin record failed: {e}"
                )))
            })
    }

    /// Drop the pin of `key`, for a write that stored bytes without a digest: the pin of the
    /// bytes it replaced must not outlive them (#1154). The object store gets this from the
    /// write itself, which replaces the object's attributes. A key without a pin writes nothing.
    /// Fails closed, as [`record`](Self::record) does: a stale pin left behind would
    /// fail every later read of the new bytes.
    async fn forget(&self, key: &str) -> Result<()> {
        let pins = Arc::clone(&self.pins);
        let key_owned = key.to_string();
        tokio::task::spawn_blocking(move || pins.remove(&key_owned))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
            .map_err(|e| {
                StorageError::Io(std::io::Error::other(format!(
                    "hash-pin tombstone failed: {e}"
                )))
            })
    }

    /// Create a new temp file for a write of `dest`, in this instance's staging
    /// directory (see [`Staging`]).
    #[cfg(test)]
    async fn create_tmp(&self, dest: &Path) -> Result<(TmpFileGuard, fs::File)> {
        self.create_tmp_in(dest, TmpPlace::Staging).await
    }

    /// Create a new temp file for a write of `dest` at `place`, under a name no file
    /// has yet.
    ///
    /// A name beside the key can be exactly a stored key's name (a raw upload
    /// `x.tmp.<pid>.<seq>`), and staging can hold anything a crash left. The file is
    /// therefore created exclusively (`O_EXCL`): a name that is taken is skipped for
    /// the next candidate, and an existing file is never opened, truncated or renamed
    /// away. The guard is armed only once the file is ours, so it can never remove
    /// somebody else's. The candidates' sequence numbers are drawn here, on the
    /// caller's thread; the staging directory is opened on the blocking pool.
    async fn create_tmp_in(
        &self,
        dest: &Path,
        place: TmpPlace,
    ) -> Result<(TmpFileGuard, fs::File)> {
        let seqs: Vec<u64> = (0..TMP_CREATE_ATTEMPTS).map(|_| next_tmp_seq()).collect();
        let cell = Arc::clone(&self.staging);
        let root = self.base_path.clone();
        let dest = dest.to_path_buf();
        // CANCEL-SAFETY: the file is created and its guard armed inside one blocking task,
        // and the guard travels in the task's output. If this future is dropped, tokio
        // drops that output with the JoinHandle or when the task completes, so the guard
        // still removes the file; a task not yet started at runtime shutdown never runs.
        let (guard, file) = tokio::task::spawn_blocking(move || {
            let staging = match place {
                TmpPlace::Staging => staging_dir_sync(&cell, &root),
                TmpPlace::BesideKey => None,
            };
            create_tmp_sync(seqs.into_iter().map(|seq| match staging {
                Some(dir) => dir.join(staging_tmp_name(seq)),
                None => tmp_path_with_seq(&dest, seq),
            }))
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))?;
        Ok((guard, fs::File::from_std(file)))
    }

    /// Write `data` to a new temp file for `dest` at `place` and make it durable; the
    /// caller renames it into place.
    async fn write_tmp(&self, dest: &Path, data: &[u8], place: TmpPlace) -> Result<TmpFileGuard> {
        let (tmp, mut file) = self.create_tmp_in(dest, place).await?;
        file.write_all(data).await?;
        file.flush().await?;
        file.sync_all().await?;
        Ok(tmp)
    }

    /// Make the directories on the way to `path` durably ([`create_dir_all_durable`]).
    async fn make_parent_durable(&self, path: &Path) -> Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let parent = parent.to_path_buf();
        let made = tokio::task::spawn_blocking(move || {
            create_dir_all_durable(&parent, &mut |dir| sync_path(dir))
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
        match made {
            Ok(()) => Ok(()),
            Err(e) => Err(write_failure(&self.base_path, path, e).await),
        }
    }

    /// What a conditional create that `linked` a file at `path` found: a name that was taken is
    /// `Existing`, and a new one is pinned and made durable up to the store's root before `New`.
    async fn finish_create(
        &self,
        key: &str,
        path: &Path,
        sha256: &str,
        linked: std::io::Result<()>,
    ) -> Result<Created> {
        match linked {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Ok(Created::Existing)
            }
            Err(e) => return Err(write_failure(&self.base_path, path, e).await),
        }
        self.record(key, sha256, &Annotations::default()).await?;
        self.sync_key(key).await?;
        Ok(Created::New)
    }

    /// Copy `src` to a new temp file for `dest` at `place` and make it durable; the
    /// caller renames it into place.
    async fn copy_to_tmp(&self, src: &Path, dest: &Path, place: TmpPlace) -> Result<TmpFileGuard> {
        let mut reader = fs::File::open(src).await?;
        let (tmp, mut writer) = self.create_tmp_in(dest, place).await?;
        let mut buf = vec![0u8; 8 * 1024 * 1024]; // 8 MiB chunks
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).await?;
        }
        writer.flush().await?;
        // Durability: fsync the copied data before publishing it. flush() only pushes
        // to the OS; sync_all() makes it crash-durable, matching the put() path (the
        // direct-rename branch relies on the caller having fsync'd src).
        writer.sync_all().await?;
        Ok(tmp)
    }

    /// This instance's staging directory, once a write has opened it.
    #[cfg(test)]
    fn staging_dir(&self) -> Option<PathBuf> {
        self.staging
            .get()
            .and_then(|staging| staging.as_ref())
            .map(|staging| staging.dir.clone())
    }

    fn key_to_path(&self, key: &str) -> PathBuf {
        self.base_path.join(key)
    }

    /// Every key under `dir` that starts with `prefix`, or an error if any of it could not be
    /// read ([`walk_listing`]): the full walk the listing tests compare a prefix's listing with.
    #[cfg(test)]
    fn list_files_sync(
        dir: &Path,
        base: &Path,
        prefix: &str,
        results: &mut Vec<String>,
    ) -> std::result::Result<(), StorageError> {
        walk_listing(dir, base, prefix, &mut |key, _| results.push(key))
    }

    /// Like [`Self::list_files_sync`] but also captures size/mtime from each
    /// file's metadata during the walk, so callers do not need a follow-up
    /// `stat()` per key (#738). Uses `std::fs::metadata` (symlink-following) to
    /// match the semantics of [`StorageBackend::stat`].
    fn list_files_with_meta_sync(
        base: &Path,
        prefix: &str,
        results: &mut Vec<(String, FileMeta)>,
    ) -> std::result::Result<(), StorageError> {
        walk_store(base, prefix, &mut |key, metadata| {
            let modified = metadata
                .modified()
                .ok()
                .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            results.push((
                key,
                FileMeta {
                    size: metadata.len(),
                    modified,
                },
            ));
        })
    }
}

#[async_trait]
impl StorageBackend for LocalStorage {
    async fn put(
        &self,
        key: &str,
        data: &[u8],
        sha256: &str,
        annotations: &Annotations,
    ) -> Result<()> {
        let path = self.key_to_path(key);

        // Create parent directories
        if let Some(parent) = path.parent() {
            if let Err(e) = fs::create_dir_all(parent).await {
                return Err(write_failure(&self.base_path, &path, e).await);
            }
        }

        // Atomic write: write a temp file in staging, fsync, rename into place.
        // This prevents readers from seeing partial/truncated data during write.
        // Body and pin are published as one critical section (#1041, see commit_lock).
        let lock = self.commit_lock(key);
        let _commit = lock.lock().await;
        // CANCEL-SAFETY: the guard removes the temp file however the write ends —
        // error or cancellation at any `.await`, `create_tmp_in` included — until the
        // rename publishes it.
        let tmp = self.write_tmp(&path, data, TmpPlace::Staging).await?;
        let tmp = match fs::rename(tmp.path(), &path).await {
            Ok(()) => tmp,
            // The key's directory is on another filesystem than staging (a registry
            // directory mounted on its own): redo the write beside the key, where the
            // rename cannot cross. The staged copy goes with its guard.
            Err(e) if e.raw_os_error() == Some(EXDEV) => {
                drop(tmp);
                let beside = self.write_tmp(&path, data, TmpPlace::BesideKey).await?;
                if let Err(e) = fs::rename(beside.path(), &path).await {
                    return Err(write_failure(&self.base_path, &path, e).await);
                }
                beside
            }
            Err(e) => return Err(write_failure(&self.base_path, &path, e).await),
        };
        tmp.published();
        // Durability: make the rename's directory entry survive power-loss.
        sync_parent_dir(&path).await?;
        self.record(key, sha256, annotations).await
    }

    fn conditional_create(&self) -> ConditionalCreate {
        ConditionalCreate::Known
    }

    /// A new name for a durable temp file, made with `link`, which never replaces a file at the
    /// name: of two writers of one key exactly one links, the other finds the key taken. The
    /// directories on the way are made durably first, the data and pin before the name, and the
    /// whole path up to the store's root is fsync'd before `New` is returned.
    async fn put_if_absent(&self, key: &str, data: &[u8], sha256: &str) -> Result<Created> {
        let path = self.key_to_path(key);
        self.make_parent_durable(&path).await?;
        let lock = self.commit_lock(key);
        let _commit = lock.lock().await;
        // CANCEL-SAFETY: the guard removes the temp name however the write ends; once the link
        // is made the key holds the data under its own name, and the temp name goes with the guard.
        let tmp = self.write_tmp(&path, data, TmpPlace::Staging).await?;
        let linked = match fs::hard_link(tmp.path(), &path).await {
            Err(e) if e.raw_os_error() == Some(EXDEV) => {
                drop(tmp);
                let beside = self.write_tmp(&path, data, TmpPlace::BesideKey).await?;
                let linked = fs::hard_link(beside.path(), &path).await;
                drop(beside);
                linked
            }
            other => {
                drop(tmp);
                other
            }
        };
        self.finish_create(key, &path, sha256, linked).await
    }

    /// The file at `src` under a new name, as [`put_if_absent`](Self::put_if_absent) does with
    /// bytes: `src` itself is linked under the key when it is on the store's filesystem, a durable
    /// copy of it beside the key when not, and no copy is held in memory. A file at the name is
    /// never replaced: no byte of `src` reaches a key that is there.
    async fn put_from_path_if_absent(
        &self,
        key: &str,
        src: &Path,
        sha256: &str,
    ) -> Result<Created> {
        let path = self.key_to_path(key);
        self.make_parent_durable(&path).await?;
        let lock = self.commit_lock(key);
        let _commit = lock.lock().await;
        // CANCEL-SAFETY: a link is made whole or not at all; the copy beside the key goes with its
        // guard however the write ends, and `src` stays the caller's to remove.
        let linked = match fs::hard_link(src, &path).await {
            Err(e) if e.raw_os_error() == Some(EXDEV) => {
                let beside = self.copy_to_tmp(src, &path, TmpPlace::BesideKey).await?;
                let linked = fs::hard_link(beside.path(), &path).await;
                drop(beside);
                linked
            }
            other => other,
        };
        self.finish_create(key, &path, sha256, linked).await
    }

    async fn sync_key(&self, key: &str) -> Result<()> {
        let (root, path) = (self.base_path.clone(), self.key_to_path(key));
        tokio::task::spawn_blocking(move || sync_up_to_root(&root, &path, &mut |p| sync_path(p)))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())))
            .map_err(|e| {
                if is_missing(&e) {
                    StorageError::NotFound
                } else {
                    StorageError::Io(e)
                }
            })
    }

    async fn get(&self, key: &str) -> Result<(Bytes, Recorded)> {
        // `open_version` returns the pin with the file (#1153). A pin looked up after the read
        // can belong to the previous body, because a write renames the new body into place
        // before it records the new pin.
        let (mut file, meta, recorded) = self.open_version(key).await?;

        // Sized from the file at hand (a write replaces it by a rename, so its length holds):
        // read to its end, the buffer is the file once, not grown by doubling to twice its
        // size, and goes on as the body without a copy (#1305).
        let mut buffer = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.read_to_end(&mut buffer).await?;

        Ok((Bytes::from(buffer), recorded))
    }

    async fn recorded(&self, key: &str) -> Recorded {
        self.pins.get(key)
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let path = self.key_to_path(key);
        // Body and pin leave as one critical section, as they arrive (#1041, see commit_lock):
        // a write of this key between the two steps would lose the pin it just recorded.
        let lock = self.commit_lock(key);
        let _commit = lock.lock().await;

        if let Err(e) = fs::remove_file(&path).await {
            // A directory is not an object; unlink(2) refuses it with EISDIR on Linux and
            // EPERM on macOS, so ask the path rather than the error.
            let is_dir = fs::metadata(&path).await.is_ok_and(|m| m.is_dir());
            return Err(if is_dir || is_missing(&e) {
                StorageError::NotFound
            } else {
                StorageError::Io(e)
            });
        }

        // A lost tombstone is fail-safe — a stale pin at worst yields a future
        // IntegrityViolation, healable via `repin` — so the delete still
        // reports success: the authoritative action (byte removal) is done.
        if let Err(e) = self.forget(key).await {
            tracing::warn!(
                error = %e,
                key = %key,
                "hash-pin tombstone write failed; stale pin left (repin to heal)"
            );
        }

        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let base = self.base_path.clone();
        let prefix = prefix.to_string();

        // Use blocking task for filesystem traversal
        tokio::task::spawn_blocking(move || {
            let mut results = Vec::new();
            walk_store(&base, &prefix, &mut |key, _| results.push(key))?;
            results.sort();
            Ok(results)
        })
        .await
        .map_err(|e| StorageError::Io(std::io::Error::other(format!("list task panicked: {e}"))))?
    }

    async fn list_with_meta(&self, prefix: &str) -> Result<Vec<(String, FileMeta)>> {
        let base = self.base_path.clone();
        let prefix = prefix.to_string();

        tokio::task::spawn_blocking(move || {
            let mut results = Vec::new();
            Self::list_files_with_meta_sync(&base, &prefix, &mut results)?;
            results.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(results)
        })
        .await
        .map_err(|e| StorageError::Io(std::io::Error::other(format!("list task panicked: {e}"))))?
    }

    async fn stat(&self, key: &str) -> Option<FileMeta> {
        let path = self.key_to_path(key);
        let metadata = fs::metadata(&path).await.ok().filter(|m| m.is_file())?;
        let modified = metadata
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        Some(FileMeta {
            size: metadata.len(),
            modified,
        })
    }

    async fn health_check(&self) -> bool {
        // The verdict of the last write probe, which the maintenance loop takes once a tick
        // (`refresh_reachability`): a health request does no disk I/O, so a disk that hangs
        // cannot hang the probe. It expires like the object store's: a loop that stopped
        // probing lets the window lapse and un-readies the instance.
        self.cached_reachable.load(Ordering::Relaxed)
            && crate::cache_ttl::is_within_ttl(
                self.last_refresh_unix.load(Ordering::Relaxed),
                super::HEALTH_MAX_STALE_SECS,
            )
    }

    async fn total_size(&self) -> u64 {
        self.cached_total_size.load(Ordering::Relaxed)
    }

    fn backend_name(&self) -> &'static str {
        "local"
    }

    async fn refresh_reachability(&self) {
        // At most one probe at a time. A probe that has not come back is a disk that does
        // not answer: record that, rather than queue a second probe (and a second blocked
        // thread) behind it each tick.
        let writable = if self.probing.swap(true, Ordering::AcqRel) {
            false
        } else {
            let done = ProbeDone(Arc::clone(&self.probing));
            let base = self.base_path.clone();
            // On its own blocking thread, the probe runs to its end even when the tick that
            // started it is cut at its deadline; only then is the flag cleared.
            tokio::task::spawn_blocking(move || {
                let _done = done;
                write_probe(&base)
            })
            .await
            .unwrap_or(false)
        };
        self.cached_reachable.store(writable, Ordering::Relaxed);
        // Stamp every run, writable or not: `health_check` expires the verdict when the
        // loop stops.
        self.last_refresh_unix
            .store(crate::cache_ttl::now_unix(), Ordering::Relaxed);
    }

    async fn require_present(&self) -> Result<()> {
        let absent = |kind| StorageError::StoreAbsent {
            path: self.base_path.display().to_string(),
            kind,
        };
        match tokio::fs::metadata(&self.base_path).await {
            Ok(metadata) if metadata.is_dir() => Ok(()),
            Ok(_) => Err(absent(std::io::ErrorKind::NotADirectory)),
            Err(e) => Err(absent(e.kind())),
        }
    }

    async fn refresh_total_size(&self) {
        // The whole tree, as long as it takes; health requests read the count.
        let base = self.base_path.clone();
        if let Ok(total) = tokio::task::spawn_blocking(move || dir_size(&base, true)).await {
            self.cached_total_size.store(total, Ordering::Relaxed);
        }
    }

    async fn prepare(&self) {
        let cell = Arc::clone(&self.staging);
        let root = self.base_path.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            staging_dir_sync(&cell, &root);
        })
        .await
        {
            tracing::warn!(error = %e, "Opening the staging directory failed");
        }
    }

    async fn server_presence(&self) -> ServerPresence {
        let cell = Arc::clone(&self.staging);
        let root = self.base_path.clone();
        tokio::task::spawn_blocking(move || {
            let own = cell
                .get()
                .and_then(Option::as_ref)
                .map(|staging| staging.dir.as_path());
            staging_presence(&root, own)
        })
        .await
        .unwrap_or(ServerPresence::Unknown)
    }

    async fn put_from_path(
        &self,
        key: &str,
        src: &Path,
        sha256: Option<&str>,
        annotations: &Annotations,
    ) -> Result<()> {
        let dest = self.key_to_path(key);
        if let Some(parent) = dest.parent() {
            if let Err(e) = fs::create_dir_all(parent).await {
                return Err(write_failure(&self.base_path, &dest, e).await);
            }
        }
        // Body and pin are published as one critical section (#1041, see commit_lock).
        let lock = self.commit_lock(key);
        let _commit = lock.lock().await;
        // Try atomic rename first; fall back to streaming copy on EXDEV
        // (cross-device link — src and dest on different filesystems).
        match fs::rename(src, &dest).await {
            Ok(()) => {
                // Durability: make the rename's directory entry survive power-loss.
                sync_parent_dir(&dest).await?;
            }
            Err(e) if e.raw_os_error() == Some(EXDEV) => {
                // Each writer stages its own copy: two fills of one blob must not share
                // (and truncate, and rename away) one temp file.
                // CANCEL-SAFETY: as in put(), the guard removes the temp file on error
                // or cancellation until the rename publishes it.
                let tmp = self.copy_to_tmp(src, &dest, TmpPlace::Staging).await?;
                let tmp = match fs::rename(tmp.path(), &dest).await {
                    Ok(()) => tmp,
                    // dest is on another filesystem than staging too: copy beside it.
                    Err(e) if e.raw_os_error() == Some(EXDEV) => {
                        drop(tmp);
                        let beside = self.copy_to_tmp(src, &dest, TmpPlace::BesideKey).await?;
                        if let Err(e) = fs::rename(beside.path(), &dest).await {
                            return Err(write_failure(&self.base_path, &dest, e).await);
                        }
                        beside
                    }
                    Err(e) => return Err(write_failure(&self.base_path, &dest, e).await),
                };
                tmp.published();
                // Durability: make the rename's directory entry durable.
                sync_parent_dir(&dest).await?;
                let _ = fs::remove_file(src).await;
            }
            Err(e) => return Err(write_failure(&self.base_path, &dest, e).await),
        }
        match sha256 {
            Some(hash) => self.record(key, hash, annotations).await,
            None => self.forget(key).await,
        }
    }

    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> Result<()> {
        let src_path = self.key_to_path(src);
        let dst_path = self.key_to_path(dst);
        // A directory is not an object (see `open_object`).
        if fs::metadata(&src_path).await.is_ok_and(|m| m.is_dir()) {
            return Err(StorageError::NotFound);
        }
        if let Some(parent) = dst_path.parent() {
            if let Err(e) = fs::create_dir_all(parent).await {
                return Err(write_failure(&self.base_path, &dst_path, e).await);
            }
        }
        // Body and pin are published as one critical section (#1041, see commit_lock).
        let (first, second) = if src < dst { (src, dst) } else { (dst, src) };
        let first_lock = self.commit_lock(first);
        let _first = first_lock.lock().await;
        let _second = if first == second {
            None
        } else {
            Some(self.commit_lock(second).lock_owned().await)
        };
        // Hard link: the two keys share one inode, so a mounted blob costs no
        // extra bytes and cannot drift from its source.
        let linked = match fs::hard_link(&src_path, &dst_path).await {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Err(e) = fs::remove_file(&dst_path).await {
                    return Err(write_failure(&self.base_path, &dst_path, e).await);
                }
                fs::hard_link(&src_path, &dst_path).await
            }
            other => other,
        };
        match linked {
            Ok(()) => {
                // A hard link shares the source inode and thus its mtime; a freshly
                // published object must look fresh so GC's grace window covers an
                // in-flight mount whose referencing manifest lands next (the
                // byte-copy fallback below gets a current mtime from the new file,
                // and S3 copy stamps a current LastModified). Sharing the inode means
                // this also refreshes the source's mtime, which can only defer the
                // source's own grace-based collection (fail-safe), never delete early.
                // Best-effort: a failed stamp only leaves the old mtime — never fail
                // the mount for it.
                let touch = dst_path.clone();
                if let Err(e) = tokio::task::spawn_blocking(move || {
                    std::fs::File::open(&touch)
                        .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                })
                .await
                .map_err(std::io::Error::other)
                .and_then(|inner| inner)
                {
                    tracing::warn!(dst = %dst, error = %e, "copy: could not refresh mtime of linked object");
                }
                sync_parent_dir(&dst_path).await?;
            }
            Err(e) if is_missing(&e) => return Err(StorageError::NotFound),
            // Cross-device, or a filesystem without links — copy the bytes.
            Err(_) => {
                fs::copy(&src_path, &dst_path).await.map_err(|e| {
                    if is_missing(&e) {
                        StorageError::NotFound
                    } else {
                        StorageError::Io(e)
                    }
                })?;
                sync_parent_dir(&dst_path).await?;
            }
        }
        let source = self.pins.get(src);
        match sha256.map(str::to_ascii_lowercase).or(source.sha256) {
            Some(hash) => self.record(dst, &hash, &source.annotations).await,
            None => self.forget(dst).await,
        }
    }

    async fn get_reader(
        &self,
        key: &str,
    ) -> Result<(u64, Recorded, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        let (file, meta, recorded) = self.open_version(key).await?;
        Ok((meta.len(), recorded, Box::pin(file)))
    }

    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let (mut file, meta, recorded) = self.open_version(key).await?;
        let size = meta.len();
        if start > 0 {
            file.seek(std::io::SeekFrom::Start(start)).await?;
        }
        let len = end.saturating_sub(start) + 1;
        Ok((size, recorded.sha256, Box::pin(file.take(len))))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    /// The store root on a fresh path (#1210): every directory made is created, and the directory
    /// above each new one is fsync'd, outermost first, up to the first that was there already. A
    /// root that is there already syncs nothing.
    #[test]
    fn a_fresh_store_root_is_durable_up_to_the_first_directory_that_was_there() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a/b/store");
        let mut synced = Vec::new();
        super::create_dir_all_durable(&root, &mut |p| {
            synced.push(p.to_path_buf());
            super::sync_path(p)
        })
        .unwrap();
        assert!(root.is_dir());
        assert_eq!(
            synced,
            [
                dir.path().to_path_buf(),
                dir.path().join("a"),
                dir.path().join("a/b")
            ]
        );
        let mut again = Vec::new();
        super::create_dir_all_durable(&root, &mut |p| {
            again.push(p.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert!(again.is_empty(), "{again:?}");
        super::create_store_dir(&dir.path().join("c/store")).unwrap();
        assert!(dir.path().join("c/store").is_dir());
    }

    /// The store root on every call (#1210): a directory made now whose holder cannot be fsync'd —
    /// for any reason, NORA not being let open it included — fails the call, naming the holder.
    /// Directories that were there already, made by an earlier call that failed included, are
    /// fsync'd up the filesystem as far as they can be, and one that cannot be does not fail it.
    #[test]
    fn a_store_root_is_synced_up_its_filesystem_on_every_call() {
        let dir = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(dir.path()).unwrap();
        let root = top.join("a/b/store");
        let prepare = |fail: Option<(&std::path::Path, std::io::ErrorKind)>| {
            let mut synced = Vec::new();
            let result = super::prepare_store_root(&root, &mut |p| {
                synced.push(p.to_path_buf());
                match fail {
                    Some((at, kind)) if p == at => Err(std::io::Error::from(kind)),
                    _ => Ok(()),
                }
            });
            (result, synced)
        };
        let (failed, _) = prepare(Some((&top.join("a"), std::io::ErrorKind::Other)));
        assert!(failed.is_err());
        assert!(root.is_dir());
        for _ in 0..2 {
            let (again, synced) = prepare(None);
            again.unwrap();
            for dir in [root.clone(), top.join("a/b"), top.join("a"), top.clone()] {
                assert!(
                    synced.contains(&dir),
                    "{} not fsync'd: {synced:?}",
                    dir.display()
                );
            }
        }
        let (stopped, synced) =
            prepare(Some((&top.join("a"), std::io::ErrorKind::PermissionDenied)));
        stopped.unwrap();
        assert!(synced.contains(&top.join("a")), "{synced:?}");
        assert!(
            !synced.contains(&top),
            "went on above a directory it may not open: {synced:?}"
        );
        let (kept_fails, _) = prepare(Some((&top.join("a/b"), std::io::ErrorKind::Other)));
        kept_fails.unwrap();

        // A directory made now under one NORA may not open: an error naming that one.
        let fresh = top.join("a/b/other");
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            let _ = std::fs::remove_dir(&fresh);
            let err = super::prepare_store_root(&fresh, &mut |p| {
                if p == top.join("a/b") {
                    Err(std::io::Error::from(kind))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert!(
                err.to_string().contains(top.join("a/b").to_str().unwrap()),
                "{kind:?}: {err}"
            );
        }
    }

    /// A store root whose entry cannot be made durable is an error: the directory above it — above
    /// the root — fails its fsync, and the root is not taken for one.
    #[test]
    fn a_store_root_whose_entry_cannot_be_synced_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a/store");
        for failing in [dir.path().to_path_buf(), dir.path().join("a")] {
            let _ = std::fs::remove_dir_all(dir.path().join("a"));
            let err = super::create_dir_all_durable(&root, &mut |p| {
                if p == failing {
                    Err(std::io::Error::other("fsync failed"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(err.to_string(), "fsync failed", "{}", failing.display());
        }
    }

    /// A key is made durable with every directory on its way, up to and including the store root;
    /// any of them failing its fsync fails it, and a path outside the root is refused.
    #[test]
    fn a_key_is_synced_with_every_directory_up_to_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("s");
        std::fs::create_dir_all(root.join("nuget/x")).unwrap();
        std::fs::write(root.join("nuget/x/f"), b"1").unwrap();
        let file = root.join("nuget/x/f");
        let mut synced = Vec::new();
        super::sync_up_to_root(&root, &file, &mut |p| {
            synced.push(p.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            synced,
            [
                file.clone(),
                root.join("nuget/x"),
                root.join("nuget"),
                root.clone()
            ]
        );
        for failing in &synced {
            let failed = super::sync_up_to_root(&root, &file, &mut |p| {
                if p == failing {
                    Err(std::io::Error::other("fsync failed"))
                } else {
                    Ok(())
                }
            });
            assert!(failed.is_err(), "{}", failing.display());
        }
        assert!(super::sync_up_to_root(&root, &dir.path().join("f"), &mut |_| Ok(())).is_err());
        assert!(super::sync_up_to_root(&root, &root, &mut |_| Ok(())).is_err());
    }

    /// Writers at once creating one key (#1210): exactly one of them does, the key holds its
    /// bytes, and the others are told the key is there.
    #[tokio::test]
    async fn writers_at_once_creating_one_key_one_of_them_does() {
        use crate::storage::{Created, StorageBackend};
        use sha2::Digest as _;
        let dir = tempfile::tempdir().unwrap();
        let storage = super::LocalStorage::new(dir.path().join("s").to_str().unwrap());
        for round in 0..8 {
            let key = format!("nuget/hosted/x/{round}/version.json");
            let bodies: Vec<Vec<u8>> = (0..8).map(|n| format!("writer {n}").into_bytes()).collect();
            let shas: Vec<String> = bodies
                .iter()
                .map(|b| hex::encode(sha2::Sha256::digest(b)))
                .collect();
            let outcomes = futures::future::join_all(
                bodies
                    .iter()
                    .zip(&shas)
                    .map(|(b, sha)| storage.put_if_absent(&key, b, sha)),
            )
            .await;
            let created: Vec<usize> = outcomes
                .iter()
                .enumerate()
                .filter(|(_, o)| matches!(o, Ok(Created::New)))
                .map(|(n, _)| n)
                .collect();
            assert_eq!(created.len(), 1, "{outcomes:?}");
            assert!(outcomes
                .iter()
                .all(|o| matches!(o, Ok(Created::New) | Ok(Created::Existing))));
            assert_eq!(
                &storage.get(&key).await.unwrap().0[..],
                &bodies[created[0]][..]
            );
            let again = storage
                .put_if_absent(&key, b"later", &shas[0])
                .await
                .unwrap();
            assert_eq!(again, Created::Existing);
            assert_eq!(
                &storage.get(&key).await.unwrap().0[..],
                &bodies[created[0]][..]
            );
        }
    }

    #[test]
    fn a_listing_starts_at_the_directory_its_prefix_names() {
        let base = std::path::Path::new("/s");
        let root = |p: &str| super::list_root(base, p);
        assert_eq!(root(""), Some(base.to_path_buf()));
        assert_eq!(root("raw"), Some(base.to_path_buf()));
        assert_eq!(root("npm/"), Some(base.join("npm")));
        assert_eq!(root("npm/pkg"), Some(base.join("npm")));
        assert_eq!(
            root("npm/pkg/versions/"),
            Some(base.join("npm/pkg/versions"))
        );
        assert_eq!(
            root("npm/@s/pkg/versions/"),
            Some(base.join("npm/@s/pkg/versions"))
        );
        assert_eq!(root(".nora-staging/x/"), None);
        assert_eq!(root("npm/../raw/"), Some(base.to_path_buf()));
        assert_eq!(root("npm//x"), Some(base.to_path_buf()));
    }

    /// Starting the walk at the prefix's directory returns exactly what the full walk did.
    #[tokio::test]
    async fn a_prefix_listing_returns_what_the_full_walk_returned() {
        let dir = tempfile::tempdir().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        for key in [
            "npm/pkg/versions/1.0.0.json",
            "npm/pkg/versions/2.0.0.json",
            "npm/pkg/metadata.json",
            "npm/pkgx/versions/1.0.0.json",
            "npm/@s/pkg/versions/1.0.0.json",
            "raw/a/b.txt",
            "rawx/c.txt",
        ] {
            use sha2::Digest as _;
            let sha = hex::encode(sha2::Sha256::digest(b"x"));
            storage
                .put(key, b"x", &sha, &Annotations::default())
                .await
                .unwrap();
        }
        std::fs::create_dir_all(dir.path().join(crate::validation::STAGING_DIR).join("i")).unwrap();
        std::fs::write(
            dir.path().join(crate::validation::STAGING_DIR).join("i/t"),
            b"x",
        )
        .unwrap();
        std::fs::write(dir.path().join(super::PIN_FILE), b"{}").unwrap();
        let full = |prefix: &str| {
            let mut out = Vec::new();
            LocalStorage::list_files_sync(dir.path(), dir.path(), prefix, &mut out).unwrap();
            out.sort();
            out
        };
        for prefix in [
            "",
            "npm/",
            "npm/pkg",
            "npm/pkg/",
            "npm/pkg/versions/",
            "npm/@s/pkg/versions/",
            "raw",
            "raw/",
            "raw/a/b.txt",
            "missing/",
            ".nora-staging/",
            ".nora-staging/i/",
            "npm/../raw/",
        ] {
            assert_eq!(
                storage.list(prefix).await.unwrap(),
                full(prefix),
                "list {prefix:?}"
            );
            let with_meta: Vec<String> = storage
                .list_with_meta(prefix)
                .await
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            assert_eq!(with_meta, full(prefix), "list_with_meta {prefix:?}");
        }
    }

    use super::*;

    /// Both write paths mark a taken name — a directory at the key, a file at a parent name
    /// at any depth — and the mark is what tells it from any other write failure.
    #[tokio::test]
    async fn both_write_paths_mark_a_taken_name() {
        let is_marked = |e: &StorageError| matches!(e, StorageError::Io(io) if io.get_ref().is_some_and(|inner| inner.is::<NameTaken>()));
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let sha = hex::encode(Sha256::digest(b"x"));
        for key in ["raw/dir/f.txt", "raw/file.txt"] {
            storage
                .put(key, b"x", &sha, &Annotations::default())
                .await
                .unwrap();
        }
        for key in ["raw/dir", "raw/file.txt/x", "raw/file.txt/a/b"] {
            let err = storage
                .put(key, b"x", &sha, &Annotations::default())
                .await
                .unwrap_err();
            assert!(is_marked(&err), "put {key}: {err}");
            let src = dir.path().join("upload.tmp");
            std::fs::write(&src, b"x").unwrap();
            let err = storage
                .put_from_path(key, &src, Some(&sha), &Annotations::default())
                .await
                .unwrap_err();
            assert!(is_marked(&err), "put_from_path {key}: {err}");
        }
        // A fresh name is written, unmarked.
        storage
            .put("raw/new/f.txt", b"x", &sha, &Annotations::default())
            .await
            .unwrap();
    }

    /// A name is taken by a directory at it — with files under it or emptied by a delete —
    /// or by a file at any parent name; never by a neighbour sharing its first characters,
    /// a fresh name, or a name under a directory.
    #[tokio::test]
    async fn a_name_is_taken_by_a_directory_at_it_or_a_file_above_it() {
        let dir = TempDir::new().unwrap();
        let base = dir.path();
        let storage = LocalStorage::new(base.to_str().unwrap());
        for key in ["raw/dir/f.txt", "raw/file.txt", "raw/e/f.txt"] {
            let sha = hex::encode(Sha256::digest(b"x"));
            storage
                .put(key, b"x", &sha, &Annotations::default())
                .await
                .unwrap();
        }
        storage.delete("raw/e/f.txt").await.unwrap();
        for (key, taken) in [
            ("raw/dir", true),
            ("raw/e", true),
            ("raw/file.txt/x", true),
            ("raw/file.txt/a/b/x", true),
            ("raw/dirx", false),
            ("raw/file", false),
            ("raw/file.txt.bak/x", false),
            ("raw/new/x", false),
            ("raw/dir/new", false),
        ] {
            assert_eq!(
                name_taken_on_disk(base, &base.join(key)).await,
                taken,
                "{key}"
            );
        }
    }
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    thread_local! {
        /// Pins the sequence numbers of the next temp names taken on this thread, so a
        /// test can know a write's temp name in advance. Tests on other threads keep
        /// the shared counter.
        pub(super) static NEXT_TMP_SEQ: std::cell::Cell<Option<u64>> =
            const { std::cell::Cell::new(None) };
    }

    /// The temp name of `key`'s write with sequence number `seq`, as a storage key.
    fn tmp_key(key: &str, seq: u64) -> String {
        let (dir, name) = key.rsplit_once('/').unwrap();
        let tmp = tmp_path_with_seq(Path::new(name), seq);
        format!("{dir}/{}", tmp.to_string_lossy())
    }

    /// A stored key may be named exactly like the temp file a later write of another
    /// key picks (`raw/report.tmp.<pid>.<seq>` is a valid raw upload). The write must
    /// take the next free name and leave the stored key as it was — neither truncated
    /// and renamed over the new key, nor removed by the temp-file guard.
    #[tokio::test]
    async fn put_never_reuses_a_stored_key_named_like_its_temp_file() {
        let dir = TempDir::new().unwrap();
        // The temp name beside the key is the fallback path (no staging directory).
        block_staging(dir.path());
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let seq = 9_000_000;
        let stored = tmp_key("raw/report", seq);
        put(&storage, &stored, b"stored bytes").await.unwrap();

        NEXT_TMP_SEQ.with(|next| next.set(Some(seq)));
        put(&storage, "raw/report", b"new body").await.unwrap();
        NEXT_TMP_SEQ.with(|next| next.set(None));

        assert_eq!(&get(&storage, &stored).await.unwrap()[..], b"stored bytes");
        assert_eq!(&get(&storage, "raw/report").await.unwrap()[..], b"new body");
        let leftovers = tmp_leftovers(dir.path());
        assert_eq!(leftovers.len(), 1, "only the stored key: {leftovers:?}");
    }

    /// The retry is bounded: when every candidate name is taken, the write fails and
    /// every stored key is untouched.
    #[tokio::test]
    async fn put_gives_up_after_bounded_temp_name_collisions() {
        let dir = TempDir::new().unwrap();
        // The temp name beside the key is the fallback path (no staging directory).
        block_staging(dir.path());
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let seq = 9_100_000;
        let stored: Vec<String> = (0..u64::from(TMP_CREATE_ATTEMPTS))
            .map(|i| tmp_key("raw/report", seq + i))
            .collect();
        for key in &stored {
            put(&storage, key, key.as_bytes()).await.unwrap();
        }

        NEXT_TMP_SEQ.with(|next| next.set(Some(seq)));
        let result = put(&storage, "raw/report", b"new body").await;
        NEXT_TMP_SEQ.with(|next| next.set(None));

        assert!(
            result.is_err(),
            "every temp name is taken: the write must fail"
        );
        assert!(get(&storage, "raw/report").await.is_err());
        for key in &stored {
            assert_eq!(&get(&storage, key).await.unwrap()[..], key.as_bytes());
        }
    }

    /// The backend pins what it stores, so every test write carries the digest
    /// of its own bytes.
    async fn put(storage: &LocalStorage, key: &str, data: &[u8]) -> Result<()> {
        storage
            .put(
                key,
                data,
                &hex::encode(Sha256::digest(data)),
                &Annotations::default(),
            )
            .await
    }

    async fn get(storage: &LocalStorage, key: &str) -> Result<Bytes> {
        storage.get(key).await.map(|(data, _pin)| data)
    }

    /// #1041: the body and its hash pin are two separate durable artifacts, so two
    /// writers of one key must never leave "body from one, last pin from the other"
    /// behind — the next read then fails hash-pin verification on bytes nobody
    /// tampered with (`INTEGRITY VIOLATION` on a healthy object, which is how this
    /// was found: one key out of 4039 during `nora migrate`). The guarantee is
    /// structural (the per-key commit lock in the backend); this hammers the pair and
    /// checks after every round that the recorded pin describes the stored body.
    /// A delete removes the body and then its pin. A write of the same key that lands between the
    /// two would lose the pin it just recorded: the stored copy is then unpinned, so a reader that
    /// needs a pin fetches it again, and a reader that does not serves it unchecked. The delete
    /// therefore holds the key's commit lock across both steps, as a write does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_delete_holds_the_commit_lock_across_body_and_pin() {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
        let key = "hf/models/org/model/blobs/aaaa";
        put(&storage, key, b"first").await.unwrap();

        let lock = storage.commit_lock(key);
        let held = lock.lock().await;
        let deleting = tokio::spawn({
            let storage = Arc::clone(&storage);
            async move { storage.delete(key).await }
        });
        // CANCEL-SAFETY: the timeout only stops waiting for the spawned delete; the task itself
        // keeps running and is awaited below.
        let early = tokio::time::timeout(std::time::Duration::from_millis(300), async {
            while storage.stat(key).await.is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            early.is_err(),
            "the delete removed the body while a write held the key"
        );
        drop(held);
        deleting.await.unwrap().unwrap();
        assert!(storage.stat(key).await.is_none());
        assert_eq!(
            storage.pins.get(key).sha256,
            None,
            "the pin outlived its body"
        );

        // A write after the delete keeps its pin.
        put(&storage, key, b"second").await.unwrap();
        assert_eq!(
            storage.pins.get(key).sha256.as_deref(),
            Some(hex::encode(Sha256::digest(b"second")).as_str())
        );
    }

    /// A listing whose own directory cannot be read is an error, not "nothing here"; so is a
    /// listing with a directory deeper down that cannot be read: a partial answer reads as a
    /// complete one, and GC and backup act on it. Root reads anything, so the test refuses
    /// to run as root rather than pass without checking.
    #[tokio::test]
    async fn an_unreadable_listing_directory_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "npm/pkg/versions/1.0.0.json", b"{}")
            .await
            .unwrap();
        put(&storage, "npm/pkg/tarballs/pkg-1.0.0.tgz", b"tgz")
            .await
            .unwrap();
        let versions = dir.path().join("npm/pkg/versions");
        std::fs::set_permissions(&versions, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = std::fs::read_dir(&versions).is_err();
        let own = storage.list("npm/pkg/versions/").await;
        let meta = storage.list_with_meta("npm/pkg/versions/").await;
        let wider = storage.list("npm/pkg/").await;
        let wider_meta = storage.list_with_meta("npm/pkg/").await;
        std::fs::set_permissions(&versions, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            unreadable,
            "precondition: a directory at mode 000 is still readable — the test runs as root"
        );
        assert_incomplete(
            &own,
            "npm/pkg/versions",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &meta,
            "npm/pkg/versions",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &wider,
            "npm/pkg/versions",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &wider_meta,
            "npm/pkg/versions",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert!(storage
            .list("npm/absent/versions/")
            .await
            .unwrap()
            .is_empty());
    }

    /// A listing under a directory that cannot be passed through is an error too: whether the
    /// listed directory is there cannot be told, and "nothing here" would be a guess a caller
    /// acts on (a hosted name taken for an upstream's). What is not there is still nothing,
    /// a path through a stored file included.
    #[tokio::test]
    async fn a_listing_under_an_ancestor_that_cannot_be_entered_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(
            &storage,
            "composer/hosted/acme/lib/versions/1.0.0.0.json",
            b"{}",
        )
        .await
        .unwrap();
        put(&storage, "raw/file.txt", b"x").await.unwrap();
        let vendor = dir.path().join("composer/hosted/acme");
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o000)).unwrap();
        let blocked = std::fs::metadata(vendor.join("lib")).is_err();
        let own = storage.list("composer/hosted/acme/lib/versions/").await;
        let meta = storage
            .list_with_meta("composer/hosted/acme/lib/versions/")
            .await;
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            blocked,
            "precondition: a directory at mode 000 can be passed through — the test runs as root"
        );
        assert_incomplete(
            &own,
            "composer/hosted/acme/lib/versions",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &meta,
            "composer/hosted/acme/lib/versions",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert!(storage
            .list("composer/hosted/none/versions/")
            .await
            .unwrap()
            .is_empty());
        assert!(storage.list("raw/file.txt/x/").await.unwrap().is_empty());
        assert!(storage
            .list_with_meta("raw/file.txt/x/")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_writers_never_split_body_from_pin() {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
        let key = "docker/docker.io/library/alpine/manifests/sha256:feedface.meta.json";

        for round in 0..40 {
            let a = format!(r#"{{"downloads":{round},"writer":"a"}}"#).into_bytes();
            let b = format!(r#"{{"downloads":{round},"writer":"b","pad":"xx"}}"#).into_bytes();
            let (sa, sb) = (Arc::clone(&storage), Arc::clone(&storage));
            let (ka, kb) = (key.to_string(), key.to_string());
            let wa = tokio::spawn(async move { put(&sa, &ka, &a).await });
            let wb = tokio::spawn(async move { put(&sb, &kb, &b).await });
            wa.await.unwrap().unwrap();
            wb.await.unwrap().unwrap();

            let (body, recorded) = storage.get(key).await.unwrap();
            let stored = hex::encode(Sha256::digest(&body));
            assert_eq!(
                recorded.sha256.as_deref(),
                Some(stored.as_str()),
                "round {round}: the recorded pin does not describe the stored body — \
                 a reader would see INTEGRITY VIOLATION on untampered bytes"
            );
        }
    }

    /// `put_from_path` across filesystems (EXDEV: the spool on tmpfs, storage on disk)
    /// copies through a temp file. Concurrent writes of one key — two proxy fills of the
    /// same blob — must each succeed, never publish a torn blob to a reader, and leave
    /// no temp file behind. Skipped where no second filesystem is available.
    #[tokio::test]
    async fn concurrent_cross_device_put_from_path_is_atomic() {
        use std::os::unix::fs::MetadataExt;
        let Ok(src_dir) = TempDir::new_in("/dev/shm") else {
            eprintln!("skip: /dev/shm unavailable, cannot force EXDEV");
            return;
        };
        let store_dir = TempDir::new().unwrap();
        let (a, b) = (
            std::fs::metadata(src_dir.path()).unwrap().dev(),
            std::fs::metadata(store_dir.path()).unwrap().dev(),
        );
        if a == b {
            eprintln!("skip: /dev/shm and the temp dir share a filesystem, no EXDEV");
            return;
        }
        let storage = Arc::new(LocalStorage::new(store_dir.path().to_str().unwrap()));
        let data: Arc<Vec<u8>> =
            Arc::new((0..8 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect());
        let key = "docker/library/test/blobs/sha256:same";
        let dest = storage.key_to_path(key);

        let (reader_dest, reader_data) = (dest.clone(), Arc::clone(&data));
        let reader = tokio::spawn({
            let (dest, data) = (reader_dest, reader_data);
            async move {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while std::time::Instant::now() < deadline {
                    if let Ok(seen) = tokio::fs::read(&dest).await {
                        assert_eq!(seen.len(), data.len(), "a reader saw a torn blob");
                    }
                    tokio::task::yield_now().await;
                }
            }
        });
        let mut writers = Vec::new();
        for i in 0..8 {
            let src = src_dir.path().join(format!("spool-{i}"));
            std::fs::write(&src, data.as_slice()).unwrap();
            let storage = Arc::clone(&storage);
            let handle = tokio::spawn(async move {
                storage
                    .put_from_path(key, &src, None, &Annotations::default())
                    .await
            });
            writers.push(handle);
        }
        for writer in writers {
            writer
                .await
                .unwrap()
                .expect("every concurrent write succeeds");
        }
        reader.await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), *data);
        let leftovers: Vec<_> = std::fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    /// Temp files (`<name>.tmp.<pid>.<seq>`) under `dir`, recursively.
    /// Temp files under the storage root `dir`: `<name>.tmp.<pid>.<seq>` beside a
    /// key, and every file in the staging directory except an instance's lock.
    fn tmp_leftovers(dir: &Path) -> Vec<String> {
        let staging = dir.join(crate::validation::STAGING_DIR);
        let mut found = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.to_string_lossy().contains(".tmp.")
                    || (path.starts_with(&staging)
                        && path != staging
                        && entry.file_name() != STAGING_LOCK_FILE)
                {
                    found.push(path.to_string_lossy().into_owned());
                }
            }
        }
        found
    }

    /// Make the staging directory impossible to create (a plain file has its name),
    /// so writes fall back to a temp file beside the key.
    fn block_staging(dir: &Path) {
        std::fs::write(dir.join(crate::validation::STAGING_DIR), b"").unwrap();
    }

    /// Spawn four 8 MiB writes on a multi-thread runtime, wait until one of them
    /// has a temp file on disk, and drop the runtime — what the end of `main` does
    /// after a SIGTERM. Returns whether a write was caught mid-way. `stored` is the
    /// number of stored keys under `dir` that already look like temp files.
    fn drop_runtime_mid_write(
        storage: &Arc<LocalStorage>,
        dir: &Path,
        round: u32,
        stored: usize,
    ) -> Vec<String> {
        let data: Arc<Vec<u8>> = Arc::new(vec![0x5a; 8 << 20]);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        for i in 0..4 {
            let (storage, data) = (Arc::clone(storage), Arc::clone(&data));
            let key = format!("npm/pkg{i}/-/pkg{i}-1.0.{round}.tgz");
            rt.spawn(async move { put(&storage, &key, &data).await });
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while tmp_leftovers(dir).len() <= stored && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        let seen = tmp_leftovers(dir);
        drop(rt);
        if seen.len() > stored {
            seen
        } else {
            Vec::new()
        }
    }

    /// A SIGTERM ends `main`, and the runtime it drops cancels every task still
    /// running — including the proxy-cache writes spawned after a fetch. A cancelled
    /// write must not leave its temp file behind: each one is a stray `*.tmp.*`
    /// beside a real key, and nothing removes it later. A round in which no write
    /// was caught mid-way does not count, so the test cannot pass without having
    /// exercised the cancellation.
    #[test]
    fn cancelled_put_leaves_no_temp_file() {
        let mut caught_mid_write = 0;
        for round in 0..5 {
            let dir = TempDir::new().unwrap();
            let storage = Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
            if !drop_runtime_mid_write(&storage, dir.path(), round, 0).is_empty() {
                caught_mid_write += 1;
            }
            let leftovers = tmp_leftovers(dir.path());
            assert!(
                leftovers.is_empty(),
                "round {round}: a cancelled write left its temp file behind: {leftovers:?}"
            );
        }
        assert!(
            caught_mid_write > 0,
            "no round caught a write mid-way, so cancellation was never exercised"
        );
    }

    /// The other side of the cleanup: a stored key that merely looks like a temp
    /// file (a raw upload may be named `x.tmp.1.2`) is never removed — not by the
    /// cancelled writes beside it, and not by opening the storage again.
    #[test]
    fn stored_key_shaped_like_a_temp_file_survives_cancelled_writes_and_restart() {
        let dir = TempDir::new().unwrap();
        let storage = Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
        let keys: Vec<String> = (0..4)
            .map(|i| format!("npm/pkg{i}/-/pkg{i}-1.0.0.tmp.1.2"))
            .chain(["raw/report.tmp.1.2".to_string()])
            .collect();
        let rt = tokio::runtime::Runtime::new().unwrap();
        for key in &keys {
            rt.block_on(put(&storage, key, key.as_bytes())).unwrap();
        }
        drop(rt);

        assert!(
            !drop_runtime_mid_write(&storage, dir.path(), 0, keys.len()).is_empty(),
            "the writes must be caught mid-way for this to test anything"
        );

        let reopened = LocalStorage::new(dir.path().to_str().unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        for key in &keys {
            let body = rt
                .block_on(get(&reopened, key))
                .unwrap_or_else(|e| panic!("stored key {key} is gone: {e:?}"));
            assert_eq!(&body[..], key.as_bytes());
        }
    }

    // --- E: staging directory ---

    /// A write in progress lives in this instance's staging directory, never beside
    /// the key it is writing: after a crash a file beside a key looks like a key.
    #[test]
    fn in_flight_write_is_staged_not_beside_its_key() {
        for round in 0..5 {
            let dir = TempDir::new().unwrap();
            let storage = Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
            let seen = drop_runtime_mid_write(&storage, dir.path(), round, 0);
            if seen.is_empty() {
                continue;
            }
            let staging = dir.path().join(crate::validation::STAGING_DIR);
            for path in &seen {
                assert!(
                    Path::new(path).starts_with(&staging),
                    "a write in progress outside the staging directory: {path}"
                );
            }
            return;
        }
        panic!("no round caught a write mid-way");
    }

    /// Take a temp file from `storage` as a write would, and keep it: the returned
    /// path stays on disk until the guard drops.
    fn take_tmp(rt: &tokio::runtime::Runtime, storage: &LocalStorage) -> TmpFileGuard {
        let dest = storage.key_to_path("npm/pkg/-/pkg-1.0.0.tgz");
        let (guard, _file) = rt.block_on(storage.create_tmp(&dest)).unwrap();
        guard
    }

    /// SIGKILL, OOM or a power cut: the instance's temp file stays, its guard never
    /// ran. The instance's lock went with its file descriptors, so the next instance
    /// to open the staging directory removes what the dead one left.
    #[test]
    fn a_new_instance_removes_the_staging_of_a_dead_one() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();

        let dead = LocalStorage::new(root);
        let orphan = take_tmp(&rt, &dead);
        let orphan_path = orphan.path().to_path_buf();
        std::mem::forget(orphan);
        let dead_dir = dead
            .staging_dir()
            .expect("a write opens the staging directory");
        assert!(orphan_path.starts_with(&dead_dir));
        drop(dead);
        assert!(orphan_path.exists(), "nothing removed it yet");

        let next = LocalStorage::new(root);
        rt.block_on(put(&next, "npm/other/-/other-1.0.0.tgz", b"x"))
            .unwrap();
        assert!(
            !orphan_path.exists(),
            "the dead instance's temp file is still there"
        );
        assert!(
            !dead_dir.exists(),
            "the dead instance's staging directory is still there"
        );
    }

    /// A staging directory under its final name without a lock file was being removed
    /// when its remover died: no live instance owns it.
    #[test]
    fn a_staging_directory_without_a_lock_is_removed() {
        let dir = TempDir::new().unwrap();
        let lockless = dir
            .path()
            .join(crate::validation::STAGING_DIR)
            .join("0123456789abcdef");
        std::fs::create_dir_all(&lockless).unwrap();
        std::fs::write(lockless.join("7.tmp"), b"left").unwrap();

        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(storage.prepare());
        assert!(!lockless.exists());
    }

    /// The removal happens at start, not only at the first write after it: a server
    /// that restarts and only serves reads still clears the dead instance's files.
    #[test]
    fn start_removes_the_staging_of_a_dead_instance_without_a_write() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();

        let dead = LocalStorage::new(root);
        let orphan = take_tmp(&rt, &dead);
        let orphan_path = orphan.path().to_path_buf();
        std::mem::forget(orphan);
        drop(dead);

        let next = LocalStorage::new(root);
        rt.block_on(next.prepare());
        assert!(
            !orphan_path.exists(),
            "start left the dead instance's temp file"
        );
        assert!(
            next.staging_dir().is_some(),
            "start opens this instance's staging"
        );
    }

    /// The other side: during a rolling update two instances share the volume. The
    /// new one must leave the old one's write in progress alone, and a stored key
    /// shaped like a temp file is never staging at all.
    #[test]
    fn a_new_instance_keeps_the_staging_of_a_live_one() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();

        let live = LocalStorage::new(root);
        rt.block_on(put(&live, "raw/report.tmp.1.2", b"stored"))
            .unwrap();
        let in_flight = take_tmp(&rt, &live);
        let live_dir = live.staging_dir().unwrap();

        let next = LocalStorage::new(root);
        rt.block_on(put(&next, "npm/other/-/other-1.0.0.tgz", b"x"))
            .unwrap();
        assert!(
            in_flight.path().exists(),
            "the live instance's write was removed"
        );
        assert!(live_dir.exists());
        assert_ne!(next.staging_dir().unwrap(), live_dir);
        assert_eq!(
            &rt.block_on(get(&next, "raw/report.tmp.1.2")).unwrap()[..],
            b"stored"
        );

        let path = in_flight.path().to_path_buf();
        drop(in_flight);
        assert!(
            !path.exists(),
            "the guard still removes its own file at once"
        );
    }

    /// A staging directory caught half-created (`.new-*`, before its rename) is
    /// removed once it is old enough that no instance can still be creating it.
    #[test]
    fn a_half_created_staging_directory_is_removed_only_when_stale() {
        let dir = TempDir::new().unwrap();
        let staging = dir.path().join(crate::validation::STAGING_DIR);
        let old = staging.join(format!("{STAGING_NEW_PREFIX}old"));
        let young = staging.join(format!("{STAGING_NEW_PREFIX}young"));
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir_all(&young).unwrap();
        let long_ago = std::time::SystemTime::now() - STAGING_NEW_MAX_AGE * 2;
        std::fs::File::open(&old)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();

        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(put(&storage, "raw/a", b"a")).unwrap();
        assert!(!old.exists(), "a stale half-created directory stays");
        assert!(
            young.exists(),
            "a directory still being created was removed"
        );
    }

    /// #988: another instance on the store reads as running from start to exit, without a
    /// write; an instance never counts itself; a dead one's staging, left behind with its
    /// lock file, reads as not running, and the probe removes nothing.
    #[test]
    fn a_live_instance_reads_as_running_and_a_dead_one_does_not() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();

        let server = LocalStorage::new(root);
        rt.block_on(server.prepare());
        let server_dir = server.staging_dir().unwrap().to_path_buf();
        let command = LocalStorage::new(root);
        assert_eq!(
            rt.block_on(command.server_presence()),
            ServerPresence::Running
        );
        assert_eq!(
            rt.block_on(server.server_presence()),
            ServerPresence::NotRunning,
            "an instance counted its own staging lock"
        );

        drop(server);
        assert_eq!(
            rt.block_on(command.server_presence()),
            ServerPresence::NotRunning
        );
        assert!(
            server_dir.join(STAGING_LOCK_FILE).exists(),
            "the dead instance's staging is gone: the probe removed it, or the test proves nothing"
        );
    }

    /// A store no server ever started on has no staging: not running.
    #[test]
    fn a_store_without_staging_reads_as_not_running() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert_eq!(
            rt.block_on(storage.server_presence()),
            ServerPresence::NotRunning
        );
    }

    /// A staging path the probe cannot read whole says nothing either way: a `.nora-staging`
    /// that is a file, and one whose entries cannot be examined, read as unknown, never as
    /// not running (#988).
    #[test]
    fn a_staging_the_probe_cannot_read_reads_as_unknown() {
        use std::os::unix::fs::PermissionsExt;
        let rt = tokio::runtime::Runtime::new().unwrap();

        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join(crate::validation::STAGING_DIR), b"").unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        assert_eq!(
            rt.block_on(storage.server_presence()),
            ServerPresence::Unknown,
            "a staging path that is a file"
        );

        // Readable but not searchable: the entries are listed, their metadata is not.
        let dir = TempDir::new().unwrap();
        let server = LocalStorage::new(dir.path().to_str().unwrap());
        rt.block_on(server.prepare());
        let staging = dir.path().join(crate::validation::STAGING_DIR);
        let own = server.staging_dir().unwrap().to_path_buf();
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o644)).unwrap();
        if std::fs::symlink_metadata(&own).is_ok() {
            // Root searches it anyway: the case cannot be built here.
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let command = LocalStorage::new(dir.path().to_str().unwrap());
        let presence = rt.block_on(command.server_presence());
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            presence,
            ServerPresence::Unknown,
            "a staging without search permission"
        );
    }

    /// A `.new-*` directory is not probed: its lock file exists unlocked for an instant
    /// before its server locks it, and a probe holding it then would cost that server its
    /// staging. Its lock held here stands for that server.
    #[test]
    fn a_half_created_staging_directory_is_not_probed() {
        let dir = TempDir::new().unwrap();
        let new = dir
            .path()
            .join(crate::validation::STAGING_DIR)
            .join(format!("{STAGING_NEW_PREFIX}0123456789abcdef"));
        std::fs::create_dir_all(&new).unwrap();
        let lock = std::fs::File::create(new.join(STAGING_LOCK_FILE)).unwrap();
        assert!(try_lock_exclusive(&lock).unwrap());

        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert_eq!(
            rt.block_on(storage.server_presence()),
            ServerPresence::NotRunning
        );
    }

    /// A lock file that cannot be opened (here a symlink loop) says nothing either way:
    /// unknown, unless another instance's lock is held.
    #[test]
    fn an_untestable_lock_reads_as_unknown_unless_another_is_held() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_str().unwrap();
        let odd = dir
            .path()
            .join(crate::validation::STAGING_DIR)
            .join("0123456789abcdef");
        std::fs::create_dir_all(&odd).unwrap();
        std::os::unix::fs::symlink(STAGING_LOCK_FILE, odd.join(STAGING_LOCK_FILE)).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();

        let command = LocalStorage::new(root);
        assert_eq!(
            rt.block_on(command.server_presence()),
            ServerPresence::Unknown
        );

        // A lock path that runs through a file (`ENOTDIR`) cannot be tested either; only a
        // lock that is gone (`ENOENT`, a dead owner's directory being removed) is skipped.
        let other = TempDir::new().unwrap();
        let odd = other
            .path()
            .join(crate::validation::STAGING_DIR)
            .join("fedcba9876543210");
        std::fs::create_dir_all(&odd).unwrap();
        std::fs::write(odd.join("plain"), b"").unwrap();
        std::os::unix::fs::symlink("plain/child", odd.join(STAGING_LOCK_FILE)).unwrap();
        assert_eq!(
            rt.block_on(LocalStorage::new(other.path().to_str().unwrap()).server_presence()),
            ServerPresence::Unknown,
            "a lock path through a file"
        );

        let server = LocalStorage::new(root);
        rt.block_on(server.prepare());
        assert_eq!(
            rt.block_on(command.server_presence()),
            ServerPresence::Running
        );
    }

    /// Staging is storage bookkeeping, not an artifact: it is left out of the size
    /// gauge and of the backend's own listings, by its directory and not by a name
    /// pattern.
    #[tokio::test]
    async fn staging_is_left_out_of_size_and_listings() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "raw/a", b"abc").await.unwrap();
        let dest = storage.key_to_path("raw/b");
        let (in_flight, mut file) = storage.create_tmp(&dest).await.unwrap();
        file.write_all(&[0u8; 1000]).await.unwrap();
        file.flush().await.unwrap();
        assert!(in_flight.path().exists());

        storage.refresh_total_size().await;
        assert_eq!(storage.total_size().await, 3);
        assert_eq!(storage.list("").await.unwrap(), vec!["raw/a".to_string()]);
        let listed: Vec<String> = storage
            .list_with_meta("")
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(listed, vec!["raw/a".to_string()]);
    }

    /// A taken name in staging is skipped like one beside a key, the retry is
    /// bounded, and an existing file there is never touched.
    #[tokio::test]
    async fn staging_skips_taken_names_and_gives_up_after_the_bound() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "raw/first", b"1").await.unwrap();
        let staging = storage.staging_dir().unwrap();
        let seq = 9_200_000;
        let taken: Vec<PathBuf> = (0..u64::from(TMP_CREATE_ATTEMPTS))
            .map(|i| staging.join(staging_tmp_name(seq + i)))
            .collect();
        for path in &taken {
            std::fs::write(path, b"someone else's").unwrap();
        }

        NEXT_TMP_SEQ.with(|next| next.set(Some(seq)));
        let all_taken = put(&storage, "raw/report", b"new body").await;
        NEXT_TMP_SEQ.with(|next| next.set(Some(seq + 2)));
        let some_free = put(&storage, "raw/report", b"new body").await;
        NEXT_TMP_SEQ.with(|next| next.set(None));

        assert!(
            all_taken.is_err(),
            "every staging name is taken: the write must fail"
        );
        some_free.expect("a free name after two taken ones");
        assert_eq!(&get(&storage, "raw/report").await.unwrap()[..], b"new body");
        for path in &taken {
            assert_eq!(std::fs::read(path).unwrap(), b"someone else's");
        }
    }

    /// When a key's directory sits on another filesystem than the storage root (a
    /// registry directory mounted separately), the rename out of staging fails with
    /// EXDEV. The write is redone beside the key and lands; nothing stays in staging.
    /// Skipped where no second filesystem is available.
    #[tokio::test]
    async fn write_across_a_mount_point_falls_back_beside_the_key() {
        use std::os::unix::fs::MetadataExt;
        let Ok(other_fs) = TempDir::new_in("/dev/shm") else {
            eprintln!("skip: /dev/shm unavailable, cannot force EXDEV");
            return;
        };
        let dir = TempDir::new().unwrap();
        if std::fs::metadata(other_fs.path()).unwrap().dev()
            == std::fs::metadata(dir.path()).unwrap().dev()
        {
            eprintln!("skip: /dev/shm and the temp dir share a filesystem, no EXDEV");
            return;
        }
        std::os::unix::fs::symlink(other_fs.path(), dir.path().join("npm")).unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let data = vec![7u8; 100_000];

        put(&storage, "npm/pkg/-/pkg-1.0.0.tgz", &data)
            .await
            .unwrap();

        assert_eq!(
            get(&storage, "npm/pkg/-/pkg-1.0.0.tgz").await.unwrap(),
            data
        );
        let leftovers = tmp_leftovers(dir.path());
        let elsewhere = tmp_leftovers(other_fs.path());
        assert!(
            leftovers.is_empty() && elsewhere.is_empty(),
            "{leftovers:?} {elsewhere:?}"
        );
    }

    /// `put_from_path` into a key on another filesystem than both the spool and the
    /// staging directory: the direct rename and the rename out of staging both fail
    /// with EXDEV, and the copy beside the key lands. Skipped where no second
    /// filesystem is available.
    #[tokio::test]
    async fn put_from_path_across_a_mount_point_lands() {
        use std::os::unix::fs::MetadataExt;
        let Ok(other_fs) = TempDir::new_in("/dev/shm") else {
            eprintln!("skip: /dev/shm unavailable, cannot force EXDEV");
            return;
        };
        let dir = TempDir::new().unwrap();
        if std::fs::metadata(other_fs.path()).unwrap().dev()
            == std::fs::metadata(dir.path()).unwrap().dev()
        {
            eprintln!("skip: /dev/shm and the temp dir share a filesystem, no EXDEV");
            return;
        }
        std::os::unix::fs::symlink(other_fs.path(), dir.path().join("docker")).unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let spool = dir.path().join("tmp/docker-proxy/spool-1");
        std::fs::create_dir_all(spool.parent().unwrap()).unwrap();
        let data = vec![3u8; 100_000];
        std::fs::write(&spool, &data).unwrap();

        storage
            .put_from_path(
                "docker/blobs/sha256-ab",
                &spool,
                None,
                &Annotations::default(),
            )
            .await
            .unwrap();

        assert_eq!(get(&storage, "docker/blobs/sha256-ab").await.unwrap(), data);
        assert!(!spool.exists(), "the spool is consumed");
        let leftovers = tmp_leftovers(dir.path());
        let elsewhere = tmp_leftovers(other_fs.path());
        assert!(
            leftovers.is_empty() && elsewhere.is_empty(),
            "{leftovers:?} {elsewhere:?}"
        );
    }

    #[tokio::test]
    async fn test_put_and_get() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "test/key", b"test data").await.unwrap();
        let data = get(&storage, "test/key").await.unwrap();
        assert_eq!(&*data, b"test data");
    }

    #[tokio::test]
    async fn test_get_not_found() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        let result = get(&storage, "nonexistent").await;
        assert!(matches!(result, Err(StorageError::NotFound)));
    }

    #[tokio::test]
    async fn test_list_with_prefix() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "docker/image/blob1", b"data1").await.unwrap();
        put(&storage, "docker/image/blob2", b"data2").await.unwrap();
        put(&storage, "maven/artifact", b"data3").await.unwrap();

        let docker_keys = storage.list("docker/").await.unwrap();
        assert_eq!(docker_keys.len(), 2);
        assert!(docker_keys.iter().all(|k| k.starts_with("docker/")));

        let all_keys = storage.list("").await.unwrap();
        assert_eq!(all_keys.len(), 3);
    }

    #[tokio::test]
    async fn list_excludes_signing_key() {
        // The repository signing key lives at `<storage.path>/.signing/nora.key`
        // (main.rs default) and is persisted owner-only (0600, signing.rs:182). It is
        // a SECRET, not an artifact: list() must never enumerate it, or backup/migrate/
        // GC/UI would leak it (0644 tarball / plaintext S3 object) or GC could delete
        // the signing identity. Regression guard for the #891-class export leak.
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "npm/left-pad/-/left-pad-1.0.0.tgz", b"artifact")
            .await
            .unwrap();
        std::fs::create_dir_all(temp_dir.path().join(".signing")).unwrap();
        std::fs::write(temp_dir.path().join(".signing/nora.key"), b"SECRET-KEY").unwrap();

        let all = storage.list("").await.unwrap();
        assert!(
            all.iter().any(|k| k.contains("left-pad")),
            "real artifact must still be listed: {all:?}"
        );
        assert!(
            !all.iter().any(|k| k.starts_with(".signing/")),
            "signing key must never be enumerated by list(\"\"): {all:?}"
        );

        // Even an explicit prefix must not surface it.
        let signing = storage.list(".signing/").await.unwrap();
        assert!(
            signing.is_empty(),
            "explicit .signing/ prefix must still exclude the key: {signing:?}"
        );

        // list_with_meta shares the walk — it must exclude it too.
        let meta = storage.list_with_meta("").await.unwrap();
        assert!(
            !meta.iter().any(|(k, _)| k.starts_with(".signing/")),
            "list_with_meta must exclude the signing key: {:?}",
            meta.iter().map(|(k, _)| k).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_stat() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "test", b"12345").await.unwrap();
        let meta = storage.stat("test").await.unwrap();
        assert_eq!(meta.size, 5);
        assert!(meta.modified > 0);
    }

    #[tokio::test]
    async fn test_stat_not_found() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        let meta = storage.stat("nonexistent").await;
        assert!(meta.is_none());
    }

    #[tokio::test]
    async fn test_health_check() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        assert!(
            !storage.health_check().await,
            "no verdict before the first probe"
        );
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);
    }

    /// The verdict of the last probe expires: a maintenance loop that stopped probing
    /// leaves a verdict older than `HEALTH_MAX_STALE_SECS`, which reads as unreachable;
    /// the next probe makes it fresh again.
    #[tokio::test]
    async fn the_verdict_expires_when_the_loop_stops() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);

        let now = crate::cache_ttl::now_unix();
        let window = super::super::HEALTH_MAX_STALE_SECS as u64;
        storage
            .last_refresh_unix
            .store(now - window + 5, Ordering::Relaxed);
        assert!(storage.health_check().await, "inside the window");
        storage
            .last_refresh_unix
            .store(now - window - 1, Ordering::Relaxed);
        assert!(!storage.health_check().await, "past the window");

        storage.refresh_reachability().await;
        assert!(storage.health_check().await, "fresh again");
    }

    #[tokio::test]
    async fn test_health_check_creates_directory() {
        let temp_dir = TempDir::new().unwrap();
        let new_path = temp_dir.path().join("new_storage");
        let storage = LocalStorage::new(new_path.to_str().unwrap());

        assert!(!new_path.exists());
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);
        assert!(new_path.exists());
    }

    #[tokio::test]
    async fn test_health_check_fails_when_unwritable() {
        // base_path *under a regular file* can't be created or written: `open`
        // fails with ENOTDIR — a structural error the kernel returns even to
        // root, unlike a chmod'd read-only dir which root bypasses via
        // DAC_OVERRIDE. The old `exists()`-only check would have missed this.
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let storage = LocalStorage::new(file.join("store").to_str().unwrap());
        storage.refresh_reachability().await;
        assert!(
            !storage.health_check().await,
            "an unwritable backing store must report unhealthy"
        );
    }

    /// A probe stuck on the disk is not started a second time: the next refresh does not
    /// wait, it records the store as unwritable. Once the disk answers, the probe ends and
    /// the store is writable again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_probe_stuck_on_the_disk_is_not_started_again() {
        use std::time::Duration;
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);

        let hung = crate::test_helpers::hang_health_probe(temp_dir.path());
        // CANCEL-SAFETY: the cut refresh leaves its probe blocked on its own thread, which is
        // what the next refresh has to cope with.
        let first =
            tokio::time::timeout(Duration::from_millis(300), storage.refresh_reachability());
        assert!(first.await.is_err(), "the probe waits on the disk");
        // CANCEL-SAFETY: only the elapsed outcome is asserted on.
        let second =
            tokio::time::timeout(Duration::from_millis(300), storage.refresh_reachability());
        assert!(second.await.is_ok(), "the next refresh does not wait on it");
        assert!(!storage.health_check().await, "a disk that does not answer");

        // The disk answers: the stuck probe goes on and ends.
        hung.answer();
        let mut writable = false;
        for _ in 0..50 {
            storage.refresh_reachability().await;
            writable = storage.health_check().await;
            if writable {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(writable, "writable again once the probe ended");
    }

    /// The probe must create its file: in a directory that takes no new entries, probe files
    /// already there (left by a probe cut while the directory turned read-only) and writable
    /// do not make it pass.
    #[cfg(unix)]
    #[tokio::test]
    async fn probe_files_left_behind_do_not_pass_a_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        let pid = std::process::id();
        let next = TMP_COUNTER.load(Ordering::Relaxed);
        let mut names = vec![format!(".nora-health-probe.{pid}")];
        names.extend((next..next + 1024).map(|seq| format!(".nora-health-probe.{pid}.{seq}")));
        for name in &names {
            std::fs::write(temp_dir.path().join(name), b"").unwrap();
        }
        let dir = temp_dir.path();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        storage.refresh_reachability().await;
        let writable = storage.health_check().await;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!writable, "a read-only directory");
    }

    /// A disk that records the probe's steps and fails the one it is told to.
    struct Recording {
        fails: Option<super::ProbeStep>,
        taken: Vec<super::ProbeStep>,
    }

    impl super::ProbeDisk for Recording {
        fn run(&mut self, step: super::ProbeStep) -> std::io::Result<()> {
            self.taken.push(step);
            if self.fails == Some(step) {
                return Err(std::io::Error::other("the disk refused"));
            }
            Ok(())
        }
    }

    /// The probe passes only when every step succeeds, the fsync included; the steps run in
    /// order up to the one that fails, and a created file is removed whatever fails after.
    #[test]
    fn the_probe_passes_only_when_every_step_succeeds() {
        use super::ProbeStep::{Create, Directory, Remove, Sync, Write};
        for (fails, passes, taken) in [
            (None, true, vec![Directory, Create, Write, Sync, Remove]),
            (Some(Directory), false, vec![Directory]),
            (Some(Create), false, vec![Directory, Create]),
            (Some(Write), false, vec![Directory, Create, Write, Remove]),
            (
                Some(Sync),
                false,
                vec![Directory, Create, Write, Sync, Remove],
            ),
            (
                Some(Remove),
                false,
                vec![Directory, Create, Write, Sync, Remove],
            ),
        ] {
            let mut disk = Recording {
                fails,
                taken: Vec::new(),
            };
            assert_eq!(super::probe(&mut disk), passes, "{fails:?} fails");
            assert_eq!(disk.taken, taken, "{fails:?} fails");
        }
    }

    /// On the local disk each step is the call it names: a write or an fsync with no file
    /// created fails, a probe that passes leaves no file behind.
    #[test]
    fn the_probe_steps_on_the_disk_act_on_the_probe_file() {
        use super::{ProbeDisk, ProbeStep};
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("probe");
        let mut disk = super::OnDisk {
            base: temp_dir.path(),
            path: path.clone(),
            file: None,
        };
        assert!(disk.run(ProbeStep::Write).is_err(), "a write with no file");
        assert!(disk.run(ProbeStep::Sync).is_err(), "an fsync with no file");
        assert!(disk.run(ProbeStep::Remove).is_err(), "no file to remove");
        assert!(disk.run(ProbeStep::Create).is_ok());
        assert!(disk.run(ProbeStep::Create).is_err(), "the file is new");
        assert!(disk.run(ProbeStep::Write).is_ok());
        assert!(disk.run(ProbeStep::Sync).is_ok());
        assert_eq!(std::fs::read(&path).unwrap(), b"ok");
        assert!(disk.run(ProbeStep::Remove).is_ok());
        assert!(!path.exists());
        assert!(super::write_probe(temp_dir.path()));
        assert_eq!(std::fs::read_dir(temp_dir.path()).unwrap().count(), 0);
    }

    /// A file the disk cannot take a write into fails the write step, one it cannot flush
    /// fails the fsync step: Linux refuses fsync on `/dev/null` (EINVAL), and a write into
    /// `/dev/full` (ENOSPC).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_probe_steps_fail_on_a_file_that_takes_no_write_or_no_fsync() {
        use super::{ProbeDisk, ProbeStep};
        let temp_dir = TempDir::new().unwrap();
        let on = |device: &str| super::OnDisk {
            base: temp_dir.path(),
            path: temp_dir.path().join("probe"),
            file: Some(
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(device)
                    .unwrap(),
            ),
        };
        let mut no_fsync = on("/dev/null");
        assert!(no_fsync.run(ProbeStep::Write).is_ok());
        assert!(
            no_fsync.run(ProbeStep::Sync).is_err(),
            "an fsync the file refuses"
        );
        let mut no_write = on("/dev/full");
        assert!(
            no_write.run(ProbeStep::Write).is_err(),
            "a write the disk refuses"
        );
    }

    /// The verdict is a probe of the store itself: one that cannot take a file (its root under
    /// a plain file, ENOTDIR) is unreachable, a writable one reachable, through `write_probe`
    /// and through `refresh_reachability`.
    #[tokio::test]
    async fn the_verdict_is_a_probe_of_the_store_itself() {
        let temp_dir = TempDir::new().unwrap();
        let file = temp_dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let under_a_file = file.join("store");
        assert!(!super::write_probe(&under_a_file), "a root under a file");
        assert!(super::write_probe(temp_dir.path()), "a writable root");
        let dead = LocalStorage::new(under_a_file.to_str().unwrap());
        dead.refresh_reachability().await;
        assert!(!dead.health_check().await, "a root under a file");
        let live = LocalStorage::new(temp_dir.path().join("live").to_str().unwrap());
        live.refresh_reachability().await;
        assert!(live.health_check().await, "a writable root");
    }

    /// `health_check` answers the verdict of the last probe and touches no disk: a store moved
    /// away after the probe still reads as reachable until the next one.
    #[tokio::test]
    async fn health_check_answers_the_last_probe_without_touching_the_disk() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path().join("store");
        let storage = LocalStorage::new(base.to_str().unwrap());
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);
        std::fs::rename(&base, temp_dir.path().join("moved")).unwrap();
        assert!(
            storage.health_check().await,
            "health_check looked at the disk"
        );
        storage.refresh_reachability().await;
        assert!(
            storage.health_check().await,
            "the next probe recreates the root"
        );
    }

    #[tokio::test]
    async fn test_nested_directory_creation() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "a/b/c/d/e/file", b"deep").await.unwrap();
        let data = get(&storage, "a/b/c/d/e/file").await.unwrap();
        assert_eq!(&*data, b"deep");
    }

    #[tokio::test]
    async fn test_overwrite() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "key", b"original").await.unwrap();
        put(&storage, "key", b"updated").await.unwrap();

        let data = get(&storage, "key").await.unwrap();
        assert_eq!(&*data, b"updated");
    }

    #[test]
    fn test_backend_name() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        assert_eq!(storage.backend_name(), "local");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_writes_same_key() {
        let temp_dir = TempDir::new().unwrap();
        let storage = std::sync::Arc::new(LocalStorage::new(temp_dir.path().to_str().unwrap()));

        let mut handles = Vec::new();
        for i in 0..10u8 {
            let s = storage.clone();
            handles.push(tokio::spawn(async move {
                let data = vec![i; 1024];
                put(&s, "shared/key", &data).await
            }));
        }

        for h in handles {
            h.await.expect("task panicked").expect("put failed");
        }

        let data = get(&storage, "shared/key").await.expect("get failed");
        assert_eq!(data.len(), 1024);
        let first = data[0];
        assert!(
            data.iter().all(|&b| b == first),
            "file is corrupted — mixed writers"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_writes_different_keys() {
        let temp_dir = TempDir::new().unwrap();
        let storage = std::sync::Arc::new(LocalStorage::new(temp_dir.path().to_str().unwrap()));

        let mut handles = Vec::new();
        for i in 0..10u32 {
            let s = storage.clone();
            handles.push(tokio::spawn(async move {
                let key = format!("key/{}", i);
                put(&s, &key, format!("data-{}", i).as_bytes()).await
            }));
        }

        for h in handles {
            h.await.expect("task panicked").expect("put failed");
        }

        for i in 0..10u32 {
            let key = format!("key/{}", i);
            let data = get(&storage, &key).await.expect("get failed");
            assert_eq!(&*data, format!("data-{}", i).as_bytes());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_read_during_write() {
        // The put path writes a temp file, fsyncs it, and atomically renames it
        // into place, so a concurrent reader observes either the complete old
        // object or the complete new one — never a torn mix of both, never a
        // partial length, and never a missing key (the destination always
        // resolves to one inode or the other). This asserts that invariant under
        // contention: a non-atomic write (write-in-place, or unlink-then-write)
        // would expose a torn read or a NotFound here and fail.
        use std::sync::atomic::{AtomicBool, Ordering};

        const LEN: usize = 1 << 16; // 64 KiB — wide enough that a non-atomic write tears

        let temp_dir = TempDir::new().unwrap();
        let storage = std::sync::Arc::new(LocalStorage::new(temp_dir.path().to_str().unwrap()));
        put(&storage, "rw/key", &vec![0u8; LEN])
            .await
            .expect("seed put");

        let done = std::sync::Arc::new(AtomicBool::new(false));

        let sw = storage.clone();
        let dw = done.clone();
        let writer = tokio::spawn(async move {
            // Alternate all-0x00 and all-0x01 payloads so any torn read is a
            // visible mix of the two.
            for i in 0..100u32 {
                let byte = if i % 2 == 0 { 0u8 } else { 1u8 };
                put(&sw, "rw/key", &vec![byte; LEN])
                    .await
                    .expect("put failed");
            }
            dw.store(true, Ordering::Release);
        });

        let sr = storage.clone();
        let dr = done.clone();
        let reader = tokio::spawn(async move {
            // Spin for the whole write loop so the concurrent window is exercised.
            while !dr.load(Ordering::Acquire) {
                match get(&sr, "rw/key").await {
                    Ok(data) => {
                        assert_eq!(data.len(), LEN, "torn/partial read: wrong object length");
                        let first = data[0];
                        assert!(
                            data.iter().all(|&b| b == first),
                            "torn read: object mixes old (0x00) and new (0x01) bytes — atomic rename violated"
                        );
                    }
                    Err(crate::storage::StorageError::NotFound) => {
                        panic!(
                            "key vanished mid-write — atomic rename violated (unlink-then-write?)"
                        )
                    }
                    Err(e) => panic!("unexpected error: {}", e),
                }
            }
        });

        writer.await.expect("writer panicked");
        reader.await.expect("reader panicked");

        // Final state is a complete, uniform object.
        let data = get(&storage, "rw/key").await.expect("final get");
        assert_eq!(data.len(), LEN);
        let first = data[0];
        assert!(
            data.iter().all(|&b| b == first),
            "final state must be a uniform object"
        );
    }

    /// A write probe in flight is not stored data: the size count, which runs beside it,
    /// leaves its file out.
    #[tokio::test]
    async fn the_size_leaves_out_a_probe_in_flight() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        put(&storage, "raw/a", b"abc").await.unwrap();
        std::fs::write(temp_dir.path().join(".nora-health-probe.1.2"), b"ok").unwrap();
        storage.refresh_total_size().await;
        assert_eq!(storage.total_size().await, 3);
    }

    #[tokio::test]
    async fn test_total_size_empty() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());
        storage.refresh_total_size().await;
        assert_eq!(storage.total_size().await, 0);
    }

    #[tokio::test]
    async fn test_total_size_with_files() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "a/file1", b"hello").await.unwrap(); // 5 bytes
        put(&storage, "b/file2", b"world!").await.unwrap(); // 6 bytes

        storage.refresh_total_size().await;
        let size = storage.total_size().await;
        assert_eq!(size, 11);
    }

    #[tokio::test]
    async fn test_total_size_after_delete() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(temp_dir.path().to_str().unwrap());

        put(&storage, "file1", b"12345").await.unwrap();
        put(&storage, "file2", b"67890").await.unwrap();
        storage.refresh_total_size().await;
        assert_eq!(storage.total_size().await, 10);

        storage.delete("file1").await.unwrap();
        storage.refresh_total_size().await;
        assert_eq!(storage.total_size().await, 5);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_concurrent_deletes_same_key() {
        let temp_dir = TempDir::new().unwrap();
        let storage = std::sync::Arc::new(LocalStorage::new(temp_dir.path().to_str().unwrap()));

        put(&storage, "del/key", b"ephemeral").await.expect("put");

        let mut handles = Vec::new();
        for _ in 0..10 {
            let s = storage.clone();
            handles.push(tokio::spawn(async move {
                let _ = s.delete("del/key").await;
            }));
        }

        for h in handles {
            h.await.expect("task panicked");
        }

        assert!(matches!(
            get(&storage, "del/key").await,
            Err(crate::storage::StorageError::NotFound)
        ));
    }

    async fn put_key(storage: &LocalStorage, key: &str) {
        use sha2::Digest as _;
        let sha = hex::encode(sha2::Sha256::digest(b"x"));
        storage
            .put(key, b"x", &sha, &Annotations::default())
            .await
            .unwrap();
    }

    /// Keys of `list` and `list_with_meta` for `prefix`, or `None` if either has not
    /// returned within `secs` (the walk runs on its own thread so a runaway walk
    /// fails the probe instead of hanging the test binary).
    fn list_both_within(
        root: &Path,
        prefix: &str,
        secs: u64,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let (tx, rx) = std::sync::mpsc::channel();
        let (root, prefix) = (root.to_str().unwrap().to_string(), prefix.to_string());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let storage = LocalStorage::new(&root);
            let listed = rt.block_on(storage.list(&prefix)).unwrap();
            let meta = rt
                .block_on(storage.list_with_meta(&prefix))
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            let _ = tx.send((listed, meta));
            rt.shutdown_background();
        });
        rx.recv_timeout(std::time::Duration::from_secs(secs)).ok()
    }

    /// Two self-loops at `dir`: a walk that enters `dir` never finishes
    /// (2 branches per level, until ELOOP at ~40 levels).
    fn plant_loops(dir: &Path) {
        std::os::unix::fs::symlink(".", dir.join("loop_a")).unwrap();
        std::os::unix::fs::symlink(".", dir.join("loop_b")).unwrap();
    }

    /// The walk for a prefix starts in the directory its last `/` names and in no directory
    /// above it: loops planted at the root and at every level between the root and that
    /// directory make a walk from any of them never return. Same keys are not enough — the
    /// point of starting at the prefix is not reading the rest of the store.
    #[tokio::test]
    async fn a_prefix_listing_walks_no_directory_above_the_one_it_names() {
        let keys = [
            "npm/pkg/versions/1.0.0.json",
            "npm/pkg/versions/1.1.0.json",
            "npm/pkg/versions-old/0.9.0.json",
            "npm/pkg/pkg-1.0.0.tgz",
            "npm/pkgx/versions/2.0.0.json",
            "raw/a",
        ];
        for prefix in [
            "npm/pkg/versions/",
            "npm/pkg/versions/1.",
            "npm/pkg/",
            "npm/pkg",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let storage = LocalStorage::new(dir.path().to_str().unwrap());
            for key in keys {
                put_key(&storage, key).await;
            }
            let mut want: Vec<String> = keys
                .iter()
                .filter(|k| k.starts_with(prefix))
                .map(|k| k.to_string())
                .collect();
            want.sort();
            // The root, then `npm`, `npm/pkg`, ... down to (not including) the named directory.
            let named = &prefix[..prefix.rfind('/').unwrap()];
            plant_loops(dir.path());
            for (i, _) in named.match_indices('/') {
                plant_loops(&dir.path().join(&named[..i]));
            }
            let got = list_both_within(dir.path(), prefix, 20)
                .unwrap_or_else(|| panic!("listing {prefix:?} walked above {named:?}"));
            assert_eq!(got, (want.clone(), want), "{prefix:?}");
        }
    }

    /// An absolute prefix has an empty first component: the walk starts at the storage root,
    /// never at the absolute directory the prefix names outside the store.
    #[tokio::test]
    async fn an_absolute_prefix_never_walks_outside_the_store() {
        let top = tempfile::tempdir().unwrap();
        let store = top.path().join("store");
        let outside = top.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let storage = LocalStorage::new(store.to_str().unwrap());
        put_key(&storage, "raw/a").await;
        plant_loops(&outside);
        assert_eq!(list_root(&store, "/etc/"), Some(store.clone()));
        let prefix = format!("{}/", outside.to_str().unwrap());
        let got = list_both_within(&store, &prefix, 20)
            .expect("an absolute prefix walked a directory outside the store");
        assert_eq!(got, (vec![], vec![]));
    }

    /// `npm/./pkg/` names no key (no key has a `.` component); a walk started at `npm/.`
    /// would report keys spelled `npm/./pkg/...`.
    #[tokio::test]
    async fn a_prefix_with_a_dot_component_lists_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put_key(&storage, "npm/pkg/versions/1.0.0.json").await;
        for prefix in ["npm/./pkg/", "npm/./", "./npm/pkg/"] {
            assert_eq!(
                storage.list(prefix).await.unwrap(),
                Vec::<String>::new(),
                "{prefix:?}"
            );
            assert!(
                storage.list_with_meta(prefix).await.unwrap().is_empty(),
                "{prefix:?}"
            );
        }
    }

    /// #1154: a write without a digest whose tombstone cannot reach the disk reports it, as a
    /// pin that cannot is reported: the stale pin left behind would fail every read of the new
    /// bytes.
    #[tokio::test]
    async fn a_write_whose_tombstone_cannot_be_written_fails() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let storage = LocalStorage::new(store.to_str().unwrap());
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let sha = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
        let none = Annotations::default();
        for key in ["raw/k", "raw/t"] {
            storage
                .put_from_path(key, &file("v1", b"v1"), Some(&sha(b"v1")), &none)
                .await
                .unwrap();
        }
        storage
            .put_from_path("raw/u", &file("u", b"u"), None, &none)
            .await
            .unwrap();
        // The pin file can no longer be appended to.
        let pins = store.join(PIN_FILE);
        std::fs::remove_file(&pins).unwrap();
        std::fs::create_dir(&pins).unwrap();
        assert!(storage
            .put_from_path("raw/k", &file("v2", b"v2"), None, &none)
            .await
            .is_err());
        assert!(storage.copy("raw/u", "raw/t", None).await.is_err());
    }

    /// #1153: a read of a key whose write is under way waits for it, so bytes and pin come
    /// from one version; the write renames the body before it records the pin. If `get`
    /// paired the new body with the old pin, verification would reject an unchanged body.
    #[tokio::test]
    async fn a_read_during_a_write_returns_one_version() {
        use sha2::Digest;
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().unwrap();
        let storage = std::sync::Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
        let sha = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
        let none = Annotations::default();
        storage
            .put("raw/k", b"one", &sha(b"one"), &none)
            .await
            .unwrap();
        for (read, next) in [("reader", b"new"), ("range", b"two"), ("get", b"six")] {
            // A write of the key holds its commit lock from the rename to the pin.
            let lock = storage.commit_lock("raw/k");
            let commit = lock.lock().await;
            let reader = {
                let storage = storage.clone();
                tokio::spawn(async move {
                    let (_, pin, mut r) = match read {
                        "range" => storage.get_range("raw/k", 0, 2).await.unwrap(),
                        "reader" => {
                            let (size, recorded, r) = storage.get_reader("raw/k").await.unwrap();
                            (size, recorded.sha256, r)
                        }
                        _ => {
                            let (bytes, recorded) = storage.get("raw/k").await.unwrap();
                            return (bytes.to_vec(), recorded.sha256);
                        }
                    };
                    let mut bytes = Vec::new();
                    r.read_to_end(&mut bytes).await.unwrap();
                    (bytes, pin)
                })
            };
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert!(
                !reader.is_finished(),
                "{read}: the read waits for the write"
            );
            std::fs::write(dir.path().join("raw/k"), next).unwrap();
            storage.record("raw/k", &sha(next), &none).await.unwrap();
            drop(commit);
            let (bytes, pin) = reader.await.unwrap();
            assert_eq!(bytes, next, "{read}");
            assert_eq!(pin, Some(sha(next)), "{read}");
        }
    }

    /// While a writer swaps a large key between two versions, every `get` returns the pin of
    /// the bytes it read (#1153 under load). A read takes long enough that writes finish
    /// during it, so a pin looked up before or after the read would belong to another version.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reads_during_repeated_writes_return_the_pin_of_their_bytes() {
        use sha2::Digest;
        let dir = tempfile::tempdir().unwrap();
        let storage = std::sync::Arc::new(LocalStorage::new(dir.path().to_str().unwrap()));
        let sha = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
        // Two versions of 32 MiB, kept outside the store and linked in for each write, so a
        // write costs a rename and a pin, not 32 MiB of copying.
        let versions: Vec<(std::path::PathBuf, String)> = [b'a', b'b']
            .into_iter()
            .map(|fill| {
                let body = vec![fill; 32 * 1024 * 1024];
                let path = dir.path().join(format!("version-{}", fill as char));
                std::fs::write(&path, &body).unwrap();
                (path, sha(&body))
            })
            .collect();
        let (first, first_sha) = &versions[0];
        let src = dir.path().join("src");
        std::fs::hard_link(first, &src).unwrap();
        storage
            .put_from_path("raw/k", &src, Some(first_sha), &Annotations::default())
            .await
            .unwrap();

        // Each reader stops after 10 reads, and the writer stops when every reader has. A count,
        // not a duration: a 32 MiB read on a shared CI runner can take longer than 300 ms.
        const READERS: usize = 4;
        let readers_done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let writer = {
            let (storage, src, readers_done) = (storage.clone(), src.clone(), readers_done.clone());
            tokio::spawn(async move {
                let mut writes = 0usize;
                // Starts with the second version: a rename onto a link to the same file
                // changes nothing and leaves the source behind.
                for (path, sha256) in versions.iter().cycle().skip(1) {
                    if readers_done.load(std::sync::atomic::Ordering::Acquire) == READERS {
                        break;
                    }
                    std::fs::hard_link(path, &src).unwrap();
                    storage
                        .put_from_path("raw/k", &src, Some(sha256), &Annotations::default())
                        .await
                        .unwrap();
                    writes += 1;
                }
                writes
            })
        };
        let readers: Vec<_> = (0..READERS)
            .map(|_| {
                let (storage, readers_done) = (storage.clone(), readers_done.clone());
                tokio::spawn(async move {
                    let mut wrong = 0usize;
                    for _ in 0..10 {
                        let (bytes, recorded) = storage.get("raw/k").await.unwrap();
                        if recorded.sha256.as_deref() != Some(sha(&bytes).as_str()) {
                            wrong += 1;
                        }
                    }
                    readers_done.fetch_add(1, std::sync::atomic::Ordering::Release);
                    (10, wrong)
                })
            })
            .collect();

        // A hang fails the test instead of stalling the suite.
        let (writes, reads, wrong) =
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                let (mut reads, mut wrong) = (0, 0);
                for reader in readers {
                    let (r, w) = reader.await.unwrap();
                    reads += r;
                    wrong += w;
                }
                (writer.await.unwrap(), reads, wrong)
            })
            .await
            .expect("readers and writer finish within 60 s");
        assert!(writes > 10 && reads > 10, "{writes} writes, {reads} reads");
        assert_eq!(
            wrong, 0,
            "{wrong} of {reads} reads returned another version's pin"
        );
    }

    /// Only the staging directory itself, at the root and spelled exactly, is left out; a key
    /// whose path merely contains or starts with that name is listed as the full walk lists it.
    #[tokio::test]
    async fn only_the_staging_directory_at_the_root_is_left_out_of_a_listing() {
        let dir = tempfile::tempdir().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        // Valid keys (validate_storage_key checks only the first segment).
        for key in ["raw/g/.nora-staging/f", ".nora-stagingx/a/f"] {
            crate::validation::validate_storage_key(key).unwrap();
            put_key(&storage, key).await;
        }
        let mut rows = vec![
            ("raw/g/.nora-staging/", "raw/g/.nora-staging/f"),
            (".nora-stagingx/a/", ".nora-stagingx/a/f"),
        ];
        // Not writable through the API, but on disk the full walk lists it. On a file system
        // that ignores case (APFS, NTFS) `.NORA-STAGING` is the staging directory itself, so
        // the spelling the row tells apart exists only where the file system keeps it (#1156).
        std::fs::write(dir.path().join("case-probe"), b"").unwrap();
        if !dir.path().join("CASE-PROBE").exists() {
            std::fs::create_dir_all(dir.path().join(".NORA-STAGING/x")).unwrap();
            std::fs::write(dir.path().join(".NORA-STAGING/x/f"), b"x").unwrap();
            rows.push((".NORA-STAGING/x/", ".NORA-STAGING/x/f"));
        }
        for (prefix, key) in rows {
            let mut full = Vec::new();
            LocalStorage::list_files_sync(dir.path(), dir.path(), prefix, &mut full).unwrap();
            assert_eq!(full, vec![key.to_string()], "oracle {prefix:?}");
            assert_eq!(storage.list(prefix).await.unwrap(), full, "list {prefix:?}");
            let meta: Vec<String> = storage
                .list_with_meta(prefix)
                .await
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            assert_eq!(meta, full, "list_with_meta {prefix:?}");
        }
    }

    fn tags() -> Annotations {
        Annotations::try_from_pairs([("commit".to_string(), "abc".to_string())]).unwrap()
    }

    #[tokio::test]
    async fn a_copy_carries_the_annotations_and_a_delete_drops_them() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let sha = hex::encode(Sha256::digest(b"x"));
        storage.put("raw/a", b"x", &sha, &tags()).await.unwrap();
        storage.copy("raw/a", "raw/b", None).await.unwrap();
        let expected = Recorded {
            sha256: Some(sha),
            annotations: tags(),
        };
        assert_eq!(storage.recorded("raw/b").await, expected);
        assert_eq!(storage.get("raw/b").await.unwrap().1, expected);
        assert_eq!(storage.get_reader("raw/b").await.unwrap().1, expected);

        storage.delete("raw/b").await.unwrap();
        assert_eq!(storage.recorded("raw/b").await, Recorded::default());
        let reloaded = LocalStorage::new(dir.path().to_str().unwrap());
        assert_eq!(reloaded.recorded("raw/b").await, Recorded::default());
        assert_eq!(reloaded.recorded("raw/a").await, expected);
    }

    #[tokio::test]
    async fn a_copy_of_an_unrecorded_source_leaves_no_record_on_the_destination() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().join("s").to_str().unwrap());
        let sha = hex::encode(Sha256::digest(b"old"));
        storage.put("raw/dst", b"old", &sha, &tags()).await.unwrap();
        let src = dir.path().join("src");
        std::fs::write(&src, b"new").unwrap();
        storage
            .put_from_path("raw/src", &src, None, &Annotations::default())
            .await
            .unwrap();

        storage.copy("raw/src", "raw/dst", None).await.unwrap();
        assert_eq!(storage.recorded("raw/dst").await, Recorded::default());
        assert_eq!(&storage.get("raw/dst").await.unwrap().0[..], b"new");
    }

    /// The walk itself is what must succeed, from its own directory down: a listing directory
    /// that can be read but whose entries cannot be examined (mode r--) is an error, though a
    /// look at the directory alone would pass.
    #[tokio::test]
    async fn a_listing_directory_whose_entries_cannot_be_examined_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "npm/pkg/versions/1.0.0.json", b"{}")
            .await
            .unwrap();
        let versions = dir.path().join("npm/pkg/versions");
        std::fs::set_permissions(&versions, std::fs::Permissions::from_mode(0o444)).unwrap();
        let entry_blocked = std::fs::metadata(versions.join("1.0.0.json")).is_err();
        let own = storage.list("npm/pkg/versions/").await;
        let meta = storage.list_with_meta("npm/pkg/versions/").await;
        let wider = storage.list("npm/").await;
        std::fs::set_permissions(&versions, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            entry_blocked,
            "precondition: entries of a directory at mode r-- can be examined — the test runs as root"
        );
        assert_incomplete(
            &own,
            "npm/pkg/versions/1.0.0.json",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &meta,
            "npm/pkg/versions/1.0.0.json",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &wider,
            "npm/pkg/versions/1.0.0.json",
            Some(std::io::ErrorKind::PermissionDenied),
        );
    }

    /// An entry that cannot be resolved (a symlink loop) below the listing directory is an
    /// error, not a missing key; it needs no permissions, so it holds as root too.
    #[tokio::test]
    async fn an_entry_that_cannot_be_resolved_is_an_error() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "docker/app/blobs/sha256:a", b"a")
            .await
            .unwrap();
        let loop_dir = dir.path().join("docker/app/manifests");
        std::os::unix::fs::symlink(&loop_dir, &loop_dir).unwrap();
        assert!(
            std::fs::metadata(&loop_dir).is_err(),
            "precondition: a loop"
        );
        assert_incomplete(&storage.list("docker/").await, "docker/app/manifests", None);
        assert_incomplete(
            &storage.list_with_meta("docker/").await,
            "docker/app/manifests",
            None,
        );
        // A dangling link is not a key and fails nothing: what it named is not there.
        std::fs::remove_file(&loop_dir).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &loop_dir).unwrap();
        assert_eq!(
            storage.list("docker/").await.unwrap(),
            vec!["docker/app/blobs/sha256:a".to_string()]
        );
    }

    /// `lost+found` is a directory like any other: read when it can be, an error when it cannot.
    /// Nothing is left out of a listing by its name.
    #[tokio::test]
    async fn lost_found_is_listed_when_readable_and_fails_a_listing_when_not() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "raw/a.txt", b"a").await.unwrap();
        put(&storage, "lost+found/x", b"x").await.unwrap();
        assert_eq!(
            storage.list("").await.unwrap(),
            vec!["lost+found/x".to_string(), "raw/a.txt".to_string()]
        );
        let lost = dir.path().join("lost+found");
        std::fs::set_permissions(&lost, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = std::fs::read_dir(&lost).is_err();
        let all = storage.list("").await;
        let all_meta = storage.list_with_meta("").await;
        let raw = storage.list("raw/").await;
        std::fs::set_permissions(&lost, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(unreadable, "precondition: the test runs as root");
        assert_incomplete(
            &all,
            "lost+found",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        assert_incomplete(
            &all_meta,
            "lost+found",
            Some(std::io::ErrorKind::PermissionDenied),
        );
        // A listing that never enters it is not affected.
        assert_eq!(raw.unwrap(), vec!["raw/a.txt".to_string()]);
    }

    /// The signing key's directory is not entered: a listing of the whole store neither reads
    /// the secret's directory nor fails on it, and never shows the key.
    #[tokio::test]
    async fn a_listing_does_not_enter_the_signing_key_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, "raw/a.txt", b"a").await.unwrap();
        let signing = dir.path().join(".signing");
        std::fs::create_dir(&signing).unwrap();
        std::fs::write(signing.join("key"), b"secret").unwrap();
        std::fs::set_permissions(&signing, std::fs::Permissions::from_mode(0o000)).unwrap();
        let all = storage.list("").await;
        let all_meta = storage.list_with_meta("").await;
        std::fs::set_permissions(&signing, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(all.unwrap(), vec!["raw/a.txt".to_string()]);
        let keys: Vec<String> = all_meta.unwrap().into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec!["raw/a.txt".to_string()]);
    }

    /// A listing that failed for what it could not read: `ListIncomplete` naming `dir` (relative
    /// to the store root) and, when given, the kind of error — not any error.
    #[track_caller]
    fn assert_incomplete<T: std::fmt::Debug>(
        listed: &Result<T>,
        dir: &str,
        kind: Option<std::io::ErrorKind>,
    ) {
        match listed {
            Err(StorageError::ListIncomplete {
                dir: d, kind: k, ..
            }) if d == dir && kind.is_none_or(|kind| *k == kind) => {}
            other => panic!("expected ListIncomplete at {dir} ({kind:?}), got {other:?}"),
        }
    }

    /// A store path that is a file is not an empty store: every listing fails, naming the store
    /// itself. A directory missing under the store is still nothing to list.
    #[tokio::test]
    async fn a_store_path_that_is_a_file_fails_every_listing() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("store");
        std::fs::write(&file, b"not a directory").unwrap();
        let storage = LocalStorage::new(file.to_str().unwrap());
        let not_dir = Some(std::io::ErrorKind::NotADirectory);
        assert_incomplete(&storage.list("").await, ".", not_dir);
        assert_incomplete(&storage.list_with_meta("").await, ".", not_dir);
        assert_incomplete(&storage.list("docker/").await, ".", not_dir);
        // Not there at all: not an empty store either.
        let missing = LocalStorage::new(dir.path().join("not-yet").to_str().unwrap());
        assert_incomplete(
            &missing.list("").await,
            ".",
            Some(std::io::ErrorKind::NotFound),
        );
        let ok = LocalStorage::new(dir.path().join("ok").to_str().unwrap());
        put(&ok, "raw/f.txt", b"x").await.unwrap();
        assert!(ok.list("npm/absent/").await.unwrap().is_empty());
        assert!(ok.list("raw/f.txt/x/").await.unwrap().is_empty());
    }

    /// Only the directory `.signing/` is the signing key's: a file named `.signing` is a key like
    /// any other and is listed.
    #[tokio::test]
    async fn a_file_named_like_the_signing_directory_is_listed() {
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        put(&storage, ".signing", b"an artifact").await.unwrap();
        assert_eq!(
            storage.list("").await.unwrap(),
            vec![".signing".to_string()]
        );
        let keys: Vec<String> = storage
            .list_with_meta("")
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(keys, vec![".signing".to_string()]);
    }

    /// A store directory that is a dangling link is not an empty store: listings fail, naming
    /// the store itself. One not there at all fails the same way.
    #[tokio::test]
    async fn a_store_that_is_a_dangling_link_fails_every_listing() {
        let dir = TempDir::new().unwrap();
        let store = dir.path().join("store");
        std::os::unix::fs::symlink(dir.path().join("gone"), &store).unwrap();
        let storage = LocalStorage::new(store.to_str().unwrap());
        let nf = Some(std::io::ErrorKind::NotFound);
        assert_incomplete(&storage.list("").await, ".", nf);
        assert_incomplete(&storage.list_with_meta("").await, ".", nf);
        assert_incomplete(&storage.list("docker/").await, ".", nf);
        assert!(storage.require_present().await.is_err());
        let fresh = LocalStorage::new(dir.path().join("not-yet").to_str().unwrap());
        assert_incomplete(
            &fresh.list("").await,
            ".",
            Some(std::io::ErrorKind::NotFound),
        );
        assert!(matches!(
            fresh.require_present().await,
            Err(StorageError::StoreAbsent {
                kind: std::io::ErrorKind::NotFound,
                ..
            })
        ));
    }

    /// A store root that is not there fails every listing however its path is spelled.
    #[tokio::test]
    async fn a_dangling_store_link_spelled_with_a_trailing_slash_fails_every_listing() {
        let dir = TempDir::new().unwrap();
        let store = dir.path().join("store");
        std::os::unix::fs::symlink(dir.path().join("gone"), &store).unwrap();
        let spelled = format!("{}/", store.display());
        let storage = LocalStorage::new(&spelled);
        let nf = Some(std::io::ErrorKind::NotFound);
        assert_incomplete(&storage.list("").await, ".", nf);
        assert_incomplete(&storage.list_with_meta("").await, ".", nf);
        assert!(storage.require_present().await.is_err());
    }

    /// A listing of the signing key's directory, or of anything under it, reads nothing there:
    /// an unreadable `.signing/` lists as empty. A file named `.signing` is listed from the root.
    #[tokio::test]
    async fn a_listing_under_the_signing_directory_reads_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let storage = LocalStorage::new(dir.path().to_str().unwrap());
        let signing = dir.path().join(".signing");
        std::fs::create_dir_all(signing.join("sub")).unwrap();
        std::fs::write(signing.join("key"), b"secret").unwrap();
        std::fs::set_permissions(&signing, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = std::fs::read_dir(&signing).is_err();
        let own = storage.list(".signing/").await;
        let own_meta = storage.list_with_meta(".signing/").await;
        let nested = storage.list(".signing/sub/").await;
        std::fs::set_permissions(&signing, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(unreadable, "precondition: the test runs as root");
        assert_eq!(own.unwrap(), Vec::<String>::new());
        assert!(own_meta.unwrap().is_empty());
        assert_eq!(nested.unwrap(), Vec::<String>::new());
    }

    /// Every spelling of a store root that is not a usable directory — missing, a dangling link,
    /// a file — fails both listings, naming the store itself.
    #[tokio::test]
    async fn a_store_root_that_is_not_there_fails_every_listing_however_spelled() {
        for what in ["missing", "dangling link", "file"] {
            for spelling in ["store", "store/", "store/.", "store/./"] {
                let dir = TempDir::new().unwrap();
                let store = dir.path().join("store");
                match what {
                    "missing" => {}
                    "dangling link" => {
                        std::os::unix::fs::symlink(dir.path().join("gone"), &store).unwrap()
                    }
                    _ => std::fs::write(&store, b"not a directory").unwrap(),
                }
                let path = dir.path().join(spelling);
                let storage = LocalStorage::new(path.to_str().unwrap());
                let case = format!("{what} spelled {spelling}");
                for listed in [
                    storage.list("").await.map(|_| ()),
                    storage.list("docker/").await.map(|_| ()),
                    storage.list_with_meta("").await.map(|_| ()),
                ] {
                    match listed {
                        Err(StorageError::ListIncomplete { ref dir, .. }) if dir == "." => {}
                        other => panic!("{case}: {other:?}"),
                    }
                }
                assert!(storage.require_present().await.is_err(), "{case}");
            }
        }
    }
}

#[cfg(test)]
mod root_gone_after_its_check {
    //! The store directory is checked before a listing walks it, and may go between the check and
    //! the walk (a link replaced by its operator). A walk that then finds no store where it starts,
    //! or no store above the directory it starts in, fails as incomplete; a missing directory
    //! under a store that is there is still nothing to list.
    use super::*;

    fn walk(start: &Path, base: &Path) -> std::result::Result<Vec<String>, StorageError> {
        let mut keys = Vec::new();
        walk_listing(start, base, "go/", &mut |key, _| keys.push(key)).map(|()| keys)
    }

    #[test]
    fn a_store_gone_under_the_walk_is_an_incomplete_listing() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("store");
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"not a directory").unwrap();
        for base in [&gone, &file] {
            for start in [base.clone(), base.join("go")] {
                let got = walk(&start, base);
                assert!(
                    matches!(got, Err(StorageError::ListIncomplete { .. })),
                    "store {base:?}, walk from {start:?}: {got:?}"
                );
            }
        }
        // Control: under a store that is there, a missing directory is nothing to list.
        std::fs::create_dir(&gone).unwrap();
        assert_eq!(walk(&gone.join("go"), &gone).unwrap(), Vec::<String>::new());
        assert_eq!(walk(&gone, &gone).unwrap(), Vec::<String>::new());
    }
}
