// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Hash Pin Store — the local filesystem backend's record of the SHA-256 pin of
//! every artifact it stores.
//!
//! `LocalStorage` records a pin on every write and hands it back on every read;
//! the `Storage` wrapper is what compares it against the bytes. Together they
//! detect tampering at the storage layer (e.g. direct filesystem modification
//! bypassing NORA).
//!
//! Persistence: append-only NDJSON file (`.nora-pins.ndjson`) compacted on
//! startup. Each line: `{"k":"storage/key","h":"sha256hex"}`. An empty `h`
//! marks a deletion (tombstone).
//!
//! Durability: every pin write **propagates** its I/O result to the caller,
//! which fails closed (`StorageError::Io`) rather than report a `put()` success
//! the disk never accepted. A swallowed pin-write error would silently
//! downgrade a pinned key to open-world after a restart — the very integrity
//! bypass #582/#604 closed — because the in-memory pin is now updated only
//! *after* the durable append succeeds. (Crash-durability of the pin via
//! `fsync` is tracked separately: it must land together with the matching body
//! `fsync` on `put_from_path`, so the pin is never made *more* durable than the
//! bytes it pins.)

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::warn;

#[derive(Serialize, Deserialize)]
struct PinEntry {
    k: String,
    h: String,
}

pub struct HashPinStore {
    pins: RwLock<HashMap<String, String>>,
    path: PathBuf,
    /// The store's lock directory (`<store>/.nora-locks/`), whose `pins` file is this log's
    /// cross-process `flock`, held for an append and for a compaction. `None` when the directory
    /// cannot be used, which is reported once at construction.
    locks: Option<Arc<crate::coordination::FilesystemLocks>>,
    /// How far this process has read the log, so a lookup reads what a peer appended rather
    /// than the whole store again.
    cursor: Mutex<Cursor>,
}

/// Where this process stopped reading the pin log, and which file it was reading.
///
/// The log is append-only, so catching up costs the bytes a peer appended. `inode` is what makes
/// a compaction visible: it writes a temp file and renames it over the log, and an offset into
/// the replaced file would land in the middle of a rewritten one.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Cursor {
    inode: Option<u64>,
    offset: u64,
}

impl HashPinStore {
    /// Load (or create) a pin store backed by the given NDJSON file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut pins: HashMap<String, String> = HashMap::new();

        // Replay NDJSON log — last entry per key wins.
        match replay(&path) {
            Ok(replayed) => pins = replayed,
            // The pin file exists but cannot be read (permissions, EIO).
            // Loading an empty set would silently make every key open-world;
            // surface it loudly so the operator notices the integrity index did
            // not load rather than discovering it only on a missed tamper.
            Err(e) => {
                warn!(
                    error = %e,
                    path = %path.display(),
                    "hash-pin log present but unreadable; integrity index NOT loaded \
                     (keys verify open-world until this is fixed)"
                );
            }
        }

        let store = Self {
            pins: RwLock::new(pins),
            locks: lock_dir_for(&path),
            path,
            // Empty: the first lookup reads the file from the start, which is what `replay`
            // just did above, and the compaction below rewrites the file and advances it.
            cursor: Mutex::new(Cursor::default()),
        };

        // Compact on startup to remove tombstones and duplicates. Compaction is
        // an optimization, not an integrity-critical write: a failure leaves the
        // (correct, already-persisted) uncompacted log in place, so it is logged
        // and tolerated rather than fatal.
        if let Err(e) = store.compact() {
            warn!(
                error = %e,
                path = %store.path.display(),
                "hash-pin compaction on startup failed; continuing with uncompacted log"
            );
        }
        store
    }

    /// Record a pre-computed SHA-256 hash for a storage key.
    ///
    /// `hash` must be a lowercase hex-encoded SHA-256 (64 chars).
    ///
    /// Returns the I/O error if the pin append fails, so the caller can fail
    /// closed rather than serve an artifact it could not pin. The in-memory
    /// index is updated only *after* the append succeeds — memory must never
    /// claim a pin the disk does not hold, or a `get()` after a failed `put()`
    /// would verify against a RAM-only pin that vanishes on restart, and a
    /// retried `put()` would skip the (still-missing) append.
    pub fn record_hash(&self, key: &str, hash: &str) -> io::Result<()> {
        debug_assert!(
            hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()),
            "record_hash: expected 64-char hex SHA-256, got: {hash}"
        );

        // Atomic per key: hold the write lock across check → append → insert.
        // The disk append happens before the in-memory update (durability), and
        // no concurrent record_hash() for the same key can interleave its append
        // and insert with ours, so disk and memory cannot diverge. (An earlier
        // two-lock version — read-check, release, append, write-insert — had a
        // TOCTOU where two same-key writers' append and insert orders disagreed.)
        let mut pins = self.pins.write();
        if pins.get(key).is_none_or(|existing| *existing != hash) {
            // The log's cross-process lock: one line per pin is short, but a peer compacting
            // replaces the whole file, and an append into a file being renamed away is a pin
            // that never lands (#796).
            let _lock = self.lock_log();
            Self::append_to_file(&self.path, key, hash)?;
            pins.insert(key.to_string(), hash.to_string());
            self.advance_cursor();
        }
        Ok(())
    }

    /// Remove a pin entry. Called on `delete()`.
    ///
    /// Appends a tombstone before dropping the in-memory entry, returning any
    /// I/O error. A tombstone-write failure leaves the (now stale) pin in place;
    /// that is benign — `get()` on a deleted key fails at the inner backend
    /// before verification, and a later `put()` of the key overwrites the pin —
    /// so callers may treat a remove failure as non-fatal.
    pub fn remove(&self, key: &str) -> io::Result<()> {
        // Atomic tombstone: append + drop under one write lock (see record_hash()).
        let mut pins = self.pins.write();
        if pins.contains_key(key) {
            let _lock = self.lock_log();
            Self::append_to_file(&self.path, key, "")?;
            pins.remove(key);
            self.advance_cursor();
        }
        Ok(())
    }

    /// Look up the stored SHA-256 hash for a key, if pinned.
    ///
    /// Every lookup catches up with the log first, because a peer may have pinned this key or
    /// rewritten it with different bytes since the last look (#796). The map is a cache of the
    /// file, so reporting the key open-world, which switches integrity verification off for it,
    /// is only right when the file has nothing newer to say.
    pub fn get(&self, key: &str) -> Option<String> {
        self.catch_up();
        self.pins.read().get(key).cloned()
    }

    /// Re-read the log when it changed since this process last built its map from it.
    ///
    /// Only a lookup calls this, so the cost is one `stat` per read plus whatever a peer
    /// appended since the last one.
    ///
    /// Three cases, and the third is why the cursor carries the file identity:
    ///
    /// - Same file, same length: nothing to do.
    /// - Same file, longer: read from the cursor to the end and apply the lines, leaving a torn
    ///   last line (a writer killed mid-append) for the next look, when it is complete.
    /// - Replaced, or shorter than the cursor: compaction renamed a rewritten file over the log,
    ///   so the offset is meaningless and the file is replayed.
    fn catch_up(&self) {
        let meta = match std::fs::metadata(&self.path) {
            Ok(meta) => meta,
            // Missing or not stat-able right now: keep the pins this process holds. A pin it
            // holds is still a pin, and clearing on a transient miss would switch verification
            // off for every pinned key (see `an_unreadable_log_does_not_clear_the_pins...`).
            Err(_) => return,
        };
        let inode = file_identity(&meta);
        let len = meta.len();
        let snapshot = *self.cursor.lock();
        if snapshot.inode == inode && snapshot.offset == len {
            return;
        }
        // Without an identity (a platform with no inode), the length is the only evidence of a
        // rewrite: a file that shrank is replayed, one that only grew is read from the cursor.
        let replaced = (inode.is_some() && snapshot.inode != inode) || snapshot.offset > len;
        let start = if replaced { 0 } else { snapshot.offset };
        if start == len {
            return;
        }
        let (entries, consumed) = match read_entries(&self.path, start) {
            Ok(read) => read,
            Err(e) => {
                warn!(error = %e, path = %self.path.display(),
                    "hash-pin log could not be read; keeping the pins already loaded");
                return;
            }
        };
        // `pins` before `cursor`, the same order `record_hash` takes them in, so the two cannot
        // deadlock. Under that write lock the cursor is compared with the snapshot this read was
        // based on: another lookup may have read past it meanwhile, and applying our older
        // prefix over its newer lines would leave the map holding a pin the log no longer ends
        // with.
        let mut pins = self.pins.write();
        let mut cursor = self.cursor.lock();
        if *cursor == snapshot {
            for entry in entries {
                if entry.h.is_empty() {
                    pins.remove(&entry.k);
                } else {
                    pins.insert(entry.k, entry.h);
                }
            }
            *cursor = Cursor {
                inode,
                offset: consumed,
            };
        }
    }

    /// Record the log as this process's own write left it, so the next lookup does not read back
    /// what this process just appended.
    fn advance_cursor(&self) {
        let next = match std::fs::metadata(&self.path) {
            Ok(meta) => Cursor {
                inode: file_identity(&meta),
                offset: meta.len(),
            },
            Err(_) => Cursor::default(),
        };
        *self.cursor.lock() = next;
    }

    /// Compact the NDJSON file: merge what is on disk, then rewrite the live entries via a
    /// temp file and an atomic rename. Returns any I/O error; the caller decides whether a
    /// compaction failure is fatal (it is not — see [`HashPinStore::new`]).
    fn compact(&self) -> io::Result<()> {
        // Held across the merge and the rename: a peer's append that landed between them would
        // be dropped by the rename, and a peer's append into the file being replaced would be
        // lost with it (#796).
        let _lock = self.lock_log();

        let mut pins = self.pins.write();
        // Merge the file into memory before rewriting it from memory. Every pin this process
        // holds is already in the file (`record_hash` appends first), so this only adds what a
        // peer appended after this process loaded it — which is exactly what a rewrite from
        // the in-memory snapshot used to drop.
        match replay(&self.path) {
            Ok(on_disk) => {
                for (key, hash) in on_disk {
                    pins.insert(key, hash);
                }
            }
            // Rewriting now would drop whatever the read missed: leave the log alone.
            Err(e) => return Err(e),
        }

        if pins.is_empty() {
            // No live pins: remove the file if present; an absent file is fine.
            return match std::fs::remove_file(&self.path) {
                Ok(()) => {
                    *self.cursor.lock() = Cursor::default();
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            };
        }

        let temp_path = self.path.with_extension("ndjson.tmp");
        let mut file = std::fs::File::create(&temp_path)?;
        for (key, hash) in pins.iter() {
            let entry = PinEntry {
                k: key.clone(),
                h: hash.clone(),
            };
            let line = serde_json::to_string(&entry).map_err(io::Error::other)?;
            writeln!(file, "{line}")?;
        }
        std::fs::rename(&temp_path, &self.path)?;
        self.advance_cursor();
        Ok(())
    }

    /// Take the log's cross-process lock, or report that it could not be taken.
    ///
    /// A store whose lock cannot be taken still appends: a pin missing because the lock file
    /// could not be opened would be worse than a pin appended unserialized, and the operator
    /// hears about it once per store rather than on every write.
    fn lock_log(&self) -> Option<crate::coordination::ExclusiveFile> {
        let locks = self.locks.as_ref()?;
        match locks.exclusive(crate::coordination::PINS_LOCK) {
            Ok(guard) => guard,
            Err(e) => {
                warn!(
                    error = %e,
                    path = %self.path.display(),
                    "hash-pin log lock could not be taken; appends are not serialized across \
                     processes"
                );
                None
            }
        }
    }

    /// Append a single entry to the NDJSON file (static, safe to call from any
    /// thread). Propagates any open/serialize/write error to the caller instead
    /// of swallowing it.
    fn append_to_file(path: &std::path::Path, key: &str, hash: &str) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let entry = PinEntry {
            k: key.to_string(),
            h: hash.to_string(),
        };
        let line = serde_json::to_string(&entry).map_err(io::Error::other)?;
        writeln!(file, "{line}")?;
        Ok(())
    }
}

/// Replay the NDJSON log at `path`: last entry per key wins, an empty hash is a tombstone.
///
/// A line that does not parse is skipped — a process killed mid-append leaves a torn last line,
/// and that costs one pin, not the index. An **I/O** error is returned instead: a caller that
/// cannot read the log must keep the pins it already has, or a failed read would turn every key
/// open-world while looking exactly like an empty log.
fn replay(path: &std::path::Path) -> io::Result<HashMap<String, String>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e),
    };
    let mut pins = HashMap::new();
    for line in std::io::BufReader::new(file).lines() {
        let line = line?;
        if let Ok(entry) = serde_json::from_str::<PinEntry>(&line) {
            if entry.h.is_empty() {
                pins.remove(&entry.k);
            } else {
                pins.insert(entry.k, entry.h);
            }
        }
    }
    Ok(pins)
}

/// Identity of the pin log's file, so that a compaction renaming a rewritten file over it is
/// distinguishable from an append to the file this process has been reading.
#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn file_identity(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

/// The complete lines of the pin log from `start`, with the offset just past the last newline.
///
/// A trailing line without its newline is deliberately left unread: a writer killed mid-append
/// leaves one, and reading it now would cost that pin for good. The next look sees it finished.
fn read_entries(path: &std::path::Path, start: u64) -> io::Result<(Vec<PinEntry>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let complete = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let mut entries = Vec::new();
    for line in String::from_utf8_lossy(&buf[..complete]).lines() {
        if let Ok(entry) = serde_json::from_str::<PinEntry>(line) {
            entries.push(entry);
        }
    }
    Ok((entries, start + complete as u64))
}

/// The lock directory for a log at `path`: the store root, `<store>/.nora-locks/`.
///
/// `None` when the store root does not exist yet: creating it here would turn "no store at this
/// path" (a mistyped `--data-dir`, a store that failed to mount) into an empty store that
/// answers every read with a miss, and this store is constructed before the server makes its
/// own directory.
fn lock_dir_for(path: &std::path::Path) -> Option<Arc<crate::coordination::FilesystemLocks>> {
    let root = path.parent().filter(|root| root.is_dir())?;
    match crate::coordination::FilesystemLocks::open(root) {
        Ok(locks) => Some(locks),
        Err(e) => {
            warn!(
                error = %e,
                path = %path.display(),
                "the store's lock directory cannot be used; hash pins are appended without \
                 cross-process serialization"
            );
            None
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    fn pin_path(dir: &TempDir) -> PathBuf {
        dir.path().join(".nora-pins.ndjson")
    }

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[test]
    fn test_record_and_get() {
        let dir = TempDir::new().unwrap();
        let store = HashPinStore::new(pin_path(&dir));
        let key = "maven/com/example/1.0/app.jar";

        store.record_hash(key, &sha(b"jar-content")).unwrap();
        assert_eq!(
            store.get(key).as_deref(),
            Some(sha(b"jar-content").as_str())
        );
        assert_eq!(store.get("unknown/key"), None);
    }

    #[test]
    fn test_record_update_overwrites_pin() {
        let dir = TempDir::new().unwrap();
        let store = HashPinStore::new(pin_path(&dir));
        let key = "npm/meta/express";

        store.record_hash(key, &sha(b"v1")).unwrap();
        // Metadata update — pin is updated
        store.record_hash(key, &sha(b"v2")).unwrap();
        assert_eq!(store.get(key).as_deref(), Some(sha(b"v2").as_str()));
    }

    #[test]
    fn test_remove_pin() {
        let dir = TempDir::new().unwrap();
        let store = HashPinStore::new(pin_path(&dir));

        store.record_hash("key", &sha(b"data")).unwrap();
        store.remove("key").unwrap();
        assert_eq!(store.get("key"), None);
    }

    #[test]
    fn test_persistence_and_reload() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);

        {
            let store = HashPinStore::new(&path);
            store.record_hash("a", &sha(b"data-a")).unwrap();
            store.record_hash("b", &sha(b"data-b")).unwrap();
            store.remove("b").unwrap();
        }

        // Reload from disk
        let store = HashPinStore::new(&path);
        assert_eq!(store.get("a").as_deref(), Some(sha(b"data-a").as_str()));
        assert_eq!(store.get("b"), None);
    }

    #[test]
    fn test_compact_removes_tombstones() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);

        {
            let store = HashPinStore::new(&path);
            store.record_hash("keep", &sha(b"data")).unwrap();
            store.record_hash("remove", &sha(b"data")).unwrap();
            store.remove("remove").unwrap();
        }

        // After reload + compact, file should only have 1 entry
        let store = HashPinStore::new(&path);
        assert!(store.get("keep").is_some());

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("keep"));
    }

    #[test]
    fn test_idempotent_record() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = HashPinStore::new(&path);

        // Same hash twice — should not append duplicate
        store.record_hash("key", &sha(b"data")).unwrap();
        store.record_hash("key", &sha(b"data")).unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1, "duplicate record_hash should be idempotent");
    }

    #[test]
    fn test_empty_store_no_file() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = HashPinStore::new(&path);

        assert_eq!(store.get("anything"), None);
        assert!(!path.exists(), "empty store should not create file");
    }

    /// A pin write to an unwritable path must surface the I/O error, not swallow
    /// it — otherwise `put()` reports success while the pin never lands,
    /// silently downgrading the key to open-world on the next restart.
    ///
    /// The path is placed *under a regular file* so `open()` fails with
    /// `ENOTDIR` — a structural error the kernel returns even to root, unlike a
    /// `chmod`-based read-only directory which root (a common deployment for
    /// this code) bypasses via `DAC_OVERRIDE`.
    #[test]
    fn test_record_propagates_io_error() {
        let dir = TempDir::new().unwrap();
        let not_a_dir = dir.path().join("iamafile");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let unwritable = not_a_dir.join(".nora-pins.ndjson");

        let store = HashPinStore::new(&unwritable);
        assert!(
            store.record_hash("k", &sha(b"data")).is_err(),
            "pin write to an unwritable path must return an error, not swallow it"
        );
        // The in-memory index must not claim a pin the disk never accepted.
        assert_eq!(
            store.get("k"),
            None,
            "failed pin write must not update memory"
        );
    }

    /// Regression for the disk-first TOCTOU: concurrent record_hash() calls for
    /// the SAME key with DIFFERENT hashes must leave the in-memory pin equal to
    /// what a fresh reload from disk sees — disk and memory cannot diverge.
    /// Holding the write lock across check → append → insert makes each call
    /// atomic per key; the earlier two-lock version could append in one order
    /// but insert in the other.
    #[test]
    fn test_concurrent_same_key_disk_memory_consistent() {
        use std::sync::Arc;
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = Arc::new(HashPinStore::new(&path));
        let key = "concurrent/key";

        let handles: Vec<_> = (0..20)
            .map(|i| {
                let s = Arc::clone(&store);
                std::thread::spawn(move || {
                    let _ = s.record_hash(key, &sha(format!("data-{i}").as_bytes()));
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        let in_memory = store.get(key);
        drop(store);
        // What survives a restart must equal what the live process holds.
        let reloaded = HashPinStore::new(&path);
        assert_eq!(
            in_memory,
            reloaded.get(key),
            "in-memory pin must match the durably-recorded pin (no TOCTOU divergence)"
        );
        assert!(in_memory.is_some(), "some writer must have recorded a pin");
    }

    /// #796: two processes on one store. A replica that started before a peer's append still
    /// sees it, so the key is verified instead of being served open-world.
    #[test]
    fn a_pin_appended_by_a_peer_is_seen_on_read() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        // `b` loads the log while it is still empty: the stale snapshot a second replica has.
        let b = HashPinStore::new(&path);
        let a = HashPinStore::new(&path);
        assert_eq!(a.get("npm/pkg/1.tgz"), None);

        let hash = sha(b"peer bytes");
        a.record_hash("npm/pkg/1.tgz", &hash).unwrap();

        assert_eq!(
            b.get("npm/pkg/1.tgz").as_deref(),
            Some(hash.as_str()),
            "a pin a peer appended after this process loaded the log must still verify"
        );
    }

    /// #796: a key a peer *rewrites* must not be served with the pin this process still holds.
    /// A cache key whose bytes change is the mutable one (a packument, an index, a manifest),
    /// and the map here is a cache of the log, so every lookup reads what was appended. No timer
    /// stands between the two replicas.
    #[test]
    fn a_pin_rewritten_by_a_peer_wins_on_the_next_lookup() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = HashPinStore::new(&path);
        let peer = HashPinStore::new(&path);

        let first = sha(b"first bytes");
        peer.record_hash("npm/pkg/metadata.json", &first).unwrap();
        assert_eq!(
            store.get("npm/pkg/metadata.json").as_deref(),
            Some(first.as_str())
        );

        // The peer refreshed the metadata: same key, different bytes, so the body on disk is no
        // longer the one the pin this process holds names.
        let second = sha(b"second bytes");
        peer.record_hash("npm/pkg/metadata.json", &second).unwrap();
        assert_eq!(
            store.get("npm/pkg/metadata.json").as_deref(),
            Some(second.as_str()),
            "the newer pin must win, or a reader verifies new bytes against the old hash"
        );
    }

    /// Compaction renames a rewritten file over the log, so an offset into the replaced one
    /// means nothing. A store tailing the old file must replay the new one, not lose its pins.
    #[test]
    fn a_compaction_by_a_peer_is_replayed_not_tailed() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = HashPinStore::new(&path);
        let peer = HashPinStore::new(&path);

        let a = sha(b"a");
        let b = sha(b"b");
        peer.record_hash("npm/a.tgz", &a).unwrap();
        peer.record_hash("npm/b.tgz", &b).unwrap();
        assert_eq!(store.get("npm/a.tgz").as_deref(), Some(a.as_str()));

        // The file this process is reading is replaced by a rewritten one.
        peer.compact().unwrap();

        assert_eq!(store.get("npm/a.tgz").as_deref(), Some(a.as_str()));
        assert_eq!(store.get("npm/b.tgz").as_deref(), Some(b.as_str()));
    }

    /// A writer killed mid-append leaves a line without its newline. Reading that fragment now
    /// would cost the pin for good, so the tail stops at the last newline and reads the line
    /// once it is finished.
    #[test]
    fn a_torn_last_line_is_read_once_it_is_finished() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = HashPinStore::new(&path);
        let peer = HashPinStore::new(&path);
        let keep = sha(b"keep");
        let torn = sha(b"torn bytes");

        peer.record_hash("npm/keep.tgz", &keep).unwrap();
        assert_eq!(store.get("npm/keep.tgz").as_deref(), Some(keep.as_str()));
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            // What a peer's write had reached when it died: no closing brace, no newline.
            write!(file, "{{\"k\":\"npm/torn.tgz\",\"h\":\"{torn}\"").unwrap();
        }
        assert_eq!(
            store.get("npm/torn.tgz"),
            None,
            "an unfinished line is not a pin"
        );

        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            writeln!(file, "}}").unwrap();
        }
        assert_eq!(
            store.get("npm/torn.tgz").as_deref(),
            Some(torn.as_str()),
            "once the line is finished, the pin it carries is read"
        );
    }

    /// A log that cannot be read is not an empty log: a failed re-read must leave the pins
    /// this process already holds in place, or one unreadable file would switch verification
    /// off for every pinned key (and let a tombstone that could not be written pass for one).
    #[test]
    fn an_unreadable_log_does_not_clear_the_pins_already_loaded() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let store = HashPinStore::new(&path);
        let hash = sha(b"bytes");
        store.record_hash("npm/kept.tgz", &hash).unwrap();

        // The log is replaced by something `open` accepts and `read` refuses (a directory).
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();

        assert_eq!(
            store.get("npm/absent.tgz"),
            None,
            "the miss is what asks again"
        );
        assert_eq!(
            store.get("npm/kept.tgz").as_deref(),
            Some(hash.as_str()),
            "the pins already loaded must survive a log that cannot be read"
        );
    }

    /// #796, the silent one: startup compaction rewrote the log from its own snapshot, so a
    /// peer's pins appended between the replay and the rename vanished and those keys read
    /// open-world. Compaction now merges the file before it rewrites.
    #[test]
    fn compaction_keeps_a_peers_pins() {
        let dir = TempDir::new().unwrap();
        let path = pin_path(&dir);
        let b = HashPinStore::new(&path); // replay of an empty log: the stale snapshot
        let a = HashPinStore::new(&path);

        let peer = sha(b"peer bytes");
        a.record_hash("npm/peer/1.tgz", &peer).unwrap();
        let mine = sha(b"my bytes");
        b.record_hash("npm/mine/1.tgz", &mine).unwrap();

        // A third process reads only what the log holds: both pins must be there.
        let fresh = HashPinStore::new(&path);
        assert_eq!(fresh.get("npm/peer/1.tgz").as_deref(), Some(peer.as_str()));
        assert_eq!(fresh.get("npm/mine/1.tgz").as_deref(), Some(mine.as_str()));
    }

    /// The log's lock serializes an append against a compaction that is replacing the file, so
    /// a pin written by one store is never lost to another's rewrite.
    #[test]
    fn the_log_lock_is_taken_from_the_store_root() {
        let dir = TempDir::new().unwrap();
        let store = HashPinStore::new(pin_path(&dir));
        assert!(
            store.locks.is_some(),
            "the store's lock directory is created next to the log"
        );
        assert!(dir.path().join(crate::validation::LOCK_DIR).is_dir());
    }
}
