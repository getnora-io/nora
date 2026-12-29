// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Coordination between NORA processes that share one storage directory (#796).
//!
//! NORA's locks are process-local: [`crate::PublishLocks`] is a map of tokio mutexes and the
//! cleanup scheduler is a task inside each process. One writer makes that correct, and
//! `ARCHITECTURE.md` states it as the supported shape, at the cost of `Recreate` being the only
//! safe Kubernetes rollout: the new pod cannot start before the old one stops.
//!
//! This module puts the same locks on the volume, so "who may write this key" and "who runs
//! tonight's retention" are answered by the filesystem. Nothing is deployed, nothing renews and
//! no clock is trusted, because the primitive is `flock(2)` on `<storage>/.nora-locks/`:
//!
//! - The lock belongs to the **open file description**, so two `open`s of one file contend even
//!   inside a single process. A test can therefore reproduce two replicas in one process, and it
//!   runs the same path production does.
//! - The kernel drops it when the last descriptor closes, so `SIGKILL`, an OOM kill or a power
//!   cut leaves no stale lock. A dead holder cannot hold one, which is the case a leased lock
//!   spends its complexity on.
//! - The filesystem **server** enforces it across clients when the filesystem reports locks:
//!   CephFS through the MDS (including `ceph-fuse` mounts), NFSv4, and any local filesystem.
//!   NFSv3 and some FUSE exports keep the lock on the client, where it excludes nothing; the
//!   operator opts in knowing that requirement (see `COMPAT.md`).
//!
//! The registry refcounts per process because NORA takes one key's lock twice on one path: a
//! handler holds the publish lock and the storage commit lock takes it again inside the write.
//! A second `open` of a file this process already locked would block against itself.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::validation::LOCK_DIR;

/// The cleanup scheduler's lock: whoever holds it runs retention and GC for that cycle.
pub(crate) const SCHEDULER_LOCK: &str = "scheduler";

/// The hash-pin log's lock: held across an append and across a compaction, so a rewrite cannot
/// drop a peer's pin and an append cannot race a rewrite (#796).
pub(crate) const PINS_LOCK: &str = "pins";

/// How long a caller waits for a peer's lock before it proceeds without it.
///
/// A wait is only ever a live-but-stalled holder: a dead one has no descriptor and no lock. The
/// bound exists because a cache fill that waits forever is worse than an unserialized write to
/// a cache whose next request would overwrite it anyway.
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// How many lock files back the per-key publish locks.
///
/// One lock file per artifact would add a small file per cached key to a store that GC then
/// has to walk. 256 stripes bound them. Two keys that share a stripe serialize against each
/// other for no reason, which costs a wait and never correctness.
pub(crate) const PUBLISH_STRIPES: u64 = 256;

/// The lock name a publish of `key` takes.
///
/// FNV-1a, written out rather than pulled from a crate, because the name must be identical
/// across NORA versions: a hash that changed with the binary would stop a new replica from
/// serializing against an old one, and the two would silently stop seeing each other.
pub(crate) fn publish_lock_name(key: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("publish-{:02x}", hash % PUBLISH_STRIPES)
}

/// Whether `name` is one this module can place as a file name. Lock names are built by the
/// function above, never from client input; the check is here so a later caller cannot turn a
/// storage key into a path outside [`LOCK_DIR`].
fn is_valid_lock_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Exclusive locks on `flock(2)` files under the storage root's [`LOCK_DIR`].
///
/// Shared through an `Arc` by everything that takes part in coordination, so the reentrancy
/// registry is process-wide.
pub(crate) struct FilesystemLocks {
    root: PathBuf,
    /// Locks this process holds right now, by name.
    held: Mutex<HashMap<String, Hold>>,
}

struct Hold {
    count: usize,
    /// Kept so the descriptor, and with it the lock, stays alive while anyone holds it.
    file: File,
}

impl Drop for Hold {
    fn drop(&mut self) {
        let _ = unlock(&self.file);
    }
}

impl FilesystemLocks {
    /// Create `<store_root>/.nora-locks/` and take and release one lock to prove the filesystem
    /// accepts the call at all.
    ///
    /// A filesystem that keeps locks on the client cannot be detected from one process, so the
    /// probe only catches a filesystem that refuses `flock` outright. The startup line names
    /// the directory, and `COMPAT.md` states the requirement (locks must be enforced by the
    /// server: CephFS, NFSv4, local).
    pub(crate) fn open(store_root: &Path) -> io::Result<Arc<Self>> {
        let root = store_root.join(LOCK_DIR);
        std::fs::create_dir_all(&root)?;
        let locks = Arc::new(Self {
            root,
            held: Mutex::new(HashMap::new()),
        });
        match locks.exclusive("probe")? {
            Some(probe) => drop(probe),
            None => {
                return Err(io::Error::other(format!(
                    "{}: the probe lock could not be taken within {LOCK_TIMEOUT:?}",
                    locks.root.display()
                )))
            }
        }
        Ok(locks)
    }

    /// The directory holding the lock files, for the startup line and for logs.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Take `name` exclusively, waiting no longer than [`LOCK_TIMEOUT`].
    ///
    /// `Ok(None)` is a timeout or a filesystem that ignores `flock`; both mean "not
    /// coordinated", and the caller decides what to do. Holding the registry across the wait
    /// is deliberate: two tasks of one process then queue on the mutex instead of racing for
    /// the same descriptor and timing each other out.
    pub(crate) fn exclusive(self: &Arc<Self>, name: &str) -> io::Result<Option<ExclusiveFile>> {
        let path = self.path_for(name)?;
        let mut held = self.held.lock();
        if let Some(hold) = held.get_mut(name) {
            hold.count += 1;
            return Ok(Some(self.guard(name.to_string())));
        }
        let file = self.open_lock_file(&path)?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match try_lock_exclusive(&file)? {
                TryLock::Held => {
                    held.insert(name.to_string(), Hold { count: 1, file });
                    return Ok(Some(self.guard(name.to_string())));
                }
                TryLock::Ignored => return Ok(None),
                TryLock::Contended => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    /// Take `name` exclusively or report that someone else holds it, without waiting. Used
    /// where waiting is wrong: the cleanup scheduler skips its cycle instead.
    pub(crate) fn try_exclusive(self: &Arc<Self>, name: &str) -> io::Result<Option<ExclusiveFile>> {
        let path = self.path_for(name)?;
        let mut held = self.held.lock();
        if let Some(hold) = held.get_mut(name) {
            hold.count += 1;
            return Ok(Some(self.guard(name.to_string())));
        }
        let file = self.open_lock_file(&path)?;
        match try_lock_exclusive(&file)? {
            TryLock::Held => {
                held.insert(name.to_string(), Hold { count: 1, file });
                Ok(Some(self.guard(name.to_string())))
            }
            TryLock::Contended | TryLock::Ignored => Ok(None),
        }
    }

    fn guard(self: &Arc<Self>, name: String) -> ExclusiveFile {
        ExclusiveFile {
            locks: Arc::clone(self),
            name,
        }
    }

    fn path_for(&self, name: &str) -> io::Result<PathBuf> {
        if !is_valid_lock_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name:?} is not a lock name"),
            ));
        }
        Ok(self.root.join(name))
    }

    fn open_lock_file(&self, path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    }
}

/// One held lock. Dropping the last holder of a name removes the entry, and with it the
/// descriptor: closing it is what releases the `flock`.
#[must_use = "the lock is released when the guard drops"]
pub(crate) struct ExclusiveFile {
    locks: Arc<FilesystemLocks>,
    name: String,
}

impl Drop for ExclusiveFile {
    fn drop(&mut self) {
        let mut held = self.locks.held.lock();
        if let Some(hold) = held.get_mut(&self.name) {
            hold.count = hold.count.saturating_sub(1);
            if hold.count == 0 {
                held.remove(&self.name);
            }
        }
    }
}

/// What one non-blocking `flock` attempt found.
enum TryLock {
    /// This process now holds it.
    Held,
    /// Another open file description holds it.
    Contended,
    /// The filesystem accepted the call but keeps the lock on this client only. Treated as
    /// "not held": a caller that believed it had one would run beside a replica it thinks it
    /// has excluded, and a warning is better than silent false trust.
    Ignored,
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> io::Result<TryLock> {
    use rustix::fs::{flock, FlockOperation};
    match flock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(TryLock::Held),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(TryLock::Contended),
        Err(rustix::io::Errno::NOTSUP | rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS) => {
            Ok(TryLock::Ignored)
        }
        Err(e) => Err(io::Error::from_raw_os_error(e.raw_os_error())),
    }
}

#[cfg(not(unix))]
fn try_lock_exclusive(_file: &File) -> io::Result<TryLock> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "coordination.mode = \"filesystem\" needs flock(2), which this platform does not provide",
    ))
}

#[cfg(unix)]
fn unlock(file: &File) -> io::Result<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock)
        .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))
}

#[cfg(not(unix))]
fn unlock(_file: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn locks(dir: &Path) -> Arc<FilesystemLocks> {
        FilesystemLocks::open(dir).unwrap()
    }

    /// Pinned by value: a lock name that changed with the binary would stop a new replica from
    /// serializing against an old one, and nothing in the store would notice.
    #[test]
    fn publish_lock_names_are_stable_and_stay_inside_the_stripe_set() {
        assert_eq!(
            publish_lock_name("npm/left-pad/versions/1.0.0.json"),
            "publish-66"
        );
        let mut seen = std::collections::HashSet::new();
        for i in 0..4096u32 {
            let name = publish_lock_name(&format!("docker/io/x/blobs/sha256:{i:064x}"));
            let stripe = u8::from_str_radix(
                name.strip_prefix("publish-")
                    .unwrap_or_else(|| panic!("{name}")),
                16,
            )
            .unwrap();
            assert!(u64::from(stripe) < PUBLISH_STRIPES, "{name}");
            seen.insert(name);
        }
        // Every stripe is reachable, so no stripe is a lock nothing ever takes.
        assert_eq!(seen.len() as u64, PUBLISH_STRIPES);
    }

    /// Two `open`s of one lock file contend even inside one process: the lock belongs to the
    /// open file description. That is what lets a single-process test exercise two replicas.
    #[test]
    fn a_second_holder_sees_the_lock_until_it_is_released() {
        let dir = tempfile::TempDir::new().unwrap();
        let a = locks(dir.path());
        let b = locks(dir.path());

        let held = a.exclusive(SCHEDULER_LOCK).unwrap().expect("first lock");
        assert!(
            b.try_exclusive(SCHEDULER_LOCK).unwrap().is_none(),
            "a second process must not get the lock while the first holds it"
        );
        assert!(
            b.try_exclusive(SCHEDULER_LOCK).unwrap().is_none(),
            "and must not get it without waiting either"
        );

        drop(held);
        let again = b
            .exclusive(SCHEDULER_LOCK)
            .unwrap()
            .expect("the lock is free once the holder is gone");
        drop(again);
        assert!(a.try_exclusive(SCHEDULER_LOCK).unwrap().is_some());
    }

    /// The crash case: the holder is killed between lock and drop. Closing the descriptor
    /// releases it, so no lease expires and no heartbeat goes stale.
    #[test]
    fn dropping_the_last_guard_closes_the_descriptor() {
        let dir = tempfile::TempDir::new().unwrap();
        let a = locks(dir.path());
        let b = locks(dir.path());
        assert!(a.try_exclusive("cleanup").unwrap().is_some());
        drop(a); // the whole registry goes away, as a killed process takes its fds with it
        assert!(
            b.try_exclusive("cleanup").unwrap().is_some(),
            "the lock must not survive the descriptor"
        );
    }

    /// NORA's write path takes the same key's lock twice (publish lock, then commit lock). A
    /// second `open` of a locked file would block against itself, so the registry refcounts.
    #[test]
    fn the_same_lock_taken_twice_by_one_process_does_not_self_block() {
        let dir = tempfile::TempDir::new().unwrap();
        let a = locks(dir.path());
        let b = locks(dir.path());

        let outer = a.exclusive("publish-01").unwrap().expect("first hold");
        let nested = a
            .exclusive("publish-01")
            .unwrap()
            .expect("a nested hold in the same process is not contention");
        // A different process still sees the lock as taken.
        assert!(b.try_exclusive("publish-01").unwrap().is_none());
        drop(nested);
        assert!(
            b.try_exclusive("publish-01").unwrap().is_none(),
            "the outer hold still stands"
        );
        drop(outer);
        assert!(b.try_exclusive("publish-01").unwrap().is_some());
    }

    /// A waiter is not a loser: `exclusive` polls, so a lock released while it waits is taken
    /// by it rather than timing out. This is the property that makes the 30s bound safe to
    /// publish — a peer that finishes in time hands the lock over instead of stranding the
    /// caller without it.
    #[test]
    fn a_waiter_gets_the_lock_when_the_holder_releases_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let holder = locks(dir.path());
        let waiter = locks(dir.path());
        let held = holder.exclusive("publish-07").unwrap().expect("holder");

        let started = Instant::now();
        let handoff = std::thread::spawn(move || {
            let taken = waiter.exclusive("publish-07").unwrap();
            (taken.is_some(), started.elapsed())
        });
        std::thread::sleep(Duration::from_millis(80));
        drop(held);

        let (taken, waited) = handoff.join().unwrap();
        assert!(taken, "the waiter must get the lock once it is released");
        assert!(
            waited >= Duration::from_millis(80),
            "and it must have waited, not skipped: {waited:?}"
        );
    }

    #[test]
    fn open_creates_the_lock_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = dir.path().join("store");
        let locks = FilesystemLocks::open(&store).unwrap();
        assert_eq!(locks.root(), store.join(LOCK_DIR));
        assert!(locks.root().is_dir(), "the lock directory is created");
    }

    /// A storage key must never become a path: the name is validated before it is joined.
    #[test]
    fn a_name_that_is_not_a_lock_name_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let locks = locks(dir.path());
        for bad in ["../escape", "a/b", "", "Upper", "with space", "dot."] {
            assert!(
                locks.exclusive(bad).is_err(),
                "{bad:?} must not become a path"
            );
        }
        assert!(!dir.path().join("escape").exists());
    }
}
