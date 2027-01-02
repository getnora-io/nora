// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Whose a Maven version is: deployed (or imported) here, or cached from an upstream.
//!
//! A version — the directory `maven/<group>/<artifact>/<version>/` — is one or the other as a
//! whole. Two marks say which, kept outside every registry's key space:
//!
//! - `hosted` is written before the first byte of a deploy or an import and is never taken back:
//!   not by an overwrite, not by a failure halfway, not when retention deletes the version. No
//!   upstream is asked for such a version.
//! - `cached` is written before the first byte cached into an empty version directory. Only a
//!   version with this mark is known to hold nothing but copies an upstream can give again.
//!
//! A deploy into a cached version writes `hosted`, removes the cached copies, and removes `cached`
//! last. Both marks together therefore mean that this has not finished.

use crate::storage::{Storage, StorageError};
use sha2::Digest;
use std::collections::HashSet;
use std::time::Duration;
use tokio::time::Instant;

/// Internal prefix of the marks. The directory is hashed: two directories, one inside the
/// other, never need a file and a folder of one name.
const MARKS: &str = ".nora-origins/maven-versions/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// Deployed or imported here.
    Hosted,
    /// Only copies of an upstream's files.
    Cached,
    /// A deploy into a cached version has not removed all cached copies yet.
    Unfinished,
    /// Stored before the marks existed, with a file that has all four checksums NORA writes on
    /// a deploy: taken for a deployed one.
    LegacyHosted,
    /// Stored before the marks existed, and nothing tells where it came from.
    Unknown,
    /// Nothing is stored and nothing is recorded.
    Empty,
}

impl Origin {
    /// Whether the version is served from here only.
    pub(crate) fn is_own(self) -> bool {
        matches!(self, Self::Hosted | Self::LegacyHosted)
    }
}

/// What may be done with an answer of an upstream for a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admit {
    /// Store it.
    Store,
    /// Serve it and store nothing: the `cached` mark could not be written.
    ServeOnly,
    /// Drop it: the version is NORA's own.
    Own(Origin),
}

/// The directory of `<group>/<artifact>/<version>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct VersionDir(String);

impl VersionDir {
    pub(crate) fn new(group_path: &str, artifact_id: &str, version: &str) -> Self {
        Self(format!("{group_path}/{artifact_id}/{version}"))
    }

    fn mark(&self, name: &str) -> String {
        let hash = hex::encode(sha2::Sha256::digest(self.0.as_bytes()));
        format!("{MARKS}{}/{hash}.{name}", &hash[..2])
    }

    /// The keys of the files directly in the directory: a deeper one is another version's.
    async fn files(&self, storage: &Storage) -> Result<Vec<String>, StorageError> {
        let dir = format!("maven/{}/", self.0);
        let mut keys = storage.list(&dir).await?;
        keys.retain(|key| {
            key.strip_prefix(&dir)
                .is_some_and(|rest| !rest.contains('/'))
        });
        Ok(keys)
    }

    async fn has_mark(&self, storage: &Storage, name: &str) -> Result<bool, StorageError> {
        match storage.get(&self.mark(name)).await {
            Ok(_) => Ok(true),
            Err(StorageError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn set_mark(&self, storage: &Storage, name: &str) -> Result<(), StorageError> {
        storage.put(&self.mark(name), self.0.as_bytes()).await
    }

    /// Whose the version is. An error is not an answer: a caller neither asks an upstream nor
    /// deletes on one.
    pub(crate) async fn origin(&self, storage: &Storage) -> Result<Origin, StorageError> {
        let (hosted, cached) = tokio::join!(
            self.has_mark(storage, "hosted"),
            self.has_mark(storage, "cached")
        );
        match (hosted?, cached?) {
            (true, false) => return Ok(Origin::Hosted),
            (true, true) => return Ok(Origin::Unfinished),
            (false, true) => return Ok(Origin::Cached),
            (false, false) => {}
        }
        let files = self.files(storage).await?;
        if files.is_empty() {
            return Ok(Origin::Empty);
        }
        let stored: std::collections::HashSet<&str> = files.iter().map(String::as_str).collect();
        let deployed = files.iter().any(|key| {
            // A document cached from an upstream gets the four checksums too.
            !key.ends_with("/maven-metadata.xml")
                && ["md5", "sha1", "sha256", "sha512"]
                    .iter()
                    .all(|sum| stored.contains(format!("{key}.{sum}").as_str()))
        });
        Ok(if deployed {
            Origin::LegacyHosted
        } else {
            Origin::Unknown
        })
    }

    /// Whether a deploy into this version has not finished ([`Origin::Unfinished`]), told by the
    /// marks alone: no listing is paid for, and `hosted` is read only beside a `cached`.
    async fn is_unfinished(&self, storage: &Storage) -> Result<bool, StorageError> {
        Ok(self.has_mark(storage, "cached").await? && self.has_mark(storage, "hosted").await?)
    }

    /// Make the version NORA's own, before anything of it is written. The caller holds the
    /// artifact's publish lock where there is one to hold (an import runs in its own process).
    /// On an error nothing may be written.
    pub(crate) async fn claim(&self, storage: &Storage) -> Result<(), StorageError> {
        let cached = self.has_mark(storage, "cached").await?;
        if !self.has_mark(storage, "hosted").await? {
            self.set_mark(storage, "hosted").await?;
        }
        if !cached {
            return Ok(());
        }
        for key in self.files(storage).await? {
            delete(storage, &key).await?;
        }
        delete(storage, &self.mark("cached")).await
    }

    /// Whether an upstream's answer may be stored in the version. The caller holds the artifact's
    /// publish lock until it has stored it.
    pub(crate) async fn admit(&self, storage: &Storage) -> Result<Admit, StorageError> {
        Ok(match self.origin(storage).await? {
            own @ (Origin::Hosted | Origin::LegacyHosted | Origin::Unfinished) => Admit::Own(own),
            Origin::Cached | Origin::Unknown => Admit::Store,
            Origin::Empty => match self.set_mark(storage, "cached").await {
                Ok(()) => Admit::Store,
                Err(e) => {
                    tracing::warn!(version = %self.0, error = %e, "maven: version not marked as cached; upstream file served, not cached");
                    Admit::ServeOnly
                }
            },
        })
    }

    /// Forget that a version was cached once retention has deleted all of it. The `hosted` mark
    /// stays: a deleted version of ours does not come back as an upstream's.
    pub(crate) async fn forget_cached(&self, storage: &Storage) -> Result<(), StorageError> {
        if self.files(storage).await?.is_empty() && self.has_mark(storage, "cached").await? {
            delete(storage, &self.mark("cached")).await?;
        }
        Ok(())
    }
}

/// The versions whose marks told of no unfinished deploy a moment ago, so that a stored file is
/// served without reading them again: on an object store that read is a request, and a store near
/// its limit does not take one more for every file.
///
/// A deploy of this process is never missed: [`Self::claim`] takes the version out before the
/// first mark changes, and it stays out until a claim has succeeded. What another process does to
/// the marks (an import) is seen within [`Self::AT_MOST`].
#[derive(Default)]
pub(crate) struct Settled(parking_lot::Mutex<Seen>);

#[derive(Default)]
struct Seen {
    /// Seen since `since`, and in the period before it.
    now: HashSet<VersionDir>,
    before: HashSet<VersionDir>,
    since: Option<Instant>,
    /// A claim runs, or the last one failed.
    claimed: HashSet<VersionDir>,
}

impl Settled {
    pub(crate) const AT_MOST: Duration = Duration::from_secs(10);
    /// Versions remembered per period; the marks of those beyond it are read every time.
    const MOST: usize = 50_000;

    fn seen<T>(&self, of: impl FnOnce(&mut Seen) -> T) -> T {
        let period = Self::AT_MOST / 2;
        let mut seen = self.0.lock();
        let now = Instant::now();
        match seen.since {
            Some(since) if now < since + period => {}
            Some(since) if now < since + Self::AT_MOST => {
                seen.before = std::mem::take(&mut seen.now);
                seen.since = Some(since + period);
            }
            _ => {
                seen.before.clear();
                seen.now.clear();
                seen.since = Some(now);
            }
        }
        of(&mut seen)
    }

    /// Whether a deploy into the version has not finished ([`Origin::Unfinished`]).
    pub(crate) async fn is_unfinished(
        &self,
        version: &VersionDir,
        storage: &Storage,
    ) -> Result<bool, StorageError> {
        if self.seen(|seen| seen.now.contains(version) || seen.before.contains(version)) {
            return Ok(false);
        }
        let unfinished = version.is_unfinished(storage).await?;
        if !unfinished {
            self.seen(|seen| {
                if !seen.claimed.contains(version) && seen.now.len() < Self::MOST {
                    seen.now.insert(version.clone());
                }
            });
        }
        Ok(unfinished)
    }

    /// [`VersionDir::claim`] for a process that serves the version too. The caller holds the
    /// artifact's publish lock.
    pub(crate) async fn claim(
        &self,
        version: &VersionDir,
        storage: &Storage,
    ) -> Result<(), StorageError> {
        // CANCEL-SAFETY: a claim dropped halfway leaves the version in `claimed`, as a failed one.
        self.seen(|seen| {
            seen.now.remove(version);
            seen.before.remove(version);
            seen.claimed.insert(version.clone());
        });
        version.claim(storage).await?;
        self.seen(|seen| seen.claimed.remove(version));
        Ok(())
    }
}

async fn delete(storage: &Storage, key: &str) -> Result<(), StorageError> {
    match storage.delete(key).await {
        Ok(()) | Err(StorageError::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const DIR: &str = "maven/com/example/lib/1-SNAPSHOT";

    fn version() -> VersionDir {
        VersionDir::new("com/example", "lib", "1-SNAPSHOT")
    }

    /// A store that holds the named files of the version and its marks.
    async fn holding(files: &[&str], marks: &[&str]) -> Storage {
        let storage = crate::test_helpers::outage_storage().0;
        for file in files {
            storage.put(&format!("{DIR}/{file}"), b"x").await.unwrap();
        }
        for mark in marks {
            version().set_mark(&storage, mark).await.unwrap();
        }
        storage
    }

    async fn holds(storage: &Storage, file: &str) -> bool {
        storage.stat(&format!("{DIR}/{file}")).await.is_some()
    }

    const DEPLOYED: [&str; 5] = [
        "lib.jar",
        "lib.jar.md5",
        "lib.jar.sha1",
        "lib.jar.sha256",
        "lib.jar.sha512",
    ];
    /// As an upstream's document is cached: with the four checksums too.
    const DOCUMENT: [&str; 5] = [
        "maven-metadata.xml",
        "maven-metadata.xml.md5",
        "maven-metadata.xml.sha1",
        "maven-metadata.xml.sha256",
        "maven-metadata.xml.sha512",
    ];

    #[tokio::test]
    async fn an_upstream_answer_is_stored_only_in_a_version_that_is_not_ours() {
        let runs: [(&[&str], &[&str], Origin, Admit); 7] = [
            (&[], &[], Origin::Empty, Admit::Store),
            (&["lib.jar"], &["cached"], Origin::Cached, Admit::Store),
            (&["lib.jar"], &[], Origin::Unknown, Admit::Store),
            (&DOCUMENT, &[], Origin::Unknown, Admit::Store),
            (&[], &["hosted"], Origin::Hosted, Admit::Own(Origin::Hosted)),
            (
                &DEPLOYED,
                &[],
                Origin::LegacyHosted,
                Admit::Own(Origin::LegacyHosted),
            ),
            (
                &["lib.jar"],
                &["hosted", "cached"],
                Origin::Unfinished,
                Admit::Own(Origin::Unfinished),
            ),
        ];
        for (files, marks, origin, admit) in runs {
            let storage = holding(files, marks).await;
            let case = format!("{files:?} {marks:?}");
            assert_eq!(version().origin(&storage).await.unwrap(), origin, "{case}");
            assert_eq!(version().admit(&storage).await.unwrap(), admit, "{case}");
        }
    }

    /// A key in a deeper directory is a file of another artifact's version.
    #[tokio::test]
    async fn a_file_of_a_nested_version_is_not_the_versions() {
        let nested = DEPLOYED.map(|file| format!("2.0/{file}"));
        let nested = nested.each_ref().map(String::as_str);
        let storage = holding(&nested, &[]).await;
        assert_eq!(version().origin(&storage).await.unwrap(), Origin::Empty);

        let storage = holding(&["lib.jar", "2.0/lib.jar"], &["cached"]).await;
        version().claim(&storage).await.unwrap();
        assert!(!holds(&storage, "lib.jar").await);
        assert!(holds(&storage, "2.0/lib.jar").await);
    }

    /// The mark of a cached version goes only when none of its files is left: without it the
    /// files that stay would be of unknown origin.
    #[tokio::test]
    async fn a_cached_version_is_forgotten_only_when_it_is_empty() {
        let storage = holding(&["lib.jar"], &["cached"]).await;
        version().forget_cached(&storage).await.unwrap();
        assert_eq!(version().origin(&storage).await.unwrap(), Origin::Cached);
        storage.delete(&format!("{DIR}/lib.jar")).await.unwrap();
        version().forget_cached(&storage).await.unwrap();
        assert_eq!(version().origin(&storage).await.unwrap(), Origin::Empty);
    }

    /// What the marks told is not asked again for at least half of `AT_MOST`, and is asked again
    /// once `AT_MOST` has passed, at whatever moments the requests come.
    #[tokio::test(start_paused = true)]
    async fn the_marks_are_read_again_in_time() {
        const MS: u64 = 1000;
        for (moments, again) in [
            (&[4 * MS][..], false),
            (&[6 * MS], false),
            (&[6 * MS, 9 * MS], false),
            (&[6 * MS, 10 * MS], true),
            (&[9 * MS, 10 * MS], true),
            (&[10 * MS], true),
            (&[6 * MS, 30 * MS], true),
            (&[60 * MS], true),
        ] {
            let (storage, ops) = crate::test_helpers::op_counting_storage();
            let settled = Settled::default();
            let start = Instant::now();
            assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
            for at in moments {
                tokio::time::advance(start + Duration::from_millis(*at) - Instant::now()).await;
                ops.reset();
                assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
            }
            let asked = !ops.snapshot().is_empty();
            assert_eq!(asked, again, "{moments:?}");
        }
    }

    #[tokio::test]
    async fn no_more_versions_are_remembered_than_allowed() {
        let (storage, _) = crate::test_helpers::op_counting_storage();
        let settled = Settled::default();
        let other = |n: usize| VersionDir::new("com/example", "other", &n.to_string());
        settled.seen(|seen| seen.now.extend((0..Settled::MOST).map(other)));
        assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
        assert_eq!(settled.seen(|seen| seen.now.len()), Settled::MOST);
    }

    /// A version is remembered again only after a claim has succeeded; a dropped one is a failed one.
    #[tokio::test]
    async fn a_claim_that_did_not_succeed_is_remembered() {
        let (storage, outage) = crate::test_helpers::outage_storage();
        let settled = Settled::default();
        let remembered = || {
            settled.seen(|seen| seen.now.contains(&version()) || seen.before.contains(&version()))
        };
        assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
        assert!(remembered());
        // Remembered from the period before, too.
        settled.seen(|seen| seen.before = std::mem::take(&mut seen.now));
        outage.begin();
        settled.claim(&version(), &storage).await.unwrap_err();
        outage.end();
        assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
        assert!(!remembered());
        outage.silence();
        let dropped = version();
        let claim = settled.claim(&dropped, &storage);
        assert!(tokio::time::timeout(Duration::from_millis(20), claim)
            .await
            .is_err());
        outage.end();
        assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
        assert!(!remembered());
        settled.claim(&version(), &storage).await.unwrap();
        assert!(!settled.is_unfinished(&version(), &storage).await.unwrap());
        assert!(remembered());
    }
}
