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
#[derive(Debug, Clone, PartialEq, Eq)]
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

async fn delete(storage: &Storage, key: &str) -> Result<(), StorageError> {
    match storage.delete(key).await {
        Ok(()) | Err(StorageError::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}
