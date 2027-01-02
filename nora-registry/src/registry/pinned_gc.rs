// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Removal of pinned repo states nobody asks for (#1412).
//!
//! A state goes in steps, at most one a pass: its index moves from the live copies to `retired/`,
//! where any request still brings the state back whole; a day after the live copy is known to be
//! gone it moves to `removing/`, which is never served and only lists what is left to remove;
//! then the files no other index of the repo names go, and the list after them. Each step writes
//! the new copy durably before it removes the old one, so a pass cut short at any point leaves a
//! state the next pass goes on from.
//!
//! The pass holds the repo's lock from its first listing to its last removal, and every copy a
//! request writes is written under the same lock: an index that appears meanwhile is either
//! seen here or kept after the pass.

use crate::gc::PhaseSkip;
use crate::registry::repo_pin::{
    meta_root, unix_now, IndexFiles, Kept, PinFormat, PinStore, Place, UnclearIndex, DAY,
};
use crate::storage::{FileMeta, StorageError};
use std::collections::{BTreeMap, BTreeSet};

/// `[gc] pinned_unused_days` and `pinned_keep_last`, and the time between passes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Policy {
    pub(crate) unused_days: u32,
    pub(crate) keep_last: u32,
    pub(crate) interval_secs: u64,
}

impl Policy {
    pub(crate) fn of(gc: &crate::config::GcConfig) -> Self {
        Self {
            unused_days: gc.pinned_unused_days,
            keep_last: gc.pinned_keep_last,
            interval_secs: gc.interval,
        }
    }

    /// A use is written down at most once a day, so a state is a day older than its last use
    /// at most.
    fn unused_secs(self) -> u64 {
        (u64::from(self.unused_days) + 1) * DAY
    }

    /// Longer between two passes, and uses may have gone unrecorded: another version ran, or GC
    /// was off.
    fn longest_gap(self) -> u64 {
        self.interval_secs.saturating_mul(2).saturating_add(DAY)
    }
}

/// What the phase did, or in a dry run would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinnedStates {
    /// States no longer served unless asked for within a day.
    pub retired: usize,
    /// Retired states that can no longer come back.
    pub expired: usize,
    /// Index files removed.
    pub files_removed: usize,
    pub bytes_freed: u64,
}

/// The proxied rpm and deb repos of the configuration: only they have pinned states.
pub(crate) fn repos(config: &crate::config::Config) -> Vec<(PinFormat, String)> {
    let rpm = config.rpm.enabled.then(|| config.rpm.proxies.keys());
    let deb = config.deb.enabled.then(|| config.deb.proxies.keys());
    let named = |format| move |repo: &String| (format, repo.clone());
    let mut repos: Vec<(PinFormat, String)> =
        (rpm.into_iter().flatten().map(named(PinFormat::Rpm)))
            .chain(deb.into_iter().flatten().map(named(PinFormat::Deb)))
            .collect();
    repos.sort_by(|a, b| (a.0.registry(), &a.1).cmp(&(b.0.registry(), &b.1)));
    repos
}

/// One pass over `repos`. A repo one of whose indexes cannot be read or understood loses no
/// file and is named in the outcome; the other repos go on.
pub(crate) async fn run(
    store: PinStore<'_>,
    repos: &[(PinFormat, String)],
    policy: Policy,
    dry_run: bool,
) -> (PinnedStates, Option<PhaseSkip>) {
    let mut done = PinnedStates::default();
    if policy.unused_days == 0 || policy.keep_last == 0 {
        return (done, Some(PhaseSkip::Disabled));
    }
    let mut failed = Vec::new();
    for (format, repo) in repos {
        let root = meta_root(*format, repo);
        let pass = Pass {
            store,
            format: *format,
            repo,
            root: &root,
            policy,
            dry_run,
            now: unix_now(),
        };
        let lock = store.lock(&root);
        let _held = lock.lock().await;
        if let Err(why) = pass.run(&mut done).await {
            tracing::warn!(registry = format.registry(), repo = %repo, reason = %why, "GC: pinned states of this repo are left as they are");
            failed.push(format!("{}/{repo}: {why}", format.registry()));
        }
    }
    if done != PinnedStates::default() {
        tracing::info!(
            dry_run,
            retired = done.retired,
            expired = done.expired,
            files_removed = done.files_removed,
            bytes_freed = done.bytes_freed,
            "GC: pinned states"
        );
    }
    let skipped = (!failed.is_empty()).then(|| PhaseSkip::Pinned {
        detail: failed.join("; "),
    });
    (done, skipped)
}

/// When each copy of one state was written (unix seconds), by where it lies.
#[derive(Default)]
struct Copies {
    live: Option<u64>,
    retired: Option<u64>,
    removing: Option<u64>,
    gone: Option<u64>,
}

struct State {
    kept: Kept,
    at: Copies,
}

struct Pass<'a> {
    store: PinStore<'a>,
    format: PinFormat,
    repo: &'a str,
    root: &'a str,
    policy: Policy,
    dry_run: bool,
    now: u64,
}

/// Why the states of a repo are left as they are.
#[derive(Debug, thiserror::Error)]
enum Left {
    #[error("{what} {key}: {}", .cause.operator_detail())]
    Store {
        what: &'static str,
        key: String,
        cause: StorageError,
    },
    #[error("{key}: {cause}")]
    Unclear { key: String, cause: UnclearIndex },
    #[error("{key} {state}")]
    Unexpected { key: String, state: &'static str },
}

fn failure(what: &'static str, key: &str, cause: StorageError) -> Left {
    let key = key.to_string();
    Left::Store { what, key, cause }
}

fn unexpected(key: &str, state: &'static str) -> Left {
    let key = key.to_string();
    Left::Unexpected { key, state }
}

impl Pass<'_> {
    async fn run(&self, done: &mut PinnedStates) -> Result<(), Left> {
        if !self.dry_run {
            // A use that is not written down yet counts: nothing goes before it is.
            (self.store.extend_owed(self.root).await)
                .map_err(|e| failure("recording a use under", self.root, e))?;
        }
        let Some(counted_since) = self.counted_since().await? else {
            return Ok(());
        };
        let states = self.states().await?;
        self.remove_files(&states, done).await?;
        for state in &states {
            self.settle_retired(state, done).await?;
        }
        for state in self.unused(&states, counted_since) {
            self.retire(state, done).await?;
        }
        Ok(())
    }

    /// Since when the uses of this repo's states are written down; `None` when that begins now,
    /// with this pass. Before #1412 no version wrote them, and none does while another version
    /// runs: after a gap the count starts again.
    async fn counted_since(&self) -> Result<Option<u64>, Left> {
        let key = format!("{}/pins-since", self.root);
        let since = match self.store.storage.get(&key).await {
            Ok(body) => {
                let (since, last) = std::str::from_utf8(&body)
                    .ok()
                    .and_then(|text| text.trim().split_once(' '))
                    .and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?)))
                    .ok_or_else(|| unexpected(&key, "is not two times"))?;
                (self.now.saturating_sub(last) <= self.policy.longest_gap()).then_some(since)
            }
            Err(StorageError::NotFound) => None,
            Err(e) => return Err(failure("reading", &key, e)),
        };
        if !self.dry_run {
            let text = format!("{} {}\n", since.unwrap_or(self.now), self.now);
            (self.store.storage.put(&key, text.as_bytes()).await)
                .map_err(|e| failure("writing", &key, e))?;
        }
        Ok(since)
    }

    /// The keys under `prefix`, each by the name a read finds it under: an object store lists
    /// some under another one, and an index not found would count as one that is not there.
    async fn list(&self, prefix: &str) -> Result<Vec<(String, FileMeta)>, Left> {
        (self.store.storage.list_with_meta_as_read(prefix).await)
            .map(|listed| listed.current)
            .map_err(|e| failure("listing", prefix, e))
    }

    async fn states(&self) -> Result<Vec<State>, Left> {
        let prefix = format!("{}/", self.root);
        let listed = self.list(&prefix).await?;
        let mut states: BTreeMap<String, State> = BTreeMap::new();
        for (key, meta) in listed {
            let Some((place, kept)) = key
                .strip_prefix(&prefix)
                .and_then(|rest| Kept::of_key(self.format, self.repo, rest))
            else {
                continue;
            };
            let state = states.entry(kept.name()).or_insert_with(|| State {
                kept,
                at: Copies::default(),
            });
            let copy = match place {
                Place::Live => &mut state.at.live,
                Place::Retired => &mut state.at.retired,
                Place::Removing => &mut state.at.removing,
                Place::Gone => &mut state.at.gone,
            };
            *copy = Some(meta.modified);
        }
        Ok(states.into_values().collect())
    }

    /// Whether a state's live copy is older than an unused state may be. A time of 0 is no time.
    fn overdue(&self, modified: u64, counted_since: u64) -> bool {
        modified > 0
            && self.now.saturating_sub(modified.max(counted_since)) > self.policy.unused_secs()
    }

    /// The live states to retire: unused for long enough and not among the last used of their
    /// repo (rpm) or `InRelease` path (deb). All states as recent as the last one that stays stay.
    fn unused<'s>(&self, states: &'s [State], counted_since: u64) -> Vec<&'s State> {
        let mut by_path: BTreeMap<&str, Vec<(u64, &State)>> = BTreeMap::new();
        for state in states {
            if let Some(modified) = state.at.live {
                let same_path = by_path.entry(state.kept.path.as_str()).or_default();
                same_path.push((modified, state));
            }
        }
        let mut unused = Vec::new();
        for mut live in by_path.into_values() {
            live.sort_by_key(|(modified, _)| std::cmp::Reverse(*modified));
            let last_kept = usize::try_from(self.policy.keep_last)
                .ok()
                .and_then(|n| live.get(n.saturating_sub(1)));
            let Some((kept_from, _)) = last_kept.copied() else {
                continue;
            };
            unused.extend(
                live.into_iter()
                    .filter(|(modified, _)| {
                        *modified < kept_from && self.overdue(*modified, counted_since)
                    })
                    .map(|(_, state)| state),
            );
        }
        unused
    }

    async fn read(&self, kept: &Kept, place: Place) -> Result<Option<axum::body::Bytes>, Left> {
        (self.store.read(kept, place).await).map_err(|e| failure("reading", &kept.key(place), e))
    }

    async fn put_durable(&self, key: &str, body: &[u8]) -> Result<(), Left> {
        let written = match self.store.storage.put(key, body).await {
            // `put` makes the file's own directory durable, not the new ones above it.
            Ok(()) => self.store.storage.sync_key(key).await,
            failed => failed,
        };
        written.map_err(|e| failure("writing", key, e))
    }

    async fn delete_durable(&self, key: &str) -> Result<(), Left> {
        (self.store.storage.delete_durable(key).await).map_err(|e| failure("removing", key, e))
    }

    /// Live → retired. The day a request can still bring the state back runs from the mark, which
    /// is written once the live copy is known to be gone.
    async fn retire(&self, state: &State, done: &mut PinnedStates) -> Result<(), Left> {
        let kept = &state.kept;
        // Asked for since this pass began: it could not take the lock to write that down.
        if self.store.pins.owes(kept) {
            return Ok(());
        }
        if !self.dry_run {
            let Some(body) = self.read(kept, Place::Live).await? else {
                return Ok(());
            };
            self.put_durable(&kept.key(Place::Retired), &body).await?;
            self.mark_gone(kept).await?;
            tracing::info!(key = %kept.key(Place::Live), "GC: retired an unused pinned state");
        }
        done.retired += 1;
        Ok(())
    }

    async fn mark_gone(&self, kept: &Kept) -> Result<(), Left> {
        let live = kept.key(Place::Live);
        self.delete_durable(&live).await?;
        match self.store.storage.get(&live).await {
            Err(StorageError::NotFound) => {}
            Err(e) => return Err(failure("reading", &live, e)),
            Ok(_) => return Err(unexpected(&live, "is still there after its removal")),
        }
        self.put_durable(&kept.key(Place::Gone), b"gone\n").await
    }

    /// Retired → removing, a day after the live copy went; or back to live alone, when a request
    /// brought the state back.
    async fn settle_retired(&self, state: &State, done: &mut PinnedStates) -> Result<(), Left> {
        let (kept, at) = (&state.kept, &state.at);
        if at.live.is_some() {
            if (at.retired.is_some() || at.gone.is_some()) && !self.dry_run {
                // The live copy is the only one from here on, so it must outlast a power loss.
                let live = kept.key(Place::Live);
                (self.store.storage.sync_key(&live).await)
                    .map_err(|e| failure("syncing", &live, e))?;
                self.delete_durable(&kept.key(Place::Retired)).await?;
                self.delete_durable(&kept.key(Place::Gone)).await?;
            }
            return Ok(());
        }
        if at.retired.is_none() {
            if at.gone.is_some() && !self.dry_run {
                self.delete_durable(&kept.key(Place::Gone)).await?;
            }
            return Ok(());
        }
        let day_passed = at
            .gone
            .map(|gone| gone > 0 && self.now.saturating_sub(gone) > DAY);
        match day_passed {
            Some(false) => return Ok(()),
            // The live copy went and the mark was not written: the day begins now.
            None if self.dry_run => return Ok(()),
            None => return self.mark_gone(kept).await,
            Some(true) => {}
        }
        if !self.dry_run {
            let Some(body) = self.read(kept, Place::Retired).await? else {
                return Ok(());
            };
            self.put_durable(&kept.key(Place::Removing), &body).await?;
            self.delete_durable(&kept.key(Place::Retired)).await?;
            self.delete_durable(&kept.key(Place::Gone)).await?;
        }
        done.expired += 1;
        Ok(())
    }

    /// Remove the files only the indexes in `removing/` name, then those indexes.
    async fn remove_files(&self, states: &[State], done: &mut PinnedStates) -> Result<(), Left> {
        let mut leaving = Vec::new();
        // One that is still retired has not finished the step before.
        for state in states {
            if state.at.removing.is_some() && state.at.retired.is_none() {
                leaving.push(&state.kept);
            }
        }
        if leaving.is_empty() {
            return Ok(());
        }
        // Every index is read before any file goes: one that cannot be read may name any of them.
        let mut held = self.current_files().await?;
        for State { kept, at } in states {
            for (there, place) in [(at.live, Place::Live), (at.retired, Place::Retired)] {
                if there.is_some() {
                    held.append(&mut self.named(kept, place).await?.held);
                }
            }
        }
        let mut listed = Vec::new();
        for kept in leaving {
            let files = self.named(kept, Place::Removing).await?.removable;
            listed.push((kept, files));
        }
        let mut left = None;
        for (kept, files) in listed {
            if let Err(why) = self.remove_index(kept, files.difference(&held), done).await {
                left.get_or_insert(why);
            }
        }
        left.map_or(Ok(()), Err)
    }

    async fn remove_index(
        &self,
        kept: &Kept,
        files: impl Iterator<Item = &String>,
        done: &mut PinnedStates,
    ) -> Result<(), Left> {
        if !self.dry_run {
            // The copies that could bring the state back are gone for good before a file goes.
            self.delete_durable(&kept.key(Place::Retired)).await?;
        }
        let mut left = None;
        for file in files {
            let Some(meta) = self.store.storage.stat(file).await else {
                // Not there, or the store did not say: removing it tells which.
                if !self.dry_run {
                    self.store.pins.remember_removed(file);
                    if let Err(why) = self.delete_durable(file).await {
                        left.get_or_insert(why);
                    }
                }
                continue;
            };
            if !self.dry_run {
                self.store.pins.remember_removed(file);
                if let Err(why) = self.delete_durable(file).await {
                    left.get_or_insert(why);
                    continue;
                }
            }
            done.files_removed += 1;
            done.bytes_freed += meta.size;
        }
        match left {
            Some(why) => Err(why),
            None if self.dry_run => Ok(()),
            None => self.delete_durable(&kept.key(Place::Removing)).await,
        }
    }

    /// The files one copy names. The copy was listed, so one that is not there now is an error.
    async fn named(&self, kept: &Kept, place: Place) -> Result<IndexFiles, Left> {
        let key = kept.key(place);
        let body = self.read(kept, place).await?;
        let body = body.ok_or_else(|| unexpected(&key, "is gone"))?;
        kept.files(&body)
            .map_err(|cause| Left::Unclear { key, cause })
    }

    /// The files the indexes the repo serves now name.
    async fn current_files(&self) -> Result<BTreeSet<String>, Left> {
        let repo = format!("{}/{}/", self.format.registry(), self.repo);
        let keys = match self.format {
            PinFormat::Rpm => vec![format!("{repo}{}", crate::registry::rpm::REPOMD)],
            PinFormat::Deb => {
                let listed = self.list(&repo).await?;
                let meta = format!("{}/", self.root);
                let is_index =
                    |key: &str| matches!(key.rsplit('/').next(), Some("InRelease" | "Release"));
                listed
                    .into_iter()
                    .map(|(key, _)| key)
                    .filter(|key| !key.starts_with(&meta) && is_index(key))
                    .collect()
            }
        };
        let mut held = BTreeSet::new();
        for key in keys {
            let body = match self.store.storage.get(&key).await {
                Ok(body) => body,
                Err(StorageError::NotFound) => continue,
                Err(e) => return Err(failure("reading", &key, e)),
            };
            let named = match self.format {
                PinFormat::Rpm => crate::registry::rpm::index_files(self.repo, &body),
                PinFormat::Deb => {
                    let path = key.strip_prefix(&repo).unwrap_or(&key);
                    crate::registry::deb::index_files(self.repo, path, &body)
                }
            };
            held.append(&mut named.map_err(|cause| Left::Unclear { key, cause })?.held);
        }
        Ok(held)
    }
}

#[cfg(test)]
mod tests;
