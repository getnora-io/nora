use crate::registry::{head_response, ServedMetadata};
use crate::storage::{Storage, StorageError};
use crate::{AppState, PublishLocks};
use axum::body::Bytes;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use parking_lot::RwLock;
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

pub(crate) const DAY: u64 = 86_400;
/// How long the names of removed index files are remembered, see [`Pins::names_removed`].
const REMEMBER_REMOVED: Duration = Duration::from_secs(3600);
/// How often uses that could not be written are tried again.
pub(crate) const RECORD_OWED_INTERVAL: Duration = Duration::from_secs(60);
const MAX_YOUNG: usize = 10_000;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Sha256Hex(String);

impl Sha256Hex {
    pub(crate) fn of(body: &[u8]) -> Self {
        Self(hex::encode(sha2::Sha256::digest(body)))
    }

    pub(crate) fn parse(hex: &str) -> Option<Self> {
        (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| Self(hex.to_string()))
    }
}

impl std::fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) enum RepoPath<'a> {
    Live(&'a str),
    Pinned(Sha256Hex, &'a str),
}

impl<'a> RepoPath<'a> {
    pub(crate) fn parse(path: &'a str) -> Option<Self> {
        let Some(pinned) = path.strip_prefix("@sha256:") else {
            return Some(Self::Live(path));
        };
        let (hex, rest) = pinned.split_once('/')?;
        let digest = Sha256Hex::parse(hex)?;
        (!rest.is_empty()).then_some(Self::Pinned(digest, rest))
    }
}

/// Why it cannot be told for certain which files an index names.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UnclearIndex {
    #[error("not UTF-8: {0}")]
    NotText(#[from] std::str::Utf8Error),
    #[error(transparent)]
    NotRepomd(#[from] crate::registry::rpm::UnservablePin),
    #[error("{0}")]
    Shape(String),
}

/// The index files an index names, as storage keys.
#[derive(Default)]
pub(crate) struct IndexFiles {
    /// Every file the index names, under each key a request for it may read.
    pub(crate) held: BTreeSet<String>,
    /// Those of them named by their sha256: what may go with the index.
    pub(crate) removable: BTreeSet<String>,
}

/// A kind of repo whose served index is kept by its sha256.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PinFormat {
    Rpm,
    Deb,
}

impl PinFormat {
    pub(crate) fn registry(self) -> &'static str {
        match self {
            Self::Rpm => "rpm",
            Self::Deb => "deb",
        }
    }

    fn live_dir(self) -> &'static str {
        match self {
            Self::Rpm => "repomd",
            Self::Deb => "inrelease",
        }
    }
}

/// Where a copy of a kept index lies under the repo's `.nora-meta/`, under the same name in
/// each place. A state is served from `Live`; GC moves it on, and a request brings it back from
/// `Retired` and from nowhere else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Place {
    Live,
    Retired,
    /// The list of what is left to remove; never served.
    Removing,
    /// An empty mark: no live copy since this time.
    Gone,
}

/// One kept index: its repo, its sha256 and, for deb, its path in the repo.
#[derive(Clone)]
pub(crate) struct Kept {
    pub(crate) format: PinFormat,
    pub(crate) repo: String,
    pub(crate) digest: Sha256Hex,
    /// The path of the `InRelease`; empty for rpm, whose index has one path.
    pub(crate) path: String,
}

pub(crate) fn meta_root(format: PinFormat, repo: &str) -> String {
    format!("{}/{repo}/.nora-meta", format.registry())
}

impl Kept {
    pub(crate) fn rpm(repo: &str, digest: &Sha256Hex) -> Self {
        Self {
            format: PinFormat::Rpm,
            repo: repo.to_string(),
            digest: digest.clone(),
            path: String::new(),
        }
    }

    pub(crate) fn deb(repo: &str, digest: &Sha256Hex, path: &str) -> Self {
        Self {
            format: PinFormat::Deb,
            repo: repo.to_string(),
            digest: digest.clone(),
            path: path.to_string(),
        }
    }

    /// The copy a key under the repo's `.nora-meta/` is, or `None` for any other key there: a
    /// repo that was hosted has package sidecars beside the kept indexes.
    pub(crate) fn of_key(format: PinFormat, repo: &str, rest: &str) -> Option<(Place, Self)> {
        let (dir, name) = rest.split_once('/')?;
        let place = match dir {
            "retired" => Place::Retired,
            "removing" => Place::Removing,
            "gone" => Place::Gone,
            live if live == format.live_dir() => Place::Live,
            _ => return None,
        };
        let (hex, path) = match format {
            PinFormat::Rpm => (name.strip_suffix(".xml")?, ""),
            PinFormat::Deb => name
                .split_once('/')
                .filter(|(_, path)| path.rsplit('/').next() == Some("InRelease"))?,
        };
        let kept = Self {
            format,
            repo: repo.to_string(),
            digest: Sha256Hex::parse(hex)?,
            path: path.to_string(),
        };
        Some((place, kept))
    }

    pub(crate) fn root(&self) -> String {
        meta_root(self.format, &self.repo)
    }

    pub(crate) fn name(&self) -> String {
        match self.format {
            PinFormat::Rpm => format!("{}.xml", self.digest),
            PinFormat::Deb => format!("{}/{}", self.digest, self.path),
        }
    }

    pub(crate) fn key(&self, place: Place) -> String {
        let dir = match place {
            Place::Live => self.format.live_dir(),
            Place::Retired => "retired",
            Place::Removing => "removing",
            Place::Gone => "gone",
        };
        format!("{}/{dir}/{}", self.root(), self.name())
    }

    fn location(&self) -> String {
        let (registry, repo, digest) = (self.format.registry(), &self.repo, &self.digest);
        let path = match self.format {
            PinFormat::Rpm => crate::registry::rpm::REPOMD,
            PinFormat::Deb => &self.path,
        };
        format!("/{registry}/{repo}/@sha256:{digest}/{path}")
    }

    /// The files `body`, this index, names; why not when a part of it cannot be read.
    pub(crate) fn files(&self, body: &[u8]) -> Result<IndexFiles, UnclearIndex> {
        match self.format {
            PinFormat::Rpm => crate::registry::rpm::index_files(&self.repo, body),
            PinFormat::Deb => crate::registry::deb::index_files(&self.repo, &self.path, body),
        }
    }
}

/// What this process knows of the kept indexes it serves. Nearly every request only reads it.
#[derive(Default)]
pub(crate) struct Pins(RwLock<Memory>);

#[derive(Default)]
struct Memory {
    /// Live copies younger than a day, and until when (unix seconds): a request for one has
    /// nothing to write and does not ask the store for its age.
    young: HashMap<String, u64>,
    /// Uses that are not written down yet, by [`Kept::root`] and [`Kept::name`].
    owed: BTreeMap<String, BTreeMap<String, Kept>>,
    /// Index files GC removed lately.
    removed: HashMap<String, Instant>,
}

impl Pins {
    fn is_young(&self, key: &str, now: u64) -> bool {
        self.0
            .read()
            .young
            .get(key)
            .is_some_and(|until| now < *until)
    }

    fn set_young(&self, key: String, since: u64, now: u64) {
        let young = &mut self.0.write().young;
        if young.len() >= MAX_YOUNG {
            young.retain(|_, until| now < *until);
            if young.len() >= MAX_YOUNG {
                young.clear();
            }
        }
        young.insert(key, since.min(now).saturating_add(DAY));
    }

    fn owe(&self, kept: &Kept) {
        let owed = &mut self.0.write().owed;
        owed.entry(kept.root())
            .or_default()
            .insert(kept.name(), kept.clone());
    }

    fn settle(&self, kept: &Kept) {
        let owed = &mut self.0.write().owed;
        if let Some(names) = owed.get_mut(&kept.root()) {
            names.remove(&kept.name());
            if names.is_empty() {
                owed.remove(&kept.root());
            }
        }
    }

    pub(crate) fn owes(&self, kept: &Kept) -> bool {
        let owed = &self.0.read().owed;
        owed.get(&kept.root())
            .is_some_and(|names| names.contains_key(&kept.name()))
    }

    fn owed_in(&self, root: &str) -> Vec<Kept> {
        let owed = &self.0.read().owed;
        let names = owed.get(root).into_iter().flat_map(BTreeMap::values);
        names.cloned().collect()
    }

    fn owing_roots(&self) -> Vec<String> {
        self.0.read().owed.keys().cloned().collect()
    }

    /// Called before the file goes, so no index that names it is kept meanwhile.
    pub(crate) fn remember_removed(&self, key: &str) {
        let removed = &mut self.0.write().removed;
        removed.retain(|_, at| at.elapsed() < REMEMBER_REMOVED);
        removed.insert(key.to_string(), Instant::now());
    }

    /// Whether GC may have removed a file this index names since `asked`, when the request that
    /// brought it began: kept now, the index would name a state the store no longer has. An
    /// index that cannot be read names nobody knows what; a request older than the memory too.
    /// Under the repo's lock, so no file goes meanwhile.
    fn names_removed(&self, kept: &Kept, body: &[u8], asked: Instant) -> bool {
        if asked.elapsed() >= REMEMBER_REMOVED {
            return true;
        }
        let lately = |at: &Instant| at.elapsed() < REMEMBER_REMOVED;
        if !self.0.read().removed.values().any(lately) {
            return false;
        }
        let Ok(files) = kept.files(body) else {
            return true;
        };
        let removed = &self.0.read().removed;
        files.held.iter().filter_map(|f| removed.get(f)).any(lately)
    }
}

/// The store of kept indexes: what a request and GC both write through. Every write or removal of
/// a copy is made under [`PinStore::lock`] of its repo.
#[derive(Clone, Copy)]
pub(crate) struct PinStore<'a> {
    pub(crate) storage: &'a Storage,
    pub(crate) locks: &'a PublishLocks,
    pub(crate) pins: &'a Pins,
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl<'a> PinStore<'a> {
    pub(crate) fn of(state: &'a AppState) -> Self {
        Self {
            storage: &state.storage,
            locks: &state.publish_locks,
            pins: &state.pins,
        }
    }

    pub(crate) fn lock(&self, root: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        crate::acquire_publish_lock(self.locks, root)
    }

    /// The copy of `kept` in `place`, checked against its sha256; `None` when there is none.
    pub(crate) async fn read(
        &self,
        kept: &Kept,
        place: Place,
    ) -> Result<Option<Bytes>, StorageError> {
        let key = kept.key(place);
        match self.storage.get(&key).await {
            Ok(body) if Sha256Hex::of(&body) == kept.digest => Ok(Some(body)),
            Ok(body) => Err(crate::storage::integrity_violation(
                &key,
                &kept.digest.0,
                &Sha256Hex::of(&body).0,
            )),
            Err(StorageError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn write_live(&self, kept: &Kept, body: &[u8]) -> Result<(), StorageError> {
        let key = kept.key(Place::Live);
        self.storage.put(&key, body).await?;
        let now = unix_now();
        self.pins.set_young(key, now, now);
        self.pins.settle(kept);
        Ok(())
    }

    /// Write down that `kept` was asked for, by writing its live copy again; a retired one
    /// comes back. Nothing to write when GC has finally removed it. Under the repo's lock.
    async fn extend(&self, kept: &Kept) -> Result<(), StorageError> {
        for place in [Place::Live, Place::Retired] {
            if let Some(body) = self.read(kept, place).await? {
                return self.write_live(kept, &body).await;
            }
        }
        self.pins.settle(kept);
        Ok(())
    }

    /// Write down the uses of the repo at `root` that are still owed. Under the repo's lock.
    pub(crate) async fn extend_owed(&self, root: &str) -> Result<(), StorageError> {
        for kept in self.pins.owed_in(root) {
            if self.pins.is_young(&kept.key(Place::Live), unix_now()) {
                self.pins.settle(&kept);
            } else {
                self.extend(&kept).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn record_owed(&self) {
        for root in self.pins.owing_roots() {
            let lock = self.lock(&root);
            let _held = lock.lock().await;
            if let Err(e) = self.extend_owed(&root).await {
                tracing::debug!(root = %root, error = %e, "a use of a pinned state is still not recorded");
            }
        }
    }

    /// Write down that the live copy of `kept` was asked for, at most once a day. Never waits
    /// for GC, and never fails the request: a use that cannot be written now is owed, and GC
    /// retires nothing in a repo that owes one.
    async fn record_use(&self, kept: &Kept) {
        let (key, now) = (kept.key(Place::Live), unix_now());
        if self.pins.is_young(&key, now) {
            return;
        }
        if let Some(meta) = self.storage.stat(&key).await {
            if meta.modified > 0 && now.saturating_sub(meta.modified) < DAY {
                self.pins.set_young(key, meta.modified, now);
                return;
            }
        }
        if crate::skip_cache_write(&key) {
            return self.pins.owe(kept);
        }
        let lock = self.lock(&kept.root());
        let Ok(_held) = lock.try_lock() else {
            return self.pins.owe(kept);
        };
        if let Err(e) = self.extend(kept).await {
            tracing::error!(key = %key, error = %e, "failed to record the use of a pinned state; it is tried again");
            self.pins.owe(kept);
        }
    }

    /// Bring a retired state back: it is live again before the answer goes out.
    async fn revive(&self, kept: &Kept) -> Result<Option<Bytes>, StorageError> {
        if self.read(kept, Place::Retired).await?.is_none() {
            return Ok(None);
        }
        let lock = self.lock(&kept.root());
        let _held = lock.lock().await;
        // Another request may have brought it back, or GC taken it on, while this one waited.
        if let Some(body) = self.read(kept, Place::Live).await? {
            return Ok(Some(body));
        }
        let Some(body) = self.read(kept, Place::Retired).await? else {
            return Ok(None);
        };
        if let Err(e) = self.write_live(kept, &body).await {
            tracing::error!(key = %kept.key(Place::Live), error = %e, "failed to bring a retired pinned state back; it is tried again");
            self.pins.owe(kept);
        }
        Ok(Some(body))
    }

    /// Keep a served index that has no live copy, or a broken one. `false` when it cannot be
    /// kept: its files may be gone.
    async fn keep_new(
        &self,
        kept: &Kept,
        body: &[u8],
        asked: Instant,
    ) -> Result<bool, StorageError> {
        let lock = self.lock(&kept.root());
        let _held = lock.lock().await;
        if matches!(self.read(kept, Place::Live).await, Ok(Some(_))) {
            return Ok(true);
        }
        if self.pins.names_removed(kept, body, asked) {
            return Ok(false);
        }
        self.write_live(kept, body).await.map(|()| true)
    }
}

/// Write the uses owed every [`RECORD_OWED_INTERVAL`], and once more at shutdown.
pub(crate) async fn record_owed_loop(state: AppState, interval: Duration) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // CANCEL-SAFETY: an interval tick and a cancellation token hold nothing between polls.
        let stop = tokio::select! {
            _ = tick.tick() => false,
            _ = state.cancel_token.cancelled() => true,
        };
        PinStore::of(&state).record_owed().await;
        if stop {
            break;
        }
    }
}

/// Answer with a served index and keep it by its sha256. `asked` is when the request began.
pub(crate) async fn keep(
    state: &AppState,
    index: impl FnOnce(&Sha256Hex) -> Kept,
    served: ServedMetadata,
    content_type: &'static str,
    asked: Instant,
) -> Response {
    let store = PinStore::of(state);
    let kept = index(&Sha256Hex::of(served.bytes()));
    // A copy is kept once; one that no longer matches its sha256 is written again, so the pin
    // this answer names serves.
    let outcome = match store.read(&kept, Place::Live).await {
        Ok(Some(_)) => {
            store.record_use(&kept).await;
            Ok(true)
        }
        _ => store.keep_new(&kept, served.bytes(), asked).await,
    };
    let mut response = served.response(content_type);
    let registry = kept.format.registry();
    match outcome {
        Ok(true) => {
            if let Ok(location) = header::HeaderValue::try_from(kept.location()) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_LOCATION, location);
            }
        }
        Ok(false) => {
            tracing::info!(registry, key = %kept.key(Place::Live), "a served index names files that were just removed; not kept");
        }
        Err(e) => {
            tracing::error!(registry, key = %kept.key(Place::Live), error = %e, "failed to keep a served index by its sha256");
        }
    }
    response
}

fn unreadable(kept: &Kept, e: &StorageError) -> Response {
    tracing::error!(registry = kept.format.registry(), error = %e, name = %kept.name(), "failed to read a kept index");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// The live copy of a kept index, and the use of it written down.
pub(crate) async fn read_live(state: &AppState, kept: &Kept) -> Result<Option<Bytes>, Response> {
    let store = PinStore::of(state);
    let body = store
        .read(kept, Place::Live)
        .await
        .map_err(|e| unreadable(kept, &e))?;
    if body.is_some() {
        store.record_use(kept).await;
    }
    Ok(body)
}

/// A retired kept index, live again once this answers.
pub(crate) async fn read_retired(state: &AppState, kept: &Kept) -> Result<Option<Bytes>, Response> {
    PinStore::of(state)
        .revive(kept)
        .await
        .map_err(|e| unreadable(kept, &e))
}

pub(crate) async fn read_kept(state: &AppState, kept: &Kept) -> Result<Option<Bytes>, Response> {
    match read_live(state, kept).await? {
        Some(body) => Ok(Some(body)),
        None => read_retired(state, kept).await,
    }
}

/// `HEAD` of a kept index: what its `GET` answers, with no body. The copy is read and checked
/// as `GET` checks it; an index is small.
pub(crate) async fn head_kept(
    state: &AppState,
    kept: &Kept,
    content_type: &'static str,
) -> Response {
    match read_kept(state, kept).await {
        Ok(body) => head_response(body.map(|body| body.len() as u64), content_type),
        Err(response) => response,
    }
}

pub(crate) fn immutable_response(content_type: &'static str, body: Bytes) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "max-age=31536000, immutable"),
        ],
        body,
    )
        .into_response()
}
