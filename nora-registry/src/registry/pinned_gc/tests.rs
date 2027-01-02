#![allow(clippy::unwrap_used)]

use super::*;
use crate::config::{Config, RepoProxyEntry};
use crate::registry::repo_pin::{Pins, Sha256Hex};
use crate::test_helpers::{
    body_bytes, create_test_context_with_storage_and_config, local_outage_storage,
    op_counting_storage, send, StorageOutage, TestContext,
};
use axum::http::{Method, StatusCode};
use std::sync::Arc;
use wiremock::{matchers::method, matchers::path, Mock, MockServer, ResponseTemplate};

const RPM: PinFormat = PinFormat::Rpm;
const DEB: PinFormat = PinFormat::Deb;
const SUITE: &str = "dists/a/InRelease";

/// A mock server dropped on a thread of its own. Its `Drop` blocks on a tokio lock, and within a
/// task that has spent its budget that lock never wakes the blocked thread.
struct Upstream(Option<MockServer>);

impl Drop for Upstream {
    fn drop(&mut self) {
        let server = self.0.take();
        std::thread::scope(|s| {
            s.spawn(|| drop(server));
        });
    }
}

struct World {
    ctx: TestContext,
    outage: StorageOutage,
    up: Upstream,
    dir: tempfile::TempDir,
    policy: Policy,
}

fn proxied(uri: String, store: String) -> impl FnOnce(&mut Config) {
    move |cfg| {
        cfg.storage.path = store;
        cfg.rpm.enabled = true;
        cfg.rpm.metadata_ttl = 0;
        cfg.deb.enabled = true;
        cfg.deb.metadata_ttl = 0;
        let entry = || RepoProxyEntry::Simple(uri.clone());
        cfg.rpm.proxies.insert("r".to_string(), entry());
        cfg.deb.proxies.insert("r".to_string(), entry());
    }
}

/// Both repos are there, their uses counted for 100 days, and one state stays whatever its age.
async fn world() -> World {
    let world = new_world().await;
    for format in [RPM, DEB] {
        world.counted(format, 100).await;
    }
    world
}

async fn new_world() -> World {
    let up = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().to_str().unwrap().to_string();
    let (storage, outage) = local_outage_storage(&store);
    let ctx = create_test_context_with_storage_and_config(storage, proxied(up.uri(), store));
    World {
        ctx,
        outage,
        up: Upstream(Some(up)),
        dir,
        policy: Policy {
            unused_days: 30,
            keep_last: 1,
            interval_secs: DAY,
        },
    }
}

fn hex(body: &[u8]) -> String {
    Sha256Hex::of(body).to_string()
}

/// A `repomd.xml` that names a file of each of these bodies by its sha256.
fn repomd(files: &[&str]) -> Vec<u8> {
    let data: String = files
        .iter()
        .map(|f| format!("<data><location href=\"{}\"/></data>", rpm_name(f)))
        .collect();
    format!("<repomd>{data}</repomd>").into_bytes()
}

fn rpm_name(body: &str) -> String {
    format!("repodata/{}-primary.xml.gz", hex(body.as_bytes()))
}

fn rpm_file(body: &str) -> String {
    format!("rpm/r/{}", rpm_name(body))
}

/// An `InRelease` that lists each body as `main/<n>/Packages`.
fn in_release(files: &[&str]) -> Vec<u8> {
    let listed: String = files
        .iter()
        .enumerate()
        .map(|(n, f)| format!(" {} {} main/{n}/Packages\n", hex(f.as_bytes()), f.len()))
        .collect();
    format!("Origin: x\nSHA256:\n{listed}").into_bytes()
}

fn deb_file(n: usize, body: &str) -> String {
    let sha256 = hex(body.as_bytes());
    format!("deb/r/dists/a/main/{n}/by-hash/SHA256/{sha256}")
}

fn rpm_state(body: &[u8]) -> Kept {
    Kept::rpm("r", &Sha256Hex::of(body))
}

fn deb_state(body: &[u8], path: &str) -> Kept {
    Kept::deb("r", &Sha256Hex::of(body), path)
}

const ALL: [Place; 4] = [Place::Live, Place::Retired, Place::Removing, Place::Gone];

impl World {
    fn store(&self) -> PinStore<'_> {
        PinStore::of(&self.ctx.state)
    }

    async fn put(&self, key: &str, body: &[u8]) {
        self.ctx.state.storage.put(key, body).await.unwrap();
    }

    /// Make the object at `key` `secs` old.
    fn age(&self, key: &str, secs: u64) {
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(secs);
        self.set_modified(key, then);
    }

    fn set_modified(&self, key: &str, then: std::time::SystemTime) {
        let file = std::fs::File::options();
        let file = file.clone().write(true).open(self.dir.path().join(key));
        file.unwrap().set_modified(then).unwrap();
    }

    async fn counted(&self, format: PinFormat, days: u64) {
        let now = unix_now();
        let text = format!("{} {now}\n", now - days * DAY);
        self.put(&since_key(format), text.as_bytes()).await;
    }

    /// A state kept and last used this many days ago, and the files of an rpm index.
    async fn state(&self, kept: &Kept, body: &[u8], days: u64) {
        self.put(&kept.key(Place::Live), body).await;
        self.age(&kept.key(Place::Live), days * DAY);
    }

    async fn rpm(&self, files: &[&str], days: u64) -> Kept {
        for file in files {
            self.put(&rpm_file(file), file.as_bytes()).await;
        }
        let body = repomd(files);
        let kept = rpm_state(&body);
        self.state(&kept, &body, days).await;
        kept
    }

    async fn deb(&self, files: &[&str], days: u64) -> Kept {
        for (n, file) in files.iter().enumerate() {
            self.put(&deb_file(n, file), file.as_bytes()).await;
        }
        let body = in_release(files);
        let kept = deb_state(&body, SUITE);
        self.state(&kept, &body, days).await;
        kept
    }

    async fn pass(&self) -> Result<PinnedStates, PhaseSkip> {
        self.pass_with(self.policy, false).await
    }

    async fn pass_with(&self, policy: Policy, dry_run: bool) -> Result<PinnedStates, PhaseSkip> {
        let repos = repos(&self.ctx.state.config);
        assert_eq!(repos.len(), 2);
        match run(self.store(), &repos, policy, dry_run).await {
            (done, None) => Ok(done),
            (_, Some(why)) => Err(why),
        }
    }

    /// A day goes by: every mark of a live copy that went is two days old.
    async fn next_day(&self) {
        for key in self.keys().await {
            if key.contains("/gone/") {
                self.age(&key, 2 * DAY);
            }
        }
    }

    async fn keys(&self) -> Vec<String> {
        let mut keys = self.ctx.state.storage.list("rpm/").await.unwrap();
        keys.extend(self.ctx.state.storage.list("deb/").await.unwrap());
        keys
    }

    async fn there(&self, key: &str) -> bool {
        self.keys().await.iter().any(|k| k == key)
    }

    /// Where the state has copies.
    async fn places(&self, kept: &Kept) -> Vec<Place> {
        let keys = self.keys().await;
        let there = |place: &Place| keys.contains(&kept.key(*place));
        ALL.into_iter().filter(there).collect()
    }

    async fn request(&self, method: Method, kept: &Kept) -> StatusCode {
        let uri = pinned_uri(kept);
        send(&self.ctx.app, method, &uri, "").await.status()
    }

    async fn get(&self, kept: &Kept) -> StatusCode {
        self.request(Method::GET, kept).await
    }

    async fn upstream(&self, file: &str, body: &[u8]) {
        Mock::given(method("GET"))
            .and(path(format!("/{file}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(self.up.0.as_ref().unwrap())
            .await;
    }

    /// The server is started again: what it held in memory is gone.
    fn restart(&mut self) {
        self.ctx.state.pins = Arc::new(Pins::default());
        // The router holds the state it was made with, so the requests of these tests go
        // through the store; only the passes see the new memory.
    }
}

fn pinned_uri(kept: &Kept) -> String {
    let path = match kept.format {
        RPM => crate::registry::rpm::REPOMD,
        DEB => &kept.path,
    };
    let registry = kept.format.registry();
    format!("/{registry}/r/@sha256:{}/{path}", kept.digest)
}

fn since_key(format: PinFormat) -> String {
    format!("{}/pins-since", meta_root(format, "r"))
}

// ── Steps ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_unused_state_goes_in_one_step_a_pass_and_takes_only_its_own_files() {
    let w = world().await;
    let rpm = (w.rpm(&["old", "both"], 40).await, rpm_file("old"));
    w.rpm(&["new", "both"], 1).await;
    let deb = (w.deb(&["both", "old"], 40).await, deb_file(1, "old"));
    w.deb(&["both", "new"], 1).await;

    w.pass().await.unwrap();
    for (state, _) in [&rpm, &deb] {
        assert_eq!(w.places(state).await, [Place::Retired, Place::Gone]);
    }
    w.pass().await.unwrap();
    for (state, _) in [&rpm, &deb] {
        assert_eq!(w.places(state).await, [Place::Retired, Place::Gone]);
    }
    w.next_day().await;
    w.pass().await.unwrap();
    for (state, file) in [&rpm, &deb] {
        assert_eq!(w.places(state).await, [Place::Removing]);
        assert!(w.there(file).await);
    }
    let done = w.pass().await.unwrap();
    assert_eq!((done.files_removed, done.bytes_freed), (2, 6));
    for (state, file) in [&rpm, &deb] {
        assert_eq!(w.places(state).await, []);
        assert!(!w.there(file).await);
    }
    for file in [rpm_file("both"), rpm_file("new")] {
        assert!(w.there(&file).await, "{file}");
    }
    for file in [deb_file(0, "both"), deb_file(1, "new")] {
        assert!(w.there(&file).await, "{file}");
    }
    assert_eq!(w.pass().await.unwrap(), PinnedStates::default());
}

#[tokio::test]
async fn a_request_brings_a_retired_state_back_and_never_one_being_removed() {
    for how in [Method::GET, Method::HEAD] {
        let w = world().await;
        let states = [w.rpm(&["old"], 40).await, w.deb(&["old"], 40).await];
        w.rpm(&["new"], 1).await;
        w.deb(&["new"], 1).await;
        w.pass().await.unwrap();

        for state in &states {
            assert_eq!(w.request(how.clone(), state).await, StatusCode::OK);
            assert!(w.places(state).await.contains(&Place::Live));
        }
        w.next_day().await;
        w.pass().await.unwrap();
        for state in &states {
            assert_eq!(w.places(state).await, [Place::Live]);
            w.age(&state.key(Place::Live), 40 * DAY);
        }

        w.pass().await.unwrap();
        w.next_day().await;
        w.pass().await.unwrap();
        for state in &states {
            assert_eq!(w.places(state).await, [Place::Removing]);
            assert_eq!(w.request(how.clone(), state).await, StatusCode::NOT_FOUND);
            assert_eq!(w.places(state).await, [Place::Removing]);
        }
    }
}

#[tokio::test]
async fn a_state_brought_back_and_unused_again_has_its_whole_day() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    w.next_day().await;
    assert_eq!(w.get(&old).await, StatusCode::OK);
    // Both copies and the old mark are there when it is overdue again.
    w.age(&old.key(Place::Live), 40 * DAY);

    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Retired, Place::Gone]);
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Retired, Place::Gone]);
    assert_eq!(w.get(&old).await, StatusCode::OK);
}

// ── What is unused ──────────────────────────────────────────────────────────

#[tokio::test]
async fn a_state_is_unused_a_day_after_the_configured_age() {
    for (secs, goes) in [
        (DAY, false),
        (30 * DAY, false),
        (31 * DAY - 60, false),
        (31 * DAY + 60, true),
    ] {
        let w = world().await;
        let old = w.rpm(&["old"], 0).await;
        w.age(&old.key(Place::Live), secs);
        w.rpm(&["new"], 0).await;
        w.pass().await.unwrap();
        let live = w.places(&old).await == [Place::Live];
        assert_eq!(!live, goes, "{secs}");
    }
}

#[tokio::test]
async fn the_last_used_stay_at_any_age_and_so_do_all_as_recent() {
    let mut w = world().await;
    w.policy.keep_last = 2;
    let mut states = Vec::new();
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(50 * DAY);
    for (body, days) in [("a", 40), ("b", 50), ("c", 50), ("d", 60)] {
        let state = w.rpm(&[body], days).await;
        if days == 50 {
            w.set_modified(&state.key(Place::Live), then);
        }
        states.push(state);
    }
    w.pass().await.unwrap();
    for (n, state) in states.iter().enumerate() {
        let live = w.places(state).await == [Place::Live];
        assert_eq!(live, n < 3, "{n}");
    }
}

#[tokio::test]
async fn a_copy_with_no_time_stays() {
    let w = world().await;
    let old = w.rpm(&["old"], 0).await;
    w.set_modified(&old.key(Place::Live), std::time::UNIX_EPOCH);
    w.rpm(&["new"], 0).await;
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
}

#[tokio::test]
async fn suites_of_one_deb_repo_do_not_push_each_other_out() {
    let w = world().await;
    let body = in_release(&["x"]);
    let quiet = deb_state(&body, "dists/quiet/InRelease");
    w.state(&quiet, &body, 90).await;
    for (n, text) in ["1", "2", "3"].into_iter().enumerate() {
        w.deb(&[text], n as u64).await;
    }
    w.pass().await.unwrap();
    assert_eq!(w.places(&quiet).await, [Place::Live]);
}

#[tokio::test]
async fn zero_in_either_number_removes_nothing_and_a_retired_state_still_comes_back() {
    let w = world().await;
    let (old, next) = (w.rpm(&["old"], 50).await, w.rpm(&["next"], 40).await);
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    assert_eq!(w.places(&next).await, [Place::Retired, Place::Gone]);
    w.next_day().await;
    let before = w.keys().await;
    for (unused_days, keep_last) in [(0, 1), (30, 0), (0, 0)] {
        let policy = Policy {
            unused_days,
            keep_last,
            ..w.policy
        };
        let why = w.pass_with(policy, false).await.unwrap_err();
        assert!(matches!(why, PhaseSkip::Disabled));
        assert_eq!(w.keys().await, before);
    }
    assert_eq!(w.get(&old).await, StatusCode::OK);
}

#[tokio::test]
async fn states_kept_before_uses_were_recorded_count_from_the_first_pass() {
    let w = new_world().await;
    let old = w.rpm(&["old"], 400).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
    w.counted(RPM, 30).await;
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
    w.counted(RPM, 32).await;
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Retired, Place::Gone]);
}

#[tokio::test]
async fn the_count_starts_again_after_a_gap_between_passes() {
    for (gap_days, goes) in [(2, true), (4, false)] {
        let w = new_world().await;
        let old = w.rpm(&["old"], 90).await;
        w.rpm(&["new"], 1).await;
        let now = unix_now();
        let text = format!("{} {}\n", now - 100 * DAY, now - gap_days * DAY);
        w.put(&since_key(RPM), text.as_bytes()).await;
        w.pass().await.unwrap();
        w.pass().await.unwrap();
        let live = w.places(&old).await == [Place::Live];
        assert_eq!(!live, goes, "{gap_days}");
    }
}

#[tokio::test]
async fn an_unreadable_start_of_the_count_removes_nothing_and_is_not_replaced() {
    let w = world().await;
    let old = w.rpm(&["old"], 90).await;
    w.rpm(&["new"], 1).await;
    w.outage.fail_reads_of("rpm/r/.nora-meta/pins-since");
    w.pass().await.unwrap_err();
    w.outage.end();
    w.put(&since_key(RPM), b"garbage").await;
    w.pass().await.unwrap_err();
    assert_eq!(w.places(&old).await, [Place::Live]);
    let text = w.ctx.state.storage.get(&since_key(RPM)).await.unwrap();
    assert_eq!(&text[..], b"garbage");
}

#[tokio::test]
async fn a_dry_run_writes_nothing_and_counts_what_a_pass_would_do() {
    let w = world().await;
    w.rpm(&["first"], 60).await;
    w.rpm(&["new"], 1).await;
    for step in 0..3 {
        let before = w.keys().await;
        let dry = w.pass_with(w.policy, true).await.unwrap();
        assert_eq!(w.keys().await, before, "{step}");
        assert_eq!(w.pass().await.unwrap(), dry, "{step}");
        assert_ne!(dry, PinnedStates::default(), "{step}");
        w.next_day().await;
    }
    let first = new_world().await;
    first.pass_with(first.policy, true).await.unwrap();
    assert!(!first.there(&since_key(RPM)).await);
}

// ── Files ───────────────────────────────────────────────────────────────────

/// A world whose rpm and deb repo each have a state in `removing/` that names `old`.
async fn removing() -> (World, Kept, Kept) {
    let w = world().await;
    let states = (w.rpm(&["old"], 40).await, w.deb(&["old"], 40).await);
    w.rpm(&["new"], 1).await;
    w.deb(&["new"], 1).await;
    w.pass().await.unwrap();
    w.next_day().await;
    w.pass().await.unwrap();
    for state in [&states.0, &states.1] {
        assert_eq!(w.places(state).await, [Place::Removing]);
    }
    (w, states.0, states.1)
}

#[tokio::test]
async fn a_file_any_other_index_of_the_repo_names_stays() {
    let old = deb_file(0, "old");
    let direct = format!(
        "Origin: x\nMD5Sum:\n 0 3 {}\n",
        old.strip_prefix("deb/r/dists/a/").unwrap()
    );
    let listing = |path: &str| {
        let name = path.strip_prefix("dists/").unwrap();
        format!("SHA256:\n {} 3 {name}\n", hex(b"old"))
    };
    // By the current index alone, a retired state alone, and for deb a `Release`, another
    // directory's index, and a by-hash path listed as a file of its own.
    for case in 0..6 {
        let (w, _, _) = removing().await;
        let other = repomd(&["old", "x"]);
        match case {
            0 => w.put("rpm/r/repodata/repomd.xml", &other).await,
            1 => w.put(&rpm_state(&other).key(Place::Retired), &other).await,
            2 => {
                w.put("deb/r/dists/a/InRelease", &in_release(&["old"]))
                    .await
            }
            3 => w.put("deb/r/dists/a/Release", &in_release(&["old"])).await,
            4 => {
                let body = listing("dists/a/main/0/Packages");
                w.put("deb/r/dists/Release", body.as_bytes()).await;
            }
            _ => w.put("deb/r/dists/a/Release", direct.as_bytes()).await,
        }
        w.pass().await.unwrap();
        let rpm = case < 2;
        assert_eq!(w.there(&rpm_file("old")).await, rpm, "{case}");
        assert_eq!(w.there(&old).await, !rpm, "{case}");
    }
}

/// An object store lists `~` as `%7E`, and a read under that name finds nothing.
#[tokio::test]
async fn indexes_an_object_store_lists_under_another_name_are_read() {
    let (storage, _) = op_counting_storage();
    let config = proxied("http://127.0.0.1:9".to_string(), String::new());
    let ctx = create_test_context_with_storage_and_config(storage, config);
    let suite = "dists/a~b/InRelease";
    let file = |n, body| deb_file(n, body).replace("dists/a/", "dists/a~b/");
    let (old, current) = (
        in_release(&["old", "cur", "kept"]),
        in_release(&["-", "cur"]),
    );
    let kept = in_release(&["-", "-", "kept"]);
    let removing = deb_state(&old, suite).key(Place::Removing);
    let now = unix_now();
    for (key, body) in [
        (since_key(DEB), format!("{now} {now}\n").as_bytes()),
        (removing.clone(), &old[..]),
        (format!("deb/r/{suite}"), &current[..]),
        (deb_state(&kept, suite).key(Place::Live), &kept[..]),
        (file(0, "old"), b"old"),
        (file(1, "cur"), b"cur"),
        (file(2, "kept"), b"kept"),
    ] {
        ctx.state.storage.put(&key, body).await.unwrap();
    }
    let policy = Policy {
        unused_days: 30,
        keep_last: 1,
        interval_secs: DAY,
    };
    let repos = [(DEB, "r".to_string())];
    let (done, skipped) = run(PinStore::of(&ctx.state), &repos, policy, false).await;
    assert!(skipped.is_none(), "{skipped:?}");
    assert_eq!(done.files_removed, 1);
    for (key, stays) in [
        (file(1, "cur"), true),
        (file(2, "kept"), true),
        (file(0, "old"), false),
        (removing, false),
    ] {
        let there = ctx.state.storage.stat(&key).await.is_some();
        assert_eq!(there, stays, "{key}");
    }
}

#[tokio::test]
async fn files_not_named_by_their_sha256_stay() {
    let w = world().await;
    let body = format!(
        "<repomd><data><location href=\"repodata/primary.xml.gz\"/></data>\
         <data><location href=\"{}\"/></data></repomd>",
        rpm_name("old")
    );
    w.state(&rpm_state(body.as_bytes()), body.as_bytes(), 40)
        .await;
    let listed = format!("SHA512:\n {} 1 main/0/Packages\n", "a".repeat(128));
    let deb = deb_state(listed.as_bytes(), SUITE);
    w.state(&deb, listed.as_bytes(), 40).await;
    let sha512 = format!("deb/r/dists/a/main/0/by-hash/SHA512/{}", "a".repeat(128));
    let stay = [
        "rpm/r/repodata/primary.xml.gz",
        &sha512,
        "deb/r/dists/a/main/0/Packages",
    ];
    for key in stay {
        w.put(key, b"x").await;
    }
    w.put(&rpm_file("old"), b"old").await;
    w.rpm(&["new"], 1).await;
    w.deb(&["new"], 1).await;
    for _ in 0..3 {
        w.pass().await.unwrap();
        w.next_day().await;
    }
    assert_eq!(w.places(&deb).await, []);
    assert!(!w.there(&rpm_file("old")).await);
    for key in stay {
        assert!(w.there(key).await, "{key}");
    }
}

#[tokio::test]
async fn one_index_that_cannot_be_read_keeps_every_file_of_its_repo() {
    let (rpm_old, deb_old) = (rpm_file("old"), deb_file(0, "old"));
    let bad_rpm = b"<repomd><data>".to_vec();
    let bad_deb = b"SHA256:\n not-a-line\n".to_vec();
    for place in ["current", "live", "retired", "removing"] {
        // Not understood, not read, not what its sha256 says.
        for fault in ["parse", "read", "digest"] {
            if (place, fault) == ("current", "digest") {
                continue;
            }
            let (w, rpm, deb) = removing().await;
            let key = |kept: Kept, old: &Kept| match place {
                "live" => kept.key(Place::Live),
                "retired" => kept.key(Place::Retired),
                "removing" if fault == "parse" => kept.key(Place::Removing),
                "removing" => old.key(Place::Removing),
                _ if kept.format == RPM => "rpm/r/repodata/repomd.xml".to_string(),
                _ => "deb/r/dists/a/InRelease".to_string(),
            };
            let keys = [
                key(rpm_state(&bad_rpm), &rpm),
                key(deb_state(&bad_deb, SUITE), &deb),
            ];
            let bodies = [&bad_rpm, &bad_deb];
            for (key, bad) in keys.iter().zip(bodies) {
                match fault {
                    "parse" => w.put(key, bad).await,
                    "digest" => w.put(key, b"other bytes").await,
                    _ => {
                        if !w.there(key).await {
                            w.put(key, bad).await;
                        }
                        w.outage.fail_reads_of(key);
                    }
                }
            }
            let why = w.pass().await.unwrap_err().to_string();
            assert!(why.contains("rpm/r: ") && why.contains("deb/r: "), "{why}");
            for file in [&rpm_old, &deb_old] {
                assert!(w.there(file).await, "{place} {fault} {file}");
            }
        }
    }
}

#[test]
fn an_index_that_does_not_say_for_certain_what_it_names_is_an_error() {
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let data = |href: &str, sum: &str| {
        format!(
            "<data><checksum type=\"sha256\">{sum}</checksum><location href=\"{href}\"/></data>"
        )
    };
    let repomd = |data: String| format!("<repomd>{data}</repomd>");
    let named = format!("repodata/{a}-x.xml");
    let good = repomd(data(&named, &a));
    assert!(crate::registry::rpm::index_files("r", good.as_bytes()).is_ok());
    for bad in [
        repomd(data(&named, &a) + &data(&named, &b)),
        repomd(data(&format!("repodata/./{a}-x.xml"), &a)),
        repomd(data(&format!("repodata/%61{a}-x.xml"), &a)),
        repomd(data("Packages/x.rpm", &a)),
        good.replace("</repomd>", ""),
    ] {
        let read = crate::registry::rpm::index_files("r", bad.as_bytes());
        assert!(read.is_err(), "{bad}");
    }

    let read = |text: &str| crate::registry::deb::index_files("r", SUITE, text.as_bytes());
    let good = format!(
        "Origin: x\nDescription: y\n free text here to skip\nSHA256:\n {a} 1 ./m/P\n {a} 1 m/P\n\n"
    );
    let files = read(&good).unwrap();
    let by_hash = format!("deb/r/dists/a/m/by-hash/SHA256/{a}");
    assert_eq!(files.removable.into_iter().collect::<Vec<_>>(), [by_hash]);
    let signed = |end: &str| format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: x\n\n{good}{end}");
    assert!(read(&signed("-----BEGIN PGP SIGNATURE-----\n")).is_ok());
    for bad in [
        signed(""),
        format!("{good}-----BEGIN PGP SIGNATURE-----\n"),
        format!("SHA256:\n {a} 1 m/P\n {b} 1 m/P\n"),
        format!("SHA256:\n {a} 1\n"),
        format!("SHA256:\n {a} x m/P\n"),
        format!("SHA256:\n {} 1 m/P\n", &a[1..]),
        format!("SHA256:\n {a} 1 ../m/P\n"),
        format!("SHA256:\n {a} 1 /m/P\n"),
        format!("SHA256:\n {a} 1 m//P\n"),
        format!("SHA256: {a} 1 m/P\n"),
        format!("SHA256:\n{a} 1 m/P\n"),
    ] {
        assert!(read(&bad).is_err(), "{bad}");
    }
}

// ── Faults ──────────────────────────────────────────────────────────────────

/// Each write and removal of the way out fails once, and the server is started again: the next
/// passes go on, and a state not in `removing/` yet answers whole at every point.
#[tokio::test]
async fn a_step_cut_short_goes_on_after_a_restart() {
    let body = repomd(&["old"]);
    let old = rpm_state(&body);
    let writes = [Place::Retired, Place::Gone, Place::Removing];
    let removals = [
        old.key(Place::Live),
        old.key(Place::Retired),
        old.key(Place::Gone),
        old.key(Place::Removing),
        rpm_file("old"),
    ];
    let faults =
        (writes.map(|p| (true, old.key(p))).into_iter()).chain(removals.map(|key| (false, key)));
    for (write, key) in faults {
        let mut w = world().await;
        assert_eq!(w.rpm(&["old"], 40).await.name(), old.name());
        w.rpm(&["new"], 1).await;
        if write {
            w.outage.fail_writes_of(&key);
        } else {
            w.outage.fail_delete_of(&key);
        }
        let mut failed = false;
        for _ in 0..3 {
            failed |= w.pass().await.is_err();
            w.next_day().await;
        }
        assert!(failed, "{key}");
        let places = w.places(&old).await;
        assert!(!places.is_empty(), "{key}");
        let whole = places.contains(&Place::Live) || places.contains(&Place::Retired);
        assert_eq!(
            w.there(&rpm_file("old")).await,
            whole || key == rpm_file("old"),
            "{key}"
        );

        w.outage.end();
        w.restart();
        for _ in 0..4 {
            w.pass().await.unwrap();
            w.next_day().await;
        }
        assert_eq!(w.places(&old).await, [], "{key}");
        assert!(!w.there(&rpm_file("old")).await, "{key}");
    }
}

#[tokio::test]
async fn the_day_to_come_back_runs_from_the_mark_and_not_from_the_retired_copy() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.outage.fail_writes_of(&old.key(Place::Gone));
    w.pass().await.unwrap_err();
    assert_eq!(w.places(&old).await, [Place::Retired]);
    w.outage.end();
    w.age(&old.key(Place::Retired), 10 * DAY);

    w.pass().await.unwrap();
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Retired, Place::Gone]);
    assert_eq!(w.get(&old).await, StatusCode::OK);
}

#[tokio::test]
async fn no_file_goes_before_the_copy_that_could_come_back_is_durably_gone() {
    let (w, old, _) = removing().await;
    let watch = crate::storage::sync_faults::watch(w.dir.path());
    let retired = w.dir.path().join("rpm/r/.nora-meta/retired");
    watch.fail(&std::fs::canonicalize(retired).unwrap());
    w.pass().await.unwrap_err();
    assert!(w.there(&rpm_file("old")).await);
    watch.heal();
    w.pass().await.unwrap();
    assert!(!w.there(&rpm_file("old")).await);
    assert_eq!(w.places(&old).await, []);
}

#[tokio::test]
async fn a_new_copy_is_durable_up_to_the_root_before_the_old_one_goes() {
    for place in [Place::Retired, Place::Removing] {
        let w = world().await;
        let old = w.rpm(&["old"], 40).await;
        w.rpm(&["new"], 1).await;
        if place == Place::Removing {
            w.pass().await.unwrap();
            w.next_day().await;
        }
        let from = w.places(&old).await[0];
        let watch = crate::storage::sync_faults::watch(w.dir.path());
        // Only the walk up to the root syncs the repo's own directory.
        watch.fail(&std::fs::canonicalize(w.dir.path().join("rpm/r")).unwrap());
        w.pass().await.unwrap_err();
        assert!(w.places(&old).await.contains(&from), "{place:?}");
        drop(watch);
    }
}

#[tokio::test]
async fn a_state_brought_back_is_durable_before_its_retired_copy_goes() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    assert_eq!(w.get(&old).await, StatusCode::OK);
    let watch = crate::storage::sync_faults::watch(w.dir.path());
    // Only the walk up to the root syncs the repo's own directory.
    watch.fail(&std::fs::canonicalize(w.dir.path().join("rpm/r")).unwrap());
    w.pass().await.unwrap_err();
    assert!(w.places(&old).await.contains(&Place::Retired));
    watch.heal();
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
}

// ── Recording uses ──────────────────────────────────────────────────────────

#[tokio::test]
async fn every_request_for_a_state_writes_its_use_down() {
    let current = repomd(&["cur"]);
    let listed = |kept: &Kept| pinned_uri(kept).replace("InRelease", "main/0/Packages");
    for (case, how) in ["index", "index", "listed", "listed", "served"]
        .into_iter()
        .zip([
            Method::GET,
            Method::HEAD,
            Method::GET,
            Method::HEAD,
            Method::GET,
        ])
    {
        let w = world().await;
        let (kept, uri) = match case {
            "index" => {
                let kept = w.rpm(&["a"], 40).await;
                let uri = pinned_uri(&kept);
                (kept, uri)
            }
            "listed" => {
                let kept = w.deb(&["a"], 40).await;
                let uri = listed(&kept);
                (kept, uri)
            }
            _ => {
                w.upstream("repodata/repomd.xml", &current).await;
                let kept = rpm_state(&current);
                w.state(&kept, &current, 40).await;
                (kept, "/rpm/r/repodata/repomd.xml".to_string())
            }
        };
        let live = kept.key(Place::Live);
        let status = send(&w.ctx.app, how.clone(), &uri, "").await.status();
        assert_eq!(status, StatusCode::OK, "{case} {how}");
        let age = unix_now() - w.ctx.state.storage.stat(&live).await.unwrap().modified;
        assert!(age < DAY, "{case} {how}");
    }
}

#[tokio::test]
async fn a_use_that_cannot_be_written_is_written_later_and_nothing_is_retired_meanwhile() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    let other = w.rpm(&["other"], 50).await;
    w.rpm(&["new"], 1).await;
    w.outage.fail_writes_of(&old.key(Place::Live));
    assert_eq!(w.get(&old).await, StatusCode::OK);
    w.pass().await.unwrap_err();
    for state in [&old, &other] {
        assert_eq!(w.places(state).await, [Place::Live]);
    }
    w.outage.end();
    w.store().record_owed().await;
    assert!(!w.ctx.state.pins.owes(&old));
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
    assert_eq!(w.places(&other).await, [Place::Retired, Place::Gone]);
}

/// The write would wait behind a store that has stopped answering, so the use is owed instead.
#[tokio::test]
async fn a_use_in_a_request_the_store_left_unanswered_is_written_later() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    let (read, _) = crate::storage::answer::scope(async {
        crate::storage::answer::note_unanswered();
        crate::registry::repo_pin::read_live(&w.ctx.state, &old).await
    })
    .await;
    assert!(read.is_ok_and(|body| body.is_some()));
    assert!(w.ctx.state.pins.owes(&old));
    w.pass().await.unwrap();
    assert!(!w.ctx.state.pins.owes(&old));
    assert_eq!(w.places(&old).await, [Place::Live]);
}

#[tokio::test]
async fn a_use_still_owed_at_shutdown_is_written_before_the_server_stops() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.outage.fail_writes_of(&old.key(Place::Live));
    assert_eq!(w.get(&old).await, StatusCode::OK);
    let state = w.ctx.state.clone();
    let hour = std::time::Duration::from_secs(3600);
    let uses = tokio::spawn(crate::registry::repo_pin::record_owed_loop(state, hour));
    // Past the tick at the start, which the store still refuses.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    w.outage.end();
    assert!(w.ctx.state.pins.owes(&old));
    w.ctx.state.cancel_token.cancel();
    uses.await.unwrap();
    assert!(!w.ctx.state.pins.owes(&old));
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
}

/// The day to come back begins when the live copy is gone, not when its removal was answered.
#[tokio::test]
async fn no_day_begins_while_the_live_copy_is_still_there() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.outage.lose_delete_of(&old.key(Place::Live));
    w.pass().await.unwrap_err();
    assert_eq!(w.places(&old).await, [Place::Live, Place::Retired]);
}

#[tokio::test]
async fn a_retired_state_that_cannot_be_written_back_is_served_and_comes_back_later() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    w.next_day().await;
    w.outage.fail_writes_of(&old.key(Place::Live));
    assert_eq!(w.get(&old).await, StatusCode::OK);
    w.pass().await.unwrap_err();
    assert_eq!(w.places(&old).await, [Place::Retired, Place::Gone]);
    w.outage.end();
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
}

#[tokio::test]
async fn a_use_lost_with_the_process_leaves_the_state_a_day_to_come_back() {
    let mut w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.outage.fail_writes_of(&old.key(Place::Live));
    assert_eq!(w.get(&old).await, StatusCode::OK);
    w.outage.end();
    w.restart();
    w.pass().await.unwrap();
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Retired, Place::Gone]);
    assert_eq!(w.get(&old).await, StatusCode::OK);
}

#[tokio::test]
async fn a_second_request_for_a_state_asks_the_store_for_nothing_more() {
    let (storage, counts) = op_counting_storage();
    let ctx = create_test_context_with_storage_and_config(
        storage,
        proxied("http://127.0.0.1:9".to_string(), String::new()),
    );
    let (repomd, in_release) = (repomd(&["a"]), in_release(&["a"]));
    let (rpm, deb) = (rpm_state(&repomd), deb_state(&in_release, SUITE));
    for (key, body) in [
        (rpm.key(Place::Live), &repomd[..]),
        (deb.key(Place::Live), &in_release[..]),
        (rpm_file("a"), b"a"),
        (deb_file(0, "a"), b"a"),
    ] {
        ctx.state.storage.put(&key, body).await.unwrap();
    }
    let listed = pinned_uri(&deb).replace("InRelease", "main/0/Packages");
    // The index and one stat per file it names; the index; the index looked for in each
    // directory above, and the file.
    for (uri, gets, stats) in [
        (pinned_uri(&rpm), 1, 1),
        (pinned_uri(&deb), 1, 0),
        (listed, 4, 0),
    ] {
        for n in 0..3 {
            counts.reset();
            let status = send(&ctx.app, Method::GET, &uri, "").await.status();
            assert_eq!(status, StatusCode::OK);
            let ops = counts.snapshot();
            let count = |op: &str| ops.get(op).copied().unwrap_or(0);
            assert_eq!((count("get"), count("put")), (gets, 0), "{uri} {n} {ops:?}");
            if n > 0 {
                assert_eq!(count("stat"), stats, "{uri} {n} {ops:?}");
            }
        }
    }
}

// ── At the same time ────────────────────────────────────────────────────────

#[tokio::test]
async fn a_request_while_the_pass_retires_its_state_keeps_the_state() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    let hold = w
        .outage
        .hold_write_of(&old.key(Place::Retired), b"<repomd>");
    let request = async {
        hold.reached().await;
        // The pass holds the repo's lock, and the request does not wait for it.
        assert_eq!(w.get(&old).await, StatusCode::OK);
        hold.release();
    };
    let (passed, ()) = tokio::join!(w.pass(), request);
    passed.unwrap();
    assert!(w.ctx.state.pins.owes(&old));
    w.store().record_owed().await;
    w.next_day().await;
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
    assert_eq!(w.get(&old).await, StatusCode::OK);
}

#[tokio::test]
async fn a_state_asked_for_before_the_pass_comes_to_it_is_not_retired() {
    let w = world().await;
    // The pass takes the last used first.
    let (first, second) = (w.rpm(&["a"], 40).await, w.rpm(&["b"], 50).await);
    w.rpm(&["new"], 1).await;
    let hold = w
        .outage
        .hold_write_of(&first.key(Place::Retired), b"<repomd>");
    let request = async {
        hold.reached().await;
        assert_eq!(w.get(&second).await, StatusCode::OK);
        hold.release();
    };
    let (passed, ()) = tokio::join!(w.pass(), request);
    assert_eq!(passed.unwrap().retired, 1);
    assert_eq!(w.places(&second).await, [Place::Live]);
}

/// One request brings the state back, then a pass removes its retired copy, then the other
/// request has the lock: the state is live.
#[tokio::test]
async fn a_request_that_waited_for_a_pass_finds_the_state_another_brought_back() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    let hold = w.outage.hold_write_of(&old.key(Place::Live), b"<repomd>");
    let soon = std::time::Duration::from_millis(50);
    let pass = async {
        hold.reached().await;
        w.pass().await.unwrap();
    };
    let second = async {
        // After the pass has queued for the lock: it is handed on in the order asked.
        tokio::time::sleep(soon * 2).await;
        w.get(&old).await
    };
    let release = async {
        tokio::time::sleep(soon * 4).await;
        hold.release();
    };
    let (first, (), second, ()) = tokio::join!(w.get(&old), pass, second, release);
    assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
    assert_eq!(w.places(&old).await, [Place::Live]);
}

#[tokio::test]
async fn two_requests_for_a_retired_state_bring_it_back_once() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    let hold = w.outage.hold_write_of(&old.key(Place::Live), b"<repomd>");
    let second = async {
        hold.reached().await;
        let waiting = w.get(&old);
        tokio::pin!(waiting);
        let soon = std::time::Duration::from_millis(50);
        // CANCEL-SAFETY: the request stays pinned and is awaited to its end below.
        assert!(tokio::time::timeout(soon, &mut waiting).await.is_err());
        hold.release();
        waiting.await
    };
    let answers = tokio::join!(w.get(&old), second);
    assert_eq!(answers, (StatusCode::OK, StatusCode::OK));
    assert!(w.places(&old).await.contains(&Place::Live));
}

/// The state expires while the request waits for the lock: `retired/` is read again under it.
#[tokio::test]
async fn a_state_that_expires_while_its_request_waits_is_404() {
    let w = world().await;
    let old = w.rpm(&["old"], 40).await;
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    w.next_day().await;
    let hold = w
        .outage
        .hold_write_of(&old.key(Place::Removing), b"<repomd>");
    let request = async {
        hold.reached().await;
        let waiting = w.get(&old);
        tokio::pin!(waiting);
        let soon = std::time::Duration::from_millis(50);
        // CANCEL-SAFETY: the request stays pinned and is awaited to its end below.
        assert!(tokio::time::timeout(soon, &mut waiting).await.is_err());
        hold.release();
        waiting.await
    };
    let (passed, status) = tokio::join!(w.pass(), request);
    passed.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(w.places(&old).await, [Place::Removing]);
}

/// The upstream names a file again that the pass has just removed: the index is served, but no
/// pin is promised for it. An index that names none of them is kept as ever.
#[tokio::test]
async fn an_index_that_waited_while_its_file_went_is_not_kept() {
    for (files, is_kept) in [(["old", "x"], false), (["y", "x"], true)] {
        let (w, _, _) = removing().await;
        let other = w.rpm(&["other"], 40).await;
        let back = repomd(&files);
        w.upstream("repodata/repomd.xml", &back).await;
        let hold = w
            .outage
            .hold_write_of(&other.key(Place::Retired), b"<repomd>");
        let request = async {
            hold.reached().await;
            let waiting = send(&w.ctx.app, Method::GET, "/rpm/r/repodata/repomd.xml", "");
            tokio::pin!(waiting);
            let soon = std::time::Duration::from_millis(100);
            // CANCEL-SAFETY: the request stays pinned and is awaited to its end below.
            assert!(tokio::time::timeout(soon, &mut waiting).await.is_err());
            hold.release();
            waiting.await
        };
        let (passed, answer) = tokio::join!(w.pass(), request);
        passed.unwrap();
        assert!(!w.there(&rpm_file("old")).await);
        assert_eq!(answer.status(), StatusCode::OK);
        let pinned = answer.headers().contains_key("content-location");
        assert_eq!(pinned, is_kept);
        assert_eq!(&body_bytes(answer).await[..], &back[..]);
        let there = !w.places(&rpm_state(&back)).await.is_empty();
        assert_eq!(there, is_kept);
    }
}

// ── What a pinned path of a state that went answers ─────────────────────────

#[tokio::test]
async fn a_listed_file_of_a_state_that_went_is_404_and_not_the_file_of_today() {
    let w = world().await;
    // The same bytes at two paths: the sha256 alone does not say which state is meant.
    let body = in_release(&["old"]);
    let twin = deb_state(&body, "dists/b/InRelease");
    w.state(&twin, &body, 1).await;
    let old = w.deb(&["old"], 40).await;
    w.deb(&["new"], 1).await;
    w.put("deb/r/dists/a/main/0/Packages", b"today").await;
    w.upstream("dists/a/main/0/Packages", b"today").await;
    w.pass().await.unwrap();
    w.next_day().await;
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Removing]);

    let listed = pinned_uri(&old).replace("InRelease", "main/0/Packages");
    for how in [Method::GET, Method::HEAD] {
        let status = send(&w.ctx.app, how, &listed, "").await.status();
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    assert_eq!(w.get(&twin).await, StatusCode::OK);
}

#[tokio::test]
async fn a_listed_file_brings_its_retired_state_back() {
    let w = world().await;
    let old = w.deb(&["old"], 40).await;
    w.deb(&["new"], 1).await;
    w.pass().await.unwrap();
    let listed = pinned_uri(&old).replace("InRelease", "main/0/Packages");
    let answer = send(&w.ctx.app, Method::GET, &listed, "").await;
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(&body_bytes(answer).await[..], b"old");
    w.pass().await.unwrap();
    assert_eq!(w.places(&old).await, [Place::Live]);
}

#[tokio::test]
async fn package_sidecars_of_a_repo_that_was_hosted_are_no_states() {
    let w = world().await;
    let keys = [
        "rpm/r/.nora-meta/repomd/x.rpm.json",
        "deb/r/.nora-meta/retired/x.deb.json",
        "deb/r/.nora-meta/gone/InRelease",
    ];
    for key in keys {
        w.put(key, b"{}").await;
        w.age(key, 90 * DAY);
    }
    w.rpm(&["new"], 1).await;
    w.pass().await.unwrap();
    for key in keys {
        assert!(w.there(key).await, "{key}");
    }
}
