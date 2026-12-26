// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! `nora retention-apply --yes` on a local store where the store answers for neither all of a
//! registry nor the age of a version: the listing of `go/` cannot read the metadata of a
//! module's `.zip`, and a Docker tag carries no modification time. Retention deletes nothing of
//! either, says both on stdout with their reasons, and exits 1. A control run on the same store
//! with both readable deletes them and exits 0.
//!
//! The shipped binary runs as the test user: the unreadable `.zip` is a link into a directory
//! the test user cannot enter, which a privileged user could, so the test refuses to run as one.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

const DAY: Duration = Duration::from_secs(86400);
const MODULE: &str = "go/example.com/m/@v";
const TAG: &str = "docker/app/manifests/v1.json";

/// Writes `key` under `data`, modified `ago` before now (`None`: at the Unix epoch, no time).
fn put(data: &Path, key: &str, ago: Option<Duration>) -> PathBuf {
    let path = data.join(key);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, key.as_bytes()).unwrap();
    let when = ago.map_or(SystemTime::UNIX_EPOCH, |ago| SystemTime::now() - ago);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(when)
        .unwrap();
    path
}

/// A store holding two Go versions and a Docker tag, all ten days old, and a config whose rules
/// delete what is older than a day. With `unreadable_zip`, the newer `.zip` is a link into a
/// directory the test user cannot enter; with `dateless_tag`, the tag has no modification time.
fn store(dir: &Path, unreadable_zip: bool, dateless_tag: bool) -> PathBuf {
    let data = dir.join("data");
    for v in ["1", "2"] {
        for ext in ["info", "mod"] {
            put(&data, &format!("{MODULE}/v1.0.{v}.{ext}"), Some(10 * DAY));
        }
    }
    put(&data, &format!("{MODULE}/v1.0.1.zip"), Some(10 * DAY));
    let zip = format!("{MODULE}/v1.0.2.zip");
    if unreadable_zip {
        let closed = dir.join("closed");
        let target = put(&closed, "v1.0.2.zip", Some(10 * DAY));
        std::os::unix::fs::symlink(&target, data.join(&zip)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            std::fs::metadata(data.join(&zip)).is_err(),
            "the test user reads a directory with mode 000: run the test as an unprivileged user"
        );
    } else {
        put(&data, &zip, Some(10 * DAY));
    }
    put(&data, TAG, (!dateless_tag).then_some(10 * DAY));
    std::fs::write(
        dir.join("config.toml"),
        "[retention]\nenabled = true\n\n\
         [[retention.rules]]\nregistry = \"go\"\nolder_than_days = 1\n\n\
         [[retention.rules]]\nregistry = \"docker\"\nolder_than_days = 1\n",
    )
    .unwrap();
    data
}

/// `nora retention-apply --yes` in `dir` on `data`: exit code and stdout.
fn apply(dir: &Path, data: &Path) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nora"))
        .args(["retention-apply", "--yes"])
        .current_dir(dir)
        .env_remove("NORA_CONFIG_PATH")
        .env("NORA_STORAGE_PATH", data)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn write_json(data: &Path, key: &str, value: serde_json::Value) {
    let path = data.join(key);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, value.to_string()).unwrap();
}

fn put_rpm(data: &Path, repo: &str, version: &str, file_time: u64) {
    let href = format!("pkg-{version}.rpm");
    put(data, &format!("rpm/{repo}/{href}"), None);
    write_json(
        data,
        &format!("rpm/{repo}/.nora-meta/{href}.json"),
        serde_json::json!({
            "name": "pkg", "epoch": 0, "version": version, "release": "1", "arch": "x86_64",
            "summary": "", "description": "", "packager": "", "url": "", "license": "MIT",
            "vendor": "", "group": "", "buildhost": "", "sourcerpm": "",
            "build_time": file_time, "file_time": file_time,
            "size_package": 7, "size_installed": 7, "header_start": 0, "header_end": 0,
            "href": href, "pkgid": "00", "provides": [], "requires": [], "conflicts": [],
            "obsoletes": [], "files": [], "changelogs": [],
        }),
    );
}

fn put_deb(data: &Path, repo: &str, version: &str) {
    let filename = format!("pool/pkg_{version}.deb");
    put(data, &format!("deb/{repo}/{filename}"), None);
    write_json(
        data,
        &format!("deb/{repo}/.nora-meta/{filename}.json"),
        serde_json::json!({
            "package": "pkg", "version": version, "arch": "amd64",
            "control": format!("Package: pkg\nVersion: {version}\nArchitecture: amd64"),
            "filename": filename, "size": 7, "md5": "00", "sha1": "00", "sha256": "00",
        }),
    );
}

fn package_store(dir: &Path, directories_at: &[&str]) -> PathBuf {
    let data = dir.join("data");
    for (version, file_time) in [("1.0", 1_000), ("2.0", 2_000)] {
        put_rpm(&data, "broken", version, file_time);
        put_rpm(&data, "sound", version, file_time);
        put_deb(&data, "broken", version);
    }
    for path in directories_at {
        std::fs::create_dir_all(data.join(path)).unwrap();
    }
    std::fs::write(
        dir.join("config.toml"),
        "[retention]\nenabled = true\n\n\
         [[retention.rules]]\nregistry = \"rpm\"\nkeep_last = 1\n\n\
         [[retention.rules]]\nregistry = \"deb\"\nkeep_last = 1\n",
    )
    .unwrap();
    data
}

#[test]
fn a_failed_index_rebuild_is_named_and_fails_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let data = package_store(
        dir.path(),
        &["rpm/broken/repodata/repomd.xml", "deb/broken/Release"],
    );
    let (code, stdout) = apply(dir.path(), &data);
    for says in [
        "Versions deleted:   3",
        "Failed steps:       2",
        "index rebuild of rpm/broken (run -/reindex): write repomd.xml",
        "index rebuild of deb/broken (run -/reindex): write Release",
    ] {
        assert!(stdout.contains(says), "stdout lacks {says:?}:\n{stdout}");
    }
    assert!(!stdout.contains("rpm/sound"), "{stdout}");
    assert!(
        data.join("rpm/sound/repodata/repomd.xml").is_file(),
        "the other repository was not rebuilt; stdout:\n{stdout}"
    );
    let audit = std::fs::read_to_string(data.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("rebuild_failed=deb/broken rebuild_failed=rpm/broken"),
        "{audit}"
    );
    assert_eq!(code, Some(1), "stdout:\n{stdout}");
}

#[test]
fn the_same_packages_with_writable_indexes_are_a_clean_run() {
    let dir = tempfile::tempdir().unwrap();
    let data = package_store(dir.path(), &[]);
    let (code, stdout) = apply(dir.path(), &data);
    assert!(stdout.contains("Versions deleted:   3"), "{stdout}");
    assert!(stdout.contains("Failed steps:       0"), "{stdout}");
    assert_eq!(code, Some(0), "stdout:\n{stdout}");
}

#[test]
fn a_failed_delete_is_named_and_fails_the_run() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let old = put(&data, "raw/tree/v1/a.txt", Some(10 * DAY));
    std::fs::write(
        dir.path().join("config.toml"),
        "[retention]\nenabled = true\n\n\
         [[retention.rules]]\nregistry = \"raw\"\nolder_than_days = 1\n",
    )
    .unwrap();
    let closed = old.parent().unwrap();
    std::fs::set_permissions(closed, std::fs::Permissions::from_mode(0o555)).unwrap();
    let (code, stdout) = apply(dir.path(), &data);
    std::fs::set_permissions(closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(old.exists(), "stdout:\n{stdout}");
    for says in [
        "Versions deleted:   0",
        "Bytes freed:        0",
        "Failed steps:       1",
        "delete of raw:tree v1 at raw/tree/v1/a.txt: IO error",
    ] {
        assert!(stdout.contains(says), "stdout lacks {says:?}:\n{stdout}");
    }
    let audit = std::fs::read_to_string(data.join("audit.jsonl")).unwrap();
    assert!(audit.contains("delete_failed=raw:tree@v1"), "{audit}");
    assert_eq!(code, Some(1), "stdout:\n{stdout}");
}

#[test]
fn an_empty_repository_that_cannot_be_removed_is_named_and_fails_the_run() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let index = put(&data, "rpm/gone/repodata/repomd.xml", None);
    std::fs::write(
        dir.path().join("config.toml"),
        "[retention]\nenabled = true\n\n\
         [[retention.rules]]\nregistry = \"rpm\"\nremove_empty = true\n",
    )
    .unwrap();
    let closed = index.parent().unwrap();
    std::fs::set_permissions(closed, std::fs::Permissions::from_mode(0o555)).unwrap();
    let (code, stdout) = apply(dir.path(), &data);
    std::fs::set_permissions(closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(index.exists(), "stdout:\n{stdout}");
    for says in [
        "Failed steps:       1",
        "removal of empty repository rpm/gone at rpm/gone/repodata/repomd.xml",
    ] {
        assert!(stdout.contains(says), "stdout lacks {says:?}:\n{stdout}");
    }
    assert!(!stdout.contains("rpm:gone — empty repository"), "{stdout}");
    let audit = std::fs::read_to_string(data.join("audit.jsonl")).unwrap();
    assert!(audit.contains("remove_failed=rpm/gone"), "{audit}");
    assert_eq!(code, Some(1), "stdout:\n{stdout}");

    let (code, stdout) = apply(dir.path(), &data);
    assert!(stdout.contains("rpm:gone — empty repository"), "{stdout}");
    assert!(!index.exists(), "stdout:\n{stdout}");
    assert_eq!(code, Some(0), "stdout:\n{stdout}");
}

/// Every key the store started with is still there.
fn all_kept(data: &Path) -> Vec<String> {
    let mut gone = Vec::new();
    for key in [
        format!("{MODULE}/v1.0.1.info"),
        format!("{MODULE}/v1.0.1.mod"),
        format!("{MODULE}/v1.0.1.zip"),
        format!("{MODULE}/v1.0.2.info"),
        format!("{MODULE}/v1.0.2.mod"),
        TAG.to_string(),
    ] {
        if !data.join(&key).exists() {
            gone.push(key);
        }
    }
    gone
}

#[test]
fn an_unreadable_listing_and_an_unknown_age_delete_nothing_and_say_both() {
    let dir = tempfile::tempdir().unwrap();
    let data = store(dir.path(), true, true);
    let (code, stdout) = apply(dir.path(), &data);
    let closed = dir.path().join("closed");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        all_kept(&data),
        Vec::<String>::new(),
        "deleted; stdout:\n{stdout}"
    );
    assert!(
        std::fs::symlink_metadata(data.join(format!("{MODULE}/v1.0.2.zip"))).is_ok(),
        "the link of the unreadable zip was deleted; stdout:\n{stdout}"
    );
    assert_eq!(code, Some(1), "stdout:\n{stdout}");
    for says in [
        "Registries skipped: 1",
        "registry `go`",
        "listing go/ failed",
        "Versions skipped:   1",
        "docker:app v1",
    ] {
        assert!(stdout.contains(says), "stdout lacks {says:?}:\n{stdout}");
    }
}

/// Control: the same store with every key readable and dated loses all of it, and the run is
/// clean.
#[test]
fn the_same_store_answering_is_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let data = store(dir.path(), false, false);
    let (code, stdout) = apply(dir.path(), &data);
    assert_eq!(
        all_kept(&data).len(),
        6,
        "kept something; stdout:\n{stdout}"
    );
    assert_eq!(code, Some(0), "stdout:\n{stdout}");
    assert!(stdout.contains("Registries skipped: 0"), "{stdout}");
    assert!(stdout.contains("Versions skipped:   0"), "{stdout}");
}

/// A version of unknown age alone, every listing answering: the Go versions go, the tag stays,
/// and the run is not clean either.
#[test]
fn an_unknown_age_alone_keeps_the_version_and_fails_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let data = store(dir.path(), false, true);
    let (code, stdout) = apply(dir.path(), &data);
    assert_eq!(
        all_kept(&data),
        vec![
            format!("{MODULE}/v1.0.1.info"),
            format!("{MODULE}/v1.0.1.mod"),
            format!("{MODULE}/v1.0.1.zip"),
            format!("{MODULE}/v1.0.2.info"),
            format!("{MODULE}/v1.0.2.mod"),
        ],
        "stdout:\n{stdout}"
    );
    assert_eq!(code, Some(1), "stdout:\n{stdout}");
    assert!(stdout.contains("Registries skipped: 0"), "{stdout}");
    assert!(stdout.contains("Versions skipped:   1"), "{stdout}");
    assert!(stdout.contains("docker:app v1"), "{stdout}");
}
