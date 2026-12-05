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
