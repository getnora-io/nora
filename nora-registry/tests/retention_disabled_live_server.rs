// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! `NORA_RETENTION_ENABLED=false` turns the retention schedule off whatever the config file
//! says: a server started with a rule that would delete a stored tag leaves it alone. This is
//! how an operator keeps an older binary from deleting while rolling back, so it is tested on
//! the shipped binary, with a control run that does delete.
//!
//! The boot cleanup cycle runs retention before GC; GC runs as a dry run here, and its line in
//! the log tells that the cycle is over.

mod common;

use std::path::Path;

/// The tag the rule would delete: written ten days ago, the rule keeps one day.
const TAG: &str = "docker/app/manifests/old.json";

/// The start of the line GC logs at the end of its boot pass, complete or not.
const GC_DONE: &str = "GC scheduler: dry run ";

/// Starts a server on a store holding `TAG` with `retention_enabled` as the environment says,
/// waits for the boot cleanup cycle to end, and tells whether the tag is still stored.
fn tag_survives_boot(retention_enabled: &str) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let tag = data.join(TAG);
    std::fs::create_dir_all(tag.parent().unwrap()).unwrap();
    std::fs::write(&tag, br#"{"schemaVersion":2}"#).unwrap();
    let then = std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 86400);
    std::fs::File::options()
        .write(true)
        .open(&tag)
        .unwrap()
        .set_modified(then)
        .unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[retention]\nenabled = true\n\n[[retention.rules]]\nregistry = \"docker\"\nolder_than_days = 1\n",
    )
    .unwrap();
    let envs = [
        ("NORA_STORAGE_PATH", data.to_str().unwrap()),
        ("NORA_RETENTION_ENABLED", retention_enabled),
        ("NORA_GC_ENABLED", "true"),
        ("NORA_GC_DRY_RUN", "true"),
    ];
    let mut nora = match common::start(dir.path(), &envs) {
        common::Started::Serving(nora) => nora,
        common::Started::Exited(code, stderr) => panic!("exited with {code:?}: {stderr}"),
    };
    let log = nora.until(|log| log.contains(GC_DONE));
    assert!(
        log.is_some(),
        "the boot cleanup cycle did not end: {}",
        nora.log()
    );
    exists(&tag)
}

fn exists(path: &Path) -> bool {
    path.try_exists().unwrap()
}

#[test]
fn retention_disabled_by_the_environment_deletes_nothing() {
    assert!(
        tag_survives_boot("false"),
        "NORA_RETENTION_ENABLED=false, and the boot pass deleted the tag"
    );
}

/// Control: the same server with retention on deletes the tag at boot, so the run above
/// keeps it because retention is off, not because the rule deletes nothing.
#[test]
fn retention_enabled_deletes_the_tag_at_boot() {
    assert!(
        !tag_survives_boot("true"),
        "NORA_RETENTION_ENABLED=true, and the boot pass kept a tag the rule deletes"
    );
}
