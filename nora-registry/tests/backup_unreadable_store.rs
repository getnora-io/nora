//! `nora backup` of a store it cannot read in full fails: non-zero exit, the directory and what to
//! do in its output (the commands log to stdout), and the archive from before left as it was (P1).

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn backup_of_a_store_with_an_unreadable_directory_fails_and_says_which() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("data");
    std::fs::create_dir_all(store.join("raw")).unwrap();
    std::fs::write(store.join("raw/a.txt"), b"a").unwrap();
    let lost = store.join("lost+found");
    std::fs::create_dir(&lost).unwrap();
    let out = dir.path().join("backup.tar.gz");
    std::fs::write(&out, b"the archive from before").unwrap();

    std::fs::set_permissions(&lost, std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = std::fs::read_dir(&lost).is_err();
    let run = Command::new(env!("CARGO_BIN_EXE_nora"))
        .arg("backup")
        .arg("--output")
        .arg(&out)
        .env("NORA_STORAGE_PATH", &store)
        // No config.toml there: the defaults, a local store at NORA_STORAGE_PATH.
        .current_dir(dir.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    std::fs::set_permissions(&lost, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        unreadable,
        "precondition: a directory at mode 000 is readable — the test runs as root"
    );

    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        !run.status.success(),
        "exit {:?}; output: {output}",
        run.status
    );
    assert!(output.contains("Backup failed"), "output: {output}");
    assert!(output.contains("lost+found"), "output: {output}");
    assert!(output.contains("subdirectory"), "output: {output}");
    assert_eq!(std::fs::read(&out).unwrap(), b"the archive from before");
}
