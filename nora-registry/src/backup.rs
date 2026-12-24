// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Backup and restore functionality for Nora
//!
//! Exports all artifacts to a tar.gz file and restores from backups.

use crate::datetime::UtcTime;
use crate::storage::Storage;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use tar::{Archive, Builder, Header};

/// Backup metadata stored in metadata.json
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub version: String,
    pub created_at: UtcTime,
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub storage_backend: String,
}

/// Statistics returned after backup
#[derive(Debug)]
pub struct BackupStats {
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub output_size: u64,
}

/// Statistics returned after restore
#[derive(Debug)]
pub struct RestoreStats {
    pub artifact_count: usize,
    pub total_bytes: u64,
}

/// Create a backup of all artifacts to a tar.gz file
pub async fn create_backup(storage: &Storage, output: &Path) -> Result<BackupStats, String> {
    println!("Creating backup to: {}", output.display());
    println!("Storage backend: {}", storage.backend_name());

    // The whole store must be there: a missing one is not an empty one, and an archive of it
    // would replace the last good one with nothing.
    storage
        .require_present()
        .await
        .map_err(|e| format!("storage: {}", e.operator_detail()))?;

    // List all keys
    println!("Scanning storage...");
    let mut keys = crate::registry::keys_as_read(storage, "")
        .await
        .map_err(|e| format!("storage list failed: {}", e.operator_detail()))?;

    keys.sort_unstable();

    keys.dedup();

    // npm cache provenance (#1055) and first-seen times sit under internal prefixes that
    // list() hides. Without them a restored owned scope is not trusted — refetched from
    // its owner, and served by no one while that owner is down — and every npm release
    // age starts over. Without the recorded sha-256 of the raw proxied paths a restored
    // proxy stores whatever its upstream serves next.
    for prefix in crate::registry::INTERNAL_PREFIXES {
        keys.extend(
            storage
                .list_internal_as_read(prefix)
                .await
                .map_err(|e| format!("storage list failed: {}", e.operator_detail()))?,
        );
    }

    if keys.is_empty() {
        println!("No artifacts found in storage. Creating empty backup.");
    } else {
        println!("Found {} artifacts", keys.len());
    }

    // Write to a sibling temp file, then fsync + atomically rename, so a crash
    // mid-write leaves the previous backup (or nothing) intact — never a truncated
    // archive at the real path. `output_size > 0` is the only success signal and is
    // true for a truncated file too, so a partial archive at `output` reads as valid.
    let tmp_output = {
        let mut p = output.as_os_str().to_owned();
        p.push(".tmp");
        PathBuf::from(p)
    };
    let file =
        File::create(&tmp_output).map_err(|e| format!("Failed to create output file: {}", e))?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut archive = Builder::new(encoder);

    // Progress bar
    let pb = ProgressBar::new(keys.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
            )
            .expect("Invalid progress template")
            .progress_chars("#>-"),
    );

    let mut total_bytes: u64 = 0;
    let mut artifact_count = 0;

    for key in &keys {
        // Get file data
        let data = match storage.get(key).await {
            Ok(data) => data,
            Err(e) => {
                pb.println(format!("Warning: Failed to read {}: {}", key, e));
                continue;
            }
        };

        // Create tar header
        let mut header = Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
        header.set_cksum();

        // Add to archive
        archive
            .append_data(&mut header, key, &*data)
            .map_err(|e| format!("Failed to add {} to archive: {}", key, e))?;

        total_bytes += data.len() as u64;
        artifact_count += 1;
        pb.inc(1);
    }

    // Add metadata.json
    let metadata = BackupMetadata {
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: UtcTime::now(),
        artifact_count,
        total_bytes,
        storage_backend: storage.backend_name().to_string(),
    };

    let metadata_json = serde_json::to_vec_pretty(&metadata)
        .map_err(|e| format!("Failed to serialize metadata: {}", e))?;

    let mut header = Header::new_gnu();
    header.set_size(metadata_json.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    header.set_cksum();

    archive
        .append_data(&mut header, "metadata.json", metadata_json.as_slice())
        .map_err(|e| format!("Failed to add metadata.json: {}", e))?;

    // Finish archive
    let encoder = archive
        .into_inner()
        .map_err(|e| format!("Failed to finish archive: {}", e))?;
    let file = encoder
        .finish()
        .map_err(|e| format!("Failed to finish compression: {}", e))?;
    // Durability + atomic publish: fsync the archive bytes, rename into place, then
    // fsync the parent directory so the rename itself survives power-loss.
    file.sync_all()
        .map_err(|e| format!("Failed to fsync backup archive: {}", e))?;
    drop(file);
    std::fs::rename(&tmp_output, output)
        .map_err(|e| format!("Failed to publish backup archive: {}", e))?;
    {
        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }

    pb.finish_with_message("Backup complete");

    // Get output file size
    let output_size = std::fs::metadata(output).map(|m| m.len()).unwrap_or(0);

    let stats = BackupStats {
        artifact_count,
        total_bytes,
        output_size,
    };

    println!();
    println!("Backup complete:");
    println!("  Artifacts: {}", stats.artifact_count);
    println!("  Total data: {} bytes", stats.total_bytes);
    println!("  Backup file: {} bytes", stats.output_size);
    println!(
        "  Compression ratio: {:.1}%",
        if stats.total_bytes > 0 {
            (stats.output_size as f64 / stats.total_bytes as f64) * 100.0
        } else {
            100.0
        }
    );

    Ok(stats)
}

/// Restore artifacts from a backup file
pub async fn restore_backup(storage: &Storage, input: &Path) -> Result<RestoreStats, String> {
    println!("Restoring from: {}", input.display());
    println!("Storage backend: {}", storage.backend_name());

    // Open backup file
    let file = File::open(input).map_err(|e| format!("Failed to open backup file: {}", e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    // First pass: count entries and read metadata
    let file = File::open(input).map_err(|e| format!("Failed to open backup file: {}", e))?;
    let decoder = GzDecoder::new(file);
    let mut archive_count = Archive::new(decoder);

    let mut entry_count = 0;
    let mut metadata: Option<BackupMetadata> = None;

    for entry in archive_count
        .entries()
        .map_err(|e| format!("Failed to read archive: {}", e))?
    {
        let mut entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("Failed to read path: {}", e))?
            .to_string_lossy()
            .to_string();

        if path == "metadata.json" {
            let mut data = Vec::new();
            entry
                .read_to_end(&mut data)
                .map_err(|e| format!("Failed to read metadata: {}", e))?;
            metadata = serde_json::from_slice(&data).ok();
        } else {
            entry_count += 1;
        }
    }

    if let Some(ref meta) = metadata {
        println!("Backup info:");
        println!("  Version: {}", meta.version);
        println!("  Created: {}", meta.created_at);
        println!("  Artifacts: {}", meta.artifact_count);
        println!("  Original size: {} bytes", meta.total_bytes);
        println!();
    }

    // Progress bar
    let pb = ProgressBar::new(entry_count as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
            )
            .expect("Invalid progress template")
            .progress_chars("#>-"),
    );

    let mut total_bytes: u64 = 0;
    let mut artifact_count = 0;

    // Second pass: restore files
    for entry in archive
        .entries()
        .map_err(|e| format!("Failed to read archive: {}", e))?
    {
        let mut entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("Failed to read path: {}", e))?
            .to_string_lossy()
            .to_string();

        // Skip metadata file
        if path == "metadata.json" {
            continue;
        }

        // Read data
        let mut data = Vec::new();
        entry
            .read_to_end(&mut data)
            .map_err(|e| format!("Failed to read {}: {}", path, e))?;

        // Put to storage
        storage
            .put(&path, &data)
            .await
            .map_err(|e| format!("Failed to store {}: {}", path, e))?;

        total_bytes += data.len() as u64;
        artifact_count += 1;
        pb.inc(1);
    }

    pb.finish_with_message("Restore complete");

    let stats = RestoreStats {
        artifact_count,
        total_bytes,
    };

    println!();
    println!("Restore complete:");
    println!("  Artifacts: {}", stats.artifact_count);
    println!("  Total data: {} bytes", stats.total_bytes);

    Ok(stats)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_backup_metadata_serialization() {
        let meta = BackupMetadata {
            version: "0.3.0".to_string(),
            created_at: UtcTime::now(),
            artifact_count: 42,
            total_bytes: 1024000,
            storage_backend: "local".to_string(),
        };
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("\"version\":\"0.3.0\""));
        assert!(json.contains("\"artifact_count\":42"));
        assert!(json.contains("\"storage_backend\":\"local\""));
    }

    #[test]
    fn test_backup_metadata_deserialization() {
        let json = r#"{
            "version": "0.3.0",
            "created_at": "2026-01-01T00:00:00Z",
            "artifact_count": 10,
            "total_bytes": 5000,
            "storage_backend": "s3"
        }"#;
        let meta: BackupMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.version, "0.3.0");
        assert_eq!(meta.artifact_count, 10);
        assert_eq!(meta.total_bytes, 5000);
        assert_eq!(meta.storage_backend, "s3");
    }

    #[test]
    fn test_backup_metadata_roundtrip() {
        let meta = BackupMetadata {
            version: "1.0.0".to_string(),
            created_at: UtcTime::now(),
            artifact_count: 100,
            total_bytes: 999999,
            storage_backend: "local".to_string(),
        };
        let json = serde_json::to_value(&meta).unwrap();
        let restored: BackupMetadata = serde_json::from_value(json).unwrap();
        assert_eq!(meta.version, restored.version);
        assert_eq!(meta.artifact_count, restored.artifact_count);
        assert_eq!(meta.total_bytes, restored.total_bytes);
    }

    #[tokio::test]
    async fn test_create_backup_empty_storage() {
        let dir = tempfile::tempdir().unwrap();
        // An empty store is one that is there with nothing in it: a missing store directory
        // is refused (the test backup_and_migrate_refuse_a_store_that_is_not_there).
        std::fs::create_dir(dir.path().join("data")).unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let output = dir.path().join("backup.tar.gz");

        let stats = create_backup(&storage, &output).await.unwrap();
        assert_eq!(stats.artifact_count, 0);
        assert_eq!(stats.total_bytes, 0);
        assert!(output.exists());
        assert!(stats.output_size > 0); // at least metadata.json
    }

    /// A backup archive is outside input: an entry naming the local staging
    /// directory must not be restored into it, where the next start would delete it
    /// as a dead instance's write. The key is refused up front, by validation.
    #[tokio::test]
    async fn restore_refuses_an_entry_in_the_staging_directory() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("crafted.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            let body = b"planted";
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, ".nora-staging/0b1c/17.tmp", &body[..])
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());

        let err = restore_backup(&storage, &archive_path)
            .await
            .expect_err("an entry in the staging directory must be refused");
        assert!(
            err.contains("Reserved path"),
            "refused for another reason: {err}"
        );
        assert!(!root.join(".nora-staging/0b1c/17.tmp").exists());
    }

    #[tokio::test]
    async fn test_backup_restore_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Put some test data
        storage
            .put("maven/com/example/1.0/test.jar", b"test-content")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:abc123", b"blob-data")
            .await
            .unwrap();

        // Create backup
        let backup_file = dir.path().join("backup.tar.gz");
        let backup_stats = create_backup(&storage, &backup_file).await.unwrap();
        assert_eq!(backup_stats.artifact_count, 2);

        // Restore to different storage
        let restore_storage = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        let restore_stats = restore_backup(&restore_storage, &backup_file)
            .await
            .unwrap();
        assert_eq!(restore_stats.artifact_count, 2);

        // Verify data
        let data = restore_storage
            .get("maven/com/example/1.0/test.jar")
            .await
            .unwrap();
        assert_eq!(&data[..], b"test-content");
    }

    /// npm cache provenance (#1055) is hidden from list() but must survive a backup,
    /// with the restored object's pin still equal to the one the record was bound to.
    #[tokio::test]
    async fn test_backup_restore_carries_npm_provenance() {
        use crate::registry::npm::origin_key;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = "npm/@vendor/a/tarballs/a-1.0.0.tgz";
        storage.put(key, b"owner-tgz").await.unwrap();
        storage
            .put(&origin_key(key), b"npm:https://owner.example\nrecord")
            .await
            .unwrap();

        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        restore_backup(&restored, &backup_file).await.unwrap();

        assert_eq!(
            &restored.get(&origin_key(key)).await.unwrap()[..],
            b"npm:https://owner.example\nrecord"
        );
        assert_eq!(restored.pin(key).await, storage.pin(key).await);
        assert!(restored.pin(key).await.is_some());
    }

    /// npm first-seen times are hidden from list() too, and survive a backup.
    #[tokio::test]
    async fn test_backup_restore_carries_npm_first_seen() {
        use crate::registry::npm::first_seen_key;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = "npm/a/metadata.json";
        storage.put(key, b"{}").await.unwrap();
        storage
            .put(&first_seen_key(key), br#"{"1.0.0":1700000000}"#)
            .await
            .unwrap();

        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        restore_backup(&restored, &backup_file).await.unwrap();

        assert_eq!(
            &restored.get(&first_seen_key(key)).await.unwrap()[..],
            br#"{"1.0.0":1700000000}"#
        );
    }

    #[tokio::test]
    async fn a_backup_carries_the_recorded_sha256_of_a_raw_proxied_path() {
        use crate::registry::raw::pin_record_key;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        storage
            .put(&pin_record_key("up/tool.zip"), b"ab12")
            .await
            .unwrap();

        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        restore_backup(&restored, &backup_file).await.unwrap();

        assert_eq!(
            &restored.get(&pin_record_key("up/tool.zip")).await.unwrap()[..],
            b"ab12"
        );
    }

    #[tokio::test]
    async fn test_backup_omits_signing_key() {
        // A backup tar must never carry the repository signing key: it would ship at
        // 0644 (mode-widened from the on-disk 0600) and restore/migrate would expose
        // it (plaintext S3 object on migrate). #891-class: the unit test guarded key
        // creation mode, not the export path. Regression guard.
        use flate2::read::GzDecoder;
        use std::fs::File;
        use tar::Archive;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());

        storage
            .put("maven/com/example/1.0/test.jar", b"artifact")
            .await
            .unwrap();
        // Signing key under the storage root, as main.rs places it by default.
        std::fs::create_dir_all(root.join(".signing")).unwrap();
        std::fs::write(root.join(".signing/nora.key"), b"SECRET-SIGNING-KEY").unwrap();

        let output = dir.path().join("backup.tar.gz");
        let stats = create_backup(&storage, &output).await.unwrap();

        // Only the real artifact is backed up, not the key.
        assert_eq!(
            stats.artifact_count, 1,
            "signing key must not be counted or backed up as an artifact"
        );

        let f = File::open(&output).unwrap();
        let mut archive = Archive::new(GzDecoder::new(f));
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.path().ok().map(|p| p.to_string_lossy().into_owned()))
            .collect();
        assert!(
            !names.iter().any(|n| n.contains(".signing")),
            "backup tar must not contain the signing key: {names:?}"
        );
        assert!(
            names.iter().any(|n| n.contains("test.jar")),
            "backup tar must contain the real artifact: {names:?}"
        );
    }

    async fn object_store_with(keys: &[&str]) -> Storage {
        let storage = Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));

        for key in keys {
            storage.put(key, key.as_bytes()).await.unwrap();
        }

        storage
    }

    async fn archived(storage: &Storage) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();

        let output = dir.path().join("backup.tar.gz");

        create_backup(storage, &output).await.unwrap();

        let mut archive = Archive::new(GzDecoder::new(File::open(&output).unwrap()));

        let mut names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().to_str().unwrap().to_string())
            .filter(|name| name != "metadata.json")
            .collect();

        names.sort_unstable();

        names
    }

    const ENCODED_KEYS: [&str; 2] = ["rpm/hosted/pkg-1.0^git1.rpm", "rpm/hosted/pkg-1.0~rc1.rpm"];

    #[tokio::test]
    async fn a_backup_has_the_objects_whose_names_the_store_encodes() {
        let storage = object_store_with(&ENCODED_KEYS).await;

        assert_eq!(archived(&storage).await, ENCODED_KEYS);
    }

    #[tokio::test]
    async fn a_backup_has_the_internal_records_whose_names_the_store_encodes() {
        let record = format!(
            "{}composer/p2/vendor/pkg~dev.json",
            crate::registry::npm::FIRST_SEEN_PREFIX
        );

        let storage = object_store_with(&[&record]).await;

        assert_eq!(archived(&storage).await, [record]);
    }

    #[tokio::test]
    async fn a_backup_has_an_object_of_the_old_key_form_one_time() {
        let keys = [
            "npm/@scope/pkg/tarballs/pkg-2.0.0.tgz",
            "npm/_at_scope/pkg/tarballs/pkg-1.0.0.tgz",
            "npm/_at_scope/pkg/tarballs/pkg-2.0.0.tgz",
        ];

        let storage = object_store_with(&keys).await;

        assert_eq!(archived(&storage).await, keys);
    }

    #[tokio::test]
    async fn a_backup_has_one_entry_for_two_objects_that_read_as_one_key() {
        let object = crate::storage::ObjectStorage::in_memory();

        let foreign = object_store::path::Path::parse("raw/a~b").unwrap();

        object
            .store()
            .put_opts(&foreign, "foreign".into(), Default::default())
            .await
            .unwrap();

        let storage = Storage::from_backend(std::sync::Arc::new(object));

        storage.put("raw/a~b", b"written").await.unwrap();

        assert_eq!(archived(&storage).await, ["raw/a~b"]);
    }

    #[tokio::test]
    async fn a_restore_writes_an_encoded_name_under_the_key_it_had() {
        let source = object_store_with(&ENCODED_KEYS).await;

        let dir = tempfile::tempdir().unwrap();

        let output = dir.path().join("backup.tar.gz");

        create_backup(&source, &output).await.unwrap();

        let restored = object_store_with(&[]).await;

        restore_backup(&restored, &output).await.unwrap();

        let mut read = Vec::new();

        for key in ENCODED_KEYS {
            read.push(restored.get(key).await.ok());
        }

        assert_eq!(read, ENCODED_KEYS.map(|key| Some(key.into())));
    }
}
