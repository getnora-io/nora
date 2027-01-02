// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Migration between storage backends
//!
//! Supports migrating artifacts from one storage backend to another
//! (e.g., local filesystem to S3 or vice versa).

use crate::storage::Storage;
use indicatif::{ProgressBar, ProgressStyle};
use tracing::{info, warn};

/// Migration options
#[derive(Default)]
pub struct MigrateOptions {
    /// If true, show what would be migrated without copying
    pub dry_run: bool,
}

/// Migration statistics
#[derive(Debug, Default)]
pub struct MigrateStats {
    /// Total number of keys found
    pub total_keys: usize,
    /// Number of keys successfully migrated
    pub migrated: usize,
    /// Number of keys skipped (already exist in destination)
    pub skipped: usize,
    /// Number of keys that failed to migrate
    pub failed: usize,
    /// Total bytes transferred
    pub total_bytes: u64,
}

/// Migrate artifacts from source to destination storage
pub async fn migrate(
    from: &Storage,
    to: &Storage,
    options: MigrateOptions,
) -> Result<MigrateStats, String> {
    println!(
        "Migration: {} -> {}",
        from.backend_name(),
        to.backend_name()
    );

    if options.dry_run {
        println!("DRY RUN - no data will be copied");
    }

    // The whole source must be there: a missing store is not an empty one.
    from.require_present()
        .await
        .map_err(|e| format!("source storage: {}", e.operator_detail()))?;

    // List all keys from source
    println!("Scanning source storage...");
    let mut keys = from
        .list("")
        .await
        .map_err(|e| format!("failed to list source: {}", e.operator_detail()))?;
    // npm cache provenance (#1055) and first-seen times sit under internal prefixes that
    // list() hides; without them the destination refetches every owned-scope object from
    // its owner, every npm release age starts over, and a raw proxied path takes whatever
    // its upstream serves next.
    for prefix in crate::registry::INTERNAL_PREFIXES {
        keys.extend(
            from.list_internal(prefix)
                .await
                .map_err(|e| format!("failed to list source: {}", e.operator_detail()))?,
        );
    }

    if keys.is_empty() {
        println!("No artifacts found in source storage.");
        return Ok(MigrateStats::default());
    }

    println!("Found {} artifacts to migrate", keys.len());

    let pb = ProgressBar::new(keys.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
            )
            .expect("Invalid progress bar template")
            .progress_chars("#>-"),
    );

    let mut stats = MigrateStats {
        total_keys: keys.len(),
        ..Default::default()
    };

    for key in &keys {
        // Check if already exists in destination
        if to.stat(key).await.is_some() {
            stats.skipped += 1;
            pb.inc(1);
            continue;
        }

        if options.dry_run {
            // Just count what would be migrated
            if let Some(meta) = from.stat(key).await {
                stats.total_bytes += meta.size;
            }
            stats.migrated += 1;
            pb.inc(1);
            continue;
        }

        // Fetch from source
        match from.get_annotated(key).await {
            Ok((data, annotations)) => {
                // Write to destination
                match to.put_annotated(key, &data, &annotations).await {
                    Ok(()) => {
                        stats.migrated += 1;
                        stats.total_bytes += data.len() as u64;
                    }
                    Err(e) => {
                        warn!("Failed to write {}: {}", key, e);
                        stats.failed += 1;
                    }
                }
            }
            Err(e) => {
                warn!("Failed to read {}: {}", key, e);
                stats.failed += 1;
            }
        }

        pb.inc(1);
    }

    pb.finish_with_message("Migration complete");

    println!();
    println!("Migration summary:");
    println!("  Total artifacts: {}", stats.total_keys);
    println!("  Migrated: {}", stats.migrated);
    println!("  Skipped (already exists): {}", stats.skipped);
    println!("  Failed: {}", stats.failed);
    println!("  Total bytes: {} KB", stats.total_bytes / 1024);

    if stats.failed > 0 {
        warn!("{} artifacts failed to migrate", stats.failed);
    }

    if options.dry_run {
        info!("Dry run complete. Re-run without --dry-run to perform actual migration.");
    }

    Ok(stats)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_migrate_local_to_local() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let src = Storage::new_local(src_dir.path().to_str().unwrap());
        let dst = Storage::new_local(dst_dir.path().to_str().unwrap());

        // Add test data to source
        src.put("test/file1", b"data1").await.unwrap();
        src.put("test/file2", b"data2").await.unwrap();

        let stats = migrate(&src, &dst, MigrateOptions::default())
            .await
            .unwrap();

        assert_eq!(stats.migrated, 2);
        assert_eq!(stats.failed, 0);
        assert_eq!(stats.skipped, 0);

        // Verify destination has the files
        assert!(dst.get("test/file1").await.is_ok());
        assert!(dst.get("test/file2").await.is_ok());
    }

    /// npm cache provenance (#1055) is hidden from list() but migrates with its object.
    #[tokio::test]
    async fn test_migrate_carries_npm_provenance() {
        use crate::registry::npm::origin_key;
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let src = Storage::new_local(src_dir.path().to_str().unwrap());
        let dst = Storage::new_local(dst_dir.path().to_str().unwrap());
        let key = "npm/@vendor/a/metadata.json";
        src.put(key, b"{}").await.unwrap();
        src.put(&origin_key(key), b"npm:https://owner.example\nrecord")
            .await
            .unwrap();

        let stats = migrate(&src, &dst, MigrateOptions::default())
            .await
            .unwrap();

        assert_eq!(stats.migrated, 2);
        assert_eq!(
            &dst.get(&origin_key(key)).await.unwrap()[..],
            b"npm:https://owner.example\nrecord"
        );
        assert_eq!(dst.pin(key).await, src.pin(key).await);
    }

    /// npm first-seen times are hidden from list() too, and migrate with the packument.
    #[tokio::test]
    async fn test_migrate_carries_npm_first_seen() {
        use crate::registry::npm::first_seen_key;
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let src = Storage::new_local(src_dir.path().to_str().unwrap());
        let dst = Storage::new_local(dst_dir.path().to_str().unwrap());
        let key = "npm/a/metadata.json";
        src.put(key, b"{}").await.unwrap();
        src.put(&first_seen_key(key), br#"{"1.0.0":1700000000}"#)
            .await
            .unwrap();

        let stats = migrate(&src, &dst, MigrateOptions::default())
            .await
            .unwrap();

        assert_eq!(stats.migrated, 2);
        assert_eq!(
            &dst.get(&first_seen_key(key)).await.unwrap()[..],
            br#"{"1.0.0":1700000000}"#
        );
    }

    #[tokio::test]
    async fn a_migration_carries_the_annotations_between_each_pair_of_backends() {
        use crate::annotations::Annotations;
        use crate::test_helpers::storage_on_each_backend;
        let dir = TempDir::new().unwrap();
        let annotations = Annotations::from_stored([("commit", "abc"), ("build-id", "42")]);
        for (from, source) in storage_on_each_backend(&dir.path().join("source")) {
            source
                .put_annotated("raw/a/1.bin", b"release", &annotations)
                .await
                .unwrap();
            source.put("raw/a/plain.bin", b"plain").await.unwrap();

            for (to, target) in storage_on_each_backend(&dir.path().join(from)) {
                let stats = migrate(&source, &target, MigrateOptions::default())
                    .await
                    .unwrap();
                assert_eq!((stats.migrated, stats.failed), (2, 0), "{from} to {to}");
                for key in ["raw/a/1.bin", "raw/a/plain.bin"] {
                    let record = target.pin_record(key).await;
                    assert!(record.is_some(), "{from} to {to}: {key}");
                    assert_eq!(
                        record,
                        source.pin_record(key).await,
                        "{from} to {to}: {key}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn test_migrate_skips_existing() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let src = Storage::new_local(src_dir.path().to_str().unwrap());
        let dst = Storage::new_local(dst_dir.path().to_str().unwrap());

        // Add same file to both
        src.put("test/file", b"source").await.unwrap();
        dst.put("test/file", b"destination").await.unwrap();

        let stats = migrate(&src, &dst, MigrateOptions::default())
            .await
            .unwrap();

        assert_eq!(stats.migrated, 0);
        assert_eq!(stats.skipped, 1);

        // Destination should still have original content
        let data = dst.get("test/file").await.unwrap();
        assert_eq!(&*data, b"destination");
    }

    #[tokio::test]
    async fn test_migrate_dry_run() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let src = Storage::new_local(src_dir.path().to_str().unwrap());
        let dst = Storage::new_local(dst_dir.path().to_str().unwrap());

        src.put("test/file", b"data").await.unwrap();

        let stats = migrate(&src, &dst, MigrateOptions { dry_run: true })
            .await
            .unwrap();

        assert_eq!(stats.migrated, 1);

        // Destination should be empty (dry run)
        assert!(dst.get("test/file").await.is_err());
    }

    #[tokio::test]
    async fn test_migrate_empty_source() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let src = Storage::new_local(src_dir.path().to_str().unwrap());
        let dst = Storage::new_local(dst_dir.path().to_str().unwrap());

        let stats = migrate(&src, &dst, MigrateOptions::default())
            .await
            .unwrap();

        assert_eq!(stats.total_keys, 0);
        assert_eq!(stats.migrated, 0);
    }
}
