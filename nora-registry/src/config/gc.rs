// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Garbage collection configuration.

use serde::{Deserialize, Serialize};
use std::env;

/// Garbage collection configuration.
///
/// # Environment Variables
/// - `NORA_GC_ENABLED` — enable/disable background GC (default: false)
/// - `NORA_GC_INTERVAL` — interval in seconds between GC runs (default: 86400)
/// - `NORA_GC_DRY_RUN` — if true, only report orphans without deleting (default: false)
/// - `NORA_GC_PINNED_UNUSED_DAYS` — days a pinned rpm/deb repo state stays unused (default: 30, 0 = keep all)
/// - `NORA_GC_PINNED_KEEP_LAST` — pinned states that stay at any age (default: 10, 0 = keep all)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_gc_interval")]
    pub interval: u64,
    #[serde(default)]
    pub dry_run: bool,
    /// Don't delete an orphan whose backing file is younger than this many
    /// seconds. Protects blobs from an in-flight push whose referencing
    /// manifest has not been written yet (write-vs-GC race, #584). Set to 0
    /// only during a read-only maintenance window with no concurrent writes.
    #[serde(default = "default_gc_grace")]
    pub grace_secs: u64,
    /// Maximum bytes for proxy-cached artifacts (rpm/deb, Hugging Face files). When total proxy
    /// cache exceeds this cap, GC evicts the oldest files (by mtime) until
    /// usage is within budget. 0 = disabled (default). Env: `NORA_GC_PROXY_CACHE_MAX_BYTES`.
    #[serde(default)]
    pub proxy_cache_max_bytes: u64,
    /// A pinned state of a proxied rpm or deb repo that nobody has asked for in this many days
    /// is removed, with the index files only it names, unless it is one of the
    /// `pinned_keep_last` last used. 0 = nothing is removed. Env: `NORA_GC_PINNED_UNUSED_DAYS`.
    #[serde(default = "default_pinned_unused_days")]
    pub pinned_unused_days: u32,
    /// How many pinned states stay however long nobody asks for them: per rpm repo, and per
    /// `InRelease` path of a deb repo. 0 = nothing is removed. Env: `NORA_GC_PINNED_KEEP_LAST`.
    #[serde(default = "default_pinned_keep_last")]
    pub pinned_keep_last: u32,
}

fn default_pinned_unused_days() -> u32 {
    30
}

fn default_pinned_keep_last() -> u32 {
    10
}

fn default_gc_interval() -> u64 {
    86400 // 24 hours
}

fn default_gc_grace() -> u64 {
    // 7 days — matches docker-distribution's reference default. Must exceed the
    // slowest expected blob→manifest gap (large/resumed pushes of multi-GB
    // images over slow links). Lowering it risks the #584 race for heavy
    // pushes; the only cost of a high value is deferred orphan reclaim.
    604_800
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: 86400,
            dry_run: false,
            grace_secs: default_gc_grace(),
            proxy_cache_max_bytes: 0,
            pinned_unused_days: default_pinned_unused_days(),
            pinned_keep_last: default_pinned_keep_last(),
        }
    }
}

impl GcConfig {
    /// Apply environment variable overrides for GC config.
    pub(super) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_GC_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_GC_INTERVAL") {
            super::parse_env_warn("NORA_GC_INTERVAL", &val, &mut self.interval);
        }
        if let Ok(val) = env::var("NORA_GC_DRY_RUN") {
            self.dry_run = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_GC_GRACE") {
            super::parse_env_warn("NORA_GC_GRACE", &val, &mut self.grace_secs);
        }
        if let Ok(val) = env::var("NORA_GC_PROXY_CACHE_MAX_BYTES") {
            super::parse_env_warn(
                "NORA_GC_PROXY_CACHE_MAX_BYTES",
                &val,
                &mut self.proxy_cache_max_bytes,
            );
        }
        if let Ok(val) = env::var("NORA_GC_PINNED_UNUSED_DAYS") {
            super::parse_env_warn(
                "NORA_GC_PINNED_UNUSED_DAYS",
                &val,
                &mut self.pinned_unused_days,
            );
        }
        if let Ok(val) = env::var("NORA_GC_PINNED_KEEP_LAST") {
            super::parse_env_warn("NORA_GC_PINNED_KEEP_LAST", &val, &mut self.pinned_keep_last);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pinned_states_go_after_30_days_but_the_last_10_unless_set() {
        let _lock = crate::test_env::env_lock();
        let mut gc: GcConfig = toml::from_str("").unwrap();
        assert_eq!((gc.pinned_unused_days, gc.pinned_keep_last), (30, 10));
        let text = "pinned_unused_days = 7\npinned_keep_last = 0";
        let set: GcConfig = toml::from_str(text).unwrap();
        assert_eq!((set.pinned_unused_days, set.pinned_keep_last), (7, 0));

        std::env::set_var("NORA_GC_PINNED_UNUSED_DAYS", "0");
        std::env::set_var("NORA_GC_PINNED_KEEP_LAST", "3");
        gc.apply_env_overrides();
        std::env::remove_var("NORA_GC_PINNED_UNUSED_DAYS");
        std::env::remove_var("NORA_GC_PINNED_KEEP_LAST");
        assert_eq!((gc.pinned_unused_days, gc.pinned_keep_last), (0, 3));
    }
}
