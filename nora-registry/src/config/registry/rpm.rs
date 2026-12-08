// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::RepoProxyEntry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpmConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Largest package in bytes, published or proxied: a proxied package above it is answered
    /// 413 and not stored.
    #[serde(default = "default_rpm_max_file_size")]
    pub max_file_size: u64,
    /// Changelog entries per package kept in other.xml (createrepo_c default: 10).
    #[serde(default = "default_rpm_changelog_limit")]
    pub changelog_limit: usize,
    /// Pull-through repos: local repo name → upstream yum repo URL. A repo
    /// listed here is read-only (no publish/delete/reindex); upstream metadata
    /// is served verbatim under `metadata_ttl`, packages are cached forever.
    #[serde(default)]
    pub proxies: BTreeMap<String, RepoProxyEntry>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Staleness window (seconds) for upstream metadata (everything that is
    /// not a `.rpm`/`.drpm`); a non-positive value revalidates every pull.
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and that upstream is not asked again until then (#1325): the client reads a rate limit,
    /// not a missing file, and the window and the breaker are each configured upstream's, not
    /// the format's. `false` answers as 1.4.14 did: `404`, and one breaker for every
    /// pull-through repo of the format.
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

fn default_rpm_max_file_size() -> u64 {
    1_073_741_824 // 1GiB — kernel/driver RPMs routinely exceed 100MB
}

fn default_rpm_changelog_limit() -> usize {
    10
}

impl Default for RpmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_file_size: default_rpm_max_file_size(),
            changelog_limit: default_rpm_changelog_limit(),
            proxies: BTreeMap::new(),
            proxy_timeout: 30,
            metadata_ttl: 300,
            upstream_429_retryable: true,
        }
    }
}

impl RpmConfig {
    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_RPM_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_RPM_MAX_FILE_SIZE") {
            super::super::parse_env_warn("NORA_RPM_MAX_FILE_SIZE", &val, &mut self.max_file_size);
        }
        if let Ok(val) = env::var("NORA_RPM_CHANGELOG_LIMIT") {
            super::super::parse_env_warn(
                "NORA_RPM_CHANGELOG_LIMIT",
                &val,
                &mut self.changelog_limit,
            );
        }
        if let Ok(val) = env::var("NORA_RPM_PROXIES") {
            self.proxies = super::parse_repo_proxies_env(&val);
        }
        if let Ok(val) = env::var("NORA_RPM_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_RPM_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_RPM_METADATA_TTL") {
            super::super::parse_env_warn("NORA_RPM_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_RPM_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
