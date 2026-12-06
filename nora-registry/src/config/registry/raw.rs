// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::RepoProxyEntry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawConfig {
    #[serde(default = "default_raw_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_file_size")]
    pub max_file_size: u64,
    #[serde(default = "default_raw_cache_control")]
    pub cache_control: String,
    /// Pull-through upstreams: path prefix (the first segment after `/raw/`) → upstream base
    /// URL. Uploads under a prefix are refused.
    #[serde(default)]
    pub proxies: BTreeMap<String, RepoProxyEntry>,
    /// Seconds one upstream download may take, the body included.
    #[serde(default = "default_raw_proxy_timeout")]
    pub proxy_timeout: u64,
    /// Seconds a check of a stored file waits for the upstream headers (`proxy_timeout`, if
    /// lower) before the stored copy is served stale. A changed file's body keeps
    /// `proxy_timeout`.
    #[serde(default = "default_raw_revalidate_timeout")]
    pub revalidate_timeout: u64,
}

fn default_raw_enabled() -> bool {
    true
}

fn default_max_file_size() -> u64 {
    104_857_600 // 100MB
}

fn default_raw_cache_control() -> String {
    "no-cache".to_string()
}

fn default_raw_proxy_timeout() -> u64 {
    120
}

fn default_raw_revalidate_timeout() -> u64 {
    5
}

impl Default for RawConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_file_size: 104_857_600,
            cache_control: default_raw_cache_control(),
            proxies: BTreeMap::new(),
            proxy_timeout: default_raw_proxy_timeout(),
            revalidate_timeout: default_raw_revalidate_timeout(),
        }
    }
}

impl RawConfig {
    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_RAW_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_RAW_MAX_FILE_SIZE") {
            super::super::parse_env_warn("NORA_RAW_MAX_FILE_SIZE", &val, &mut self.max_file_size);
        }
        if let Ok(val) = env::var("NORA_RAW_CACHE_CONTROL") {
            self.cache_control = val;
        }
        if let Ok(val) = env::var("NORA_RAW_PROXIES") {
            self.proxies = super::parse_repo_proxies_env(&val);
        }
        if let Ok(val) = env::var("NORA_RAW_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_RAW_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_RAW_REVALIDATE_TIMEOUT") {
            super::super::parse_env_warn(
                "NORA_RAW_REVALIDATE_TIMEOUT",
                &val,
                &mut self.revalidate_timeout,
            );
        }
    }

    /// Each `[raw.proxies]` key that is not one path segment a request can reach: empty, not
    /// ASCII, holding `/`, starting with `.`, or `-` (the segment of `/raw/-/reindex`).
    pub(in crate::config) fn proxies_problems(&self) -> Vec<String> {
        self.proxies
            .keys()
            .filter(|prefix| {
                prefix.is_empty()
                    || !prefix.is_ascii()
                    || prefix.contains('/')
                    || prefix.starts_with('.')
                    || prefix.as_str() == "-"
            })
            .map(|prefix| {
                format!(
                    "raw.proxies key {prefix:?} is not a path prefix: it must be one non-empty ASCII \
                     path segment, without '/', not starting with '.', and not '-'"
                )
            })
            .collect()
    }
}
