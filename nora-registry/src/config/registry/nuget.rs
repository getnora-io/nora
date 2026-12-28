// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NugetConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default = "default_nuget_proxy",
        deserialize_with = "super::super::deserialize_upstream"
    )]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing)]
    pub proxy_auth: Option<ProtectedString>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    #[serde(default = "default_nuget_metadata_timeout")]
    pub metadata_proxy_timeout: u64,
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    #[serde(default = "super::super::default_true")]
    pub serve_stale: bool,
    /// Revalidate stale metadata with a conditional request (`If-None-Match` /
    /// `If-Modified-Since`) instead of always re-downloading the full body.
    /// Fail-open: any error falls back to a full fetch. nuget.org returns
    /// validators (ETag + Last-Modified) on both the flat-container version list
    /// and the registration index, so a 304 avoids the download.
    #[serde(default = "super::super::default_true")]
    pub revalidate: bool,
    #[serde(default = "default_nuget_search")]
    pub search_service: String,
    #[serde(default = "default_nuget_autocomplete")]
    pub autocomplete: String,
    /// Package ids NORA hosts (#1210), as patterns like `curation.internal_namespaces`
    /// (`corp.**`, `corp*`, an exact id), case-insensitive. Such an id is NORA's own before
    /// anything of it is stored: no upstream is asked for it, by downloads, metadata, search or
    /// autocomplete. Read at startup only: a SIGHUP does not change it.
    #[serde(default)]
    pub hosted_ids: Vec<String>,
    /// Accept `dotnet nuget push` of a new version of a hosted id (#1210). Off by default; it
    /// needs `auth.enabled` (NORA does not start with it on and authentication off), and a store
    /// whose create-if-absent holds (local, AWS S3, Google Cloud Storage): on any other store push
    /// stays off and the reason is logged at startup.
    #[serde(default)]
    pub push: bool,
    /// What one push may take (`[nuget.push_limits]`).
    #[serde(default)]
    pub push_limits: PushLimits,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and that upstream is not asked again until then (#1325): dotnet retries a `429` and gives
    /// up on a `404`. Covers the `.nupkg` and `.nuspec` downloads and the registration read for
    /// a release date before a download. `false` answers `404`, as 1.4.14 did.
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

/// What one NuGet push may take: its size, its time, and how many run at once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushLimits {
    /// The largest .nupkg a push stores, in bytes. A larger one is answered 413.
    #[serde(default = "default_push_max_size")]
    pub max_size: u64,
    /// Seconds a push may send nothing before it is answered 408 and its slot freed.
    #[serde(default = "default_push_idle_timeout")]
    pub idle_timeout: u64,
    /// Seconds a push may take to send its whole package before it is answered 408.
    #[serde(default = "default_push_deadline")]
    pub deadline: u64,
    /// Pushes received at once; one more is answered 503 with `Retry-After`.
    #[serde(default = "default_push_slots")]
    pub slots: usize,
}

impl Default for PushLimits {
    fn default() -> Self {
        Self {
            max_size: default_push_max_size(),
            idle_timeout: default_push_idle_timeout(),
            deadline: default_push_deadline(),
            slots: default_push_slots(),
        }
    }
}

/// nuget.org's own limit on a package.
fn default_push_max_size() -> u64 {
    250 * 1024 * 1024
}

fn default_push_idle_timeout() -> u64 {
    30
}

fn default_push_deadline() -> u64 {
    900
}

fn default_push_slots() -> usize {
    8
}

fn default_nuget_proxy() -> Option<String> {
    Some("https://api.nuget.org".to_string())
}

fn default_nuget_search() -> String {
    "https://azuresearch-usnc.nuget.org/query".to_string()
}

fn default_nuget_autocomplete() -> String {
    "https://azuresearch-usnc.nuget.org/autocomplete".to_string()
}

fn default_nuget_metadata_timeout() -> u64 {
    2
}

impl Default for NugetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            proxy: default_nuget_proxy(),
            proxy_auth: None,
            proxy_timeout: 30,
            metadata_proxy_timeout: 2,
            metadata_ttl: 300,
            serve_stale: true,
            revalidate: true,
            search_service: default_nuget_search(),
            autocomplete: default_nuget_autocomplete(),
            hosted_ids: Vec::new(),
            push: false,
            push_limits: PushLimits::default(),
            upstream_429_retryable: true,
        }
    }
}

impl NugetConfig {
    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_NUGET_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_NUGET_PROXY") {
            self.proxy = super::super::upstream_setting(val);
        }
        if let Ok(val) = env::var("NORA_NUGET_PROXY_AUTH") {
            self.proxy_auth = if val.is_empty() {
                None
            } else {
                Some(ProtectedString::new(val))
            };
        }
        if let Ok(val) = env::var("NORA_NUGET_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_NUGET_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_NUGET_METADATA_TIMEOUT") {
            super::super::parse_env_warn(
                "NORA_NUGET_METADATA_TIMEOUT",
                &val,
                &mut self.metadata_proxy_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_METADATA_TTL") {
            super::super::parse_env_warn("NORA_NUGET_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_NUGET_SERVE_STALE") {
            self.serve_stale = !matches!(val.as_str(), "false" | "0");
        }
        if let Ok(val) = env::var("NORA_NUGET_REVALIDATE") {
            self.revalidate = !matches!(val.as_str(), "false" | "0");
        }
        if let Ok(val) = env::var("NORA_NUGET_HOSTED_IDS") {
            self.hosted_ids = val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Ok(val) = env::var("NORA_NUGET_PUSH") {
            self.push = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_NUGET_PUSH_MAX_SIZE") {
            super::super::parse_env_warn(
                "NORA_NUGET_PUSH_MAX_SIZE",
                &val,
                &mut self.push_limits.max_size,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_PUSH_IDLE_TIMEOUT") {
            super::super::parse_env_warn(
                "NORA_NUGET_PUSH_IDLE_TIMEOUT",
                &val,
                &mut self.push_limits.idle_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_PUSH_DEADLINE") {
            super::super::parse_env_warn(
                "NORA_NUGET_PUSH_DEADLINE",
                &val,
                &mut self.push_limits.deadline,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_PUSH_SLOTS") {
            super::super::parse_env_warn(
                "NORA_NUGET_PUSH_SLOTS",
                &val,
                &mut self.push_limits.slots,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_SEARCH_SERVICE") {
            if !val.is_empty() {
                self.search_service = val;
            }
        }
        if let Ok(val) = env::var("NORA_NUGET_AUTOCOMPLETE") {
            if !val.is_empty() {
                self.autocomplete = val;
            }
        }
        if let Ok(val) = env::var("NORA_NUGET_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
