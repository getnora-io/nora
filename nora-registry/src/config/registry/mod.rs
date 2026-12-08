// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Per-registry configuration modules.

use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};

/// Upstream for one proxied rpm/deb repository: the local repo name maps to a
/// single upstream repo URL (`[rpm.proxies] fedora = "https://…"`), unlike the
/// flat-namespace registries where every upstream serves the same coordinate
/// space. One upstream per repo — mirrors of the same distro repo lag each
/// other, and mixing them within a metadata-TTL window can serve a repomd.xml
/// whose referenced blobs come from a different sync generation.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum RepoProxyEntry {
    Simple(String),
    Full(RepoProxy),
}

impl<'de> Deserialize<'de> for RepoProxyEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        url_or_table(deserializer, Self::Simple, Self::Full)
    }
}

/// Deserializes a proxy entry written as a URL string or as a table.
///
/// Stands in for `#[serde(untagged)]` on the `Deserialize` side: untagged buffers the
/// value before trying each variant, so a typo inside the table (`auht`) never reached
/// the unknown-key tracker of `Config` loading. Here the table's own `MapAccess` is
/// handed to `F`, so its keys are tracked like any other. Serialization stays untagged.
pub(in crate::config) fn url_or_table<'de, D, T, F>(
    deserializer: D,
    simple: fn(String) -> T,
    full: fn(F) -> T,
) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    F: Deserialize<'de>,
{
    struct UrlOrTable<T, F> {
        simple: fn(String) -> T,
        full: fn(F) -> T,
    }

    impl<'de, T, F: Deserialize<'de>> serde::de::Visitor<'de> for UrlOrTable<T, F> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an upstream URL string or a table with `url`")
        }

        fn visit_str<E: serde::de::Error>(self, url: &str) -> Result<T, E> {
            Ok((self.simple)(url.to_string()))
        }

        fn visit_string<E: serde::de::Error>(self, url: String) -> Result<T, E> {
            Ok((self.simple)(url))
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            F::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(self.full)
        }
    }

    deserializer.deserialize_any(UrlOrTable { simple, full })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoProxy {
    pub url: String,
    #[serde(default, skip_serializing)]
    pub auth: Option<ProtectedString>,
}

impl RepoProxyEntry {
    pub fn url(&self) -> &str {
        match self {
            RepoProxyEntry::Simple(s) => s,
            RepoProxyEntry::Full(p) => &p.url,
        }
    }
    pub fn auth(&self) -> Option<&str> {
        match self {
            RepoProxyEntry::Simple(_) => None,
            RepoProxyEntry::Full(p) => crate::secrets::expose_opt(&p.auth),
        }
    }
}

/// Parse `repo=url|auth,repo2=url` env form shared by `NORA_RPM_PROXIES` /
/// `NORA_DEB_PROXIES`.
pub(in crate::config) fn parse_repo_proxies_env(
    val: &str,
) -> std::collections::BTreeMap<String, RepoProxyEntry> {
    val.split(',')
        .filter_map(|s| s.trim().split_once('='))
        .map(|(repo, rest)| {
            let entry = match rest.split_once('|') {
                Some((url, auth)) => RepoProxyEntry::Full(RepoProxy {
                    url: url.to_string(),
                    auth: Some(ProtectedString::from(auth)),
                }),
                None => RepoProxyEntry::Simple(rest.to_string()),
            };
            (repo.to_string(), entry)
        })
        .collect()
}

#[cfg(test)]
mod upstream_429_switch_tests {
    /// `NORA_{NUGET,DEB,RPM}_UPSTREAM_429_RETRYABLE` (#1325): on when unset; `false` and `0`
    /// switch it off, anything else keeps it on — a mistyped value does not take the rate limit
    /// away.
    #[test]
    fn the_switch_reads_false_and_0_as_off() {
        let _lock = crate::test_env::env_lock();
        assert!(super::NugetConfig::default().upstream_429_retryable);
        assert!(super::DebConfig::default().upstream_429_retryable);
        assert!(super::RpmConfig::default().upstream_429_retryable);
        for (value, on) in [
            ("false", false),
            ("0", false),
            ("true", true),
            ("yes", true),
            ("off", true),
        ] {
            std::env::set_var("NORA_NUGET_UPSTREAM_429_RETRYABLE", value);
            std::env::set_var("NORA_DEB_UPSTREAM_429_RETRYABLE", value);
            std::env::set_var("NORA_RPM_UPSTREAM_429_RETRYABLE", value);
            let mut nuget = super::NugetConfig::default();
            let mut deb = super::DebConfig::default();
            let mut rpm = super::RpmConfig::default();
            nuget.apply_env_overrides();
            deb.apply_env_overrides();
            rpm.apply_env_overrides();
            std::env::remove_var("NORA_NUGET_UPSTREAM_429_RETRYABLE");
            std::env::remove_var("NORA_DEB_UPSTREAM_429_RETRYABLE");
            std::env::remove_var("NORA_RPM_UPSTREAM_429_RETRYABLE");
            assert_eq!(
                (
                    nuget.upstream_429_retryable,
                    deb.upstream_429_retryable,
                    rpm.upstream_429_retryable
                ),
                (on, on, on),
                "{value}"
            );
        }
        // TOML: on when the key is absent, off when it says `false` — every format.
        let absent: (super::NugetConfig, super::DebConfig, super::RpmConfig) = (
            toml::from_str("").unwrap(),
            toml::from_str("").unwrap(),
            toml::from_str("").unwrap(),
        );
        assert!(absent.0.upstream_429_retryable);
        assert!(absent.1.upstream_429_retryable);
        assert!(absent.2.upstream_429_retryable);
        let off = "upstream_429_retryable = false";
        let set: (super::NugetConfig, super::DebConfig, super::RpmConfig) = (
            toml::from_str(off).unwrap(),
            toml::from_str(off).unwrap(),
            toml::from_str(off).unwrap(),
        );
        assert!(!set.0.upstream_429_retryable);
        assert!(!set.1.upstream_429_retryable);
        assert!(!set.2.upstream_429_retryable);
    }
}

#[cfg(test)]
mod repo_proxy_tests {
    use super::*;

    #[test]
    fn parses_env_map_with_auth() {
        let map = parse_repo_proxies_env(
            "fedora=https://dl.fedoraproject.org/pub/fedora, epel=https://internal/epel|user:pass",
        );
        assert_eq!(map.len(), 2);
        assert_eq!(
            map["fedora"].url(),
            "https://dl.fedoraproject.org/pub/fedora"
        );
        assert!(map["fedora"].auth().is_none());
        assert_eq!(map["epel"].url(), "https://internal/epel");
        assert_eq!(map["epel"].auth(), Some("user:pass"));
    }

    #[test]
    fn skips_malformed_entries() {
        let map = parse_repo_proxies_env("no-equals-sign,ok=https://u");
        assert_eq!(map.len(), 1);
        assert_eq!(map["ok"].url(), "https://u");
    }
}

mod ansible;
mod cargo;
mod composer;
mod conan;
mod cpan;
mod deb;
mod docker;
mod gems;
mod go;
mod hf;
mod maven;
mod npm;
mod nuget;
mod pub_dart;
mod pypi;
mod raw;
mod rpm;
mod terraform;

pub use self::ansible::AnsibleConfig;
pub use self::cargo::CargoConfig;
#[allow(unused_imports)]
pub use self::composer::{ComposerConfig, ComposerProxy, ComposerProxyEntry};
pub use self::conan::ConanConfig;
pub use self::cpan::CpanConfig;
pub use self::deb::DebConfig;
// Re-export all Docker types including extract_docker_namespace (public API surface)
pub(in crate::config) use self::docker::RESERVED_DOCKER_SEGMENTS;
#[allow(unused_imports)]
pub use self::docker::{
    extract_docker_namespace, is_docker_hub_host, DefaultAction, DockerConfig, DockerUpstream,
    QUALIFIED_PUSH_ROOT,
};
pub use self::gems::GemsConfig;
pub use self::go::GoConfig;
pub use self::hf::HfConfig;
#[allow(unused_imports)]
pub use self::maven::{MavenConfig, MavenProxy, MavenProxyEntry};
pub use self::npm::{npm_scope_of, NpmConfig, NpmProxyEntry};
pub use self::nuget::NugetConfig;
pub use self::pub_dart::PubDartConfig;
pub use self::pypi::PypiConfig;
pub use self::raw::RawConfig;
pub use self::rpm::RpmConfig;
pub use self::terraform::TerraformConfig;
