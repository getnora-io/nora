// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Per-registry configuration modules.

use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;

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

pub struct RepoUpstream<'a> {
    entry: &'a RepoProxyEntry,
    url: Cow<'a, str>,
}

impl RepoUpstream<'_> {
    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn auth(&self) -> Option<&str> {
        self.entry.auth()
    }
    pub fn configured_url(&self) -> &str {
        self.entry.url()
    }
}

const REPO: &str = "{repo}";

fn is_pattern(name: &str) -> bool {
    name.contains('*')
}

pub fn has_pattern(proxies: &BTreeMap<String, RepoProxyEntry>) -> bool {
    proxies.keys().any(|name| is_pattern(name))
}

pub enum RepoMatch<'a> {
    Exact(&'a RepoProxyEntry),
    Pattern(&'a str, &'a RepoProxyEntry),
}

pub fn match_repo<'a>(
    proxies: &'a BTreeMap<String, RepoProxyEntry>,
    repo: &str,
) -> Option<RepoMatch<'a>> {
    if let Some(entry) = proxies.get(repo).filter(|_| !is_pattern(repo)) {
        return Some(RepoMatch::Exact(entry));
    }
    if !crate::registry::is_upstream_segment(repo) {
        return None;
    }
    proxies
        .iter()
        .find(|(name, _)| is_pattern(name) && crate::auth::oidc::glob_match(name, repo))
        .map(|(name, entry)| RepoMatch::Pattern(name, entry))
}

pub fn repo_upstream<'a>(
    proxies: &'a BTreeMap<String, RepoProxyEntry>,
    repo: &str,
) -> Option<RepoUpstream<'a>> {
    let (entry, url) = match match_repo(proxies, repo)? {
        RepoMatch::Exact(entry) => (entry, Cow::Borrowed(entry.url())),
        RepoMatch::Pattern(_, entry) => (entry, Cow::Owned(entry.url().replace(REPO, repo))),
    };
    Some(RepoUpstream { entry, url })
}

pub(in crate::config) fn repo_pattern_problems(
    table: &str,
    proxies: &BTreeMap<String, RepoProxyEntry>,
) -> Vec<String> {
    let repo_in_path_only = |url: &str| {
        let parts: Vec<&str> = url.splitn(4, '/').collect();
        matches!(parts[..], [_, _, host, path] if !host.contains(REPO) && path.contains(REPO))
    };
    proxies
        .iter()
        .filter(|(name, entry)| is_pattern(name) && !repo_in_path_only(entry.url()))
        .map(|(name, _)| {
            format!(
                "[{table}] \"{name}\" is a pattern: its upstream URL must have {REPO} in the path, \
                 and not in the host, so that each repo name has its own upstream repo"
            )
        })
        .collect()
}

/// Parse `repo=url|auth,repo2=url` env form shared by `NORA_RPM_PROXIES` /
/// `NORA_DEB_PROXIES`.
pub(in crate::config) fn parse_repo_proxies_env(val: &str) -> BTreeMap<String, RepoProxyEntry> {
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

    #[test]
    fn a_pattern_without_the_repo_name_in_the_url_path_is_refused_at_start() {
        for table in ["rpm.proxies", "deb.proxies"] {
            for (key, url, refused) in [
                ("build-*", "https://central.example/rpm/{repo}", false),
                ("build-*", "https://central.example/{repo}/os/", false),
                ("fedora", "https://central.example/fedora", false),
                ("build-*", "https://central.example/rpm/fedora", true),
                ("build-*", "https://central.example", true),
                ("build-*", "https://{repo}.central.example/rpm", true),
                ("build-*", "https://{repo}.central.example/{repo}", true),
            ] {
                let config: crate::config::Config =
                    toml::from_str(&format!("[{table}]\n\"{key}\" = \"{url}\"\n")).unwrap();
                let (_, errors) = config.validate_with_config_path(None);
                let named = errors
                    .iter()
                    .any(|e| e.contains(&format!("[{table}] \"{key}\"")));
                assert_eq!(named, refused, "[{table}] {key} = {url}: {errors:?}");
            }
        }
    }

    fn url_of(map: &BTreeMap<String, RepoProxyEntry>, repo: &str) -> Option<String> {
        repo_upstream(map, repo).map(|upstream| upstream.url().to_string())
    }

    #[test]
    fn an_exact_name_wins_over_a_pattern_and_the_sorted_first_pattern_over_the_next() {
        let map = parse_repo_proxies_env(
            "*-x=https://u/last/{repo},build-*=https://u/build/{repo}|user:pass,\
             build-1-*=https://u/build-1/{repo},build-1-x=https://u/{repo}/exact",
        );
        for (repo, url) in [
            ("build-1-x", Some("https://u/{repo}/exact")),
            ("build-2-x", Some("https://u/last/build-2-x")),
            ("build-1-y", Some("https://u/build/build-1-y")),
            ("build-", Some("https://u/build/build-")),
            ("my-build-1", None),
        ] {
            assert_eq!(url_of(&map, repo).as_deref(), url, "{repo}");
        }
        let upstream = repo_upstream(&map, "build-7").unwrap();
        assert_eq!(upstream.auth(), Some("user:pass"));
        assert_eq!(upstream.configured_url(), "https://u/build/{repo}");
    }

    #[test]
    fn a_star_matches_anywhere_in_the_name_and_no_other_character_is_a_wildcard() {
        let map = parse_repo_proxies_env("a*-b*c=https://u/{repo},v?=https://u/q/{repo}");
        for (repo, matches) in [
            ("a-bc", true),
            ("a1-b-2-c", true),
            ("a1-b-2", false),
            ("v1", false),
        ] {
            assert_eq!(repo_upstream(&map, repo).is_some(), matches, "{repo}");
        }
    }

    #[test]
    fn a_pattern_takes_no_name_that_is_not_one_plain_url_segment() {
        let map = parse_repo_proxies_env("*=https://u/{repo}");
        for repo in [
            "", ".", "..", "a..b", "a/b", "a?b", "a#b", "%2e%2e", "a\\b", "a b", "a@b", "\u{e9}",
            "*",
        ] {
            assert_eq!(url_of(&map, repo), None, "{repo:?}");
        }
        assert_eq!(
            url_of(&map, "el9.x86_64-a+b~1").as_deref(),
            Some("https://u/el9.x86_64-a+b~1")
        );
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
