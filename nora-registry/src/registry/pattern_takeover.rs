use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::config::registry::{has_pattern, match_repo, RepoMatch};
use crate::config::{Config, RepoProxyEntry};
use crate::registry_type::RegistryType;
use crate::storage::{Storage, StorageError};

pub(crate) struct PatternTakeover {
    registry: RegistryType,
    pattern: String,
    repos: Vec<String>,
}

impl fmt::Display for PatternTakeover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}.proxies] \"{}\" matches repositories that hold uploaded packages: {}. As proxied \
             repositories they would refuse every upload. Rename the pattern so that it does not \
             match them, or add an exact entry for each name that the proxy is to take over",
            self.registry.as_str(),
            self.pattern,
            self.repos.join(", ")
        )
    }
}

pub(crate) async fn pattern_takeovers(
    config: &Config,
    storage: &Storage,
) -> Result<Vec<PatternTakeover>, StorageError> {
    let mut takeovers = Vec::new();
    for (registry, enabled, proxies) in [
        (RegistryType::Rpm, config.rpm.enabled, &config.rpm.proxies),
        (RegistryType::Deb, config.deb.enabled, &config.deb.proxies),
    ] {
        if enabled && has_pattern(proxies) {
            let hosted = hosted_repos(storage, registry).await?;
            takeovers.extend(taken_by_pattern(registry, proxies, hosted));
        }
    }
    Ok(takeovers)
}

async fn hosted_repos(
    storage: &Storage,
    registry: RegistryType,
) -> Result<BTreeSet<String>, StorageError> {
    let root = format!("{}/", registry.as_str());
    let listed = storage.list_with_meta_as_read(&root).await?;
    Ok(listed
        .current
        .iter()
        .filter_map(|(key, _)| repo_of_package_record(key.strip_prefix(&root)?))
        .map(str::to_string)
        .collect())
}

/// A proxied repo keeps its pinned indexes in the same directory, but never as `.json`.
fn repo_of_package_record(key: &str) -> Option<&str> {
    let (repo, path) = key.split_once('/')?;
    let record = path.strip_prefix(".nora-meta/")?;
    record.ends_with(".json").then_some(repo)
}

fn taken_by_pattern(
    registry: RegistryType,
    proxies: &BTreeMap<String, RepoProxyEntry>,
    hosted: BTreeSet<String>,
) -> Vec<PatternTakeover> {
    let mut taken: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for repo in hosted {
        if let Some(RepoMatch::Pattern(pattern, _)) = match_repo(proxies, &repo) {
            taken.entry(pattern).or_default().push(repo);
        }
    }
    taken
        .into_iter()
        .map(|(pattern, repos)| PatternTakeover {
            registry,
            pattern: pattern.to_string(),
            repos,
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::test_helpers::{
        create_test_context_in_memory, create_test_context_with_config,
        create_test_context_with_storage, op_counting_storage, outage_storage, send, TestContext,
    };

    const FORMATS: [&str; 2] = ["rpm", "deb"];

    fn package(format: &str) -> (&'static str, Vec<u8>) {
        if format == "deb" {
            let deb = crate::registry::deb::test_fixtures::build_deb("pkg", "1.0");
            return ("pool/pkg_1.0.deb", deb);
        }
        let mut rpm = Vec::new();
        rpm::PackageBuilder::new("pkg", "1.0", "MIT", "x86_64", "t")
            .release("1")
            .build()
            .unwrap()
            .write(&mut rpm)
            .unwrap();
        ("Packages/pkg-1.0-1.x86_64.rpm", rpm)
    }

    async fn upload(ctx: &TestContext, format: &str, repo: &str) {
        let (path, body) = package(format);
        let resp = send(
            &ctx.app,
            Method::PUT,
            &format!("/{format}/{repo}/{path}"),
            body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED, "{format} {repo}");
    }

    fn proxies(names: &[&str], up: &str) -> Config {
        let mut config = Config::default();
        config.rpm.enabled = true;
        config.deb.enabled = true;
        for name in names {
            for (format, proxies) in [
                ("rpm", &mut config.rpm.proxies),
                ("deb", &mut config.deb.proxies),
            ] {
                let url = format!("{up}/{format}/{{repo}}");
                proxies.insert(name.to_string(), RepoProxyEntry::Simple(url));
            }
        }
        config
    }

    async fn refusals(names: &[&str], ctx: &TestContext) -> Vec<String> {
        pattern_takeovers(&proxies(names, "https://up.example"), &ctx.state.storage)
            .await
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[tokio::test]
    async fn a_hosted_repo_is_named_with_the_pattern_that_takes_it_and_not_with_an_exact_entry() {
        for ctx in [
            create_test_context_with_config(|_| {}),
            create_test_context_in_memory(|_| {}),
        ] {
            for format in FORMATS {
                for repo in ["build-1", "other"] {
                    upload(&ctx, format, repo).await;
                }
                let record = format!("{format}/build~2/.nora-meta/pkg.{format}.json");
                ctx.state.storage.put(&record, b"{}").await.unwrap();
            }

            let refused = refusals(&["build*", "x-*"], &ctx).await;
            assert_eq!(refused.len(), 2, "{refused:?}");
            for (format, refusal) in FORMATS.iter().zip(&refused) {
                let named = format!(
                    "[{format}.proxies] \"build*\" matches repositories that hold uploaded \
                     packages: build-1, build~2. "
                );
                assert!(refusal.starts_with(&named), "{refusal}");
            }

            let exact = ["build*", "build-1", "build~2"];
            assert_eq!(refusals(&exact, &ctx).await, [""; 0]);
        }
    }

    #[tokio::test]
    async fn the_cache_of_a_proxied_repo_is_no_hosted_repo() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"<repomd/>"))
            .mount(&up)
            .await;
        let config = proxies(&["build-*"], &up.uri());
        let ctx = create_test_context_with_config(|cfg| {
            cfg.rpm = config.rpm.clone();
            cfg.deb = config.deb.clone();
        });
        for (format, index, kept) in [
            ("rpm", "repodata/repomd.xml", "repomd/"),
            ("deb", "dists/stable/InRelease", "inrelease/"),
        ] {
            for path in [index, package(format).0, "extra/.nora-meta/x.json"] {
                let url = format!("/{format}/build-1/{path}");
                let resp = send(&ctx.app, Method::GET, &url, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{url}");
            }
            let own = format!("/{format}/build-1/.nora-meta/x.json");
            let resp = send(&ctx.app, Method::GET, &own, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{own}");

            let pins = format!("{format}/build-1/.nora-meta/{kept}");
            assert_eq!(ctx.state.storage.list(&pins).await.unwrap().len(), 1);
        }

        assert_eq!(refusals(&["build-*"], &ctx).await, [""; 0]);
    }

    #[tokio::test]
    async fn the_store_is_listed_once_for_a_format_with_a_pattern_and_not_asked_without_one() {
        let (storage, counts) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        for format in FORMATS {
            upload(&ctx, format, "build-1").await;
        }

        counts.reset();
        assert_eq!(refusals(&["build-1"], &ctx).await, [""; 0]);
        let mut disabled = proxies(&["build-*"], "https://up.example");
        disabled.rpm.enabled = false;
        disabled.deb.enabled = false;
        let takeovers = pattern_takeovers(&disabled, &ctx.state.storage).await;
        assert!(takeovers.unwrap().is_empty());
        assert_eq!(counts.total(), 0, "{:?}", counts.snapshot());

        assert_eq!(refusals(&["build-*"], &ctx).await.len(), 2);
        let listings = BTreeMap::from([("list_with_meta_as_read", 2)]);
        assert_eq!(counts.snapshot(), listings);
    }

    #[tokio::test]
    async fn a_store_that_cannot_be_listed_is_an_error() {
        for format in FORMATS {
            let (storage, outage) = outage_storage();
            outage.fail_listings_of(&format!("{format}/"));
            let config = proxies(&["build-*"], "https://up.example");
            assert!(pattern_takeovers(&config, &storage).await.is_err());
        }
    }
}
