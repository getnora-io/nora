use std::collections::{BTreeMap, HashSet};

use tracing::info;

use super::{
    find_matching_rule, listing_failed, rule_may_cover, DeletionPlan, FailedStep, Failure,
    ListingFailed, RetentionRun, Skipped,
};
use crate::{
    config::{RepoProxyEntry, RetentionRule},
    registry::keys_as_read,
    registry_type::RegistryType,
    storage::{Storage, StorageError},
    PublishLocks,
};

#[derive(Default)]
pub(super) struct EmptyRepositories {
    pub names: Vec<String>,
    pub deleted_keys: usize,
    pub failures: Vec<Failure>,
}

enum Removal {
    Done {
        keys: usize,
    },
    HoldsPackage,
    Failed {
        keys: usize,
        key: String,
        error: StorageError,
    },
}

struct Hosting<'a> {
    registry: RegistryType,
    package_suffixes: [&'static str; 2],
    lock_key: fn(&str) -> String,
    proxies: &'a BTreeMap<String, RepoProxyEntry>,
}

pub(super) async fn remove_empty(
    storage: &Storage,
    publish_locks: &PublishLocks,
    run: RetentionRun<'_>,
    plans: &[(String, Vec<DeletionPlan>)],
    skipped: &mut Vec<Skipped>,
) -> EmptyRepositories {
    let mut empty = EmptyRepositories::default();
    for hosting in [
        Hosting {
            registry: RegistryType::Rpm,
            package_suffixes: [".rpm", ".drpm"],
            lock_key: crate::registry::rpm::repo_publish_lock_key,
            proxies: run.rpm_proxies,
        },
        Hosting {
            registry: RegistryType::Deb,
            package_suffixes: [".deb", ".udeb"],
            lock_key: crate::registry::deb::repo_publish_lock_key,
            proxies: run.deb_proxies,
        },
    ] {
        let listing_failed = skipped
            .iter()
            .any(|s| matches!(s, Skipped::Registry(r, _) if *r == hosting.registry));
        if listing_failed || !hosting.has_rule(run.rules) {
            continue;
        }
        let swept = if run.dry_run {
            hosting.plan(storage, run.rules, plans, &mut empty).await
        } else {
            hosting
                .sweep(storage, publish_locks, run.rules, &mut empty)
                .await
        };
        if let Err(why) = swept {
            skipped.push(Skipped::Registry(hosting.registry, why));
        }
    }
    empty
}

impl Hosting<'_> {
    fn has_rule(&self, rules: &[RetentionRule]) -> bool {
        rules.iter().any(|rule| {
            rule.remove_empty && rule_may_cover(std::slice::from_ref(rule), self.registry.as_str())
        })
    }

    async fn plan(
        &self,
        storage: &Storage,
        rules: &[RetentionRule],
        plans: &[(String, Vec<DeletionPlan>)],
        empty: &mut EmptyRepositories,
    ) -> Result<(), ListingFailed> {
        let planned: HashSet<&str> = plans
            .iter()
            .flat_map(|(_, plans)| plans)
            .flat_map(|plan| &plan.keys)
            .map(String::as_str)
            .collect();
        for repo in self.removable(storage, rules, &planned).await? {
            let name = self.name(&repo);
            info!(repository = %name, "[dry-run] Retention: would remove empty repository");
            empty.names.push(name);
        }
        Ok(())
    }

    async fn sweep(
        &self,
        storage: &Storage,
        publish_locks: &PublishLocks,
        rules: &[RetentionRule],
        empty: &mut EmptyRepositories,
    ) -> Result<(), ListingFailed> {
        for repo in self.removable(storage, rules, &HashSet::new()).await? {
            let name = self.name(&repo);
            match self.remove(storage, publish_locks, &repo).await? {
                Removal::Done { keys } => {
                    info!(repository = %name, keys, "Retention: removed empty repository");
                    empty.deleted_keys += keys;
                    empty.names.push(name);
                }
                Removal::HoldsPackage => {}
                Removal::Failed { keys, key, error } => {
                    empty.deleted_keys += keys;
                    empty.failures.push(Failure {
                        registry: self.registry,
                        step: FailedStep::RemoveRepository { repo, key },
                        error: error.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    async fn removable(
        &self,
        storage: &Storage,
        rules: &[RetentionRule],
        planned: &HashSet<&str>,
    ) -> Result<Vec<String>, ListingFailed> {
        let root = format!("{}/", self.registry.as_str());
        let mut holds_package: BTreeMap<String, bool> = BTreeMap::new();
        let keys = keys_as_read(storage, &root)
            .await
            .map_err(|e| listing_failed(&root, &e))?;

        for key in keys {
            let Some((repo, path)) = key
                .strip_prefix(&root)
                .and_then(|rest| rest.split_once('/'))
            else {
                continue;
            };
            *holds_package.entry(repo.to_string()).or_default() |=
                self.is_package(path) && !planned.contains(key.as_str());
        }
        Ok(holds_package
            .into_iter()
            .filter(|(repo, holds_package)| !holds_package && self.may_remove(rules, repo))
            .map(|(repo, _)| repo)
            .collect())
    }

    async fn remove(
        &self,
        storage: &Storage,
        publish_locks: &PublishLocks,
        repo: &str,
    ) -> Result<Removal, ListingFailed> {
        let lock = crate::acquire_publish_lock(publish_locks, &(self.lock_key)(repo));
        let _guard = lock.lock().await;
        let prefix = format!("{}/{repo}/", self.registry.as_str());
        let keys = keys_as_read(storage, &prefix)
            .await
            .map_err(|e| listing_failed(&prefix, &e))?;

        if keys
            .iter()
            .filter_map(|key| key.strip_prefix(&prefix))
            .any(|path| self.is_package(path))
        {
            return Ok(Removal::HoldsPackage);
        }
        let mut deleted = 0;
        for key in keys {
            match storage.delete(&key).await {
                Ok(()) => deleted += 1,
                Err(StorageError::NotFound) => {}
                Err(error) => {
                    return Ok(Removal::Failed {
                        keys: deleted,
                        key,
                        error,
                    })
                }
            }
        }
        Ok(Removal::Done { keys: deleted })
    }

    fn may_remove(&self, rules: &[RetentionRule], repo: &str) -> bool {
        !self.proxies.contains_key(repo)
            && find_matching_rule(
                rules,
                self.registry.as_str(),
                &format!("{}/", self.name(repo)),
            )
            .is_some_and(|rule| rule.remove_empty)
    }

    fn is_package(&self, path: &str) -> bool {
        match path.strip_prefix(".nora-meta/") {
            Some(kept) => kept.ends_with(".json"),
            None => {
                let path = path.to_ascii_lowercase();
                self.package_suffixes.iter().any(|s| path.ends_with(s))
            }
        }
    }

    fn name(&self, repo: &str) -> String {
        format!("{}:{repo}", self.registry.as_str())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Bytes;
    use axum::http::{Method, StatusCode};

    use super::super::{hosted, run_retention, RetentionResult};
    use super::*;
    use crate::test_helpers::{
        body_bytes, create_test_context, create_test_context_in_memory,
        create_test_context_with_storage, outage_storage, send, TestContext,
    };

    const REPO: &str = "ci-run-42-el10";

    #[derive(Clone, Copy, Debug)]
    enum Layout {
        Rpm,
        DebFlat,
        DebDists,
    }

    const LAYOUTS: [Layout; 3] = [Layout::Rpm, Layout::DebFlat, Layout::DebDists];

    impl Layout {
        fn registry(self) -> &'static str {
            match self {
                Self::Rpm => "rpm",
                Self::DebFlat | Self::DebDists => "deb",
            }
        }

        fn package(self, version: &str) -> String {
            match self {
                Self::Rpm => format!("Packages/pkg-{version}.rpm"),
                Self::DebFlat | Self::DebDists => format!("pool/pkg_{version}.deb"),
            }
        }

        fn index(self) -> &'static str {
            match self {
                Self::Rpm => "repodata/repomd.xml",
                Self::DebFlat => "InRelease",
                Self::DebDists => "dists/stable/InRelease",
            }
        }

        fn uri(self, repo: &str, path: &str) -> String {
            format!("/{}/{repo}/{path}", self.registry())
        }

        fn name(self, repo: &str) -> String {
            format!("{}:{repo}", self.registry())
        }

        async fn upload(self, ctx: &TestContext, repo: &str, version: &str) {
            let uri = self.uri(repo, &self.package(version));
            let (uri, body) = match self {
                Self::Rpm => (
                    uri,
                    super::super::format_retention_tests::build_rpm("pkg", version),
                ),
                Self::DebFlat => (
                    uri,
                    crate::registry::deb::test_fixtures::build_deb("pkg", version),
                ),
                Self::DebDists => (
                    format!("{uri}?distribution=stable"),
                    crate::registry::deb::test_fixtures::build_deb("pkg", version),
                ),
            };
            let resp = send(&ctx.app, Method::PUT, &uri, body).await;
            assert_eq!(resp.status(), StatusCode::CREATED, "{self:?} {uri}");
        }

        async fn delete(self, ctx: &TestContext, repo: &str, version: &str) {
            let uri = self.uri(repo, &self.package(version));
            let resp = send(&ctx.app, Method::DELETE, &uri, "").await;
            assert_eq!(resp.status(), StatusCode::NO_CONTENT, "{self:?} {uri}");
        }

        async fn emptied(self, ctx: &TestContext, repo: &str) {
            self.upload(ctx, repo, "1.0").await;
            self.delete(ctx, repo, "1.0").await;
            assert!(!self.keys(ctx, repo).await.is_empty(), "{self:?}");
        }

        async fn read_index(self, ctx: &TestContext, repo: &str) -> Bytes {
            let resp = send(&ctx.app, Method::GET, &self.uri(repo, self.index()), "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{self:?}");
            body_bytes(resp).await
        }

        async fn keys(self, ctx: &TestContext, repo: &str) -> Vec<String> {
            let prefix = format!("{}/{repo}/", self.registry());
            ctx.state.storage.list(&prefix).await.unwrap()
        }

        fn rule(self, keep_last: Option<u32>) -> RetentionRule {
            rule(self.registry(), None, keep_last, true)
        }
    }

    fn rule(
        registry: &str,
        glob: Option<&str>,
        keep_last: Option<u32>,
        remove_empty: bool,
    ) -> RetentionRule {
        RetentionRule {
            registry: registry.into(),
            name_glob: glob.map(String::from),
            keep_last,
            older_than_days: None,
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
            remove_empty,
        }
    }

    async fn retain(ctx: &TestContext, run: RetentionRun<'_>) -> RetentionResult {
        run_retention(
            &ctx.state.storage,
            &ctx.state.publish_locks,
            ctx.state.signer.as_deref(),
            run,
        )
        .await
    }

    async fn status(ctx: &TestContext, uri: &str) -> StatusCode {
        send(&ctx.app, Method::GET, uri, "").await.status()
    }

    #[tokio::test]
    async fn a_repository_whose_last_package_goes_is_removed() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            layout.upload(&ctx, REPO, "1.0").await;
            layout.upload(&ctx, REPO, "2.0").await;
            layout.read_index(&ctx, REPO).await;

            let result = retain(&ctx, hosted(&[layout.rule(Some(0))], false)).await;

            assert_eq!(result.planned, 2, "{layout:?}");
            assert_eq!(result.empty_repositories, [layout.name(REPO)]);
            assert!(result.deleted_keys > 4, "{layout:?}");
            assert_eq!(layout.keys(&ctx, REPO).await, [""; 0], "{layout:?}");
            let index = layout.uri(REPO, layout.index());
            assert_eq!(
                status(&ctx, &index).await,
                StatusCode::NOT_FOUND,
                "{layout:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_emptied_repository_stays_when_the_rule_does_not_say_remove_empty() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            layout.upload(&ctx, REPO, "1.0").await;

            let rules = [rule(layout.registry(), None, Some(0), false)];
            let result = retain(&ctx, hosted(&rules, false)).await;

            assert_eq!(result.planned, 1, "{layout:?}");
            assert_eq!(result.empty_repositories, [""; 0]);
            assert_eq!(result.summary(), "1 versions");
            assert_ne!(layout.keys(&ctx, REPO).await, [""; 0], "{layout:?}");
        }
    }

    #[tokio::test]
    async fn a_repository_that_keeps_one_package_stays() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            layout.upload(&ctx, REPO, "1.0").await;
            layout.upload(&ctx, REPO, "2.0").await;

            let result = retain(&ctx, hosted(&[layout.rule(Some(1))], false)).await;

            assert_eq!(result.planned, 1, "{layout:?}");
            assert_eq!(result.empty_repositories, [""; 0]);
            layout.read_index(&ctx, REPO).await;
        }
    }

    #[tokio::test]
    async fn a_repository_that_was_empty_before_the_run_is_removed() {
        for layout in LAYOUTS {
            for registry in [layout.registry(), "*"] {
                let ctx = create_test_context();
                layout.emptied(&ctx, REPO).await;

                let rules = [rule(registry, None, None, true)];
                let result = retain(&ctx, hosted(&rules, false)).await;

                assert_eq!(result.planned, 0, "{layout:?}");
                assert!(!result.is_empty());
                assert_eq!(result.empty_repositories, [layout.name(REPO)]);
                assert_eq!(layout.keys(&ctx, REPO).await, [""; 0], "{layout:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_package_without_a_sidecar_or_an_unreadable_sidecar_keeps_the_repository() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            let storage = &ctx.state.storage;
            for repo in ["no-sidecar", "bad-sidecar"] {
                layout.upload(&ctx, repo, "1.0").await;
            }
            let key = |repo: &str, dir: &str, ext: &str| {
                format!(
                    "{}/{repo}/{dir}{}{ext}",
                    layout.registry(),
                    layout.package("1.0")
                )
            };
            storage
                .delete(&key("no-sidecar", ".nora-meta/", ".json"))
                .await
                .unwrap();
            storage.delete(&key("bad-sidecar", "", "")).await.unwrap();
            storage
                .put(&key("bad-sidecar", ".nora-meta/", ".json"), b"{")
                .await
                .unwrap();

            let before = storage.list("").await.unwrap();
            let result = retain(&ctx, hosted(&[layout.rule(Some(0))], false)).await;

            assert_eq!(result.empty_repositories, [""; 0], "{layout:?}");
            assert_eq!(storage.list("").await.unwrap(), before, "{layout:?}");
        }
    }

    #[tokio::test]
    async fn a_dry_run_names_what_a_run_removes_and_removes_nothing() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            layout.upload(&ctx, "due", "1.0").await;
            layout.emptied(&ctx, "empty").await;
            let rules = [layout.rule(Some(0))];
            let before = ctx.state.storage.list("").await.unwrap();

            let dry = retain(&ctx, hosted(&rules, true)).await;

            assert_eq!(dry.deleted_keys, 0, "{layout:?}");
            assert_eq!(dry.summary(), "1 versions, 2 empty repositories");
            assert_eq!(
                dry.empty_repositories,
                [layout.name("due"), layout.name("empty")]
            );
            assert_eq!(ctx.state.storage.list("").await.unwrap(), before);

            let applied = retain(&ctx, hosted(&rules, false)).await;
            assert_eq!(applied.empty_repositories, dry.empty_repositories);
        }
    }

    #[tokio::test]
    async fn an_upload_after_the_removal_makes_the_repository_again() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            layout.upload(&ctx, REPO, "1.0").await;
            let rules = [layout.rule(Some(0))];
            retain(&ctx, hosted(&rules, false)).await;
            assert_eq!(layout.keys(&ctx, REPO).await, [""; 0], "{layout:?}");

            layout.upload(&ctx, REPO, "1.0").await;

            layout.read_index(&ctx, REPO).await;
            let package = layout.uri(REPO, &layout.package("1.0"));
            assert_eq!(status(&ctx, &package).await, StatusCode::OK, "{layout:?}");
        }
    }

    #[tokio::test]
    async fn a_proxied_repository_the_glob_names_is_never_removed() {
        for layout in LAYOUTS {
            for ctx in [create_test_context(), create_test_context_in_memory(|_| {})] {
                let proxy = "up~stream";
                let key = format!("{}/{proxy}/{}", layout.registry(), layout.index());
                ctx.state.storage.put(&key, b"cached").await.unwrap();
                let proxies = BTreeMap::from([(
                    proxy.to_string(),
                    RepoProxyEntry::Simple("https://up.example.com".into()),
                )]);
                let rules = [rule(layout.registry(), Some("up~stream/*"), None, true)];
                let as_proxy = match layout {
                    Layout::Rpm => RetentionRun {
                        rpm_proxies: &proxies,
                        ..hosted(&rules, false)
                    },
                    Layout::DebFlat | Layout::DebDists => RetentionRun {
                        deb_proxies: &proxies,
                        ..hosted(&rules, false)
                    },
                };

                let result = retain(&ctx, as_proxy).await;
                assert_eq!(result.empty_repositories, [""; 0], "{layout:?}");
                assert!(ctx.state.storage.stat(&key).await.is_some(), "{layout:?}");

                let result = retain(&ctx, hosted(&rules, false)).await;
                assert_eq!(result.empty_repositories, [layout.name(proxy)]);
                assert!(ctx.state.storage.stat(&key).await.is_none(), "{layout:?}");
            }
        }
    }

    #[tokio::test]
    async fn the_first_rule_that_matches_the_repository_decides() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            for repo in ["release-1", "arch-only", REPO] {
                layout.emptied(&ctx, repo).await;
            }
            let registry = layout.registry();
            let rules = [
                rule(registry, Some("release-*"), None, false),
                rule(registry, Some("arch-only/x86_64/*"), None, true),
                rule(registry, Some("arch-only/*"), None, false),
                rule(registry, None, None, true),
            ];

            let result = retain(&ctx, hosted(&rules, false)).await;

            assert_eq!(result.empty_repositories, [layout.name(REPO)]);
            for kept in ["release-1", "arch-only"] {
                assert_ne!(layout.keys(&ctx, kept).await, [""; 0], "{layout:?} {kept}");
            }
        }
    }

    #[tokio::test]
    async fn a_package_that_comes_while_the_removal_waits_for_the_lock_keeps_the_repository() {
        for layout in LAYOUTS {
            let ctx = create_test_context();
            layout.emptied(&ctx, REPO).await;
            let lock_key = match layout {
                Layout::Rpm => crate::registry::rpm::repo_publish_lock_key(REPO),
                Layout::DebFlat | Layout::DebDists => {
                    crate::registry::deb::repo_publish_lock_key(REPO)
                }
            };
            let lock = crate::acquire_publish_lock(&ctx.state.publish_locks, &lock_key);
            let guard = lock.lock().await;
            let holders = Arc::strong_count(&lock);
            let (storage, locks) = (ctx.state.storage.clone(), ctx.state.publish_locks.clone());
            let rules = [layout.rule(None)];
            let retention = tokio::spawn(async move {
                run_retention(&storage, &locks, None, hosted(&rules, false)).await
            });
            tokio::time::timeout(Duration::from_secs(30), async {
                while Arc::strong_count(&lock) == holders {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            let package = format!("{}/{REPO}/{}", layout.registry(), layout.package("2.0"));
            ctx.state.storage.put(&package, b"package").await.unwrap();
            let before = layout.keys(&ctx, REPO).await;
            drop(guard);

            let result = retention.await.unwrap();

            assert_eq!(result.empty_repositories, [""; 0], "{layout:?}");
            assert_eq!(layout.keys(&ctx, REPO).await, before, "{layout:?}");
        }
    }

    #[tokio::test]
    async fn a_repository_that_cannot_be_listed_is_reported_and_its_index_rebuilt() {
        for layout in LAYOUTS {
            let (storage, outage) = outage_storage();
            let ctx = create_test_context_with_storage(storage);
            layout.upload(&ctx, REPO, "1.0").await;
            let full = layout.read_index(&ctx, REPO).await;
            outage.fail_listings_of(&format!("{}/{REPO}/", layout.registry()));

            let result = retain(&ctx, hosted(&[layout.rule(Some(0))], false)).await;

            assert_eq!(result.planned, 1, "{layout:?}");
            assert_eq!(result.empty_repositories, [""; 0]);
            assert!(
                matches!(&result.skipped[..], [Skipped::Registry(r, _)] if r.as_str() == layout.registry()),
                "{layout:?} {:?}",
                result.skipped
            );
            if !matches!(layout, Layout::DebDists) {
                assert_ne!(layout.read_index(&ctx, REPO).await, full, "{layout:?}");
            }
        }
    }

    #[tokio::test]
    async fn whichever_key_the_store_refuses_the_removal_is_named_and_the_next_run_ends_it() {
        for layout in LAYOUTS {
            let (storage, outage) = outage_storage();
            let ctx = create_test_context_with_storage(storage);
            layout.emptied(&ctx, REPO).await;
            let keys = layout.keys(&ctx, REPO).await;
            assert!(keys.len() > 1, "{layout:?} {keys:?}");

            for refused in keys {
                layout.emptied(&ctx, REPO).await;
                let before = layout.keys(&ctx, REPO).await.len();
                outage.fail_delete_of(&refused);
                let rules = [layout.rule(None)];

                let result = retain(&ctx, hosted(&rules, false)).await;

                assert!(!result.is_complete(), "{layout:?} {refused}");
                assert_eq!(result.empty_repositories, [""; 0], "{layout:?} {refused}");
                let failed: Vec<_> = result
                    .failures
                    .iter()
                    .map(|f| (f.registry.as_str(), f.step.clone()))
                    .collect();
                let step = FailedStep::RemoveRepository {
                    repo: REPO.to_string(),
                    key: refused.clone(),
                };
                assert_eq!(failed, [(layout.registry(), step)], "{layout:?}");
                let left = layout.keys(&ctx, REPO).await;
                assert!(left.contains(&refused), "{layout:?} {refused}");
                assert_eq!(result.deleted_keys, before - left.len(), "{layout:?}");

                outage.end();
                let next = retain(&ctx, hosted(&rules, false)).await;

                assert!(next.is_complete(), "{layout:?} {:?}", next.failures);
                assert_eq!(next.empty_repositories, [layout.name(REPO)]);
                assert_eq!(next.deleted_keys, left.len(), "{layout:?} {refused}");
                assert_eq!(layout.keys(&ctx, REPO).await, [""; 0], "{layout:?}");
            }
        }
    }

    const ENCODED_VERSIONS: [&str; 2] = ["1.0~rc1", "1.0^git1"];

    #[tokio::test]
    async fn a_package_whose_name_an_object_store_encodes_is_planned() {
        let mut planned = Vec::new();

        for layout in LAYOUTS {
            for version in ENCODED_VERSIONS {
                let ctx = create_test_context_in_memory(|_| {});

                layout.upload(&ctx, REPO, version).await;

                let result = retain(&ctx, hosted(&[layout.rule(Some(0))], true)).await;

                planned.push(result.planned);
            }
        }

        assert_eq!(planned, [1; 6]);
    }

    #[tokio::test]
    async fn a_repository_whose_last_package_name_an_object_store_encodes_is_removed() {
        let mut left = Vec::new();

        for layout in LAYOUTS {
            for version in ENCODED_VERSIONS {
                let ctx = create_test_context_in_memory(|_| {});

                layout.upload(&ctx, REPO, version).await;

                retain(&ctx, hosted(&[layout.rule(Some(0))], false)).await;

                left.extend(layout.keys(&ctx, REPO).await);
            }
        }

        assert_eq!(left, [""; 0]);
    }

    const AT_REPO: &str = "a@b";
    const OTHER_REPO: &str = "a_at_b";

    #[tokio::test]
    async fn an_empty_repository_with_an_at_sign_goes_and_the_one_its_old_key_form_names_stays() {
        for layout in LAYOUTS {
            let ctx = create_test_context_in_memory(|_| {});

            layout.emptied(&ctx, AT_REPO).await;

            layout.upload(&ctx, OTHER_REPO, "1.0").await;

            let other = layout.keys(&ctx, OTHER_REPO).await;

            retain(&ctx, hosted(&[layout.rule(None)], false)).await;

            assert_eq!(
                (
                    layout.keys(&ctx, AT_REPO).await,
                    layout.keys(&ctx, OTHER_REPO).await
                ),
                (Vec::new(), other),
                "{layout:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_removal_deletes_no_key_of_the_repository_its_old_key_form_names() {
        for layout in LAYOUTS {
            let ctx = create_test_context_in_memory(|_| {});

            let key = |repo: &str, file: &str| format!("{}/{repo}/{file}", layout.registry());

            for key in [key(AT_REPO, layout.index()), key(OTHER_REPO, "kept")] {
                ctx.state.storage.put(&key, b"index").await.unwrap();
            }

            let rules = [
                rule(layout.registry(), Some("a_at_b/*"), None, false),
                layout.rule(None),
            ];

            retain(&ctx, hosted(&rules, false)).await;

            assert_eq!(
                layout.keys(&ctx, OTHER_REPO).await,
                [key(OTHER_REPO, "kept")],
                "{layout:?}"
            );
        }
    }
}
