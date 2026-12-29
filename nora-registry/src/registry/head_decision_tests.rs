// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! HEAD takes the same curation and quarantine decision as GET on every download path that has
//! a HEAD handler of its own (#1368): raw files, Docker blobs, packages of proxied deb and rpm
//! repositories.
//!
//! The decision is compared, not the status: a refusal is its status and the rule, reason or
//! quarantine headers that name it; a request let through may answer 200 (GET and HEAD), 206,
//! 304 or 416 (a `Range` or a condition of the request, not a refusal) or 404 (nothing stored,
//! or a cold cache a HEAD does not fill).

#![cfg(test)]
#![allow(clippy::unwrap_used)]

use crate::config::CurationMode;
use crate::digest_quarantine::QuarantineMode;
use crate::test_helpers::{
    body_bytes, create_test_context_with_config, create_test_context_with_storage_and_config,
    op_counting_storage, outage_storage, send, send_with_headers, ReadFault, TestContext,
};
use axum::body::Body;
use axum::http::{Method, StatusCode};
use sha2::Digest;

/// What a response decided about the request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decided {
    /// Refused: the status and what names the refusal (curation rule and reason, quarantine
    /// state).
    Refused {
        status: u16,
        rule: Option<String>,
        reason: Option<String>,
        quarantine: Option<String>,
    },
    /// Let through: served, or not there.
    Passed,
}

fn decided(resp: &axum::http::Response<Body>) -> Decided {
    let status = resp.status();
    if status.is_success()
        || status.is_redirection()
        || status == StatusCode::NOT_FOUND
        || status == StatusCode::RANGE_NOT_SATISFIABLE
    {
        return Decided::Passed;
    }
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    Decided::Refused {
        status: status.as_u16(),
        rule: header("x-nora-rule"),
        reason: header("x-nora-reason"),
        quarantine: header("x-nora-quarantine"),
    }
}

/// A curation rule file in `dir`.
fn rules(dir: &tempfile::TempDir, file: &str, json: &str) -> String {
    let path = dir.path().join(file);
    std::fs::write(&path, json).unwrap();
    path.to_str().unwrap().to_string()
}

fn sha256(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)))
}

const NO_UPSTREAM: &str = "http://127.0.0.1:1";

// ── raw ─────────────────────────────────────────────────────────────────────

/// A refusal by name needs no release date, so neither HEAD nor GET asks the store anything —
/// not even with a release-age rule configured, and whether or not the file is there.
#[tokio::test]
async fn raw_name_refusal_reads_no_storage() {
    let dir = tempfile::TempDir::new().unwrap();
    let blocklist = rules(
        &dir,
        "blocklist.json",
        r#"{"version": 1, "rules": [{"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked"}]}"#,
    );
    let (storage, counts) = op_counting_storage();
    let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.blocklist_path = Some(blocklist);
        cfg.curation.min_release_age = Some("7d".to_string());
    });
    ctx.state
        .storage
        .put("raw/secret.bin", b"blocked bytes")
        .await
        .unwrap();
    for path in ["/raw/secret.bin", "/raw/secret-missing.bin"] {
        for method in [Method::HEAD, Method::GET] {
            counts.reset();
            let resp = send(&ctx.app, method.clone(), path, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method} {path}");
            assert!(resp.headers().get("etag").is_none(), "{method} {path}");
            assert!(
                resp.headers().get("last-modified").is_none(),
                "{method} {path}"
            );
            assert_eq!(
                counts.total(),
                0,
                "{method} {path}: a refusal by name reads no storage: {:?}",
                counts.snapshot()
            );
        }
    }
}

/// A HEAD curation lets through costs one `stat` (and the pin for its ETag) and answers the same
/// headers as before. Under a release-age rule the decision reads that one `stat` itself: a file
/// too young is refused after one `stat`, by HEAD and GET alike, and GET opens nothing.
#[tokio::test]
async fn raw_allowed_head_reads_one_stat() {
    let (storage, counts) = op_counting_storage();
    let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.npm.min_release_age = Some("7d".to_string());
    });
    let put = send(&ctx.app, Method::PUT, "/raw/public.bin", b"hello".to_vec()).await;
    assert_eq!(put.status(), StatusCode::OK);
    counts.reset();
    let head = send(&ctx.app, Method::HEAD, "/raw/public.bin", "").await;
    assert_eq!(head.status(), StatusCode::OK);
    assert_eq!(head.headers().get("content-length").unwrap(), "5");
    assert!(head.headers().get("etag").is_some());
    assert!(head.headers().get("last-modified").is_some());
    let snapshot = counts.snapshot();
    assert_eq!(
        snapshot.get("stat").copied().unwrap_or(0),
        1,
        "{snapshot:?}"
    );
    assert_eq!(counts.total(), 2, "stat + pin: {snapshot:?}");

    let (storage, counts) = op_counting_storage();
    let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.min_release_age = Some("7d".to_string());
    });
    let put = send(&ctx.app, Method::PUT, "/raw/young.bin", b"hello".to_vec()).await;
    assert_eq!(put.status(), StatusCode::OK);
    for method in [Method::HEAD, Method::GET] {
        counts.reset();
        let resp = send(&ctx.app, method.clone(), "/raw/young.bin", "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{method}");
        let snapshot = counts.snapshot();
        assert_eq!(snapshot, [("stat", 1)].into_iter().collect(), "{method}");
    }
}

/// With a release-age rule, a `stat` that finds nothing (absent, or a failed call) is never
/// followed by opening the file in the same request: GET and HEAD answer 404 even when the
/// file could be read.
#[tokio::test]
async fn raw_missing_snapshot_never_opens_the_object() {
    let (storage, outage) = outage_storage();
    let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.min_release_age = Some("7d".to_string());
    });
    let put = send(&ctx.app, Method::PUT, "/raw/fresh.bin", b"too new".to_vec()).await;
    assert_eq!(put.status(), StatusCode::OK);
    // The file is too young: refused while its date can be read.
    let get = send(&ctx.app, Method::GET, "/raw/fresh.bin", "").await;
    assert_eq!(get.status(), StatusCode::FORBIDDEN);

    outage.fail_stats_of("fresh.bin");
    let get = send(&ctx.app, Method::GET, "/raw/fresh.bin", "").await;
    assert_eq!(
        get.status(),
        StatusCode::NOT_FOUND,
        "GET must not open a file whose date it could not read"
    );
    let head = send(&ctx.app, Method::HEAD, "/raw/fresh.bin", "").await;
    assert_eq!(head.status(), StatusCode::NOT_FOUND);
}

/// Curation off, audit, enforce × no token, the token, a wrong token: HEAD decides as GET for a
/// blocked and an allowed raw path.
#[tokio::test]
async fn raw_head_decides_as_get_in_every_mode() {
    for mode in [
        CurationMode::Off,
        CurationMode::Audit,
        CurationMode::Enforce,
    ] {
        let dir = tempfile::TempDir::new().unwrap();
        let blocklist = rules(
            &dir,
            "blocklist.json",
            r#"{"version": 1, "rules": [{"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked"}]}"#,
        );
        let m = mode.clone();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.curation.mode = m;
            cfg.curation.blocklist_path = Some(blocklist);
            cfg.curation.bypass_token = Some(crate::secrets::ProtectedString::from("let-me-in"));
        });
        for path in ["/raw/secret.bin", "/raw/public.bin"] {
            let put = send(&ctx.app, Method::PUT, path, b"bytes".to_vec()).await;
            assert_eq!(put.status(), StatusCode::OK);
            for token in [None, Some("let-me-in"), Some("wrong")] {
                let headers: Vec<(&str, &str)> = token
                    .map(|t| ("x-nora-bypass-token", t))
                    .into_iter()
                    .collect();
                let get = send_with_headers(&ctx.app, Method::GET, path, headers.clone(), "").await;
                let head = send_with_headers(&ctx.app, Method::HEAD, path, headers, "").await;
                assert_eq!(
                    decided(&head),
                    decided(&get),
                    "{mode:?} {path} token {token:?}"
                );
            }
        }
    }
}

// ── docker ──────────────────────────────────────────────────────────────────

/// Push `blob` into repository `name` the way a client does, monolithically.
async fn push_blob(ctx: &TestContext, name: &str, blob: &[u8]) -> String {
    let digest = sha256(blob);
    let url = format!("/v2/{name}/blobs/uploads/?digest={digest}");
    let resp = send(&ctx.app, Method::POST, &url, Body::from(blob.to_vec())).await;
    assert_eq!(resp.status(), StatusCode::CREATED, "push {name}");
    digest
}

async fn head_and_get(ctx: &TestContext, url: &str) -> (Decided, Decided) {
    let head = send(&ctx.app, Method::HEAD, url, "").await;
    let get = send(&ctx.app, Method::GET, url, "").await;
    (decided(&head), decided(&get))
}

/// A blob of an image curation refuses — by name, by `name@digest`, by an integrity rule on its
/// hash — is refused by HEAD exactly as by GET, without its size.
#[tokio::test]
async fn docker_head_blob_refusal_agrees_with_get() {
    let blob = b"layer of a refused image".to_vec();
    let digest = sha256(&blob);
    let dir = tempfile::TempDir::new().unwrap();
    let blocklist = rules(
        &dir,
        "blocklist.json",
        &format!(
            r#"{{"version": 1, "rules": [
                {{"registry": "docker", "name": "evil/*", "version": "*", "reason": "blocked name"}},
                {{"registry": "docker", "name": "pinned/img", "version": "{digest}", "reason": "blocked digest"}}
            ]}}"#
        ),
    );
    let allowlist = rules(
        &dir,
        "allowlist.json",
        &format!(
            r#"{{"version": 1, "entries": [
                {{"registry": "docker", "name": "good/img", "version": "{digest}", "integrity": "sha256:{zeros}"}},
                {{"registry": "docker", "name": "pinned/img", "version": "{digest}"}},
                {{"registry": "docker", "name": "evil/img", "version": "{digest}"}}
            ]}}"#,
            zeros = "0".repeat(64)
        ),
    );
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.blocklist_path = Some(blocklist);
        cfg.curation.allowlist_path = Some(allowlist);
    });
    for name in ["evil/img", "pinned/img", "good/img"] {
        push_blob(&ctx, name, &blob).await;
        let url = format!("/v2/{name}/blobs/{digest}");
        let (head, get) = head_and_get(&ctx, &url).await;
        assert!(
            matches!(get, Decided::Refused { status: 403, .. }),
            "{name}: GET {get:?}"
        );
        assert_eq!(head, get, "{name}");
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        assert_ne!(
            head.headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some(blob.len().to_string().as_str()),
            "{name}: a refused HEAD names no blob size"
        );
    }
}

/// A blob not in the cache, with an upstream configured: the integrity refusal GET gives before
/// it asks any upstream, HEAD gives too — and neither asks the upstream.
#[tokio::test]
async fn docker_head_blob_cold_cache_gives_the_integrity_refusal() {
    use wiremock::MockServer;
    let upstream = MockServer::start().await;
    let digest = sha256(b"a layer never cached");
    let dir = tempfile::TempDir::new().unwrap();
    let allowlist = rules(
        &dir,
        "allowlist.json",
        &format!(
            r#"{{"version": 1, "entries": [
                {{"registry": "docker", "name": "good/img", "version": "{digest}", "integrity": "sha256:{zeros}"}}
            ]}}"#,
            zeros = "0".repeat(64)
        ),
    );
    let url = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.allowlist_path = Some(allowlist);
        cfg.docker.upstreams = vec![crate::test_helpers::docker_upstream(url)];
    });
    let (head, get) = head_and_get(&ctx, &format!("/v2/good/img/blobs/{digest}")).await;
    assert!(
        matches!(&get, Decided::Refused { status: 403, rule: Some(r), .. } if r == "allowlist:integrity"),
        "GET {get:?}"
    );
    assert_eq!(head, get);
    assert!(
        upstream.received_requests().await.unwrap().is_empty(),
        "nobody asked the upstream"
    );
}

/// A blob the store lists but cannot open: GET finds no copy it can serve, so HEAD does not
/// describe one either.
#[tokio::test]
async fn docker_head_blob_does_not_describe_a_copy_get_cannot_open() {
    let (storage, outage) = outage_storage();
    let ctx = create_test_context_with_storage_and_config(storage, |_| {});
    let blob = b"a layer the store cannot open".to_vec();
    let digest = push_blob(&ctx, "alpine", &blob).await;
    outage.fail_reads_of(&digest);
    let url = format!("/v2/alpine/blobs/{digest}");
    let get = send(&ctx.app, Method::GET, &url, "").await;
    let head = send(&ctx.app, Method::HEAD, &url, "").await;
    assert_eq!(get.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        head.status(),
        StatusCode::NOT_FOUND,
        "HEAD describes only a copy GET could open"
    );
}

/// The bypass token opens HEAD as it opens GET and lifts neither the integrity rule nor the
/// quarantine; an internal image's local blob is served by both, a missing one is 404 for both.
#[tokio::test]
async fn docker_head_blob_token_and_internal_agree_with_get() {
    let blob = b"layer for the exceptions".to_vec();
    let digest = sha256(&blob);
    let dir = tempfile::TempDir::new().unwrap();
    let blocklist = rules(
        &dir,
        "blocklist.json",
        r#"{"version": 1, "rules": [
            {"registry": "docker", "name": "evil/*", "version": "*", "reason": "blocked"},
            {"registry": "docker", "name": "corp/*", "version": "*", "reason": "blocked"}
        ]}"#,
    );
    let allowlist = rules(
        &dir,
        "allowlist.json",
        &format!(
            r#"{{"version": 1, "entries": [
                {{"registry": "docker", "name": "good/img", "version": "{digest}", "integrity": "sha256:{zeros}"}},
                {{"registry": "docker", "name": "evil/img", "version": "{digest}"}},
                {{"registry": "docker", "name": "corp/app", "version": "{digest}"}}
            ]}}"#,
            zeros = "0".repeat(64)
        ),
    );
    let upstream = wiremock::MockServer::start().await;
    let upstream_url = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.blocklist_path = Some(blocklist);
        cfg.curation.allowlist_path = Some(allowlist);
        cfg.curation.internal_namespaces = vec!["corp/*".to_string()];
        cfg.curation.bypass_token = Some(crate::secrets::ProtectedString::from("let-me-in"));
        cfg.docker.upstreams = vec![crate::test_helpers::docker_upstream(upstream_url)];
    });
    for name in ["evil/img", "good/img", "corp/app"] {
        push_blob(&ctx, name, &blob).await;
    }
    let token = vec![("x-nora-bypass-token", "let-me-in")];
    for (name, want_get) in [
        ("evil/img", StatusCode::OK),
        ("good/img", StatusCode::FORBIDDEN),
        ("corp/app", StatusCode::OK),
    ] {
        let url = format!("/v2/{name}/blobs/{digest}");
        let get = send_with_headers(&ctx.app, Method::GET, &url, token.clone(), "").await;
        let head = send_with_headers(&ctx.app, Method::HEAD, &url, token.clone(), "").await;
        assert_eq!(get.status(), want_get, "{name}");
        assert_eq!(decided(&head), decided(&get), "{name}");
    }
    let other = sha256(b"never pushed");
    let (head, get) = head_and_get(&ctx, &format!("/v2/corp/app/blobs/{other}")).await;
    assert_eq!(head, Decided::Passed);
    assert_eq!(get, Decided::Passed);
    let head = send(
        &ctx.app,
        Method::HEAD,
        &format!("/v2/corp/app/blobs/{other}"),
        "",
    )
    .await;
    assert_eq!(head.status(), StatusCode::NOT_FOUND);
    assert!(
        upstream.received_requests().await.unwrap().is_empty(),
        "an internal image's missing blob is never asked of an upstream"
    );
}

/// Curation off, audit, enforce × quarantine off, observe, enforce (digest pending) × no token,
/// the token: HEAD decides as GET for a blob refused by name and for one let through.
#[tokio::test]
async fn docker_head_blob_decides_as_get_in_every_mode() {
    let blob = b"layer for the mode matrix".to_vec();
    let digest = sha256(&blob);
    for mode in [
        CurationMode::Off,
        CurationMode::Audit,
        CurationMode::Enforce,
    ] {
        for quarantine in [
            QuarantineMode::Off,
            QuarantineMode::Observe,
            QuarantineMode::Enforce,
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let blocklist = rules(
                &dir,
                "blocklist.json",
                r#"{"version": 1, "rules": [{"registry": "docker", "name": "evil/*", "version": "*", "reason": "blocked"}]}"#,
            );
            let (m, q) = (mode.clone(), quarantine.clone());
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.curation.mode = m;
                cfg.curation.blocklist_path = Some(blocklist);
                cfg.curation.bypass_token =
                    Some(crate::secrets::ProtectedString::from("let-me-in"));
                cfg.curation.quarantine = Some(q);
                cfg.curation.quarantine_ttl = Some("7d".to_string());
            });
            for name in ["evil/img", "fine/img"] {
                push_blob(&ctx, name, &blob).await;
            }
            ctx.state
                .digest_store
                .record("docker", &digest, NO_UPSTREAM, None);
            for name in ["evil/img", "fine/img"] {
                let url = format!("/v2/{name}/blobs/{digest}");
                for token in [None, Some("let-me-in")] {
                    let headers: Vec<(&str, &str)> = token
                        .map(|t| ("x-nora-bypass-token", t))
                        .into_iter()
                        .collect();
                    let get =
                        send_with_headers(&ctx.app, Method::GET, &url, headers.clone(), "").await;
                    let head = send_with_headers(&ctx.app, Method::HEAD, &url, headers, "").await;
                    assert_eq!(
                        decided(&head),
                        decided(&get),
                        "{mode:?} quarantine {quarantine:?} {name} token {token:?}"
                    );
                }
            }
        }
    }
}

/// One version of the rules decides a whole request: a reload while the request waits on the
/// store does not change the rules the rest of it reads. Rules A let the name through and refuse
/// the hash; rules B refuse the name and have no integrity rule.
#[tokio::test]
async fn docker_blob_request_reads_one_version_of_the_rules() {
    let blob = b"layer read under one version of the rules".to_vec();
    let digest = sha256(&blob);
    let dir = tempfile::TempDir::new().unwrap();
    let allowlist = rules(
        &dir,
        "allowlist.json",
        &format!(
            r#"{{"version": 1, "entries": [
                {{"registry": "docker", "name": "good/img", "version": "{digest}", "integrity": "sha256:{zeros}"}}
            ]}}"#,
            zeros = "0".repeat(64)
        ),
    );
    let blocklist = rules(
        &dir,
        "blocklist.json",
        r#"{"version": 1, "rules": [{"registry": "docker", "name": "good/*", "version": "*", "reason": "blocked"}]}"#,
    );
    for method in [Method::HEAD, Method::GET] {
        let (storage, outage) = outage_storage();
        let a = allowlist.clone();
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.allowlist_path = Some(a);
        });
        push_blob(&ctx, "good/img", &blob).await;
        let mut rules_b = (*ctx.state.config).clone();
        rules_b.curation.allowlist_path = None;
        rules_b.curation.blocklist_path = Some(blocklist.clone());
        let engine_b = crate::build_curation_engine(&rules_b).unwrap();

        outage.silence();
        let url = format!("/v2/good/img/blobs/{digest}");
        // The request decides on the name and then waits on the silent store; the reload lands
        // while it waits. Both run on this task: no task is started.
        let request = async { decided(&send(&ctx.app, method.clone(), &url, "").await) };
        let reload = async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            ctx.state
                .reloadable
                .store(std::sync::Arc::new(crate::ReloadableConfig {
                    curation_engine: engine_b,
                    bypass_token: None,
                    loaded_at: 0,
                }));
            outage.end();
        };
        let (got, ()) = tokio::join!(request, reload);
        assert!(
            matches!(&got, Decided::Refused { status: 403, rule: Some(r), .. } if r == "allowlist:integrity"),
            "{method}: the request read the rules it started with: {got:?}"
        );
    }
}

// ── deb / rpm proxied packages ──────────────────────────────────────────────

/// A context with a proxied deb repo `debian` and a proxied rpm repo `fedora` (upstream
/// unreachable), the quarantine in `quarantine`, a 7-day TTL.
fn repo_context(
    storage: Option<crate::storage::Storage>,
    quarantine: QuarantineMode,
) -> TestContext {
    use crate::config::registry::RepoProxyEntry;
    let customize = move |cfg: &mut crate::config::Config| {
        cfg.deb.enabled = true;
        cfg.rpm.enabled = true;
        cfg.deb.proxies.insert(
            "debian".to_string(),
            RepoProxyEntry::Simple(NO_UPSTREAM.to_string()),
        );
        cfg.rpm.proxies.insert(
            "fedora".to_string(),
            RepoProxyEntry::Simple(NO_UPSTREAM.to_string()),
        );
        cfg.curation.quarantine = Some(quarantine);
        cfg.curation.quarantine_ttl = Some("7d".to_string());
    };
    match storage {
        Some(storage) => create_test_context_with_storage_and_config(storage, customize),
        None => create_test_context_with_config(customize),
    }
}

const DEB_PATH: &str = "pool/main/h/hello/hello_1.0_amd64.deb";
const RPM_PATH: &str = "Packages/h/hello-1.0-1.x86_64.rpm";

/// The two proxied packages: (registry, URL, storage key).
fn packages() -> [(&'static str, String, String); 2] {
    [
        (
            "deb",
            format!("/deb/debian/{DEB_PATH}"),
            format!("deb/debian/{DEB_PATH}"),
        ),
        (
            "rpm",
            format!("/rpm/fedora/{RPM_PATH}"),
            format!("rpm/fedora/{RPM_PATH}"),
        ),
    ]
}

/// A cached proxied package whose digest is still in its cooldown is refused by HEAD as by GET.
#[tokio::test]
async fn repo_head_refuses_a_pending_package_like_get() {
    let ctx = repo_context(None, QuarantineMode::Enforce);
    for (registry, url, key) in packages() {
        let bytes = format!("{registry} package bytes").into_bytes();
        ctx.state.storage.put(&key, &bytes).await.unwrap();
        ctx.state
            .digest_store
            .record(registry, &sha256(&bytes), NO_UPSTREAM, None);
        let (head, get) = head_and_get(&ctx, &url).await;
        assert!(
            matches!(
                get,
                Decided::Refused {
                    status: 403,
                    quarantine: Some(_),
                    ..
                }
            ),
            "{registry}: GET {get:?}"
        );
        assert_eq!(head, get, "{registry}");
    }
}

/// No first-seen yet: the gate records it and holds the package — HEAD and GET alike, one record;
/// a package past its TTL passes both; observe passes both.
#[tokio::test]
async fn repo_head_follows_the_quarantine_clock_like_get() {
    let ctx = repo_context(None, QuarantineMode::Enforce);
    for (registry, url, key) in packages() {
        let bytes = format!("{registry} new package").into_bytes();
        ctx.state.storage.put(&key, &bytes).await.unwrap();
        let before = ctx.state.digest_store.len();
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        let get = send(&ctx.app, Method::GET, &url, "").await;
        assert!(
            matches!(decided(&head), Decided::Refused { status: 403, .. }),
            "{registry}: HEAD of a package new to this mirror is held"
        );
        assert_eq!(decided(&head), decided(&get), "{registry}");
        assert_eq!(
            ctx.state.digest_store.len(),
            before + 1,
            "{registry}: one record"
        );
    }

    let ctx = repo_context(None, QuarantineMode::Enforce);
    for (registry, url, key) in packages() {
        let bytes = format!("{registry} old package").into_bytes();
        ctx.state.storage.put(&key, &bytes).await.unwrap();
        ctx.state
            .digest_store
            .record(registry, &sha256(&bytes), NO_UPSTREAM, Some(0));
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        assert_eq!(head.status(), StatusCode::OK, "{registry}: mature");
        assert_eq!(
            head.headers().get("content-length").unwrap(),
            &bytes.len().to_string()
        );
        let get = send(&ctx.app, Method::GET, &url, "").await;
        assert_eq!(get.status(), StatusCode::OK, "{registry}: mature");
    }

    let ctx = repo_context(None, QuarantineMode::Observe);
    for (registry, url, key) in packages() {
        let bytes = format!("{registry} observed package").into_bytes();
        ctx.state.storage.put(&key, &bytes).await.unwrap();
        let (head, get) = head_and_get(&ctx, &url).await;
        assert_eq!(head, Decided::Passed, "{registry}");
        assert_eq!(get, Decided::Passed, "{registry}");
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        assert_eq!(head.status(), StatusCode::OK, "{registry}");
    }
}

/// Quarantine off: HEAD answers as before — status, length and type from `stat`, the body never
/// read, nothing recorded; a path the upstream URL cannot carry keeps its old answer.
#[tokio::test]
async fn repo_head_with_quarantine_off_is_unchanged() {
    let (storage, counts) = op_counting_storage();
    let ctx = repo_context(Some(storage), QuarantineMode::Off);
    for (registry, url, key) in packages() {
        let bytes = format!("{registry} package").into_bytes();
        ctx.state.storage.put(&key, &bytes).await.unwrap();
        counts.reset();
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        assert_eq!(head.status(), StatusCode::OK, "{registry}");
        assert_eq!(
            head.headers().get("content-length").unwrap(),
            &bytes.len().to_string()
        );
        assert!(head.headers().get("content-type").is_some());
        let snapshot = counts.snapshot();
        assert_eq!(
            snapshot.get("get").copied().unwrap_or(0)
                + snapshot.get("get_reader").copied().unwrap_or(0),
            0,
            "{registry}: the body is not read: {snapshot:?}"
        );
        assert!(body_bytes(head).await.is_empty());
    }
    assert!(ctx.state.digest_store.is_empty(), "nothing recorded");
    // `^` is no byte of a Debian path: GET refuses it before the upstream, HEAD with the
    // quarantine off answers as it always did.
    let odd = "/deb/debian/pool/main/h/hello/hello_1.0^1_amd64.deb";
    let head = send(&ctx.app, Method::HEAD, odd, "").await;
    assert_eq!(head.status(), StatusCode::NOT_FOUND);

    let ctx = repo_context(None, QuarantineMode::Enforce);
    let head = send(&ctx.app, Method::HEAD, odd, "").await;
    let get = send(&ctx.app, Method::GET, odd, "").await;
    assert_eq!(get.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        head.status(),
        get.status(),
        "quarantine on: HEAD checks the path as GET"
    );
}

/// A cached copy that fails its integrity check is no copy GET would serve from the cache — GET's
/// stream finds it and cuts the body: HEAD answers 404, not 200 with its size.
#[tokio::test]
async fn repo_head_does_not_describe_a_tampered_copy() {
    let (storage, outage) = outage_storage();
    let ctx = repo_context(Some(storage), QuarantineMode::Enforce);
    for (registry, url, key) in packages() {
        let bytes = format!("{registry} package to tamper").into_bytes();
        ctx.state.storage.put(&key, &bytes).await.unwrap();
        ctx.state
            .digest_store
            .record(registry, &sha256(&bytes), NO_UPSTREAM, Some(0));
        let suffix = key.rsplit('/').next().unwrap().to_string();
        outage.fault_reads_of(&suffix, ReadFault::Tampered);
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        assert_eq!(head.status(), StatusCode::NOT_FOUND, "{registry}");
        let get = send(&ctx.app, Method::GET, &url, "").await;
        assert!(
            axum::body::to_bytes(get.into_body(), usize::MAX)
                .await
                .is_err(),
            "{registry}: GET does not deliver the tampered copy either"
        );
    }
}

// ── auth ────────────────────────────────────────────────────────────────────

/// HEAD meets the same authentication branches as GET: closed without credentials, anonymous
/// read, Docker anonymous pull.
#[tokio::test]
async fn head_meets_the_same_auth_branches_as_get() {
    use crate::test_helpers::{
        create_test_context_with_anonymous_read, create_test_context_with_auth,
        create_test_context_with_docker_anon_pull,
    };
    let digest = sha256(b"any");
    let urls = [
        "/raw/file.bin".to_string(),
        format!("/v2/alpine/blobs/{digest}"),
        format!("/deb/debian/{DEB_PATH}"),
    ];
    for (label, ctx) in [
        (
            "closed",
            create_test_context_with_auth(&[("alice", "secret")]),
        ),
        (
            "anonymous_read",
            create_test_context_with_anonymous_read(&[("alice", "secret")]),
        ),
        (
            "docker_anon_pull",
            create_test_context_with_docker_anon_pull(&[("alice", "secret")]),
        ),
    ] {
        for url in &urls {
            let head = send(&ctx.app, Method::HEAD, url, "").await;
            let get = send(&ctx.app, Method::GET, url, "").await;
            assert_eq!(
                head.status() == StatusCode::UNAUTHORIZED,
                get.status() == StatusCode::UNAUTHORIZED,
                "{label} {url}: HEAD {} GET {}",
                head.status(),
                get.status()
            );
        }
    }
}

// ── old data ────────────────────────────────────────────────────────────────

/// Write `bytes` under `key` the way data from before pins were recorded sits in the store: the
/// file only, no pin (`Storage::put` would record one).
fn put_without_pin(ctx: &TestContext, key: &str, bytes: &[u8]) {
    let path = ctx._tempdir.path().join(key);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A proxied deb or rpm package cached before pins were recorded: HEAD decides on it as GET does
/// — held within its cooldown, served past it with its size, and with the quarantine off HEAD
/// answers from `stat` as before.
#[tokio::test]
async fn repo_head_on_a_cache_without_a_pin_decides_as_get() {
    for (quarantine, recorded, want) in [
        (QuarantineMode::Enforce, Some(None), StatusCode::FORBIDDEN),
        (QuarantineMode::Enforce, Some(Some(0)), StatusCode::OK),
        (QuarantineMode::Off, None, StatusCode::OK),
    ] {
        let ctx = repo_context(None, quarantine.clone());
        for (registry, url, key) in packages() {
            let bytes = format!("{registry} package cached before pins").into_bytes();
            put_without_pin(&ctx, &key, &bytes);
            assert!(ctx.state.storage.pin(&key).await.is_none(), "{registry}");
            if let Some(at) = recorded {
                ctx.state
                    .digest_store
                    .record(registry, &sha256(&bytes), NO_UPSTREAM, at);
            }
            let case = format!("{registry} quarantine {quarantine:?} recorded {recorded:?}");
            let head = send(&ctx.app, Method::HEAD, &url, "").await;
            let get = send(&ctx.app, Method::GET, &url, "").await;
            assert_eq!(head.status(), want, "{case}: HEAD");
            assert_eq!(decided(&head), decided(&get), "{case}");
            if want == StatusCode::OK {
                assert_eq!(
                    head.headers().get("content-length").unwrap(),
                    &bytes.len().to_string(),
                    "{case}"
                );
                assert_eq!(&body_bytes(get).await[..], &bytes[..], "{case}");
            }
        }
    }
}

/// A raw file stored before pins were recorded: HEAD and GET serve it, and HEAD names no `ETag`
/// it has no pin for.
#[tokio::test]
async fn raw_head_on_a_file_without_a_pin_names_no_etag() {
    let ctx = create_test_context_with_config(|_| {});
    let bytes = b"raw file from before pins".to_vec();
    put_without_pin(&ctx, "raw/old.bin", &bytes);
    let head = send(&ctx.app, Method::HEAD, "/raw/old.bin", "").await;
    assert_eq!(head.status(), StatusCode::OK);
    assert!(head.headers().get("etag").is_none());
    assert_eq!(
        head.headers().get("content-length").unwrap(),
        &bytes.len().to_string()
    );
    let get = send(&ctx.app, Method::GET, "/raw/old.bin", "").await;
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(&body_bytes(get).await[..], &bytes[..]);
}

/// A Docker blob stored only under its pre-namespace (legacy) key: with the namespaced key
/// absent, GET serves the legacy copy and HEAD describes it; with the namespaced key failing to
/// open, GET does not fall back to the legacy copy and HEAD does not describe it.
#[tokio::test]
async fn docker_head_blob_follows_get_to_a_legacy_copy() {
    let bytes = b"layer stored under its legacy key".to_vec();
    let digest = sha256(&bytes);
    for transient in [false, true] {
        let (storage, outage) = outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.docker.upstreams = vec![crate::test_helpers::docker_upstream(NO_UPSTREAM)];
        });
        ctx.state
            .storage
            .put(&format!("docker/app/blobs/{digest}"), &bytes)
            .await
            .unwrap();
        if transient {
            outage.fail_reads_of(&format!("127.0.0.1/app/blobs/{digest}"));
        }
        let url = format!("/v2/app/blobs/{digest}");
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        let get = send(&ctx.app, Method::GET, &url, "").await;
        if transient {
            assert_ne!(get.status(), StatusCode::OK, "GET does not fall back");
            assert_eq!(head.status(), StatusCode::NOT_FOUND, "nor does HEAD");
        } else {
            assert_eq!(head.status(), StatusCode::OK);
            assert_eq!(
                head.headers().get("content-length").unwrap(),
                &bytes.len().to_string()
            );
            assert_eq!(get.status(), StatusCode::OK);
            assert_eq!(&body_bytes(get).await[..], &bytes[..]);
        }
    }
}

// ── range and conditions ────────────────────────────────────────────────────

/// A `Range` or a condition of the request is not a refusal: an allowed blob with a range it
/// cannot satisfy is 416 for GET and 200 for HEAD — both let through; a refused blob is refused
/// by both whatever the request asks, with the same rule and reason.
#[tokio::test]
async fn a_range_or_condition_does_not_change_the_decision() {
    let blob = b"layer asked in ranges".to_vec();
    let dir = tempfile::TempDir::new().unwrap();
    let blocklist = rules(
        &dir,
        "blocklist.json",
        r#"{"version": 1, "rules": [
            {"registry": "docker", "name": "evil/*", "version": "*", "reason": "blocked name"},
            {"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked path"}
        ]}"#,
    );
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.curation.mode = CurationMode::Enforce;
        cfg.curation.blocklist_path = Some(blocklist);
    });
    let digest = push_blob(&ctx, "fine/img", &blob).await;
    push_blob(&ctx, "evil/img", &blob).await;
    for path in ["/raw/open.bin", "/raw/secret.bin"] {
        let put = send(&ctx.app, Method::PUT, path, blob.clone()).await;
        assert_eq!(put.status(), StatusCode::OK, "{path}");
    }
    let etag = send(&ctx.app, Method::HEAD, "/raw/open.bin", "")
        .await
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    for (url, refused) in [
        (format!("/v2/fine/img/blobs/{digest}"), false),
        (format!("/v2/evil/img/blobs/{digest}"), true),
        ("/raw/open.bin".to_string(), false),
        ("/raw/secret.bin".to_string(), true),
    ] {
        for ask in [
            ("range", "bytes=100000-"),
            ("range", "bytes=0-3"),
            ("if-none-match", etag.as_str()),
        ] {
            let get = send_with_headers(&ctx.app, Method::GET, &url, vec![ask], "").await;
            let head = send_with_headers(&ctx.app, Method::HEAD, &url, vec![ask], "").await;
            let (head, get) = (decided(&head), decided(&get));
            assert_eq!(head, get, "{url} {ask:?}");
            if refused {
                assert!(
                    matches!(
                        &get,
                        Decided::Refused {
                            status: 403,
                            reason: Some(_),
                            ..
                        }
                    ),
                    "{url} {ask:?}: {get:?}"
                );
            } else {
                assert_eq!(get, Decided::Passed, "{url} {ask:?}");
            }
        }
    }
    let unsatisfiable = send_with_headers(
        &ctx.app,
        Method::GET,
        &format!("/v2/fine/img/blobs/{digest}"),
        vec![("range", "bytes=100000-")],
        "",
    )
    .await;
    assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
}

// ── every credential ────────────────────────────────────────────────────────

fn basic(user: &str, password: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

/// A kind of credential: its name, its headers, whether it reads a Docker (`true`) or another
/// object.
type Credential<'a> = (&'a str, Vec<(&'a str, &'a str)>, fn(bool) -> bool);

/// An allowed and a refused object in every format — raw, Docker blob, proxied deb, proxied rpm —
/// asked with every kind of credential: Basic, a read-only API token, an anonymous Docker Bearer,
/// the bypass token with no credentials, nothing. HEAD and GET reach the same outcome, and it is
/// the expected one: the allowed object served, the refused one refused with its reason, a
/// caller without the right to read stopped before any decision is taken.
#[tokio::test]
async fn head_and_get_reach_the_expected_outcome_for_every_credential() {
    use crate::config::registry::RepoProxyEntry;
    let dir = tempfile::TempDir::new().unwrap();
    let blocklist = rules(
        &dir,
        "blocklist.json",
        r#"{"version": 1, "rules": [
            {"registry": "docker", "name": "evil/*", "version": "*", "reason": "blocked name"},
            {"registry": "raw", "name": "secret*", "version": "*", "reason": "blocked path"}
        ]}"#,
    );
    let ctx = crate::test_helpers::create_test_context_with_auth_and_config(
        &[("alice", "secret")],
        move |cfg| {
            cfg.auth.docker_anon_pull = true;
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
            cfg.curation.bypass_token = Some(crate::secrets::ProtectedString::from("let-me-in"));
            cfg.curation.quarantine = Some(QuarantineMode::Enforce);
            cfg.curation.quarantine_ttl = Some("7d".to_string());
            cfg.deb.enabled = true;
            cfg.rpm.enabled = true;
            cfg.deb.proxies.insert(
                "debian".to_string(),
                RepoProxyEntry::Simple(NO_UPSTREAM.to_string()),
            );
            cfg.rpm.proxies.insert(
                "fedora".to_string(),
                RepoProxyEntry::Simple(NO_UPSTREAM.to_string()),
            );
        },
    );
    let storage = &ctx.state.storage;
    let blob = b"layer for the credential matrix".to_vec();
    let digest = sha256(&blob);
    for name in ["fine/img", "evil/img"] {
        storage
            .put(&format!("docker/{name}/blobs/{digest}"), &blob)
            .await
            .unwrap();
    }
    for key in ["raw/open.bin", "raw/secret.bin"] {
        storage.put(key, b"raw bytes").await.unwrap();
    }
    // (URL, refused, Docker): a refused deb/rpm package is one still in its cooldown.
    let mut objects = vec![
        ("/raw/open.bin".to_string(), false, false),
        ("/raw/secret.bin".to_string(), true, false),
        (format!("/v2/fine/img/blobs/{digest}"), false, true),
        (format!("/v2/evil/img/blobs/{digest}"), true, true),
    ];
    // (registry, key, first seen, refused): a package past its cooldown, one within it.
    let packages = [
        (
            "deb",
            "deb/debian/pool/main/h/old/old_1.0_amd64.deb",
            Some(0),
            false,
        ),
        (
            "deb",
            "deb/debian/pool/main/h/new/new_1.0_amd64.deb",
            None,
            true,
        ),
        (
            "rpm",
            "rpm/fedora/Packages/h/old-1.0-1.x86_64.rpm",
            Some(0),
            false,
        ),
        (
            "rpm",
            "rpm/fedora/Packages/h/new-1.0-1.x86_64.rpm",
            None,
            true,
        ),
    ];
    for (registry, key, first_seen, refused) in packages {
        let bytes = format!("{key} bytes").into_bytes();
        storage.put(key, &bytes).await.unwrap();
        ctx.state
            .digest_store
            .record(registry, &sha256(&bytes), NO_UPSTREAM, first_seen);
        objects.push((format!("/{key}"), refused, false));
    }

    let read_token = format!(
        "Bearer {}",
        ctx.state
            .tokens
            .as_ref()
            .unwrap()
            .create_token("alice", 30, None, crate::tokens::Role::Read)
            .unwrap()
    );
    let anon = send(
        &ctx.app,
        Method::GET,
        "/api/docker/token?service=nora&scope=repository:fine/img:pull",
        "",
    )
    .await;
    assert_eq!(anon.status(), StatusCode::OK);
    let anon: serde_json::Value = serde_json::from_slice(&body_bytes(anon).await).unwrap();
    let anon_bearer = format!("Bearer {}", anon["token"].as_str().unwrap());
    let alice = basic("alice", "secret");

    // Who may read what: Basic and the read token read everything; Docker reads need no
    // credentials here (`docker_anon_pull`), an anonymous Bearer reads Docker only; nothing else
    // reads without credentials, and the bypass token is not a credential.
    let credentials: [Credential; 5] = [
        ("basic", vec![("authorization", alice.as_str())], |_| true),
        (
            "read token",
            vec![("authorization", read_token.as_str())],
            |_| true,
        ),
        (
            "anonymous docker bearer",
            vec![("authorization", anon_bearer.as_str())],
            |docker| docker,
        ),
        (
            "bypass, no credentials",
            vec![("x-nora-bypass-token", "let-me-in")],
            |docker| docker,
        ),
        ("nothing", vec![], |docker| docker),
    ];
    for (label, headers, reads) in credentials {
        for (url, refused, docker) in &objects {
            let records = ctx.state.digest_store.len();
            let get = send_with_headers(&ctx.app, Method::GET, url, headers.clone(), "").await;
            let head = send_with_headers(&ctx.app, Method::HEAD, url, headers.clone(), "").await;
            let case = format!("{label} {url}");
            assert_eq!(head.status(), get.status(), "{case}");
            assert_eq!(decided(&head), decided(&get), "{case}");
            assert_eq!(
                ctx.state.digest_store.len(),
                records,
                "{case}: nothing recorded"
            );
            let bypassed = label.starts_with("bypass") && *docker;
            if !reads(*docker) {
                assert_eq!(get.status(), StatusCode::UNAUTHORIZED, "{case}");
            } else if *refused && !bypassed {
                assert!(
                    matches!(decided(&get), Decided::Refused { status: 403, .. }),
                    "{case}: {:?}",
                    decided(&get)
                );
            } else {
                assert_eq!(get.status(), StatusCode::OK, "{case}");
            }
        }
    }
}

// ── object stores ───────────────────────────────────────────────────────────

/// An object store on `server` holding `objects` (a key suffix and its bytes); a key ending with
/// `refused` answers 403 to every read; anything else is not there.
async fn object_store_fixture(
    server: &wiremock::MockServer,
    objects: &[(&str, &[u8])],
    refused: &str,
) {
    use wiremock::{Mock, ResponseTemplate};
    // The key as the store client sent it, decoded: GCS escapes `_` and `.` in the path.
    fn ends_with(suffix: String) -> impl Fn(&wiremock::Request) -> bool {
        move |req: &wiremock::Request| {
            let raw = req.url.path().as_bytes();
            let mut path = Vec::with_capacity(raw.len());
            let mut i = 0;
            while i < raw.len() {
                let hex = raw
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok());
                match (raw[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
                    (b'%', Some(byte)) => {
                        path.push(byte);
                        i += 3;
                    }
                    (byte, _) => {
                        path.push(byte);
                        i += 1;
                    }
                }
            }
            path.ends_with(suffix.as_bytes())
        }
    }
    for (suffix, bytes) in objects {
        Mock::given(ends_with(suffix.to_string()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(bytes.to_vec())
                    .insert_header("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT")
                    .insert_header("etag", "\"fixture\""),
            )
            .with_priority(1)
            .mount(server)
            .await;
    }
    Mock::given(ends_with(refused.to_string()))
        .respond_with(ResponseTemplate::new(403))
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(404))
        .with_priority(10)
        .mount(server)
        .await;
}

/// On an object store, a cache hit and a copy the store refuses to read: a Docker blob and a
/// proxied deb package (quarantine on, past its cooldown) are served by GET and described by
/// HEAD from the bytes the store answers; a copy the store refuses is served by neither.
async fn head_decides_as_get_on_an_object_store(storage: crate::storage::Storage, label: &str) {
    let blob = b"layer kept in an object store".to_vec();
    let digest = sha256(&blob);
    let package = b"deb package kept in an object store".to_vec();
    let ctx = repo_context(Some(storage), QuarantineMode::Enforce);
    ctx.state
        .digest_store
        .record("deb", &sha256(&package), NO_UPSTREAM, Some(0));
    for (url, bytes) in [
        (format!("/v2/alpine/blobs/{digest}"), &blob),
        (format!("/deb/debian/{DEB_PATH}"), &package),
    ] {
        let head = send(&ctx.app, Method::HEAD, &url, "").await;
        let get = send(&ctx.app, Method::GET, &url, "").await;
        assert_eq!(head.status(), StatusCode::OK, "{label} {url}");
        assert_eq!(
            head.headers().get("content-length").unwrap(),
            &bytes.len().to_string(),
            "{label} {url}"
        );
        assert_eq!(get.status(), StatusCode::OK, "{label} {url}");
        assert_eq!(&body_bytes(get).await[..], &bytes[..], "{label} {url}");
    }
    let refused = sha256(b"a layer the store refuses to read");
    let url = format!("/v2/alpine/blobs/{refused}");
    let head = send(&ctx.app, Method::HEAD, &url, "").await;
    let get = send(&ctx.app, Method::GET, &url, "").await;
    assert_ne!(get.status(), StatusCode::OK, "{label}: GET");
    assert_eq!(head.status(), StatusCode::NOT_FOUND, "{label}: HEAD");
    assert_eq!(decided(&head), decided(&get), "{label}");
}

fn object_store_objects<'a>(blob: &'a [u8], package: &'a [u8]) -> [(String, &'a [u8]); 2] {
    [
        (sha256(blob).trim_start_matches("sha256:").to_string(), blob),
        ("hello_1.0_amd64.deb".to_string(), package),
    ]
}

#[tokio::test]
async fn head_decides_as_get_on_s3() {
    let server = wiremock::MockServer::start().await;
    let (blob, package) = (
        b"layer kept in an object store".to_vec(),
        b"deb package kept in an object store".to_vec(),
    );
    let objects = object_store_objects(&blob, &package);
    let objects: Vec<(&str, &[u8])> = objects.iter().map(|(k, b)| (k.as_str(), *b)).collect();
    let refused = sha256(b"a layer the store refuses to read");
    object_store_fixture(&server, &objects, refused.trim_start_matches("sha256:")).await;
    let storage = crate::storage::Storage::new_s3(
        &server.uri(),
        "bucket",
        "us-east-1",
        Some("access"),
        Some("secret"),
        false,
        &[],
    );
    head_decides_as_get_on_an_object_store(storage, "s3").await;
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path().contains("bucket")),
        "the store was asked"
    );
}

#[test]
fn head_decides_as_get_on_gcs() {
    // The GCS client reads the environment while it is built.
    let _lock = crate::test_env::env_lock();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = wiremock::MockServer::start().await;
        let (blob, package) = (
            b"layer kept in an object store".to_vec(),
            b"deb package kept in an object store".to_vec(),
        );
        let objects = object_store_objects(&blob, &package);
        let objects: Vec<(&str, &[u8])> =
            objects.iter().map(|(k, b)| (k.as_str(), *b)).collect();
        let refused = sha256(b"a layer the store refuses to read");
        object_store_fixture(&server, &objects, refused.trim_start_matches("sha256:")).await;
        let key = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            key.path(),
            r#"{"disable_oauth": true, "private_key": "unused", "private_key_id": "unused", "client_email": "nora@test"}"#,
        )
        .unwrap();
        let storage = crate::storage::Storage::new_gcs(
            "bucket",
            Some(key.path().to_str().unwrap()),
            Some(&server.uri()),
            &[],
        );
        head_decides_as_get_on_an_object_store(storage, "gcs").await;
        assert!(
            !server.received_requests().await.unwrap().is_empty(),
            "the store was asked"
        );
    });
}

/// A proxied deb or rpm package cached without a pin, served under an active quarantine: the
/// decision is taken on the SHA-256 of one read, and the bytes come from the next. When the store
/// gives other bytes on that next read (the object replaced in between) or drops it half-way, GET
/// must not deliver them as the package it decided on, and HEAD must not describe a copy GET
/// cannot serve: 404, as for a copy that fails its pin.
#[tokio::test]
async fn repo_head_and_get_serve_the_bytes_they_decided_on() {
    for fault in [ReadFault::ChangedOnReopen, ReadFault::BreaksOnReopen] {
        for quarantine in [QuarantineMode::Enforce, QuarantineMode::Observe] {
            for (registry, url, key) in packages() {
                let case = format!("{registry} {fault:?} quarantine {quarantine:?}");
                let bytes =
                    format!("{registry} package cached before pins, read twice").into_bytes();
                // A fresh store per request: each counts its own first open of the key.
                let context = || {
                    let dir = tempfile::tempdir().unwrap();
                    let path = dir.path().to_str().unwrap().to_string();
                    let (storage, outage) = crate::test_helpers::local_outage_storage(&path);
                    let ctx = repo_context(Some(storage), quarantine.clone());
                    let file = dir.path().join(&key);
                    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                    std::fs::write(file, &bytes).unwrap();
                    ctx.state
                        .digest_store
                        .record(registry, &sha256(&bytes), NO_UPSTREAM, Some(0));
                    let suffix = key.rsplit('/').next().unwrap().to_string();
                    outage.fault_reads_of(&suffix, fault);
                    (ctx, dir)
                };
                let (ctx, _dir) = context();
                assert!(ctx.state.storage.pin(&key).await.is_none(), "{case}");
                let head = send(&ctx.app, Method::HEAD, &url, "").await;
                assert_eq!(head.status(), StatusCode::NOT_FOUND, "{case}: HEAD");

                let (ctx, _dir) = context();
                let get = send(&ctx.app, Method::GET, &url, "").await;
                let body = axum::body::to_bytes(get.into_body(), usize::MAX).await;
                assert!(
                    body.is_err(),
                    "{case}: GET delivered {:?} bytes it did not decide on",
                    body.map(|b| b.len())
                );
            }
        }
    }
}
