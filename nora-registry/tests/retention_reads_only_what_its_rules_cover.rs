// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! `nora retention-plan` and `retention-apply` read only the registries a rule can cover: with a
//! Maven rule alone, the object store is asked to list `maven/` and nothing else — no Docker,
//! npm, Cargo, Go or other registry is listed, for retention or for the note about registries
//! without a rule, which names them from the config.

use std::process::Command;

#[tokio::test(flavor = "multi_thread")]
async fn a_maven_rule_lists_maven_alone() {
    use wiremock::matchers::{any, method, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let store = MockServer::start().await;
    Mock::given(method("GET"))
        .and(query_param("list-type", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>b</Name><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>",
        ))
        .mount(&store)
        .await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404).set_body_string(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code></Error>",
        ))
        .mount(&store)
        .await;
    let uri = store.uri();
    let outputs = tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "[[retention.rules]]\nregistry = \"maven\"\nkeep_last = 1\n",
        )
        .unwrap();
        let mut outputs = Vec::new();
        for args in [
            &["retention-plan"][..],
            &["retention-apply"][..],
            &["retention-apply", "--yes"][..],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_nora"))
                .args(args)
                .current_dir(dir.path())
                .env_remove("NORA_CONFIG_PATH")
                .env("NORA_STORAGE_MODE", "s3")
                .env("NORA_STORAGE_S3_URL", &uri)
                .env("NORA_STORAGE_BUCKET", "b")
                .env("NORA_STORAGE_ANSWER_TIMEOUT_SECS", "5")
                .output()
                .unwrap();
            outputs.push((
                args.join(" "),
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            ));
        }
        outputs
    })
    .await
    .unwrap();
    let listed: std::collections::BTreeSet<String> = store
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.query().unwrap_or("").contains("list-type=2"))
        .filter_map(|r| {
            r.url
                .query_pairs()
                .find(|(k, _)| k == "prefix")
                .map(|(_, v)| v.into_owned())
        })
        .collect();
    assert_eq!(
        listed,
        std::collections::BTreeSet::from(["maven/".to_string()]),
        "outputs: {outputs:?}"
    );
    for (args, code, stdout) in &outputs {
        assert_eq!(*code, Some(0), "nora {args}: {stdout}");
    }
}
