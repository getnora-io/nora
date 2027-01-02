//! `nora serve` with a configuration it cannot start with stops with EX_CONFIG (78), which the
//! packaged systemd units do not restart into (`RestartPreventExitStatus=78`): a curation file
//! NORA refuses in enforce mode stops the service instead of putting it into a restart loop.

mod common;

enum Outcome {
    /// The process exited: its code (`None` when a signal ended it) and what it wrote to stderr.
    Exited(Option<i32>, String),
    /// The process logged that it bound its port, and was stopped by the test.
    Serving,
}

/// `nora serve` with a blocklist whose one rule names `registry`, in curation `mode`.
fn serve_with_blocklist(registry: &str, mode: &str) -> Outcome {
    let dir = tempfile::tempdir().unwrap();
    let blocklist = dir.path().join("blocklist.json");
    std::fs::write(
        &blocklist,
        format!(
            r#"{{"version": 1, "rules": [{{"registry": "{registry}", "name": "six", "version": "*", "reason": "r"}}]}}"#
        ),
    )
    .unwrap();
    serve(&[
        ("NORA_CURATION_MODE", mode),
        ("NORA_CURATION_BLOCKLIST_PATH", blocklist.to_str().unwrap()),
    ])
}

/// `nora serve` with the settings in `envs`.
fn serve(envs: &[(&str, &str)]) -> Outcome {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let mut envs = envs.to_vec();
    envs.push(("NORA_STORAGE_PATH", data.to_str().unwrap()));
    match common::start(dir.path(), &envs) {
        common::Started::Serving(_) => Outcome::Serving,
        common::Started::Exited(code, stderr) => Outcome::Exited(code, stderr),
    }
}

#[test]
fn an_unknown_registry_in_enforce_mode_stops_with_ex_config() {
    match serve_with_blocklist("pyip", "enforce") {
        Outcome::Exited(code, stderr) => {
            assert_eq!(code, Some(78), "{stderr}");
            assert!(stderr.contains("unknown registry 'pyip'"), "{stderr}");
        }
        Outcome::Serving => panic!("served with a blocklist naming an unknown registry"),
    }
}

/// The same file in audit mode, and a known registry in enforce mode, start and serve.
#[test]
fn audit_mode_and_a_known_registry_start() {
    for (registry, mode) in [("pyip", "audit"), ("PyPI", "enforce")] {
        match serve_with_blocklist(registry, mode) {
            Outcome::Serving => {}
            Outcome::Exited(code, stderr) => {
                panic!("{registry} in {mode}: exited with {code:?}: {stderr}")
            }
        }
    }
}

/// #1099: a curation duration that does not parse stops startup with EX_CONFIG and names
/// itself, in every mode — `quarantine_ttl = "30m"` used to become 14 days without a
/// word, and an unparsable `min_release_age` outside enforce was only logged.
#[test]
fn an_unparsable_curation_duration_stops_with_ex_config_naming_it() {
    for (env, value, key, mode) in [
        (
            "NORA_CURATION_QUARANTINE_TTL",
            "30m",
            "curation.quarantine_ttl",
            "off",
        ),
        (
            "NORA_CURATION_NPM_QUARANTINE_TTL",
            "30m",
            "curation.npm.quarantine_ttl",
            "enforce",
        ),
        (
            "NORA_CURATION_MIN_RELEASE_AGE",
            "7x",
            "curation.min_release_age",
            "audit",
        ),
        (
            "NORA_CURATION_PYPI_MIN_RELEASE_AGE",
            "7x",
            "curation.pypi.min_release_age",
            "off",
        ),
        // a value the startup validator accepts but the consumer cannot
        // parse (a leading space) must be refused, not silently taken as 14d —
        // the validator parses exactly as `digest_quarantine`/`docker` do (no trim).
        (
            "NORA_CURATION_QUARANTINE_TTL",
            " 2d",
            "curation.quarantine_ttl",
            "off",
        ),
    ] {
        match serve(&[
            ("NORA_CURATION_MODE", mode),
            ("NORA_CURATION_QUARANTINE", "observe"),
            (env, value),
        ]) {
            Outcome::Exited(code, stderr) => {
                assert_eq!(code, Some(78), "{env}: {stderr}");
                assert!(
                    stderr.contains(&format!("{key}=\"{value}\"")),
                    "{env}: {stderr}"
                );
            }
            Outcome::Serving => panic!("{env}={value} in {mode}: served"),
        }
    }
}

/// #1099: when more than one curation duration is unparsable, startup
/// names EVERY one, not just the first — an operator fixing the first typo would
/// otherwise hit the second on the next start.
#[test]
fn every_unparsable_curation_duration_is_named_not_just_the_first() {
    match serve(&[
        ("NORA_CURATION_MODE", "off"),
        ("NORA_CURATION_QUARANTINE", "observe"),
        ("NORA_CURATION_QUARANTINE_TTL", "30m"),
        ("NORA_CURATION_NPM_MIN_RELEASE_AGE", "7x"),
    ]) {
        Outcome::Exited(code, stderr) => {
            assert_eq!(code, Some(78), "{stderr}");
            assert!(
                stderr.contains("curation.quarantine_ttl=\"30m\""),
                "first bad key not named: {stderr}"
            );
            assert!(
                stderr.contains("curation.npm.min_release_age=\"7x\""),
                "second bad key not named: {stderr}"
            );
        }
        Outcome::Serving => panic!("served with two unparsable durations"),
    }
}

/// Valid durations start as before.
#[test]
fn valid_curation_durations_start() {
    match serve(&[
        ("NORA_CURATION_MODE", "audit"),
        ("NORA_CURATION_QUARANTINE", "observe"),
        ("NORA_CURATION_QUARANTINE_TTL", "36h"),
        ("NORA_CURATION_NPM_QUARANTINE_TTL", "1w2d"),
        ("NORA_CURATION_MIN_RELEASE_AGE", "7d"),
    ]) {
        Outcome::Serving => {}
        Outcome::Exited(code, stderr) => panic!("exited with {code:?}: {stderr}"),
    }
}

/// A port that answers is not NORA serving: with the port held by another listener, a start
/// that refuses its configuration is seen to exit with EX_CONFIG, and one that would serve is
/// seen to fail to bind — neither is taken for serving because something accepted the
/// connection.
#[test]
fn a_port_another_process_holds_is_not_taken_for_nora_serving() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let blocklist = dir.path().join("blocklist.json");
    std::fs::write(
        &blocklist,
        r#"{"version": 1, "rules": [{"registry": "pyip", "name": "six", "version": "*", "reason": "r"}]}"#,
    )
    .unwrap();
    let data = dir.path().join("data");
    let data = data.to_str().unwrap();
    for (mode, refused) in [("enforce", true), ("audit", false)] {
        let envs = [
            ("NORA_CURATION_MODE", mode),
            ("NORA_CURATION_BLOCKLIST_PATH", blocklist.to_str().unwrap()),
            ("NORA_STORAGE_PATH", data),
        ];
        match common::start_on(dir.path(), &envs, port) {
            common::Started::Exited(code, stderr) if refused => {
                assert_eq!(code, Some(78), "{mode}: {stderr}")
            }
            common::Started::Exited(_, stderr) => {
                assert!(stderr.contains("Failed to bind"), "{mode}: {stderr}")
            }
            common::Started::Serving(_) => {
                panic!("{mode}: a port held by another listener was taken for nora serving")
            }
        }
    }
    drop(held);
}

/// A signing key file NORA will not sign with — one it cannot parse, or one whose primary key is
/// not Ed25519 — is a configuration it cannot start with: EX_CONFIG, so the unit stops instead of
/// restarting into the same refusal every few seconds. A key file that cannot be read at all is
/// not that: a volume mounted late can still appear, so it keeps the code a restart follows.
#[test]
fn a_signing_key_nora_will_not_sign_with_stops_with_ex_config() {
    use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
    use pgp::crypto::ecc_curve::ECCCurve;

    let dir = tempfile::tempdir().unwrap();
    let ecdsa = SecretKeyParamsBuilder::default()
        .key_type(KeyType::ECDSA(ECCCurve::P256))
        .can_sign(true)
        .primary_user_id("operator key".into())
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    let ecdsa_path = dir.path().join("ecdsa.key");
    std::fs::write(&ecdsa_path, &ecdsa).unwrap();
    let corrupt_path = dir.path().join("corrupt.key");
    std::fs::write(&corrupt_path, "not a pgp key").unwrap();
    let unreadable_path = dir.path().join("a-directory.key");
    std::fs::create_dir(&unreadable_path).unwrap();

    for (path, code, says) in [
        (&ecdsa_path, 78, "ECDSA keys are not accepted"),
        (&corrupt_path, 78, "parse signing key"),
        (&unreadable_path, 1, "read signing key"),
    ] {
        let path_str = path.to_str().unwrap();
        match serve(&[
            ("NORA_REGISTRIES_ENABLE", "rpm,deb"),
            ("NORA_SIGNING_ENABLED", "true"),
            ("NORA_SIGNING_KEY_PATH", path_str),
        ]) {
            Outcome::Exited(got, stderr) => {
                assert_eq!(got, Some(code), "{path_str}: {stderr}");
                assert!(stderr.contains(says), "{path_str}: {stderr}");
            }
            Outcome::Serving => panic!("{path_str}: served with a key it must refuse"),
        }
    }
    // The refusal leaves the operator's file as it was.
    assert_eq!(std::fs::read_to_string(&ecdsa_path).unwrap(), ecdsa);
}

/// A configuration refused for an npm upstream address stops with EX_CONFIG, and stderr, which
/// is not written through the log filter, names the entry without the address's userinfo: in
/// every spelling the validator refuses, one the parser cannot read included.
#[test]
fn a_refused_upstream_address_is_reported_without_its_userinfo() {
    for url in [
        "HTTPS:/ci-bot:s3cr3t@mirror.example/npm",
        "https:/ci-bot:s3cr3t@mirror.example/npm",
        "https:ci-bot:s3cr3t@mirror.example/npm",
        "HTTPS:/ci-bot:pa ss@mirror.example/npm",
        "ci-bot:s3cr3t@mirror.example/npm",
    ] {
        refused_without_userinfo(&format!("[npm]\nproxies = [\"{url}\"]\n"), "npm.proxies[0]");
    }
    // A file that is not TOML: the parser's error used to quote the line, address and all.
    // It names the line and column instead, and a value it quotes is masked.
    for password in ["s3cr3t", "pa ss", "pa %73s"] {
        refused_without_userinfo(
            &format!("[npm]\nproxy = \"https://ci-bot:{password}@mirror.example/npm\" oops\n"),
            "invalid TOML: line 2, column",
        );
        refused_without_userinfo(
            &format!("[server]\nport = \"https://ci-bot:{password}@mirror.example/npm\"\n"),
            "invalid TOML: line 2, column",
        );
    }
}

/// A `config.toml` in the working directory that is not TOML is skipped with a warning; the
/// warning names the line, not its text. The start is then refused by an environment override,
/// so the whole output of a process that stopped is read.
#[test]
fn a_skipped_config_file_is_reported_without_its_userinfo() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[npm]\nproxy = \"https://ci-bot:pa ss@mirror.example/npm\" oops\n",
    )
    .unwrap();
    let data = dir.path().join("data");
    let (code, output) = common::run_to_exit(
        dir.path(),
        &[
            ("NORA_STORAGE_PATH", data.to_str().unwrap()),
            ("NORA_STORAGE_MODE", "bogus"),
        ],
    );
    assert_eq!(code, Some(78), "{output}");
    assert!(output.contains("line 2, column"), "{output}");
    for secret in ["ci-bot", "pa ss", "pa%20ss"] {
        assert!(!output.contains(secret), "output shows {secret}: {output}");
    }
}

/// `nora serve` with `config` stops with EX_CONFIG, says `why` on stderr, and shows no userinfo.
fn refused_without_userinfo(config_text: &str, why: &str) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, config_text).unwrap();
    let data = dir.path().join("data");
    // stdout too: the log says why before stderr does.
    let (code, output) = common::run_to_exit(
        dir.path(),
        &[
            ("NORA_CONFIG_PATH", config.to_str().unwrap()),
            ("NORA_STORAGE_PATH", data.to_str().unwrap()),
        ],
    );
    assert_eq!(code, Some(78), "{config_text}: {output}");
    assert!(output.contains(why), "{config_text}: {output}");
    for secret in [
        "ci-bot",
        "s3cr3t",
        "pa ss",
        "pa%20ss",
        "pa %73s",
        "pa%20%73s",
    ] {
        assert!(
            !output.contains(secret),
            "{config_text}: output shows {secret}: {output}"
        );
    }
}

#[test]
fn a_proxies_pattern_that_takes_a_hosted_repo_stops_with_ex_config() {
    for (format, table) in [("rpm", "NORA_RPM_PROXIES"), ("deb", "NORA_DEB_PROXIES")] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let record = data.join(format!("{format}/build-1/.nora-meta/pkg.{format}.json"));
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::write(&record, "{}").unwrap();
        let start = |proxies: &str| {
            let envs = [
                ("NORA_REGISTRIES_ENABLE", format),
                ("NORA_STORAGE_PATH", data.to_str().unwrap()),
                (table, proxies),
            ];
            common::start(dir.path(), &envs)
        };

        let pattern = "build-*=https://up.example/{repo}";
        match start(pattern) {
            common::Started::Exited(code, stderr) => {
                assert_eq!(code, Some(78), "{stderr}");
                for named in [&format!("[{format}.proxies]"), "\"build-*\"", "build-1"] {
                    assert!(stderr.contains(named), "{named}: {stderr}");
                }
            }
            common::Started::Serving(_) => panic!("{format}: served over a hosted repo"),
        }
        let with_exact = format!("{pattern},build-1=https://up.example/build-1");
        if let common::Started::Exited(code, stderr) = start(&with_exact) {
            panic!("{format}: exited with {code:?}: {stderr}");
        }
    }
}

/// #1210: NuGet push needs authentication. With push on and authentication off NORA does not
/// start: it stops with EX_CONFIG and names the setting, rather than take packages from anyone.
#[test]
fn nuget_push_without_authentication_stops_with_ex_config() {
    match serve(&[("NORA_NUGET_ENABLED", "true"), ("NORA_NUGET_PUSH", "true")]) {
        Outcome::Exited(code, stderr) => {
            assert_eq!(code, Some(78), "{stderr}");
            assert!(stderr.contains("nuget.push"), "{stderr}");
        }
        Outcome::Serving => panic!("served NuGet push without authentication"),
    }
    // Push off, authentication off: NuGet starts as before.
    match serve(&[("NORA_NUGET_ENABLED", "true"), ("NORA_NUGET_PUSH", "false")]) {
        Outcome::Serving => {}
        Outcome::Exited(code, stderr) => panic!("exited with {code:?}: {stderr}"),
    }
}
