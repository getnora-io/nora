//! `nora import` — pull artifacts from an external registry (Artifactory / Nexus)
//! into NORA's storage. Stateless, filesystem-resumable, single static binary (#599).
//!
//! Migration-only: this module never serves requests. It touches the rest of
//! NORA only through three deliberate seams — the [`StorageBackend`](crate::storage)
//! trait, the [`CurationEngine`](crate::curation), and each format handler's
//! `pub(crate)` **storage-key builder** (`registry::{maven,raw}::storage_key`) —
//! never registry protocol logic. The key-builder seam is load-bearing (review
//! R7): reusing the handler's own key function is what keeps imported keys
//! byte-identical to served keys, so GC/retention/UI browse see them. The
//! transfer step ([`transfer`]) reuses the crash-safe *core* of the proxy blob
//! path — a `TempFileGuard` RAII + incremental Sha256, streamed to a temp file
//! with a per-read stall timeout (client `read_timeout`, not a total cap) — plus
//! the concurrency + reporting shape from `mirror/`.
//!
//! Load-bearing invariants (see #599 + the plan-stage review; contracts):
//! - **verify-before-commit, fail-closed**: a source→local checksum mismatch, or
//!   an unverifiable artifact, leaves *nothing* in storage (the storage backend
//!   is never called) — review R8, contract `import-checksum-fail-closed`.
//! - **curation not bypassed**: commit runs the FULL `CurationEngine::evaluate`
//!   (not `verify_integrity_by_hash`, which is integrity-only), honoring
//!   audit-mode semantics — review R1, contract `import-curation-full-chain`.
//! - **durable commit**: the temp file is `sync_all()`'d before the atomic
//!   rename (the same-fs rename branch relies on the caller having fsync'd) —
//!   review R4, contract `import-durable-commit`.
//! - **no job/state DB**: resume is an authoritative on-disk `.done`/journal
//!   oracle + a content-addressed fast-path (ADR-2) — review R5, contract
//!   `import-resume-journal-authoritative`.
//! - **every written key passes `validate_storage_key`** and is built by the
//!   same key-functions the format handlers use — review R7, contract
//!   `import-key-format-equals-handler-key-format`.
//! - **SSRF guard** on the source URL and every redirect hop (DNS-pinned) —
//!   review R2, contract `import-ssrf-per-redirect-hop`.

use async_trait::async_trait;
use axum::body::Bytes;
use futures::stream::BoxStream;

pub mod http;
pub mod layout;
pub mod permissions;
pub mod resume;
pub mod source;
pub mod transfer;

/// Import error. STRING-backed for the scaffold (matches the `migrate.rs`
/// sibling); TODO(#599) upgrade to a `thiserror` `ImportError` enum so the
/// fail-closed call sites can distinguish checksum-mismatch / curation-block /
/// ssrf-reject / source-http as they land.
pub type Result<T> = std::result::Result<T, String>;

/// A repository discovered on the source registry.
#[derive(Debug, Clone)]
pub struct RepoRef {
    pub name: String,
    /// Source-reported format (e.g. `maven2`, `npm`, `docker`, `yum`, `raw`).
    /// Normalized to a [`RegistryType`](crate::registry_type) in `layout`.
    pub format: String,
}

/// One artifact (file) on the source registry, with whatever checksums the
/// source advertised. `sha256`/`sha1` are kept separate: older Nexus Maven
/// artifacts advertise only sha1, and each advertised digest is verified
/// against the same-algorithm local digest before commit.
#[derive(Debug, Clone)]
pub struct ArtifactRef {
    pub repo: String,
    pub path: String,
    pub name: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub sha1: Option<String>,
}

/// A migration source. Implementors are **forward-only cursors** so a source's
/// native pagination (Artifactory offset, Nexus opaque continuation token)
/// never leaks and resume never re-walks completed pages (avoids O(n²)).
/// Lives outside `registry/`; must not touch storage directly.
#[async_trait]
pub trait SourceRegistry: Send + Sync {
    /// Enumerate repositories on the source.
    async fn list_repositories(&self) -> Result<Vec<RepoRef>>;

    /// Forward-only cursor over a repo's artifacts. The adapter threads its
    /// native pagination token internally.
    fn artifacts<'a>(&'a self, repo: &'a str) -> BoxStream<'a, Result<ArtifactRef>>;

    /// Stream an artifact's body — never buffered whole in memory (peak = O(chunk)).
    async fn download_stream(
        &self,
        artifact: &ArtifactRef,
    ) -> Result<BoxStream<'static, Result<Bytes>>>;

    /// Connectivity smoke check for `assess`. Default: a successful repository
    /// listing (YAGNI, per review — adapters need not implement a trivial
    /// health check; override for a lighter endpoint).
    async fn ping(&self) -> Result<()> {
        self.list_repositories().await.map(|_| ())
    }
}

/// Which external registry to import from.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum SourceKind {
    Artifactory,
    Nexus,
}

/// `nora import {assess,run}`.
#[derive(Debug, clap::Subcommand)]
pub enum ImportCommand {
    /// Read-only: per-repo compatibility table + connectivity/SSRF/auth smoke
    /// test. Writes nothing, sets no markers.
    Assess(AssessArgs),
    /// Pull repos + artifacts into NORA storage (verify-before-commit, resumable).
    ///
    /// npm: each tarball is imported with the version document a publish writes, and that
    /// document names the tarball under the public URL in effect when the import runs. Run the
    /// import with the public URL the server uses (NORA_PUBLIC_URL, or `public_url` under
    /// `[server]` in the same config): without one the bind address is written, and clients
    /// cannot fetch the tarballs.
    ///
    /// PyPI and NuGet: a project or package imported from a repository of the source is NORA's
    /// own from then on. Its index, registration and files are served from what the import
    /// stored, and no upstream is asked for its name — a version NORA does not hold is not found.
    /// Only distribution files (.whl, .tar.gz, .zip, .egg) and .nupkg files are imported; a
    /// .nupkg must hold one .nuspec naming the id and version of its file name. An imported PyPI
    /// project lists and serves only the files imported or uploaded to it: a file NORA held under
    /// its name before — cached from an upstream, or uploaded by 1.4.2 or older — is not, until it
    /// is uploaded again.
    ///
    /// Upgrading from 1.4.2 or older: those releases skipped every PyPI and NuGet file yet marked
    /// the repository finished. Run the import again: a PyPI or NuGet repository finished by them
    /// is walked again and its files are imported, with nothing to delete first.
    ///
    /// An npm repository they imported holds tarballs without version documents, and NORA does
    /// not serve them as published packages. A re-run skips an npm repository it finished, so
    /// first delete that repository's `<repo>__<hash>.done` and `<repo>__<hash>.progress` from the
    /// source's directory under `<storage path>/.nora-import/`, then run the import again: it
    /// transfers the tarballs again and writes their documents. A tarball stored without its
    /// document is not published as it is, since it may be what an upstream served under the name.
    Run(RunArgs),
}

#[derive(Debug, clap::Args)]
pub struct AssessArgs {
    #[arg(long, value_enum)]
    pub source: SourceKind,
    /// Source registry base URL.
    #[arg(long)]
    pub url: String,
    /// Repo glob(s); default = all repositories.
    #[arg(long)]
    pub repos: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub struct RunArgs {
    #[arg(long, value_enum)]
    pub source: SourceKind,
    /// Source registry base URL.
    #[arg(long)]
    pub url: String,
    /// Repo glob(s); default = all repositories.
    #[arg(long)]
    pub repos: Vec<String>,
    /// Stream + hash + verify every artifact but commit nothing (rehearsal).
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Max concurrent downloads.
    #[arg(long, default_value_t = 8)]
    pub concurrency: usize,
    /// Emit the result summary as JSON (for CI).
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Best-effort permission mapping to NORA's file-first auth (Artifactory
    /// only; errors loudly on Nexus, which exposes no permission API). Emits an
    /// inert proposal for human ratification, not live credentials, by default.
    #[arg(long, default_value_t = false)]
    pub with_permissions: bool,
    /// Permit the permission proposal to suggest a role above `Read`
    /// (Write/Admin→Write). Without this, over-Read grants are listed in the
    /// widen set but proposed as `Read` (review R3, no silent privilege widening).
    #[arg(long, default_value_t = false)]
    pub grant_write: bool,
    /// Allow loopback/link-local/RFC1918/cloud-metadata source URLs (SSRF opt-out).
    #[arg(long, default_value_t = false)]
    pub allow_private_cidrs: bool,
    /// Import sha1-only artifacts (marked weak provenance). Off by default:
    /// SHA-1 is collision-broken, so a source-advertised sha1 certifies transport
    /// integrity only, not tamper-evidence (review R8).
    #[arg(long, default_value_t = false)]
    pub allow_sha1: bool,
}

/// Import outcome — same shape family as [`mirror::MirrorResult`](crate::mirror).
#[derive(Debug, Default, serde::Serialize)]
pub struct ImportResult {
    pub total: usize,
    pub imported: usize,
    pub skipped: usize,
    pub failed: usize,
    pub bytes: u64,
}

impl ImportResult {
    fn merge(&mut self, other: &ImportResult) {
        self.total += other.total;
        self.imported += other.imported;
        self.skipped += other.skipped;
        self.failed += other.failed;
        self.bytes += other.bytes;
    }
}

/// Connection timeout: fail fast if the source is unreachable.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Per-read stall timeout — NOT a total timeout, so a progressing TB download is
/// never aborted mid-stream (review R5).
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Env var carrying `user:pass` source credentials (never a CLI flag, so it stays
/// out of shell history; never logged).
const AUTH_ENV: &str = "NORA_IMPORT_AUTH";

/// Entry point dispatched from `Commands::Import` in `main.rs`.
pub async fn run(
    cmd: ImportCommand,
    storage: &crate::storage::Storage,
    config: &crate::config::Config,
) -> Result<()> {
    match cmd {
        ImportCommand::Assess(args) => assess(args, config).await,
        ImportCommand::Run(args) => run_import(args, storage, config).await,
    }
}

/// Read `user:pass` credentials from the environment (never a CLI flag, so it
/// stays out of shell history). The value is only ever handed to
/// `basic_auth_header` at the reqwest call site — never logged, and error text is
/// built from a redacted URL, not the credential.
fn read_auth() -> Option<String> {
    std::env::var(AUTH_ENV).ok().filter(|s| !s.is_empty())
}

/// `nora import assess` — read-only per-repo compatibility table plus a
/// connectivity/SSRF/auth smoke test. Writes nothing, sets no markers.
async fn assess(args: AssessArgs, config: &crate::config::Config) -> Result<()> {
    // Default-deny SSRF on the operator URL (assess has no opt-out flag).
    http::precheck_url(&args.url, false)?;
    let client = http::build_import_client(&config.tls, CONNECT_TIMEOUT, READ_TIMEOUT, false)?;
    let host = http::redact_url(&args.url);
    let source = source::build_source(args.source, &args.url, client, read_auth(), false)?;

    // Connectivity/SSRF/auth smoke: a repo listing (also the default `ping`).
    source
        .ping()
        .await
        .map_err(|e| format!("connectivity/auth smoke test failed: {e}"))?;
    let repos = filter_repos(source.list_repositories().await?, &args.repos);

    println!("nora import assess — source: {host}");
    println!("{:<32} {:<12} {:<12} notes", "REPO", "FORMAT", "COMPAT");
    let mut full = 0usize;
    let mut partial = 0usize;
    let mut unsupported = 0usize;
    for repo in &repos {
        let (compat, note) = match layout::normalize_format(&repo.format) {
            Some(rt) => {
                let c = layout::compat(rt);
                match c {
                    layout::Compat::Full => full += 1,
                    layout::Compat::Partial => partial += 1,
                    layout::Compat::Unsupported => unsupported += 1,
                }
                (format!("{c:?}"), layout::note(rt))
            }
            None => {
                unsupported += 1;
                (
                    "Unsupported".to_string(),
                    "unknown source format — will be skipped",
                )
            }
        };
        println!(
            "{:<32} {:<12} {:<12} {}",
            truncate(&repo.name, 31),
            truncate(&repo.format, 11),
            compat,
            note
        );
    }
    println!(
        "\n{} repo(s): {full} full, {partial} partial, {unsupported} unsupported",
        repos.len()
    );

    // R3: permission import is Artifactory-only — flag Nexus before a run.
    if matches!(args.source, SourceKind::Nexus) {
        println!("\nNOTE: --with-permissions is unsupported for Nexus (no permission API).");
    }
    Ok(())
}

/// `nora import run` — the full pull pipeline (stream → verify → curate → commit),
/// filesystem-resumable and memory-bounded.
async fn run_import(
    args: RunArgs,
    storage: &crate::storage::Storage,
    config: &crate::config::Config,
) -> Result<()> {
    // Fail-closed BEFORE any bytes move (review R3): Nexus + --with-permissions.
    if args.with_permissions {
        permissions::ensure_supported(args.source)?;
    }
    http::precheck_url(&args.url, args.allow_private_cidrs)?;
    let client = http::build_import_client(
        &config.tls,
        CONNECT_TIMEOUT,
        READ_TIMEOUT,
        args.allow_private_cidrs,
    )?;
    let host = http::redact_url(&args.url);
    let auth = read_auth();

    let on_s3 = storage.backend_name() == "s3";

    let curation = crate::build_curation_engine(config)?;
    let source = source::build_source(
        args.source,
        &args.url,
        client.clone(),
        auth.clone(),
        args.allow_private_cidrs,
    )?;

    // Resume + temp state are LOCAL filesystem (ADR-2), co-located with the
    // storage root so the local-backend commit is a same-fs atomic rename.
    let state_root = std::path::PathBuf::from(&config.storage.path);
    // A local store's own name is made durable before anything is made or written under it: an
    // import is often the first thing to touch a fresh `storage.path`, and a version it reports
    // imported must not be lost with the store's name in a power loss (#1210).
    if config.storage.mode == crate::config::StorageMode::Local {
        let root = state_root.clone();
        tokio::task::spawn_blocking(move || crate::storage::create_store_dir(&root))
            .await
            .map_err(|e| format!("preparing the store {}: {e}", state_root.display()))?
            .map_err(|e| format!("preparing the store {}: {e}", state_root.display()))?;
    }
    let temp_dir = state_root.join(".nora-import").join("tmp");
    let resume = resume::ResumeStore::open(&state_root, &args.url).await?;

    let public_base = config.server.public_base_url();
    let maven_claims = tokio::sync::Mutex::new(());
    let opts = transfer::TransferOpts {
        dry_run: args.dry_run,
        allow_sha1: args.allow_sha1,
        public_base: &public_base,
        maven_claims: &maven_claims,
    };

    let repos = filter_repos(source.list_repositories().await?, &args.repos);
    let run = RunContext {
        source: source.as_ref(),
        host: &host,
        storage,
        curation: &curation,
        temp_dir: &temp_dir,
        resume: &resume,
        opts,
        concurrency: args.concurrency,
        on_s3,
    };
    let result = import_repos(&run, &repos).await;

    // Permission proposal (Artifactory only; inert — review R3).
    if args.with_permissions {
        emit_permissions_proposal(&args, client, auth, &host, &state_root).await?;
    }

    report_result(&result, args.dry_run, args.json);
    Ok(())
}

/// What every repository of one run is imported with.
struct RunContext<'a> {
    source: &'a dyn SourceRegistry,
    host: &'a str,
    storage: &'a crate::storage::Storage,
    curation: &'a crate::curation::CurationEngine,
    temp_dir: &'a std::path::Path,
    resume: &'a resume::ResumeStore,
    opts: transfer::TransferOpts<'a>,
    concurrency: usize,
    on_s3: bool,
}

/// Import `repos` one after another, skipping a repository an earlier run finished.
async fn import_repos(run: &RunContext<'_>, repos: &[RepoRef]) -> ImportResult {
    let mut result = ImportResult::default();
    for repo in repos {
        let Some(rt) = layout::normalize_format(&repo.format) else {
            tracing::info!(repo = %repo.name, format = %repo.format, "skipping repo (unsupported source format)");
            continue;
        };
        // A repository finished under a layout that skipped its format was not imported: it is
        // walked again, and the journal skips what was committed.
        match run.resume.done_layout(&repo.name).await {
            Some(done) if done >= layout::imported_since(rt) => {
                tracing::info!(repo = %repo.name, "skipping repo (.done marker)");
                continue;
            }
            Some(done) => {
                tracing::info!(repo = %repo.name, layout = done, "walking repo again: it was finished under a layout that skipped its format");
            }
            None => {}
        }
        // Per-repo isolation: a repo that fails to even start (e.g. journal open
        // error) is logged and counted, never aborting the remaining repos of a
        // multi-day migration (review: single-error-aborts-job).
        match import_repo(
            run.source,
            repo,
            rt,
            run.host,
            run.storage,
            run.curation,
            run.temp_dir,
            run.resume,
            run.opts,
            run.concurrency,
            run.on_s3,
        )
        .await
        {
            Ok(repo_res) => result.merge(&repo_res),
            Err(e) => {
                tracing::error!(repo = %repo.name, error = %e, "repo import failed — continuing with remaining repos");
                result.failed += 1;
            }
        }
    }
    result
}

/// Whether the import may write hosted NuGet packages into the run's storage: only a store whose
/// conditional create is known to hold, and that passes the probe. A dry run writes nothing, the
/// probe included, and asks only the first.
async fn nuget_writes_allowed(
    storage: &crate::storage::Storage,
    dry_run: bool,
) -> std::result::Result<(), crate::registry::nuget::HostedWritesRefused> {
    if dry_run {
        return match storage.conditional_create() {
            crate::storage::ConditionalCreate::Known => Ok(()),
            crate::storage::ConditionalCreate::Unknown(why) => {
                Err(crate::registry::nuget::HostedWritesRefused(why))
            }
        };
    }
    crate::registry::nuget::hosted_writes(storage).await
}

/// Import a single repo with bounded concurrency and strict resume ordering.
#[allow(clippy::too_many_arguments)]
async fn import_repo(
    source: &dyn SourceRegistry,
    repo: &RepoRef,
    rt: crate::registry_type::RegistryType,
    host: &str,
    storage: &crate::storage::Storage,
    curation: &crate::curation::CurationEngine,
    temp_dir: &std::path::Path,
    resume: &resume::ResumeStore,
    opts: transfer::TransferOpts<'_>,
    concurrency: usize,
    on_s3: bool,
) -> Result<ImportResult> {
    use futures::StreamExt;

    // A NuGet repository is walked only into a store that may hold hosted packages (#1210): on any
    // other, nothing of it is written and the repository is not marked finished.
    if rt == crate::registry_type::RegistryType::Nuget {
        if let Err(why) = nuget_writes_allowed(storage, opts.dry_run).await {
            tracing::error!(repo = %repo.name, reason = %why, "NuGet repo not imported: this storage cannot hold hosted NuGet packages, nothing of the repo is written");
            return Ok(ImportResult {
                failed: 1,
                ..ImportResult::default()
            });
        }
    }

    let mut journal = resume.open_journal(&repo.name).await?;
    // Read-only snapshot of the prior-run committed set for skip decisions; the
    // journal append writer stays the single owner (no borrow contention).
    let prior = std::sync::Arc::new(journal.snapshot());
    let mut result = ImportResult::default();
    // A journal/marker write error is per-repo, NOT job-fatal: the artifact is
    // already committed (idempotent re-import next run), so we log it and withhold
    // the repo's `.done` marker rather than `?`-aborting a multi-day migration on
    // one transient ENOSPC/EIO (review: single-fsync-error-aborts-job).
    let mut journal_ok = true;

    // Per-artifact classification. `buffer_unordered` runs up to `concurrency`
    // transfers on THIS task (I/O-bound → no need for spawn/Send), so one failed
    // artifact resolves to `failed += 1` and never cancels siblings (review R9/SRE#6).
    let mut stream = source
        .artifacts(&repo.name)
        .map(|art_res| {
            let prior = prior.clone();
            async move {
                let art = match art_res {
                    Ok(a) => a,
                    Err(e) => return Item::StreamErr(e),
                };
                let key = match layout::map_artifact(rt, &art) {
                    layout::Mapping::Key(k) => k,
                    layout::Mapping::Skip(r) => return Item::Skip(r.to_string()),
                    layout::Mapping::Reject(r) => return Item::Reject(r),
                };
                // Authoritative resume: prior-run journal (in-memory, no I/O).
                if prior.contains(&key) {
                    return Item::ResumeSkip;
                }
                // What already lies under the key decides whether the artifact is transferred: one
                // rule for every format (`layout::action`), looked at only on local storage.
                let under = under_key(storage, rt, on_s3, &key, art.sha256.as_deref()).await;
                if layout::action(rt, under) == layout::Action::Skip {
                    return Item::CasSkip { key };
                }
                let cname = curation_name(rt, &art, &key);
                let outcome = transfer::transfer_artifact(
                    source, &art, &key, rt, &cname, host, storage, curation, temp_dir, opts,
                )
                .await;
                Item::Done { key, outcome }
            }
        })
        .buffer_unordered(concurrency.max(1));

    while let Some(item) = stream.next().await {
        result.total += 1;
        match item {
            Item::Skip(reason) => {
                tracing::debug!(repo = %repo.name, %reason, "artifact skipped");
                result.skipped += 1;
            }
            Item::Reject(reason) => {
                tracing::warn!(repo = %repo.name, %reason, "artifact rejected");
                result.failed += 1;
            }
            Item::StreamErr(e) => {
                tracing::error!(repo = %repo.name, error = %e, "source cursor error");
                result.failed += 1;
            }
            Item::ResumeSkip => result.skipped += 1,
            Item::CasSkip { key } => {
                result.skipped += 1;
                if !opts.dry_run {
                    // Record so future runs skip via the (cheap) journal, not stat.
                    if let Err(e) = journal.record(&key, "cas-present").await {
                        tracing::error!(repo = %repo.name, error = %e, "journal write failed");
                        journal_ok = false;
                    }
                }
            }
            Item::Done { key, outcome } => match outcome {
                transfer::Outcome::Imported { bytes, sha256 } => {
                    result.imported += 1;
                    result.bytes += bytes;
                    // Strict ordering: commit already returned Ok; journal+fsync
                    // happens here, before the cursor advances (review R5/SRE#4).
                    if !opts.dry_run {
                        if let Err(e) = journal.record(&key, &sha256).await {
                            tracing::error!(repo = %repo.name, error = %e, "journal write failed");
                            journal_ok = false;
                        }
                    }
                }
                transfer::Outcome::Skipped { reason } => {
                    tracing::info!(repo = %repo.name, %reason, "artifact not imported");
                    result.skipped += 1;
                }
                transfer::Outcome::Failed { reason } => {
                    tracing::warn!(repo = %repo.name, %reason, "artifact failed");
                    result.failed += 1;
                }
            },
        }
    }

    if let Err(e) = journal.sync().await {
        tracing::error!(repo = %repo.name, error = %e, "journal final fsync failed");
        journal_ok = false;
    }
    // `.done` only after the whole cursor drained AND the final fsync, and only if
    // nothing failed AND the journal is intact — a failed artifact or a lost
    // journal line must be retried on the next run. A marker-write failure is
    // logged but not fatal (the repo simply re-scans next run).
    if !opts.dry_run && result.failed == 0 && journal_ok {
        if let Err(e) = resume.mark_repo_done(&repo.name, layout::LAYOUT).await {
            tracing::error!(repo = %repo.name, error = %e, "failed to write .done marker (repo will re-scan next run)");
        }
    }
    Ok(result)
}

/// What lies under `key` of format `rt`: not looked at on S3, else the object and whether it is
/// the import's own ([`layout::own_by`]) — its record, or its pin against `source_sha256`, the
/// digest the source advertises. The only place the import looks at storage before a transfer
/// ([`layout::action`] decides).
async fn under_key(
    storage: &crate::storage::Storage,
    rt: crate::registry_type::RegistryType,
    on_s3: bool,
    key: &str,
    source_sha256: Option<&str>,
) -> layout::UnderKey {
    if on_s3 {
        return layout::UnderKey::NotLooked;
    }
    if storage.stat(key).await.is_none() {
        return layout::UnderKey::Nothing;
    }
    let own = match layout::own_by(rt, key) {
        layout::Own::Record(record) => storage.stat(&record).await.is_some(),
        // The bytes alone do not make the version NORA's own: an upstream may have served the same.
        // Transferred again, the artifact is marked as the import's.
        layout::Own::Pin => {
            let same = match source_sha256 {
                Some(want) => storage
                    .pin(key)
                    .await
                    .is_some_and(|pin| pin.eq_ignore_ascii_case(want)),
                None => false,
            };
            same && crate::registry::maven_is_marked_hosted(storage, key).await
        }
        layout::Own::Unknown => false,
    };
    if own {
        layout::UnderKey::Recorded
    } else {
        layout::UnderKey::Unrecorded
    }
}

/// Per-artifact classification produced concurrently, folded sequentially.
enum Item {
    Skip(String),
    Reject(String),
    StreamErr(String),
    ResumeSkip,
    CasSkip {
        key: String,
    },
    Done {
        key: String,
        outcome: transfer::Outcome,
    },
}

/// Best-effort curation "name" per format (namespace-isolation and blocklist
/// rules key on it). For npm the package name, for PyPI the project and for NuGet the id the
/// handler checks; otherwise the repo-relative path.
fn curation_name(rt: crate::registry_type::RegistryType, art: &ArtifactRef, key: &str) -> String {
    let segment = |at: usize| key.split('/').nth(at).unwrap_or(&art.path).to_string();
    match rt {
        crate::registry_type::RegistryType::Npm => art
            .path
            .split("/-/")
            .next()
            .unwrap_or(&art.path)
            .to_string(),
        // `pypi/<project>/<file>`
        crate::registry_type::RegistryType::PyPI => segment(1),
        // `nuget/flatcontainer/<id>/<version>/<file>`
        crate::registry_type::RegistryType::Nuget => segment(2),
        crate::registry_type::RegistryType::Maven
        | crate::registry_type::RegistryType::Raw
        | crate::registry_type::RegistryType::Docker
        | crate::registry_type::RegistryType::Cargo
        | crate::registry_type::RegistryType::Go
        | crate::registry_type::RegistryType::Gems
        | crate::registry_type::RegistryType::Terraform
        | crate::registry_type::RegistryType::Ansible
        | crate::registry_type::RegistryType::PubDart
        | crate::registry_type::RegistryType::Conan
        | crate::registry_type::RegistryType::Rpm
        | crate::registry_type::RegistryType::Deb
        | crate::registry_type::RegistryType::Cpan
        | crate::registry_type::RegistryType::Composer
        | crate::registry_type::RegistryType::HuggingFace => art.path.clone(),
    }
}

/// Fetch + map + write the inert Artifactory permission proposal (review R3).
async fn emit_permissions_proposal(
    args: &RunArgs,
    client: reqwest::Client,
    auth: Option<String>,
    host: &str,
    state_root: &std::path::Path,
) -> Result<()> {
    let http = source::SourceHttp {
        client,
        base: args.url.trim_end_matches('/').to_string(),
        auth,
        allow_private: args.allow_private_cidrs,
    };
    let principals = permissions::fetch_artifactory_principals(&http).await?;
    let report = permissions::map_to_proposal(
        host,
        &principals,
        permissions::PermOpts {
            grant_write: args.grant_write,
        },
    );
    let path = permissions::write_report(&report, state_root).await?;
    println!(
        "Permission proposal (INERT — review before applying): {}",
        path.display()
    );
    Ok(())
}

/// Keep only repos matching one of `globs` (empty = all). Globs support a
/// trailing `*` prefix match plus exact match.
fn filter_repos(repos: Vec<RepoRef>, globs: &[String]) -> Vec<RepoRef> {
    if globs.is_empty() {
        return repos;
    }
    repos
        .into_iter()
        .filter(|r| globs.iter().any(|g| glob_match(g, &r.name)))
        .collect()
}

fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

fn report_result(r: &ImportResult, dry_run: bool, json: bool) {
    if json {
        // ImportResult derives Serialize; a bad serialize is not import-fatal.
        match serde_json::to_string(r) {
            Ok(s) => println!("{s}"),
            Err(e) => tracing::error!(error = %e, "failed to serialize import result"),
        }
        return;
    }
    let mode = if dry_run {
        " (dry-run — nothing committed)"
    } else {
        ""
    };
    println!(
        "import complete{mode}: {} imported, {} skipped, {} failed, {} bytes ({} total)",
        r.imported, r.skipped, r.failed, r.bytes, r.total
    );
}

fn truncate(s: &str, max: usize) -> String {
    // Truncate by CHARS, not bytes: `repo.name`/`repo.format` are source-controlled
    // and may contain multibyte UTF-8 (Cyrillic/CJK/emoji). A byte slice on a
    // non-char-boundary would panic and crash the read-only `assess` table.
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod integration_tests {
    //! End-to-end acceptance tests against mock Artifactory/Nexus (wiremock) into
    //! a real local Storage — the #599 acceptance criteria. These exercise the
    //! REAL call-path (adapter → transfer → curation → storage → resume), not
    //! isolated helpers (pipeline PM-4).

    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct Harness {
        storage: crate::storage::Storage,
        curation: crate::curation::CurationEngine,
        temp_dir: std::path::PathBuf,
        resume: resume::ResumeStore,
        _tmp: tempfile::TempDir,
    }

    async fn harness(source_host: &str) -> Harness {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let storage = crate::storage::Storage::new_local(root.to_str().unwrap());
        let curation =
            crate::curation::CurationEngine::new(crate::config::CurationConfig::default());
        let temp_dir = root.join(".nora-import").join("tmp");
        let resume = resume::ResumeStore::open(&root, source_host).await.unwrap();
        Harness {
            storage,
            curation,
            temp_dir,
            resume,
            _tmp: tmp,
        }
    }

    /// Guarded client that can reach a loopback mock (allow_private=true).
    fn loopback_client() -> reqwest::Client {
        http::build_import_client(
            &crate::config::TlsConfig::default(),
            CONNECT_TIMEOUT,
            READ_TIMEOUT,
            true,
        )
        .unwrap()
    }

    fn opts(dry_run: bool) -> transfer::TransferOpts<'static> {
        transfer::TransferOpts {
            dry_run,
            allow_sha1: false,
            public_base: "http://nora.example",
            maven_claims: crate::test_helpers::maven_claims(),
        }
    }

    /// Mount Artifactory `/api/repositories` + one AQL page + a blob download.
    /// Returns (sha256_advertised).
    async fn mount_artifactory(server: &MockServer, body: &[u8], advertised_sha: &str) {
        mount_artifactory_checksums(server, body, advertised_sha, "").await;
    }

    async fn mount_artifactory_checksums(
        server: &MockServer,
        body: &[u8],
        sha256: &str,
        sha1: &str,
    ) {
        Mock::given(method("GET"))
            .and(path("/api/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"key": "libs-release-local", "type": "LOCAL", "packageType": "maven"}
            ])))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/search/aql"))
            .and(body_string_contains("offset(0)"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{
                    "repo": "libs-release-local",
                    "path": "com/example/foo/1.0",
                    "name": "foo-1.0.jar",
                    "size": body.len(),
                    "sha256": sha256,
                    "actual_sha1": sha1
                }]
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/libs-release-local/com/example/foo/1.0/foo-1.0.jar"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(server)
            .await;
    }

    #[test]
    fn truncate_is_char_boundary_safe_on_multibyte_names() {
        // A source repo named in Cyrillic longer than the column width must NOT
        // panic (byte-slice on a non-char-boundary) — it would crash `assess`.
        let name = "репозиторий-релизов-длинное-имя"; // 31 Cyrillic chars, 2 bytes each
        let t = truncate(name, 10);
        assert!(t.chars().count() <= 10);
        assert!(t.ends_with('…'));
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("🚀🚀🚀🚀🚀", 3), "🚀🚀…"); // emoji (4-byte) boundaries
    }

    const MAVEN_KEY: &str = "maven/com/example/foo/1.0/foo-1.0.jar";

    #[tokio::test]
    async fn artifactory_import_commits_pins_and_resumes() {
        let body = b"hello world artifact payload";
        let sha = hex::encode(Sha256::digest(body));
        let server = MockServer::start().await;
        mount_artifactory(&server, body, &sha).await;

        let h = harness("art-e2e").await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        assert_eq!(repos.len(), 1);
        let rt = layout::normalize_format(&repos[0].format).unwrap();

        let res = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "art",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(false),
            4,
            false,
        )
        .await
        .unwrap();

        assert_eq!(res.imported, 1, "one artifact imported");
        assert_eq!(res.failed, 0);
        // Committed under the handler-format key, with the pin recorded (local).
        assert!(
            h.storage.stat(MAVEN_KEY).await.is_some(),
            "artifact at handler key"
        );
        assert_eq!(h.storage.get(MAVEN_KEY).await.unwrap().as_ref(), body);
        assert_eq!(
            h.storage.pin(MAVEN_KEY).await.as_deref(),
            Some(sha.as_str())
        );
        // Repo marked done; rerun is idempotent (resume skip, no re-download).
        assert!(h.resume.done_layout("libs-release-local").await.is_some());
        let res2 = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "art",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(false),
            4,
            false,
        )
        .await
        .unwrap();
        assert_eq!(res2.imported, 0, "rerun imports nothing");
        assert!(res2.skipped >= 1, "rerun skips via journal");
    }

    #[tokio::test]
    async fn corrupt_stream_commits_nothing() {
        // Advertise a sha256 that does NOT match the delivered bytes.
        let body = b"the real bytes";
        let wrong_sha = hex::encode(Sha256::digest(b"different bytes"));
        let server = MockServer::start().await;
        mount_artifactory(&server, body, &wrong_sha).await;

        let h = harness("art-corrupt").await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        let rt = layout::normalize_format(&repos[0].format).unwrap();

        let res = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "art",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(false),
            4,
            false,
        )
        .await
        .unwrap();

        assert_eq!(res.imported, 0);
        assert_eq!(res.failed, 1, "checksum mismatch → failed");
        // Fail-closed: nothing in storage, repo NOT marked done (so it retries).
        assert!(
            h.storage.stat(MAVEN_KEY).await.is_none(),
            "nothing committed on mismatch"
        );
        assert!(h.resume.done_layout("libs-release-local").await.is_none());
    }

    #[tokio::test]
    async fn dry_run_verifies_but_commits_nothing() {
        let body = b"rehearsal payload";
        let sha = hex::encode(Sha256::digest(body));
        let server = MockServer::start().await;
        mount_artifactory(&server, body, &sha).await;

        let h = harness("art-dry").await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        let rt = layout::normalize_format(&repos[0].format).unwrap();

        let res = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "art",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(true),
            4,
            false,
        )
        .await
        .unwrap();

        assert_eq!(res.imported, 1, "dry-run counts a would-import");
        assert!(
            h.storage.stat(MAVEN_KEY).await.is_none(),
            "dry-run commits nothing"
        );
        assert!(
            h.resume.done_layout("libs-release-local").await.is_none(),
            "dry-run sets no marker"
        );
    }

    #[tokio::test]
    async fn nexus_import_flattens_components_to_assets() {
        let body = b"nexus artifact bytes";
        let sha = hex::encode(Sha256::digest(body));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"name": "maven-releases", "format": "maven2", "type": "hosted"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/service/rest/v1/components"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [{
                    "assets": [{
                        "path": "com/acme/lib/2.0/lib-2.0.jar",
                        "checksum": {"sha1": "unused", "sha256": sha},
                        "fileSize": body.len()
                    }]
                }],
                "continuationToken": null
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repository/maven-releases/com/acme/lib/2.0/lib-2.0.jar",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(&server)
            .await;

        let h = harness("nexus-e2e").await;
        let source = source::build_source(
            SourceKind::Nexus,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        assert_eq!(repos.len(), 1);
        let rt = layout::normalize_format(&repos[0].format).unwrap();
        assert_eq!(rt, crate::registry_type::RegistryType::Maven); // maven2 → Maven

        let res = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "nexus",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(false),
            4,
            false,
        )
        .await
        .unwrap();

        assert_eq!(res.imported, 1);
        let key = "maven/com/acme/lib/2.0/lib-2.0.jar";
        assert!(h.storage.stat(key).await.is_some());
        assert_eq!(h.storage.get(key).await.unwrap().as_ref(), body);
    }

    #[tokio::test]
    async fn ssrf_resolver_blocks_loopback_hostname() {
        // A mock server on loopback; a guarded client (default-deny) must refuse
        // to resolve `localhost` → 127.0.0.1/::1, while the opt-out client reaches it.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ping"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let port = server.address().port();

        let guarded = http::build_import_client(
            &crate::config::TlsConfig::default(),
            CONNECT_TIMEOUT,
            READ_TIMEOUT,
            false, // default-deny
        )
        .unwrap();
        let blocked = guarded
            .get(format!("http://localhost:{port}/ping"))
            .send()
            .await;
        assert!(
            blocked.is_err(),
            "guarded client must block localhost→loopback"
        );

        let allowed = loopback_client()
            .get(format!("http://localhost:{port}/ping"))
            .send()
            .await;
        assert!(allowed.is_ok(), "opt-out client reaches loopback mock");
    }

    #[tokio::test]
    async fn sha1_only_artifact_is_gated_by_allow_sha1() {
        let body = b"old maven artifact with only sha1";
        let sha1 = hex::encode(sha1::Sha1::digest(body));
        let server = MockServer::start().await;
        mount_artifactory_checksums(&server, body, "", &sha1).await; // sha256 absent

        // Without --allow-sha1: sha1-only artifact is SKIPPED (fail-closed), not imported.
        let h = harness("art-sha1-off").await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        let rt = layout::normalize_format(&repos[0].format).unwrap();
        let res = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "art",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            transfer::TransferOpts {
                dry_run: false,
                allow_sha1: false,
                public_base: "http://nora.example",
                maven_claims: crate::test_helpers::maven_claims(),
            },
            4,
            false,
        )
        .await
        .unwrap();
        assert_eq!(res.imported, 0);
        assert_eq!(res.skipped, 1, "sha1-only skipped without --allow-sha1");
        assert!(h.storage.stat(MAVEN_KEY).await.is_none());

        // With --allow-sha1: the sha1 is verified and the artifact imports.
        let h2 = harness("art-sha1-on").await;
        let source2 = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let res2 = import_repo(
            source2.as_ref(),
            &repos[0],
            rt,
            "art",
            &h2.storage,
            &h2.curation,
            &h2.temp_dir,
            &h2.resume,
            transfer::TransferOpts {
                dry_run: false,
                allow_sha1: true,
                public_base: "http://nora.example",
                maven_claims: crate::test_helpers::maven_claims(),
            },
            4,
            false,
        )
        .await
        .unwrap();
        assert_eq!(res2.imported, 1, "sha1-only imports with --allow-sha1");
        assert!(h2.storage.stat(MAVEN_KEY).await.is_some());
    }

    #[tokio::test]
    async fn artifactory_404_falls_back_to_download_uri() {
        // Direct download 404 → read storage-info → fetch the returned downloadUri.
        let body = b"artifact served via storage-info downloadUri";
        let sha = hex::encode(Sha256::digest(body));
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"key": "libs-release-local", "type": "LOCAL", "packageType": "maven"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/search/aql"))
            .and(body_string_contains("offset(0)"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{
                    "repo": "libs-release-local", "path": "com/example/foo/1.0",
                    "name": "foo-1.0.jar", "size": body.len(), "sha256": sha, "actual_sha1": ""
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/libs-release-local/com/example/foo/1.0/foo-1.0.jar"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let download_uri = format!("{}/dl/foo-1.0.jar", server.uri());
        Mock::given(method("GET"))
            .and(path(
                "/api/storage/libs-release-local/com/example/foo/1.0/foo-1.0.jar",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "downloadUri": download_uri })),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/foo-1.0.jar"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(&server)
            .await;

        let h = harness("art-404-fallback").await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        let rt = layout::normalize_format(&repos[0].format).unwrap();
        let res = import_repo(
            source.as_ref(),
            &repos[0],
            rt,
            "art",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(false),
            4,
            false,
        )
        .await
        .unwrap();
        assert_eq!(res.imported, 1, "404 → downloadUri fallback imports");
        assert_eq!(h.storage.get(MAVEN_KEY).await.unwrap().as_ref(), body);
    }

    #[tokio::test]
    async fn artifactory_retries_transient_503() {
        // First call 503 (retryable) → backoff → retry → 200: exercises send_with_retry.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/repositories"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"key": "r", "type": "LOCAL", "packageType": "maven"}
            ])))
            .mount(&server)
            .await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        let repos = source.list_repositories().await.unwrap();
        assert_eq!(repos.len(), 1, "retried past transient 503");
    }

    #[tokio::test]
    async fn artifactory_http_error_surfaces() {
        // 403 is non-retryable → the adapter surfaces an error (not a silent empty).
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/repositories"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let source = source::build_source(
            SourceKind::Artifactory,
            &server.uri(),
            loopback_client(),
            None,
            true,
        )
        .unwrap();
        assert!(source.list_repositories().await.is_err());
    }

    // ---- import_repo via an in-process FakeSource ----
    // The wiremock e2e tests above exercise the real HTTP adapters, but the
    // coverage engine attributes only the in-process path, so these drive
    // `import_repo`'s every Item arm without a live server.

    struct FakeSource {
        arts: Vec<(String, Vec<u8>)>,
        stream_err: bool,
    }

    #[async_trait]
    impl SourceRegistry for FakeSource {
        async fn list_repositories(&self) -> Result<Vec<RepoRef>> {
            Ok(vec![RepoRef {
                name: "r".into(),
                format: "maven".into(),
            }])
        }
        fn artifacts<'a>(&'a self, _repo: &'a str) -> BoxStream<'a, Result<ArtifactRef>> {
            use futures::StreamExt;
            let items: Vec<Result<ArtifactRef>> = if self.stream_err {
                vec![Err("cursor error".to_string())]
            } else {
                self.arts
                    .iter()
                    .map(|(p, b)| {
                        Ok(ArtifactRef {
                            repo: "r".into(),
                            path: p.clone(),
                            name: p.rsplit('/').next().unwrap_or(p).to_string(),
                            size: Some(b.len() as u64),
                            sha256: Some(hex::encode(Sha256::digest(b))),
                            sha1: None,
                        })
                    })
                    .collect()
            };
            futures::stream::iter(items).boxed()
        }
        async fn download_stream(
            &self,
            artifact: &ArtifactRef,
        ) -> Result<BoxStream<'static, Result<Bytes>>> {
            use futures::StreamExt;
            let body = self
                .arts
                .iter()
                .find(|(p, _)| *p == artifact.path)
                .map(|(_, b)| b.clone())
                .unwrap_or_default();
            Ok(futures::stream::once(async move { Ok(Bytes::from(body)) }).boxed())
        }
    }

    /// `nora import run --help` tells an operator what an npm import depends on: the public URL the
    /// version documents are written under, and how to publish an import made by 1.4.2 or older.
    #[test]
    fn run_help_names_the_public_url_and_the_upgrade_path() {
        use clap::Subcommand;
        let mut import = ImportCommand::augment_subcommands(clap::Command::new("import"));
        let help = import
            .find_subcommand_mut("run")
            .unwrap()
            .render_long_help()
            .to_string();
        for needle in [
            "NORA_PUBLIC_URL",
            ".nora-import",
            "<repo>__<hash>.done",
            "<repo>__<hash>.progress",
            "1.4.2",
            "PyPI or NuGet repository finished by them is walked again",
            "with nothing to delete first",
            "until it is uploaded again",
        ] {
            assert!(help.contains(needle), "{needle} missing from:\n{help}");
        }
    }

    /// An npm tarball as `npm pack` writes one: `package/package.json` and a file.
    fn npm_tgz(manifest: &serde_json::Value) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, data) in [
            ("package/package.json", manifest.to_string().into_bytes()),
            ("package/index.js", b"module.exports = 1;".to_vec()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, path, &data[..]).unwrap();
        }
        let tar = tar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        gz.finish().unwrap()
    }

    /// An npm tarball `nora import` commits is a published version — its packument and
    /// tarball are served from NORA's own keys, and the upstream is never asked for the name.
    #[tokio::test]
    async fn an_imported_npm_tarball_is_served_as_published_without_an_upstream() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};
        use base64::Engine;

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "c73pkg",
                "description": "FROM-PUBLIC-UPSTREAM",
                "versions": {},
            })))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.npm.proxy = Some(uri);
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        let tgz = npm_tgz(&json!({
            "name": "c73pkg",
            "version": "1.0.0",
            "description": "INTERNAL-ARTIFACTORY",
            "dependencies": { "left-pad": "^1.0.0" },
        }));
        let src = FakeSource {
            arts: vec![("c73pkg/-/c73pkg-1.0.0.tgz".into(), tgz.clone())],
            stream_err: false,
        };
        let state = tempfile::tempdir().unwrap();
        let resume = resume::ResumeStore::open(state.path(), "host")
            .await
            .unwrap();
        let curation =
            crate::curation::CurationEngine::new(crate::config::CurationConfig::default());
        let repo = RepoRef {
            name: "r".into(),
            format: "npm".into(),
        };
        let res = import_repo(
            &src,
            &repo,
            crate::registry_type::RegistryType::Npm,
            "host",
            &ctx.state.storage,
            &curation,
            &state.path().join("tmp"),
            &resume,
            opts(false),
            1,
            false,
        )
        .await
        .unwrap();
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");

        let resp = send(&ctx.app, Method::GET, "/npm/c73pkg", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let doc: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let version = &doc["versions"]["1.0.0"];
        assert_eq!(version["description"], "INTERNAL-ARTIFACTORY", "{doc}");
        assert_eq!(version["dependencies"]["left-pad"], "^1.0.0");
        assert_eq!(
            version["dist"]["tarball"],
            "http://nora.example/npm/c73pkg/-/c73pkg-1.0.0.tgz"
        );
        assert_eq!(
            version["dist"]["shasum"],
            hex::encode(<sha1::Sha1 as Digest>::digest(&tgz))
        );
        assert_eq!(
            version["dist"]["integrity"],
            format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD
                    .encode(<sha2::Sha512 as Digest>::digest(&tgz))
            )
        );
        assert_eq!(doc["dist-tags"]["latest"], "1.0.0");
        let tarball = send(&ctx.app, Method::GET, "/npm/c73pkg/-/c73pkg-1.0.0.tgz", "").await;
        assert_eq!(tarball.status(), StatusCode::OK);
        assert_eq!(&body_bytes(tarball).await[..], &tgz[..]);
        let asked: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert!(
            asked.is_empty(),
            "upstream asked for an imported package: {asked:?}"
        );
    }

    async fn import_npm(
        storage: &crate::storage::Storage,
        arts: Vec<(String, Vec<u8>)>,
        state: &std::path::Path,
    ) -> ImportResult {
        let src = FakeSource {
            arts,
            stream_err: false,
        };
        let resume = resume::ResumeStore::open(state, "host").await.unwrap();
        let curation =
            crate::curation::CurationEngine::new(crate::config::CurationConfig::default());
        let repo = RepoRef {
            name: "r".into(),
            format: "npm".into(),
        };
        import_repo(
            &src,
            &repo,
            crate::registry_type::RegistryType::Npm,
            "host",
            storage,
            &curation,
            &state.join("tmp"),
            &resume,
            opts(false),
            1,
            false,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn an_npm_tarball_that_does_not_name_its_key_is_not_imported() {
        let h = harness("npm-mismatch").await;
        let state = tempfile::tempdir().unwrap();
        let other = npm_tgz(&json!({ "name": "other", "version": "1.0.0" }));
        let older = npm_tgz(&json!({ "name": "pkg", "version": "0.9.0" }));
        let bare = {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            std::io::Write::write_all(
                &mut gz,
                &tar::Builder::new(Vec::new()).into_inner().unwrap(),
            )
            .unwrap();
            gz.finish().unwrap()
        };
        let res = import_npm(
            &h.storage,
            vec![
                ("pkg/-/pkg-1.0.0.tgz".into(), other),
                ("pkg/-/pkg-1.0.1.tgz".into(), older),
                ("pkg/-/pkg-1.0.2.tgz".into(), bare),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (0, 3), "{res:?}");
        assert_eq!(h.storage.list("npm/").await.unwrap(), Vec::<String>::new());
    }

    /// What an import by 1.4.2 or older left, a tarball without its version document, is published
    /// by the next run: the source's tarball is transferred again and its document written.
    #[tokio::test]
    async fn a_tarball_an_earlier_import_committed_alone_is_published_by_the_next_run() {
        let h = harness("npm-upgrade").await;
        let tgz = npm_tgz(&json!({ "name": "pkg", "version": "1.0.0" }));
        // What an import by 1.4.2 or older left: the tarball, no version document.
        h.storage
            .put("npm/pkg/tarballs/pkg-1.0.0.tgz", &tgz)
            .await
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let res = import_npm(
            &h.storage,
            vec![("pkg/-/pkg-1.0.0.tgz".into(), tgz)],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let doc: serde_json::Value =
            serde_json::from_slice(&h.storage.get("npm/pkg/versions/1.0.0.json").await.unwrap())
                .unwrap();
        assert_eq!(
            doc["dist"]["tarball"],
            "http://nora.example/npm/pkg/-/pkg-1.0.0.tgz"
        );
    }

    /// Import `arts` from one source repository of `format` into `storage`.
    async fn import_as(
        storage: &crate::storage::Storage,
        rt: crate::registry_type::RegistryType,
        format: &str,
        arts: Vec<(String, Vec<u8>)>,
        state: &std::path::Path,
    ) -> ImportResult {
        import_as_on(storage, rt, format, arts, state, false).await
    }

    /// [`import_as`], taking the S3 branch of the transfer (no `stat` before it) when `on_s3`, as
    /// `nora import` does on an S3 store.
    async fn import_as_on(
        storage: &crate::storage::Storage,
        rt: crate::registry_type::RegistryType,
        format: &str,
        arts: Vec<(String, Vec<u8>)>,
        state: &std::path::Path,
        on_s3: bool,
    ) -> ImportResult {
        let src = FakeSource {
            arts,
            stream_err: false,
        };
        let resume = resume::ResumeStore::open(state, "host").await.unwrap();
        let curation =
            crate::curation::CurationEngine::new(crate::config::CurationConfig::default());
        let repo = RepoRef {
            name: "r".into(),
            format: format.into(),
        };
        import_repo(
            &src,
            &repo,
            rt,
            "host",
            storage,
            &curation,
            &state.join("tmp"),
            &resume,
            opts(false),
            4,
            on_s3,
        )
        .await
        .unwrap()
    }

    /// The request paths a mock upstream received.
    async fn asked(upstream: &MockServer) -> Vec<String> {
        upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect()
    }

    /// A zip archive of `entries`, each stored or deflated, as `dotnet pack` and wheel builders
    /// write them.
    fn zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut out, mut central) = (Vec::new(), Vec::new());
        for (name, data, deflate) in entries {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let body = if *deflate {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                std::io::Write::write_all(&mut enc, data).unwrap();
                enc.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let offset = out.len() as u32;
            let mut common = Vec::new();
            common.extend_from_slice(&20u16.to_le_bytes()); // version needed
            common.extend_from_slice(&0u16.to_le_bytes()); // flags
            common.extend_from_slice(&method.to_le_bytes());
            common.extend_from_slice(&[0; 4]); // time, date
            common.extend_from_slice(&crc.sum().to_le_bytes());
            common.extend_from_slice(&(body.len() as u32).to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(name.len() as u16).to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes()); // extra length
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&common);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&body);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&common);
            central.extend_from_slice(&[0; 10]); // comment length, disk, attributes
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let (cd_offset, cd_size) = (out.len() as u32, central.len() as u32);
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]); // disk numbers
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment length
        out
    }

    /// A .nupkg of `id` at `version` whose .nuspec depends on Newtonsoft.Json for net8.0.
    fn nupkg(id: &str, version: &str) -> Vec<u8> {
        let nuspec = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{id}</id>
    <version>{version}</version>
    <authors>INTERNAL-ARTIFACTORY</authors>
    <description>INTERNAL-ARTIFACTORY &amp; more</description>
    <dependencies>
      <group targetFramework="net8.0">
        <dependency id="Newtonsoft.Json" version="13.0.1" exclude="Build,Analyzers" />
      </group>
    </dependencies>
  </metadata>
</package>"#
        );
        zip(&[
            ("[Content_Types].xml", b"<Types/>", false),
            (&format!("{id}.nuspec"), nuspec.as_bytes(), true),
            ("lib/net8.0/x.txt", b"x", true),
        ])
    }

    /// A PyPI file imported from a hosted repository is NORA's own: the index lists it with its
    /// digest, the file is served, and neither the index, its dates nor a file NORA does not
    /// hold are asked of an upstream. A name nothing imported still goes to the upstream.
    #[tokio::test]
    async fn an_imported_pypi_project_is_served_as_hosted_without_an_upstream() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<a href="/files/corppkg-9.9.9-py3-none-any.whl">corppkg-9.9.9-py3-none-any.whl</a>"#,
            ))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.enabled = true;
            cfg.pypi.proxy = Some(format!("{uri}/simple/"));
            cfg.server.trust_upstream_dates = true;
        });
        let wheel = zip(&[("corppkg/__init__.py", b"", true)]);
        let sdist = b"sdist bytes".to_vec();
        // What an upstream served under the name before the import, cached under the same key.
        ctx.state
            .storage
            .put("pypi/corppkg/corppkg-1.0.0-py3-none-any.whl", b"squatted")
            .await
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::PyPI,
            "pypi",
            vec![
                (
                    "corppkg/1.0.0/corppkg-1.0.0-py3-none-any.whl".into(),
                    wheel.clone(),
                ),
                ("packages/CorpPkg/1.0.0/CorpPkg-1.0.0.tar.gz".into(), sdist),
                (
                    "corppkg/1.0.0/corppkg-1.0.0.tar.gz.asc".into(),
                    b"sig".to_vec(),
                ),
            ],
            state.path(),
        )
        .await;
        assert_eq!(
            (res.imported, res.skipped, res.failed),
            (2, 1, 0),
            "{res:?}"
        );

        let index = send(&ctx.app, Method::GET, "/simple/corppkg/", "").await;
        assert_eq!(index.status(), StatusCode::OK);
        let html = String::from_utf8(body_bytes(index).await.to_vec()).unwrap();
        let wheel_sha = hex::encode(Sha256::digest(&wheel));
        assert!(
            html.contains(&format!(
                "/simple/corppkg/corppkg-1.0.0-py3-none-any.whl#sha256={wheel_sha}"
            )),
            "{html}"
        );
        assert!(html.contains("CorpPkg-1.0.0.tar.gz#sha256="), "{html}");
        assert!(!html.contains("9.9.9"), "{html}");
        let json = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/",
            vec![("accept", "application/vnd.pypi.simple.v1+json")],
            "",
        )
        .await;
        assert_eq!(json.status(), StatusCode::OK);
        let file = send(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/corppkg-1.0.0-py3-none-any.whl",
            "",
        )
        .await;
        assert_eq!(file.status(), StatusCode::OK);
        assert_eq!(&body_bytes(file).await[..], &wheel[..]);
        let other = send(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/corppkg-9.9.9-py3-none-any.whl",
            "",
        )
        .await;
        assert_eq!(other.status(), StatusCode::NOT_FOUND);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());

        // Control: a project nothing imported is still the upstream's.
        send(&ctx.app, Method::GET, "/simple/requests/", "").await;
        assert_eq!(
            asked(&upstream).await,
            vec!["/simple/requests/".to_string()]
        );
    }

    /// `twine upload` of `filename` (project `name`, `version`) to NORA.
    async fn twine_upload(
        app: &axum::Router,
        name: &str,
        version: &str,
        filename: &str,
        content: &[u8],
    ) -> axum::http::StatusCode {
        const BOUNDARY: &str = "twine-boundary";
        let mut body = Vec::new();
        for (field, value) in [
            (":action", "file_upload"),
            ("name", name),
            ("version", version),
        ] {
            body.extend_from_slice(
                format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{field}\"\r\n\r\n{value}\r\n")
                    .as_bytes(),
            );
        }
        body.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"content\"; filename=\"{filename}\"\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(content);
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        let content_type = format!("multipart/form-data; boundary={BOUNDARY}");
        crate::test_helpers::send_with_headers(
            app,
            axum::http::Method::POST,
            "/simple/",
            vec![("content-type", content_type.as_str())],
            body,
        )
        .await
        .status()
    }

    /// The PEP 503 index NORA serves for `project`.
    async fn simple_index(app: &axum::Router, project: &str) -> String {
        let resp = crate::test_helpers::send(
            app,
            axum::http::Method::GET,
            &format!("/simple/{project}/"),
            "",
        )
        .await;
        String::from_utf8(crate::test_helpers::body_bytes(resp).await.to_vec()).unwrap()
    }

    /// An imported project's files are the ones imported or uploaded to it. A file an upstream
    /// served under its name before the import — cached under the project — is neither listed
    /// nor served; a file uploaded before the import, or after it, is.
    #[tokio::test]
    async fn an_imported_project_lists_and_serves_only_its_own_files() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.enabled = true;
            cfg.pypi.proxy = Some(format!("{uri}/simple/"));
        });
        // Before the import: a file uploaded to NORA, and one an upstream served and NORA cached.
        assert_eq!(
            twine_upload(
                &ctx.app,
                "corppkg",
                "0.9.0",
                "corppkg-0.9.0.tar.gz",
                b"uploaded"
            )
            .await,
            StatusCode::OK
        );
        let cached = "pypi/corppkg/corppkg-9.9.9-py3-none-any.whl";
        ctx.state.storage.put(cached, b"squatted").await.unwrap();
        let squatted_sha = hex::encode(Sha256::digest(b"squatted"));
        ctx.state
            .storage
            .put(&format!("{cached}.sha256"), squatted_sha.as_bytes())
            .await
            .unwrap();

        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::PyPI,
            "pypi",
            vec![(
                "corppkg/1.0.0/corppkg-1.0.0-py3-none-any.whl".into(),
                zip(&[("corppkg/__init__.py", b"", true)]),
            )],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        // After it: a file uploaded to the imported project.
        assert_eq!(
            twine_upload(
                &ctx.app,
                "corppkg",
                "1.0.1",
                "corppkg-1.0.1.tar.gz",
                b"uploaded"
            )
            .await,
            StatusCode::OK
        );

        let html = simple_index(&ctx.app, "corppkg").await;
        for own in [
            "corppkg-0.9.0.tar.gz",
            "corppkg-1.0.0-py3-none-any.whl",
            "corppkg-1.0.1.tar.gz",
        ] {
            assert!(html.contains(own), "{own} missing from {html}");
        }
        assert!(!html.contains("9.9.9"), "{html}");
        let json = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/",
            vec![("accept", "application/vnd.pypi.simple.v1+json")],
            "",
        )
        .await;
        let json = String::from_utf8(body_bytes(json).await.to_vec()).unwrap();
        assert!(!json.contains("9.9.9"), "{json}");
        let squatted = send(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/corppkg-9.9.9-py3-none-any.whl",
            "",
        )
        .await;
        assert_eq!(squatted.status(), StatusCode::NOT_FOUND);
        let uploaded = send(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/corppkg-1.0.1.tar.gz",
            "",
        )
        .await;
        assert_eq!(uploaded.status(), StatusCode::OK);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());

        // A file of the imported project's name that NORA holds but does not own can be uploaded:
        // the upload replaces it, and it is the project's from then on.
        assert_eq!(
            twine_upload(
                &ctx.app,
                "corppkg",
                "9.9.9",
                "corppkg-9.9.9-py3-none-any.whl",
                b"own 9.9.9"
            )
            .await,
            StatusCode::OK
        );
        let own = send(
            &ctx.app,
            Method::GET,
            "/simple/corppkg/corppkg-9.9.9-py3-none-any.whl",
            "",
        )
        .await;
        assert_eq!(own.status(), StatusCode::OK);
        assert_eq!(&body_bytes(own).await[..], b"own 9.9.9");
    }

    /// An imported file has no upstream release: a listing an upstream gave for the project
    /// before the import, naming a file of the same name, does not date it, so a release-age rule
    /// does not hold the project's own file as a young upstream release.
    #[tokio::test]
    async fn an_upstream_listing_cached_before_the_import_does_not_date_an_imported_file() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.enabled = true;
            cfg.pypi.proxy = Some(format!("{uri}/simple/"));
            cfg.server.trust_upstream_dates = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.min_release_age = Some("3d".to_string());
        });
        let wheel = "corppkg-1.0.0-py3-none-any.whl";
        let hour_ago = crate::datetime::ago(3600).rfc3339();
        ctx.state
            .storage
            .put(
                "pypi/corppkg/dates.json",
                json!({ wheel: hour_ago }).to_string().as_bytes(),
            )
            .await
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::PyPI,
            "pypi",
            vec![(
                format!("corppkg/1.0.0/{wheel}"),
                zip(&[("corppkg/__init__.py", b"", true)]),
            )],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/simple/corppkg/{wheel}"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// An upload makes a project NORA's own, as an import does: its index lists the upload only,
    /// a file it does not hold is not fetched from the upstream, and the upstream is not asked for
    /// the name. (Until 1.4.11 the upload was merged with the upstream's files of the same name, so
    /// a higher version upstream was installed in place of the operator's — GHSA-x5jx-6r5j-hjj9.)
    #[tokio::test]
    async fn an_upload_makes_a_project_own_as_an_import_does() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/simple/otherpkg/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<a href="/files/otherpkg-9.9.9-py3-none-any.whl">otherpkg-9.9.9-py3-none-any.whl</a>"#,
            ))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.enabled = true;
            cfg.pypi.proxy = Some(format!("{uri}/simple/"));
        });
        assert_eq!(
            twine_upload(
                &ctx.app,
                "otherpkg",
                "1.0.0",
                "otherpkg-1.0.0.tar.gz",
                b"mine"
            )
            .await,
            StatusCode::OK
        );
        let html = simple_index(&ctx.app, "otherpkg").await;
        assert!(html.contains("otherpkg-1.0.0.tar.gz"), "{html}");
        assert!(!html.contains("otherpkg-9.9.9-py3-none-any.whl"), "{html}");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/simple/otherpkg/otherpkg-9.9.9-py3-none-any.whl",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// An imported package is found by search and autocomplete with the versions its flat
    /// container lists, upstream or not: the records of the import, not a list an upstream gave
    /// for the id before. Before, search read only the cached upstream list, which an import
    /// does not write, so an imported package was not found (`totalHits: 0`), and a package
    /// an upstream had served before was found with the upstream's versions.
    #[tokio::test]
    async fn an_imported_nupkg_is_found_by_search_with_the_versions_it_lists() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        // What an upstream served under one id before its import: a version and its list.
        for (key, data) in [
            (
                "nuget/flatcontainer/corp.old/9.9.9/corp.old.9.9.9.nupkg",
                &b"squatted"[..],
            ),
            (
                "nuget/flatcontainer/corp.old/index.json",
                br#"{"versions":["9.9.9"]}"#,
            ),
        ] {
            ctx.state.storage.put(key, data).await.unwrap();
        }
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                (
                    "Corp.Lib/Corp.Lib.1.0.nupkg".into(),
                    nupkg("Corp.Lib", "1.0"),
                ),
                ("Corp.Old.2.0.nupkg".into(), nupkg("Corp.Old", "2.0")),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (2, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        let get = |path: String| {
            let app = ctx.app.clone();
            async move {
                let resp = send(&app, Method::GET, &path, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{path}");
                serde_json::from_slice::<serde_json::Value>(&body_bytes(resp).await).unwrap()
            }
        };
        let strings = |values: &serde_json::Value| -> Vec<String> {
            let values = values.as_array().unwrap().iter();
            values.map(|v| v.as_str().unwrap().to_string()).collect()
        };
        for id in ["corp.lib", "corp.old"] {
            let listed = get(format!("/nuget/v3/flatcontainer/{id}/index.json")).await;
            let found = get(format!("/nuget/v3/query?q={id}")).await;
            assert_eq!(found["totalHits"], 1, "{id}: {found}");
            let versions: Vec<serde_json::Value> = found["data"][0]["versions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["version"].clone())
                .collect();
            assert_eq!(
                strings(&serde_json::Value::Array(versions)),
                strings(&listed["versions"]),
                "{id}: search and the flat container disagree"
            );
        }
        // An import that stopped after marking the package: hosted, nothing of its own yet, so
        // nothing found — not what an upstream once listed under the id.
        for (key, data) in [
            (
                "nuget/flatcontainer/corp.cut/9.9.9/corp.cut.9.9.9.nupkg",
                &b"squatted"[..],
            ),
            (
                "nuget/flatcontainer/corp.cut/index.json",
                br#"{"versions":["9.9.9"]}"#,
            ),
            ("nuget/hosted/corp.cut/imported", b""),
        ] {
            ctx.state.storage.put(key, data).await.unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");
        let listed = get("/nuget/v3/flatcontainer/corp.cut/index.json".to_string()).await;
        assert_eq!(listed["versions"], json!([]), "{listed}");
        let found = get("/nuget/v3/query?q=corp.cut".to_string()).await;
        assert_eq!(found["totalHits"], 0, "{found}");
        let names = get("/nuget/v3/autocomplete?q=corp".to_string()).await;
        assert_eq!(names["data"], json!(["corp.lib", "corp.old"]), "{names}");
    }

    /// #1210 review: what PR1a keeps to NORA beyond its keys. The exact id of a package NORA hosts
    /// by its records is not sent to a search host (search or autocomplete); a reserved id with no
    /// records shows no version from an old proxy listing; a hosted download writes nothing under
    /// the proxy's flat-container prefix. An import over a copy the proxy served under the same id
    /// and version goes ahead, as in main: the operator claims the id (an upstream may squat it).
    #[tokio::test]
    async fn a_hosted_package_stays_nora_own_beyond_its_keys() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalHits": 1,
                "data": [{"id": "Other.Lib", "version": "1.0.0", "versions": [{"version": "1.0.0"}]}]
            })))
            .mount(&upstream)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.nuget.hosted_ids = vec!["corp.reserved".to_string()];
        });
        // What the proxy served before: Corp.Dup 1.0.0 (other bytes) and a listing for the reserved id.
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.dup/1.0.0/corp.dup.1.0.0.nupkg",
                b"served by the proxy",
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.reserved/index.json",
                br#"{"versions":["9.9.9"]}"#,
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.reserved/9.9.9/corp.reserved.9.9.9.nupkg",
                b"proxied",
            )
            .await
            .unwrap();
        let same = nupkg("Corp.Same", "1.0");
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.same/1.0.0/corp.same.1.0.0.nupkg",
                &same,
            )
            .await
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                ("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0")),
                ("Corp.Dup.1.0.nupkg".into(), nupkg("Corp.Dup", "1.0")),
                ("Corp.Same.1.0.nupkg".into(), same.clone()),
            ],
            state.path(),
        )
        .await;
        let mut wrong = Vec::new();
        if (res.imported, res.failed) != (3, 0) {
            wrong.push(format!("import: {res:?}, want all three in"));
        }
        ctx.state.repo_index.invalidate("nuget");
        let get = |path: &'static str| {
            let app = ctx.app.clone();
            async move {
                let resp = send(&app, Method::GET, path, "").await;
                (
                    resp.status(),
                    String::from_utf8_lossy(&body_bytes(resp).await).into_owned(),
                )
            }
        };
        for path in [
            "/nuget/v3/query?q=corp.lib",
            "/nuget/v3/query?q=Corp.Lib",
            "/nuget/v3/autocomplete?q=corp.lib",
        ] {
            let (status, _) = get(path).await;
            if status != StatusCode::OK {
                wrong.push(format!("{path}: {status}"));
            }
        }
        let sent: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .flat_map(|r| {
                r.url
                    .query_pairs()
                    .map(|(_, v)| v.to_lowercase())
                    .collect::<Vec<_>>()
            })
            .filter(|v| v.contains("corp.lib"))
            .collect();
        if !sent.is_empty() {
            wrong.push(format!("an imported id sent to a search host: {sent:?}"));
        }
        let (_, body) = get("/nuget/v3/query?q=corp.reserved").await;
        if body.contains("9.9.9") {
            wrong.push(format!("a reserved id shows a proxy listing: {body}"));
        }
        let before = ctx
            .state
            .storage
            .stat("nuget/flatcontainer/corp.lib/.nora-meta.json")
            .await
            .is_some();
        let (status, _) = get("/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg").await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let after = ctx
            .state
            .storage
            .stat("nuget/flatcontainer/corp.lib/.nora-meta.json")
            .await
            .is_some();
        if status != StatusCode::OK || (!before && after) {
            wrong.push(format!(
                "hosted download: {status}, wrote flat-container meta: {}",
                !before && after
            ));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// #1210: an imported version lives under its own keys, `nuget/hosted/<id>/<version>/`, where
    /// the proxy never writes: its .nupkg under its digest, its record `version.json` beside it,
    /// its .nuspec read from the package. A copy an upstream served under the same
    /// id and version before the import is never what a client gets, and no file but the
    /// version's own is served. A package imported before, under the flat-container keys with a
    /// `<version>.json` record, is still served from there. An id in `nuget.hosted_ids` is NORA's
    /// own before anything of it is imported: no upstream is asked for it, by downloads,
    /// metadata, search or autocomplete.
    #[tokio::test]
    async fn an_imported_nupkg_lives_under_its_own_keys() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        // A search host that knows a package under a reserved id.
        Mock::given(wiremock::matchers::path("/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalHits": 2,
                "data": [
                    {"id": "Corp.Reserved.App", "version": "9.9.9", "versions": [{"version": "9.9.9"}]},
                    {"id": "Other.Lib", "version": "1.0.0", "versions": [{"version": "1.0.0"}]}
                ]
            })))
            .mount(&upstream)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_string("from the upstream"))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.nuget.hosted_ids = vec!["Corp.Reserved*".to_string()];
        });
        let put = |key: &'static str, data: &'static [u8]| {
            let storage = ctx.state.storage.clone();
            async move { storage.put(key, data).await.unwrap() }
        };
        // What the proxy cached under the id and version before the import, and a stray file.
        put(
            "nuget/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
            b"squatted",
        )
        .await;
        put("nuget/flatcontainer/corp.lib/1.0.0/extra.nuspec", b"extra").await;
        // A package imported by an earlier NORA: flat-container keys and a `<version>.json` record.
        let old = nupkg("Corp.Old", "2.0.0");
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.old/2.0.0/corp.old.2.0.0.nupkg",
                &old,
            )
            .await
            .unwrap();
        put("nuget/flatcontainer/corp.old/2.0.0/extra.nuspec", b"extra").await;
        put("nuget/hosted/corp.old/imported", b"").await;
        put(
            "nuget/hosted/corp.old/2.0.0.json",
            br#"{"id":"Corp.Old","version":"2.0.0"}"#,
        )
        .await;

        let state = tempfile::tempdir().unwrap();
        let package = nupkg("Corp.Lib", "1.0");
        let digest = hex::encode(Sha256::digest(&package));
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), package)],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");

        let mut wrong = Vec::new();
        let held = |key: String| {
            let storage = ctx.state.storage.clone();
            async move { storage.get(&key).await.ok() }
        };
        let own_key = format!("nuget/hosted/corp.lib/1.0.0/{digest}/corp.lib.1.0.0.nupkg");
        let own = held(own_key.clone()).await;
        for key in [
            own_key,
            "nuget/hosted/corp.lib/1.0.0/version.json".to_string(),
        ] {
            if held(key.clone()).await.is_none() {
                wrong.push(format!("not stored: {key}"));
            }
        }
        for key in [
            "nuget/hosted/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
            "nuget/hosted/corp.lib/1.0.0/corp.lib.nuspec",
            "nuget/hosted/corp.lib/1.0.0/record.json",
        ] {
            if held(key.to_string()).await.is_some() {
                wrong.push(format!(
                    "stored in the layout an import no longer writes: {key}"
                ));
            }
        }
        if held("nuget/hosted/corp.lib/1.0.0.json".to_string())
            .await
            .is_some()
        {
            wrong.push("a <version>.json record, which an older NORA would read".into());
        }
        let get = |path: &'static str| {
            let app = ctx.app.clone();
            async move {
                let resp = send(&app, Method::GET, path, "").await;
                (resp.status(), body_bytes(resp).await.to_vec())
            }
        };
        let (status, body) =
            get("/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg").await;
        if status != StatusCode::OK || Some(&body[..]) != own.as_deref() || body == b"squatted" {
            wrong.push(format!("new layout .nupkg: {status}, {} bytes", body.len()));
        }
        let (status, body) = get("/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.nuspec").await;
        if status != StatusCode::OK || !String::from_utf8_lossy(&body).contains("<id>Corp.Lib</id>")
        {
            wrong.push(format!("new layout .nuspec: {status}"));
        }
        for stray in [
            "/nuget/v3/flatcontainer/corp.lib/1.0.0/extra.nuspec",
            "/nuget/v3/flatcontainer/corp.old/2.0.0/extra.nuspec",
        ] {
            let (status, _) = get(stray).await;
            if status != StatusCode::NOT_FOUND {
                wrong.push(format!("a stray file of the version, {stray}: {status}"));
            }
        }
        for (path, version) in [
            ("/nuget/v3/registration/corp.lib/index.json", "1.0.0"),
            ("/nuget/v3/registration/corp.old/index.json", "2.0.0"),
        ] {
            let (status, body) = get(path).await;
            let mut doc = String::new();
            let _ = std::io::Read::read_to_string(
                &mut flate2::read::GzDecoder::new(&body[..]),
                &mut doc,
            );
            if status != StatusCode::OK || !doc.contains(version) {
                wrong.push(format!("{path}: {status} {doc}"));
            }
        }
        // A broad search: the host's package under a reserved id is not shown as the host has it.
        let (status, body) = get("/nuget/v3/query?q=lib").await;
        let body = String::from_utf8_lossy(&body).to_lowercase();
        if status != StatusCode::OK
            || body.contains("corp.reserved.app")
            || !body.contains("other.lib")
        {
            wrong.push(format!("broad search: {status} {body}"));
        }
        let (status, body) =
            get("/nuget/v3/flatcontainer/corp.old/2.0.0/corp.old.2.0.0.nupkg").await;
        if status != StatusCode::OK || body != old {
            wrong.push(format!("old layout .nupkg: {status}"));
        }
        let (status, body) = get("/nuget/v3/flatcontainer/corp.lib/index.json").await;
        if status != StatusCode::OK || !String::from_utf8_lossy(&body).contains("1.0.0") {
            wrong.push(format!("new layout index: {status}"));
        }
        // A reserved id: nothing imported, and no upstream is asked.
        for path in [
            "/nuget/v3/flatcontainer/corp.reserved.app/index.json",
            "/nuget/v3/flatcontainer/corp.reserved.app/1.0.0/corp.reserved.app.1.0.0.nupkg",
            "/nuget/v3/registration/corp.reserved.app/index.json",
            "/nuget/v3/query?q=corp.reserved.app",
            "/nuget/v3/autocomplete?id=corp.reserved.app",
            "/nuget/v3/autocomplete?q=corp.reserved.app",
        ] {
            let (status, body) = get(path).await;
            if String::from_utf8_lossy(&body).contains("from the upstream") {
                wrong.push(format!("{path}: the upstream's answer ({status})"));
            }
        }
        let asked = asked(&upstream).await;
        let leaked: Vec<&String> = asked
            .iter()
            .filter(|p| {
                p.contains("corp.lib") || p.contains("corp.old") || p.contains("corp.reserved")
            })
            .collect();
        if !leaked.is_empty() {
            wrong.push(format!("asked of the upstream: {leaked:?}"));
        }
        let queries: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter_map(|r| r.url.query().map(str::to_string))
            .filter(|q| q.to_lowercase().contains("corp.reserved"))
            .collect();
        if !queries.is_empty() {
            wrong.push(format!("a reserved id sent to a search host: {queries:?}"));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A .nupkg of `id` at `version` whose .nuspec carries `description`: two calls with other
    /// descriptions are two packages of one id and version with other bytes.
    fn nupkg_described(id: &str, version: &str, description: &str) -> Vec<u8> {
        let nuspec = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{id}</id>
    <version>{version}</version>
    <authors>Corp</authors>
    <description>{description}</description>
  </metadata>
</package>"#
        );
        zip(&[
            ("[Content_Types].xml", b"<Types/>", false),
            (&format!("{id}.nuspec"), nuspec.as_bytes(), true),
            ("lib/net8.0/x.txt", description.as_bytes(), true),
        ])
    }

    /// Every stored key under `prefix` of the local store at `root`, read off the disk.
    fn keys_on_disk(root: &std::path::Path, prefix: &str) -> Vec<String> {
        fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else if let Ok(rel) = path.strip_prefix(root) {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        let mut out = Vec::new();
        walk(&root.join(prefix), root, &mut out);
        out.sort();
        out
    }

    /// #1210: an imported .nupkg is stored under a key named by its SHA-256, and the version is
    /// made NORA's by one record, `<version>/version.json`, that names that digest. No other file
    /// of the version is written: its .nuspec is read from the package when it is asked for.
    #[tokio::test]
    async fn an_imported_nupkg_is_stored_under_its_digest_and_one_record_names_it() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        let package = nupkg("Corp.Lib", "1.0");
        let sha = hex::encode(Sha256::digest(&package));
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), package.clone())],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");

        let stored = keys_on_disk(ctx._tempdir.path(), "nuget/hosted/corp.lib");
        assert_eq!(
            stored,
            vec![
                format!("nuget/hosted/corp.lib/1.0.0/{sha}/corp.lib.1.0.0.nupkg"),
                "nuget/hosted/corp.lib/1.0.0/version.json".to_string(),
                "nuget/hosted/corp.lib/imported".to_string(),
            ],
        );
        let record: serde_json::Value = serde_json::from_slice(
            &ctx.state
                .storage
                .get("nuget/hosted/corp.lib/1.0.0/version.json")
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(record["sha256"], sha.as_str());
        assert_eq!(record["id"], "Corp.Lib");

        let get = |path: &'static str| {
            let app = ctx.app.clone();
            async move {
                let resp = send(&app, Method::GET, path, "").await;
                (resp.status(), body_bytes(resp).await.to_vec())
            }
        };
        let (status, body) =
            get("/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg").await;
        assert_eq!((status, body == package), (StatusCode::OK, true));
        let (status, body) = get("/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.nuspec").await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("<id>Corp.Lib</id>"));
        let (status, body) = get("/nuget/v3/registration/corp.lib/index.json").await;
        assert_eq!(status, StatusCode::OK);
        let mut doc = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&body[..]), &mut doc)
            .unwrap();
        assert!(doc.contains("\"version\":\"1.0.0\""), "{doc}");
    }

    /// #1210: once a version is recorded, its bytes are the ones a client gets for good. An import
    /// of other bytes under the same id and version fails and changes nothing; an import of the
    /// same bytes again succeeds and changes nothing.
    #[tokio::test]
    async fn a_recorded_version_keeps_its_bytes_against_a_later_import() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let ctx = create_test_context_with_config(|cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        let first = nupkg_described("Corp.Lib", "1.0.0", "first");
        let other = nupkg_described("Corp.Lib", "1.0.0", "other");
        let import = |package: Vec<u8>| {
            let storage = ctx.state.storage.clone();
            async move {
                let state = tempfile::tempdir().unwrap();
                import_as(
                    &storage,
                    crate::registry_type::RegistryType::Nuget,
                    "nuget",
                    vec![("Corp.Lib.1.0.0.nupkg".into(), package)],
                    state.path(),
                )
                .await
            }
        };
        let res = import(first.clone()).await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let before = keys_on_disk(ctx._tempdir.path(), "nuget/hosted");

        let res = import(other).await;
        assert_eq!((res.imported, res.failed), (0, 1), "other bytes: {res:?}");
        let res = import(first.clone()).await;
        assert_eq!(
            (res.imported, res.failed),
            (1, 0),
            "the same bytes: {res:?}"
        );
        assert_eq!(keys_on_disk(ctx._tempdir.path(), "nuget/hosted"), before);

        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_bytes(resp).await == first);
    }

    /// #1210: two imports of one version with other bytes at once — two `nora import` processes,
    /// each with its own store handle on one directory — record it once: one imports, the other
    /// fails, and the record and the served bytes are the one that imported.
    #[tokio::test]
    async fn two_imports_of_one_version_at_once_record_it_once() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        for round in 0..8 {
            let ctx = create_test_context_with_config(|cfg| {
                cfg.nuget.enabled = true;
                cfg.nuget.proxy = None;
            });
            let root = ctx._tempdir.path().to_str().unwrap().to_string();
            let packages: Vec<Vec<u8>> = (0..4)
                .map(|n| nupkg_described("Corp.Race", "1.0.0", &format!("writer {n}")))
                .collect();
            let runs = packages.iter().cloned().map(|package| {
                let root = root.clone();
                async move {
                    let storage = crate::storage::Storage::new_local(&root);
                    let state = tempfile::tempdir().unwrap();
                    import_as(
                        &storage,
                        crate::registry_type::RegistryType::Nuget,
                        "nuget",
                        vec![("Corp.Race.1.0.0.nupkg".into(), package)],
                        state.path(),
                    )
                    .await
                }
            });
            let results = futures::future::join_all(runs).await;
            let imported: Vec<usize> = results
                .iter()
                .enumerate()
                .filter(|(_, r)| r.imported == 1)
                .map(|(n, _)| n)
                .collect();
            assert_eq!(imported.len(), 1, "round {round}: {results:?}");
            let resp = send(
                &ctx.app,
                Method::GET,
                "/nuget/v3/flatcontainer/corp.race/1.0.0/corp.race.1.0.0.nupkg",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK, "round {round}");
            assert!(
                body_bytes(resp).await == packages[imported[0]],
                "round {round}: served bytes are not the import that succeeded"
            );
        }
    }

    /// #1210: a hosted .nupkg is served only as the bytes its record names. A copy that no longer
    /// hashes to the record's digest — damaged on disk after another process (`nora import`)
    /// stored it, so this server holds no pin of it, or replaced through the store, which pins
    /// the other bytes — sends no byte, whole or ranged, nor a .nuspec read from it; and an
    /// import of the same package again does not take the damaged copy for the recorded one.
    #[tokio::test]
    async fn a_hosted_nupkg_is_served_only_as_the_bytes_its_record_names() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config};
        use axum::http::{Method, StatusCode};

        let mut wrong = Vec::new();
        for through_store in [false, true] {
            let form = if through_store {
                "through the store"
            } else {
                "on disk"
            };
            let ctx = create_test_context_with_config(|cfg| {
                cfg.nuget.enabled = true;
                cfg.nuget.proxy = None;
            });
            let root = ctx._tempdir.path().to_path_buf();
            let package = nupkg("Corp.Lib", "1.0.0");
            // Another process imports after the server started.
            let cli = crate::storage::Storage::new_local(root.to_str().unwrap());
            // Each import is a run of its own: no journal of an earlier run skips the package.
            let import = |package: Vec<u8>| {
                let cli = cli.clone();
                async move {
                    let state = tempfile::tempdir().unwrap();
                    import_as(
                        &cli,
                        crate::registry_type::RegistryType::Nuget,
                        "nuget",
                        vec![("Corp.Lib.1.0.0.nupkg".into(), package)],
                        state.path(),
                    )
                    .await
                }
            };
            // The first run keeps its state, as a run started again on the same host does.
            let first_state = tempfile::tempdir().unwrap();
            let res = import_as(
                &cli,
                crate::registry_type::RegistryType::Nuget,
                "nuget",
                vec![("Corp.Lib.1.0.0.nupkg".into(), package.clone())],
                first_state.path(),
            )
            .await;
            assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
            let get = |path: &'static str, range: Option<&'static str>| {
                let app = ctx.app.clone();
                async move {
                    let mut req = axum::http::Request::builder().method(Method::GET).uri(path);
                    if let Some(range) = range {
                        req = req.header(axum::http::header::RANGE, range);
                    }
                    let resp = tower::ServiceExt::oneshot(
                        app,
                        req.body(axum::body::Body::empty()).unwrap(),
                    )
                    .await
                    .unwrap();
                    (resp.status(), body_bytes(resp).await.to_vec())
                }
            };
            const NUPKG: &str = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg";
            const NUSPEC: &str = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.nuspec";
            assert_eq!(get(NUPKG, None).await, (StatusCode::OK, package.clone()));
            assert_eq!(
                get(NUPKG, Some("bytes=2-9")).await,
                (StatusCode::PARTIAL_CONTENT, package[2..=9].to_vec())
            );

            // The stored package is damaged: same length, other bytes — on the disk, where the pin
            // the store holds no longer matches, or written through the store, which pins them.
            let file = keys_on_disk(&root, "nuget/hosted/corp.lib")
                .into_iter()
                .find(|k| k.ends_with(".nupkg"))
                .unwrap();
            let mut damaged = package.clone();
            for b in damaged.iter_mut().take(64) {
                *b ^= 0x5a;
            }
            if through_store {
                cli.put(&file, &damaged).await.unwrap();
            } else {
                std::fs::write(root.join(&file), &damaged).unwrap();
            }

            for (path, range) in [(NUPKG, None), (NUPKG, Some("bytes=2-9")), (NUSPEC, None)] {
                let (status, body) = get(path, range).await;
                if !status.is_server_error() {
                    wrong.push(format!(
                        "{form}: {path} {range:?}: {status}, {} bytes",
                        body.len()
                    ));
                }
                if body.len() >= 8 && damaged.windows(body.len()).any(|w| w == body.as_slice()) {
                    wrong.push(format!(
                        "{form}: {path} {range:?}: sent bytes of the damaged copy"
                    ));
                }
            }
            let res = import(package.clone()).await;
            if (res.imported, res.failed) != (0, 1) {
                wrong.push(format!("{form}: an import over the damaged copy: {res:?}"));
            }
            // A run again on the first run's state does NOT check the stored bytes: its journal
            // skips the repository it finished, so the damage goes unseen by that run. It counts
            // nothing imported either — it does not vouch for the damaged copy — and the server
            // above still refuses it. Workaround: a run on a fresh state directory (or without
            // the repository's `.done`) checks it, as the import above shows.
            let res = import_as(
                &cli,
                crate::registry_type::RegistryType::Nuget,
                "nuget",
                vec![("Corp.Lib.1.0.0.nupkg".into(), package.clone())],
                first_state.path(),
            )
            .await;
            if (res.imported, res.failed) != (0, 0) {
                wrong.push(format!("{form}: a run again on the same state: {res:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// #1210: NuGet packages are imported only into a store whose conditional create — an object
    /// written only if none is there, and an error when the store cannot tell — is known to hold:
    /// the local disk and AWS S3. On any other store the NuGet repository is not imported and
    /// nothing is written under `nuget/`, even where a probe of the store would pass; the other
    /// formats of the run are imported.
    #[tokio::test]
    async fn a_store_off_the_conditional_create_list_gets_no_nuget_import() {
        let storage = crate::storage::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.0.nupkg".into(), nupkg("Corp.Lib", "1.0.0"))],
            state.path(),
        )
        .await;
        assert_eq!(res.imported, 0, "{res:?}");
        assert!(res.failed >= 1, "{res:?}");
        assert_eq!(storage.list("nuget/").await.unwrap(), Vec::<String>::new());

        let raw_state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Raw,
            "raw",
            vec![("tools/a.bin".into(), b"raw".to_vec())],
            raw_state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
    }

    /// What a [`Faulty`] store gets wrong while it says its conditional create holds.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Fault {
        None,
        /// A conditional create replaces what is there and says it created the key.
        Overwrites,
        /// A listing of the probe does not name a key just created.
        ListingMisses,
        /// A key cannot be made durable.
        SyncFails,
        /// A streamed or ranged read returns other bytes than a whole read did just before, as
        /// when the object is replaced between the two.
        ChangesAfterRead,
        /// A file stored from a path lands as other bytes than the file holds, pinned to the
        /// digest it was given: a write damaged on its way to the disk.
        CorruptsWrites,
        /// A key of the conditional-create probe cannot be deleted.
        ProbeDeleteFails,
        /// A read returns the stored bytes as they are, with a pin that is not their digest.
        PinSubstituted,
    }

    /// A local store that says its conditional create holds, and gets `fault` wrong.
    struct Faulty {
        inner: crate::storage::LocalStorage,
        fault: std::sync::Mutex<Fault>,
        /// While set, the create of a version record waits for it to be notified.
        hold_records: std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Notify>>>,
    }

    impl Faulty {
        fn fault(&self) -> Fault {
            *self.fault.lock().unwrap()
        }
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for Faulty {
        fn conditional_create(&self) -> crate::storage::ConditionalCreate {
            crate::storage::ConditionalCreate::Known
        }
        async fn put_if_absent(
            &self,
            k: &str,
            d: &[u8],
            s: &str,
        ) -> crate::storage::Result<crate::storage::Created> {
            if self.fault() == Fault::Overwrites {
                self.inner.put(k, d, s).await?;
                return Ok(crate::storage::Created::New);
            }
            let hold = self.hold_records.lock().unwrap().clone();
            if let Some(hold) = hold.filter(|_| k.ends_with("/version.json")) {
                hold.notified().await;
            }
            self.inner.put_if_absent(k, d, s).await
        }
        async fn put_from_path_if_absent(
            &self,
            k: &str,
            src: &std::path::Path,
            s: &str,
        ) -> crate::storage::Result<crate::storage::Created> {
            if self.fault() == Fault::CorruptsWrites {
                let damaged = Self::damaged_copy(src);
                let created = self.inner.put_from_path_if_absent(k, &damaged, s).await;
                let _ = std::fs::remove_file(&damaged);
                return created;
            }
            self.inner.put_from_path_if_absent(k, src, s).await
        }
        async fn sync_key(&self, k: &str) -> crate::storage::Result<()> {
            if self.fault() == Fault::SyncFails {
                return Err(crate::storage::StorageError::Io(std::io::Error::other(
                    "fsync failed",
                )));
            }
            self.inner.sync_key(k).await
        }
        async fn put(&self, k: &str, d: &[u8], s: &str) -> crate::storage::Result<()> {
            self.inner.put(k, d, s).await
        }
        async fn get(
            &self,
            k: &str,
        ) -> crate::storage::Result<(axum::body::Bytes, Option<String>)> {
            self.inner.get(k).await
        }
        async fn pin(&self, k: &str) -> Option<String> {
            self.inner.pin(k).await
        }
        async fn delete(&self, k: &str) -> crate::storage::Result<()> {
            if self.fault() == Fault::ProbeDeleteFails && k.starts_with("nuget/.") {
                return Err(crate::storage::StorageError::Io(std::io::Error::other(
                    "delete refused",
                )));
            }
            self.inner.delete(k).await
        }
        async fn list(&self, p: &str) -> crate::storage::Result<Vec<String>> {
            if self.fault() == Fault::ListingMisses && p.starts_with("nuget/.") {
                return Ok(Vec::new());
            }
            self.inner.list(p).await
        }
        async fn stat(&self, k: &str) -> Option<crate::storage::FileMeta> {
            self.inner.stat(k).await
        }
        async fn health_check(&self) -> bool {
            true
        }
        async fn total_size(&self) -> u64 {
            0
        }
        fn backend_name(&self) -> &'static str {
            "local"
        }
        async fn put_from_path(
            &self,
            k: &str,
            src: &std::path::Path,
            s: Option<&str>,
        ) -> crate::storage::Result<()> {
            if self.fault() == Fault::CorruptsWrites {
                let damaged = Self::damaged_copy(src);
                let put = self.inner.put_from_path(k, &damaged, s).await;
                let _ = std::fs::remove_file(&damaged);
                return put;
            }
            self.inner.put_from_path(k, src, s).await
        }
        async fn copy(&self, a: &str, b: &str, s: Option<&str>) -> crate::storage::Result<()> {
            self.inner.copy(a, b, s).await
        }
        async fn get_reader(
            &self,
            k: &str,
        ) -> crate::storage::Result<(
            u64,
            Option<String>,
            std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        )> {
            if self.fault() == Fault::ChangesAfterRead {
                let (data, pin) = self.inner.get(k).await?;
                let other: Vec<u8> = data.iter().map(|b| b ^ 0x5a).collect();
                return Ok((
                    other.len() as u64,
                    pin,
                    Box::pin(std::io::Cursor::new(other)),
                ));
            }
            if self.fault() == Fault::PinSubstituted {
                let (size, _, reader) = self.inner.get_reader(k).await?;
                return Ok((size, Some("0".repeat(64)), reader));
            }
            self.inner.get_reader(k).await
        }
    }

    impl Faulty {
        /// A copy of the file at `src` beside it with its first bytes flipped.
        fn damaged_copy(src: &std::path::Path) -> std::path::PathBuf {
            let mut bytes = std::fs::read(src).unwrap();
            for b in bytes.iter_mut().take(64) {
                *b ^= 0x5a;
            }
            let damaged = src.with_extension("damaged");
            std::fs::write(&damaged, bytes).unwrap();
            damaged
        }
    }

    fn faulty(
        dir: &std::path::Path,
        fault: Fault,
    ) -> (crate::storage::Storage, std::sync::Arc<Faulty>) {
        let backend = std::sync::Arc::new(Faulty {
            inner: crate::storage::LocalStorage::new(dir.join("s").to_str().unwrap()),
            fault: std::sync::Mutex::new(fault),
            hold_records: std::sync::Mutex::new(None),
        });
        (
            crate::storage::Storage::from_backend(backend.clone()),
            backend,
        )
    }

    /// #1210: a store on the list whose conditional create does not hold when probed — it replaces
    /// a key it says it created, or a listing misses the key — gets no NuGet import, and nothing
    /// is written under the packages' keys. The probe only ever forbids: the same store, sound,
    /// takes the import.
    #[tokio::test]
    async fn a_store_whose_conditional_create_fails_the_probe_gets_no_nuget_import() {
        for fault in [Fault::Overwrites, Fault::ListingMisses, Fault::None] {
            let dir = tempfile::tempdir().unwrap();
            let (storage, _) = faulty(dir.path(), fault);
            let state = tempfile::tempdir().unwrap();
            let res = import_as(
                &storage,
                crate::registry_type::RegistryType::Nuget,
                "nuget",
                vec![("Corp.Lib.1.0.0.nupkg".into(), nupkg("Corp.Lib", "1.0.0"))],
                state.path(),
            )
            .await;
            let hosted = storage.list("nuget/hosted/").await.unwrap();
            if fault == Fault::None {
                assert_eq!((res.imported, res.failed), (1, 0), "{fault:?}: {res:?}");
                assert!(!hosted.is_empty(), "{fault:?}");
            } else {
                assert_eq!(res.imported, 0, "{fault:?}: {res:?}");
                assert!(res.failed >= 1, "{fault:?}: {res:?}");
                assert_eq!(hosted, Vec::<String>::new(), "{fault:?}");
            }
            let probe = storage
                .list("nuget/.conditional-create-probe/")
                .await
                .unwrap();
            assert_eq!(
                probe,
                Vec::<String>::new(),
                "{fault:?}: the probe left its keys"
            );
        }
    }

    /// #1210: an import reports a version imported only once its package and record are durable.
    /// A store that cannot make a key durable fails the first import before the version is
    /// recorded, and fails an import of the same bytes again, once recorded, rather than report
    /// it imported.
    #[tokio::test]
    async fn a_version_is_not_reported_imported_before_it_is_durable() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, backend) = faulty(dir.path(), Fault::SyncFails);
        let package = || {
            vec![(
                "Corp.Lib.1.0.0.nupkg".to_string(),
                nupkg("Corp.Lib", "1.0.0"),
            )]
        };
        let run = |storage: crate::storage::Storage| async move {
            let state = tempfile::tempdir().unwrap();
            let res = import_as(
                &storage,
                crate::registry_type::RegistryType::Nuget,
                "nuget",
                package(),
                state.path(),
            )
            .await;
            (res.imported, res.failed)
        };
        let record = "nuget/hosted/corp.lib/1.0.0/version.json";
        assert_eq!(run(storage.clone()).await, (0, 1));
        assert!(
            storage.stat(record).await.is_none(),
            "recorded before durable"
        );
        *backend.fault.lock().unwrap() = Fault::None;
        assert_eq!(run(storage.clone()).await, (1, 0));
        assert!(storage.stat(record).await.is_some());
        *backend.fault.lock().unwrap() = Fault::SyncFails;
        assert_eq!(run(storage.clone()).await, (0, 1));
        *backend.fault.lock().unwrap() = Fault::None;
        assert_eq!(run(storage.clone()).await, (1, 0));
    }

    /// #1210: a version is recorded only once the bytes the store holds under its digest are the
    /// package's. A write the store damages on its way — other bytes, pinned to the digest it was
    /// given — fails the import and leaves no record; the version is not served.
    #[tokio::test]
    async fn a_package_the_store_damaged_while_writing_is_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, _) = faulty(dir.path(), Fault::CorruptsWrites);
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.0.nupkg".into(), nupkg("Corp.Lib", "1.0.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (0, 1), "{res:?}");
        assert!(
            storage
                .stat("nuget/hosted/corp.lib/1.0.0/version.json")
                .await
                .is_none(),
            "a version was recorded over bytes that are not the package"
        );
    }

    /// #1210: two imports of one package at once — the same bytes, so the same digest key — never
    /// write over each other's file. The import that stores the file first keeps it as stored: a
    /// later import, which found no record yet and whose own write would land damaged, leaves it
    /// as it is, and the version served is the package.
    #[tokio::test]
    async fn a_later_import_of_the_same_package_leaves_the_first_file_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let package = nupkg("Corp.Lib", "1.0.0");
        let sha = hex::encode(Sha256::digest(&package));
        let file = dir.path().join(format!(
            "s/nuget/hosted/corp.lib/1.0.0/{sha}/corp.lib.1.0.0.nupkg"
        ));
        let (first, first_backend) = faulty(dir.path(), Fault::None);
        let (later, _) = faulty(dir.path(), Fault::CorruptsWrites);
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        *first_backend.hold_records.lock().unwrap() = Some(std::sync::Arc::clone(&release));

        let import = |storage: crate::storage::Storage, package: Vec<u8>| async move {
            let state = tempfile::tempdir().unwrap();
            import_as(
                &storage,
                crate::registry_type::RegistryType::Nuget,
                "nuget",
                vec![("Corp.Lib.1.0.0.nupkg".into(), package)],
                state.path(),
            )
            .await
        };
        // The first import stores its file and stops before its record.
        let first_run = tokio::spawn(import(first, package.clone()));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while !file.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first import stored no file"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // The later import of the same bytes runs whole meanwhile.
        let later_res = import(later.clone(), package.clone()).await;
        release.notify_one();
        let first_res = first_run.await.unwrap();

        assert!(
            std::fs::read(&file).unwrap() == package,
            "the first import's file was written over (first {first_res:?}, later {later_res:?})"
        );
        let record: serde_json::Value = serde_json::from_slice(
            &later
                .get("nuget/hosted/corp.lib/1.0.0/version.json")
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(record["sha256"], sha.as_str());
        assert_eq!(
            first_res.imported + later_res.imported + first_res.failed + later_res.failed,
            2,
            "first {first_res:?}, later {later_res:?}"
        );
    }

    /// #1210: a probe key the store will not delete is left behind, and the operator is told which:
    /// the warning names the key and why. The probe still decides alone whether NuGet is imported.
    #[tokio::test]
    async fn a_probe_key_that_cannot_be_deleted_is_logged() {
        let (logs, _guard) = crate::test_helpers::LogCapture::start();
        let dir = tempfile::tempdir().unwrap();
        let (storage, _) = faulty(dir.path(), Fault::ProbeDeleteFails);
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.0.nupkg".into(), nupkg("Corp.Lib", "1.0.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let left = storage
            .list("nuget/.conditional-create-probe/")
            .await
            .unwrap();
        assert!(!left.is_empty());
        let text = logs.text();
        for key in &left {
            let line = text.lines().find(|l| l.contains(key.as_str()));
            let line = line.unwrap_or_else(|| panic!("{key} is not named in the log:\n{text}"));
            assert!(
                line.contains("WARN") && line.contains("delete refused"),
                "{line}"
            );
        }
    }

    /// #1210: a version is recorded only once the store vouches for the package's digest as well as
    /// its bytes: bytes stored right whose pin the store gives back as another digest — which a
    /// read would then refuse — fail the import, and no record is created.
    #[tokio::test]
    async fn a_package_the_store_pins_to_another_digest_is_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (storage, _) = faulty(dir.path(), Fault::PinSubstituted);
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.0.nupkg".into(), nupkg("Corp.Lib", "1.0.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (0, 1), "{res:?}");
        assert!(
            storage
                .stat("nuget/hosted/corp.lib/1.0.0/version.json")
                .await
                .is_none(),
            "a version was recorded over a package whose pin is another digest"
        );
    }

    /// `nora import run` of one Artifactory NuGet repository holding `Corp.Lib 1.0.0` into the
    /// local store at `root`, as the command line runs it: its own store handle and the config's
    /// `storage.path`.
    async fn cli_import_nuget(server: &MockServer, root: &std::path::Path) -> Result<()> {
        let mut config = crate::config::Config::default();
        config.storage.mode = crate::config::StorageMode::Local;
        config.storage.path = root.to_str().unwrap().to_string();
        let storage = crate::storage::Storage::new_local(&config.storage.path);
        let args = RunArgs {
            source: SourceKind::Artifactory,
            url: server.uri(),
            repos: Vec::new(),
            dry_run: false,
            concurrency: 1,
            json: true,
            with_permissions: false,
            grant_write: false,
            allow_private_cidrs: true,
            allow_sha1: false,
        };
        run(ImportCommand::Run(args), &storage, &config).await
    }

    /// An Artifactory serving one NuGet repository with `package` as `Corp.Lib 1.0.0`.
    async fn artifactory_with_nupkg(package: &[u8]) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"key": "nuget-local", "type": "LOCAL", "packageType": "nuget"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/search/aql"))
            .and(body_string_contains("offset(0)"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [{
                    "repo": "nuget-local",
                    "path": "Corp.Lib",
                    "name": "Corp.Lib.1.0.0.nupkg",
                    "size": package.len(),
                    "sha256": hex::encode(Sha256::digest(package)),
                    "actual_sha1": ""
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/nuget-local/Corp.Lib/Corp.Lib.1.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(package.to_vec()))
            .mount(&server)
            .await;
        server
    }

    /// #1210: the first `nora import` into a fresh nested `storage.path` makes the store's own name
    /// durable before it writes under it: the directories above the store are fsync'd, and one
    /// that cannot be fails the run before a version is recorded. A run again, the directories now
    /// all there, fsyncs them again rather than taking a directory that is there for one whose
    /// name is on the disk, and records the version.
    #[tokio::test]
    async fn the_first_import_into_a_fresh_store_makes_the_store_name_durable() {
        let package = nupkg("Corp.Lib", "1.0.0");
        let server = artifactory_with_nupkg(&package).await;
        let dir = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(dir.path()).unwrap();
        let root = top.join("a/b/store");
        let record = root.join("nuget/hosted/corp.lib/1.0.0/version.json");
        let watch = crate::storage::sync_faults::watch(&top);

        // The fsync of the directory above the store's parent fails: the name `b` may be lost.
        watch.fail(&top.join("a"));
        let first = cli_import_nuget(&server, &root).await;
        assert!(first.is_err(), "the run went on past an fsync that failed");
        assert!(
            !record.exists(),
            "a version was recorded under a store whose name is not durable"
        );
        watch.take_synced();

        // The fsync works again; every directory is there now, as the failed run left it.
        watch.heal();
        cli_import_nuget(&server, &root).await.unwrap();
        assert!(record.exists(), "the version was not recorded");
        let synced = watch.take_synced();
        for above in [top.clone(), top.join("a"), top.join("a/b"), root.clone()] {
            assert!(
                synced.contains(&above),
                "{} was not fsync'd on the run again: {synced:#?}",
                above.display()
            );
        }
    }

    /// #1210: a store directory the import makes is durable or the import stops: one made under a
    /// directory NORA may not open — so the entry naming it cannot be fsync'd — fails the run before
    /// anything is written under it, naming that directory. A store that is there already is left
    /// to whoever made it: the same unreadable directory above it does not stop the import.
    #[tokio::test]
    async fn a_store_made_where_its_name_cannot_be_synced_stops_the_import() {
        use std::os::unix::fs::PermissionsExt as _;
        let package = nupkg("Corp.Lib", "1.0.0");
        let server = artifactory_with_nupkg(&package).await;
        let dir = tempfile::tempdir().unwrap();
        let fresh_parent = dir.path().join("fresh");
        let kept_parent = dir.path().join("kept");
        std::fs::create_dir(&fresh_parent).unwrap();
        std::fs::create_dir_all(kept_parent.join("store")).unwrap();
        // Write and search, no read: a store can be made inside, the directory cannot be opened.
        for parent in [&fresh_parent, &kept_parent] {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o311)).unwrap();
        }
        let unreadable = std::fs::File::open(&fresh_parent).is_err();

        let fresh = cli_import_nuget(&server, &fresh_parent.join("store")).await;
        let kept = cli_import_nuget(&server, &kept_parent.join("store")).await;
        for parent in [&fresh_parent, &kept_parent] {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(unreadable, "precondition: the test runs as root");

        let err = fresh.expect_err("an import into a store whose name cannot be made durable");
        assert!(err.contains(fresh_parent.to_str().unwrap()), "{err}");
        assert_eq!(
            keys_on_disk(&fresh_parent.join("store"), ""),
            Vec::<String>::new(),
            "written under a store whose name is not durable"
        );
        kept.unwrap();
        assert!(kept_parent
            .join("store/nuget/hosted/corp.lib/1.0.0/version.json")
            .exists());
    }

    /// #1210: a range of a version stored under its digest is cut from the bytes just checked
    /// against its record, not read from the store again: an object replaced between the two
    /// reads sends none of the other bytes.
    #[tokio::test]
    async fn a_range_of_a_hosted_nupkg_is_cut_from_the_checked_bytes() {
        use crate::test_helpers::{body_bytes, create_test_context_with_storage_and_config};
        use axum::http::{Method, StatusCode};

        let dir = tempfile::tempdir().unwrap();
        let (storage, backend) = faulty(dir.path(), Fault::None);
        let ctx = create_test_context_with_storage_and_config(storage.clone(), |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        let package = nupkg("Corp.Lib", "1.0.0");
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.0.nupkg".into(), package.clone())],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        *backend.fault.lock().unwrap() = Fault::ChangesAfterRead;
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg")
            .header(axum::http::header::RANGE, "bytes=2-9")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = tower::ServiceExt::oneshot(ctx.app.clone(), req)
            .await
            .unwrap();
        let status = resp.status();
        let body = body_bytes(resp).await.to_vec();
        assert_eq!(
            (status, body),
            (StatusCode::PARTIAL_CONTENT, package[2..=9].to_vec())
        );
    }

    /// A search repeated over imported packages reads their versions from the index NORA keeps,
    /// not by listing every package's records again: the records are listed when the index is
    /// rebuilt, after a write or a reindex, once for the whole repository.
    #[tokio::test]
    async fn a_repeated_search_does_not_list_the_records_again() {
        use crate::test_helpers::{
            create_test_context_with_storage_and_config, op_counting_storage, send,
        };
        use axum::http::{Method, StatusCode};

        let (storage, counts) = op_counting_storage();
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        let state = tempfile::tempdir().unwrap();
        let packages = (0..5)
            .map(|i| {
                let id = format!("Corp.Lib{i}");
                (format!("{id}.1.0.nupkg"), nupkg(&id, "1.0"))
            })
            .collect();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            packages,
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (5, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        for path in ["/nuget/v3/query?q=corp", "/nuget/v3/autocomplete?q=corp"] {
            // The first search builds the index.
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK);
            counts.reset();
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK);
            let ops = counts.snapshot();
            assert_eq!(
                ops.get("list").copied().unwrap_or(0)
                    + ops.get("list_with_meta").copied().unwrap_or(0),
                0,
                "{path}: listed again: {ops:?}"
            );
        }
    }

    /// With the package source up, search answers from the search host, and NORA's own
    /// packages are in it as NORA holds them: an imported id the host also returns shows the
    /// imported versions, an imported id the query matches is added on the first page, and an
    /// id in an internal namespace is never shown from the host.
    #[tokio::test]
    async fn search_through_a_live_upstream_shows_imported_packages_as_held() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let search = paging_search_host(&["Corp.Lib", "Internal.Lib", "Other.Lib"]).await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                ("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0")),
                ("Corp.NewLib.2.0.nupkg".into(), nupkg("Corp.NewLib", "2.0")),
                (
                    "Corp.ExtraLib.3.0.nupkg".into(),
                    nupkg("Corp.ExtraLib", "3.0"),
                ),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (3, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let found: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert!(
            !search.received_requests().await.unwrap().is_empty(),
            "the search host was not asked"
        );
        let shown: Vec<(String, Vec<String>)> = found["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let versions = entry["versions"].as_array().unwrap().iter();
                let versions = versions.map(|v| v["version"].as_str().unwrap().to_string());
                (
                    entry["id"].as_str().unwrap().to_lowercase(),
                    versions.collect(),
                )
            })
            .collect();
        let want = |id: &str, versions: &[&str]| {
            (
                id.to_string(),
                versions.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            shown,
            [
                want("corp.extralib", &["3.0.0"]),
                want("corp.lib", &["1.0.0"]),
                want("corp.newlib", &["2.0.0"]),
                want("other.lib", &["9.9.9"]),
            ],
            "{found}"
        );
        // NORA's own 3 and the host's one NORA shows: its Corp.Lib is NORA's, Internal.Lib is
        // in an internal namespace.
        assert_eq!(found["totalHits"], 4, "{found}");
        // A later page: the host's entries without NORA's own, the same total.
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib&skip=3", "").await;
        let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let ids: Vec<&str> = page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["Other.Lib"], "{page}");
        assert_eq!(page["totalHits"], 4, "{page}");
    }

    /// A package imported after the index was built, while the records cannot be listed: search
    /// through a live search host does not show the host's versions of it from the listing
    /// before the import, it answers 503 until the records list again.
    #[tokio::test]
    async fn an_import_the_index_cannot_list_is_not_shown_from_a_live_upstream() {
        use crate::test_helpers::{
            body_bytes, create_test_context_with_storage_and_config, outage_storage, send,
        };
        use axum::http::{Method, StatusCode};

        let search = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalHits": 1,
                "data": [{ "id": "Corp.Lib", "version": "9.9.9", "versions": [{ "version": "9.9.9" }] }],
            })))
            .mount(&search)
            .await;
        let (storage, outage) = outage_storage();
        let uri = search.uri();
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
        });
        let query = "/nuget/v3/query?q=corp";
        // Warm: not hosted yet, the host's package is the host's.
        let resp = send(&ctx.app, Method::GET, query, "").await;
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("9.9.9"), "{body}");
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        outage.fail_listings_of("nuget/hosted/");
        let resp = send(&ctx.app, Method::GET, query, "").await;
        let status = resp.status();
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(
            !body.contains("9.9.9"),
            "the host's version of an import: {body}"
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        // Listed again: the import as NORA holds it.
        outage.end();
        ctx.state.repo_index.invalidate("nuget");
        let resp = send(&ctx.app, Method::GET, query, "").await;
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(
            body.contains("\"1.0.0\"") && !body.contains("9.9.9"),
            "{body}"
        );
    }

    /// Paging through a merged search, against a search host that pages as it is asked: every
    /// page holds `take` entries at most, no id is on two pages, `totalHits` is the same on
    /// every page, and the pages together hold NORA's own packages (as held) and the host's
    /// others, not an internal id.
    #[tokio::test]
    async fn a_merged_search_pages_without_overlap() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let host_ids = ["A.Lib", "Corp.Lib", "B.Lib", "C.Lib", "Internal.X", "D.Lib"];
        let search = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(move |request: &wiremock::Request| {
                let param = |name: &str| {
                    request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == name)
                        .and_then(|(_, value)| value.parse::<usize>().ok())
                };
                let (skip, take) = (param("skip").unwrap_or(0), param("take").unwrap_or(20));
                let data: Vec<serde_json::Value> = host_ids
                    .iter()
                    .skip(skip)
                    .take(take)
                    .map(|id| json!({ "id": id, "version": "9.9.9", "versions": [{ "version": "9.9.9" }] }))
                    .collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "totalHits": host_ids.len(), "data": data }))
            })
            .mount(&search)
            .await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                ("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0")),
                ("Corp.NewLib.2.0.nupkg".into(), nupkg("Corp.NewLib", "2.0")),
                (
                    "Corp.ExtraLib.3.0.nupkg".into(),
                    nupkg("Corp.ExtraLib", "3.0"),
                ),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (3, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");

        let take = 2;
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut totals = std::collections::BTreeSet::new();
        for skip in (0..12).step_by(take) {
            let path = format!("/nuget/v3/query?q=lib&skip={skip}&take={take}");
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            let data = page["data"].as_array().unwrap();
            assert!(data.len() <= take, "{path}: {page}");
            totals.insert(page["totalHits"].as_u64().unwrap());
            for entry in data {
                let id = entry["id"].as_str().unwrap().to_lowercase();
                assert!(
                    seen.iter().all(|(seen_id, _)| *seen_id != id),
                    "{path}: {id} on two pages"
                );
                seen.push((id, entry["version"].as_str().unwrap().to_string()));
            }
        }
        assert_eq!(
            totals.into_iter().collect::<Vec<_>>(),
            [7],
            "totalHits: the same on every page, and what the pages hold"
        );
        let mut ids: Vec<&str> = seen.iter().map(|(id, _)| id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                "a.lib",
                "b.lib",
                "c.lib",
                "corp.extralib",
                "corp.lib",
                "corp.newlib",
                "d.lib"
            ]
        );
        let corp = seen.iter().find(|(id, _)| id == "corp.lib").unwrap();
        assert_eq!(corp.1, "1.0.0", "an import shown as the host has it");
    }

    /// A search host that pages as it is asked (`skip`, `take`) over `host_ids`, and counts the
    /// requests it answers.
    async fn paging_search_host(host_ids: &'static [&'static str]) -> MockServer {
        let search = MockServer::builder().start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(move |request: &wiremock::Request| {
                let param = |name: &str| {
                    request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == name)
                        .and_then(|(_, value)| value.parse::<usize>().ok())
                };
                let (skip, take) = (param("skip").unwrap_or(0), param("take").unwrap_or(20));
                let data: Vec<serde_json::Value> = host_ids
                    .iter()
                    .skip(skip)
                    .take(take)
                    .map(|id| json!({ "id": id, "version": "9.9.9", "versions": [{ "version": "9.9.9" }] }))
                    .collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "totalHits": host_ids.len(), "data": data }))
            })
            .mount(&search)
            .await;
        search
    }

    /// An autocomplete host that pages as it is asked over `ids`.
    async fn paging_autocomplete_host(ids: &'static [&'static str]) -> MockServer {
        let autocomplete = MockServer::builder().start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(move |request: &wiremock::Request| {
                let param = |name: &str| {
                    request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == name)
                        .and_then(|(_, value)| value.parse::<usize>().ok())
                };
                let (skip, take) = (param("skip").unwrap_or(0), param("take").unwrap_or(20));
                let data: Vec<&str> = ids.iter().skip(skip).take(take).copied().collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "totalHits": ids.len(), "data": data }))
            })
            .mount(&autocomplete)
            .await;
        autocomplete
    }

    /// Walks a search page by page (`take` a page) until a page comes back short, as a client
    /// does: the ids in order, and every `totalHits` seen.
    async fn walk_search(
        app: &axum::Router,
        query: &str,
        take: usize,
    ) -> (Vec<String>, std::collections::BTreeSet<u64>) {
        use crate::test_helpers::{body_bytes, send};
        use axum::http::{Method, StatusCode};
        let (mut ids, mut totals) = (Vec::new(), std::collections::BTreeSet::new());
        let mut ended = false;
        for skip in (0..).step_by(take).take(200) {
            let path = format!("/nuget/v3/query?q={query}&skip={skip}&take={take}");
            let resp = send(app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            totals.insert(page["totalHits"].as_u64().unwrap());
            let data = page["data"].as_array().unwrap();
            ids.extend(
                data.iter()
                    .map(|e| e["id"].as_str().unwrap().to_lowercase()),
            );
            if data.len() < take {
                ended = true;
                break;
            }
        }
        assert!(ended, "{query}: no short page in 200 pages of {take}");
        (ids, totals)
    }

    /// The search host also lists an id NORA hosts, and one in an internal namespace: neither
    /// takes a place in the merged sequence. A client walking the pages until a short one sees
    /// every other entry of the host, and `totalHits` counts what the pages hold.
    #[tokio::test]
    async fn a_host_entry_nora_does_not_show_takes_no_place_on_the_pages() {
        use crate::test_helpers::create_test_context_with_config;

        let search = paging_search_host(&["Corp.Lib", "Internal.X", "Other.Lib", "Z.Lib"]).await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        for take in [1, 2, 3, 20] {
            let (ids, totals) = walk_search(&ctx.app, "lib", take).await;
            assert_eq!(ids, ["corp.lib", "other.lib", "z.lib"], "take={take}");
            assert_eq!(
                totals.into_iter().collect::<Vec<_>>(),
                [3],
                "take={take}: totalHits"
            );
        }
    }

    /// A host result too large to read whole: the pages still hold every entry once and have no
    /// gap, `totalHits` is the same on every page and not fewer than the pages hold, and a page
    /// near the start asks the host little.
    #[tokio::test]
    async fn a_large_host_result_pages_without_a_gap_and_a_total_not_below_it() {
        use crate::test_helpers::create_test_context_with_config;

        let mut host_ids: Vec<&'static str> = vec!["Corp.Lib"];
        host_ids.extend((0..150).map(|n| &*Box::leak(format!("Lib{n:03}").into_boxed_str())));
        let search = paging_search_host(Box::leak(host_ids.into_boxed_slice())).await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");

        use crate::test_helpers::{body_bytes, send};
        use axum::http::Method;
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib&take=20", "").await;
        let first: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(first["data"].as_array().unwrap().len(), 20, "{first}");
        let asked: Vec<String> = search
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.query().unwrap_or_default().to_string())
            .collect();
        assert!(asked.len() <= 2, "the first page asked the host {asked:?}");

        let (ids, totals) = walk_search(&ctx.app, "lib", 20).await;
        let mut want = vec!["corp.lib".to_string()];
        want.extend((0..150).map(|n| format!("lib{n:03}")));
        assert_eq!(ids, want);
        let totals: Vec<u64> = totals.into_iter().collect();
        assert_eq!(
            totals.len(),
            1,
            "totalHits changes with the page: {totals:?}"
        );
        assert!(totals[0] >= ids.len() as u64, "{totals:?} < {}", ids.len());
    }

    /// Autocomplete through a live autocomplete host has NORA's own packages in it, as search
    /// does: an imported id the query matches comes first, an id in an internal namespace or an
    /// id NORA hosts but holds no version of is not shown from the host, and a client walking
    /// the pages sees every other id once, with `totalHits` counting what the pages hold.
    #[tokio::test]
    async fn autocomplete_through_a_live_upstream_shows_imported_ids() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let host_ids = ["Corp.Lib", "Internal.X", "Other.Lib", "Z.Lib"];
        let autocomplete = MockServer::builder().start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(move |request: &wiremock::Request| {
                let param = |name: &str| {
                    request
                        .url
                        .query_pairs()
                        .find(|(key, _)| key == name)
                        .and_then(|(_, value)| value.parse::<usize>().ok())
                };
                let (skip, take) = (param("skip").unwrap_or(0), param("take").unwrap_or(20));
                let data: Vec<&str> = host_ids.iter().skip(skip).take(take).copied().collect();
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "totalHits": host_ids.len(), "data": data }))
            })
            .mount(&autocomplete)
            .await;
        let uri = autocomplete.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.autocomplete = format!("{uri}/autocomplete");
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                ("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0")),
                ("Corp.NewLib.2.0.nupkg".into(), nupkg("Corp.NewLib", "2.0")),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (2, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");

        for take in [1, 2, 20] {
            let (mut ids, mut totals) = (Vec::new(), std::collections::BTreeSet::new());
            for skip in (0..).step_by(take).take(20) {
                let path = format!("/nuget/v3/autocomplete?q=lib&skip={skip}&take={take}");
                let resp = send(&ctx.app, Method::GET, &path, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{path}");
                let page: serde_json::Value =
                    serde_json::from_slice(&body_bytes(resp).await).unwrap();
                totals.insert(page["totalHits"].as_u64().unwrap());
                let data = page["data"].as_array().unwrap();
                ids.extend(data.iter().map(|id| id.as_str().unwrap().to_lowercase()));
                if data.len() < take {
                    break;
                }
            }
            assert_eq!(
                ids,
                ["corp.lib", "corp.newlib", "other.lib", "z.lib"],
                "take={take}"
            );
            assert_eq!(totals.into_iter().collect::<Vec<_>>(), [4], "take={take}");
        }
        assert!(
            !autocomplete.received_requests().await.unwrap().is_empty(),
            "the autocomplete host was not asked"
        );
    }

    /// A search or autocomplete host whose first entries NORA does not show (a run of ids in an
    /// internal namespace) in a result too large to read whole: the first page still holds the
    /// first entry NORA shows, and a walk with `take=1` sees every one of them.
    #[tokio::test]
    async fn a_run_of_entries_nora_does_not_show_is_read_past() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let mut ids: Vec<&'static str> = (0..6)
            .map(|n| &*Box::leak(format!("Internal.Lib{n}").into_boxed_str()))
            .collect();
        ids.extend((0..95).map(|n| &*Box::leak(format!("Lib{n:03}").into_boxed_str())));
        let ids: &'static [&'static str] = Box::leak(ids.into_boxed_slice());
        let search = paging_search_host(ids).await;
        let autocomplete = paging_autocomplete_host(ids).await;
        let (search_uri, autocomplete_uri) = (search.uri(), autocomplete.uri());
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(search_uri.clone());
            cfg.nuget.search_service = format!("{search_uri}/query");
            cfg.nuget.autocomplete = format!("{autocomplete_uri}/autocomplete");
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        let want: Vec<String> = (0..95).map(|n| format!("lib{n:03}")).collect();
        let (walked, totals) = walk_search(&ctx.app, "lib", 1).await;
        assert_eq!(walked, want, "search");
        assert!(totals.iter().all(|t| *t >= 95), "{totals:?}");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/autocomplete?q=lib&take=1",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(page["data"], json!(["Lib000"]), "autocomplete: {page}");
    }

    /// A page deeper than NORA reads the host for is not answered as a short or empty page,
    /// which a client takes for the end: it is a 503.
    #[tokio::test]
    async fn a_page_too_deep_to_compose_is_not_an_end_of_results() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let ids: Vec<&'static str> = (0..7000)
            .map(|n| &*Box::leak(format!("Lib{n:04}").into_boxed_str()))
            .collect();
        let search = paging_search_host(Box::leak(ids.into_boxed_slice())).await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=lib&skip=6000&take=20",
            "",
        )
        .await;
        let status = resp.status();
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            &body[..body.len().min(300)]
        );
        // Control: a page NORA can compose is answered.
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=lib&skip=2000&take=20",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(page["data"][0]["id"], "Lib2000", "{}", page["data"][0]);
        assert_eq!(page["data"].as_array().unwrap().len(), 20);
    }

    /// `skip` and `take` as large as a query can hold, and a host `totalHits` as large as JSON
    /// can: nothing overflows. `take` is held to 1000, as nuget.org holds it, so `skip=1` with
    /// the largest `take` is the host's result past its first entry, and the largest `skip` is
    /// past the end of a result NORA has read whole: an empty page, the end, as nuget.org
    /// answers a `skip` past its results.
    #[tokio::test]
    async fn the_largest_skip_take_and_host_total_do_not_overflow() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let ids: Vec<&'static str> = (0..151)
            .map(|n| &*Box::leak(format!("Lib{n:03}").into_boxed_str()))
            .collect();
        let ids: &'static [&'static str] = Box::leak(ids.into_boxed_slice());
        let search = paging_search_host(ids).await;
        let autocomplete = paging_autocomplete_host(ids).await;
        let (search_uri, autocomplete_uri) = (search.uri(), autocomplete.uri());
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(search_uri.clone());
            cfg.nuget.search_service = format!("{search_uri}/query");
            cfg.nuget.autocomplete = format!("{autocomplete_uri}/autocomplete");
        });
        let max = u64::MAX;
        for path in [
            format!("/nuget/v3/query?q=lib&skip=1&take={max}"),
            format!("/nuget/v3/autocomplete?q=lib&skip=1&take={max}"),
        ] {
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(page["data"].as_array().unwrap().len(), 150, "{path}");
            assert_eq!(page["totalHits"], 151, "{path}");
        }
        for path in [
            format!("/nuget/v3/query?q=lib&skip={max}&take={max}"),
            format!("/nuget/v3/autocomplete?q=lib&skip={max}&take={max}"),
        ] {
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(page["data"], json!([]), "{path}");
            assert_eq!(page["totalHits"], 151, "{path}");
        }

        // A page holds 1000 entries at most, whatever take asks.
        let ids: Vec<&'static str> = (0..1200)
            .map(|n| &*Box::leak(format!("Lib{n:04}").into_boxed_str()))
            .collect();
        let ids: &'static [&'static str] = Box::leak(ids.into_boxed_slice());
        let (search, autocomplete) = (
            paging_search_host(ids).await,
            paging_autocomplete_host(ids).await,
        );
        let (search_uri, autocomplete_uri) = (search.uri(), autocomplete.uri());
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(search_uri.clone());
            cfg.nuget.search_service = format!("{search_uri}/query");
            cfg.nuget.autocomplete = format!("{autocomplete_uri}/autocomplete");
        });
        for path in [
            "/nuget/v3/query?q=lib&take=1500",
            "/nuget/v3/autocomplete?q=lib&take=1500",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
            assert_eq!(page["data"].as_array().unwrap().len(), 1000, "{path}");
        }

        // A host's totalHits as large as JSON holds, beside a package of NORA's own.
        let huge = MockServer::builder().start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "totalHits": u64::MAX,
                "data": [{ "id": "Other.Lib", "version": "1.0.0", "versions": [{ "version": "1.0.0" }] }],
            })))
            .mount(&huge)
            .await;
        let uri = huge.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib&take=1", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(page["totalHits"], u64::MAX, "{page}");
        let first = page["data"][0]["id"].as_str().map(str::to_lowercase);
        assert_eq!(first.as_deref(), Some("corp.lib"), "{page}");
    }

    /// The review's example as it stands: NORA hosts Corp.Lib, the host answers [Corp.Lib,
    /// A.Lib]; with take=1 the pages are [Corp.Lib] and [A.Lib], and totalHits is 2 on both.
    #[tokio::test]
    async fn the_review_example_pages_as_two_entries() {
        use crate::test_helpers::create_test_context_with_config;

        let search = paging_search_host(&["Corp.Lib", "A.Lib"]).await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        let (ids, totals) = walk_search(&ctx.app, "lib", 1).await;
        assert_eq!(ids, ["corp.lib", "a.lib"]);
        assert_eq!(totals.into_iter().collect::<Vec<_>>(), [2]);
    }

    /// The records list but the flat container cannot: the index NORA's own packages are shown
    /// from is not built, so search and autocomplete cannot show them as held, nor tell a host
    /// entry of one from another. They answer 503, not a result without NORA's own packages.
    #[tokio::test]
    async fn search_answers_503_when_the_index_of_own_packages_cannot_be_built() {
        use crate::test_helpers::{
            body_bytes, create_test_context_with_storage_and_config, outage_storage, send,
        };
        use axum::http::{Method, StatusCode};

        let search = paging_search_host(&["Corp.Lib", "Other.Lib"]).await;
        let autocomplete = paging_autocomplete_host(&["Corp.Lib", "Other.Lib"]).await;
        let (storage, outage) = outage_storage();
        let (search_uri, autocomplete_uri) = (search.uri(), autocomplete.uri());
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(search_uri.clone());
            cfg.nuget.search_service = format!("{search_uri}/query");
            cfg.nuget.autocomplete = format!("{autocomplete_uri}/autocomplete");
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        outage.fail_listings_of(crate::registry::nuget::INDEX_PATTERN.0);
        for path in ["/nuget/v3/query?q=lib", "/nuget/v3/autocomplete?q=lib"] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            let status = resp.status();
            let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        }
        // Listed again: the next search rebuilds the index (nothing has to invalidate it) and
        // shows NORA's own package as held.
        outage.end();
        let held = |body: &str| body.contains("\"1.0.0\"") && body.contains("Other.Lib");
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(held(&body), "{body}");
        // The same with the records failing and the flat container listing: 503, then held
        // again once they list, with no write in between.
        ctx.state.repo_index.invalidate("nuget");
        outage.fail_listings_of("nuget/hosted/");
        let status = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib", "")
            .await
            .status();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        outage.end();
        let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(held(&body), "{body}");
    }

    /// A page NORA's own packages fill asks the host once, for its total, and nothing more: a
    /// run of entries NORA does not show at the start of a large host result does not make it
    /// a page NORA cannot compose.
    #[tokio::test]
    async fn a_page_nora_own_packages_fill_reads_the_host_once() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let mut ids: Vec<&'static str> = (0..32)
            .map(|n| &*Box::leak(format!("Internal.Lib{n:02}").into_boxed_str()))
            .collect();
        ids.extend((0..69).map(|n| &*Box::leak(format!("Lib{n:03}").into_boxed_str())));
        let search = paging_search_host(Box::leak(ids.into_boxed_slice())).await;
        let uri = search.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri.clone());
            cfg.nuget.search_service = format!("{uri}/query");
            cfg.curation.internal_namespaces = vec!["internal*".to_string()];
        });
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.nupkg".into(), nupkg("Corp.Lib", "1.0"))],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        ctx.state.repo_index.invalidate("nuget");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/query?q=lib&skip=0&take=1",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let page: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let first = page["data"][0]["id"].as_str().map(str::to_lowercase);
        assert_eq!(first.as_deref(), Some("corp.lib"), "{page}");
        assert!(page["totalHits"].as_u64().unwrap() >= 70, "{page}");
        let asked = search.received_requests().await.unwrap().len();
        assert_eq!(asked, 1, "the host asked {asked} times for a full page");
    }

    /// After the host's first page, a request for more of its result that fails — a 429, a 404
    /// — is the host unavailable, not the end of its result: 503, not an empty page.
    #[tokio::test]
    async fn a_failed_read_past_the_first_is_not_the_end_of_results() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        for code in [429, 404, 400] {
            let search = MockServer::builder().start().await;
            let entry = |id: &str| json!({ "id": id, "version": "9.9.9", "versions": [{ "version": "9.9.9" }] });
            Mock::given(wiremock::matchers::query_param("skip", "0"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "totalHits": 3,
                    "data": [entry("Internal.Lib")],
                })))
                .with_priority(1)
                .mount(&search)
                .await;
            Mock::given(wiremock::matchers::any())
                .respond_with(ResponseTemplate::new(code))
                .with_priority(2)
                .mount(&search)
                .await;
            let uri = search.uri();
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.nuget.enabled = true;
                cfg.nuget.proxy = Some(uri.clone());
                cfg.nuget.search_service = format!("{uri}/query");
                cfg.nuget.serve_stale = false;
                cfg.curation.internal_namespaces = vec!["internal*".to_string()];
            });
            let status = send(&ctx.app, Method::GET, "/nuget/v3/query?q=lib&take=1", "")
                .await
                .status();
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "continuation {code}"
            );
            assert!(
                search.received_requests().await.unwrap().len() >= 2,
                "continuation {code}: not asked past the first page"
            );
        }
    }

    /// When the records cannot be listed, which packages are NORA's own is not known: search
    /// answers 503 rather than show the list an upstream gave for the id, as the flat container
    /// does.
    #[tokio::test]
    async fn a_package_whose_records_cannot_be_listed_is_not_found_by_an_upstream_list() {
        use crate::test_helpers::{
            body_bytes, create_test_context_with_storage_and_config, outage_storage, send,
        };
        use axum::http::{Method, StatusCode};

        let (storage, outage) = outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
        });
        for (key, data) in [
            (
                "nuget/flatcontainer/corp.lib/9.9.9/corp.lib.9.9.9.nupkg",
                &b"squatted"[..],
            ),
            (
                "nuget/flatcontainer/corp.lib/index.json",
                br#"{"versions":["9.9.9"]}"#,
            ),
        ] {
            ctx.state.storage.put(key, data).await.unwrap();
        }
        ctx.state.repo_index.invalidate("nuget");
        let search = "/nuget/v3/query?q=corp";
        outage.fail_listings_of("nuget/hosted/");
        outage.fail_listings_of("nuget/hosted/corp.lib/");
        let listing = "/nuget/v3/flatcontainer/corp.lib/index.json";
        let status = send(&ctx.app, Method::GET, listing, "").await.status();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let resp = send(&ctx.app, Method::GET, search, "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let autocomplete = "/nuget/v3/autocomplete?q=corp";
        let resp = send(&ctx.app, Method::GET, autocomplete, "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        // Control: listed, the package is not hosted and its cached list is what it has.
        outage.end();
        ctx.state.repo_index.invalidate("nuget");
        let resp = send(&ctx.app, Method::GET, search, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let found: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(found["totalHits"], 1, "{found}");
    }

    /// A .nupkg imported from a hosted repository is NORA's own: the flat container lists and
    /// serves it with its .nuspec, the registration names it with the dependencies its .nuspec
    /// declares, and no upstream is asked for the id — nor for a version NORA does not hold.
    /// An id nothing imported still goes to the upstream.
    #[tokio::test]
    async fn an_imported_nupkg_is_served_as_hosted_without_an_upstream() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "versions": ["9.9.9"] })),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
            cfg.server.public_url = Some("http://nora.example".to_string());
            cfg.server.trust_upstream_dates = true;
        });
        let one = nupkg("Corp.Lib", "1.0");
        let two = nupkg("Corp.Lib", "2.0.0-Beta.1");
        let two_sha256 = hex::encode(Sha256::digest(&two));
        // What an upstream served under the id before the import: a version and its list.
        for (key, data) in [
            (
                "nuget/flatcontainer/corp.lib/9.9.9/corp.lib.9.9.9.nupkg",
                &b"squatted"[..],
            ),
            (
                "nuget/flatcontainer/corp.lib/index.json",
                br#"{"versions":["9.9.9"]}"#,
            ),
        ] {
            ctx.state.storage.put(key, data).await.unwrap();
        }
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                ("Corp.Lib/Corp.Lib.1.0.nupkg".into(), one.clone()),
                ("Corp.Lib.2.0.0-Beta.1.nupkg".into(), two),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (2, 0), "{res:?}");

        let flat = "/nuget/v3/flatcontainer/corp.lib";
        let index = send(&ctx.app, Method::GET, &format!("{flat}/index.json"), "").await;
        assert_eq!(index.status(), StatusCode::OK);
        let versions: serde_json::Value = serde_json::from_slice(&body_bytes(index).await).unwrap();
        assert_eq!(versions, json!({ "versions": ["1.0.0", "2.0.0-beta.1"] }));
        let package = send(
            &ctx.app,
            Method::GET,
            &format!("{flat}/1.0.0/corp.lib.1.0.0.nupkg"),
            "",
        )
        .await;
        assert_eq!(package.status(), StatusCode::OK);
        assert_eq!(&body_bytes(package).await[..], &one[..]);
        let nuspec = send(
            &ctx.app,
            Method::GET,
            &format!("{flat}/1.0.0/corp.lib.nuspec"),
            "",
        )
        .await;
        assert_eq!(nuspec.status(), StatusCode::OK);
        let nuspec = String::from_utf8(body_bytes(nuspec).await.to_vec()).unwrap();
        assert!(nuspec.contains("<id>Corp.Lib</id>"), "{nuspec}");

        let registration = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/corp.lib/index.json",
            "",
        )
        .await;
        assert_eq!(registration.status(), StatusCode::OK);
        let gzip = registration
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v == "gzip");
        let raw = body_bytes(registration).await;
        let mut text = Vec::new();
        if gzip {
            std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&raw[..]), &mut text)
                .unwrap();
        } else {
            text = raw.to_vec();
        }
        let doc: serde_json::Value = serde_json::from_slice(&text).unwrap();
        let leaves = doc["items"][0]["items"].as_array().unwrap();
        assert_eq!(leaves.len(), 2, "{doc}");
        let entry = &leaves[0]["catalogEntry"];
        assert_eq!(entry["id"], "Corp.Lib", "{doc}");
        assert_eq!(entry["version"], "1.0.0");
        assert_eq!(entry["description"], "INTERNAL-ARTIFACTORY & more");
        assert_eq!(
            entry["packageContent"],
            "http://nora.example/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg"
        );
        let group = &entry["dependencyGroups"][0];
        assert_eq!(group["targetFramework"], "net8.0", "{doc}");
        assert_eq!(group["dependencies"][0]["id"], "Newtonsoft.Json");
        assert_eq!(group["dependencies"][0]["range"], "13.0.1");
        assert_eq!(leaves[1]["catalogEntry"]["version"], "2.0.0-Beta.1");

        let squatted = send(
            &ctx.app,
            Method::GET,
            &format!("{flat}/9.9.9/corp.lib.9.9.9.nupkg"),
            "",
        )
        .await;
        assert_eq!(squatted.status(), StatusCode::NOT_FOUND);
        // A hosted version whose package is gone is not found, and not asked of the upstream.
        ctx.state
            .storage
            .delete(&format!(
                "nuget/hosted/corp.lib/2.0.0-beta.1/{two_sha256}/corp.lib.2.0.0-beta.1.nupkg"
            ))
            .await
            .unwrap();
        let gone = send(
            &ctx.app,
            Method::GET,
            &format!("{flat}/2.0.0-beta.1/corp.lib.2.0.0-beta.1.nupkg"),
            "",
        )
        .await;
        assert_eq!(gone.status(), StatusCode::NOT_FOUND);
        // The registration lists every version inline: there is no page to ask an upstream for.
        let page = send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/registration/corp.lib/page/1.0.0/2.0.0.json",
            "",
        )
        .await;
        assert_eq!(page.status(), StatusCode::NOT_FOUND);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());

        // Control: an id nothing imported is still the upstream's.
        send(
            &ctx.app,
            Method::GET,
            "/nuget/v3/flatcontainer/other.lib/index.json",
            "",
        )
        .await;
        assert_eq!(
            asked(&upstream).await,
            vec!["/v3-flatcontainer/other.lib/index.json".to_string()]
        );
    }

    /// What an upstream served under the very key an import writes is replaced by the source's
    /// verified package: the import stores its .nuspec and record, and the package is served as
    /// NORA's own without asking the upstream.
    #[tokio::test]
    async fn a_nupkg_an_upstream_cached_under_its_key_is_imported_over_it() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
        });
        let one = nupkg("Corp.Lib", "1.0");
        ctx.state
            .storage
            .put(
                "nuget/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
                b"what an upstream served",
            )
            .await
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib/Corp.Lib.1.0.nupkg".into(), one.clone())],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let flat = "/nuget/v3/flatcontainer/corp.lib";
        let package = send(
            &ctx.app,
            Method::GET,
            &format!("{flat}/1.0.0/corp.lib.1.0.0.nupkg"),
            "",
        )
        .await;
        assert_eq!(package.status(), StatusCode::OK);
        assert_eq!(&body_bytes(package).await[..], &one[..]);
        let nuspec = send(
            &ctx.app,
            Method::GET,
            &format!("{flat}/1.0.0/corp.lib.nuspec"),
            "",
        )
        .await;
        assert_eq!(nuspec.status(), StatusCode::OK);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// The same for an npm tarball: what an upstream served under the key is not published as
    /// the imported version. The source's verified tarball is, with the document read from it.
    #[tokio::test]
    async fn an_npm_tarball_an_upstream_cached_under_its_key_is_imported_over_it() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.npm.proxy = Some(uri);
            cfg.server.public_url = Some("http://nora.example".to_string());
        });
        let served = npm_tgz(&json!({
            "name": "corp-lib",
            "version": "1.0.0",
            "description": "FROM-PUBLIC-UPSTREAM",
        }));
        ctx.state
            .storage
            .put("npm/corp-lib/tarballs/corp-lib-1.0.0.tgz", &served)
            .await
            .unwrap();
        let own = npm_tgz(&json!({
            "name": "corp-lib",
            "version": "1.0.0",
            "description": "INTERNAL-ARTIFACTORY",
        }));
        let state = tempfile::tempdir().unwrap();
        let res = import_npm(
            &ctx.state.storage,
            vec![("corp-lib/-/corp-lib-1.0.0.tgz".into(), own.clone())],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let resp = send(&ctx.app, Method::GET, "/npm/corp-lib", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let doc: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(
            doc["versions"]["1.0.0"]["description"], "INTERNAL-ARTIFACTORY",
            "{doc}"
        );
        let tarball = send(
            &ctx.app,
            Method::GET,
            "/npm/corp-lib/-/corp-lib-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(tarball.status(), StatusCode::OK);
        assert_eq!(&body_bytes(tarball).await[..], &own[..]);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// A project the import made hosted whose file record was never written (the record write
    /// failed, or the process stopped between the marker and the record) lists no file: a file
    /// an upstream served under the name is not one of its files, and the upstream is not asked.
    #[tokio::test]
    async fn a_hosted_project_without_file_records_lists_no_cached_file() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.enabled = true;
            cfg.pypi.proxy = Some(format!("{uri}/simple/"));
        });
        let cached = "corppkg-9.9.9-py3-none-any.whl";
        ctx.state
            .storage
            .put(
                &format!("pypi/corppkg/{cached}"),
                b"what an upstream served",
            )
            .await
            .unwrap();
        crate::registry::pypi_claim_imported_project(&ctx.state.storage, "corppkg")
            .await
            .unwrap();
        let index = send(&ctx.app, Method::GET, "/simple/corppkg/", "").await;
        let status = index.status();
        let html = String::from_utf8(body_bytes(index).await.to_vec()).unwrap();
        assert!(!html.contains(cached), "{status}: {html}");
        let file = send(
            &ctx.app,
            Method::GET,
            &format!("/simple/corppkg/{cached}"),
            "",
        )
        .await;
        assert_eq!(file.status(), StatusCode::NOT_FOUND);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// A Maven artifact an upstream cached under the coordinate an import writes is replaced by
    /// the source's verified artifact: the client gets the source's bytes, not the cache.
    #[tokio::test]
    async fn a_maven_artifact_an_upstream_cached_under_its_key_is_imported_over_it() {
        use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
        });
        let key = "maven/com/corp/lib/1.0/lib-1.0.jar";
        ctx.state
            .storage
            .put(key, b"what an upstream served")
            .await
            .unwrap();
        let state = tempfile::tempdir().unwrap();
        let own = b"the source's jar".to_vec();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Maven,
            "maven",
            vec![("com/corp/lib/1.0/lib-1.0.jar".into(), own.clone())],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let jar = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/corp/lib/1.0/lib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(jar.status(), StatusCode::OK);
        assert_eq!(&body_bytes(jar).await[..], &own[..]);
        // What the import committed is its own: the next run without a journal leaves it.
        let again = tempfile::tempdir().unwrap();
        let res = import_as(
            &ctx.state.storage,
            crate::registry_type::RegistryType::Maven,
            "maven",
            vec![("com/corp/lib/1.0/lib-1.0.jar".into(), own.clone())],
            again.path(),
        )
        .await;
        assert_eq!(
            (res.imported, res.skipped, res.failed),
            (0, 1, 0),
            "{res:?}"
        );
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// The marks that say whose a Maven version is.
    async fn maven_marks(storage: &crate::storage::Storage) -> Vec<String> {
        storage
            .list_internal(".nora-origins/maven-versions/")
            .await
            .unwrap()
    }

    /// A version imported before versions were marked is NORA's own once the import has run again
    /// without its journal: until then a file it lacks comes from the upstream, after it does not.
    async fn an_import_run_again_makes_an_earlier_one_its_own(on_s3: bool) {
        use crate::test_helpers::{
            create_test_context_in_memory, create_test_context_with_config, send,
        };
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_string("theirs"))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let proxied = move |cfg: &mut crate::config::Config| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
        };
        let ctx = if on_s3 {
            create_test_context_in_memory(proxied)
        } else {
            create_test_context_with_config(proxied)
        };
        let storage = &ctx.state.storage;
        let jar = ("com/corp/lib/1.0/lib-1.0.jar".to_string(), b"ours".to_vec());
        let import = |state: std::path::PathBuf| {
            let arts = vec![jar.clone()];
            async move {
                let maven = crate::registry_type::RegistryType::Maven;
                import_as_on(storage, maven, "maven", arts, &state, on_s3).await
            }
        };
        let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let res = import(first.path().to_path_buf()).await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        for mark in maven_marks(storage).await {
            storage.delete(&mark).await.unwrap();
        }
        let sources = |n: u32| format!("/maven2/com/corp/lib/1.0/lib-1.0-sources{n}.jar");
        let before = send(&ctx.app, Method::GET, &sources(1), "").await;
        assert_eq!(before.status(), StatusCode::OK, "the control");

        let res = import(second.path().to_path_buf()).await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        assert!(
            crate::registry::maven_is_marked_hosted(storage, "maven/com/corp/lib/1.0/lib-1.0.jar")
                .await
        );
        let after = send(&ctx.app, Method::GET, &sources(2), "").await;
        assert_eq!(after.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn an_import_run_again_makes_an_earlier_one_its_own_local() {
        an_import_run_again_makes_an_earlier_one_its_own(false).await;
    }

    #[tokio::test]
    async fn an_import_run_again_makes_an_earlier_one_its_own_object_store() {
        an_import_run_again_makes_an_earlier_one_its_own(true).await;
    }

    /// An import into a version that held only files cached from an upstream leaves none of them.
    async fn an_import_into_a_cached_version_leaves_no_cached_file(on_s3: bool) {
        use crate::test_helpers::{
            body_bytes, create_test_context_in_memory, create_test_context_with_config, send,
        };
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_string("theirs"))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let proxied = move |cfg: &mut crate::config::Config| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
        };
        let ctx = if on_s3 {
            create_test_context_in_memory(proxied)
        } else {
            create_test_context_with_config(proxied)
        };
        let storage = &ctx.state.storage;
        let files = ["lib-1.0.jar", "lib-1.0-sources.jar"];
        for file in files {
            let uri = format!("/maven2/com/corp/lib/1.0/{file}");
            let resp = send(&ctx.app, Method::GET, &uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{file}");
            let key = format!("maven/com/corp/lib/1.0/{file}");
            // CANCEL-SAFETY: a poll of a key; dropped at the deadline, the test fails.
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while storage.stat(&key).await.is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{file} was not cached"));
        }
        let state = tempfile::tempdir().unwrap();
        let arts = vec![("com/corp/lib/1.0/lib-1.0.jar".to_string(), b"ours".to_vec())];
        let maven = crate::registry_type::RegistryType::Maven;
        let res = import_as_on(storage, maven, "maven", arts, state.path(), on_s3).await;
        assert_eq!((res.imported, res.failed), (1, 0), "{res:?}");
        let jar = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/corp/lib/1.0/lib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(&body_bytes(jar).await[..], b"ours");
        let uri = "/maven2/com/corp/lib/1.0/lib-1.0-sources.jar";
        let sources = send(&ctx.app, Method::GET, uri, "").await;
        assert_eq!(sources.status(), StatusCode::NOT_FOUND);
        assert_eq!(maven_marks(storage).await.len(), 1);
    }

    #[tokio::test]
    async fn an_import_into_a_cached_version_leaves_no_cached_file_local() {
        an_import_into_a_cached_version_leaves_no_cached_file(false).await;
    }

    #[tokio::test]
    async fn an_import_into_a_cached_version_leaves_no_cached_file_object_store() {
        an_import_into_a_cached_version_leaves_no_cached_file(true).await;
    }

    /// A store that fails, once armed, every write of an artifact under the key a client reads it
    /// from (a `.whl` under `pypi/`, a `.nupkg` under the flat container): an import or an upload
    /// that stops between making a name hosted and storing its first file.
    struct FailsArtifactWrites {
        inner: crate::storage::ObjectStorage,
        armed: std::sync::atomic::AtomicBool,
    }

    impl FailsArtifactWrites {
        fn fails(&self, key: &str) -> bool {
            self.armed.load(std::sync::atomic::Ordering::SeqCst)
                && ((key.starts_with("pypi/") && key.ends_with(".whl"))
                    || (key.starts_with("nuget/") && key.ends_with(".nupkg")))
        }
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for FailsArtifactWrites {
        fn conditional_create(&self) -> crate::storage::ConditionalCreate {
            self.inner.conditional_create()
        }
        async fn put_if_absent(
            &self,
            k: &str,
            d: &[u8],
            s: &str,
        ) -> crate::storage::Result<crate::storage::Created> {
            if self.fails(k) {
                return Err(crate::storage::StorageError::Io(std::io::Error::other(
                    "disk full",
                )));
            }
            self.inner.put_if_absent(k, d, s).await
        }
        async fn put(&self, k: &str, d: &[u8], s: &str) -> crate::storage::Result<()> {
            if self.fails(k) {
                return Err(crate::storage::StorageError::Io(std::io::Error::other(
                    "disk full",
                )));
            }
            self.inner.put(k, d, s).await
        }
        async fn get(
            &self,
            k: &str,
        ) -> crate::storage::Result<(axum::body::Bytes, Option<String>)> {
            self.inner.get(k).await
        }
        async fn pin(&self, k: &str) -> Option<String> {
            self.inner.pin(k).await
        }
        async fn delete(&self, k: &str) -> crate::storage::Result<()> {
            self.inner.delete(k).await
        }
        async fn list(&self, p: &str) -> crate::storage::Result<Vec<String>> {
            self.inner.list(p).await
        }
        async fn stat(&self, k: &str) -> Option<crate::storage::FileMeta> {
            self.inner.stat(k).await
        }
        async fn health_check(&self) -> bool {
            true
        }
        async fn total_size(&self) -> u64 {
            0
        }
        fn backend_name(&self) -> &'static str {
            "s3"
        }
        async fn put_from_path(
            &self,
            k: &str,
            src: &std::path::Path,
            s: Option<&str>,
        ) -> crate::storage::Result<()> {
            if self.fails(k) {
                return Err(crate::storage::StorageError::Io(std::io::Error::other(
                    "disk full",
                )));
            }
            self.inner.put_from_path(k, src, s).await
        }
        async fn copy(&self, a: &str, b: &str, s: Option<&str>) -> crate::storage::Result<()> {
            self.inner.copy(a, b, s).await
        }
        async fn get_reader(
            &self,
            k: &str,
        ) -> crate::storage::Result<(
            u64,
            Option<String>,
            std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        )> {
            self.inner.get_reader(k).await
        }
    }

    /// An import that stops after it made a PyPI project or a NuGet package hosted and before
    /// its first file is stored leaves the name NORA's own with nothing in it: no file an
    /// upstream left under the same key is listed or served, and the upstream is not asked.
    #[tokio::test]
    async fn an_import_that_stops_before_the_first_file_leaves_the_name_hosted_and_empty() {
        use crate::test_helpers::{body_bytes, create_test_context_with_storage_and_config, send};
        use axum::http::{Method, StatusCode};
        use std::sync::atomic::Ordering;

        struct Case {
            rt: crate::registry_type::RegistryType,
            format: &'static str,
            cached: &'static str,
            source: &'static str,
            listing: &'static str,
            file: &'static str,
            name: &'static str,
        }
        for case in [
            Case {
                rt: crate::registry_type::RegistryType::PyPI,
                format: "pypi",
                cached: "pypi/corppkg/corppkg-1.0.0-py3-none-any.whl",
                source: "corppkg/1.0.0/corppkg-1.0.0-py3-none-any.whl",
                listing: "/simple/corppkg/",
                file: "/simple/corppkg/corppkg-1.0.0-py3-none-any.whl",
                name: "corppkg-1.0.0",
            },
            Case {
                rt: crate::registry_type::RegistryType::Nuget,
                format: "nuget",
                cached: "nuget/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
                source: "Corp.Lib/Corp.Lib.1.0.nupkg",
                listing: "/nuget/v3/flatcontainer/corp.lib/index.json",
                file: "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg",
                name: "1.0.0",
            },
        ] {
            let upstream = MockServer::start().await;
            Mock::given(wiremock::matchers::any())
                .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                    r#"{{"versions":["1.0.0"]}} <a href="/f/{0}">{0}</a>"#,
                    case.name
                )))
                .mount(&upstream)
                .await;
            let uri = upstream.uri();
            let backend = std::sync::Arc::new(FailsArtifactWrites {
                inner: crate::storage::ObjectStorage::in_memory()
                    .with_conditional_create(crate::storage::ConditionalCreate::Known),
                armed: Default::default(),
            });
            let ctx = create_test_context_with_storage_and_config(
                crate::storage::Storage::from_backend(backend.clone()),
                move |cfg| {
                    cfg.pypi.enabled = true;
                    cfg.pypi.proxy = Some(format!("{uri}/simple/"));
                    cfg.nuget.enabled = true;
                    cfg.nuget.proxy = Some(uri);
                },
            );
            ctx.state
                .storage
                .put(case.cached, b"what an upstream served")
                .await
                .unwrap();
            backend.armed.store(true, Ordering::SeqCst);
            let artifact = match case.rt {
                crate::registry_type::RegistryType::Nuget => nupkg("Corp.Lib", "1.0"),
                _ => zip(&[("corppkg/__init__.py", b"", true)]),
            };
            let state = tempfile::tempdir().unwrap();
            let res = import_as(
                &ctx.state.storage,
                case.rt,
                case.format,
                vec![(case.source.into(), artifact)],
                state.path(),
            )
            .await;
            assert_eq!(
                (res.imported, res.failed),
                (0, 1),
                "{}: {res:?}",
                case.format
            );
            let listing = send(&ctx.app, Method::GET, case.listing, "").await;
            let status = listing.status();
            let body = String::from_utf8_lossy(&body_bytes(listing).await).into_owned();
            assert!(
                !body.contains(case.name),
                "{}: {status} {body}",
                case.format
            );
            let file = send(&ctx.app, Method::GET, case.file, "").await;
            assert_eq!(file.status(), StatusCode::NOT_FOUND, "{}", case.format);
            assert_eq!(
                asked(&upstream).await,
                Vec::<String>::new(),
                "{}",
                case.format
            );
        }
    }

    /// An upload to a hosted project that fails to store its file does not make a file an
    /// upstream left under the same name one of the project's own.
    #[tokio::test]
    async fn a_failed_upload_does_not_make_an_upstream_file_the_projects_own() {
        use crate::test_helpers::{create_test_context_with_storage_and_config, send};
        use axum::http::{Method, StatusCode};
        use std::sync::atomic::Ordering;

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let backend = std::sync::Arc::new(FailsArtifactWrites {
            inner: crate::storage::ObjectStorage::in_memory()
                .with_conditional_create(crate::storage::ConditionalCreate::Known),
            armed: Default::default(),
        });
        let ctx = create_test_context_with_storage_and_config(
            crate::storage::Storage::from_backend(backend.clone()),
            move |cfg| {
                cfg.pypi.enabled = true;
                cfg.pypi.proxy = Some(format!("{uri}/simple/"));
            },
        );
        let cached = "corppkg-1.0.0-py3-none-any.whl";
        ctx.state
            .storage
            .put(
                &format!("pypi/corppkg/{cached}"),
                b"what an upstream served",
            )
            .await
            .unwrap();
        crate::registry::pypi_claim_imported_project(&ctx.state.storage, "corppkg")
            .await
            .unwrap();
        backend.armed.store(true, Ordering::SeqCst);
        let wheel = zip(&[("corppkg/__init__.py", b"", true)]);
        let status = twine_upload(&ctx.app, "corppkg", "1.0.0", cached, &wheel).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!simple_index(&ctx.app, "corppkg").await.contains(cached));
        let file = send(
            &ctx.app,
            Method::GET,
            &format!("/simple/corppkg/{cached}"),
            "",
        )
        .await;
        assert_eq!(file.status(), StatusCode::NOT_FOUND);
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// A .nupkg is imported only when it is a package of the id and version its key names: one
    /// whose .nuspec names another id or version, or that is no zip with a .nuspec, leaves
    /// nothing behind.
    #[tokio::test]
    async fn a_nupkg_that_does_not_name_its_key_is_not_imported() {
        let h = harness("nuget-mismatch").await;
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &h.storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![
                ("Pkg/Pkg.1.0.0.nupkg".into(), nupkg("Other", "1.0.0")),
                ("Pkg/Pkg.1.0.1.nupkg".into(), nupkg("Pkg", "1.0.0")),
                ("Pkg/Pkg.1.0.2.nupkg".into(), b"not a zip".to_vec()),
                (
                    "Pkg/Pkg.1.0.3.nupkg".into(),
                    zip(&[("lib/x.txt", b"x", false)]),
                ),
                ("Pkg/Pkg.1.0.4.nupkg".into(), {
                    // The .nuspec's bytes do not match the CRC-32 the archive records.
                    let mut package = zip(&[(
                        "Pkg.nuspec",
                        b"<package><metadata><id>Pkg</id><version>1.0.4</version><description>abcde</description></metadata></package>",
                        false,
                    )]);
                    let at = package.windows(5).position(|w| w == b"abcde").unwrap();
                    package[at] = b'X';
                    package
                }),
                (
                    "Pkg/Pkg.1.0.5.nupkg".into(),
                    zip(&[
                        ("Pkg.nuspec", b"<package/>", false),
                        ("pkg.NUSPEC", b"<package/>", false),
                    ]),
                ),
            ],
            state.path(),
        )
        .await;
        assert_eq!((res.imported, res.failed), (0, 6), "{res:?}");
        assert_eq!(
            h.storage.list("nuget/").await.unwrap(),
            Vec::<String>::new()
        );
    }

    /// A .nupkg NuGet would read as another package than NORA is not imported (#1210): one whose
    /// .nuspec has a second `metadata`, or whose only .nuspec is named with a `\` (a path in a
    /// folder to NuGet). Each fails on its own, leaving none of its keys; the valid package beside
    /// them is imported; and the same run again ends the same way and changes nothing stored.
    #[tokio::test]
    async fn a_nupkg_nuget_reads_as_another_package_is_not_imported() {
        let ns = "http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd";
        let two_metadata = format!(
            r#"<package xmlns="{ns}" xmlns:x="urn:x"><x:metadata><id>Public.B</id><version>9.9.9</version></x:metadata><metadata><id>Corp.A</id><version>1.0.0</version><authors>a</authors><description>d</description></metadata></package>"#
        );
        let plain = |id: &str| {
            format!(
                r#"<package xmlns="{ns}"><metadata><id>{id}</id><version>1.0.0</version><authors>a</authors><description>d</description></metadata></package>"#
            )
        };
        let arts = || {
            vec![
                (
                    "Corp.A/Corp.A.1.0.0.nupkg".to_string(),
                    zip(&[("Corp.A.nuspec", two_metadata.as_bytes(), true)]),
                ),
                (
                    "Public.B/Public.B.1.0.0.nupkg".to_string(),
                    zip(&[("sub\\Public.B.nuspec", plain("Public.B").as_bytes(), true)]),
                ),
                ("Good/Good.1.0.0.nupkg".to_string(), nupkg("Good", "1.0.0")),
            ]
        };
        let rt = crate::registry_type::RegistryType::Nuget;
        // Local; S3, whose transfer writes without a `stat` first; GCS, which takes the other
        // branch. What the store holds is read from the raw store where there is one.
        let h = harness("nuget-identity").await;
        // Both object stores as stores whose conditional create holds, as the in-memory one's does.
        let known = || crate::storage::ConditionalCreate::Known;
        let (s3, s3_raw, _) = crate::test_helpers::list_counting_storage_with("s3", known());
        let (gcs, gcs_raw, _) = crate::test_helpers::list_counting_storage_with("gcs", known());
        let raw_keys = |raw: &std::sync::Arc<object_store::memory::InMemory>| {
            let raw = std::sync::Arc::clone(raw);
            async move {
                use futures::TryStreamExt;
                use object_store::ObjectStore;
                let mut keys: Vec<String> = raw
                    .list(None)
                    .map_ok(|m| m.location.to_string())
                    .try_collect()
                    .await
                    .unwrap();
                keys.sort();
                keys
            }
        };
        for (backend, storage, on_s3, raw) in [
            ("local", &h.storage, false, None),
            ("s3", &s3, true, Some(&s3_raw)),
            ("gcs", &gcs, false, Some(&gcs_raw)),
        ] {
            let state = tempfile::tempdir().unwrap();
            let stored = || async {
                match raw {
                    Some(raw) => raw_keys(raw).await,
                    None => storage.list("nuget/").await.unwrap(),
                }
            };
            let res = import_as_on(storage, rt, "nuget", arts(), state.path(), on_s3).await;
            assert_eq!((res.imported, res.failed), (1, 2), "{backend}: {res:?}");
            let first = stored().await;
            assert!(!first.is_empty(), "{backend}");
            for key in &first {
                let lower = key.to_lowercase();
                assert!(
                    !lower.contains("corp.a") && !lower.contains("public.b"),
                    "{backend}: {key}: {first:?}"
                );
            }
            let again = import_as_on(storage, rt, "nuget", arts(), state.path(), on_s3).await;
            assert_eq!(again.failed, 2, "{backend}: {again:?}");
            assert_eq!(stored().await, first, "{backend}");
        }
    }

    /// A package an earlier NORA imported is not read again by a later run (#1210): with the
    /// repository marked finished, or with the package in the journal of an unfinished run, the
    /// run skips it without downloading it and leaves what is stored as it is. Only from a clean
    /// state is the package read, and refused. What an earlier writer stored is not re-checked.
    #[tokio::test]
    async fn a_package_an_earlier_run_imported_is_not_read_again() {
        let ns = "http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd";
        let two_metadata = format!(
            r#"<package xmlns="{ns}" xmlns:x="urn:x"><x:metadata><id>Public.B</id><version>9.9.9</version></x:metadata><metadata><id>Corp.A</id><version>1.0.0</version><authors>a</authors><description>d</description></metadata></package>"#
        );
        let path = "Corp.A/Corp.A.1.0.0.nupkg";
        let body = zip(&[("Corp.A.nuspec", two_metadata.as_bytes(), true)]);
        let rt = crate::registry_type::RegistryType::Nuget;
        let art = ArtifactRef {
            repo: "nuget-local".into(),
            path: path.into(),
            name: "Corp.A.1.0.0.nupkg".into(),
            size: Some(body.len() as u64),
            sha256: Some(hex::encode(Sha256::digest(&body))),
            sha1: None,
        };
        let layout::Mapping::Key(key) = layout::map_artifact(rt, &art) else {
            panic!("no key for {path}");
        };
        for state in ["done", "progress", "clean"] {
            let h = harness(&format!("nuget-earlier-{state}")).await;
            // What an earlier writer left under the key.
            h.storage.put(&key, b"earlier bytes").await.unwrap();
            let source = ReposSource {
                repos: vec![(
                    RepoRef {
                        name: "nuget-local".into(),
                        format: "nuget".into(),
                    },
                    vec![(path.to_string(), body.clone())],
                )],
            };
            match state {
                "done" => h
                    .resume
                    .mark_repo_done("nuget-local", layout::LAYOUT)
                    .await
                    .unwrap(),
                "progress" => {
                    let mut journal = h.resume.open_journal("nuget-local").await.unwrap();
                    journal
                        .record(&key, art.sha256.as_deref().unwrap())
                        .await
                        .unwrap();
                    journal.sync().await.unwrap();
                }
                _ => {}
            }
            let run = RunContext {
                source: &source,
                host: "host",
                storage: &h.storage,
                curation: &h.curation,
                temp_dir: &h.temp_dir,
                resume: &h.resume,
                opts: opts(false),
                concurrency: 1,
                on_s3: false,
            };
            let repos = source.list_repositories().await.unwrap();
            let res = import_repos(&run, &repos).await;
            assert_eq!(res.imported, 0, "{state}: {res:?}");
            let expected_failed = usize::from(state == "clean");
            assert_eq!(res.failed, expected_failed, "{state}: {res:?}");
            assert_eq!(
                h.storage.get(&key).await.unwrap().as_ref(),
                b"earlier bytes",
                "{state}"
            );
        }
    }

    /// What makes a name hosted is read before an upstream is asked for it: a store that cannot
    /// answer leaves the request unanswered (503), and the name is not handed to the upstream.
    #[tokio::test]
    async fn a_store_that_cannot_tell_a_name_is_hosted_does_not_hand_it_upstream() {
        use crate::test_helpers::{
            create_test_context_with_storage_and_config, outage_storage, send,
        };
        use axum::http::{Method, StatusCode};

        let upstream = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "versions": [] })))
            .mount(&upstream)
            .await;
        let (storage, outage) = outage_storage();
        let state = tempfile::tempdir().unwrap();
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::PyPI,
            "pypi",
            vec![("corppkg/1.0/corppkg-1.0.tar.gz".into(), b"s".to_vec())],
            state.path(),
        )
        .await;
        assert_eq!(res.imported, 1, "{res:?}");
        let res = import_as(
            &storage,
            crate::registry_type::RegistryType::Nuget,
            "nuget",
            vec![("Corp.Lib.1.0.0.nupkg".into(), nupkg("Corp.Lib", "1.0.0"))],
            state.path(),
        )
        .await;
        assert_eq!(res.imported, 1, "{res:?}");
        let uri = upstream.uri();
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.pypi.enabled = true;
            cfg.pypi.proxy = Some(format!("{uri}/simple/"));
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = Some(uri);
        });
        outage.begin();
        for path in [
            "/simple/corppkg/",
            "/simple/corppkg/corppkg-2.0.tar.gz",
            "/nuget/v3/flatcontainer/corp.lib/index.json",
            "/nuget/v3/flatcontainer/corp.lib/2.0.0/corp.lib.2.0.0.nupkg",
            "/nuget/v3/registration/corp.lib/index.json",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        }
        assert_eq!(asked(&upstream).await, Vec::<String>::new());
    }

    /// A source of several repositories, each of its own format.
    struct ReposSource {
        repos: Vec<(RepoRef, Vec<(String, Vec<u8>)>)>,
    }

    #[async_trait]
    impl SourceRegistry for ReposSource {
        async fn list_repositories(&self) -> Result<Vec<RepoRef>> {
            Ok(self.repos.iter().map(|(repo, _)| repo.clone()).collect())
        }
        fn artifacts<'a>(&'a self, repo: &'a str) -> BoxStream<'a, Result<ArtifactRef>> {
            use futures::StreamExt;
            let arts = self
                .repos
                .iter()
                .filter(|(r, _)| r.name == repo)
                .flat_map(|(_, arts)| arts)
                .map(|(path, body)| {
                    Ok(ArtifactRef {
                        repo: repo.to_string(),
                        path: path.clone(),
                        name: path.rsplit('/').next().unwrap_or(path).to_string(),
                        size: Some(body.len() as u64),
                        sha256: Some(hex::encode(Sha256::digest(body))),
                        sha1: None,
                    })
                })
                .collect::<Vec<_>>();
            futures::stream::iter(arts).boxed()
        }
        async fn download_stream(
            &self,
            artifact: &ArtifactRef,
        ) -> Result<BoxStream<'static, Result<Bytes>>> {
            use futures::StreamExt;
            let body = self
                .repos
                .iter()
                .filter(|(r, _)| r.name == artifact.repo)
                .flat_map(|(_, arts)| arts)
                .find(|(path, _)| *path == artifact.path)
                .map(|(_, body)| body.clone())
                .unwrap_or_default();
            Ok(futures::stream::once(async move { Ok(Bytes::from(body)) }).boxed())
        }
    }

    /// An import by 1.4.2 or older skipped every PyPI and NuGet file and still marked their
    /// repositories finished. The next run imports them without the operator touching the
    /// markers, and the run after it transfers nothing; a finished npm repository stays finished.
    #[tokio::test]
    async fn a_pypi_or_nuget_repository_an_earlier_release_marked_finished_is_imported() {
        let h = harness("upgrade").await;
        let repo = |name: &str, format: &str| RepoRef {
            name: name.into(),
            format: format.into(),
        };
        let wheel = zip(&[("corppkg/__init__.py", b"", true)]);
        let source = ReposSource {
            repos: vec![
                (
                    repo("npm-local", "npm"),
                    vec![(
                        "corppkg/-/corppkg-1.0.0.tgz".into(),
                        npm_tgz(&json!({ "name": "corppkg", "version": "1.0.0" })),
                    )],
                ),
                (
                    repo("pypi-local", "pypi"),
                    vec![("corppkg/1.0.0/corppkg-1.0.0-py3-none-any.whl".into(), wheel)],
                ),
                (
                    repo("nuget-local", "nuget"),
                    vec![(
                        "Corp.Lib/Corp.Lib.1.0.0.nupkg".into(),
                        nupkg("Corp.Lib", "1.0.0"),
                    )],
                ),
            ],
        };
        for name in ["npm-local", "pypi-local", "nuget-local"] {
            h.resume.mark_repo_done_as_layout_1(name).await;
        }
        let run = RunContext {
            source: &source,
            host: "host",
            storage: &h.storage,
            curation: &h.curation,
            temp_dir: &h.temp_dir,
            resume: &h.resume,
            opts: opts(false),
            concurrency: 4,
            on_s3: false,
        };
        let repos = source.list_repositories().await.unwrap();

        let first = import_repos(&run, &repos).await;
        assert_eq!((first.imported, first.failed), (2, 0), "{first:?}");
        assert!(h
            .storage
            .stat("pypi/corppkg/corppkg-1.0.0-py3-none-any.whl")
            .await
            .is_some());
        assert!(h
            .storage
            .stat("nuget/hosted/corp.lib/1.0.0/version.json")
            .await
            .is_some());
        // The npm repository's marker is kept: its tarball is not transferred.
        assert_eq!(h.storage.list("npm/").await.unwrap(), Vec::<String>::new());

        let mut stored = h.storage.list("").await.unwrap();
        stored.sort();
        let again = import_repos(&run, &repos).await;
        assert_eq!((again.total, again.imported), (0, 0), "{again:?}");
        let mut after = h.storage.list("").await.unwrap();
        after.sort();
        assert_eq!(stored, after);
    }

    /// A second run over a finished import transfers nothing and leaves the store as it was.
    #[tokio::test]
    async fn a_pypi_and_nuget_import_runs_again_without_a_change() {
        let h = harness("rerun").await;
        let state = tempfile::tempdir().unwrap();
        let wheel = vec![(
            "corppkg/1.0.0/corppkg-1.0.0-py3-none-any.whl".to_string(),
            b"w".to_vec(),
        )];
        let package = vec![(
            "Corp.Lib/Corp.Lib.1.0.0.nupkg".to_string(),
            nupkg("Corp.Lib", "1.0.0"),
        )];
        let pypi = crate::registry_type::RegistryType::PyPI;
        let nuget = crate::registry_type::RegistryType::Nuget;
        let first = import_as(&h.storage, pypi, "pypi", wheel.clone(), state.path()).await;
        assert_eq!((first.imported, first.failed), (1, 0), "{first:?}");
        let first = import_as(&h.storage, nuget, "nuget", package.clone(), state.path()).await;
        assert_eq!((first.imported, first.failed), (1, 0), "{first:?}");
        let mut stored = h.storage.list("").await.unwrap();
        stored.sort();
        let again = import_as(&h.storage, pypi, "pypi", wheel, state.path()).await;
        assert_eq!((again.imported, again.skipped), (0, 1), "{again:?}");
        let again = import_as(&h.storage, nuget, "nuget", package, state.path()).await;
        assert_eq!((again.imported, again.skipped), (0, 1), "{again:?}");
        let mut after = h.storage.list("").await.unwrap();
        after.sort();
        assert_eq!(stored, after);
    }

    fn rr() -> RepoRef {
        RepoRef {
            name: "r".into(),
            format: "maven".into(),
        }
    }

    async fn run_repo(
        src: &FakeSource,
        rt: crate::registry_type::RegistryType,
        h: &Harness,
        dry: bool,
    ) -> ImportResult {
        import_repo(
            src,
            &rr(),
            rt,
            "host",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &h.resume,
            opts(dry),
            4,
            false,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn import_repo_commits_multiple_and_resumes() {
        let h = harness("ir-multi").await;
        let src = FakeSource {
            arts: vec![
                ("com/a/1.0/a-1.0.jar".into(), b"artifact a".to_vec()),
                ("com/b/2.0/b-2.0.jar".into(), b"artifact b longer".to_vec()),
            ],
            stream_err: false,
        };
        let res = run_repo(&src, crate::registry_type::RegistryType::Maven, &h, false).await;
        assert_eq!(res.imported, 2);
        assert_eq!(res.failed, 0);
        assert!(h.storage.stat("maven/com/a/1.0/a-1.0.jar").await.is_some());
        assert!(h.resume.done_layout("r").await.is_some());
        let res2 = run_repo(&src, crate::registry_type::RegistryType::Maven, &h, false).await;
        assert_eq!(res2.imported, 0);
        assert!(res2.skipped >= 2);
    }

    #[tokio::test]
    async fn import_repo_stream_error_fails_and_withholds_done() {
        let h = harness("ir-err").await;
        let src = FakeSource {
            arts: vec![],
            stream_err: true,
        };
        let res = run_repo(&src, crate::registry_type::RegistryType::Maven, &h, false).await;
        assert!(res.failed >= 1);
        assert!(h.resume.done_layout("r").await.is_none());
    }

    #[tokio::test]
    async fn import_repo_rejects_traversal_path() {
        let h = harness("ir-rej").await;
        let src = FakeSource {
            arts: vec![("../../etc/passwd".into(), b"x".to_vec())],
            stream_err: false,
        };
        let res = run_repo(&src, crate::registry_type::RegistryType::Maven, &h, false).await;
        assert_eq!(res.failed, 1);
        assert_eq!(res.imported, 0);
    }

    #[tokio::test]
    async fn import_repo_skips_unsupported_layout() {
        let h = harness("ir-skip").await;
        let src = FakeSource {
            arts: vec![("some-package".into(), b"x".to_vec())],
            stream_err: false,
        };
        let res = run_repo(&src, crate::registry_type::RegistryType::Npm, &h, false).await;
        assert_eq!(res.skipped, 1);
        assert_eq!(res.imported, 0);
    }

    #[tokio::test]
    async fn import_repo_dry_run_counts_without_commit_or_marker() {
        let h = harness("ir-dry").await;
        let src = FakeSource {
            arts: vec![("com/a/1.0/a.jar".into(), b"body".to_vec())],
            stream_err: false,
        };
        let res = run_repo(&src, crate::registry_type::RegistryType::Maven, &h, true).await;
        assert_eq!(res.imported, 1);
        assert!(h.storage.stat("maven/com/a/1.0/a.jar").await.is_none());
        assert!(h.resume.done_layout("r").await.is_none());
    }

    #[tokio::test]
    async fn import_repo_cas_skips_present_without_journal() {
        let h = harness("ir-cas").await;
        let src = FakeSource {
            arts: vec![("com/a/1.0/a.jar".into(), b"body".to_vec())],
            stream_err: false,
        };
        // First run commits + journals the artifact.
        let first = run_repo(&src, crate::registry_type::RegistryType::Maven, &h, false).await;
        assert_eq!(first.imported, 1);
        // A FRESH resume store (empty journal) over the SAME storage → the CAS
        // fast-path (storage.stat present) skips without re-downloading.
        let fresh = resume::ResumeStore::open(h._tmp.path(), "ir-cas-fresh")
            .await
            .unwrap();
        let res = import_repo(
            &src,
            &rr(),
            crate::registry_type::RegistryType::Maven,
            "host",
            &h.storage,
            &h.curation,
            &h.temp_dir,
            &fresh,
            opts(false),
            4,
            false,
        )
        .await
        .unwrap();
        assert_eq!(res.imported, 0);
        assert!(res.skipped >= 1);
    }

    // ---- pure helpers ----

    #[test]
    fn glob_match_prefix_and_exact() {
        assert!(glob_match("libs-*", "libs-release"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "other"));
        assert!(!glob_match("libs-*", "app"));
    }

    #[test]
    fn filter_repos_honors_globs() {
        let repos = vec![
            RepoRef {
                name: "libs-release".into(),
                format: "maven".into(),
            },
            RepoRef {
                name: "npm-local".into(),
                format: "npm".into(),
            },
        ];
        assert_eq!(filter_repos(repos.clone(), &[]).len(), 2);
        assert_eq!(filter_repos(repos.clone(), &["libs-*".into()]).len(), 1);
        assert_eq!(filter_repos(repos, &["nope".into()]).len(), 0);
    }

    #[test]
    fn curation_name_derives_npm_package_else_path() {
        let npm = ArtifactRef {
            repo: "r".into(),
            path: "@scope/pkg/-/pkg-1.0.0.tgz".into(),
            name: "x".into(),
            size: None,
            sha256: None,
            sha1: None,
        };
        assert_eq!(
            curation_name(
                crate::registry_type::RegistryType::Npm,
                &npm,
                "npm/@scope/pkg/tarballs/pkg-1.0.0.tgz"
            ),
            "@scope/pkg"
        );
        let maven = ArtifactRef {
            repo: "r".into(),
            path: "com/x/1.0/x.jar".into(),
            name: "x".into(),
            size: None,
            sha256: None,
            sha1: None,
        };
        assert_eq!(
            curation_name(
                crate::registry_type::RegistryType::Maven,
                &maven,
                "maven/com/x/1.0/x.jar"
            ),
            "com/x/1.0/x.jar"
        );
        // PyPI and NuGet rules key on the project and the id the handlers check.
        assert_eq!(
            curation_name(
                crate::registry_type::RegistryType::PyPI,
                &maven,
                "pypi/corppkg/CorpPkg-1.0.0.tar.gz"
            ),
            "corppkg"
        );
        assert_eq!(
            curation_name(
                crate::registry_type::RegistryType::Nuget,
                &maven,
                "nuget/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg"
            ),
            "corp.lib"
        );
    }

    #[test]
    fn import_result_merge_sums_fields() {
        let mut a = ImportResult::default();
        a.merge(&ImportResult {
            total: 2,
            imported: 1,
            skipped: 1,
            failed: 0,
            bytes: 100,
        });
        a.merge(&ImportResult {
            total: 3,
            imported: 2,
            skipped: 0,
            failed: 1,
            bytes: 50,
        });
        assert_eq!(a.total, 5);
        assert_eq!(a.imported, 3);
        assert_eq!(a.skipped, 1);
        assert_eq!(a.failed, 1);
        assert_eq!(a.bytes, 150);
    }

    #[test]
    fn report_result_json_and_human_branches() {
        let r = ImportResult {
            total: 3,
            imported: 2,
            skipped: 1,
            failed: 0,
            bytes: 42,
        };
        report_result(&r, false, true); // json
        report_result(&r, true, false); // human dry-run
        report_result(&r, false, false); // human normal
    }
}

/// The import reads storage before a transfer only through `under_key`.
#[cfg(test)]
mod storage_read_tests {
    use std::path::{Path, PathBuf};

    /// What the import sees under a key: nothing looked at on S3, else the object and whether it
    /// is the import's own — for npm its version document, for Maven its pin and its version's mark.
    #[tokio::test]
    async fn what_lies_under_a_key_is_looked_at_on_local_storage_only() {
        use super::layout::UnderKey;
        use super::under_key;
        use crate::registry_type::RegistryType;
        let root = tempfile::tempdir().unwrap();
        let storage = crate::storage::Storage::new_local(root.path().to_str().unwrap());
        let (jar, tgz) = ("maven/com/a/1.0/a-1.0.jar", "npm/a/tarballs/a-1.0.0.tgz");
        assert_eq!(
            under_key(&storage, RegistryType::Maven, false, jar, None).await,
            UnderKey::Nothing
        );
        storage.put(jar, b"jar").await.unwrap();
        storage.put(tgz, b"tgz").await.unwrap();
        assert_eq!(
            under_key(&storage, RegistryType::Maven, true, jar, None).await,
            UnderKey::NotLooked
        );
        assert_eq!(
            under_key(&storage, RegistryType::Maven, false, jar, None).await,
            UnderKey::Unrecorded
        );
        // A Maven artifact pinned to the digest the source advertises is the import's own once its
        // version is recorded as hosted: before, an upstream may have served the same bytes.
        use sha2::Digest;
        let digest = hex::encode(sha2::Sha256::digest(b"jar"));
        assert_eq!(
            under_key(&storage, RegistryType::Maven, false, jar, Some(&digest)).await,
            UnderKey::Unrecorded
        );
        crate::registry::maven_claim_imported(&storage, &tokio::sync::Mutex::new(()), jar)
            .await
            .unwrap();
        assert_eq!(
            under_key(&storage, RegistryType::Maven, false, jar, Some(&digest)).await,
            UnderKey::Recorded
        );
        let other = hex::encode(sha2::Sha256::digest(b"other"));
        assert_eq!(
            under_key(&storage, RegistryType::Maven, false, jar, Some(&other)).await,
            UnderKey::Unrecorded
        );
        assert_eq!(
            under_key(&storage, RegistryType::Npm, false, tgz, None).await,
            UnderKey::Unrecorded
        );
        storage
            .put("npm/a/versions/1.0.0.json", b"{}")
            .await
            .unwrap();
        assert_eq!(
            under_key(&storage, RegistryType::Npm, false, tgz, None).await,
            UnderKey::Recorded
        );
        assert_eq!(
            under_key(&storage, RegistryType::Npm, true, tgz, None).await,
            UnderKey::NotLooked
        );
    }

    /// The reads of [`crate::storage::Storage`] whose names nothing else in the import uses.
    /// `get` is also a map's and a client's: it counts when called on a `storage`.
    const READS: [&str; 8] = [
        "stat",
        "pin",
        "list",
        "list_internal",
        "list_with_meta",
        "get_verified",
        "get_reader",
        "get_range",
    ];

    /// Where the sources of the import read storage outside the items under `#[cfg(test)]`:
    /// `file: function` for each read.
    #[derive(Default)]
    struct Looks {
        file: String,
        function: Vec<String>,
        found: Vec<String>,
    }

    fn under_test(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|a| {
            a.path().is_ident("cfg")
                && matches!(&a.meta, syn::Meta::List(l)
                    if l.tokens.to_string().split_whitespace().collect::<String>() == "test")
        })
    }

    /// Whether `expr` names a storage: `storage`, `x.storage`, through `&` and parentheses.
    fn is_storage(expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Path(p) => p.path.is_ident("storage"),
            syn::Expr::Field(f) => matches!(&f.member, syn::Member::Named(m) if m == "storage"),
            syn::Expr::Reference(r) => is_storage(&r.expr),
            syn::Expr::Paren(p) => is_storage(&p.expr),
            _ => false,
        }
    }

    impl Looks {
        fn read(file: &str, text: &str) -> Vec<String> {
            let parsed = syn::parse_file(text).unwrap();
            let mut looks = Self {
                file: file.to_owned(),
                ..Self::default()
            };
            if !under_test(&parsed.attrs) {
                syn::visit::Visit::visit_file(&mut looks, &parsed);
            }
            looks.found
        }

        fn look(&mut self) {
            let function = self.function.last().cloned().unwrap_or_default();
            self.found.push(format!("{}: {function}", self.file));
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for Looks {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            let attrs: &[syn::Attribute] = match item {
                syn::Item::Mod(m) => &m.attrs,
                syn::Item::Fn(f) => &f.attrs,
                syn::Item::Impl(i) => &i.attrs,
                syn::Item::Trait(t) => &t.attrs,
                syn::Item::Const(c) => &c.attrs,
                syn::Item::Static(s) => &s.attrs,
                _ => &[],
            };
            if under_test(attrs) {
                return;
            }
            if let syn::Item::Fn(f) = item {
                self.function.push(f.sig.ident.to_string());
                syn::visit::visit_item(self, item);
                self.function.pop();
                return;
            }
            syn::visit::visit_item(self, item);
        }

        fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
            if under_test(&f.attrs) {
                return;
            }
            self.function.push(f.sig.ident.to_string());
            syn::visit::visit_impl_item_fn(self, f);
            self.function.pop();
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            let name = call.method.to_string();
            if READS.contains(&name.as_str()) || (name == "get" && is_storage(&call.receiver)) {
                self.look();
            }
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            // `Storage::stat(&storage, key)`, `Storage::get`, called or passed as a function.
            let names: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if let [.., ty, read] = names.as_slice() {
                if ty == "Storage" && (READS.contains(&read.as_str()) || read == "get") {
                    self.look();
                }
            }
            syn::visit::visit_expr_path(self, path);
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            // A call inside a macro's tokens is not parsed as an expression: a method call of a
            // read there counts as one.
            let tokens: Vec<String> = mac
                .tokens
                .to_string()
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            if tokens
                .windows(2)
                .any(|w| w[0] == "." && READS.contains(&w[1].as_str()))
                || tokens
                    .windows(3)
                    .any(|w| w[0] == "storage" && w[1] == "." && w[2] == "get")
            {
                self.look();
            }
        }
    }

    fn import_sources() -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut files = Vec::new();
        walk(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src/import"),
            &mut files,
        );
        files.sort();
        files
    }

    /// The import reads storage only through `under_key`: no other function of
    /// `src/import/` looks at a key, so no fast path decides without `layout::action`.
    #[test]
    fn the_import_looks_under_a_key_only_through_one_function() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/import");
        let mut found = Vec::new();
        for file in import_sources() {
            let name = file.strip_prefix(&root).unwrap().display().to_string();
            found.extend(Looks::read(&name, &std::fs::read_to_string(&file).unwrap()));
        }
        assert_eq!(
            found,
            [
                "mod.rs: under_key",
                "mod.rs: under_key",
                "mod.rs: under_key"
            ],
            "the storage reads of the import"
        );
    }

    /// Each way to stat a key elsewhere is found, in any spacing or over several lines; a stat
    /// in test code is not.
    #[test]
    fn every_way_to_look_elsewhere_is_found() {
        let fine = Looks::read(
            "x.rs",
            "fn f() {}\n#[cfg(test)]\nmod tests { async fn t(s: &S) { s.stat(\"k\").await; } }\n#[cfg(test)]\nasync fn g(s: &S) { s.stat(\"k\").await; }",
        );
        assert!(fine.is_empty(), "{fine:?}");
        // A map's or a client's `get` is no storage read.
        let other = Looks::read(
            "x.rs",
            "async fn f(http: &H, v: &V) { http.get(\"/api\").await; v.get(\"layout\"); }",
        );
        assert!(other.is_empty(), "{other:?}");
        let named = Looks::read("x.rs", "fn f(list: &L) { format!(\"{}\", list.len()); }");
        assert!(named.is_empty(), "{named:?}");
        for (bad, at) in [
            ("async fn f(s: &S) { if s.stat(&key).await.is_some() {} }", "x.rs: f"),
            ("async fn f(s: &S) {\n    s\n        .stat(\n            &key,\n        )\n        .await;\n}", "x.rs: f"),
            ("impl R { async fn m(&self) { self.storage.stat(k).await; } }", "x.rs: m"),
            ("async fn f(s: &S) { let g = async { Storage::stat(s, k).await }; }", "x.rs: f"),
            ("async fn f(s: &S) { let l = keys.iter().map(|k| s.stat(k)); }", "x.rs: f"),
            ("fn f() { look!(storage.stat(k)); }", "x.rs: f"),
            ("async fn f(s: &S) { if storage.get(&key).await.is_ok() {} }", "x.rs: f"),
            ("async fn f(r: &R) { r.storage.get(&key).await; }", "x.rs: f"),
            ("async fn f(s: &S) { s.list(\"npm/a/\").await; }", "x.rs: f"),
            ("async fn f(s: &S) { s.list_with_meta(p).await; }", "x.rs: f"),
            ("async fn f(s: &S) { Storage::get(s, k).await; }", "x.rs: f"),
            ("fn f() { look!(storage . get(k)); }", "x.rs: f"),
        ] {
            assert_eq!(Looks::read("x.rs", bad), [at], "{bad}");
        }
    }
}
