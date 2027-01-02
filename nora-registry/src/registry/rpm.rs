// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! RPM registry — hosted yum/dnf repositories with server-generated repodata.
//!
//! Implements:
//!   PUT    /rpm/{repo}/{*path}  — upload a .rpm (parses the header, regenerates repodata)
//!   GET    /rpm/{repo}/{*path}  — download a package or repodata file
//!   HEAD   /rpm/{repo}/{*path}  — existence/size check
//!   DELETE /rpm/{repo}/{*path}  — remove a package (regenerates repodata)
//!
//! Each `{repo}` is an independent repository: `repodata/repomd.xml` plus
//! sha256-named primary/filelists/other.xml.gz are regenerated on every
//! publish/delete from per-package metadata sidecars (parsed once at upload,
//! cargo-index style), so a rebuild never re-reads package payloads. Metadata
//! is unsigned — clients use `gpgcheck=0 repo_gpgcheck=0` (GPG signing is a
//! separate roadmap item, #128).

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::auth::{enforce_namespace_scope, NamespaceAuthority};
use crate::config::registry::RepoProxyEntry;
use crate::config::UpstreamAuth;
use crate::registry::repo_pin::{self, IndexFiles, Kept, RepoPath, Sha256Hex, UnclearIndex};
use crate::registry::{head_response, method_not_allowed, proxied_repo_conflict};
use crate::validation::validate_storage_key;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Router,
};
use flate2::write::GzEncoder;
use rpm::PackageMetadata;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::io::Write;

/// Dashboard index: group stored .rpm files by repository name.
pub const INDEX_PATTERN: (&str, &str) = ("rpm/", ".rpm");

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/rpm/{repo}/-/reindex", axum::routing::post(reindex))
        .route(
            "/rpm/{repo}/{*path}",
            get(download)
                .head(check_exists)
                .put(upload)
                .delete(delete_package)
                .fallback(|| async { method_not_allowed("GET, HEAD, PUT, DELETE") }),
        )
}

/// Sidecar prefix inside a repo. Not a valid RPM path component for clients
/// (uploads to it are rejected), so it can never collide with package files.
const META_DIR: &str = ".nora-meta";
const REPODATA: &str = "repodata";
pub(crate) const REPOMD: &str = "repodata/repomd.xml";
const REPOMD_SIGNATURE: &str = "repodata/repomd.xml.asc";

enum ProxiedFile {
    Package,
    Repomd,
    /// The sha256 its name begins with.
    HashedRepodata(Sha256Hex),
    Metadata,
}

impl ProxiedFile {
    fn of(path: &str) -> Self {
        let hashed = path
            .strip_prefix(&format!("{REPODATA}/"))
            .and_then(|name| name.split_once('-'))
            .filter(|(_, rest)| !rest.is_empty() && !rest.contains('/'))
            .and_then(|(hex, _)| Sha256Hex::parse(hex));
        let lower = path.to_ascii_lowercase();
        // A package is a package whatever its name: the size limit and the quarantine of the
        // package path hold for `repodata/<sha256>-x.rpm` too.
        if path == REPOMD {
            Self::Repomd
        } else if lower.ends_with(".rpm") || lower.ends_with(".drpm") {
            Self::Package
        } else if let Some(sha256) = hashed {
            Self::HashedRepodata(sha256)
        } else {
            Self::Metadata
        }
    }
}

enum ProxiedRequest<'a> {
    Live(&'a str),
    PinnedIndex(Sha256Hex),
    PinnedSignature,
}

impl<'a> ProxiedRequest<'a> {
    fn parse(path: &'a str) -> Option<Self> {
        Some(match RepoPath::parse(path)? {
            RepoPath::Live(path) => Self::Live(path),
            RepoPath::Pinned(digest, REPOMD) => Self::PinnedIndex(digest),
            RepoPath::Pinned(_, REPOMD_SIGNATURE) => Self::PinnedSignature,
            RepoPath::Pinned(_, rest) => Self::Live(rest),
        })
    }
}

fn package_key(repo: &str, path: &str) -> String {
    format!("rpm/{repo}/{path}")
}

fn sidecar_key(repo: &str, path: &str) -> String {
    format!("rpm/{repo}/{META_DIR}/{path}.json")
}

fn repomd_key(repo: &str) -> String {
    format!("rpm/{repo}/{REPODATA}/repomd.xml")
}

/// The publish lock of a repository: every upload, delete, reindex and index rebuild of it holds
/// it, and so does retention while it deletes a version of it.
pub(crate) fn repo_publish_lock_key(repo: &str) -> String {
    repomd_key(repo)
}

/// Validate the `{repo}` segment and the tail path of a package operation.
/// The storage-key wrapper re-validates centrally; this is edge defence with
/// format-specific rules (single-segment repo, `.rpm` suffix, reserved dirs).
fn validate_package_path(repo: &str, path: &str) -> Result<(), &'static str> {
    if repo.is_empty() || !repo.is_ascii() || repo.contains('/') || repo.starts_with('.') {
        return Err("Invalid repository name");
    }
    if !path.is_ascii() || path.contains("..") || path.contains('\0') || path.starts_with('/') {
        return Err("Invalid path");
    }
    let lower = path.to_ascii_lowercase();
    if !lower.ends_with(".rpm") {
        return Err("Only .rpm files can be published");
    }
    if path
        .split('/')
        .any(|seg| seg.is_empty() || seg.starts_with('.'))
    {
        return Err("Invalid path");
    }
    if path.starts_with(&format!("{REPODATA}/")) {
        return Err("repodata/ is server-generated");
    }
    Ok(())
}

// ============================================================================
// Package metadata sidecar (parsed once at upload, read back on regeneration)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DepRecord {
    name: String,
    /// createrepo_c flags string (EQ/LT/GT/LE/GE); `None` = unversioned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rel: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pre: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileRecord {
    path: String,
    /// "" = regular file, "dir", or "ghost" (matches repodata `type` attr).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChangelogRecord {
    author: String,
    date: u64,
    text: String,
}

/// Everything primary/filelists/other.xml need for one package. Written at
/// upload; a repodata rebuild only lists and reads these JSON sidecars.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PkgRecord {
    name: String,
    epoch: u32,
    version: String,
    release: String,
    arch: String,
    summary: String,
    description: String,
    packager: String,
    url: String,
    license: String,
    vendor: String,
    group: String,
    buildhost: String,
    sourcerpm: String,
    build_time: u64,
    file_time: u64,
    size_package: u64,
    size_installed: u64,
    header_start: u64,
    header_end: u64,
    /// Location href relative to the repo root (= the upload path).
    href: String,
    /// sha256 of the whole .rpm file (the repodata pkgid).
    pkgid: String,
    provides: Vec<DepRecord>,
    requires: Vec<DepRecord>,
    conflicts: Vec<DepRecord>,
    obsoletes: Vec<DepRecord>,
    files: Vec<FileRecord>,
    changelogs: Vec<ChangelogRecord>,
}

fn dep_records(deps: Vec<rpm::Dependency>, drop_rpmlib: bool) -> Vec<DepRecord> {
    let mut out: Vec<DepRecord> = Vec::new();
    for d in deps {
        if drop_rpmlib && d.name.starts_with("rpmlib(") {
            continue; // internal rpm capabilities; createrepo_c omits them too
        }
        let flags = flags_str(d.flags);
        let (epoch, ver, rel) = if flags.is_some() {
            let (e, v, r) = parse_evr(&d.version);
            (Some(e), Some(v), r)
        } else {
            (None, None, None)
        };
        let pre = d.flags.intersects(
            rpm::DependencyFlags::PREREQ
                | rpm::DependencyFlags::SCRIPT_PRE
                | rpm::DependencyFlags::SCRIPT_POST,
        );
        let rec = DepRecord {
            name: d.name,
            flags,
            epoch,
            ver,
            rel,
            pre,
        };
        // Exact duplicates are common (e.g. config(x) in provides twice).
        if !out.iter().any(|o| {
            o.name == rec.name && o.flags == rec.flags && o.ver == rec.ver && o.rel == rec.rel
        }) {
            out.push(rec);
        }
    }
    out
}

fn flags_str(flags: rpm::DependencyFlags) -> Option<String> {
    let cmp = flags
        & (rpm::DependencyFlags::LESS
            | rpm::DependencyFlags::GREATER
            | rpm::DependencyFlags::EQUAL);
    let s = if cmp == rpm::DependencyFlags::EQUAL {
        "EQ"
    } else if cmp == rpm::DependencyFlags::LESS {
        "LT"
    } else if cmp == rpm::DependencyFlags::GREATER {
        "GT"
    } else if cmp == rpm::DependencyFlags::LESS | rpm::DependencyFlags::EQUAL {
        "LE"
    } else if cmp == rpm::DependencyFlags::GREATER | rpm::DependencyFlags::EQUAL {
        "GE"
    } else {
        return None;
    };
    Some(s.to_string())
}

/// Split an EVR string (`[epoch:]version[-release]`) into its parts.
/// Epoch defaults to "0" per repodata convention.
fn parse_evr(evr: &str) -> (String, String, Option<String>) {
    let (epoch, rest) = match evr.split_once(':') {
        Some((e, r)) if e.chars().all(|c| c.is_ascii_digit()) && !e.is_empty() => {
            (e.to_string(), r)
        }
        _ => ("0".to_string(), evr),
    };
    match rest.rsplit_once('-') {
        Some((v, r)) => (epoch, v.to_string(), Some(r.to_string())),
        None => (epoch, rest.to_string(), None),
    }
}

/// A file belongs in primary.xml if dnf may need it for dependency solving
/// without fetching filelists (createrepo_c's `is_primary` rule).
fn is_primary_file(path: &str) -> bool {
    path.starts_with("/etc/") || path == "/usr/lib/sendmail" || path.contains("bin/")
}

/// rpm and createrepo_c tell a source package by its missing SOURCERPM tag: its header names the arch it was built on.
pub(crate) fn listed_arch<'a>(header_arch: &'a str, sourcerpm: &str) -> &'a str {
    if sourcerpm.is_empty() {
        "src"
    } else {
        header_arch
    }
}

fn extract_record(
    md: &PackageMetadata,
    body: &[u8],
    href: &str,
    file_time: u64,
    changelog_limit: usize,
) -> Result<PkgRecord, rpm::Error> {
    let offsets = md.get_package_segment_offsets();
    let files = md
        .get_file_entries()?
        .iter()
        .map(|f| {
            let kind = if f.flags().contains(rpm::FileFlags::GHOST) {
                "ghost"
            } else if f.file_type() == rpm::FileType::Dir {
                "dir"
            } else {
                ""
            };
            FileRecord {
                path: f.path().to_string_lossy().into_owned(),
                kind: kind.to_string(),
            }
        })
        .collect();

    // Newest-first in the header; keep the most recent N like createrepo_c.
    let mut changelogs: Vec<ChangelogRecord> = md
        .get_changelog_entries()
        .unwrap_or_default()
        .into_iter()
        .map(|c| ChangelogRecord {
            author: c.name,
            date: c.timestamp,
            text: c.description,
        })
        .collect();
    changelogs.sort_by_key(|c| c.date);
    if changelogs.len() > changelog_limit {
        changelogs.drain(..changelogs.len() - changelog_limit);
    }

    Ok(PkgRecord {
        name: md.get_name()?.to_string(),
        epoch: md.get_epoch().unwrap_or(0),
        version: md.get_version()?.to_string(),
        release: md.get_release()?.to_string(),
        arch: md.get_arch().unwrap_or("noarch").to_string(),
        summary: md.get_summary().unwrap_or_default().to_string(),
        description: md.get_description().unwrap_or_default().to_string(),
        packager: md.get_packager().unwrap_or_default().to_string(),
        url: md.get_url().unwrap_or_default().to_string(),
        license: md.get_license().unwrap_or_default().to_string(),
        vendor: md.get_vendor().unwrap_or_default().to_string(),
        group: md.get_group().unwrap_or_default().to_string(),
        buildhost: md.get_build_host().unwrap_or_default().to_string(),
        sourcerpm: md.get_source_rpm().unwrap_or_default().to_string(),
        build_time: md.get_build_time().unwrap_or(0),
        file_time,
        size_package: body.len() as u64,
        size_installed: md.get_installed_size().unwrap_or(0),
        header_start: offsets.header,
        header_end: offsets.payload,
        href: href.to_string(),
        pkgid: hex::encode(sha2::Sha256::digest(body)),
        provides: dep_records(md.get_provides().unwrap_or_default(), false),
        requires: dep_records(md.get_requires().unwrap_or_default(), true),
        conflicts: dep_records(md.get_conflicts().unwrap_or_default(), false),
        obsoletes: dep_records(md.get_obsoletes().unwrap_or_default(), false),
        files,
        changelogs,
    })
}

// ============================================================================
// Repodata XML generation
// ============================================================================

/// Escape XML entities and drop characters outside the XML 1.0 `Char`
/// production (C0 controls except \t \n \r, and U+FFFE/U+FFFF). Those are
/// forbidden even as character references — libxml2 (what dnf uses) rejects
/// the whole document if one appears, so an RPM with a stray control byte in
/// a header string would brick its repo's metadata (#826).
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t'
            | '\n'
            | '\r'
            | '\u{20}'..='\u{D7FF}'
            | '\u{E000}'..='\u{FFFD}'
            | '\u{10000}'..='\u{10FFFF}' => out.push(c),
            _ => {} // XML-illegal — dropped
        }
    }
    out
}

fn dep_entry_xml(out: &mut String, tag: &str, deps: &[DepRecord]) {
    if deps.is_empty() {
        return;
    }
    out.push_str(&format!("    <rpm:{tag}>\n"));
    for d in deps {
        out.push_str(&format!(
            "      <rpm:entry name=\"{}\"",
            xml_escape(&d.name)
        ));
        if let Some(ref f) = d.flags {
            out.push_str(&format!(" flags=\"{f}\""));
            out.push_str(&format!(
                " epoch=\"{}\"",
                xml_escape(d.epoch.as_deref().unwrap_or("0"))
            ));
            if let Some(ref v) = d.ver {
                out.push_str(&format!(" ver=\"{}\"", xml_escape(v)));
            }
            if let Some(ref r) = d.rel {
                out.push_str(&format!(" rel=\"{}\"", xml_escape(r)));
            }
        }
        if d.pre {
            out.push_str(" pre=\"1\"");
        }
        out.push_str("/>\n");
    }
    out.push_str(&format!("    </rpm:{tag}>\n"));
}

fn generate_primary_xml(pkgs: &[PkgRecord]) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"{}\">\n",
        pkgs.len()
    );
    for p in pkgs {
        out.push_str("<package type=\"rpm\">\n");
        out.push_str(&format!("  <name>{}</name>\n", xml_escape(&p.name)));
        out.push_str(&format!("  <arch>{}</arch>\n", xml_escape(&p.arch)));
        out.push_str(&format!(
            "  <version epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\n",
            p.epoch,
            xml_escape(&p.version),
            xml_escape(&p.release)
        ));
        out.push_str(&format!(
            "  <checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>\n",
            p.pkgid
        ));
        out.push_str(&format!(
            "  <summary>{}</summary>\n",
            xml_escape(&p.summary)
        ));
        out.push_str(&format!(
            "  <description>{}</description>\n",
            xml_escape(&p.description)
        ));
        out.push_str(&format!(
            "  <packager>{}</packager>\n",
            xml_escape(&p.packager)
        ));
        out.push_str(&format!("  <url>{}</url>\n", xml_escape(&p.url)));
        out.push_str(&format!(
            "  <time file=\"{}\" build=\"{}\"/>\n",
            p.file_time, p.build_time
        ));
        out.push_str(&format!(
            "  <size package=\"{}\" installed=\"{}\" archive=\"{}\"/>\n",
            p.size_package, p.size_installed, p.size_installed
        ));
        out.push_str(&format!("  <location href=\"{}\"/>\n", xml_escape(&p.href)));
        out.push_str("  <format>\n");
        out.push_str(&format!(
            "    <rpm:license>{}</rpm:license>\n",
            xml_escape(&p.license)
        ));
        out.push_str(&format!(
            "    <rpm:vendor>{}</rpm:vendor>\n",
            xml_escape(&p.vendor)
        ));
        out.push_str(&format!(
            "    <rpm:group>{}</rpm:group>\n",
            xml_escape(&p.group)
        ));
        out.push_str(&format!(
            "    <rpm:buildhost>{}</rpm:buildhost>\n",
            xml_escape(&p.buildhost)
        ));
        out.push_str(&format!(
            "    <rpm:sourcerpm>{}</rpm:sourcerpm>\n",
            xml_escape(&p.sourcerpm)
        ));
        out.push_str(&format!(
            "    <rpm:header-range start=\"{}\" end=\"{}\"/>\n",
            p.header_start, p.header_end
        ));
        dep_entry_xml(&mut out, "provides", &p.provides);
        dep_entry_xml(&mut out, "requires", &p.requires);
        dep_entry_xml(&mut out, "conflicts", &p.conflicts);
        dep_entry_xml(&mut out, "obsoletes", &p.obsoletes);
        for f in p.files.iter().filter(|f| is_primary_file(&f.path)) {
            if f.kind.is_empty() {
                out.push_str(&format!("    <file>{}</file>\n", xml_escape(&f.path)));
            } else {
                out.push_str(&format!(
                    "    <file type=\"{}\">{}</file>\n",
                    f.kind,
                    xml_escape(&f.path)
                ));
            }
        }
        out.push_str("  </format>\n</package>\n");
    }
    out.push_str("</metadata>\n");
    out
}

fn generate_filelists_xml(pkgs: &[PkgRecord]) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<filelists xmlns=\"http://linux.duke.edu/metadata/filelists\" packages=\"{}\">\n",
        pkgs.len()
    );
    for p in pkgs {
        out.push_str(&format!(
            "<package pkgid=\"{}\" name=\"{}\" arch=\"{}\">\n  <version epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\n",
            p.pkgid,
            xml_escape(&p.name),
            xml_escape(&p.arch),
            p.epoch,
            xml_escape(&p.version),
            xml_escape(&p.release)
        ));
        for f in &p.files {
            if f.kind.is_empty() {
                out.push_str(&format!("  <file>{}</file>\n", xml_escape(&f.path)));
            } else {
                out.push_str(&format!(
                    "  <file type=\"{}\">{}</file>\n",
                    f.kind,
                    xml_escape(&f.path)
                ));
            }
        }
        out.push_str("</package>\n");
    }
    out.push_str("</filelists>\n");
    out
}

fn generate_other_xml(pkgs: &[PkgRecord]) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<otherdata xmlns=\"http://linux.duke.edu/metadata/other\" packages=\"{}\">\n",
        pkgs.len()
    );
    for p in pkgs {
        out.push_str(&format!(
            "<package pkgid=\"{}\" name=\"{}\" arch=\"{}\">\n  <version epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\n",
            p.pkgid,
            xml_escape(&p.name),
            xml_escape(&p.arch),
            p.epoch,
            xml_escape(&p.version),
            xml_escape(&p.release)
        ));
        for c in &p.changelogs {
            out.push_str(&format!(
                "  <changelog author=\"{}\" date=\"{}\">{}</changelog>\n",
                xml_escape(&c.author),
                c.date,
                xml_escape(&c.text)
            ));
        }
        out.push_str("</package>\n");
    }
    out.push_str("</otherdata>\n");
    out
}

struct RepodataFile {
    kind: &'static str,
    href: String,
    checksum: String,
    open_checksum: String,
    size: usize,
    open_size: usize,
    gz: Vec<u8>,
}

fn build_repodata_file(kind: &'static str, xml: &str) -> Result<RepodataFile, std::io::Error> {
    let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(xml.as_bytes())?;
    let gz = enc.finish()?;
    let checksum = hex::encode(sha2::Sha256::digest(&gz));
    Ok(RepodataFile {
        kind,
        href: format!("{REPODATA}/{checksum}-{kind}.xml.gz"),
        checksum,
        open_checksum: hex::encode(sha2::Sha256::digest(xml.as_bytes())),
        size: gz.len(),
        open_size: xml.len(),
        gz,
    })
}

fn generate_repomd_xml(files: &[RepodataFile], revision: u64) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n  <revision>{revision}</revision>\n"
    );
    for f in files {
        out.push_str(&format!(
            r#"  <data type="{kind}">
    <checksum type="sha256">{checksum}</checksum>
    <open-checksum type="sha256">{open_checksum}</open-checksum>
    <location href="{href}"/>
    <timestamp>{revision}</timestamp>
    <size>{size}</size>
    <open-size>{open_size}</open-size>
  </data>
"#,
            kind = f.kind,
            checksum = f.checksum,
            open_checksum = f.open_checksum,
            href = f.href,
            size = f.size,
            open_size = f.open_size,
        ));
    }
    out.push_str("</repomd>\n");
    out
}

/// Rebuild the full repodata for `repo` from metadata sidecars. Caller must
/// hold the repo's publish lock. Fail-closed: any error aborts the rebuild
/// (and the surrounding publish) rather than writing a truncated repo —
/// same contract as the cargo index (`regenerate_cargo_index`).
/// AppState-free so callers outside the request path (reindex, and later
/// retention / key-rotation sweeps) can rebuild a repo with just storage and
/// the signer.
pub(crate) async fn regenerate_repodata(
    storage: &crate::Storage,
    signer: Option<&crate::signing::RepoSigner>,
    repo: &str,
) -> Result<(), String> {
    let meta_prefix = format!("rpm/{repo}/{META_DIR}/");
    let mut pkgs: Vec<PkgRecord> = super::read_json_sidecars(storage, &meta_prefix).await?;
    for p in &mut pkgs {
        p.arch = listed_arch(&p.arch, &p.sourcerpm).to_string();
    }
    // Deterministic output: same package set → byte-identical repodata.
    pkgs.sort_by(|a, b| {
        (&a.name, a.epoch, &a.version, &a.release, &a.arch)
            .cmp(&(&b.name, b.epoch, &b.version, &b.release, &b.arch))
    });

    let files = [
        build_repodata_file("primary", &generate_primary_xml(&pkgs)),
        build_repodata_file("filelists", &generate_filelists_xml(&pkgs)),
        build_repodata_file("other", &generate_other_xml(&pkgs)),
    ];
    let mut built = Vec::with_capacity(3);
    for f in files {
        built.push(f.map_err(|e| format!("gzip repodata: {e}"))?);
    }

    let revision = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    for f in &built {
        storage
            .put(&format!("rpm/{repo}/{}", f.href), &f.gz)
            .await
            .map_err(|e| format!("write {}: {e}", f.href))?;
    }
    // repomd.xml last — it references the files above, so a reader never sees
    // a repomd pointing at data that has not been written yet.
    let repomd = generate_repomd_xml(&built, revision);
    storage
        .put(&repomd_key(repo), repomd.as_bytes())
        .await
        .map_err(|e| format!("write repomd.xml: {e}"))?;

    // Signature written AFTER repomd.xml so a reader never sees a signature
    // for bytes that are not there yet. The converse window exists — a reader
    // between the two puts sees new repomd with the previous signature — and
    // resolves on client retry, same transient class as the hashed-blob
    // window above. Fail-closed like the rest of the rebuild: a repo that
    // claims to be signed must never publish an unsigned or stale-signed
    // repomd (#128).
    let asc_key = format!("{}.asc", repomd_key(repo));
    match signer {
        Some(signer) => {
            let asc = signer.sign_detached(repomd.as_bytes())?;
            storage
                .put(&asc_key, asc.as_bytes())
                .await
                .map_err(|e| format!("write repomd.xml.asc: {e}"))?;
        }
        None => {
            // Signing turned off after having been on: a stale signature that
            // no longer matches repomd.xml would hard-fail repo_gpgcheck.
            if storage.stat(&asc_key).await.is_some() {
                storage
                    .delete(&asc_key)
                    .await
                    .map_err(|e| format!("delete stale repomd.xml.asc: {e}"))?;
            }
        }
    }

    // Drop repodata generations no longer referenced by repomd.xml. A client
    // that fetched the old repomd in the regeneration window gets a 404 on the
    // old blobs and re-fetches repomd — dnf handles this (same behaviour as
    // createrepo_c without --retain-old-md).
    let current: std::collections::HashSet<String> = built
        .iter()
        .map(|f| format!("rpm/{repo}/{}", f.href))
        .collect();
    if let Ok(existing) = super::keys_as_read(storage, &format!("rpm/{repo}/{REPODATA}/")).await {
        for key in existing {
            if key.ends_with("repomd.xml")
                || key.ends_with("repomd.xml.asc")
                || current.contains(&key)
            {
                continue;
            }
            if let Err(e) = storage.delete(&key).await {
                tracing::warn!(key = %key, error = %e, "rpm: failed to prune stale repodata");
            }
        }
    }
    Ok(())
}

// ============================================================================
// Handlers
// ============================================================================

async fn upload(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
    body: Bytes,
) -> Response {
    if !state.config.rpm.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if state.config.rpm.proxies.contains_key(&repo) {
        return proxied_repo_conflict();
    }
    if let Err(msg) = validate_package_path(&repo, &path) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    // Enforce OIDC namespace_scope on the repository name (#583).
    if enforce_namespace_scope(&authority, &repo).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if body.len() as u64 > state.config.rpm.max_file_size {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "File too large. Max size: {} bytes",
                state.config.rpm.max_file_size
            ),
        )
            .into_response();
    }

    let md = match PackageMetadata::parse(&mut &body[..]) {
        Ok(md) => md,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("Not a valid RPM: {e}")).into_response()
        }
    };
    let file_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = match extract_record(
        &md,
        &body,
        &path,
        file_time,
        state.config.rpm.changelog_limit,
    ) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("RPM header missing required tags: {e}"),
            )
                .into_response()
        }
    };
    let sidecar = match serde_json::to_vec(&record) {
        Ok(j) => j,
        Err(e) => {
            tracing::error!(error = %e, "rpm: failed to serialize package record");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let key = package_key(&repo, &path);
    if validate_storage_key(&key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Serialize publishes/deletes per repo: the repodata rebuild is a
    // list-read-generate-write cycle over the whole repo (same TOCTOU
    // rationale as the maven-metadata.xml lock).
    let lock = state.publish_lock(&repo_publish_lock_key(&repo));
    let _guard = lock.lock().await;

    if let Err(e) = state.storage.put(&key, &body).await {
        tracing::error!(error = %e, key = %key, "rpm: failed to store package");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if let Err(e) = state
        .storage
        .put(&sidecar_key(&repo, &path), &sidecar)
        .await
    {
        tracing::error!(error = %e, key = %key, "rpm: failed to store metadata sidecar");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if let Err(e) = regenerate_repodata(&state.storage, state.signer.as_deref(), &repo).await {
        tracing::error!(repo = %repo, error = %e, "rpm: repodata regeneration failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Package stored but repodata regeneration failed",
        )
            .into_response();
    }

    let nevra = format!(
        "{}-{}-{}.{}",
        record.name, record.version, record.release, record.arch
    );
    state.metrics.record_upload("rpm");
    state.audit.log(AuditEntry::new(
        "push",
        crate::auth::audit_actor(&user),
        &nevra,
        "rpm",
        "",
    ));
    state.activity.push(ActivityEntry::new(
        ActionType::Push,
        format!("{repo}/{nevra}"),
        crate::registry_type::RegistryType::Rpm,
        "LOCAL",
    ));
    state.repo_index.invalidate("rpm");

    StatusCode::CREATED.into_response()
}

async fn proxied_get(state: &AppState, repo: &str, entry: &RepoProxyEntry, path: &str) -> Response {
    let Some(file) = proxy_file(state, repo, entry, path) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let asked = std::time::Instant::now();
    match ProxiedFile::of(path) {
        ProxiedFile::Package => file.package(state.config.rpm.max_file_size).await,
        ProxiedFile::Repomd => match file.served_metadata(state.config.rpm.metadata_ttl).await {
            Ok(served) => {
                repo_pin::keep(
                    state,
                    |digest| Kept::rpm(repo, digest),
                    served,
                    content_type(path),
                    asked,
                )
                .await
            }
            Err(response) => response,
        },
        ProxiedFile::HashedRepodata(sha256) => file.hashed_metadata(&sha256).await,
        ProxiedFile::Metadata => file.metadata(state.config.rpm.metadata_ttl).await,
    }
}

fn proxy_file<'a>(
    state: &'a AppState,
    repo: &str,
    entry: &'a RepoProxyEntry,
    path: &str,
) -> Option<crate::registry::RepoProxyFile<'a>> {
    let key = package_key(repo, path);
    if !crate::registry::rpm_upstream_path_ok(path)
        || validate_storage_key(&key).is_err()
        || path.starts_with(META_DIR)
    {
        return None;
    }
    Some(crate::registry::RepoProxyFile {
        state,
        registry: "rpm",
        rt: crate::registry_type::RegistryType::Rpm,
        display: format!("{repo}/{path}"),
        key,
        url: format!("{}/{}", entry.url().trim_end_matches('/'), path),
        auth: entry.auth().map(UpstreamAuth::Basic),
        timeout_secs: state.config.rpm.proxy_timeout,
        content_type: content_type(path),
        rate_limited_upstream: state.config.rpm.upstream_429_retryable.then(|| entry.url()),
    })
}

/// Why a kept `repomd.xml` cannot be served as a pin.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UnservablePin {
    #[error("the index is not well-formed XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("an element has a malformed attribute: {0}")]
    Attribute(#[from] quick_xml::events::attributes::AttrError),
    #[error("a location href is not UTF-8: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error("a location href has a reference that cannot be read: {0}")]
    Escape(#[from] quick_xml::escape::EscapeError),
    #[error("{0}")]
    Shape(&'static str),
}

/// A file a kept `repomd.xml` names, and the sha256 the index gives it; the one its name begins
/// with when the index gives none (an older `sha`, a `sha512`).
struct Named {
    href: String,
    sha256: Option<Sha256Hex>,
}

/// The files a kept `repomd.xml` names, when each is a metadata file under `repodata/`; else why not.
///
/// The index is read as XML: a `<location>` written with single quotes, spaces around `=`, a
/// namespace prefix or a character reference names a file all the same, and a pin that missed it
/// would answer 200 for a state it does not hold. An index that is not one well-formed document
/// with a `repomd` root, an `xml:base` on any element, or a `<location>` with no `href` cannot be
/// served as a pin.
///
/// Only metadata under `repodata/` is filled: it is what an index names, and proxy-cache eviction
/// leaves it, so what the fill found stored is still stored when the pin answers. A package would
/// come in here past the size limit and the quarantine of the package path.
fn pinned_repodata(index: &[u8]) -> Result<Vec<Named>, UnservablePin> {
    use quick_xml::events::Event;
    use UnservablePin::Shape;
    let mut reader = quick_xml::Reader::from_reader(index);
    reader.config_mut().check_end_names = true;
    let (mut depth, mut roots) = (0usize, 0usize);
    let mut files: Vec<Named> = Vec::new();
    // The files of the `<data>` being read start here, and this is its checksum.
    let (mut data, mut checksum) = (0usize, None::<String>);
    let mut in_checksum = false;
    loop {
        let (element, empty) = match reader.read_event()? {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(e) => {
                depth = depth.saturating_sub(1);
                in_checksum = false;
                if e.local_name().as_ref() == b"data" {
                    if let Some(hex) = checksum.take() {
                        let sha256 = Sha256Hex::parse(&hex.trim().to_ascii_lowercase())
                            .ok_or(Shape("a sha256 checksum is not 64 hex digits"))?;
                        for file in &mut files[data..] {
                            file.sha256 = Some(sha256.clone());
                        }
                    }
                }
                continue;
            }
            Event::Text(text) if in_checksum => {
                checksum
                    .get_or_insert_default()
                    .push_str(std::str::from_utf8(&text)?);
                continue;
            }
            // An empty body or an error page is no index, even if its sha256 was kept.
            Event::Text(text) if depth == 0 => {
                if !text.iter().all(u8::is_ascii_whitespace) {
                    return Err(Shape("text outside the root element"));
                }
                continue;
            }
            Event::CData(_) | Event::GeneralRef(_) if depth == 0 => {
                return Err(Shape("text outside the root element"))
            }
            Event::DocType(_) => return Err(Shape("the index has a document type declaration")),
            Event::Eof if depth == 0 && roots == 1 => break,
            Event::Eof => return Err(Shape("the index is not one complete XML document")),
            _ => continue,
        };
        if depth == 0 {
            roots += 1;
            if roots > 1 || element.local_name().as_ref() != b"repomd" {
                return Err(Shape("the index has no single repomd root element"));
            }
        }
        if !empty {
            depth += 1;
        }
        let location = element.local_name().as_ref() == b"location";
        if element.local_name().as_ref() == b"data" {
            (data, checksum) = (files.len(), None);
        }
        let of_data = element.local_name().as_ref() == b"checksum";
        let mut href = None;
        for attr in element.attributes().with_checks(true) {
            let attr = attr?;
            match attr.key.as_ref() {
                // `xml:base` on any element changes what a `href` below it resolves to.
                b"xml:base" => return Err(Shape("an element has an xml:base")),
                b"href" if location => {
                    let raw = std::str::from_utf8(&attr.value)?;
                    href = Some(quick_xml::escape::unescape(raw)?.into_owned());
                }
                b"type" if of_data && !empty => {
                    in_checksum = attr.value.as_ref() == b"sha256";
                }
                _ => {}
            }
        }
        if !location {
            continue;
        }
        let href = href.ok_or(Shape("a location has no href"))?;
        let sha256 = match ProxiedFile::of(&href) {
            _ if !href.starts_with(&format!("{REPODATA}/")) => None,
            ProxiedFile::HashedRepodata(sha256) => Some(Some(sha256)),
            ProxiedFile::Metadata => Some(None),
            ProxiedFile::Package | ProxiedFile::Repomd => None,
        }
        .ok_or(Shape("a location names no metadata file under repodata/"))?;
        files.push(Named { href, sha256 });
    }
    Ok(files)
}

/// The files a `repomd.xml` of `repo` names, as storage keys, for the removal of those no index
/// names any more: what cannot be told for certain is an error.
pub(crate) fn index_files(repo: &str, index: &[u8]) -> Result<IndexFiles, UnclearIndex> {
    use UnclearIndex::Shape;
    let mut files = IndexFiles::default();
    let mut sha256_of = std::collections::BTreeMap::new();
    for Named { href, sha256 } in pinned_repodata(index)? {
        // Another spelling of a name would be held under a key no request reads.
        if href.contains('%') || href.split('/').any(|s| matches!(s, "" | "." | "..")) {
            return Err(Shape(format!(
                "the name {href} can be written in another way"
            )));
        }
        let key = package_key(repo, &href);
        if let ProxiedFile::HashedRepodata(named) = ProxiedFile::of(&href) {
            let listed = sha256.unwrap_or(named);
            if sha256_of
                .insert(href.clone(), listed.clone())
                .is_some_and(|other| other != listed)
            {
                return Err(Shape(format!("{href} is listed with two different sha256")));
            }
            files.removable.insert(key.clone());
        }
        files.held.insert(key);
    }
    Ok(files)
}

async fn pinned_index(
    state: &AppState,
    repo: &str,
    entry: &RepoProxyEntry,
    digest: &Sha256Hex,
) -> Response {
    let body = match repo_pin::read_kept(state, &Kept::rpm(repo, digest)).await {
        Ok(Some(body)) => body,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(response) => return response,
    };
    let named = match pinned_repodata(&body) {
        Ok(named) => named,
        Err(why) => {
            tracing::warn!(repo = %repo, digest = %digest, reason = %why, "rpm: a kept repomd.xml cannot be served as a pin");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let mut files = Vec::with_capacity(named.len());
    for Named { href, sha256 } in &named {
        let Some(file) = proxy_file(state, repo, entry, href) else {
            tracing::warn!(repo = %repo, href = %href, "rpm: pinned repomd.xml names a path that is not proxied");
            return StatusCode::BAD_GATEWAY.into_response();
        };
        files.push((file, sha256));
    }
    for (file, sha256) in files {
        if state.storage.stat(&file.key).await.is_none() {
            if let Err(response) = file.store(sha256.as_ref()).await {
                return response;
            }
        }
    }
    repo_pin::immutable_response(content_type(REPOMD), body)
}

async fn download(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((repo, path)): Path<(String, String)>,
) -> Response {
    if !state.config.rpm.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(entry) = state.config.rpm.proxies.get(&repo) {
        return match ProxiedRequest::parse(&path) {
            Some(ProxiedRequest::Live(path)) => proxied_get(&state, &repo, entry, path).await,
            Some(ProxiedRequest::PinnedIndex(digest)) => {
                pinned_index(&state, &repo, entry, &digest).await
            }
            Some(ProxiedRequest::PinnedSignature) => StatusCode::NOT_FOUND.into_response(),
            None => StatusCode::BAD_REQUEST.into_response(),
        };
    }
    if path == format!("{REPODATA}/repomd.xml.key") {
        return match &state.signer {
            Some(signer) => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/pgp-keys")],
                signer.public_key_armored().to_string(),
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let key = package_key(&repo, &path);
    if validate_storage_key(&key).is_err() || path.starts_with(META_DIR) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Range applies to package payloads only — repodata/ is regenerated on every
    // publish, so a resumed range could splice two generations.
    let is_package = {
        let lower = path.to_ascii_lowercase();
        lower.ends_with(".rpm") || lower.ends_with(".drpm")
    };

    // 206 Partial Content, or 416 when the client asks past the end, straight from
    // the backend's ranged read — a resumed dnf download transfers only the bytes
    // it is missing. A partial body cannot be rehashed, so this path skips the pin
    // check `get_verified` does below and relies on the client's own checksum
    // (primary.xml records one) — the docker #657 precedent.
    if is_package {
        if let Some(meta) = state.storage.stat(&key).await {
            if let Some(response) = crate::registry::range::range_response(
                &state.storage,
                &[&key],
                &headers,
                meta.size,
                content_type(&path),
                &[],
            )
            .await
            {
                if response.status() == StatusCode::PARTIAL_CONTENT {
                    state.metrics.record_download("rpm");
                }
                return response;
            }
        }
    }

    match state.storage.get_verified(&key).await {
        Ok(outcome) => {
            state.metrics.record_download("rpm");
            state.activity.push(ActivityEntry::new(
                ActionType::Pull,
                format!("{repo}/{path}"),
                crate::registry_type::RegistryType::Rpm,
                "LOCAL",
            ));
            use nora_registry::verified::{verified_body, GateOutcome};
            let data = match outcome {
                GateOutcome::Verified(blob) => verified_body(blob),
                GateOutcome::Unpinned(blob) => blob.into_inner(),
            };
            let mut builder = axum::http::Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, content_type(&path));
            if is_package {
                builder = builder.header(header::ACCEPT_RANGES, "bytes");
            }
            // repomd.xml is rewritten in place on every publish — clients must
            // revalidate it. Hashed repodata blobs and .rpm files are immutable.
            if path == format!("{REPODATA}/repomd.xml") {
                builder = builder.header(header::CACHE_CONTROL, "no-cache");
            }
            builder
                .body(axum::body::Body::from(data))
                .expect("valid response")
                .into_response()
        }
        Err(crate::storage::StorageError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, key = %key, "rpm: failed to read artifact");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn check_exists(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
) -> Response {
    if !state.config.rpm.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = if state.config.rpm.proxies.contains_key(&repo) {
        match ProxiedRequest::parse(&path) {
            Some(ProxiedRequest::Live(path)) => path,
            Some(ProxiedRequest::PinnedIndex(digest)) => {
                let kept = Kept::rpm(&repo, &digest);
                return repo_pin::head_kept(&state, &kept, content_type(REPOMD)).await;
            }
            Some(ProxiedRequest::PinnedSignature) => return StatusCode::NOT_FOUND.into_response(),
            None => return StatusCode::BAD_REQUEST.into_response(),
        }
    } else {
        path.as_str()
    };
    // A package of a proxied repo under an active quarantine: the decision GET takes on a cache
    // hit, on the same checked path and verified bytes (#1368). Otherwise — quarantine off,
    // mutable path, hosted repo — HEAD answers from `stat` as it always did.
    if state.config.rpm.proxies.contains_key(&repo) {
        let policy = crate::registry::repo_quarantine_policy(&state, "rpm");
        if matches!(ProxiedFile::of(path), ProxiedFile::Package)
            && policy.0 != crate::digest_quarantine::QuarantineMode::Off
        {
            if !crate::registry::rpm_upstream_path_ok(path) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let key = package_key(&repo, path);
            if validate_storage_key(&key).is_err() || path.starts_with(META_DIR) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            return crate::registry::repo_proxy_head(
                &state,
                "rpm",
                &key,
                &policy,
                content_type(path),
            )
            .await;
        }
    }
    let key = package_key(&repo, path);
    if validate_storage_key(&key).is_err() || path.starts_with(META_DIR) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let stored = state.storage.stat(&key).await;
    head_response(stored.map(|meta| meta.size), content_type(path))
}

async fn delete_package(
    State(state): State<AppState>,
    Path((repo, path)): Path<(String, String)>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
) -> Response {
    if !state.config.rpm.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if state.config.rpm.proxies.contains_key(&repo) {
        return proxied_repo_conflict();
    }
    if let Err(msg) = validate_package_path(&repo, &path) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    if enforce_namespace_scope(&authority, &repo).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let key = package_key(&repo, &path);
    if validate_storage_key(&key).is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let lock = state.publish_lock(&repo_publish_lock_key(&repo));
    let _guard = lock.lock().await;

    match state.storage.delete(&key).await {
        Ok(()) => {}
        Err(crate::storage::StorageError::NotFound) => {
            return StatusCode::NOT_FOUND.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, key = %key, "rpm: failed to delete package");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    if let Err(e) = state.storage.delete(&sidecar_key(&repo, &path)).await {
        tracing::warn!(error = %e, key = %key, "rpm: failed to delete metadata sidecar");
    }
    if let Err(e) = regenerate_repodata(&state.storage, state.signer.as_deref(), &repo).await {
        tracing::error!(repo = %repo, error = %e, "rpm: repodata regeneration failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Package deleted but repodata regeneration failed",
        )
            .into_response();
    }

    state.audit.log(AuditEntry::new(
        "delete",
        crate::auth::audit_actor(&user),
        &path,
        "rpm",
        "",
    ));
    state.repo_index.invalidate("rpm");
    StatusCode::NO_CONTENT.into_response()
}

/// Reconcile a repository with what is actually in storage, then rebuild
/// (and re-sign) its repodata. Heals out-of-band changes the publish path
/// never saw: packages deleted directly from storage (their stale sidecars
/// are dropped) and packages added directly to storage (parsed, sidecar
/// created). Also the re-sign hook after a signing-key change. Runs under
/// the repo publish lock, like every rebuild.
async fn reindex(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
) -> Response {
    if !state.config.rpm.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if repo.is_empty() || !repo.is_ascii() || repo.contains('/') || repo.starts_with('.') {
        return (StatusCode::BAD_REQUEST, "Invalid repository name").into_response();
    }
    if state.config.rpm.proxies.contains_key(&repo) {
        return proxied_repo_conflict();
    }
    if enforce_namespace_scope(&authority, &repo).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }

    let lock = state.publish_lock(&repo_publish_lock_key(&repo));
    let _guard = lock.lock().await;

    let prefix = format!("rpm/{repo}/");
    let keys = match super::keys_as_read(&state.storage, &prefix).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e.operator_detail(), repo = %repo, "rpm reindex: list failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    if keys.is_empty() {
        return (StatusCode::NOT_FOUND, "No such repository").into_response();
    }

    let meta_prefix = format!("rpm/{repo}/{META_DIR}/");
    let mut packages: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut sidecars: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for key in &keys {
        if let Some(rest) = key.strip_prefix(&meta_prefix) {
            if let Some(pkg) = rest.strip_suffix(".json") {
                sidecars.insert(pkg.to_string());
            }
        } else if let Some(rest) = key.strip_prefix(&prefix) {
            if rest.to_ascii_lowercase().ends_with(".rpm") && !rest.starts_with(REPODATA) {
                packages.insert(rest.to_string());
            }
        }
    }

    // Drop sidecars whose package is gone (deleted out-of-band).
    let mut orphans_removed = 0usize;
    for stale in sidecars.difference(&packages) {
        match state.storage.delete(&sidecar_key(&repo, stale)).await {
            Ok(()) => orphans_removed += 1,
            Err(e) => {
                tracing::error!(error = %e, repo = %repo, pkg = %stale, "rpm reindex: orphan sidecar delete failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }

    // Parse packages that have no sidecar (added out-of-band). The package is
    // read fully once — header for the fields, whole body for the pkgid.
    let mut sidecars_created = 0usize;
    for missing in packages.difference(&sidecars) {
        let body = match state.storage.get(&package_key(&repo, missing)).await {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(error = %e, repo = %repo, pkg = %missing, "rpm reindex: package read failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        let md = match PackageMetadata::parse(&mut &body[..]) {
            Ok(md) => md,
            Err(e) => {
                tracing::error!(error = %e, repo = %repo, pkg = %missing, "rpm reindex: not a valid RPM — refusing to index");
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("{missing} is not a valid RPM: {e}"),
                )
                    .into_response();
            }
        };
        let file_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let record = match extract_record(
            &md,
            &body,
            missing,
            file_time,
            state.config.rpm.changelog_limit,
        ) {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("{missing}: RPM header missing required tags: {e}"),
                )
                    .into_response()
            }
        };
        let json = match serde_json::to_vec(&record) {
            Ok(j) => j,
            Err(e) => {
                tracing::error!(error = %e, "rpm reindex: sidecar serialize failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        if let Err(e) = state.storage.put(&sidecar_key(&repo, missing), &json).await {
            tracing::error!(error = %e, repo = %repo, pkg = %missing, "rpm reindex: sidecar write failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        sidecars_created += 1;
    }

    if let Err(e) = regenerate_repodata(&state.storage, state.signer.as_deref(), &repo).await {
        tracing::error!(repo = %repo, error = %e, "rpm reindex: repodata regeneration failed");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    state.audit.log(AuditEntry::new(
        "reindex",
        crate::auth::audit_actor(&user),
        &repo,
        "rpm",
        "",
    ));
    state.repo_index.invalidate("rpm");

    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "packages": packages.len(),
            "sidecars_created": sidecars_created,
            "orphans_removed": orphans_removed,
            "signed": state.signer.is_some(),
        })),
    )
        .into_response()
}

/// Hand-rolled scan: repodata XML is machine-generated (createrepo_c and our
/// own generator) with attribute-quoted hrefs — no XML dependency needed.
pub(crate) fn location_hrefs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<location") {
        rest = &rest[pos..];
        let tag_end = match rest.find('>') {
            Some(e) => e,
            None => break,
        };
        let tag = &rest[..tag_end];
        if let Some(href_start) = tag.find("href=\"") {
            let val = &tag[href_start + 6..];
            if let Some(href_end) = val.find('"') {
                out.push(val[..href_end].to_string());
            }
        }
        rest = &rest[tag_end..];
    }
    out
}

fn content_type(path: &str) -> &'static str {
    if path.ends_with(".rpm") {
        "application/x-rpm"
    } else if path.ends_with(".xml") {
        "application/xml"
    } else if path.ends_with(".xml.gz") {
        "application/gzip"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_evr() {
        assert_eq!(
            parse_evr("1:2.3-4.el9"),
            ("1".into(), "2.3".into(), Some("4.el9".into()))
        );
        assert_eq!(
            parse_evr("2.3-4"),
            ("0".into(), "2.3".into(), Some("4".into()))
        );
        assert_eq!(parse_evr("2.3"), ("0".into(), "2.3".into(), None));
        // A non-numeric prefix before ':' is part of the version, not an epoch.
        assert_eq!(parse_evr("a:b"), ("0".into(), "a:b".into(), None));
    }

    #[test]
    fn test_flags_str() {
        use rpm::DependencyFlags as F;
        assert_eq!(flags_str(F::EQUAL).as_deref(), Some("EQ"));
        assert_eq!(flags_str(F::LESS).as_deref(), Some("LT"));
        assert_eq!(flags_str(F::GREATER).as_deref(), Some("GT"));
        assert_eq!(flags_str(F::LESS | F::EQUAL).as_deref(), Some("LE"));
        assert_eq!(flags_str(F::GREATER | F::EQUAL).as_deref(), Some("GE"));
        assert_eq!(flags_str(F::ANY), None);
        // Comparison bits survive alongside unrelated flag bits.
        assert_eq!(
            flags_str(F::GREATER | F::EQUAL | F::PREREQ).as_deref(),
            Some("GE")
        );
    }

    #[test]
    fn test_is_primary_file() {
        assert!(is_primary_file("/etc/foo.conf"));
        assert!(is_primary_file("/usr/bin/foo"));
        assert!(is_primary_file("/usr/sbin/foo"));
        assert!(is_primary_file("/usr/lib/sendmail"));
        assert!(!is_primary_file("/usr/share/doc/foo/README"));
        assert!(!is_primary_file("/var/lib/foo/state"));
    }

    #[test]
    fn test_validate_package_path() {
        assert!(validate_package_path("myrepo", "Packages/foo-1.0-1.x86_64.rpm").is_ok());
        assert!(validate_package_path("myrepo", "foo.rpm").is_ok());
        assert!(validate_package_path("a/b", "foo.rpm").is_err()); // multi-segment repo
        assert!(validate_package_path("", "foo.rpm").is_err());
        assert!(validate_package_path(".hidden", "foo.rpm").is_err());
        assert!(validate_package_path("myrepo", "foo.txt").is_err()); // not .rpm
        assert!(validate_package_path("myrepo", "repodata/foo.rpm").is_err()); // reserved
        assert!(validate_package_path("myrepo", ".nora-meta/foo.rpm").is_err()); // dot segment
        assert!(validate_package_path("myrepo", "a/../b.rpm").is_err()); // traversal
        assert!(validate_package_path("myrepo", "/abs.rpm").is_err());
    }

    #[test]
    fn test_xml_escape() {
        assert_eq!(xml_escape("a<b>&\"c"), "a&lt;b&gt;&amp;&quot;c");
    }

    /// XML 1.0 forbids most C0 controls even as character references; a single
    /// one makes libxml2 (dnf) reject the whole repodata file (#826).
    #[test]
    fn test_xml_escape_drops_illegal_chars() {
        assert_eq!(xml_escape("a\u{01}b"), "ab");
        assert_eq!(xml_escape("a\u{08}\u{0b}\u{0c}\u{0e}\u{1f}b"), "ab");
        assert_eq!(xml_escape("a\u{fffe}\u{ffff}b"), "ab");
        // Legal whitespace controls survive.
        assert_eq!(xml_escape("a\tb\nc\rd"), "a\tb\nc\rd");
        // Legal non-ASCII survives.
        assert_eq!(xml_escape("héllo — 包"), "héllo — 包");
    }

    /// End-to-end: a package record laced with control bytes must yield XML in
    /// which every character satisfies the XML 1.0 `Char` production (#826).
    #[test]
    fn test_generated_xml_contains_no_illegal_chars() {
        let hostile = "x\u{01}\u{02}\u{1f}y";
        let pkg = PkgRecord {
            name: hostile.into(),
            epoch: 0,
            version: "1.0".into(),
            release: "1".into(),
            arch: "x86_64".into(),
            summary: hostile.into(),
            description: format!("desc {hostile}"),
            packager: hostile.into(),
            url: hostile.into(),
            license: hostile.into(),
            vendor: hostile.into(),
            group: hostile.into(),
            buildhost: hostile.into(),
            sourcerpm: hostile.into(),
            build_time: 0,
            file_time: 0,
            size_package: 1,
            size_installed: 1,
            header_start: 0,
            header_end: 1,
            href: "Packages/x.rpm".into(),
            pkgid: "deadbeef".into(),
            provides: vec![DepRecord {
                name: hostile.into(),
                flags: Some("EQ".into()),
                epoch: Some("0".into()),
                ver: Some(hostile.into()),
                rel: None,
                pre: false,
            }],
            requires: vec![],
            conflicts: vec![],
            obsoletes: vec![],
            files: vec![FileRecord {
                path: format!("/usr/bin/{hostile}"),
                kind: String::new(),
            }],
            changelogs: vec![ChangelogRecord {
                author: hostile.into(),
                date: 1,
                text: hostile.into(),
            }],
        };
        let pkgs = [pkg];
        for xml in [
            generate_primary_xml(&pkgs),
            generate_filelists_xml(&pkgs),
            generate_other_xml(&pkgs),
        ] {
            let bad = xml.chars().find(|&c| {
                !matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
            });
            assert_eq!(bad, None, "illegal char {bad:?} in generated XML");
            assert!(xml.contains("xy"), "escaped fields must keep legal chars");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use super::REPODATA;
    use crate::test_helpers::{body_bytes, create_test_context, send, send_with_headers};
    use axum::http::{Method, StatusCode};
    use std::io::Read;

    /// Build a real .rpm in memory with a known dependency, config file,
    /// binary, and changelog — exercises the same parse path dnf publishes hit.
    pub(super) fn build_test_rpm(name: &str, version: &str) -> Vec<u8> {
        let pkg = rpm::PackageBuilder::new(name, version, "MIT", "x86_64", "A test package")
            .release("1")
            .description("Test package for the NORA rpm registry")
            .requires(rpm::Dependency::greater_eq("bash", "4.0"))
            .add_changelog_entry(
                "Test Author <test@example.com> - 1.0-1",
                "- initial release",
                1_700_000_000u32,
            )
            .with_file_contents(
                b"#!/bin/sh\necho hi\n".to_vec(),
                rpm::FileOptions::new(format!("/usr/bin/{name}")),
            )
            .unwrap()
            .with_file_contents(
                b"key=value\n".to_vec(),
                rpm::FileOptions::new(format!("/etc/{name}.conf")).config(),
            )
            .unwrap()
            .build()
            .unwrap();
        let mut buf = Vec::new();
        pkg.write(&mut buf).unwrap();
        buf
    }

    fn gunzip(data: &[u8]) -> String {
        let mut out = String::new();
        flate2::read::GzDecoder::new(data)
            .read_to_string(&mut out)
            .unwrap();
        out
    }

    /// Extract the `href` of a repomd `<data type="{kind}">` entry.
    fn repomd_href(repomd: &str, kind: &str) -> String {
        let start = repomd
            .find(&format!("<data type=\"{kind}\">"))
            .unwrap_or_else(|| panic!("repomd missing data type {kind}: {repomd}"));
        let rest = &repomd[start..];
        let href_start = rest.find("href=\"").unwrap() + 6;
        let href_end = rest[href_start..].find('"').unwrap() + href_start;
        rest[href_start..href_end].to_string()
    }

    #[tokio::test]
    async fn test_rpm_upload_generates_repodata() {
        let ctx = create_test_context();
        let body = build_test_rpm("hello", "1.0");

        let resp = send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/Packages/hello-1.0-1.x86_64.rpm",
            body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        let resp = send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap(),
            "no-cache"
        );
        let repomd = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();

        // primary.xml: identity, dependency flags, location, primary-file subset.
        let primary_href = repomd_href(&repomd, "primary");
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{primary_href}"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let primary = gunzip(&body_bytes(resp).await);
        assert!(primary.contains("packages=\"1\""), "{primary}");
        assert!(primary.contains("<name>hello</name>"));
        assert!(primary.contains("ver=\"1.0\" rel=\"1\""));
        assert!(primary.contains("<location href=\"Packages/hello-1.0-1.x86_64.rpm\"/>"));
        assert!(
            primary.contains("<rpm:entry name=\"bash\" flags=\"GE\" epoch=\"0\" ver=\"4.0\"/>"),
            "{primary}"
        );
        assert!(primary.contains("<file>/etc/hello.conf</file>"));
        assert!(primary.contains("<file>/usr/bin/hello</file>"));
        assert!(
            !primary.contains("rpmlib("),
            "rpmlib deps must be dropped: {primary}"
        );
        // pkgid = sha256 of the uploaded bytes.
        let pkgid = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&body));
        assert!(primary.contains(&pkgid));

        // filelists.xml: every file listed.
        let filelists_href = repomd_href(&repomd, "filelists");
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{filelists_href}"),
            "",
        )
        .await;
        let filelists = gunzip(&body_bytes(resp).await);
        assert!(filelists.contains("<file>/usr/bin/hello</file>"));
        assert!(filelists.contains("<file>/etc/hello.conf</file>"));

        // other.xml: changelog present.
        let other_href = repomd_href(&repomd, "other");
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{other_href}"),
            "",
        )
        .await;
        let other = gunzip(&body_bytes(resp).await);
        assert!(other.contains("Test Author"), "{other}");
        assert!(other.contains("initial release"));

        // Package downloads back byte-identical.
        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/Packages/hello-1.0-1.x86_64.rpm",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            "application/x-rpm"
        );
        assert_eq!(&body_bytes(resp).await[..], &body[..]);
    }

    #[tokio::test]
    async fn test_rpm_delete_regenerates_empty_repodata() {
        let ctx = create_test_context();
        let body = build_test_rpm("hello", "1.0");
        send(&ctx.app, Method::PUT, "/rpm/myrepo/hello.rpm", body).await;

        let resp = send(&ctx.app, Method::DELETE, "/rpm/myrepo/hello.rpm", "").await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let resp = send(&ctx.app, Method::GET, "/rpm/myrepo/hello.rpm", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Repo remains valid, just empty.
        let resp = send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let repomd = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        let primary_href = repomd_href(&repomd, "primary");
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{primary_href}"),
            "",
        )
        .await;
        let primary = gunzip(&body_bytes(resp).await);
        assert!(primary.contains("packages=\"0\""), "{primary}");

        let resp = send(&ctx.app, Method::DELETE, "/rpm/myrepo/hello.rpm", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_rpm_stale_repodata_pruned_on_republish() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/a.rpm",
            build_test_rpm("aaa", "1.0"),
        )
        .await;
        let resp = send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await;
        let repomd_v1 = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        let primary_v1 = repomd_href(&repomd_v1, "primary");

        send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/b.rpm",
            build_test_rpm("bbb", "2.0"),
        )
        .await;

        // Old generation is gone; exactly repomd.xml + 3 current files remain.
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{primary_v1}"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let keys = ctx
            .state
            .storage
            .list(&format!("rpm/myrepo/{REPODATA}/"))
            .await
            .unwrap();
        // repomd.xml + .asc + 3 current hashed files.
        assert_eq!(keys.len(), 5, "stale repodata not pruned: {keys:?}");

        // New primary covers both packages, sorted by name.
        let resp = send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await;
        let repomd_v2 = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        let primary_v2 = repomd_href(&repomd_v2, "primary");
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{primary_v2}"),
            "",
        )
        .await;
        let primary = gunzip(&body_bytes(resp).await);
        assert!(primary.contains("packages=\"2\""));
        let a = primary.find("<name>aaa</name>").unwrap();
        let b = primary.find("<name>bbb</name>").unwrap();
        assert!(a < b, "packages must be sorted by name");
    }

    /// Resume support on a `.rpm`: 206 for a byte range, 416 past the end,
    /// `Accept-Ranges` on the full 200 — and never on repodata.
    #[tokio::test]
    async fn test_rpm_package_range_request() {
        let ctx = create_test_context();
        let url = "/rpm/myrepo/Packages/rng-1.0-1.x86_64.rpm";
        ctx.state
            .storage
            .put("rpm/myrepo/Packages/rng-1.0-1.x86_64.rpm", b"0123456789")
            .await
            .unwrap();
        ctx.state
            .storage
            .put(&format!("rpm/myrepo/{REPODATA}/repomd.xml"), b"<repomd/>")
            .await
            .unwrap();

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=2-5")], "").await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(&body_bytes(resp).await[..], b"2345");

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=10-")], "").await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes */10"
        );

        let resp = send(&ctx.app, Method::GET, url, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );

        // repodata is regenerated on every publish — no ranged serve.
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            &format!("/rpm/myrepo/{REPODATA}/repomd.xml"),
            vec![("range", "bytes=2-5")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("accept-ranges").is_none());
    }

    #[tokio::test]
    async fn test_rpm_upload_rejects_invalid() {
        let ctx = create_test_context();

        // Garbage body.
        let resp = send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/x.rpm",
            b"not an rpm".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Wrong suffix.
        let resp = send(&ctx.app, Method::PUT, "/rpm/myrepo/x.txt", b"data".to_vec()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Server-generated directory.
        let resp = send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/repodata/evil.rpm",
            build_test_rpm("evil", "1.0"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Nothing was stored.
        let keys = ctx.state.storage.list("rpm/").await.unwrap();
        assert!(keys.is_empty(), "rejected uploads must not write: {keys:?}");
    }

    #[tokio::test]
    async fn test_rpm_max_file_size_enforced() {
        let ctx =
            crate::test_helpers::create_test_context_with_config(|c| c.rpm.max_file_size = 16);
        let resp = send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/big.rpm",
            build_test_rpm("big", "1.0"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_rpm_namespace_scope_enforced() {
        use crate::config::ScopeEnforcement;

        let ctx = create_test_context();
        let scoped = |mode| {
            crate::auth::NamespaceAuthority::from_oidc_scope("ci", &["myrepo".to_string()], mode)
        };

        // Out of scope -> 403, nothing written.
        let resp = super::upload(
            axum::extract::State(ctx.state.clone()),
            axum::extract::Path(("otherrepo".to_string(), "x.rpm".to_string())),
            axum::Extension(scoped(ScopeEnforcement::Enforce)),
            None,
            axum::body::Bytes::from(build_test_rpm("x", "1.0")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(ctx.state.storage.list("rpm/").await.unwrap().is_empty());

        // In scope -> created.
        let resp = super::upload(
            axum::extract::State(ctx.state.clone()),
            axum::extract::Path(("myrepo".to_string(), "x.rpm".to_string())),
            axum::Extension(scoped(ScopeEnforcement::Enforce)),
            None,
            axum::body::Bytes::from(build_test_rpm("x", "1.0")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        // DELETE out of scope -> 403.
        let resp = super::delete_package(
            axum::extract::State(ctx.state.clone()),
            axum::extract::Path(("otherrepo".to_string(), "x.rpm".to_string())),
            axum::Extension(scoped(ScopeEnforcement::Enforce)),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_rpm_head_and_sidecars_not_served() {
        let ctx = create_test_context();
        let body = build_test_rpm("hello", "1.0");
        let len = body.len();
        send(&ctx.app, Method::PUT, "/rpm/myrepo/hello.rpm", body).await;

        let resp = send(&ctx.app, Method::HEAD, "/rpm/myrepo/hello.rpm", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-length")
                .unwrap()
                .to_str()
                .unwrap(),
            len.to_string()
        );

        // The metadata sidecar directory is internal.
        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/.nora-meta/hello.rpm.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_rpm_disabled_returns_404() {
        let ctx = crate::test_helpers::create_test_context_with_config(|c| c.rpm.enabled = false);
        let resp = send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = send(&ctx.app, Method::PUT, "/rpm/myrepo/x.rpm", b"x".to_vec()).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// As for deb: an empty segment in front of `.nora-meta/` never reaches the sidecar file.
    #[tokio::test]
    async fn an_empty_segment_never_reaches_the_metadata_sidecars() {
        let ctx = create_test_context();
        let put = send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/hello.rpm",
            build_test_rpm("hello", "1.0"),
        )
        .await;
        assert!(put.status().is_success(), "{}", put.status());
        let control = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/.nora-meta/hello.rpm.json",
            "",
        )
        .await;
        assert_eq!(control.status(), StatusCode::BAD_REQUEST, "control");

        let mut served = Vec::new();
        for alias in [
            "/rpm/myrepo//.nora-meta/hello.rpm.json",
            "/rpm//myrepo/.nora-meta/hello.rpm.json",
        ] {
            let resp = send(&ctx.app, Method::GET, alias, "").await;
            if resp.status() == StatusCode::OK {
                served.push(format!(
                    "{alias} -> {}",
                    String::from_utf8_lossy(&body_bytes(resp).await)
                ));
            }
        }
        assert!(served.is_empty(), "internal sidecar served: {served:?}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod signing_tests {
    use crate::test_helpers::{
        body_bytes, create_test_context, create_test_context_with_config, send,
    };
    use axum::http::{Method, StatusCode};
    use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};

    fn build_rpm() -> Vec<u8> {
        let pkg = rpm::PackageBuilder::new("sig", "1.0", "MIT", "x86_64", "sig test")
            .release("1")
            .build()
            .unwrap();
        let mut buf = Vec::new();
        pkg.write(&mut buf).unwrap();
        buf
    }

    /// repomd.xml.asc must cryptographically verify against the served
    /// public key over the served repomd.xml bytes (#128).
    #[tokio::test]
    async fn test_rpm_repomd_signature_verifies() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/rpm/myrepo/sig.rpm", build_rpm()).await;

        let repomd =
            body_bytes(send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await)
                .await;

        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/repodata/repomd.xml.asc",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let asc = body_bytes(resp).await;

        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/repodata/repomd.xml.key",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            "application/pgp-keys"
        );
        let key = body_bytes(resp).await;

        let (public, _) =
            SignedPublicKey::from_armor_single(std::io::Cursor::new(&key[..])).unwrap();
        let (sig, _) =
            DetachedSignature::from_armor_single(std::io::Cursor::new(&asc[..])).unwrap();
        sig.verify(&public, &repomd[..]).unwrap();
    }

    /// Signature stays consistent across regenerations: after a second
    /// publish the new .asc verifies the new repomd (never the old one).
    #[tokio::test]
    async fn test_rpm_signature_tracks_regeneration() {
        let ctx = create_test_context();
        send(&ctx.app, Method::PUT, "/rpm/myrepo/a.rpm", build_rpm()).await;
        let asc_v1 = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/rpm/myrepo/repodata/repomd.xml.asc",
                "",
            )
            .await,
        )
        .await;

        send(&ctx.app, Method::PUT, "/rpm/myrepo/b.rpm", build_rpm()).await;
        let repomd =
            body_bytes(send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await)
                .await;
        let asc_v2 = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/rpm/myrepo/repodata/repomd.xml.asc",
                "",
            )
            .await,
        )
        .await;
        assert_ne!(asc_v1, asc_v2);

        let key = body_bytes(
            send(
                &ctx.app,
                Method::GET,
                "/rpm/myrepo/repodata/repomd.xml.key",
                "",
            )
            .await,
        )
        .await;
        let (public, _) =
            SignedPublicKey::from_armor_single(std::io::Cursor::new(&key[..])).unwrap();
        let (sig, _) =
            DetachedSignature::from_armor_single(std::io::Cursor::new(&asc_v2[..])).unwrap();
        sig.verify(&public, &repomd[..]).unwrap();
    }

    /// Unsigned mode: no signature or key endpoints, and a stale .asc left
    /// over from a previously-signed deployment is removed on regeneration.
    #[tokio::test]
    async fn test_rpm_unsigned_mode_removes_stale_signature() {
        let ctx = create_test_context_with_config(|c| c.signing.enabled = false);
        ctx.state
            .storage
            .put("rpm/myrepo/repodata/repomd.xml.asc", b"stale signature")
            .await
            .unwrap();

        send(&ctx.app, Method::PUT, "/rpm/myrepo/sig.rpm", build_rpm()).await;

        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/repodata/repomd.xml.asc",
            "",
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "stale .asc must be pruned"
        );
        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/repodata/repomd.xml.key",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod reindex_tests {
    use crate::test_helpers::{body_bytes, create_test_context, send};
    use axum::http::{Method, StatusCode};

    fn build_rpm(name: &str) -> Vec<u8> {
        let pkg = rpm::PackageBuilder::new(name, "1.0", "MIT", "x86_64", "t")
            .release("1")
            .build()
            .unwrap();
        let mut buf = Vec::new();
        pkg.write(&mut buf).unwrap();
        buf
    }

    async fn primary(ctx: &crate::test_helpers::TestContext) -> String {
        let repomd = String::from_utf8(
            body_bytes(send(&ctx.app, Method::GET, "/rpm/myrepo/repodata/repomd.xml", "").await)
                .await
                .to_vec(),
        )
        .unwrap();
        let start = repomd.find("href=\"").unwrap() + 6;
        let end = repomd[start..].find('"').unwrap() + start;
        let href = &repomd[start..end];
        let resp = send(&ctx.app, Method::GET, &format!("/rpm/myrepo/{href}"), "").await;
        let gz = body_bytes(resp).await;
        let mut out = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&gz[..]), &mut out)
            .unwrap();
        out
    }

    /// Out-of-band deletion: the package vanishes from storage behind the
    /// API's back; reindex drops the orphan sidecar and the rebuilt (and
    /// re-signed) repodata stops advertising it.
    #[tokio::test]
    async fn test_reindex_heals_out_of_band_delete() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/aaa.rpm",
            build_rpm("aaa"),
        )
        .await;
        send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/bbb.rpm",
            build_rpm("bbb"),
        )
        .await;

        // Delete one package directly in storage — the manual-deletion gap.
        ctx.state
            .storage
            .delete("rpm/myrepo/aaa.rpm")
            .await
            .unwrap();
        assert!(
            primary(&ctx).await.contains("<name>aaa</name>"),
            "stale before reindex"
        );

        let resp = send(&ctx.app, Method::POST, "/rpm/myrepo/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(body["packages"], 1);
        assert_eq!(body["orphans_removed"], 1);
        assert_eq!(body["signed"], true);

        let p = primary(&ctx).await;
        assert!(
            !p.contains("<name>aaa</name>"),
            "reindex must drop the deleted package"
        );
        assert!(p.contains("<name>bbb</name>"));
        // Signature regenerated alongside.
        let asc = send(
            &ctx.app,
            Method::GET,
            "/rpm/myrepo/repodata/repomd.xml.asc",
            "",
        )
        .await;
        assert_eq!(asc.status(), StatusCode::OK);
    }

    /// Out-of-band addition: a package dropped straight into storage gets
    /// parsed, sidecar'd, and served after reindex.
    #[tokio::test]
    async fn test_reindex_adopts_out_of_band_add() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/aaa.rpm",
            build_rpm("aaa"),
        )
        .await;
        ctx.state
            .storage
            .put("rpm/myrepo/ccc.rpm", &build_rpm("ccc"))
            .await
            .unwrap();

        let resp = send(&ctx.app, Method::POST, "/rpm/myrepo/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(body["packages"], 2);
        assert_eq!(body["sidecars_created"], 1);

        let p = primary(&ctx).await;
        assert!(
            p.contains("<name>ccc</name>"),
            "adopted package must be served"
        );
    }

    /// Garbage dropped into storage must fail the reindex loudly, not get
    /// silently skipped into a repo that lies about its contents.
    #[tokio::test]
    async fn test_reindex_rejects_invalid_out_of_band_package() {
        let ctx = create_test_context();
        send(
            &ctx.app,
            Method::PUT,
            "/rpm/myrepo/aaa.rpm",
            build_rpm("aaa"),
        )
        .await;
        ctx.state
            .storage
            .put("rpm/myrepo/junk.rpm", b"not an rpm")
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::POST, "/rpm/myrepo/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn test_reindex_unknown_repo_404s_and_scope_enforced() {
        let ctx = create_test_context();
        let resp = send(&ctx.app, Method::POST, "/rpm/nosuch/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        use crate::config::ScopeEnforcement;
        let scoped = crate::auth::NamespaceAuthority::from_oidc_scope(
            "ci",
            &["otherrepo".to_string()],
            ScopeEnforcement::Enforce,
        );
        let resp = super::reindex(
            axum::extract::State(ctx.state.clone()),
            axum::extract::Path("myrepo".to_string()),
            axum::Extension(scoped),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod proxy_tests {
    use crate::config::registry::RepoProxyEntry;
    use crate::test_helpers::{
        body_bytes, create_test_context_with_config, create_test_context_with_storage_and_config,
        send,
    };
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Wait for the background `spawn_cache` write to land, up to a deadline. The wait is for
    /// the write, not for the disk: on a store in memory it lands at the first yield, while a
    /// local store fsyncs it and took up to 0.9 s on a loaded runner (past the 1 s this waited).
    async fn await_cached(state: &crate::AppState, key: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while state.storage.stat(key).await.is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "cache write for {key} never landed"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn test_rpm_proxy_fetches_caches_then_serves_from_cache() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/Packages/foo-1.0-1.x86_64.rpm"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"rpmbytes".to_vec()))
            .expect(1) // second GET must come from the cache
            .mount(&upstream)
            .await;

        let uri = upstream.uri();
        // A store in memory: the test is of the cache, which a disk's fsync only slows.
        let storage = crate::storage::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm
                .proxies
                .insert("fedora".to_string(), RepoProxyEntry::Simple(uri));
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/fedora/Packages/foo-1.0-1.x86_64.rpm",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"rpmbytes");

        await_cached(&ctx.state, "rpm/fedora/Packages/foo-1.0-1.x86_64.rpm").await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/fedora/Packages/foo-1.0-1.x86_64.rpm",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"rpmbytes");
    }

    #[tokio::test]
    async fn test_rpm_proxy_metadata_revalidates_when_ttl_zero() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repodata/repomd.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<repomd/>"))
            .expect(2) // ttl=0 → every GET revalidates upstream
            .mount(&upstream)
            .await;

        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm.metadata_ttl = 0;
            cfg.rpm
                .proxies
                .insert("fedora".to_string(), RepoProxyEntry::Simple(uri));
        });

        for _ in 0..2 {
            let resp = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get(axum::http::header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-cache"),
                "mutable metadata must not be client-cached"
            );
        }
    }

    #[tokio::test]
    async fn test_rpm_proxy_serves_stale_metadata_when_upstream_down() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&upstream)
            .await;

        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm.metadata_ttl = 0; // force revalidation so the fetch fails
            cfg.rpm
                .proxies
                .insert("fedora".to_string(), RepoProxyEntry::Simple(uri));
        });
        ctx.state
            .storage
            .put("rpm/fedora/repodata/repomd.xml", b"<repomd-cached/>")
            .await
            .unwrap();

        let resp = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-nora-stale")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert_eq!(&body_bytes(resp).await[..], b"<repomd-cached/>");
    }

    #[tokio::test]
    async fn test_rpm_proxy_quarantine_enforce_holds_new_package() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"heldrpm".to_vec()))
            .mount(&upstream)
            .await;

        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm
                .proxies
                .insert("fedora".to_string(), RepoProxyEntry::Simple(uri));
            cfg.curation.rpm.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/fedora/Packages/held-1.0-1.x86_64.rpm",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Metadata is never quarantined — repodata must still flow.
        let resp = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_rpm_proxied_repo_rejects_writes() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm.proxies.insert(
                "fedora".to_string(),
                RepoProxyEntry::Simple("http://upstream.invalid".to_string()),
            );
        });

        let resp = send(
            &ctx.app,
            Method::PUT,
            "/rpm/fedora/foo-1.0-1.x86_64.rpm",
            "x",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let resp = send(
            &ctx.app,
            Method::DELETE,
            "/rpm/fedora/foo-1.0-1.x86_64.rpm",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let resp = send(&ctx.app, Method::POST, "/rpm/fedora/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        // A hosted repo (not in the proxies map) is untouched by the guard.
        let resp = send(&ctx.app, Method::PUT, "/rpm/hosted/not-an-rpm.txt", "x").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod package_proxy_tests {
    use crate::config::registry::RepoProxyEntry;
    use crate::config::Config;
    use crate::digest_quarantine::QuarantineMode;
    use crate::test_helpers::{
        body_bytes, breaking_upstream, chunked_upstream, counting_upstream,
        create_test_context_with_config, create_test_context_with_storage_and_config,
        op_counting_storage, outage_storage, send, OpCounts, TestContext,
    };
    use axum::http::{header, Method, StatusCode};
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const URI: &str = "/rpm/fedora/Packages/foo-1.0-1.x86_64.rpm";
    const KEY: &str = "rpm/fedora/Packages/foo-1.0-1.x86_64.rpm";
    const BODY: &[u8] = b"rpmbytes";

    fn sha256(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(bytes))
    }

    fn proxying(uri: String, customize: impl FnOnce(&mut Config)) -> impl FnOnce(&mut Config) {
        move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm
                .proxies
                .insert("fedora".to_string(), RepoProxyEntry::Simple(uri));
            customize(cfg);
        }
    }

    fn counted(uri: String, customize: impl FnOnce(&mut Config)) -> (TestContext, Arc<OpCounts>) {
        let (storage, counts) = op_counting_storage();
        let ctx = create_test_context_with_storage_and_config(storage, proxying(uri, customize));
        (ctx, counts)
    }

    async fn upstream(asked: u64) -> MockServer {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/Packages/foo-1.0-1.x86_64.rpm"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(BODY.to_vec())
                    .set_delay(std::time::Duration::from_millis(200)),
            )
            .expect(asked)
            .mount(&up)
            .await;
        up
    }

    fn temp_files(ctx: &TestContext) -> usize {
        std::fs::read_dir(crate::registry::stream_temp_dir(
            &ctx.state.config.storage.path,
        ))
        .unwrap()
        .count()
    }

    #[tokio::test]
    async fn a_stored_package_streams_with_no_buffered_read() {
        let up = upstream(0).await;
        let (ctx, counts) = counted(up.uri(), |_| {});
        ctx.state.storage.put(KEY, BODY).await.unwrap();
        counts.reset();

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &BODY.len().to_string()
        );
        assert!(resp.headers().get(header::CACHE_CONTROL).is_none());
        assert_eq!(&body_bytes(resp).await[..], BODY);
        let ops = counts.snapshot();
        assert_eq!(ops.get("get"), None, "{ops:?}");
        assert_eq!(ops.get("get_reader"), Some(&1), "{ops:?}");
        up.verify().await;
    }

    #[tokio::test]
    async fn a_missing_package_is_stored_with_its_pin_and_streamed_from_storage() {
        let up = upstream(1).await;
        let (ctx, counts) = counted(up.uri(), |_| {});

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], BODY);
        let ops = counts.snapshot();
        assert_eq!(ops.get("get"), None, "{ops:?}");
        assert_eq!(ops.get("put_from_path"), Some(&1), "{ops:?}");
        assert_eq!(ctx.state.storage.pin(KEY).await, Some(sha256(BODY)));
        assert_eq!(temp_files(&ctx), 0);
        up.verify().await;
    }

    #[tokio::test]
    async fn parallel_requests_for_a_missing_package_share_one_download() {
        let up = upstream(1).await;
        let (ctx, _) = counted(up.uri(), |cfg| cfg.server.proxy_coalesce = true);

        let requests = (0..8).map(|_| send(&ctx.app, Method::GET, URI, ""));
        for resp in futures::future::join_all(requests).await {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], BODY);
        }
        up.verify().await;
    }

    #[tokio::test]
    async fn a_package_the_store_refuses_is_served_whole_from_the_download_to_each_request() {
        let up = upstream(1).await;
        let (storage, outage) = outage_storage();
        outage.fail_writes_of(KEY);
        let ctx = create_test_context_with_storage_and_config(
            storage,
            proxying(up.uri(), |cfg| cfg.server.proxy_coalesce = true),
        );

        let requests = (0..8).map(|_| send(&ctx.app, Method::GET, URI, ""));
        for resp in futures::future::join_all(requests).await {
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], BODY);
        }
        assert!(ctx.state.storage.stat(KEY).await.is_none());
        assert_eq!(temp_files(&ctx), 0);
        up.verify().await;
    }

    #[tokio::test]
    async fn a_package_that_declares_a_length_above_the_limit_is_refused_and_not_stored() {
        let up = upstream(1).await;
        let ctx =
            create_test_context_with_config(proxying(up.uri(), |cfg| cfg.rpm.max_file_size = 4));

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("rpm.max_file_size"), "{body}");
        assert!(ctx.state.storage.stat(KEY).await.is_none());
        assert_eq!(temp_files(&ctx), 0);
    }

    #[tokio::test]
    async fn a_package_body_that_passes_the_limit_is_refused_and_not_stored() {
        let up = chunked_upstream(b"0123456789").await;
        let ctx = create_test_context_with_config(proxying(up, |cfg| cfg.rpm.max_file_size = 4));

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("rpm.max_file_size"), "{body}");
        assert!(ctx.state.storage.stat(KEY).await.is_none());
        assert_eq!(temp_files(&ctx), 0);
    }

    #[tokio::test]
    async fn quarantine_holds_a_new_package_on_the_miss_and_on_a_pinned_hit_without_reading_it() {
        let up = upstream(1).await;
        let (ctx, counts) = counted(up.uri(), |cfg| {
            cfg.curation.rpm.quarantine = Some(QuarantineMode::Enforce)
        });

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(ctx.state.storage.pin(KEY).await, Some(sha256(BODY)));

        counts.reset();
        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let ops = counts.snapshot();
        assert_eq!(ops.get("get"), None, "{ops:?}");
        assert_eq!(ops.get("get_reader"), Some(&1), "{ops:?}");
        up.verify().await;
    }

    #[tokio::test]
    async fn a_stored_package_with_no_pin_is_hashed_for_the_quarantine_then_read_again() {
        let up = upstream(0).await;
        let (ctx, counts) = counted(up.uri(), |cfg| {
            cfg.curation.rpm.quarantine = Some(QuarantineMode::Observe)
        });
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("pkg");
        std::fs::write(&src, BODY).unwrap();
        ctx.state
            .storage
            .put_from_path(KEY, &src, None)
            .await
            .unwrap();
        assert_eq!(ctx.state.storage.pin(KEY).await, None);
        counts.reset();

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], BODY);
        let ops = counts.snapshot();
        assert_eq!(ops.get("get"), None, "{ops:?}");
        assert_eq!(ops.get("get_reader"), Some(&2), "{ops:?}");
        up.verify().await;
    }

    #[tokio::test]
    async fn a_stored_package_whose_bytes_fail_its_pin_never_arrives_whole() {
        let up = upstream(1).await;
        let ctx = create_test_context_with_config(proxying(up.uri(), |_| {}));
        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(&body_bytes(resp).await[..], BODY);

        let on_disk = std::path::Path::new(&ctx.state.config.storage.path).join(KEY);
        let mut tampered = std::fs::read(&on_disk).unwrap();
        tampered[0] ^= 0xFF;
        std::fs::write(&on_disk, &tampered).unwrap();

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        match axum::body::to_bytes(resp.into_body(), usize::MAX).await {
            Err(_) => {}
            Ok(bytes) => assert!(bytes.len() < BODY.len(), "{} bytes arrived", bytes.len()),
        }
        up.verify().await;
    }

    #[tokio::test]
    async fn a_new_package_the_store_refuses_is_held_by_the_quarantine() {
        let up = upstream(1).await;
        let (storage, outage) = outage_storage();
        outage.fail_writes_of(KEY);
        let ctx = create_test_context_with_storage_and_config(
            storage,
            proxying(up.uri(), |cfg| {
                cfg.curation.rpm.quarantine = Some(QuarantineMode::Enforce)
            }),
        );

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(ctx.state.storage.stat(KEY).await.is_none());
        up.verify().await;
    }

    #[tokio::test]
    async fn a_pinned_package_whose_bytes_fail_its_pin_under_quarantine_never_arrives_whole() {
        let up = upstream(1).await;
        let ctx = create_test_context_with_config(proxying(up.uri(), |cfg| {
            cfg.curation.rpm.quarantine = Some(QuarantineMode::Observe)
        }));
        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(&body_bytes(resp).await[..], BODY);
        assert_eq!(ctx.state.storage.pin(KEY).await, Some(sha256(BODY)));

        let on_disk = std::path::Path::new(&ctx.state.config.storage.path).join(KEY);
        let mut tampered = std::fs::read(&on_disk).unwrap();
        tampered[0] ^= 0xFF;
        std::fs::write(&on_disk, &tampered).unwrap();

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        match axum::body::to_bytes(resp.into_body(), usize::MAX).await {
            Err(_) => {}
            Ok(bytes) => assert!(bytes.len() < BODY.len(), "{} bytes arrived", bytes.len()),
        }
        up.verify().await;
    }

    #[tokio::test]
    async fn a_package_whose_upstream_breaks_off_is_502_and_leaves_no_temp_file() {
        let up = breaking_upstream(BODY).await;
        let ctx = create_test_context_with_config(proxying(up, |_| {}));

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(ctx.state.storage.stat(KEY).await.is_none());
        assert_eq!(temp_files(&ctx), 0);

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], BODY);
        assert_eq!(ctx.state.storage.pin(KEY).await, Some(sha256(BODY)));
    }

    #[tokio::test]
    async fn a_package_that_declares_a_length_above_the_limit_is_refused_before_its_body_is_read() {
        const LIMIT: u64 = 32 * 1024 * 1024;
        let (up, counted) = counting_upstream(LIMIT + 1).await;
        let ctx =
            create_test_context_with_config(proxying(up, |cfg| cfg.rpm.max_file_size = LIMIT));

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let sent = tokio::time::timeout(std::time::Duration::from_secs(60), counted)
            .await
            .unwrap()
            .unwrap();
        assert!(sent <= LIMIT, "the upstream sent {sent} bytes");
    }

    fn block_temp_files(ctx: &TestContext) -> std::path::PathBuf {
        let dir = crate::registry::stream_temp_dir(&ctx.state.config.storage.path);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"").unwrap();
        dir
    }

    #[tokio::test]
    async fn a_package_with_no_temp_file_is_streamed_from_the_upstream_and_not_stored() {
        let up = upstream(1).await;
        let ctx = create_test_context_with_config(proxying(up.uri(), |_| {}));
        let blocked = block_temp_files(&ctx);

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &BODY.len().to_string()
        );
        assert_eq!(&body_bytes(resp).await[..], BODY);
        assert!(ctx.state.storage.stat(KEY).await.is_none());
        assert!(blocked.is_file());
        up.verify().await;
    }

    #[tokio::test]
    async fn a_package_with_no_temp_file_under_quarantine_is_refused_and_not_stored() {
        for mode in [QuarantineMode::Enforce, QuarantineMode::Observe] {
            let up = upstream(1).await;
            let ctx = create_test_context_with_config(proxying(up.uri(), |cfg| {
                cfg.curation.rpm.quarantine = Some(mode.clone())
            }));
            block_temp_files(&ctx);

            let resp = send(&ctx.app, Method::GET, URI, "").await;
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR, "{mode:?}");
            assert!(ctx.state.storage.stat(KEY).await.is_none(), "{mode:?}");
            up.verify().await;
        }
    }

    #[tokio::test]
    async fn a_chunked_package_with_no_temp_file_breaks_off_at_the_limit() {
        use http_body_util::BodyExt;
        let up = chunked_upstream(b"0123456789").await;
        let ctx = create_test_context_with_config(proxying(up, |cfg| cfg.rpm.max_file_size = 4));
        block_temp_files(&ctx);

        let resp = send(&ctx.app, Method::GET, URI, "").await;
        let mut body = resp.into_body();
        let mut sent = 0;
        let broke = loop {
            match body.frame().await {
                Some(Ok(frame)) => sent += frame.data_ref().map_or(0, |data| data.len()),
                Some(Err(_)) => break true,
                None => break false,
            }
        };
        assert!(broke, "{sent} bytes arrived with a clean end");
        assert!(sent <= 4, "{sent} bytes arrived");
        assert!(ctx.state.storage.stat(KEY).await.is_none());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod url_fold {
    //! A proxied path with a byte the upstream URL drops or cuts at (a control byte, `?`, `#`) is
    //! refused with a 400 before the upstream is asked: the URL built from the path
    //! (`{upstream}/{path}`) would otherwise end at that byte and fetch another file.
    use crate::config::registry::RepoProxyEntry;
    use crate::test_helpers::{create_test_context_with_config, send, upstream_paths, TestContext};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream() -> MockServer {
        let up = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"UP".to_vec()))
            .mount(&up)
            .await;
        up
    }

    fn context(up: &str) -> TestContext {
        let up = up.to_string();
        create_test_context_with_config(move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm
                .proxies
                .insert("rpmrepo".to_string(), RepoProxyEntry::Simple(up));
        })
    }

    #[tokio::test]
    async fn proxied_path_with_a_cut_or_control_byte_is_refused() {
        let cases: [&str; 3] = [
            "/rpm/rpmrepo/Packages/ev%23il-1.0-1.x86_64.rpm",
            "/rpm/rpmrepo/repodata/x%3F-primary.xml.gz",
            "/rpm/rpmrepo/Packages/ev%09il-1.0-1.x86_64.rpm",
        ];
        assert_eq!(cases.len(), 3);
        for uri in cases {
            let up = upstream().await;
            let ctx = context(&up.uri());
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            let asked = upstream_paths(&up).await;
            assert!(asked.is_empty(), "{uri} reached the upstream as {asked:?}");
        }
    }

    /// `^` is the RPM snapshot operator, admitted by the rpm library's version and release check
    /// (`rpm-0.25.1` `src/rpm/util.rs` `validate_version`: alphanumeric plus `._+%{}~^`). The URL
    /// parser keeps it, so it names the same file upstream: a snapshot version or release must
    /// reach it.
    #[tokio::test]
    async fn caret_snapshot_version_and_release_still_reach_upstream() {
        for uri in [
            "/rpm/rpmrepo/Packages/pkg-1.0%5Egit1-1.x86_64.rpm",
            "/rpm/rpmrepo/Packages/pkg-1.0-1%5Egit1.x86_64.rpm",
        ] {
            let up = upstream().await;
            let ctx = context(&up.uri());
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_ne!(resp.status(), StatusCode::BAD_REQUEST, "{uri} refused");
            assert!(
                !upstream_paths(&up).await.is_empty(),
                "{uri} never reached upstream"
            );
        }
    }

    #[tokio::test]
    async fn legitimate_proxied_path_still_reaches_upstream() {
        let up = upstream().await;
        let ctx = context(&up.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/rpm/rpmrepo/Packages/e/evil-1.0~rc1-1.fc40+x.x86_64.rpm",
            "",
        )
        .await;
        assert_ne!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "legitimate path refused"
        );
        assert!(
            !upstream_paths(&up).await.is_empty(),
            "legitimate path never reached the upstream"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod repodata_proxy_tests {
    use crate::config::registry::RepoProxyEntry;
    use crate::config::Config;
    use crate::test_helpers::{
        body_bytes, create_test_context_with_storage_and_config, op_counting_storage, send,
        OpCounts, TestContext,
    };
    use axum::http::{Method, StatusCode};
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Named by the sha256 of `primary`.
    const HASHED: &str =
        "repodata/986a1b7135f4986150aa5fa0028feeaa66cdaf3ed6a00a355dd86e042f7fb494-primary.xml.gz";

    fn proxying(uri: String, customize: impl FnOnce(&mut Config)) -> impl FnOnce(&mut Config) {
        move |cfg| {
            cfg.rpm.enabled = true;
            cfg.rpm.metadata_ttl = 0;
            cfg.rpm
                .proxies
                .insert("fedora".to_string(), RepoProxyEntry::Simple(uri));
            customize(cfg);
        }
    }

    fn context(
        up: &MockServer,
        customize: impl FnOnce(&mut Config),
    ) -> (TestContext, Arc<OpCounts>) {
        let (storage, counts) = op_counting_storage();
        let ctx =
            create_test_context_with_storage_and_config(storage, proxying(up.uri(), customize));
        (ctx, counts)
    }

    async fn serving(up: &MockServer, file: &str, body: &[u8], asked: u64) {
        Mock::given(method("GET"))
            .and(path(format!("/{file}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .expect(asked)
            .mount(up)
            .await;
    }

    fn hashed(body: &[u8]) -> String {
        format!("repodata/{}-primary.xml.gz", digest(body))
    }

    async fn get(ctx: &TestContext, file: &str) -> (StatusCode, Vec<u8>) {
        let resp = send(&ctx.app, Method::GET, &format!("/rpm/fedora/{file}"), "").await;
        (resp.status(), body_bytes(resp).await.to_vec())
    }

    async fn await_stored(ctx: &TestContext, key: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while ctx.state.storage.stat(key).await.is_none() {
            assert!(std::time::Instant::now() < deadline, "{key} never stored");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn a_stored_hashed_repodata_file_is_served_with_no_upstream_request() {
        let up = MockServer::start().await;
        serving(&up, HASHED, b"upstream", 0).await;
        let (ctx, _) = context(&up, |_| {});
        let key = format!("rpm/fedora/{HASHED}");
        ctx.state.storage.put(&key, b"stored").await.unwrap();

        assert_eq!(
            get(&ctx, HASHED).await,
            (StatusCode::OK, b"stored".to_vec())
        );
    }

    #[tokio::test]
    async fn a_missing_hashed_repodata_file_is_fetched_once_then_stored() {
        let up = MockServer::start().await;
        serving(&up, HASHED, b"primary", 1).await;
        let (ctx, _) = context(&up, |_| {});

        assert_eq!(
            get(&ctx, HASHED).await,
            (StatusCode::OK, b"primary".to_vec())
        );
        await_stored(&ctx, &format!("rpm/fedora/{HASHED}")).await;
        assert_eq!(
            get(&ctx, HASHED).await,
            (StatusCode::OK, b"primary".to_vec())
        );
    }

    /// An upstream that answers 200 with an error page, or is half way through a sync, must not
    /// have its answer kept under a name that is never asked for again.
    #[tokio::test]
    async fn bytes_that_are_not_the_ones_a_repodata_name_promises_are_not_stored() {
        let file = hashed(b"primary");
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{file}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"error page".to_vec()))
            .up_to_n_times(1)
            .expect(1)
            .mount(&up)
            .await;
        serving(&up, &file, b"primary", 1).await;
        let (ctx, _) = context(&up, |_| {});

        assert_eq!(
            get(&ctx, &file).await,
            (StatusCode::OK, b"error page".to_vec())
        );
        ctx.state.cache_writes.settled().await;
        let key = format!("rpm/fedora/{file}");
        assert!(ctx.state.storage.stat(&key).await.is_none());
        assert_eq!(
            get(&ctx, &file).await,
            (StatusCode::OK, b"primary".to_vec())
        );
        ctx.state.cache_writes.settled().await;
        assert_eq!(
            get(&ctx, &file).await,
            (StatusCode::OK, b"primary".to_vec())
        );
    }

    /// Which sha256 a kept index gives each file it names: its own `<data>`'s, and the one the
    /// name begins with when the index gives none.
    #[test]
    fn a_kept_index_gives_each_file_the_sha256_of_its_own_data() {
        let named = |index: String| {
            super::pinned_repodata(index.as_bytes()).ok().map(|files| {
                files
                    .into_iter()
                    .map(|f| (f.href, f.sha256.map(|s| s.to_string())))
                    .collect::<Vec<_>>()
            })
        };
        let (a, b) = (digest(b"a"), digest(b"b"));
        let sum = |kind: &str, hex: &str| format!("<checksum type=\"{kind}\">{hex}</checksum>");
        let data = |sum: &str, file: &str| {
            format!("<data>{sum}<location href=\"repodata/{file}\"/></data>")
        };
        let plain =
            |file: &str, sha256: Option<&String>| (format!("repodata/{file}"), sha256.cloned());

        let two = data(&sum("sha256", &a), "a.xml") + &data(&sum("sha256", &b), "b.xml");
        assert_eq!(
            named(format!("<repomd>{two}</repomd>")),
            Some(vec![plain("a.xml", Some(&a)), plain("b.xml", Some(&b))])
        );
        // No checksum of its own: neither the one before it nor the one after it.
        let bare = data("", "x.xml") + &data(&sum("sha256", &a), "a.xml") + &data("", "y.xml");
        assert_eq!(
            named(format!("<repomd>{bare}</repomd>")),
            Some(vec![
                plain("x.xml", None),
                plain("a.xml", Some(&a)),
                plain("y.xml", None)
            ])
        );
        // Another kind of checksum says nothing of the sha256.
        let sha1 = data(&sum("sha", &a[..40]), "a.xml");
        assert_eq!(
            named(format!("<repomd>{sha1}</repomd>")),
            Some(vec![plain("a.xml", None)])
        );
        let spaced = data(
            &sum("sha256", &format!("\n  {}\n", a.to_uppercase())),
            "a.xml",
        );
        assert_eq!(
            named(format!("<repomd>{spaced}</repomd>")),
            Some(vec![plain("a.xml", Some(&a))])
        );
        // A damaged one is no reason to take the file unchecked.
        let cut = data(&sum("sha256", &a[..63]), "a.xml");
        assert_eq!(named(format!("<repomd>{cut}</repomd>")), None);
    }

    #[test]
    fn a_repodata_name_promises_a_sha256_only_before_a_file_name() {
        let of = |path: String| match super::ProxiedFile::of(&path) {
            super::ProxiedFile::HashedRepodata(sha256) => Some(sha256.to_string()),
            _ => None,
        };
        let a = digest(b"a");
        assert_eq!(of(format!("repodata/{a}-primary.xml")), Some(a.clone()));
        for other in [
            format!("repodata/{a}-"),
            format!("repodata/{a}-x/primary.xml"),
            format!("repodata/{}-primary.xml", &a[..63]),
            format!("other/{a}-primary.xml"),
        ] {
            assert_eq!(of(other.clone()), None, "{other}");
        }
    }

    #[tokio::test]
    async fn a_pin_is_not_filled_with_bytes_its_index_does_not_name() {
        for (file, sum) in [
            ("repodata/primary.xml.gz".to_string(), "sha256"),
            (hashed(b"primary"), "sha256"),
            (hashed(b"primary"), "sha"),
        ] {
            let up = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/{file}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(b"newer".to_vec()))
                .up_to_n_times(1)
                .expect(1)
                .mount(&up)
                .await;
            serving(&up, &file, b"primary", 1).await;
            let (ctx, _) = context(&up, |_| {});
            let body = format!(
                "<repomd><data><checksum type=\"{sum}\">{}</checksum>\
                 <open-checksum type=\"sha256\">{HEX}</open-checksum>\
                 <location href=\"{file}\"/></data></repomd>",
                digest(b"primary")
            )
            .into_bytes();
            keep(&ctx, &body).await;
            let key = format!("rpm/fedora/{file}");

            assert_eq!(
                get(&ctx, &pinned(&body, REPOMD)).await.0,
                StatusCode::BAD_GATEWAY,
                "{file} {sum}"
            );
            assert!(ctx.state.storage.stat(&key).await.is_none(), "{file} {sum}");
            assert_eq!(
                get(&ctx, &pinned(&body, REPOMD)).await,
                (StatusCode::OK, body.clone()),
                "{file} {sum}"
            );
            assert_eq!(
                &ctx.state.storage.get(&key).await.unwrap()[..],
                b"primary",
                "{file} {sum}"
            );
        }
    }

    #[tokio::test]
    async fn repomd_and_an_unhashed_repodata_file_still_revalidate() {
        for file in ["repodata/repomd.xml", "repodata/primary.xml.gz"] {
            let up = MockServer::start().await;
            serving(&up, file, b"fresh", 2).await;
            let (ctx, _) = context(&up, |_| {});
            ctx.state
                .storage
                .put(&format!("rpm/fedora/{file}"), b"stored")
                .await
                .unwrap();

            for _ in 0..2 {
                assert_eq!(get(&ctx, file).await, (StatusCode::OK, b"fresh".to_vec()));
            }
        }
    }

    #[tokio::test]
    async fn a_hashed_repodata_file_passes_an_enforced_quarantine() {
        let up = MockServer::start().await;
        serving(&up, HASHED, b"primary", 1).await;
        let (ctx, _) = context(&up, |cfg| {
            cfg.curation.rpm.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
        });

        assert_eq!(
            get(&ctx, HASHED).await,
            (StatusCode::OK, b"primary".to_vec())
        );
    }

    const REPOMD: &str = "repodata/repomd.xml";

    fn kept_key(body: &[u8]) -> String {
        use sha2::Digest;
        format!(
            "rpm/fedora/.nora-meta/repomd/{}.xml",
            hex::encode(sha2::Sha256::digest(body))
        )
    }

    async fn kept(ctx: &TestContext, body: &[u8]) -> Option<Vec<u8>> {
        ctx.state
            .storage
            .get(&kept_key(body))
            .await
            .ok()
            .map(|b| b.to_vec())
    }

    #[tokio::test]
    async fn a_repomd_served_from_the_store_is_kept_and_a_second_serve_writes_nothing() {
        let up = MockServer::start().await;
        serving(&up, REPOMD, b"upstream", 0).await;
        let (ctx, counts) = context(&up, |cfg| cfg.rpm.metadata_ttl = 3600);
        ctx.state
            .storage
            .put("rpm/fedora/repodata/repomd.xml", b"<repomd/>")
            .await
            .unwrap();

        assert_eq!(
            get(&ctx, REPOMD).await,
            (StatusCode::OK, b"<repomd/>".to_vec())
        );
        assert_eq!(
            kept(&ctx, b"<repomd/>").await.as_deref(),
            Some(&b"<repomd/>"[..])
        );

        counts.reset();
        assert_eq!(
            get(&ctx, REPOMD).await,
            (StatusCode::OK, b"<repomd/>".to_vec())
        );
        assert_eq!(
            counts.snapshot().get("put"),
            None,
            "{:?}",
            counts.snapshot()
        );
    }

    #[tokio::test]
    async fn a_fetched_repomd_is_kept_before_the_answer() {
        let up = MockServer::start().await;
        serving(&up, REPOMD, b"<repomd v1/>", 1).await;
        let (ctx, _) = context(&up, |_| {});

        assert_eq!(
            get(&ctx, REPOMD).await,
            (StatusCode::OK, b"<repomd v1/>".to_vec())
        );
        assert_eq!(
            kept(&ctx, b"<repomd v1/>").await.as_deref(),
            Some(&b"<repomd v1/>"[..])
        );
    }

    #[tokio::test]
    async fn a_stale_repomd_is_kept() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&up)
            .await;
        let (ctx, _) = context(&up, |_| {});
        ctx.state
            .storage
            .put("rpm/fedora/repodata/repomd.xml", b"<repomd stale/>")
            .await
            .unwrap();

        let resp = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
        assert_eq!(resp.headers().get("x-nora-stale").unwrap(), "true");
        assert_eq!(&body_bytes(resp).await[..], b"<repomd stale/>");
        assert_eq!(
            kept(&ctx, b"<repomd stale/>").await.as_deref(),
            Some(&b"<repomd stale/>"[..])
        );
    }

    #[tokio::test]
    async fn a_changed_upstream_repomd_leaves_both_copies() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repodata/repomd.xml"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"<repomd v1/>".to_vec()))
            .up_to_n_times(1)
            .mount(&up)
            .await;
        serving(&up, REPOMD, b"<repomd v2/>", 1).await;
        let (ctx, _) = context(&up, |_| {});

        assert_eq!(get(&ctx, REPOMD).await.1, b"<repomd v1/>");
        assert_eq!(get(&ctx, REPOMD).await.1, b"<repomd v2/>");
        assert!(kept(&ctx, b"<repomd v1/>").await.is_some());
        assert!(kept(&ctx, b"<repomd v2/>").await.is_some());
    }

    #[tokio::test]
    async fn a_failed_keep_still_serves_the_repomd() {
        let up = MockServer::start().await;
        serving(&up, REPOMD, b"<repomd/>", 1).await;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, proxying(up.uri(), |_| {}));
        outage.fail_writes_of(&kept_key(b"<repomd/>"));

        let resp = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(location(&resp), None);
        assert_eq!(&body_bytes(resp).await[..], b"<repomd/>");
        assert!(kept(&ctx, b"<repomd/>").await.is_none());
    }

    #[tokio::test]
    async fn a_kept_repomd_is_no_request_path() {
        let up = MockServer::start().await;
        let (ctx, _) = context(&up, |_| {});
        ctx.state
            .storage
            .put(&kept_key(b"<repomd/>"), b"<repomd/>")
            .await
            .unwrap();
        let file = kept_key(b"<repomd/>").replace("rpm/fedora/", "");

        assert_eq!(get(&ctx, &file).await.0, StatusCode::BAD_REQUEST);
        let head = send(&ctx.app, Method::HEAD, &format!("/rpm/fedora/{file}"), "").await;
        assert_eq!(head.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn gc_eviction_and_retention_leave_a_kept_repomd() {
        let up = MockServer::start().await;
        let (ctx, _) = context(&up, |_| {});
        let storage = &ctx.state.storage;
        let key = kept_key(b"<repomd/>");
        storage.put(&key, b"<repomd/>").await.unwrap();
        storage
            .put("rpm/fedora/Packages/a-1.0-1.x86_64.rpm", &[0u8; 64])
            .await
            .unwrap();
        let locks: crate::PublishLocks = Arc::default();

        let gc = crate::gc::run_gc(storage, &locks, false, 0, false, 1).await;
        assert_eq!(gc.proxy_cache_eviction.evicted_files, 1);
        let rules = [crate::config::RetentionRule {
            registry: "rpm".to_string(),
            name_glob: None,
            keep_last: Some(0),
            older_than_days: None,
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
        }];
        crate::retention::run_retention(
            storage,
            &locks,
            None,
            crate::retention::hosted(&rules, false),
        )
        .await;

        assert_eq!(&storage.get(&key).await.unwrap()[..], b"<repomd/>");
    }

    #[tokio::test]
    async fn a_proxied_deb_index_keeps_no_copy_by_digest() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/dists/stable/Release"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"Origin: x".to_vec()))
            .mount(&up)
            .await;
        let uri = up.uri();
        let (storage, _) = op_counting_storage();
        let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
            cfg.deb.enabled = true;
            cfg.deb.metadata_ttl = 0;
            cfg.deb
                .proxies
                .insert("debian".to_string(), RepoProxyEntry::Simple(uri));
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/deb/debian/dists/stable/Release",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        for name in ["etag", "content-location", "x-nora-stale"] {
            assert!(resp.headers().get(name).is_none(), "{name}");
        }
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-cache");
        assert_eq!(&body_bytes(resp).await[..], b"Origin: x");
        let keys = ctx.state.storage.list("deb/").await.unwrap();
        assert!(keys.iter().all(|k| !k.contains(".nora-meta")), "{keys:?}");
    }

    const PRIMARY: &str = HASHED;
    const FILELISTS: &str = "repodata/filelists.xml.gz";

    fn index(files: &[&str]) -> Vec<u8> {
        let data: String = files
            .iter()
            .map(|f| format!("<data><location href=\"{f}\"/></data>"))
            .collect();
        format!("<repomd>{data}</repomd>").into_bytes()
    }

    fn digest(body: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(body))
    }

    fn pinned(body: &[u8], rest: &str) -> String {
        format!("@sha256:{}/{rest}", digest(body))
    }

    async fn keep(ctx: &TestContext, body: &[u8]) {
        ctx.state.storage.put(&kept_key(body), body).await.unwrap();
    }

    async fn store(ctx: &TestContext, file: &str, body: &[u8]) {
        ctx.state
            .storage
            .put(&format!("rpm/fedora/{file}"), body)
            .await
            .unwrap();
    }

    async fn asking_nothing() -> MockServer {
        let up = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&up)
            .await;
        up
    }

    async fn head(ctx: &TestContext, file: &str) -> (StatusCode, Option<String>) {
        let resp = send(&ctx.app, Method::HEAD, &format!("/rpm/fedora/{file}"), "").await;
        let length = resp
            .headers()
            .get("content-length")
            .map(|v| v.to_str().unwrap().to_string());
        (resp.status(), length)
    }

    fn location(resp: &axum::http::Response<axum::body::Body>) -> Option<String> {
        resp.headers()
            .get("content-location")
            .map(|v| v.to_str().unwrap().to_string())
    }

    #[tokio::test]
    async fn a_pinned_index_whose_files_are_stored_is_served_with_no_upstream_request() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[PRIMARY, FILELISTS]);
        keep(&ctx, &body).await;
        store(&ctx, PRIMARY, b"primary").await;
        store(&ctx, FILELISTS, b"filelists").await;

        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/rpm/fedora/{}", pinned(&body, REPOMD)),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/xml"
        );
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            "max-age=31536000, immutable"
        );
        assert_eq!(location(&resp), None);
        assert_eq!(&body_bytes(resp).await[..], &body[..]);
    }

    #[tokio::test]
    async fn a_missing_named_file_is_fetched_once_then_stored() {
        let up = MockServer::start().await;
        serving(&up, FILELISTS, b"filelists", 1).await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[PRIMARY, FILELISTS]);
        keep(&ctx, &body).await;
        store(&ctx, PRIMARY, b"primary").await;

        for _ in 0..2 {
            assert_eq!(
                get(&ctx, &pinned(&body, REPOMD)).await,
                (StatusCode::OK, body.clone())
            );
        }
        let stored = ctx
            .state
            .storage
            .get(&format!("rpm/fedora/{FILELISTS}"))
            .await;
        assert_eq!(&stored.unwrap()[..], b"filelists");
    }

    #[tokio::test]
    async fn a_named_file_the_upstream_lacks_is_502_until_the_upstream_has_it() {
        let up = MockServer::start().await;
        serving(&up, PRIMARY, b"primary", 1).await;
        Mock::given(method("GET"))
            .and(path(format!("/{FILELISTS}")))
            .respond_with(ResponseTemplate::new(404))
            .up_to_n_times(1)
            .mount(&up)
            .await;
        serving(&up, FILELISTS, b"filelists", 1).await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[PRIMARY, FILELISTS]);
        keep(&ctx, &body).await;

        assert_eq!(
            get(&ctx, &pinned(&body, REPOMD)).await.0,
            StatusCode::BAD_GATEWAY
        );
        let primary = ctx
            .state
            .storage
            .get(&format!("rpm/fedora/{PRIMARY}"))
            .await;
        assert_eq!(&primary.unwrap()[..], b"primary");
        assert_eq!(
            get(&ctx, &pinned(&body, REPOMD)).await,
            (StatusCode::OK, body.clone())
        );
    }

    #[tokio::test]
    async fn a_named_path_that_is_no_proxied_path_is_502() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        for href in [".nora-meta/x.json", "@sha256:aa/repodata/repomd.xml", "a?b"] {
            let body = index(&[href]);
            keep(&ctx, &body).await;
            assert_eq!(
                get(&ctx, &pinned(&body, REPOMD)).await.0,
                StatusCode::BAD_GATEWAY,
                "{href}"
            );
        }
    }

    #[tokio::test]
    async fn an_unknown_digest_is_404_and_a_malformed_one_or_an_empty_rest_is_400() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[]);

        assert_eq!(
            get(&ctx, &pinned(&body, REPOMD)).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            head(&ctx, &pinned(&body, REPOMD)).await.0,
            StatusCode::NOT_FOUND
        );
        let upper = format!("@sha256:{}/{REPOMD}", digest(&body).to_uppercase());
        let short = format!("@sha256:{}/{REPOMD}", &digest(&body)[1..]);
        let bare = format!("@sha256:{}", digest(&body));
        for file in [
            upper,
            short,
            bare,
            pinned(&body, ""),
            "@sha256:/repodata/repomd.xml".into(),
        ] {
            assert_eq!(get(&ctx, &file).await.0, StatusCode::BAD_REQUEST, "{file}");
            assert_eq!(head(&ctx, &file).await.0, StatusCode::BAD_REQUEST, "{file}");
        }
    }

    #[tokio::test]
    async fn kept_bytes_that_do_not_match_the_digest_are_500() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[]);
        ctx.state
            .storage
            .put(&kept_key(&body), b"other")
            .await
            .unwrap();

        assert_eq!(
            get(&ctx, &pinned(&body, REPOMD)).await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn a_pinned_path_other_than_the_index_gives_the_live_answer() {
        const PACKAGE: &str = "Packages/foo-1.0-1.x86_64.rpm";
        let up = MockServer::start().await;
        serving(&up, PACKAGE, b"rpmbytes", 1).await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[]);

        assert_eq!(
            get(&ctx, &pinned(&body, PACKAGE)).await,
            (StatusCode::OK, b"rpmbytes".to_vec())
        );
        assert_eq!(
            get(&ctx, PACKAGE).await,
            (StatusCode::OK, b"rpmbytes".to_vec())
        );
        assert_eq!(
            head(&ctx, &pinned(&body, PACKAGE)).await,
            head(&ctx, PACKAGE).await
        );
        assert_eq!(
            head(&ctx, &pinned(&body, "Packages/none.rpm")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get(&ctx, &pinned(&body, "a%3Fb")).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn the_pinned_signature_is_404() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[]);
        keep(&ctx, &body).await;

        let file = pinned(&body, "repodata/repomd.xml.asc");
        assert_eq!(get(&ctx, &file).await.0, StatusCode::NOT_FOUND);
        assert_eq!(head(&ctx, &file).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn head_of_a_kept_index_gives_its_length_with_no_fetch() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[FILELISTS]);
        keep(&ctx, &body).await;

        assert_eq!(
            head(&ctx, &pinned(&body, REPOMD)).await,
            (StatusCode::OK, Some(body.len().to_string()))
        );
        assert!(ctx
            .state
            .storage
            .stat(&format!("rpm/fedora/{FILELISTS}"))
            .await
            .is_none());
    }

    #[tokio::test]
    async fn an_old_pin_still_serves_its_index_and_files_after_the_upstream_moved_on() {
        let up = MockServer::start().await;
        let v1 = index(&[PRIMARY, FILELISTS]);
        serving(&up, REPOMD, &v1, 1).await;
        serving(&up, PRIMARY, b"primary", 1).await;
        serving(&up, FILELISTS, b"filelists v1", 1).await;
        let (ctx, _) = context(&up, |_| {});

        let live = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
        let pin = location(&live).unwrap();
        assert_eq!(pin, format!("/rpm/fedora/{}", pinned(&v1, REPOMD)));
        assert_eq!(
            get(&ctx, &pinned(&v1, REPOMD)).await,
            (StatusCode::OK, v1.clone())
        );

        up.reset().await;
        let v2 = index(&["repodata/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-primary.xml.gz"]);
        serving(&up, REPOMD, &v2, 1).await;
        let (_, live) = get(&ctx, REPOMD).await;
        assert_eq!(live, v2);

        let resp = send(&ctx.app, Method::GET, &pin, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], &v1[..]);
        assert_eq!(
            get(&ctx, &pinned(&v1, PRIMARY)).await,
            (StatusCode::OK, b"primary".to_vec())
        );
    }

    #[tokio::test]
    async fn a_live_repomd_names_its_pin_on_a_hit_a_fetch_and_a_stale_serve() {
        let hit = asking_nothing().await;
        let (ctx, _) = context(&hit, |cfg| cfg.rpm.metadata_ttl = 3600);
        store(&ctx, REPOMD, b"<repomd revision=\"hit\"/>").await;
        let fetched = MockServer::start().await;
        serving(&fetched, REPOMD, b"<repomd revision=\"fetched\"/>", 1).await;
        let (fetch_ctx, _) = context(&fetched, |_| {});
        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&down)
            .await;
        let (stale_ctx, _) = context(&down, |_| {});
        store(&stale_ctx, REPOMD, b"<repomd revision=\"stale\"/>").await;

        for (ctx, body) in [
            (&ctx, &b"<repomd revision=\"hit\"/>"[..]),
            (&fetch_ctx, b"<repomd revision=\"fetched\"/>"),
            (&stale_ctx, b"<repomd revision=\"stale\"/>"),
        ] {
            let resp = send(&ctx.app, Method::GET, "/rpm/fedora/repodata/repomd.xml", "").await;
            let pin = location(&resp).unwrap();
            assert_eq!(
                pin,
                format!("/rpm/fedora/@sha256:{}/{REPOMD}", digest(body))
            );
            assert_eq!(&body_bytes(resp).await[..], body);
            let resp = send(&ctx.app, Method::GET, &pin, "").await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(&body_bytes(resp).await[..], body);
        }
    }

    #[tokio::test]
    async fn a_hosted_repo_keeps_its_answers_for_a_pinned_form() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        let body = index(&[]);
        ctx.state
            .storage
            .put("rpm/hosted/repodata/repomd.xml", &body)
            .await
            .unwrap();
        keep(&ctx, &body).await;

        let resp = send(&ctx.app, Method::GET, "/rpm/hosted/repodata/repomd.xml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(location(&resp), None);
        let file = format!("/rpm/hosted/{}", pinned(&body, REPOMD));
        assert_eq!(
            send(&ctx.app, Method::GET, &file, "").await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&ctx.app, Method::HEAD, &file, "").await.status(),
            StatusCode::NOT_FOUND
        );
    }

    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn a_package_with_a_hashed_repodata_name_meets_the_quarantine_like_any_package() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"heldrpm".to_vec()))
            .mount(&up)
            .await;
        let (ctx, _) = context(&up, |cfg| {
            cfg.curation.rpm.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
        });

        for name in ["held-1.0-1.x86_64.rpm", "held-1.0-1.x86_64.DRPM"] {
            let file = format!("repodata/{HEX}-{name}");
            for asked in [file.clone(), format!("@sha256:{HEX}/{file}")] {
                assert_eq!(get(&ctx, &asked).await.0, StatusCode::FORBIDDEN, "{asked}");
            }
            let package = format!("Packages/{name}");
            store(&ctx, &file, b"heldrpm").await;
            store(&ctx, &package, b"heldrpm").await;
            let held = head(&ctx, &package).await.0;
            assert_ne!(held, StatusCode::OK, "{package}");
            for asked in [file.clone(), format!("@sha256:{HEX}/{file}")] {
                assert_eq!(get(&ctx, &asked).await.0, StatusCode::FORBIDDEN, "{asked}");
                assert_eq!(head(&ctx, &asked).await.0, held, "{asked}");
            }
        }
    }

    #[tokio::test]
    async fn a_pinned_index_fills_only_metadata_files_under_repodata() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        store(&ctx, PRIMARY, b"primary").await;
        let hashed_package = format!("repodata/{HEX}-a-1.0-1.x86_64.drpm");
        for href in [
            "Packages/a-1.0-1.x86_64.rpm",
            "repodata/a-1.0-1.x86_64.rpm",
            &hashed_package,
            "metadata/filelists.xml.gz",
            "filelists.xml.gz",
            "repodata/repomd.xml",
        ] {
            let body = index(&[PRIMARY, href]);
            keep(&ctx, &body).await;
            assert_eq!(
                get(&ctx, &pinned(&body, REPOMD)).await.0,
                StatusCode::BAD_GATEWAY,
                "{href}"
            );
            let key = format!("rpm/fedora/{href}");
            assert!(ctx.state.storage.stat(&key).await.is_none(), "{href}");
        }
    }

    #[tokio::test]
    async fn every_well_formed_way_of_naming_a_location_is_filled() {
        let up = MockServer::start().await;
        let files = [
            "repodata/single.xml.gz",
            "repodata/spaced.xml.gz",
            "repodata/prefixed.xml.gz",
            "repodata/escaped-name.xml.gz",
        ];
        for file in files {
            serving(&up, file, file.as_bytes(), 1).await;
        }
        let (ctx, _) = context(&up, |_| {});
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <data type="primary"><location href='repodata/single.xml.gz'/></data>
  <data type="filelists"><location href = "repodata/spaced.xml.gz"/></data>
  <data type="other"><rpm:location href="repodata/prefixed.xml.gz"></rpm:location></data>
  <data type="group"><location href="repodata/escaped&#45;name.xml.gz"/></data>
</repomd>
"#;
        keep(&ctx, body).await;

        assert_eq!(
            get(&ctx, &pinned(body, REPOMD)).await,
            (StatusCode::OK, body.to_vec())
        );
        for file in files {
            let stored = ctx.state.storage.get(&format!("rpm/fedora/{file}")).await;
            assert_eq!(&stored.unwrap()[..], file.as_bytes(), "{file}");
        }
    }

    #[tokio::test]
    async fn an_index_the_pin_cannot_read_whole_is_502_and_asks_nothing() {
        let up = asking_nothing().await;
        let (ctx, _) = context(&up, |_| {});
        for body in [
            r#"<repomd><data><location href="repodata/a.xml.gz"/></repomd>"#,
            r#"<repomd><data><location href="repodata/a.xml.gz"/></data>"#,
            r#"<repomd><data><location/></data></repomd>"#,
            r#"<repomd><data><location href="repodata/a.xml.gz" href="repodata/b.xml.gz"/></data></repomd>"#,
            r#"<repomd><data><location xml:base="https://mirror.example/" href="repodata/a.xml.gz"/></data></repomd>"#,
            r#"<repomd><data><location href="repodata/&unknown;.xml.gz"/></data></repomd>"#,
            r#"<repomd><data xml:base="https://mirror.example/"><location href="repodata/a.xml.gz"/></data></repomd>"#,
            "",
            "upstream error",
            r#"<html><body><location href="repodata/a.xml.gz"/></body></html>"#,
            r#"<repomd/><repomd><data><location href="repodata/a.xml.gz"/></data></repomd>"#,
            r#"<repomd/>trailing"#,
        ] {
            keep(&ctx, body.as_bytes()).await;
            assert_eq!(
                get(&ctx, &pinned(body.as_bytes(), REPOMD)).await.0,
                StatusCode::BAD_GATEWAY,
                "{body}"
            );
        }
        let stored = ctx
            .state
            .storage
            .list("rpm/fedora/repodata/")
            .await
            .unwrap();
        assert!(stored.is_empty(), "{stored:?}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod source_package_tests {
    use super::*;
    use crate::test_helpers::{body_bytes, create_test_context, send, TestContext};
    use axum::http::Method;
    use std::io::Read;

    fn binary_rpm(arch: &str) -> Vec<u8> {
        let pkg = rpm::PackageBuilder::new("hello", "1.0", "MIT", arch, "t")
            .release("1")
            .build()
            .unwrap();
        let mut buf = Vec::new();
        pkg.write(&mut buf).unwrap();
        buf
    }

    pub(crate) fn source_rpm(binary: Vec<u8>) -> Vec<u8> {
        without_header_entry(binary, rpm::IndexTag::RPMTAG_SOURCERPM)
    }

    fn without_header_entry(mut rpm: Vec<u8>, tag: rpm::IndexTag) -> Vec<u8> {
        const INTRO: usize = 16;
        const ENTRY: usize = 16;
        let header = PackageMetadata::parse(&mut &rpm[..])
            .unwrap()
            .get_package_segment_offsets()
            .header as usize;
        let count_at = header + 8..header + 12;
        let count = u32::from_be_bytes(rpm[count_at.clone()].try_into().unwrap());
        let tag = (tag as u32).to_be_bytes();
        let entry = (0..count as usize)
            .map(|i| header + INTRO + i * ENTRY)
            .find(|at| rpm[*at..].starts_with(&tag))
            .unwrap();
        rpm.drain(entry..entry + ENTRY);
        rpm[count_at].copy_from_slice(&(count - 1).to_be_bytes());
        rpm
    }

    async fn put(ctx: &TestContext, file: &str, body: Vec<u8>) {
        let resp = send(&ctx.app, Method::PUT, &format!("/rpm/myrepo/{file}"), body).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn sidecar(ctx: &TestContext, file: &str) -> serde_json::Value {
        let stored = ctx.state.storage.get(&sidecar_key("myrepo", file)).await;
        serde_json::from_slice(&stored.unwrap()).unwrap()
    }

    async fn listed(ctx: &TestContext, kind: &str) -> Vec<String> {
        let keys = ctx
            .state
            .storage
            .list("rpm/myrepo/repodata/")
            .await
            .unwrap();
        let suffix = format!("-{kind}.xml.gz");
        let key = keys.iter().find(|key| key.ends_with(&suffix)).unwrap();
        let resp = send(&ctx.app, Method::GET, &format!("/{key}"), "").await;
        let mut xml = String::new();
        flate2::read::GzDecoder::new(&body_bytes(resp).await[..])
            .read_to_string(&mut xml)
            .unwrap();
        xml.split("<package ").skip(1).map(String::from).collect()
    }

    async fn assert_listed(ctx: &TestContext, arches: &[&str]) {
        for (kind, open, close) in [
            ("primary", "<arch>", "</arch>"),
            ("filelists", "arch=\"", "\""),
            ("other", "arch=\"", "\""),
        ] {
            let packages = listed(ctx, kind).await;
            assert_eq!(packages.len(), arches.len(), "{kind}: {packages:?}");
            for (package, arch) in packages.iter().zip(arches) {
                let arch = format!("{open}{arch}{close}");
                assert!(package.contains(&arch), "{kind}: no {arch} in {package}");
            }
        }
    }

    async fn assert_primary_arch_of(ctx: &TestContext, file: &str, arch: &str) {
        let href = format!("<location href=\"{file}\"");
        let packages = listed(ctx, "primary").await;
        let package = packages.iter().find(|p| p.contains(&href)).unwrap();
        assert!(
            package.contains(&format!("<arch>{arch}</arch>")),
            "{package}"
        );
    }

    #[tokio::test]
    async fn an_uploaded_source_package_is_listed_as_src() {
        let ctx = create_test_context();
        let body = source_rpm(binary_rpm("x86_64"));
        let md = PackageMetadata::parse(&mut &body[..]).unwrap();
        assert_eq!(md.get_arch().unwrap(), "x86_64");
        assert!(md.get_source_rpm().is_err());

        put(&ctx, "hello-1.0-1.src.rpm", body).await;
        put(&ctx, "hello-1.0-1.x86_64.rpm", binary_rpm("x86_64")).await;

        let pushed: Vec<String> = ctx
            .state
            .activity
            .all()
            .into_iter()
            .map(|e| e.artifact)
            .collect();
        assert_eq!(
            pushed,
            ["myrepo/hello-1.0-1.x86_64", "myrepo/hello-1.0-1.x86_64"]
        );
        assert_listed(&ctx, &["src", "x86_64"]).await;
        assert_primary_arch_of(&ctx, "hello-1.0-1.src.rpm", "src").await;
        assert_primary_arch_of(&ctx, "hello-1.0-1.x86_64.rpm", "x86_64").await;
        assert_eq!(sidecar(&ctx, "hello-1.0-1.src.rpm").await["arch"], "x86_64");
    }

    #[tokio::test]
    async fn a_source_record_stored_with_its_header_arch_is_listed_as_src() {
        let ctx = create_test_context();
        for (file, sourcerpm) in [
            ("hello-1.0-1.noarch.rpm", "hello-1.0-1.src.rpm"),
            ("hello-1.0-1.src.rpm", ""),
        ] {
            put(&ctx, file, binary_rpm("noarch")).await;
            let mut record = sidecar(&ctx, file).await;
            assert_eq!(record["sourcerpm"], "(none)");
            record["sourcerpm"] = sourcerpm.into();
            let stored = serde_json::to_vec(&record).unwrap();
            let key = sidecar_key("myrepo", file);
            ctx.state.storage.put(&key, &stored).await.unwrap();
        }

        let resp = send(&ctx.app, Method::POST, "/rpm/myrepo/-/reindex", "").await;
        assert_eq!(resp.status(), StatusCode::OK);

        assert_listed(&ctx, &["noarch", "src"]).await;
        assert_primary_arch_of(&ctx, "hello-1.0-1.src.rpm", "src").await;
        assert_primary_arch_of(&ctx, "hello-1.0-1.noarch.rpm", "noarch").await;
        assert_eq!(sidecar(&ctx, "hello-1.0-1.src.rpm").await["arch"], "noarch");
        let page =
            crate::ui::api::get_generic_detail(&ctx.state.storage, "rpm", "myrepo", false, true)
                .await;
        let rows: Vec<&str> = page.versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(rows, ["hello-1.0-1.src", "hello-1.0-1.noarch"]);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod object_store_names_tests {
    use axum::http::{Method, StatusCode};

    use super::{integration_tests::build_test_rpm, location_hrefs, package_key};
    use crate::test_helpers::{body_bytes, create_test_context_in_memory, send, TestContext};

    const ENCODED_VERSIONS: [&str; 2] = ["1.0~rc1", "1.0^git1"];

    fn package(version: &str) -> String {
        format!("pkg-{version}.rpm")
    }

    async fn upload(ctx: &TestContext, repo: &str, version: &str) -> StatusCode {
        let uri = format!("/rpm/{repo}/{}", package(version));

        send(&ctx.app, Method::PUT, &uri, build_test_rpm("pkg", version))
            .await
            .status()
    }

    async fn repodata(ctx: &TestContext, repo: &str) -> Vec<String> {
        let uri = format!("/rpm/{repo}/repodata/repomd.xml");

        let repomd = body_bytes(send(&ctx.app, Method::GET, &uri, "").await).await;

        location_hrefs(std::str::from_utf8(&repomd).unwrap())
    }

    async fn indexed(ctx: &TestContext, repo: &str) -> Vec<String> {
        let files = repodata(ctx, repo).await;

        let Some(primary) = files.first() else {
            return Vec::new();
        };

        let uri = format!("/rpm/{repo}/{primary}");

        let gz = body_bytes(send(&ctx.app, Method::GET, &uri, "").await).await;

        let xml = std::io::read_to_string(flate2::read::GzDecoder::new(&gz[..])).unwrap();

        location_hrefs(&xml)
    }

    #[tokio::test]
    async fn an_upload_of_an_encoded_name_and_the_next_upload_are_created() {
        let mut answers = Vec::new();

        for version in ENCODED_VERSIONS {
            let ctx = create_test_context_in_memory(|_| {});

            answers.push(upload(&ctx, "hosted", version).await);

            answers.push(upload(&ctx, "hosted", "2.0").await);
        }

        assert_eq!(answers, [StatusCode::CREATED; 4]);
    }

    #[tokio::test]
    async fn the_index_names_a_package_with_an_encoded_name_and_the_next_one() {
        let mut names = Vec::new();

        for version in ENCODED_VERSIONS {
            let ctx = create_test_context_in_memory(|_| {});

            upload(&ctx, "hosted", version).await;

            upload(&ctx, "hosted", "2.0").await;

            names.push(indexed(&ctx, "hosted").await);
        }

        assert_eq!(
            names,
            ENCODED_VERSIONS.map(|version| vec![package(version), package("2.0")])
        );
    }

    #[tokio::test]
    async fn a_reindex_adopts_a_package_under_an_encoded_name() {
        let cases = [
            ("hosted", "1.0~rc1"),
            ("hosted", "1.0^git1"),
            ("ci~run", "1.0"),
        ];

        let mut names = Vec::new();

        for (repo, version) in cases {
            let ctx = create_test_context_in_memory(|_| {});

            let key = package_key(repo, &package(version));

            let body = build_test_rpm("pkg", version);

            ctx.state.storage.put(&key, &body).await.unwrap();

            send(
                &ctx.app,
                Method::POST,
                &format!("/rpm/{repo}/-/reindex"),
                "",
            )
            .await;

            names.push(indexed(&ctx, repo).await);
        }

        assert_eq!(names, cases.map(|(_, version)| vec![package(version)]));
    }

    #[tokio::test]
    async fn an_upload_keeps_only_the_live_repodata_of_a_repository_with_an_encoded_name() {
        let ctx = create_test_context_in_memory(|_| {});

        upload(&ctx, "ci~run", "1.0").await;

        upload(&ctx, "ci~run", "2.0").await;

        let mut live = repodata(&ctx, "ci~run").await;

        live.sort_unstable();

        let mut stored: Vec<String> = ctx
            .state
            .storage
            .list("rpm/ci~run/repodata/")
            .await
            .unwrap()
            .iter()
            .filter(|key| key.ends_with(".gz"))
            .filter_map(|key| key.splitn(3, '/').nth(2).map(String::from))
            .collect();

        stored.sort_unstable();

        assert_eq!((stored.len(), stored), (3, live));
    }
}
