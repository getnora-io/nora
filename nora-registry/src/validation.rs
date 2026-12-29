// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Input validation for artifact registry paths and identifiers
//!
//! Provides security validation to prevent path traversal attacks and
//! ensure inputs conform to protocol specifications.

use axum::{
    body::Body,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::fmt;

/// Validation errors. Non-exhaustive: a new refusal adds a variant without breaking
/// code that matches on it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ValidationError {
    /// Path contains traversal sequences (../, etc.)
    PathTraversal,
    /// Docker image name is invalid
    InvalidDockerName(String),
    /// Content digest is invalid
    InvalidDigest(String),
    /// Tag/reference is invalid
    InvalidReference(String),
    /// Input is empty
    EmptyInput,
    /// Input exceeds maximum length
    TooLong { max: usize, actual: usize },
    /// Contains forbidden characters
    ForbiddenCharacter(char),
    /// Names a path the storage reserves for itself
    ReservedPath(&'static str),
    /// Has an empty path segment (`a//b`, `a/b/`): it would name the same stored object as
    /// the key without it
    EmptySegment,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathTraversal => write!(f, "Path traversal detected"),
            Self::InvalidDockerName(reason) => write!(f, "Invalid Docker name: {}", reason),
            Self::InvalidDigest(reason) => write!(f, "Invalid digest: {}", reason),
            Self::InvalidReference(reason) => write!(f, "Invalid reference: {}", reason),
            Self::EmptyInput => write!(f, "Input cannot be empty"),
            Self::TooLong { max, actual } => {
                write!(f, "Input exceeds maximum length ({} > {})", actual, max)
            }
            Self::ForbiddenCharacter(c) => write!(f, "Forbidden character: {:?}", c),
            Self::EmptySegment => write!(f, "Empty path segment"),
            Self::ReservedPath(p) => write!(f, "Reserved path: {}", p),
        }
    }
}

impl std::error::Error for ValidationError {}

/// Case-insensitive suffix check for file extensions.
///
/// Avoids allocating a lowercased copy of the whole string.
pub fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Maximum allowed storage key length
const MAX_KEY_LENGTH: usize = 1024;

/// Service directory under the local storage root where writes in progress are
/// staged, and where a start removes what dead instances left. Not a storage key:
/// [`validate_storage_key`] refuses a key whose first segment names it, so no request,
/// restored archive or migrated bucket can place a key there.
pub const STAGING_DIR: &str = ".nora-staging";

/// Service directory under the local storage root where coordination keeps its `flock(2)`
/// files, one per lock name (`<storage.path>/.nora-locks/`, see `coordination`). Not a storage
/// key either: a client that could write there could hold a lock, or replace one (#796).
pub const LOCK_DIR: &str = ".nora-locks";

/// Maximum Docker name length
const MAX_DOCKER_NAME_LENGTH: usize = 256;

/// Maximum tag/reference length
const MAX_REFERENCE_LENGTH: usize = 128;

/// Validate and sanitize a storage key to prevent path traversal attacks.
///
/// Rejects keys containing:
/// - `..` path traversal sequences
/// - Leading `/` or `\` (absolute paths)
/// - Null bytes
/// - Empty segments
/// - ASCII control bytes (`\t`, `\n`, `\r`, …): a key may become an upstream URL, and the URL
///   parser drops them. `?` and `#` are not refused here: a storage key is a plain name (raw files
///   keep them, as v1.4.4 stored them), and each format that builds an upstream URL from a name
///   refuses them in its own name check, where the URL would cut at them
pub fn validate_storage_key(key: &str) -> Result<(), ValidationError> {
    if key.is_empty() {
        return Err(ValidationError::EmptyInput);
    }

    if key.len() > MAX_KEY_LENGTH {
        return Err(ValidationError::TooLong {
            max: MAX_KEY_LENGTH,
            actual: key.len(),
        });
    }

    // Reject non-ASCII characters — all registry paths are ASCII-only
    if let Some(ch) = key.chars().find(|c| !c.is_ascii()) {
        return Err(ValidationError::ForbiddenCharacter(ch));
    }

    // Check for null bytes
    if key.contains('\0') {
        return Err(ValidationError::ForbiddenCharacter('\0'));
    }

    // ASCII control bytes. A key may go on into an upstream URL, and the URL parser drops `\t\n\r`:
    // `ev%09il` would reach the upstream as `evil`, and curation (which saw `ev\til`) would not
    // match a rule for `evil`. `?` and `#` are left to the formats that build a URL from a name,
    // see above.
    if let Some(ch) = key.chars().find(|c| c.is_ascii_control()) {
        return Err(ValidationError::ForbiddenCharacter(ch));
    }

    // The local backend's staging directory: a start deletes what dead instances
    // left there, so a key in it would be deleted too.
    if key
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case(STAGING_DIR))
    {
        return Err(ValidationError::ReservedPath(STAGING_DIR));
    }

    // The coordination lock directory: a key there would let a client create or replace the
    // file a `flock` is taken on (#796).
    if key
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case(LOCK_DIR))
    {
        return Err(ValidationError::ReservedPath(LOCK_DIR));
    }

    // Check for absolute paths
    if key.starts_with('/') || key.starts_with('\\') {
        return Err(ValidationError::PathTraversal);
    }

    // Check for path traversal patterns
    if key.contains("..") {
        return Err(ValidationError::PathTraversal);
    }

    // Check for backslash (Windows path separator)
    if key.contains('\\') {
        return Err(ValidationError::PathTraversal);
    }

    // Check each segment. An empty one (`a//b`, `a/b/`) is refused: the local backend
    // joins `a//b` to the same file as `a/b`, and object stores drop empty path parts, so
    // the key would be a second name for another key's object — and curation, pins and
    // namespace checks keyed by the string would see a different key than the bytes.
    for segment in key.split('/') {
        if segment.is_empty() {
            return Err(ValidationError::EmptySegment);
        }
        if segment == "." || segment == ".." {
            return Err(ValidationError::PathTraversal);
        }
    }

    Ok(())
}

/// Whether `name`, taken from a request where it must stand for exactly one path segment (a
/// PyPI project, a cargo version), is one: no `/` — a `%2F` in the URL decodes to one — and a
/// valid storage key on its own, so no empty, `.` or `..` segment either. Anything else would
/// name another artifact's files.
pub fn is_one_segment(name: &str) -> bool {
    !name.contains('/') && validate_storage_key(name).is_ok()
}

/// The storage key a listing prefix stands for: the prefix without the one `/` it may end
/// in (`npm/pkg/versions/` lists what is under `npm/pkg/versions`). A listing validates this
/// key with [`validate_storage_key`], so a prefix with any other empty segment is refused.
pub fn listing_key(prefix: &str) -> &str {
    prefix.strip_suffix('/').unwrap_or(prefix)
}

/// Validate Docker image name per OCI distribution spec.
///
/// Valid names:
/// - Lowercase letters, digits, underscores, dots, hyphens
/// - May contain path separators (/)
/// - Each component must start with alphanumeric
/// - Max 256 characters
///
/// Examples:
/// - `nginx` ✓
/// - `library/nginx` ✓
/// - `my-org/my-image` ✓
/// - `NGINX` ✗ (uppercase)
/// - `../escape` ✗ (path traversal)
pub fn validate_docker_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() {
        return Err(ValidationError::EmptyInput);
    }

    if name.len() > MAX_DOCKER_NAME_LENGTH {
        return Err(ValidationError::TooLong {
            max: MAX_DOCKER_NAME_LENGTH,
            actual: name.len(),
        });
    }

    // Check for path traversal
    if name.contains("..") {
        return Err(ValidationError::PathTraversal);
    }

    // Must contain only valid characters
    for c in name.chars() {
        if !matches!(c, 'a'..='z' | '0'..='9' | '_' | '.' | '-' | '/') {
            if c.is_ascii_uppercase() {
                return Err(ValidationError::InvalidDockerName(
                    "must be lowercase".to_string(),
                ));
            }
            return Err(ValidationError::ForbiddenCharacter(c));
        }
    }

    // Cannot start with separator
    if name.starts_with('/') || name.starts_with('.') || name.starts_with('-') {
        return Err(ValidationError::InvalidDockerName(
            "cannot start with separator or special character".to_string(),
        ));
    }

    // Cannot end with separator
    if name.ends_with('/') {
        return Err(ValidationError::InvalidDockerName(
            "cannot end with /".to_string(),
        ));
    }

    // No consecutive separators (except ..)
    if name.contains("//") || name.contains("--") || name.contains("__") {
        return Err(ValidationError::InvalidDockerName(
            "consecutive separators not allowed".to_string(),
        ));
    }

    // Each path segment must start with alphanumeric
    for segment in name.split('/') {
        if segment.is_empty() {
            return Err(ValidationError::InvalidDockerName(
                "empty path segment".to_string(),
            ));
        }
        // Safety: segment.is_empty() checked above, but use match for defense-in-depth
        let Some(first) = segment.chars().next() else {
            return Err(ValidationError::InvalidDockerName(
                "empty path segment".to_string(),
            ));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(ValidationError::InvalidDockerName(
                "segment must start with alphanumeric".to_string(),
            ));
        }
    }

    Ok(())
}

/// Validate content digest format.
///
/// Supported formats:
/// - `sha256:<64 hex chars>`
/// - `sha512:<128 hex chars>`
///
/// Examples:
/// - `sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4` ✓
/// - `sha256:ABC` ✗ (uppercase)
/// - `md5:abc` ✗ (unsupported algorithm)
pub fn validate_digest(digest: &str) -> Result<(), ValidationError> {
    if digest.is_empty() {
        return Err(ValidationError::EmptyInput);
    }

    // Check for path traversal (shouldn't be in digest but defensive check)
    if digest.contains("..") || digest.contains('/') {
        return Err(ValidationError::PathTraversal);
    }

    let parts: Vec<&str> = digest.splitn(2, ':').collect();
    if parts.len() != 2 {
        return Err(ValidationError::InvalidDigest(
            "missing algorithm prefix (expected algo:hash)".to_string(),
        ));
    }

    let (algo, hash) = (parts[0], parts[1]);

    match algo {
        "sha256" => {
            if hash.len() != 64 {
                return Err(ValidationError::InvalidDigest(format!(
                    "sha256 hash must be 64 characters, got {}",
                    hash.len()
                )));
            }
        }
        "sha512" => {
            if hash.len() != 128 {
                return Err(ValidationError::InvalidDigest(format!(
                    "sha512 hash must be 128 characters, got {}",
                    hash.len()
                )));
            }
        }
        _ => {
            return Err(ValidationError::InvalidDigest(format!(
                "unsupported algorithm: {} (use sha256 or sha512)",
                algo
            )));
        }
    }

    // Hash must be lowercase hex
    for c in hash.chars() {
        if !matches!(c, '0'..='9' | 'a'..='f') {
            if c.is_ascii_uppercase() {
                return Err(ValidationError::InvalidDigest(
                    "hash must be lowercase hex".to_string(),
                ));
            }
            return Err(ValidationError::InvalidDigest(format!(
                "invalid character in hash: {:?}",
                c
            )));
        }
    }

    Ok(())
}

/// Validate Docker tag or reference (tag or digest).
///
/// Tags:
/// - Alphanumeric, dots, underscores, hyphens
/// - Max 128 characters
/// - Must start with alphanumeric
///
/// References may also be digests (sha256:...).
pub fn validate_docker_reference(reference: &str) -> Result<(), ValidationError> {
    if reference.is_empty() {
        return Err(ValidationError::EmptyInput);
    }

    if reference.len() > MAX_REFERENCE_LENGTH {
        return Err(ValidationError::TooLong {
            max: MAX_REFERENCE_LENGTH,
            actual: reference.len(),
        });
    }

    // Check for path traversal
    if reference.contains("..") || reference.contains('/') {
        return Err(ValidationError::PathTraversal);
    }

    // If it looks like a digest, validate as digest
    if reference.starts_with("sha256:") || reference.starts_with("sha512:") {
        return validate_digest(reference);
    }

    // Validate as tag
    // Safety: empty check at function start, but use let-else for defense-in-depth
    let Some(first) = reference.chars().next() else {
        return Err(ValidationError::EmptyInput);
    };
    if !first.is_ascii_alphanumeric() {
        return Err(ValidationError::InvalidReference(
            "tag must start with alphanumeric".to_string(),
        ));
    }

    for c in reference.chars() {
        if !matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-') {
            return Err(ValidationError::ForbiddenCharacter(c));
        }
    }

    // A tag's manifest is stored as `<tag>.json` beside its sidecars `<tag>.meta.json` and
    // `<tag>.stats.json`. A tag named `<other>.meta` or `<other>.stats` would therefore read,
    // overwrite or delete another tag's sidecar, so no such tag is accepted.
    if [".meta", ".stats"]
        .iter()
        .any(|stem| ends_with_ci(reference, stem))
    {
        return Err(ValidationError::InvalidReference(
            "a tag may not end in .meta or .stats: NORA stores its metadata files under those names".to_string(),
        ));
    }

    Ok(())
}

/// Middleware that rejects requests with null bytes or double-encoding in the URI path.
///
/// Null bytes in URLs are used in path-traversal attacks. Axum URL-decodes
/// `%00` before passing the path to handlers, which can cause panics or
/// unexpected 500 errors. This middleware intercepts null bytes early and
/// returns a clean 400 Bad Request.
///
/// It ALSO rejects any raw path that still holds a `%` once decoded
/// ([`decodes_to_no_percent`]), the signature of double- (or deeper) encoding.
/// Handlers validate and match names on the path as the router decoded it ONCE
/// (`validate_storage_key`, the curation blocklist, `internal_namespaces`), but
/// the effective name/path is decoded AGAIN downstream — by `reqwest`/`Url` when
/// building the upstream URL (`%2e%2e` collapses → path traversal past the
/// upstream prefix, carrying NORA's proxy credential) and by the upstream server
/// itself (`%65`→`e`, `%40`→`@` → a blocklisted or internal name slips the
/// guard). A `%` survives one decode as `%25` and as a `%` that opens no escape
/// (`%%32%65` decodes to `%2e`), so the rule is the escapes the path may hold,
/// not the one way to over-encode: a legitimate registry path never carries a
/// literal `%`, and this closes the class at every depth and for every format
/// at one chokepoint, before auth and before any handler.
///
/// The decision is [`edge_refusal`] of the raw path alone; the middleware only
/// answers it, for every method and before the inner layers run.
pub async fn reject_null_bytes_middleware(request: Request<Body>, next: Next) -> Response {
    match edge_refusal(request.uri().path()) {
        Some(refusal) => (StatusCode::BAD_REQUEST, refusal.message()).into_response(),
        None => next.run(request).await,
    }
}

/// Why the edge refuses a request path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EdgeRefusal {
    /// A literal null byte, or one encoded once or twice.
    NullByte,
    /// A `%` that one decode leaves in the path.
    DoubleEncoded,
}

impl EdgeRefusal {
    /// The body of the `400` answer.
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::NullByte => "Bad Request: null byte in URL path",
            Self::DoubleEncoded => "Bad Request: double-encoded sequence in URL path",
        }
    }
}

/// The edge verdict on a raw request path (hyper does not decode it): `None`
/// passes it on. A null byte, literal or encoded, keeps its own reason ahead of
/// the double-encoding one, which `%2500` matches too.
pub(crate) fn edge_refusal(path: &str) -> Option<EdgeRefusal> {
    if path.contains('\0') || path.contains("%00") || path.contains("%2500") {
        Some(EdgeRefusal::NullByte)
    } else if !decodes_to_no_percent(path) {
        Some(EdgeRefusal::DoubleEncoded)
    } else {
        None
    }
}

/// Whether `path` (raw, as it came in) holds no `%` once decoded: every `%` in
/// it opens a two-hex-digit escape, and none of them is `%25`. A `%` that opens
/// no escape is kept by the decode as it is, so `%%32%65` decodes to `%2e`, and
/// `%2%65` too; `%25` decodes to `%` itself (white list: the escapes the path
/// may hold, not the forms of double encoding).
pub(crate) fn decodes_to_no_percent(path: &str) -> bool {
    let mut rest = path.as_bytes();
    while let Some(at) = rest.iter().position(|&byte| byte == b'%') {
        match rest.get(at + 1..at + 3) {
            Some(&[high, low])
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() && [high, low] != *b"25" =>
            {
                rest = &rest[at + 3..];
            }
            _ => return false,
        }
    }
    true
}

/// Match an artifact namespace `value` (a slash-separated coordinate such as
/// `myorg/repo`) against a scope `pattern` using segment-aware glob semantics.
///
/// This is used to enforce OIDC `namespace_scope` and is intentionally **not**
/// the same matcher as the `sub`-claim glob in the OIDC provider: that one is
/// substring/contains-based and is unsafe for `/`-separated paths (e.g. `org*`
/// would match `org-evil`). This matcher is anchored at both ends and treats
/// `/` as a hard segment boundary.
///
/// Semantics (`*` never matches across `/` — a segment boundary is hard):
/// - the whole pattern `"*"` matches anything — the universal, backward-compatible
///   no-op used by the default `namespace_scope = ["*"]`.
/// - a `**` segment matches zero or more segments (`github/**` matches `github`,
///   `github/a`, and `github/a/b`). `**` is only a wildcard as a whole segment.
/// - within a segment, `*` matches any run of non-`/` characters: a bare `*`
///   segment matches exactly one segment (`github/*` matches `github/repo` but
///   not `github/a/b`), and `team-*-dev` matches `team-alpha-dev` but never
///   `team-alpha/dev`.
/// - segments without `*` must match literally.
///
/// Note `github*/x` matches `github-evil/x` — an intra-segment trailing `*`
/// behaves like any glob. Scopes that must not capture sibling namespaces
/// should end the literal part at a `/` boundary (`github/**`, not `github*`).
///
/// # Examples
/// ```ignore
/// assert!(namespace_match("*", "anything/at/all"));
/// assert!(namespace_match("github/*", "github/repo"));
/// assert!(!namespace_match("github/*", "github-evil/x"));
/// assert!(!namespace_match("github/*", "github/a/b"));
/// assert!(namespace_match("github/**", "github/a/b"));
/// assert!(namespace_match("team-*-dev", "team-alpha-dev"));
/// assert!(!namespace_match("team-*-dev", "team-alpha/dev"));
/// ```
pub fn namespace_match(pattern: &str, value: &str) -> bool {
    // Universal no-op: the default scope, and any explicit `*`, matches everything.
    if pattern == "*" {
        return true;
    }
    let pat: Vec<&str> = pattern.split('/').collect();
    let val: Vec<&str> = value.split('/').collect();
    // An empty segment (`a//b`, `a/`) names nothing a restricted scope could grant —
    // neither `*` inside a segment nor `**` across segments may consume one.
    if val.iter().any(|segment| segment.is_empty()) {
        return false;
    }
    segments_match(&pat, &val)
}

/// Recursive segment matcher backing [`namespace_match`]. Patterns are operator
/// config of a handful of segments, so the worst-case branching on `**` is not a
/// practical concern.
fn segments_match(pat: &[&str], val: &[&str]) -> bool {
    match pat.split_first() {
        // Pattern exhausted: match iff the value is also exhausted (anchored end).
        None => val.is_empty(),
        // `**` consumes zero or more value segments.
        Some((&"**", rest)) => {
            // Zero consumed:
            if segments_match(rest, val) {
                return true;
            }
            // One or more consumed (suffixes val[1..], val[2..], …, []):
            (0..val.len()).any(|i| segments_match(rest, &val[i + 1..]))
        }
        // Any other segment consumes exactly one value segment; `*` inside it
        // matches within that segment only (never across `/`).
        Some((&seg, rest)) => {
            !val.is_empty() && segment_glob(seg, val[0]) && segments_match(rest, &val[1..])
        }
    }
}

/// Char-level glob for one path segment: `*` matches any run of characters
/// (the segment split has already removed every `/`). Iterative single-star
/// backtracking — O(len(pattern) · len(value)) worst case, no recursion, so
/// adversarial fuzz inputs can't blow the stack or go exponential.
fn segment_glob(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == value;
    }
    // An empty segment (`a//b`) names nothing: a wildcard must not grant it.
    if value.is_empty() {
        return false;
    }
    // Byte-wise is UTF-8-safe here: `*` is ASCII and never a continuation byte,
    // and non-wildcard bytes must be equal anyway.
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let (mut pi, mut vi) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while vi < v.len() {
        if pi < p.len() && p[pi] == b'*' {
            backtrack = Some((pi, vi));
            pi += 1;
        } else if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if let Some((star_pi, star_vi)) = backtrack {
            // Let the last `*` absorb one more byte and retry after it.
            backtrack = Some((star_pi, star_vi + 1));
            pi = star_pi + 1;
            vi = star_vi + 1;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wildcard matches inside a segment but never an empty segment, which names nothing.
    #[test]
    fn a_wildcard_does_not_match_an_empty_segment() {
        assert!(!segment_glob("*", ""));
        assert!(!segment_glob("a*", ""));
        assert!(segment_glob("*", "x"));
        assert!(segment_glob("a*", "a"));
        assert!(segment_glob("", ""));
    }

    /// A storage key has no empty segment anywhere; a listing prefix may end in one `/`.
    #[test]
    fn a_key_has_no_empty_segment_and_a_prefix_may_end_in_a_slash() {
        for key in ["a//b", "a/b/", "raw//x", "npm/x/"] {
            assert_eq!(
                validate_storage_key(key),
                Err(ValidationError::EmptySegment),
                "{key}"
            );
        }
        assert!(validate_storage_key("a/b").is_ok());
        assert!(validate_storage_key(listing_key("npm/pkg/versions/")).is_ok());
        assert!(validate_storage_key(listing_key("npm/pkg")).is_ok());
        for prefix in ["a//b/", "a/b//", "/a/"] {
            assert!(
                validate_storage_key(listing_key(prefix)).is_err(),
                "{prefix}"
            );
        }
    }

    #[test]
    fn a_one_segment_name_has_no_slash_and_is_a_valid_key() {
        for name in ["flask", "my-pkg_2", "1.0.0", "v1.0.0+build"] {
            assert!(is_one_segment(name), "{name}");
        }
        for name in [
            "",
            "corp-secret/x",
            "/x",
            "x/",
            "a//b",
            ".",
            "..",
            "a\\b",
            "a\0b",
            "naïve",
        ] {
            assert!(!is_one_segment(name), "{name:?}");
        }
    }

    // Storage key tests
    #[test]
    fn test_storage_key_valid() {
        assert!(validate_storage_key("docker/nginx/blobs/sha256:abc").is_ok());
        assert!(validate_storage_key("maven/org/apache/commons").is_ok());
        assert!(validate_storage_key("simple").is_ok());
    }

    #[test]
    fn test_storage_key_path_traversal() {
        assert!(matches!(
            validate_storage_key("../etc/passwd"),
            Err(ValidationError::PathTraversal)
        ));
        assert!(matches!(
            validate_storage_key("foo/../bar"),
            Err(ValidationError::PathTraversal)
        ));
        assert!(matches!(
            validate_storage_key("foo/.."),
            Err(ValidationError::PathTraversal)
        ));
    }

    #[test]
    fn test_storage_key_absolute_path() {
        assert!(matches!(
            validate_storage_key("/etc/passwd"),
            Err(ValidationError::PathTraversal)
        ));
        assert!(matches!(
            validate_storage_key("\\windows\\system32"),
            Err(ValidationError::PathTraversal)
        ));
    }

    #[test]
    fn test_storage_key_null_byte() {
        assert!(matches!(
            validate_storage_key("foo\0bar"),
            Err(ValidationError::ForbiddenCharacter('\0'))
        ));
    }

    #[test]
    fn test_storage_key_non_ascii() {
        assert!(matches!(
            validate_storage_key("maven/com/café/1.0/file.jar"),
            Err(ValidationError::ForbiddenCharacter('é'))
        ));
        assert!(matches!(
            validate_storage_key("raw/ünïcödé.txt"),
            Err(ValidationError::ForbiddenCharacter(_))
        ));
        // ASCII-only paths remain valid
        assert!(validate_storage_key("maven/com/example/1.0/file.jar").is_ok());
        assert!(validate_storage_key("raw/file-name_v2.0.tar.gz").is_ok());
    }

    /// A control byte, `?` or `#` is dropped or cut by the URL parser of the upstream URL built
    /// from the key: refused, whatever the format (the handlers refuse them first, too).
    #[test]
    fn test_storage_key_url_delimiters_and_control_bytes() {
        for key in [
            "npm/ev\til/-/x.tgz",
            "maven/com/ev\nil/x.jar",
            "go/example.com/ev\ril/@v/v1.zip",
            "pypi/evil/ev\x7fil.tar.gz",
            "cargo/evil/1.0\x00",
        ] {
            assert!(validate_storage_key(key).is_err(), "{key:?} accepted");
        }
        // `?` and `#` are plain bytes of a stored name (raw files, v1.4.4 stores); the formats that
        // build an upstream URL from a name refuse them in their own name checks.
        for key in [
            "raw/report#2026.txt",
            "raw/why?.txt",
            "npm/evil?x",
            "go/example.com/evil#x",
        ] {
            assert!(validate_storage_key(key).is_ok(), "{key:?} refused");
        }
        assert!(matches!(
            validate_storage_key("npm/ev\til/-/x.tgz"),
            Err(ValidationError::ForbiddenCharacter('\t'))
        ));
        // A control byte past a `?` or `#` is still the one refused.
        assert!(matches!(
            validate_storage_key("raw/why?\u{7f}.txt"),
            Err(ValidationError::ForbiddenCharacter('\u{7f}'))
        ));
        // Legitimate keys of each format keep their characters.
        for key in [
            "npm/@scope/pkg/-/pkg-1.0.0+build.5.tgz",
            "go/github.com/!azure/sdk/@v/v2.0.0+incompatible.zip",
            "pypi/my-pkg/My_Pkg-1.0-py3-none-any.whl",
            "cpan/authors/id/F/FO/FOO/Foo-Bar-1.00_01.tar.gz",
            "nuget/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
        ] {
            assert!(validate_storage_key(key).is_ok(), "{key:?} refused");
        }
    }

    #[test]
    fn test_storage_key_empty() {
        assert!(matches!(
            validate_storage_key(""),
            Err(ValidationError::EmptyInput)
        ));
    }

    /// The local backend stages writes in progress under `<root>/.nora-staging/`,
    /// and a start removes what dead instances left there. A key in that directory
    /// (from a restored archive, a migrated bucket, a crafted request) would be
    /// staging the next start deletes, so no key may name it. Only the first segment
    /// is reserved.
    #[test]
    fn storage_key_refuses_the_staging_directory() {
        for key in [
            ".nora-staging",
            ".nora-staging/",
            ".nora-staging/0b1c/17.tmp",
            ".NORA-Staging/x",
        ] {
            assert!(validate_storage_key(key).is_err(), "{key} must be refused");
        }
        for key in [
            "raw/.nora-staging/x",
            ".nora-staging-other/x",
            ".nora-stagingx",
            "raw/report.tmp.1.2",
        ] {
            assert!(validate_storage_key(key).is_ok(), "{key} must stay valid");
        }
    }

    #[test]
    fn test_storage_key_too_long() {
        let long_key = "a".repeat(1025);
        assert!(matches!(
            validate_storage_key(&long_key),
            Err(ValidationError::TooLong { .. })
        ));
    }

    // Docker name tests
    #[test]
    fn test_docker_name_valid() {
        assert!(validate_docker_name("nginx").is_ok());
        assert!(validate_docker_name("library/nginx").is_ok());
        assert!(validate_docker_name("my-org/my-image").is_ok());
        assert!(validate_docker_name("my_image").is_ok());
        assert!(validate_docker_name("image.name").is_ok());
        assert!(validate_docker_name("a/b/c/d").is_ok());
    }

    #[test]
    fn test_docker_name_uppercase() {
        assert!(matches!(
            validate_docker_name("NGINX"),
            Err(ValidationError::InvalidDockerName(_))
        ));
        assert!(matches!(
            validate_docker_name("MyImage"),
            Err(ValidationError::InvalidDockerName(_))
        ));
    }

    #[test]
    fn test_docker_name_path_traversal() {
        assert!(matches!(
            validate_docker_name("../escape"),
            Err(ValidationError::PathTraversal)
        ));
        assert!(matches!(
            validate_docker_name("foo/../bar"),
            Err(ValidationError::PathTraversal)
        ));
    }

    #[test]
    fn test_docker_name_invalid_start() {
        assert!(validate_docker_name("/nginx").is_err());
        assert!(validate_docker_name(".nginx").is_err());
        assert!(validate_docker_name("-nginx").is_err());
    }

    #[test]
    fn test_docker_name_consecutive_separators() {
        assert!(validate_docker_name("foo//bar").is_err());
        assert!(validate_docker_name("foo--bar").is_err());
        assert!(validate_docker_name("foo__bar").is_err());
    }

    // Digest tests
    #[test]
    fn test_digest_valid_sha256() {
        let valid = format!("sha256:{}", "a".repeat(64));
        assert!(validate_digest(&valid).is_ok());
    }

    #[test]
    fn test_digest_valid_sha512() {
        let valid = format!("sha512:{}", "a".repeat(128));
        assert!(validate_digest(&valid).is_ok());
    }

    #[test]
    fn test_digest_wrong_length() {
        assert!(validate_digest("sha256:abc").is_err());
        assert!(validate_digest(&format!("sha256:{}", "a".repeat(63))).is_err());
        assert!(validate_digest(&format!("sha256:{}", "a".repeat(65))).is_err());
    }

    #[test]
    fn test_digest_uppercase() {
        let upper = format!("sha256:{}", "A".repeat(64));
        assert!(matches!(
            validate_digest(&upper),
            Err(ValidationError::InvalidDigest(_))
        ));
    }

    #[test]
    fn test_digest_unsupported_algorithm() {
        assert!(matches!(
            validate_digest("md5:abc"),
            Err(ValidationError::InvalidDigest(_))
        ));
    }

    #[test]
    fn test_digest_missing_prefix() {
        assert!(matches!(
            validate_digest("abcdef123456"),
            Err(ValidationError::InvalidDigest(_))
        ));
    }

    // Reference tests
    #[test]
    fn a_tag_named_like_a_sidecar_is_refused() {
        for bad in ["v1.meta", "V1.STATS", "x.stats", "1.0.0.Meta"] {
            assert!(validate_docker_reference(bad).is_err(), "{bad}");
        }
        for good in ["a.meta.b", "meta", "stats", "1.0.0", "v1.metadata"] {
            assert!(validate_docker_reference(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn test_reference_valid_tag() {
        assert!(validate_docker_reference("latest").is_ok());
        assert!(validate_docker_reference("v1.0.0").is_ok());
        assert!(validate_docker_reference("1.0").is_ok());
        assert!(validate_docker_reference("my-tag_v2").is_ok());
    }

    #[test]
    fn test_reference_valid_digest() {
        let digest = format!("sha256:{}", "a".repeat(64));
        assert!(validate_docker_reference(&digest).is_ok());
    }

    #[test]
    fn test_reference_path_traversal() {
        assert!(matches!(
            validate_docker_reference("../escape"),
            Err(ValidationError::PathTraversal)
        ));
    }

    #[test]
    fn test_reference_invalid_start() {
        assert!(validate_docker_reference(".hidden").is_err());
        assert!(validate_docker_reference("-dash").is_err());
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// Valid lowercase Docker name component
    fn docker_component() -> impl Strategy<Value = String> {
        "[a-z0-9][a-z0-9._-]{0,30}".prop_filter("no consecutive separators", |s| {
            !s.contains("..") && !s.contains("//") && !s.contains("--") && !s.contains("__")
        })
    }

    /// Valid sha256 hex string
    fn sha256_hex() -> impl Strategy<Value = String> {
        "[0-9a-f]{64}"
    }

    /// Valid Docker tag (no `..` or `/` which trigger path traversal rejection)
    fn docker_tag() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9][a-zA-Z0-9._-]{0,50}".prop_filter("no path traversal", |s| {
            !s.contains("..") && !s.contains('/')
        })
    }

    // === validate_storage_key ===

    proptest! {
        #[test]
        fn storage_key_never_panics(s in "\\PC{0,2000}") {
            let _ = validate_storage_key(&s);
        }

        #[test]
        fn storage_key_rejects_path_traversal(
            prefix in "[a-z]{0,10}",
            suffix in "[a-z]{0,10}"
        ) {
            let key = format!("{}/../{}", prefix, suffix);
            prop_assert!(validate_storage_key(&key).is_err());
        }

        #[test]
        fn storage_key_rejects_absolute(path in "/[a-z/]{1,50}") {
            prop_assert!(validate_storage_key(&path).is_err());
        }

        #[test]
        fn storage_key_accepts_valid(
            segments in prop::collection::vec("[a-z0-9]{1,20}", 1..5)
        ) {
            let key = segments.join("/");
            prop_assert!(validate_storage_key(&key).is_ok());
        }
    }

    // === validate_docker_name ===

    proptest! {
        #[test]
        fn docker_name_never_panics(s in "\\PC{0,500}") {
            let _ = validate_docker_name(&s);
        }

        #[test]
        fn docker_name_accepts_valid_single(name in docker_component()) {
            prop_assert!(validate_docker_name(&name).is_ok());
        }

        #[test]
        fn docker_name_accepts_valid_path(
            components in prop::collection::vec(docker_component(), 1..4)
        ) {
            let name = components.join("/");
            prop_assert!(validate_docker_name(&name).is_ok());
        }

        #[test]
        fn docker_name_rejects_uppercase(
            lower in "[a-z]{1,10}",
            upper in "[A-Z]{1,10}"
        ) {
            let name = format!("{}{}", lower, upper);
            prop_assert!(validate_docker_name(&name).is_err());
        }
    }

    // === validate_digest ===

    proptest! {
        #[test]
        fn digest_never_panics(s in "\\PC{0,200}") {
            let _ = validate_digest(&s);
        }

        #[test]
        fn digest_sha256_roundtrip(hash in sha256_hex()) {
            let digest = format!("sha256:{}", hash);
            prop_assert!(validate_digest(&digest).is_ok());
        }

        #[test]
        fn digest_sha512_roundtrip(hash in "[0-9a-f]{128}") {
            let digest = format!("sha512:{}", hash);
            prop_assert!(validate_digest(&digest).is_ok());
        }

        #[test]
        fn digest_wrong_algo_rejected(
            algo in "[a-z]{2,8}",
            hash in "[0-9a-f]{64}"
        ) {
            prop_assume!(algo != "sha256" && algo != "sha512");
            let digest = format!("{}:{}", algo, hash);
            prop_assert!(validate_digest(&digest).is_err());
        }
    }

    // === validate_docker_reference ===

    proptest! {
        #[test]
        fn reference_never_panics(s in "\\PC{0,200}") {
            let _ = validate_docker_reference(&s);
        }

        #[test]
        fn reference_accepts_valid_tag(tag in docker_tag()) {
            prop_assert!(validate_docker_reference(&tag).is_ok());
        }

        #[test]
        fn reference_accepts_valid_digest(hash in sha256_hex()) {
            let reference = format!("sha256:{}", hash);
            prop_assert!(validate_docker_reference(&reference).is_ok());
        }

        #[test]
        fn reference_rejects_traversal(
            prefix in "[a-z]{0,5}",
            suffix in "[a-z]{0,5}"
        ) {
            let reference = format!("{}../{}", prefix, suffix);
            prop_assert!(validate_docker_reference(&reference).is_err());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod namespace_match_tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn star_pattern_is_universal_noop() {
        // The default `namespace_scope = ["*"]` must match everything.
        assert!(namespace_match("*", "myorg/repo"));
        assert!(namespace_match("*", "a/b/c/d"));
        assert!(namespace_match("*", "single"));
        assert!(namespace_match("*", ""));
    }

    #[test]
    fn single_star_matches_exactly_one_segment() {
        assert!(namespace_match("github/*", "github/repo"));
        // …but not zero and not more than one.
        assert!(!namespace_match("github/*", "github"));
        assert!(!namespace_match("github/*", "github/a/b"));
    }

    #[test]
    fn double_star_matches_zero_or_more_segments() {
        assert!(namespace_match("github/**", "github")); // zero
        assert!(namespace_match("github/**", "github/a")); // one
        assert!(namespace_match("github/**", "github/a/b")); // many
        assert!(!namespace_match("github/**", "other/a")); // wrong prefix
    }

    #[test]
    fn prefix_lookalikes_do_not_match() {
        // The headline requirement of #583: `github/*` must NOT match `github-evil`.
        assert!(!namespace_match("github/*", "github-evil/x"));
        assert!(!namespace_match("github/**", "github-evil/x"));
        assert!(!namespace_match("github/**", "github_evil/x"));
        assert!(!namespace_match("github", "github-evil"));
    }

    #[test]
    fn matching_is_anchored_not_substring() {
        // Unlike the sub-claim glob, this matcher does not do `contains`.
        assert!(!namespace_match("foo", "xfooy"));
        assert!(!namespace_match("org", "org/sub")); // literal != prefix
        assert!(!namespace_match("sub", "org/sub")); // literal != suffix
        assert!(namespace_match("org", "org"));
    }

    #[test]
    fn exact_literal_paths() {
        assert!(namespace_match("myorg/team/repo", "myorg/team/repo"));
        assert!(!namespace_match("myorg/team/repo", "myorg/team/other"));
        assert!(!namespace_match("myorg/team", "myorg/team/repo"));
    }

    #[test]
    fn intra_segment_star_matches_within_segment() {
        assert!(namespace_match("my*org/*", "myXXXorg/repo"));
        assert!(namespace_match("team-*-dev-*", "team-alpha-dev-client"));
        assert!(namespace_match("*-dev", "team-dev")); // leading
        assert!(namespace_match("team-*", "team-")); // zero-width
        assert!(!namespace_match("team-*-dev", "team-alpha-prod"));
        // Multiple stars backtrack correctly.
        assert!(namespace_match("*ab*ab", "abxab"));
        assert!(!namespace_match("*ab*ab", "abab-x"));
    }

    #[test]
    fn intra_segment_star_never_crosses_segment_boundary() {
        // The security property inherited from whole-segment matching: `*`
        // absorbs characters only inside its own segment.
        assert!(!namespace_match("team-*-dev", "team-alpha/dev"));
        assert!(!namespace_match("a*b", "a/b"));
        assert!(!namespace_match("github/x*y", "github/x/y"));
        // Segment count still has to line up.
        assert!(!namespace_match("my*org", "myXXXorg/repo"));
    }

    proptest! {
        // The universal no-op holds for any value.
        #[test]
        fn prop_star_matches_anything(s in "[a-zA-Z0-9/@._-]{0,60}") {
            prop_assert!(namespace_match("*", &s));
        }

        // Anti prefix-confusion: `org/*` never matches `org<sep>rest/...`.
        #[test]
        fn prop_prefix_star_rejects_lookalike(
            org in "[a-z][a-z0-9]{0,9}",
            sep in "[-_.]",
            rest in "[a-z][a-z0-9]{0,7}",
            tail in "[a-z][a-z0-9]{0,7}",
        ) {
            let pattern = format!("{}/*", org);
            let value = format!("{}{}{}/{}", org, sep, rest, tail);
            prop_assert!(!namespace_match(&pattern, &value));
        }

        // Anchoring: a single literal segment never matches a strictly longer
        // segment that merely contains it.
        #[test]
        fn prop_literal_segment_is_anchored(
            pre in "[a-z]{1,4}",
            seg in "[a-z]{2,8}",
            post in "[a-z]{1,4}",
        ) {
            let value = format!("{}{}{}", pre, seg, post);
            prop_assert!(!namespace_match(&seg, &value));
        }

        // `prefix/**` matches every value under `prefix/` (segments are never empty: a
        // coordinate with one names nothing, see the next property).
        #[test]
        fn prop_double_star_matches_all_descendants(
            prefix in "[a-z][a-z0-9]{0,9}",
            descendant in "[a-z][a-z0-9]{0,8}(/[a-z0-9]{1,8}){0,3}",
        ) {
            let pattern = format!("{}/**", prefix);
            let value = format!("{}/{}", prefix, descendant);
            prop_assert!(namespace_match(&pattern, &value));
        }

        // A value with an empty segment — inside or at the end — is granted by no
        // restricted pattern, `**` included.
        #[test]
        fn prop_double_star_never_grants_an_empty_segment(
            prefix in "[a-z][a-z0-9]{0,9}",
            head in "[a-z][a-z0-9]{0,8}",
            tail in "([a-z0-9]{1,8})?",
        ) {
            let pattern = format!("{}/**", prefix);
            let value = format!("{}/{}//{}", prefix, head, tail);
            let trailing = format!("{}/{}/", prefix, head);
            prop_assert!(!namespace_match(&pattern, &value));
            prop_assert!(!namespace_match(&pattern, &trailing));
        }

        // An intra-segment `*` absorbs any run of characters inside one segment…
        #[test]
        fn prop_intra_segment_star_matches_within_segment(
            pre in "[a-z]{0,6}",
            mid in "[a-z0-9._-]{0,12}",
            post in "[a-z]{0,6}",
        ) {
            let pattern = format!("{}*{}", pre, post);
            let value = format!("{}{}{}", pre, mid, post);
            prop_assert!(namespace_match(&pattern, &value));
        }

        // …but never across a `/`: the value's extra segment can't be eaten.
        #[test]
        fn prop_intra_segment_star_never_crosses_slash(
            pre in "[a-z]{1,6}",
            left in "[a-z]{0,8}",
            right in "[a-z]{1,8}",
            post in "[a-z]{1,6}",
        ) {
            let pattern = format!("{}*{}", pre, post);
            let value = format!("{}{}/{}{}", pre, left, right, post);
            prop_assert!(!namespace_match(&pattern, &value));
        }

        // Patterns without `*` are exact equality — unchanged by glob support.
        #[test]
        fn prop_starless_pattern_is_exact_match(
            a in "[a-z]{1,8}(/[a-z]{1,8}){0,3}",
            b in "[a-z]{1,8}(/[a-z]{1,8}){0,3}",
        ) {
            prop_assert_eq!(namespace_match(&a, &b), a == b);
        }
    }

    /// No all-`*` segment pattern grants an empty segment.
    #[test]
    fn an_all_star_segment_does_not_match_an_empty_segment() {
        for pat in ["*", "**", "***", "****"] {
            assert!(!segment_glob(pat, ""), "{pat}");
        }
        assert!(!namespace_match("org/***", "org/"));
        assert!(!namespace_match("org/***/x", "org//x"));
        assert!(namespace_match("org/***", "org/a"), "control");
    }

    #[test]
    fn a_double_star_grants_no_empty_segment_anywhere() {
        assert!(namespace_match("github/**", "github/a/b"), "control");
        assert!(namespace_match("**", "x"), "control");
        for (pattern, value) in [
            ("github/**", "github//x"),
            ("github/**", "github/x/"),
            ("github/**", "github/"),
            ("**", "/x"),
            ("**", "/"),
            ("**", "//x"),
            ("**/x", "/x"),
        ] {
            assert!(!namespace_match(pattern, value), "{pattern} {value}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod encoding_guard_tests {
    //! Direct unit tests for `reject_null_bytes_middleware` on its OWN minimal
    //! router. The integration test router (test_helpers) deliberately omits the
    //! edge middleware stack (pinned by `middleware_stack_whitelist`), so this
    //! edge guard is exercised here, not there; the server as it ships is driven by
    //! `tests/edge_double_encoding.rs`. Regression for the double-encoding class:
    //! upstream-URL traversal carrying the proxy credential, and the curation
    //! blocklist / internal_namespaces alias.
    use super::{edge_refusal, reject_null_bytes_middleware, EdgeRefusal};
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tower::ServiceExt;

    /// The prefix of every route family the server mounts, and none.
    const PREFIXES: [&str; 20] = [
        "/v2",
        "/npm",
        "/go",
        "/maven2",
        "/pypi",
        "/simple",
        "/cargo",
        "/raw",
        "/nuget",
        "/gems",
        "/conan",
        "/pub",
        "/terraform",
        "/ansible",
        "/cpan",
        "/composer",
        "/hf",
        "/api",
        "/ui",
        "",
    ];

    const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

    /// Raw paths and the edge verdict on each. Passed: a path where every `%`
    /// opens a two-hex-digit escape other than `%25`, in either case (invariant
    /// 3). Double-encoded: `%25` at any depth, place and length, before or after
    /// a good escape, followed by another escape; a `%` that opens no escape; a
    /// cut-off escape (invariant 1). Null byte: literal, `%00` or `%2500`
    /// anywhere, ahead of the double-encoding reason (invariant 2).
    fn table() -> Vec<(String, Option<EdgeRefusal>)> {
        use EdgeRefusal::{DoubleEncoded, NullByte};
        let mut rows: Vec<(String, Option<EdgeRefusal>)> = [
            ("/npm/lodash", None),
            ("/npm/@acme%2Fcore", None),
            ("/npm/@acme%2fcore", None),
            ("/npm/%40acme%2Fcore", None),
            ("/npm/%40acme%2fcore", None),
            ("/npm/%2e%2E/x", None),
            ("/raw/dir/my%20file.txt", None),
            ("/maven2/%41%62c", None),
            ("", None),
            ("/npm/%252e%252e/x", Some(DoubleEncoded)),
            ("/npm/a/b/c/%252e%252e/x", Some(DoubleEncoded)),
            ("/npm/ev%2569l-pkg", Some(DoubleEncoded)),
            ("/npm/%2565vil-pkg", Some(DoubleEncoded)),
            ("/npm/%2540acme%2Fcore", Some(DoubleEncoded)),
            ("/go/%25252e%25252e/x", Some(DoubleEncoded)),
            ("/npm/@acme%2F%2565vil-pkg", Some(DoubleEncoded)),
            ("/npm/%2e/%252e%252e/x", Some(DoubleEncoded)),
            ("/npm/@acme%2Fcore%%34%30x", Some(DoubleEncoded)),
            ("/npm/%25%32%65%25%32%65/x", Some(DoubleEncoded)),
            ("/npm/%25%36%35vil-pkg", Some(DoubleEncoded)),
            ("/npm/%25%34%30acme%2Fcore", Some(DoubleEncoded)),
            ("/npm/%25%25", Some(DoubleEncoded)),
            ("/npm/%25zz", Some(DoubleEncoded)),
            ("/npm/%25", Some(DoubleEncoded)),
            ("/npm/%%32%65%%32%65/x", Some(DoubleEncoded)),
            ("/npm/%%36%35vil-pkg", Some(DoubleEncoded)),
            ("/npm/%2%65%2%65/x", Some(DoubleEncoded)),
            ("/npm/%zz", Some(DoubleEncoded)),
            ("/npm/%2", Some(DoubleEncoded)),
            ("/npm/%", Some(DoubleEncoded)),
            ("/npm/foo%", Some(DoubleEncoded)),
            ("/npm/%%", Some(DoubleEncoded)),
            ("/npm/%00", Some(NullByte)),
            ("/npm/%00x", Some(NullByte)),
            ("/npm/a%00/b", Some(NullByte)),
            ("/npm/%00%2e", Some(NullByte)),
            ("/x/%2500", Some(NullByte)),
            ("/npm/a%2500/b", Some(NullByte)),
            ("/npm/a\0b", Some(NullByte)),
        ]
        .into_iter()
        .map(|(path, verdict)| (path.to_string(), verdict))
        .collect();
        for len in [200, 300, 1000, 4000] {
            let tail = "a".repeat(len);
            rows.push((
                format!("/npm/@acme/{tail}/%252e%252e/x"),
                Some(DoubleEncoded),
            ));
            rows.push((format!("/npm/@acme/{tail}/%00"), Some(NullByte)));
            rows.push((format!("/npm/@acme/{tail}/%2e%40"), None));
        }
        for prefix in PREFIXES {
            rows.push((
                format!("{prefix}/%252e%252e/x/manifests/latest"),
                Some(DoubleEncoded),
            ));
            rows.push((format!("{prefix}/%%32%65/x"), Some(DoubleEncoded)));
            rows.push((format!("{prefix}/x%00"), Some(NullByte)));
            rows.push((format!("{prefix}/x%2Fy"), None));
        }
        rows
    }

    #[test]
    fn the_edge_verdict_on_each_raw_path() {
        for (path, verdict) in table() {
            assert_eq!(edge_refusal(&path), verdict, "{path:?}");
        }
    }

    /// The middleware answers the verdict of the table for every method, before
    /// the inner service runs: a refused path is 400 with its reason and runs no
    /// handler, a passed one reaches the handler once.
    #[tokio::test]
    async fn the_middleware_answers_the_verdict_for_every_method_before_the_handler() {
        for (path, verdict) in table() {
            if path.contains('\0') {
                continue; // not a valid URI: hyper refuses it before any service
            }
            let uri = if path.is_empty() {
                "/".to_string()
            } else {
                path.clone()
            };
            for method in METHODS {
                let ran = Arc::new(AtomicUsize::new(0));
                let seen = Arc::clone(&ran);
                let app = Router::new()
                    .fallback(move || {
                        let seen = Arc::clone(&seen);
                        async move {
                            seen.fetch_add(1, Ordering::SeqCst);
                            "ok"
                        }
                    })
                    .layer(axum::middleware::from_fn(reject_null_bytes_middleware));
                let request = Request::builder()
                    .method(method)
                    .uri(&uri)
                    .body(Body::from("bytes"))
                    .unwrap();
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = to_bytes(response.into_body(), 1 << 16).await.unwrap();
                let body = String::from_utf8_lossy(&body);
                let ran = ran.load(Ordering::SeqCst);
                match verdict {
                    Some(refusal) => {
                        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {uri}");
                        // A HEAD answer carries no body.
                        let reason = if method == "HEAD" {
                            ""
                        } else {
                            refusal.message()
                        };
                        assert_eq!(body, reason, "{method} {uri}");
                        assert_eq!(ran, 0, "{method} {uri}: the handler ran");
                    }
                    None => {
                        assert_eq!(status, StatusCode::OK, "{method} {uri}");
                        assert_eq!(ran, 1, "{method} {uri}: the handler did not run");
                    }
                }
            }
        }
    }
}
