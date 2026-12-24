// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Shared HTTP Range (RFC 9110 §14) support: parse a single-range `Range`
//! header and serve the 206/416 response from the storage backend's ranged
//! read. Every format handler uses this, so resumable downloads behave the
//! same everywhere.

use crate::registry::TempFileGuard;
use crate::storage::Storage;
use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::StreamExt as _;
use std::path::Path;
use tokio_util::io::ReaderStream;

/// The result of matching a `Range` header against a known object size.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParsedRange {
    /// Inclusive `(start, end)`, clamped to the object.
    Satisfiable(u64, u64),
    /// A well-formed `bytes=` range that starts at or past the end of the
    /// object. RFC 9110 §15.5.17 wants a 416 here: a client that already holds
    /// the whole file resumes with `bytes=<size>-`, and a full 200 would make
    /// it download everything again.
    Unsatisfiable,
    /// Absent, not `bytes=`, multi-range, or unparsable. RFC 9110 §14.2 lets a
    /// server ignore a Range it does not understand, so the caller serves the
    /// full 200.
    None,
}

/// Parse a single `Range: bytes=start-end` header against a known object size.
/// Suffix ranges (`bytes=-N`, the last N bytes) are supported. Multi-range
/// needs a `multipart/byteranges` body, which we do not produce, so it is
/// ignored.
pub(crate) fn parse_byte_range(value: &str, size: u64) -> ParsedRange {
    parse_spec(value, size).unwrap_or(ParsedRange::None)
}

/// Lexer half of [`parse_byte_range`]: `None` means the header is not a single
/// `bytes=` range we can read.
fn parse_spec(value: &str, size: u64) -> Option<ParsedRange> {
    let spec = value.strip_prefix("bytes=")?.trim();
    if spec.contains(',') {
        return None;
    }
    let (s, e) = spec.split_once('-')?;
    if s.is_empty() {
        // suffix form "bytes=-N": the last N bytes
        let n: u64 = e.trim().parse().ok()?;
        Some(byte_range_core(true, 0, false, n, size))
    } else {
        let start: u64 = s.trim().parse().ok()?;
        let (end_empty, end_in) = if e.trim().is_empty() {
            (true, 0)
        } else {
            (false, e.trim().parse::<u64>().ok()?)
        };
        Some(byte_range_core(false, start, end_empty, end_in, size))
    }
}

/// Arithmetic core of [`parse_byte_range`], split out so the out-of-bounds /
/// inverted-range / overflow bug-class can be *proven* absent over the whole
/// `u64` space. String lexing stays in the caller — symbolically lexing a
/// UTF-8 string is intractable for a bounded model checker, while the bounds
/// invariant lives entirely in this arithmetic. For any inputs it never
/// panics/overflows; any `Satisfiable(start, end)` satisfies `start <= end < size`.
fn byte_range_core(
    suffix: bool,
    start_in: u64,
    end_empty: bool,
    end_in: u64,
    size: u64,
) -> ParsedRange {
    if suffix {
        if end_in == 0 {
            return ParsedRange::None;
        }
        if size == 0 {
            return ParsedRange::Unsatisfiable;
        }
        return ParsedRange::Satisfiable(size.saturating_sub(end_in), size - 1);
    }
    if start_in >= size {
        return ParsedRange::Unsatisfiable;
    }
    let end = if end_empty {
        size - 1
    } else {
        end_in.min(size - 1)
    };
    if start_in > end {
        return ParsedRange::None;
    }
    ParsedRange::Satisfiable(start_in, end)
}

/// Kani proof: [`byte_range_core`] is total and bounds-safe. For ANY
/// `(suffix, start_in, end_empty, end_in, size)` over the full `u64` space it
/// never panics or overflows, and any `Satisfiable(start, end)` is well-formed:
/// `start <= end < size` — the whole "out-of-bounds / inverted Range" bug-class
/// discharged at verification time, not at runtime. (Verified GREEN in-crate,
/// 17/17 checks in ~0.3s.)
///
/// Run: `make kani`, or `cargo kani -p nora-registry` (CI: `.github/workflows/kani.yml`).
/// Compiled only under `--cfg kani`; invisible to the normal build/clippy/test.
#[cfg(kani)]
#[kani::proof]
fn byte_range_core_is_bounds_safe() {
    let suffix: bool = kani::any();
    let start_in: u64 = kani::any();
    let end_empty: bool = kani::any();
    let end_in: u64 = kani::any();
    let size: u64 = kani::any();
    if let ParsedRange::Satisfiable(start, end) =
        byte_range_core(suffix, start_in, end_empty, end_in, size)
    {
        assert!(start <= end, "Range start must never exceed end");
        assert!(end < size, "Range end must stay within the object size");
        assert!(start < size, "Range start must stay within the object size");
    }
}

/// Serve a Range request from the backend's ranged read, trying `keys` in order
/// (namespaced key first, legacy key second).
///
/// `None` means no usable Range header, or every ranged read failed — the
/// caller serves the full 200 and must set `Accept-Ranges: bytes` on it. A
/// transient storage error must not turn a resumable download into a 500.
/// `Some` is a finished 206 or 416; return it as is.
///
/// A ranged serve reads part of the object, so it cannot rehash it: there is no
/// server-side integrity check on this path. The client's own checksum (lockfile
/// hash, content digest) covers it — the precedent docker set in #657.
///
/// `size` is the object the caller described: a ranged read of an object of another
/// size — one replaced since the caller looked — is not served (#1153).
pub(crate) async fn range_response(
    storage: &Storage,
    keys: &[&str],
    headers: &HeaderMap,
    size: u64,
    content_type: &str,
    extra: &[(HeaderName, String)],
) -> Option<Response> {
    range_response_of(storage, keys, headers, size, None, content_type, extra).await
}

/// A range of a stored object served only once the whole object passed its pin. For a format whose
/// clients check no digest of their own (raw files): the object is read once to its end in bounded
/// chunks, hashed, and the bytes of the range are written to a temp file in `temp_dir` on the way.
/// The range is sent from that file only after the pin check, so no byte of a copy that fails its
/// pin is sent (500), and a store that cannot be read is 503. `None` when the request has no usable
/// `Range`, the object is another version than `pin` names, or the temp file cannot be written, so
/// the caller serves the full response.
pub(crate) async fn verified_range_response(
    storage: &Storage,
    registry: &str,
    (key, temp_dir): (&str, &Path),
    headers: &HeaderMap,
    (size, pin): (u64, &str),
    content_type: &str,
    extra: &[(HeaderName, String)],
) -> Option<Response> {
    let ParsedRange::Satisfiable(start, end) =
        parse_byte_range(headers.get(header::RANGE)?.to_str().ok()?, size)
    else {
        return range_response_of(
            storage,
            &[key],
            headers,
            size,
            Some(pin),
            content_type,
            extra,
        )
        .await;
    };
    let (stored_size, stored_pin, reader) = match storage.get_reader(key).await {
        Ok(opened) => opened,
        Err(e) => return Some(crate::registry::local_copy_unreadable(registry, key, &e)),
    };
    // Another size or pin than the caller's means the object was replaced since the caller
    // read it: the caller serves the full response from the reader it opened (#1153).
    if stored_size != size || stored_pin.sha256.as_deref() != Some(pin) {
        return None;
    }
    let path = temp_dir.join(uuid::Uuid::new_v4().to_string());
    let guard = TempFileGuard::new(path.clone());
    let file = match spool_range_and_hash(reader, &path, (start, end)).await {
        Ok((file, length, digest)) if length == size && digest == pin => file,
        Ok((_, _, digest)) => {
            let refused = crate::storage::integrity_violation(key, pin, &digest);
            return Some(crate::registry::local_copy_unreadable(
                registry, key, &refused,
            ));
        }
        Err(Pass::Read(e)) => {
            return Some(crate::registry::local_copy_unreadable(
                registry,
                key,
                &e.into(),
            ))
        }
        Err(Pass::Spool(e)) => {
            tracing::error!(registry, key, error = %e, "Failed to write range temp file, serving the full file");
            return None;
        }
    };
    let body = ReaderStream::new(file).map(move |chunk| {
        let _held = &guard;
        chunk
    });
    Some(partial_content(
        (start, end, size),
        content_type,
        extra,
        nora_registry::verified::open_world_stream_body(body),
    ))
}

enum Pass {
    Read(std::io::Error),
    Spool(std::io::Error),
}

async fn spool_range_and_hash(
    mut reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    path: &Path,
    (start, end): (u64, u64),
) -> Result<(tokio::fs::File, u64, String), Pass> {
    use sha2::Digest as _;
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
    let mut file = tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(Pass::Spool)?;
    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0u8; 256 * 1024];
    let mut length = 0u64;
    loop {
        let n = reader.read(&mut chunk).await.map_err(Pass::Read)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
        let (from, to) = (start.max(length), (end + 1).min(length + n as u64));
        if from < to {
            file.write_all(&chunk[(from - length) as usize..(to - length) as usize])
                .await
                .map_err(Pass::Spool)?;
        }
        length += n as u64;
    }
    file.flush().await.map_err(Pass::Spool)?;
    file.rewind().await.map_err(Pass::Spool)?;
    Ok((file, length, hex::encode(hasher.finalize())))
}

/// A 206 or 416 for the `Range` of `headers`, cut from `bytes` — a whole object the caller has
/// already read and checked — with no further read of the store; `None` when the request has no
/// usable `Range`, so the caller serves the full response.
pub(crate) fn range_of_bytes(
    headers: &HeaderMap,
    bytes: &axum::body::Bytes,
    content_type: &str,
    extra: &[(HeaderName, String)],
) -> Option<Response> {
    let size = bytes.len() as u64;
    let (start, end) = match parse_byte_range(headers.get(header::RANGE)?.to_str().ok()?, size) {
        ParsedRange::Satisfiable(start, end) => (start, end),
        ParsedRange::Unsatisfiable => {
            return Some(
                Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{}", size))
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            )
        }
        ParsedRange::None => return None,
    };
    let (Ok(start), Ok(end)) = (usize::try_from(start), usize::try_from(end)) else {
        return Some(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    };
    let mut response = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, end - start + 1)
        .header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, size),
        )
        .header(header::ACCEPT_RANGES, "bytes");
    for (name, value) in extra {
        response = response.header(name, value.as_str());
    }
    Some(
        response
            .body(Body::from(bytes.slice(start..=end)))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    )
}

/// [`range_response`] for a caller that announces the object's pin as its ETag: the range
/// is served only from that version, so a 206 never pairs the ETag of one version with the
/// bytes of another (#1153). On a mismatch the caller serves the full 200 from the reader it
/// already opened, whose bytes its ETag describes.
pub(crate) async fn range_response_of(
    storage: &Storage,
    keys: &[&str],
    headers: &HeaderMap,
    size: u64,
    pin: Option<&str>,
    content_type: &str,
    extra: &[(HeaderName, String)],
) -> Option<Response> {
    let (start, end) = match parse_byte_range(headers.get(header::RANGE)?.to_str().ok()?, size) {
        ParsedRange::Satisfiable(start, end) => (start, end),
        ParsedRange::Unsatisfiable => {
            return Some(
                Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{}", size))
                    .header(header::ACCEPT_RANGES, "bytes")
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            )
        }
        ParsedRange::None => return None,
    };

    let mut reader = None;
    for key in keys {
        if let Ok((served_size, served_pin, r)) = storage.get_range(key, start, end).await {
            if served_size == size && pin.is_none_or(|p| served_pin.as_deref() == Some(p)) {
                reader = Some(r);
            }
            break;
        }
    }

    Some(partial_content(
        (start, end, size),
        content_type,
        extra,
        nora_registry::verified::open_world_stream_body(ReaderStream::new(reader?)),
    ))
}

fn partial_content(
    (start, end, size): (u64, u64, u64),
    content_type: &str,
    extra: &[(HeaderName, String)],
    body: Body,
) -> Response {
    let mut response = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, end - start + 1)
        .header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, size),
        )
        .header(header::ACCEPT_RANGES, "bytes");
    for (name, value) in extra {
        response = response.header(name, value.as_str());
    }
    response
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::{parse_byte_range, ParsedRange};
    use ParsedRange::{None as Ignore, Satisfiable, Unsatisfiable};

    #[test]
    fn test_parse_byte_range() {
        assert_eq!(parse_byte_range("bytes=0-3", 10), Satisfiable(0, 3));
        assert_eq!(parse_byte_range("bytes=5-", 10), Satisfiable(5, 9)); // open-ended
        assert_eq!(parse_byte_range("bytes=-4", 10), Satisfiable(6, 9)); // suffix (last 4)
        assert_eq!(parse_byte_range("bytes=8-100", 10), Satisfiable(8, 9)); // clamp end to size
        assert_eq!(parse_byte_range("bytes=10-12", 10), Unsatisfiable); // start past end → 416
        assert_eq!(parse_byte_range("bytes=5-3", 10), Ignore); // reversed
        assert_eq!(parse_byte_range("nonsense", 10), Ignore); // unparsable
        assert_eq!(parse_byte_range("bytes=0-1,4-5", 10), Ignore); // multi-range
        assert_eq!(parse_byte_range("bytes=0-3", 0), Unsatisfiable); // empty object

        // A client that already holds the whole file resumes with `bytes=<size>-`
        // and must get a 416, not a full re-download.
        assert_eq!(parse_byte_range("bytes=10-", 10), Unsatisfiable);

        // mutation-found gaps (cargo-mutants): exercise the single-byte range
        // and the suffix form against an empty object.
        assert_eq!(parse_byte_range("bytes=5-5", 10), Satisfiable(5, 5)); // single byte (kills `>`→`>=`)
        assert_eq!(parse_byte_range("bytes=-5", 0), Unsatisfiable); // suffix + empty
    }

    /// #1153: a range is served only from an object of the size the caller described, and
    /// with a pin, only from the version that pin names; otherwise the caller serves the 200.
    #[tokio::test]
    async fn a_range_of_another_version_is_not_served() {
        use axum::http::{header, HeaderMap, StatusCode};
        use sha2::Digest;
        let storage = crate::storage::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        storage.put("raw/f.bin", b"0123456789").await.unwrap();
        let pin = hex::encode(sha2::Sha256::digest(b"0123456789"));
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, "bytes=0-3".parse().unwrap());
        let serve = |size: u64, pin: Option<&str>| {
            let (storage, headers, pin) =
                (storage.clone(), headers.clone(), pin.map(str::to_string));
            async move {
                super::range_response_of(
                    &storage,
                    &["raw/f.bin"],
                    &headers,
                    size,
                    pin.as_deref(),
                    "x",
                    &[],
                )
                .await
                .map(|r| r.status())
            }
        };
        assert_eq!(serve(10, None).await, Some(StatusCode::PARTIAL_CONTENT));
        assert_eq!(
            serve(10, Some(&pin)).await,
            Some(StatusCode::PARTIAL_CONTENT)
        );
        assert_eq!(serve(12, None).await, None, "another size");
        assert_eq!(serve(10, Some(&"0".repeat(64))).await, None, "another pin");
    }

    #[tokio::test]
    async fn a_range_of_an_object_that_fails_its_pin_is_a_500_with_no_byte() {
        use crate::storage::StorageBackend as _;
        use axum::http::{header, HeaderMap, StatusCode};
        let backend = crate::storage::ObjectStorage::in_memory();
        let pin = "0".repeat(64);
        backend
            .put(
                "raw/f.bin",
                b"0123456789",
                &pin,
                &nora_registry::annotations::Annotations::default(),
            )
            .await
            .unwrap();
        let storage = crate::storage::Storage::from_backend(std::sync::Arc::new(backend));
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, "bytes=0-3".parse().unwrap());
        let temp = tempfile::tempdir().unwrap();
        let resp = super::verified_range_response(
            &storage,
            "raw",
            ("raw/f.bin", temp.path()),
            &headers,
            (10, &pin),
            "x",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(!body.windows(4).any(|w| w == b"0123"), "{body:?}");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    async fn verified_range_of_pinned_file(
        storage: &crate::storage::Storage,
        temp: &std::path::Path,
    ) -> Option<axum::response::Response> {
        use axum::http::{header, HeaderMap};
        use sha2::Digest;
        storage.put("raw/f.bin", b"0123456789").await.unwrap();
        let pin = hex::encode(sha2::Sha256::digest(b"0123456789"));
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, "bytes=2-5".parse().unwrap());
        super::verified_range_response(
            storage,
            "raw",
            ("raw/f.bin", temp),
            &headers,
            (10, &pin),
            "x",
            &[],
        )
        .await
    }

    #[tokio::test]
    async fn a_verified_range_is_one_streamed_read_of_the_object() {
        let (storage, counts) = crate::test_helpers::op_counting_storage();
        let temp = tempfile::tempdir().unwrap();
        counts.reset();
        let resp = verified_range_of_pinned_file(&storage, temp.path())
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::PARTIAL_CONTENT);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"2345");
        let ops = counts.snapshot();
        assert_eq!(ops.get("get_reader"), Some(&1), "{ops:?}");
        assert!(!ops.contains_key("get_range"), "{ops:?}");
        assert!(!ops.contains_key("get"), "{ops:?}");
    }

    #[tokio::test]
    async fn the_temp_file_of_a_verified_range_is_gone_once_its_body_is_read() {
        let storage = crate::storage::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        let temp = tempfile::tempdir().unwrap();
        let resp = verified_range_of_pinned_file(&storage, temp.path())
            .await
            .unwrap();
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], b"2345");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn a_range_whose_temp_file_cannot_be_written_is_left_to_the_caller() {
        let storage = crate::storage::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        let not_a_folder = tempfile::NamedTempFile::new().unwrap();
        let resp = verified_range_of_pinned_file(&storage, not_a_folder.path()).await;
        assert!(resp.is_none());
    }

    proptest::proptest! {
        /// Property test (#3): fuzz the string LEXER of `parse_byte_range` — the
        /// part Kani cannot symbolically execute. Over biased range-like strings
        /// and any size it must never panic, and any `Satisfiable(s, e)` is
        /// well-formed: `s <= e < size`. Pairs with the Kani proof of
        /// `byte_range_core` (the arithmetic) for full-function coverage.
        #[test]
        fn parse_byte_range_lexer_invariant(
            value in "bytes=-?[0-9]{0,9}-?[0-9]{0,9}",
            size in proptest::prelude::any::<u64>(),
        ) {
            if let Satisfiable(s, e) = parse_byte_range(&value, size) {
                proptest::prop_assert!(s <= e, "inverted: {} > {}", s, e);
                proptest::prop_assert!(e < size, "oob end: {} >= {}", e, size);
                proptest::prop_assert!(s < size, "oob start: {} >= {}", s, size);
            }
        }
    }
}
