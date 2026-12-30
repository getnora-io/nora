// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::storage::PIN_METADATA_KEY;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::AppendHeaders;
use serde::{Deserialize, Serialize, Serializer};
use std::cmp::Ordering;
use std::collections::BTreeMap;

const HEADER_PREFIX: &str = "x-nora-meta-";

const S3_USER_METADATA_CAP: usize = 2048;
const PIN_METADATA_LEN: usize = PIN_METADATA_KEY.len() + 64;
const MAX_TOTAL_LEN: usize = S3_USER_METADATA_CAP - PIN_METADATA_LEN;
const MAX_KEY_LEN: usize = 64;
const MAX_VALUE_LEN: usize = 1024;
const MAX_COUNT: usize = 32;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "BTreeMap<String, String>")]
pub struct Annotations(BTreeMap<AnnotationKey, String>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct AnnotationKey(HeaderName);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnnotationError {
    #[error("annotation key {0:?} must be 1 to {MAX_KEY_LEN} characters from a-z, 0-9 and -")]
    BadKey(String),
    #[error("annotation key {PIN_METADATA_KEY:?} is reserved for the integrity pin")]
    ReservedKey,
    #[error(
        "annotation {0:?} must have one value of 1 to {MAX_VALUE_LEN} printable ASCII characters"
    )]
    BadValue(String),
    #[error("at most {MAX_COUNT} annotations are allowed, the request has {0}")]
    TooMany(usize),
    #[error(
        "annotation keys and values must total at most {MAX_TOTAL_LEN} bytes, the request has {0}"
    )]
    TooLarge(usize),
}

impl AnnotationKey {
    fn parse(key: &str) -> Result<Self, AnnotationError> {
        let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if key == PIN_METADATA_KEY {
            return Err(AnnotationError::ReservedKey);
        }
        if !(1..=MAX_KEY_LEN).contains(&key.len()) || !key.bytes().all(allowed) {
            return Err(AnnotationError::BadKey(key.to_string()));
        }
        HeaderName::try_from(format!("{HEADER_PREFIX}{key}"))
            .map(Self)
            .map_err(|_| AnnotationError::BadKey(key.to_string()))
    }

    fn as_str(&self) -> &str {
        &self.0.as_str()[HEADER_PREFIX.len()..]
    }
}

impl Ord for AnnotationKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for AnnotationKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for AnnotationKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

fn parse_pair(key: &str, value: &str) -> Result<(AnnotationKey, String), AnnotationError> {
    let key = AnnotationKey::parse(key)?;
    let printable = value.bytes().all(|b| (0x20..=0x7E).contains(&b));
    if printable && (1..=MAX_VALUE_LEN).contains(&value.len()) {
        Ok((key, value.to_string()))
    } else {
        Err(AnnotationError::BadValue(key.as_str().to_string()))
    }
}

impl Annotations {
    pub fn from_headers(headers: &HeaderMap) -> Result<Self, AnnotationError> {
        let mut annotations = BTreeMap::new();
        for name in headers.keys() {
            let Some(key) = name.as_str().strip_prefix(HEADER_PREFIX) else {
                continue;
            };
            let mut values = headers.get_all(name).iter().map(HeaderValue::to_str);
            let (Some(Ok(value)), None) = (values.next(), values.next()) else {
                return Err(AnnotationError::BadValue(key.to_string()));
            };
            let (key, value) = parse_pair(key, value)?;
            annotations.insert(key, value);
        }
        if annotations.len() > MAX_COUNT {
            return Err(AnnotationError::TooMany(annotations.len()));
        }
        let total = annotations
            .iter()
            .map(|(key, value)| key.as_str().len() + value.len())
            .sum();
        if total > MAX_TOTAL_LEN {
            return Err(AnnotationError::TooLarge(total));
        }
        Ok(Self(annotations))
    }

    /// Metadata written to the store out of band can break the rules, and a read must not fail on it.
    pub fn from_stored<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let parsed = pairs.into_iter().filter_map(|(key, value)| {
            parse_pair(key, value)
                .inspect_err(|e| tracing::debug!(key, error = %e, "stored metadata skipped"))
                .ok()
        });
        Self(parsed.collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }

    pub fn headers(&self) -> AppendHeaders<impl Iterator<Item = (&HeaderName, &str)>> {
        AppendHeaders(self.0.iter().map(|(key, value)| (&key.0, value.as_str())))
    }
}

impl From<BTreeMap<String, String>> for Annotations {
    fn from(stored: BTreeMap<String, String>) -> Self {
        Self::from_stored(stored.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn headers<K: AsRef<str>, V: AsRef<str>>(pairs: &[(K, V)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (key, value) in pairs {
            map.append(
                HeaderName::try_from(format!("X-Nora-Meta-{}", key.as_ref())).unwrap(),
                HeaderValue::from_bytes(value.as_ref().as_bytes()).unwrap(),
            );
        }
        map
    }

    #[test]
    fn only_meta_headers_become_annotations() {
        let mut request = headers(&[("Commit", "abc 123"), ("build-id", "42")]);
        request.insert("content-type", HeaderValue::from_static("text/plain"));
        let parsed = Annotations::from_headers(&request).unwrap();
        assert_eq!(
            parsed.iter().collect::<Vec<_>>(),
            [("build-id", "42"), ("commit", "abc 123")]
        );
        assert_eq!(
            parsed
                .headers()
                .0
                .map(|(name, value)| (name.as_str(), value))
                .collect::<Vec<_>>(),
            [
                ("x-nora-meta-build-id", "42"),
                ("x-nora-meta-commit", "abc 123")
            ]
        );
    }

    #[test]
    fn a_key_or_value_outside_the_rules_is_refused() {
        let bad_key = |key: &str| AnnotationError::BadKey(key.to_string());
        let bad_value = || AnnotationError::BadValue("k".to_string());
        let long_key = "k".repeat(65);
        let long_value = "v".repeat(1025);
        for (pairs, want) in [
            (vec![("bad_key", "v")], bad_key("bad_key")),
            (vec![("", "v")], bad_key("")),
            (vec![(&*long_key, "v")], bad_key(&long_key)),
            (vec![("sha256", "v")], AnnotationError::ReservedKey),
            (vec![("k", "")], bad_value()),
            (vec![("k", "a\tb")], bad_value()),
            (vec![("k", "café")], bad_value()),
            (vec![("k", &*long_value)], bad_value()),
            (vec![("k", "a"), ("k", "b")], bad_value()),
        ] {
            assert_eq!(Annotations::from_headers(&headers(&pairs)), Err(want));
        }
    }

    #[test]
    fn the_limits_hold_at_their_edge() {
        let parse = |pairs: &[(String, String)]| Annotations::from_headers(&headers(pairs));
        let count = |n: usize| -> Vec<(String, String)> {
            (0..n).map(|i| (format!("k{i}"), "v".into())).collect()
        };
        assert!(parse(&count(32)).is_ok());
        assert_eq!(parse(&count(33)), Err(AnnotationError::TooMany(33)));

        let sized = |total: usize| {
            [
                ("k0".to_string(), "v".repeat(1000)),
                ("k1".to_string(), "v".repeat(total - 1004)),
            ]
        };
        assert!(parse(&sized(1978)).is_ok());
        assert_eq!(parse(&sized(1979)), Err(AnnotationError::TooLarge(1979)));

        assert!(parse(&[("k".repeat(64), "v".repeat(1024))]).is_ok());
    }

    #[test]
    fn the_stored_form_is_a_map_and_a_pair_outside_the_rules_is_skipped() {
        let stored: Annotations =
            serde_json::from_str(r#"{"commit":"abc","Odd Key":"x","empty":"","a":"1"}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&stored).unwrap(),
            r#"{"a":"1","commit":"abc"}"#
        );
    }
}
