use crate::registry::{head_response, ServedMetadata};
use crate::storage::{Storage, StorageError};
use axum::body::Bytes;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use sha2::Digest;

#[derive(PartialEq)]
pub(crate) struct Sha256Hex(String);

impl Sha256Hex {
    pub(crate) fn of(body: &[u8]) -> Self {
        Self(hex::encode(sha2::Sha256::digest(body)))
    }

    pub(crate) fn parse(hex: &str) -> Option<Self> {
        (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| Self(hex.to_string()))
    }
}

impl std::fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) enum RepoPath<'a> {
    Live(&'a str),
    Pinned(Sha256Hex, &'a str),
}

impl<'a> RepoPath<'a> {
    pub(crate) fn parse(path: &'a str) -> Option<Self> {
        let Some(pinned) = path.strip_prefix("@sha256:") else {
            return Some(Self::Live(path));
        };
        let (hex, rest) = pinned.split_once('/')?;
        let digest = Sha256Hex::parse(hex)?;
        (!rest.is_empty()).then_some(Self::Pinned(digest, rest))
    }
}

pub(crate) trait KeptIndex {
    fn key(&self, digest: &Sha256Hex) -> String;
    fn location(&self, digest: &Sha256Hex) -> String;
}

pub(crate) async fn keep(
    storage: &Storage,
    registry: &'static str,
    index: &impl KeptIndex,
    served: ServedMetadata,
    content_type: &'static str,
) -> Response {
    let digest = Sha256Hex::of(served.bytes());
    let key = index.key(&digest);
    let kept = match storage.stat(&key).await {
        Some(_) => Ok(()),
        None => storage.put(&key, served.bytes()).await,
    };
    let mut response = served.response(content_type);
    match kept {
        Ok(()) => {
            if let Ok(location) = header::HeaderValue::try_from(index.location(&digest)) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_LOCATION, location);
            }
        }
        Err(e) => {
            tracing::error!(registry, key = %key, error = %e, "failed to keep a served index by its sha256");
        }
    }
    response
}

pub(crate) async fn read_kept(
    storage: &Storage,
    registry: &'static str,
    index: &impl KeptIndex,
    digest: &Sha256Hex,
) -> Result<Bytes, Response> {
    let key = index.key(digest);
    let body = match storage.get(&key).await {
        Ok(body) => body,
        Err(StorageError::NotFound) => return Err(StatusCode::NOT_FOUND.into_response()),
        Err(e) => {
            tracing::error!(registry, error = %e, key = %key, "failed to read a kept index");
            return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    };
    if Sha256Hex::of(&body) != *digest {
        tracing::error!(registry, key = %key, "kept index does not match its sha256");
        return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    Ok(body)
}

pub(crate) async fn head_kept(
    storage: &Storage,
    index: &impl KeptIndex,
    digest: &Sha256Hex,
    content_type: &'static str,
) -> Response {
    let kept = storage.stat(&index.key(digest)).await;
    head_response(kept.map(|meta| meta.size), content_type)
}

pub(crate) fn immutable_response(content_type: &'static str, body: Bytes) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "max-age=31536000, immutable"),
        ],
        body,
    )
        .into_response()
}
