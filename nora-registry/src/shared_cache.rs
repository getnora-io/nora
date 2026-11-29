//! What a shared cache may keep (GHSA-x5jx-6r5j-hjj9).
//!
//! A response that depended on anything but its URL — the caller's credentials, a curation bypass
//! token, or access a feed grants only with credentials — must not be kept by a shared cache in
//! front of NORA and served to the next caller. Under RFC 9111 `public` (and `s-maxage`) let a shared
//! cache store a response to a request that carried `Authorization`; the handlers mark immutable
//! artifacts `public, max-age=31536000, immutable`.

use crate::auth::AnonymousRead;
use crate::AppState;
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, Request},
    middleware::Next,
    response::Response,
};

/// Request headers that make a response personal: credentials in any form NORA accepts, and the
/// curation bypass token (a response it unlocked is not one an anonymous caller would get).
const PERSONAL_HEADERS: [&str; 4] = [
    "authorization",
    "cookie",
    "x-nuget-apikey",
    "x-nora-bypass-token",
];

/// Directives a private response keeps from the handler's `Cache-Control`; every other one
/// (`public`, `s-maxage`, `proxy-revalidate`, unknown ones) is dropped.
const KEPT: [&str; 6] = [
    "max-age",
    "immutable",
    "must-revalidate",
    "no-cache",
    "no-store",
    "no-transform",
];

/// The outermost of the request layers: a response is made `private` when the request carried a
/// personal header, or when auth is on and the auth middleware did not serve it to an anonymous
/// reader (`AnonymousRead`, set only by its anonymous-read paths). Otherwise it is left as is.
pub(crate) async fn shared_cache_policy(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let personal = PERSONAL_HEADERS
        .iter()
        .any(|h| request.headers().contains_key(*h));
    let mut response = next.run(request).await;
    let anonymous = response.extensions().get::<AnonymousRead>().is_some();
    if personal || (state.config.auth.enabled && !anonymous) {
        make_private(response.headers_mut());
    }
    response
}

/// Rebuild `Cache-Control` as `private` plus the kept directives of every value of the field. A
/// value that does not parse (not visible ASCII, a quoted argument, an empty directive) gives the
/// conservative `private, no-store`.
fn make_private(headers: &mut HeaderMap) {
    let value = private_cache_control(
        headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .map(|v| v.to_str().ok()),
    );
    headers.remove(header::CACHE_CONTROL);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(value.0));
    if let Some(rest) = value.1 {
        if let Ok(v) = HeaderValue::from_str(&rest) {
            headers.insert(header::CACHE_CONTROL, v);
        }
    }
}

/// `(static fallback, built value)`: the built value replaces the fallback when it is valid.
fn private_cache_control<'a>(
    values: impl Iterator<Item = Option<&'a str>>,
) -> (&'static str, Option<String>) {
    let mut kept: Vec<String> = Vec::new();
    for value in values {
        let Some(value) = value else {
            return ("private, no-store", None);
        };
        for directive in value.split(',') {
            let directive = directive.trim();
            if directive.is_empty() || directive.contains('"') {
                return ("private, no-store", None);
            }
            let (name, arg) = match directive.split_once('=') {
                Some((n, a)) => (n.trim().to_ascii_lowercase(), Some(a.trim())),
                None => (directive.to_ascii_lowercase(), None),
            };
            if !KEPT.contains(&name.as_str()) {
                continue;
            }
            let kept_directive = match (name.as_str(), arg) {
                ("max-age", Some(a)) if !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()) => {
                    format!("max-age={a}")
                }
                ("max-age", _) => return ("private, no-store", None),
                (_, None) => name,
                (_, Some(_)) => return ("private, no-store", None),
            };
            if !kept.contains(&kept_directive) {
                kept.push(kept_directive);
            }
        }
    }
    if kept.is_empty() {
        return ("private", None);
    }
    ("private", Some(format!("private, {}", kept.join(", "))))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::test_helpers::{
        create_test_context_with_anonymous_read, create_test_context_with_auth_and_config,
        send_with_headers,
    };
    use axum::http::{header, Method, StatusCode};
    use base64::Engine as _;

    #[test]
    fn private_cache_control_keeps_only_safe_directives() {
        let f = |v: &[&str]| super::private_cache_control(v.iter().map(|s| Some(*s)));
        assert_eq!(
            f(&["public, max-age=31536000, immutable"]).1.as_deref(),
            Some("private, max-age=31536000, immutable")
        );
        assert_eq!(
            f(&["PUBLIC, S-MAXAGE=600, Max-Age=60"]).1.as_deref(),
            Some("private, max-age=60")
        );
        assert_eq!(
            f(&["public", "no-store"]).1.as_deref(),
            Some("private, no-store")
        );
        assert_eq!(f(&[]), ("private", None));
        assert_eq!(f(&["private=\"x\""]), ("private, no-store", None));
        assert_eq!(f(&["max-age=abc"]), ("private, no-store", None));
        assert_eq!(f(&["public,,max-age=1"]), ("private, no-store", None));
    }

    fn basic(user: &str, pass: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
        )
    }

    fn cache_control(resp: &axum::http::Response<axum::body::Body>) -> String {
        resp.headers()
            .get_all(header::CACHE_CONTROL)
            .iter()
            .map(|v| v.to_str().unwrap_or("").to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }

    async fn put_raw(app: &axum::Router, auth: &str) {
        let resp = send_with_headers(
            app,
            Method::PUT,
            "/raw/team/file.bin",
            vec![("authorization", auth)],
            b"private bytes".to_vec(),
        )
        .await;
        assert!(resp.status().is_success(), "upload: {}", resp.status());
    }

    /// A feed that refuses anonymous reads: every response is `private`, the operator's
    /// `s-maxage` and `public` are dropped, the lifetime is kept.
    #[tokio::test]
    async fn a_closed_feed_answers_private_and_drops_shared_directives() {
        let ctx = create_test_context_with_auth_and_config(&[("alice", "alicepass")], |cfg| {
            cfg.raw.cache_control = "public, s-maxage=600, max-age=60".to_string();
        });
        let alice = basic("alice", "alicepass");
        put_raw(&ctx.app, &alice).await;
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/team/file.bin",
            vec![("authorization", alice.as_str())],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let cc = cache_control(&resp).to_ascii_lowercase();
        assert!(cc.contains("private"), "{cc}");
        assert!(!cc.contains("public"), "{cc}");
        assert!(!cc.contains("s-maxage"), "{cc}");
        assert!(cc.contains("max-age=60"), "{cc}");
    }

    /// A response of an authenticated deployment that the auth middleware did not serve to an
    /// anonymous reader is private even without credentials on the request (its 401, here).
    #[tokio::test]
    async fn a_closed_feed_marks_a_response_without_credentials_private() {
        let ctx = create_test_context_with_auth_and_config(&[("alice", "alicepass")], |_| {});
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/raw/team/file.bin",
            vec![],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let cc = cache_control(&resp).to_ascii_lowercase();
        assert!(cc.contains("private"), "{cc}");
    }

    /// An open feed: an anonymous read keeps its header; the same read with credentials or with a
    /// curation bypass token is `private`.
    #[tokio::test]
    async fn an_open_feed_keeps_anonymous_reads_and_makes_personal_ones_private() {
        let ctx = create_test_context_with_anonymous_read(&[("alice", "alicepass")]);
        let alice = basic("alice", "alicepass");
        put_raw(&ctx.app, &alice).await;
        let get = |headers: Vec<(&'static str, String)>| {
            let app = ctx.app.clone();
            async move {
                let headers: Vec<(&str, &str)> =
                    headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let resp =
                    send_with_headers(&app, Method::GET, "/raw/team/file.bin", headers, Vec::new())
                        .await;
                (resp.status(), cache_control(&resp).to_ascii_lowercase())
            }
        };
        let (status, anonymous) = get(vec![]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !anonymous.contains("private"),
            "anonymous read untouched: {anonymous}"
        );
        let (_, with_credentials) = get(vec![("authorization", alice.clone())]).await;
        assert!(with_credentials.contains("private"), "{with_credentials}");
        assert!(!with_credentials.contains("public"), "{with_credentials}");
        let (_, with_bypass) = get(vec![("x-nora-bypass-token", "anything".to_string())]).await;
        assert!(with_bypass.contains("private"), "{with_bypass}");
    }
}
