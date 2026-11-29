//! What a shared cache may keep (GHSA-x5jx §7).
//!
//! A response that depended on anything but its URL — the caller's credentials, a curation bypass
//! token, or access a feed grants only with credentials — must not be kept by a shared cache in
//! front of NORA and served to the next caller. Under RFC 9111 `public` (and `s-maxage`) let a shared
//! cache store a response to a request that carried `Authorization`; the handlers mark immutable
//! artifacts `public, max-age=31536000, immutable`.

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::test_helpers::{
        create_test_context_with_anonymous_read, create_test_context_with_auth_and_config,
        send_with_headers,
    };
    use axum::http::{header, Method, StatusCode};
    use base64::Engine as _;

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
