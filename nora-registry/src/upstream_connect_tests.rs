//! An upstream connection of `nora serve` that does not become ready ends at
//! `server.upstream_connect_timeout`, not at the format's whole request timeout (#1361).
//!
//! The silent upstream is a listener whose accept queue is full: Linux drops the next SYN, so
//! a connection attempt waits for an answer that never comes, as on a network path that loses
//! SYNs. The fixture checks that it really drops one before a test relies on it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::config::Config;
use crate::test_helpers::{create_test_context_with_config, send_with_headers};
use crate::upstream_client::{upstream_clients, ProxySource, UpstreamClient};

/// A loopback listener that drops every new SYN, and the connections that fill its queue.
struct SilentListener {
    addr: SocketAddr,
    _listener: TcpListener,
    _held: Vec<TcpStream>,
}

async fn silent_listener() -> SilentListener {
    let socket = TcpSocket::new_v4().expect("socket");
    socket
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind");
    let listener = socket.listen(1).expect("listen");
    let addr = listener.local_addr().expect("local addr");
    let mut held = Vec::new();
    for _ in 0..16 {
        // CANCEL-SAFETY: a connect cut by the timer is dropped; a SYN without an answer is
        // exactly what this loop is looking for.
        match tokio::time::timeout(Duration::from_millis(300), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => held.push(stream),
            Ok(Err(e)) => panic!("fixture: a connection was refused, not left unanswered: {e}"),
            Err(_) => {
                return SilentListener {
                    addr,
                    _listener: listener,
                    _held: held,
                }
            }
        }
    }
    panic!("fixture: the accept queue never filled, no SYN was left unanswered");
}

/// The `follow` client `nora serve` builds from `config`, loopback named as the operator's own.
fn serve_client(config: &Config, own: &[&str]) -> UpstreamClient {
    upstream_clients(config, ProxySource::Env, own, |redirect| {
        crate::serve_upstream_builder(config, redirect)
    })
    .expect("upstream clients")
    .follow
}

fn config_with(connect_timeout: u64, inside: &str) -> Config {
    let mut config = Config::default();
    config.server.upstream_connect_timeout = connect_timeout;
    config.server.upstream_inside = inside.to_string();
    config
}

/// Seconds a GET of `url` takes to fail, under a request timeout of `request` seconds.
async fn seconds_to_fail(client: &UpstreamClient, url: &str, request: u64) -> f64 {
    let started = Instant::now();
    let result = client
        .get(url)
        .timeout(Duration::from_secs(request))
        .send()
        .await;
    assert!(result.is_err(), "a silent upstream answered: {result:?}");
    started.elapsed().as_secs_f64()
}

/// With the guard on (an IP literal and a name, each named as the operator's own) and with it
/// off, an attempt nobody answers ends at the connect timeout, well before the request's.
#[tokio::test]
async fn a_stalled_connection_ends_at_the_connect_timeout() {
    let silent = silent_listener().await;
    let port = silent.addr.port();
    let literal = format!("http://127.0.0.1:{port}/simple/");
    let name = format!("http://localhost:{port}/simple/");
    let name_origin = format!("http://localhost:{port}");
    for (inside, own, url) in [
        ("refuse", vec!["127.0.0.0/8"], &literal),
        ("refuse", vec![name_origin.as_str()], &name),
        ("allow", vec![], &literal),
    ] {
        let client = serve_client(&config_with(1, inside), &own);
        let took = seconds_to_fail(&client, url, 8).await;
        assert!(
            took < 4.0,
            "{inside} {url}: the attempt took {took:.1} s, the connect timeout is 1 s"
        );
    }
}

/// `0` sets no limit of its own: the attempt ends at the request timeout, as before, and is
/// not cut at the 5 s default either.
#[tokio::test]
async fn with_zero_a_stalled_connection_waits_for_the_request_timeout() {
    let silent = silent_listener().await;
    let url = format!("http://127.0.0.1:{}/", silent.addr.port());
    let client = serve_client(&config_with(0, "refuse"), &["127.0.0.0/8"]);
    let took = seconds_to_fail(&client, &url, 7).await;
    assert!(
        took >= 6.5,
        "the attempt ended after {took:.1} s, before the 7 s request timeout"
    );
}

/// The connect timeout ends with the connection: a body that takes longer to arrive is
/// received whole.
#[tokio::test]
async fn a_slow_body_after_the_connection_is_not_cut() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.expect("request head");
            head.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\nConnection: close\r\n\r\n")
            .await
            .expect("response head");
        for part in [b"0123456789", b"abcdefghij", b"ABCDEFGHIJ"] {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            stream.write_all(part).await.expect("body part");
        }
    });
    let client = serve_client(&config_with(1, "refuse"), &["127.0.0.0/8"]);
    let body = client
        .get(format!("http://{addr}/file"))
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .expect("response")
        .bytes()
        .await
        .expect("whole body");
    assert_eq!(&body[..], b"0123456789abcdefghijABCDEFGHIJ");
    server.await.expect("server");
}

/// A cold miss of a proxied format whose upstream never answers the SYN is answered within the
/// two attempts' connect timeouts and the retry delay, not after two whole request timeouts.
#[tokio::test]
async fn a_cold_miss_on_a_silent_upstream_is_answered_within_two_connect_timeouts() {
    let silent = silent_listener().await;
    let upstream = format!("http://127.0.0.1:{}/simple/", silent.addr.port());
    let ctx = create_test_context_with_config(|cfg| {
        cfg.server.upstream_connect_timeout = 1;
        cfg.pypi.proxy = Some(upstream);
        cfg.pypi.proxy_timeout = 20;
    });
    let started = Instant::now();
    // CANCEL-SAFETY: the outer deadline only bounds the test; the request is dropped with it.
    let response = tokio::time::timeout(
        Duration::from_secs(15),
        send_with_headers(
            &ctx.app,
            axum::http::Method::GET,
            "/simple/flask/",
            vec![("accept", "text/html")],
            "",
        ),
    )
    .await
    .expect("the miss waited for the request timeout, not the connect timeout");
    let took = started.elapsed().as_secs_f64();
    assert!(
        response.status().is_server_error(),
        "a silent upstream gave {}",
        response.status()
    );
    assert!(took < 7.0, "the miss took {took:.1} s");
}
