// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Where `nora serve` lets an upstream send it. An upstream the operator named on a public host
//! may move a file to another public host (a CDN, a storage bucket), and NORA follows; it may
//! not send NORA to an address on the inside of the network NORA runs in — loopback, a private
//! range, the link-local metadata service — whether by a redirect or by a link it lists, since
//! what NORA fetches there is stored and served to every reader.
//!
//! The upstream is `upstream.test`, a name no resolver answers: every request goes through a
//! forward proxy on a thread of the test (`HTTP_PROXY`), which plays the upstream, a CDN and
//! the inside service, and keeps the absolute URL of each request. So the test sees what NORA
//! asked for, and nothing reaches the network.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the inside service answers. Found in an answer or on disk, it means NORA fetched it.
const SECRET: &str = "INTERNAL-SECRET";

struct Server {
    child: Child,
    port: u16,
    dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `nora serve` with its storage in a fresh directory and `env` on top of a clean proxy
/// environment. Ready means this server's own start-up line.
fn serve(env: &[(&str, &str)]) -> Server {
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..5 {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let log = dir.path().join("nora.log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nora"));
        cmd.arg("serve")
            .current_dir(dir.path())
            .env_remove("NORA_CONFIG_PATH")
            .env_remove("NORA_REGISTRIES_ENABLE")
            .env("NORA_HOST", "127.0.0.1")
            .env("NORA_PORT", port.to_string())
            .env("NORA_STORAGE_PATH", dir.path().join("data"))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&log).unwrap())
            .stderr(Stdio::null());
        for var in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            cmd.env_remove(var);
        }
        for (key, value) in env {
            cmd.env(key, value);
        }
        let mut child = cmd.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let started = loop {
            assert!(Instant::now() < deadline, "nora serve did not start");
            if child.try_wait().unwrap().is_some() {
                break false;
            }
            let lines = std::fs::read_to_string(&log).unwrap_or_default();
            if lines.lines().any(|line| {
                line.contains("Nora started") && line.contains(&format!("127.0.0.1:{port}"))
            }) {
                break true;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if !started {
            continue;
        }
        return Server { child, port, dir };
    }
    panic!("nora serve did not start on any of five ports");
}

/// The status line and body of `GET path` on NORA.
fn get(port: u16, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    let response = String::from_utf8_lossy(&response).to_string();
    let status = response.lines().next().unwrap_or("").to_string();
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

/// A forward proxy on a thread of its own. A request names its target in absolute form
/// (`GET http://host:port/path`); it gets what `answer` makes of `(host:port, path)`, and
/// `host:port path` is kept.
struct Proxy {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

fn proxy(answer: impl Fn(&str, &str) -> String + Send + 'static) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let authorized = head.lines().any(|h| h.starts_with("authorization:"));
            let line = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let target = line.split(' ').nth(1).unwrap_or("");
            let rest = target
                .strip_prefix("http://")
                .or_else(|| target.strip_prefix("https://"))
                .unwrap_or(target);
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            let mark = if authorized { " +authorization" } else { "" };
            log.lock()
                .unwrap()
                .push(format!("{authority} {path}{mark}"));
            let _ = stream.write_all(answer(authority, path).as_bytes());
        }
    });
    Proxy { port, seen }
}

fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn found(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

const NOT_FOUND: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// An address on the inside: loopback, a port nothing else takes while the listener lives.
/// The proxy answers for it with [`SECRET`]: a proxy NORA goes out through reaches the inside of
/// its network, as NORA itself would without one.
fn inside() -> (TcpListener, String) {
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = format!("127.0.0.1:{}", held.local_addr().unwrap().port());
    (held, authority)
}

/// The proxy's answer for the inside service, if `authority` is it.
fn inside_answer(inside: &str, authority: &str) -> Option<String> {
    (authority == inside).then(|| ok(SECRET))
}

/// Every file under NORA's storage, after the background cache writes had their time: none may
/// hold the inside service's answer.
fn assert_nothing_stored(server: &Server) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let mut stack = vec![server.dir.path().join("data")];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if std::fs::read(&path)
                    .map(|b| String::from_utf8_lossy(&b).contains(SECRET))
                    .unwrap_or(false)
                {
                    panic!("the inside answer is stored at {}", path.display());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The three marks of a refused hop: the client gets a 502 without the inside answer, NORA
/// never asked the inside address, and nothing of it is on disk.
fn assert_refused(server: &Server, answer: (String, String), proxy: &Proxy, inside: &str) {
    assert_not_fetched(server, answer, proxy, inside, " 502 ");
}

/// [`assert_refused`] with the status the client gets named by `expected`.
fn assert_not_fetched(
    server: &Server,
    (status, body): (String, String),
    proxy: &Proxy,
    inside: &str,
    expected: &str,
) {
    let seen = proxy.seen.lock().unwrap().clone();
    assert!(
        status.contains(expected) && !body.contains(SECRET),
        "the client got {status:?} {body:?}; NORA asked {seen:?}"
    );
    assert!(
        seen.iter().all(|line| !line.starts_with(inside)),
        "NORA asked the inside address: {seen:?}"
    );
    assert_nothing_stored(server);
}

// ---- a redirect from a public upstream to the inside ----

/// Maven goes through the shared client, which follows every redirect itself.
#[test]
fn maven_does_not_follow_a_public_upstream_to_the_inside() {
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path.ends_with("/a-1.0.jar") {
            found(&format!("http://{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_MAVEN_PROXIES", "http://upstream.test/maven2"),
    ]);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert_refused(&server, answer, &p, &inside);
}

/// PyPI fetches the file the index names through the shared client.
#[test]
fn pypi_does_not_follow_a_public_upstream_to_the_inside() {
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path == "/simple/pkg/" {
            ok(r#"<a href="http://upstream.test/files/pkg-1.0.tar.gz">pkg-1.0.tar.gz</a>"#)
        } else if authority == "upstream.test" && path == "/files/pkg-1.0.tar.gz" {
            found(&format!("http://{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_PYPI_PROXY", "http://upstream.test/simple/"),
    ]);
    let answer = get(server.port, "/simple/pkg/pkg-1.0.tar.gz");
    assert_refused(&server, answer, &p, &inside);
}

/// npm walks a tarball's redirects one hop at a time with the client that follows none.
#[test]
fn npm_does_not_follow_a_public_upstream_to_the_inside() {
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path == "/pkg" {
            ok(
                r#"{"name":"pkg","versions":{"1.0.0":{"dist":{"tarball":"http://upstream.test/pkg/-/pkg-1.0.0.tgz"}}}}"#,
            )
        } else if authority == "upstream.test" && path == "/pkg/-/pkg-1.0.0.tgz" {
            found(&format!("http://{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_NPM_PROXY", "http://upstream.test"),
    ]);
    let answer = get(server.port, "/npm/pkg/-/pkg-1.0.0.tgz");
    assert_refused(&server, answer, &p, &inside);
}

/// Docker fetches a blob through the shared client. A registry hands a blob to its storage with a
/// redirect (Docker Hub to its CDN); a redirect inside is not followed. The digest the client
/// asks for does not make the inside answer servable, but the request alone reaches the inside
/// service, so it is not made.
#[test]
fn docker_does_not_follow_a_public_upstream_to_the_inside() {
    const DIGEST: &str = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path == format!("/v2/library/app/blobs/{DIGEST}")
        {
            found(&format!("http://{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_DOCKER_PROXIES", "http://upstream.test"),
    ]);
    let answer = get(server.port, &format!("/v2/library/app/blobs/{DIGEST}"));
    assert_refused(&server, answer, &p, &inside);
}

// ---- a link a public upstream lists, pointing inside: no redirect at all ----

/// A PyPI index names its files by absolute URL on any host; one on the inside is not fetched.
#[test]
fn pypi_does_not_fetch_an_index_link_to_the_inside() {
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path == "/simple/pkg/" {
            ok(&format!(
                r#"<a href="http://{to}/secret/pkg-1.0.tar.gz">pkg-1.0.tar.gz</a>"#
            ))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_PYPI_PROXY", "http://upstream.test/simple/"),
    ]);
    let answer = get(server.port, "/simple/pkg/pkg-1.0.tar.gz");
    assert_refused(&server, answer, &p, &inside);
}

/// An npm packument names a version's tarball by absolute URL; one off the upstream's origin is
/// not asked at all (the version is not listed by it): a 404, as before, and the inside untouched.
#[test]
fn npm_does_not_fetch_a_listed_tarball_on_the_inside() {
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path == "/pkg" {
            ok(&format!(
                r#"{{"name":"pkg","versions":{{"1.0.0":{{"dist":{{"tarball":"http://{to}/pkg/-/pkg-1.0.0.tgz"}}}}}}}}"#
            ))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_NPM_PROXY", "http://upstream.test"),
    ]);
    let answer = get(server.port, "/npm/pkg/-/pkg-1.0.0.tgz");
    assert_not_fetched(&server, answer, &p, &inside, " 404 ");
}

/// A refused hop is NORA's refusal, not the upstream failing: with the breaker on (it is off by
/// default), past its threshold of refusals the same upstream still serves its other files.
#[test]
fn refused_hops_do_not_open_the_upstream_breaker() {
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path.ends_with("/b-1.0.jar") {
            ok("JAR-FROM-UPSTREAM")
        } else if authority == "upstream.test" && path.ends_with(".jar") {
            found(&format!("http://{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_MAVEN_PROXIES", "http://upstream.test/maven2"),
        ("NORA_CB_ENABLED", "true"),
        ("NORA_CB_THRESHOLD", "2"),
    ]);
    for n in 0..3 {
        let answer = get(
            server.port,
            &format!("/maven2/com/example/a{n}/1.0/a{n}-1.0.jar"),
        );
        assert_refused(&server, answer, &p, &inside);
    }
    let (status, body) = get(server.port, "/maven2/com/example/b/1.0/b-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-FROM-UPSTREAM"),
        "after refused hops the upstream answered {status:?} {body:?}"
    );
}

/// The same for Docker manifests: a tag the upstream sends inside is refused and counted as
/// neither the upstream failing nor its answer, so past the breaker's threshold the upstream
/// still serves its other tags.
#[test]
fn refused_manifest_hops_do_not_open_the_upstream_breaker() {
    const MANIFEST: &str = r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}"#;
    let (_held, inside) = inside();
    let to = inside.clone();
    let p = proxy(move |authority, path| {
        if let Some(answer) = inside_answer(&to, authority) {
            answer
        } else if authority == "upstream.test" && path == "/v2/library/app/manifests/ok" {
            ok(MANIFEST)
        } else if authority == "upstream.test" && path.starts_with("/v2/library/app/manifests/") {
            found(&format!("http://{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_DOCKER_PROXIES", "http://upstream.test"),
        ("NORA_CB_ENABLED", "true"),
        ("NORA_CB_THRESHOLD", "2"),
    ]);
    for n in 0..3 {
        let answer = get(server.port, &format!("/v2/library/app/manifests/r{n}"));
        assert_refused(&server, answer, &p, &inside);
    }
    let (status, body) = get(server.port, "/v2/library/app/manifests/ok");
    assert!(
        status.contains(" 200 ") && body.contains("schemaVersion"),
        "after refused hops the upstream answered {status:?} {body:?}"
    );
}

// ---- what must keep working ----

/// A public upstream that keeps its files on a public CDN (GitHub releases, PyPI files, Docker
/// Hub's blob storage): the redirect is followed and the file served.
#[test]
fn a_public_upstream_redirect_to_a_public_cdn_is_followed() {
    let p = proxy(|authority, path| {
        if authority == "upstream.test" && path.ends_with("/a-1.0.jar") {
            found("http://cdn.test/blob/a-1.0.jar")
        } else if authority == "cdn.test" && path == "/blob/a-1.0.jar" {
            ok("JAR-FROM-CDN")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NORA_MAVEN_PROXIES", "http://upstream.test/maven2"),
    ]);
    let (status, body) = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-FROM-CDN"),
        "{status:?} {body:?}"
    );
}

/// A mirror the operator runs on the inside, named by its inside address, is reached, and its
/// redirect on its own origin is followed: the operator chose that address.
#[test]
fn an_operator_upstream_on_the_inside_is_still_reached() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let line = String::from_utf8_lossy(&request).to_string();
            let answer = if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
                found("/store/a-1.0.jar")
            } else if line.starts_with("GET /store/a-1.0.jar ") {
                ok("JAR-FROM-MIRROR")
            } else {
                NOT_FOUND.to_string()
            };
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://127.0.0.1:{port}/maven2"),
    )]);
    let (status, body) = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-FROM-MIRROR"),
        "{status:?} {body:?}"
    );
}

// ---- the direct path: no proxy, NORA resolves and connects itself ----
//
// The upstream the operator named is `127.0.0.1:<U>`: that origin, and only it, is the
// operator's choice. Every other inside address — the next port on the same host, a name the
// resolver answers with loopback, the same address written another way — is not, and NORA opens
// no connection to it: the inside service counts every connection it accepts.

/// An inside service on its own port of 127.0.0.1 (and of ::1 when the host has it) that
/// answers [`SECRET`] and counts the connections it accepted.
struct Inside {
    port: u16,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
}

fn inside_service() -> Inside {
    let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = v4.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut listeners = vec![v4];
    if let Ok(v6) = TcpListener::bind(("::1", port)) {
        listeners.push(v6);
    }
    for listener in listeners {
        let count = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    request.push(byte[0]);
                }
                let _ = stream.write_all(ok(SECRET).as_bytes());
            }
        });
    }
    Inside { port, accepted }
}

/// The operator's upstream on 127.0.0.1: `answer` makes its reply to a request line.
fn operator_upstream(answer: impl Fn(&str) -> String + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let line = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let _ = stream.write_all(answer(&line).as_bytes());
        }
    });
    port
}

/// A refused direct hop: a 502 without the inside answer, no connection to the inside service,
/// nothing stored.
fn assert_refused_direct(server: &Server, (status, body): (String, String), inside: &Inside) {
    let accepted = inside.accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        status.contains(" 502 ") && !body.contains(SECRET),
        "the client got {status:?} {body:?}; the inside service accepted {accepted} connection(s)"
    );
    assert_eq!(accepted, 0, "NORA connected to the inside service");
    assert_nothing_stored(server);
}

/// Maven's upstream (the operator's, on 127.0.0.1) redirects to `location`, built from the
/// inside service's port.
fn maven_redirected_to(location: impl Fn(u16) -> String) -> (Server, (String, String), Inside) {
    maven_redirected_to_with(&[], location)
}

/// [`maven_redirected_to`] with `env` on top.
fn maven_redirected_to_with(
    env: &[(&str, &str)],
    location: impl Fn(u16) -> String,
) -> (Server, (String, String), Inside) {
    let inside = inside_service();
    let to = location(inside.port);
    let up = operator_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&to)
        } else {
            NOT_FOUND.to_string()
        }
    });
    let proxies = format!("http://127.0.0.1:{up}/maven2");
    let mut all = vec![("NORA_MAVEN_PROXIES", proxies.as_str())];
    all.extend_from_slice(env);
    let server = serve(&all);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    (server, answer, inside)
}

/// The next port on the operator's own host is another origin, which the operator did not name.
#[test]
fn direct_a_hop_to_another_port_of_the_operator_host_is_refused() {
    let (server, answer, inside) = maven_redirected_to(|p| format!("http://127.0.0.1:{p}/secret"));
    assert_refused_direct(&server, answer, &inside);
}

/// A name the resolver answers with loopback (A and AAAA): every candidate is checked before
/// any is connected.
#[test]
fn direct_a_hop_to_a_name_resolving_to_loopback_is_refused() {
    let (server, answer, inside) = maven_redirected_to(|p| format!("http://localhost:{p}/secret"));
    assert_refused_direct(&server, answer, &inside);
}

/// Loopback written as an IPv4-mapped IPv6 literal.
#[test]
fn direct_a_hop_to_a_mapped_ipv6_literal_is_refused() {
    let (server, answer, inside) =
        maven_redirected_to(|p| format!("http://[::ffff:127.0.0.1]:{p}/secret"));
    assert_refused_direct(&server, answer, &inside);
}

/// Loopback written as one decimal number and as a short dotted form.
#[test]
fn direct_a_hop_to_loopback_in_another_spelling_is_refused() {
    for spelling in ["2130706433", "127.1"] {
        let (server, answer, inside) =
            maven_redirected_to(|p| format!("http://{spelling}:{p}/secret"));
        assert_refused_direct(&server, answer, &inside);
    }
}

/// npm walks the hops itself with the client that follows none; its hop to the inside is
/// refused the same way.
#[test]
fn direct_npm_hop_to_another_inside_origin_is_refused() {
    let inside = inside_service();
    let to = inside.port;
    let own = Arc::new(Mutex::new(0u16));
    let own_port = Arc::clone(&own);
    let up = operator_upstream(move |line| {
        let port = *own_port.lock().unwrap();
        if line.starts_with("GET /pkg ") {
            ok(&format!(
                r#"{{"name":"pkg","versions":{{"1.0.0":{{"dist":{{"tarball":"http://127.0.0.1:{port}/pkg/-/pkg-1.0.0.tgz"}}}}}}}}"#
            ))
        } else if line.starts_with("GET /pkg/-/pkg-1.0.0.tgz ") {
            found(&format!("http://127.0.0.1:{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    *own.lock().unwrap() = up;
    let server = serve(&[("NORA_NPM_PROXY", &format!("http://127.0.0.1:{up}"))]);
    let answer = get(server.port, "/npm/pkg/-/pkg-1.0.0.tgz");
    assert_refused_direct(&server, answer, &inside);
}

/// A PyPI index on the operator's host that names a file on another inside origin.
#[test]
fn direct_pypi_index_link_to_another_inside_origin_is_refused() {
    let inside = inside_service();
    let to = inside.port;
    let up = operator_upstream(move |line| {
        if line.starts_with("GET /simple/pkg/ ") {
            ok(&format!(
                r#"<a href="http://127.0.0.1:{to}/secret/pkg-1.0.tar.gz">pkg-1.0.tar.gz</a>"#
            ))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[("NORA_PYPI_PROXY", &format!("http://127.0.0.1:{up}/simple/"))]);
    let answer = get(server.port, "/simple/pkg/pkg-1.0.tar.gz");
    assert_refused_direct(&server, answer, &inside);
}

// ---- one inside NAME, several origins: a client per full origin ----
//
// The operator names `http://localhost:<U>`. A resolver sees only the name, so an exception kept
// by name would also open `localhost:<other port>` and `https://localhost:<U>`; the exception is the
// full origin, chosen again on every hop.

/// An upstream on 127.0.0.1 that serves each connection on its own thread and counts the
/// connections it accepted.
fn counting_upstream(
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answer = Arc::clone(&answer);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                    request.push(byte[0]);
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let _ = stream.write_all(answer(&line).as_bytes());
            });
        }
    });
    (port, accepted)
}

/// The operator's mirror is `http://localhost:<U>`; a hop to the next port of the same name is
/// another origin.
#[test]
fn by_name_a_hop_to_another_port_of_a_named_inside_name_is_refused() {
    let inside = inside_service();
    let to = inside.port;
    let (up, _) = counting_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&format!("http://localhost:{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://localhost:{up}/maven2"),
    )]);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert_refused_direct(&server, answer, &inside);
}

/// The same name and port under the other scheme is another origin: NORA opens no second
/// connection to the operator's port for `https://localhost:<U>`.
#[test]
fn by_name_a_hop_to_the_other_scheme_of_a_named_inside_origin_is_refused() {
    let port = Arc::new(Mutex::new(0u16));
    let own = Arc::clone(&port);
    let (up, accepted) = counting_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&format!(
                "https://localhost:{}/secret",
                *own.lock().unwrap()
            ))
        } else {
            NOT_FOUND.to_string()
        }
    });
    *port.lock().unwrap() = up;
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://localhost:{up}/maven2"),
    )]);
    let (status, body) = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    let opened = accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        status.contains(" 502 ") && !body.contains(SECRET),
        "the client got {status:?} {body:?}"
    );
    assert_eq!(
        opened, 1,
        "NORA opened {opened} connection(s) to localhost:{up}: the asked one and https on top"
    );
}

/// A pooled connection to the named origin opens nothing for its neighbour: the named origin
/// answers before and after a refused hop to the next port of the same name.
#[test]
fn by_name_reconnecting_to_the_named_origin_does_not_open_its_neighbour() {
    let inside = inside_service();
    let to = inside.port;
    let (up, _) = counting_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&format!("http://localhost:{to}/secret"))
        } else if line.starts_with("GET /maven2/com/example/b/1.0/b-1.0.jar ")
            || line.starts_with("GET /maven2/com/example/c/1.0/c-1.0.jar ")
        {
            ok("JAR-FROM-MIRROR")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://localhost:{up}/maven2"),
    )]);
    let (status, body) = get(server.port, "/maven2/com/example/b/1.0/b-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-FROM-MIRROR"),
        "{status:?}"
    );
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert_refused_direct(&server, answer, &inside);
    let (status, body) = get(server.port, "/maven2/com/example/c/1.0/c-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-FROM-MIRROR"),
        "{status:?}"
    );
}

// ---- the proxy: an endpoint to connect to, never a destination ----

/// The proxy names the endpoint NORA connects to; a hop to that same address as a destination
/// is an inside destination like any other. `var` names the proxy by name; the proxy must have
/// carried the upstream's request, or the variable was not read and the test proves nothing.
fn proxy_by_name_is_not_a_destination(var: &str) {
    let own = Arc::new(Mutex::new(0u16));
    let own_port = Arc::clone(&own);
    let p = proxy(move |authority, path| {
        let me = format!("127.0.0.1:{}", *own_port.lock().unwrap());
        if authority == me {
            ok(SECRET)
        } else if authority == "upstream.test" && path.ends_with("/a-1.0.jar") {
            found(&format!("http://{me}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    *own.lock().unwrap() = p.port;
    let server = serve(&[
        (var, &format!("http://localhost:{}", p.port)),
        ("NORA_MAVEN_PROXIES", "http://upstream.test/maven2"),
    ]);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    let carried = p.seen.lock().unwrap().clone();
    assert!(
        carried
            .iter()
            .any(|line| line.starts_with("upstream.test ")),
        "{var} was not read: the proxy carried nothing ({carried:?})"
    );
    let inside = format!("127.0.0.1:{}", p.port);
    assert_refused(&server, answer, &p, &inside);
}

#[test]
fn proxy_by_name_is_not_a_destination_http_proxy() {
    proxy_by_name_is_not_a_destination("HTTP_PROXY");
}

#[test]
fn proxy_by_name_is_not_a_destination_lowercase_http_proxy() {
    proxy_by_name_is_not_a_destination("http_proxy");
}

#[test]
fn proxy_by_name_is_not_a_destination_all_proxy() {
    proxy_by_name_is_not_a_destination("ALL_PROXY");
}

#[test]
fn proxy_by_name_is_not_a_destination_lowercase_all_proxy() {
    proxy_by_name_is_not_a_destination("all_proxy");
}

/// An operator's proxy on the inside, named by name, still carries the upstream's traffic.
#[test]
fn an_inside_proxy_named_by_name_still_carries_upstream_traffic() {
    let p = proxy(|authority, path| {
        if authority == "upstream.test" && path.ends_with("/a-1.0.jar") {
            ok("JAR-THROUGH-PROXY")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://localhost:{}", p.port)),
        ("NORA_MAVEN_PROXIES", "http://upstream.test/maven2"),
    ]);
    let (status, body) = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-THROUGH-PROXY"),
        "{status:?} {body:?}"
    );
}

/// A destination `NO_PROXY` sends past the proxy is connected to directly, and guarded as on the
/// direct path.
#[test]
fn the_no_proxy_branch_is_guarded_like_the_direct_path() {
    let inside = inside_service();
    let to = inside.port;
    let p = proxy(move |authority, path| {
        if authority == "upstream.test" && path.ends_with("/a-1.0.jar") {
            found(&format!("http://localhost:{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        ("NO_PROXY", "localhost"),
        ("NORA_MAVEN_PROXIES", "http://upstream.test/maven2"),
    ]);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert_refused_direct(&server, answer, &inside);
}

// ---- the link channel of Terraform and Composer (both link, no redirect) ----

/// The body of NORA's answer as JSON.
fn json_of(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {body}"))
}

/// A Terraform provider's download metadata names its archive on another inside origin.
#[test]
fn direct_terraform_download_url_to_another_inside_origin_is_refused() {
    let inside = inside_service();
    let to = inside.port;
    let file = "terraform-provider-random_3.6.0_linux_amd64.zip";
    let (up, _) = counting_upstream(move |line| {
        if line.starts_with("GET /v1/providers/hashicorp/random/3.6.0/download/linux/amd64 ") {
            ok(&format!(
                r#"{{"os":"linux","arch":"amd64","filename":"{file}","download_url":"http://127.0.0.1:{to}/secret/{file}","shasums_url":"http://127.0.0.1:{to}/secret/SHA256SUMS","shasums_signature_url":"http://127.0.0.1:{to}/secret/SHA256SUMS.sig","shasum":"35b39d0e80793a8a2c1c11077500829b29c06caf53a0f15f5ec1159e33c9bf14","signing_keys":{{"gpg_public_keys":[]}}}}"#
            ))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("NORA_TF_ENABLED", "true"),
        ("NORA_TF_PROXY", &format!("http://127.0.0.1:{up}")),
    ]);
    let (status, body) = get(
        server.port,
        "/terraform/v1/providers/hashicorp/random/3.6.0/download/linux/amd64",
    );
    assert!(status.contains(" 200 "), "metadata: {status:?} {body:?}");
    let link = json_of(&body)["download_url"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let path = link
        .find("/terraform/")
        .map(|i| link[i..].to_string())
        .unwrap_or_else(|| panic!("download_url not rewritten onto NORA: {link}"));
    let answer = get(server.port, &path);
    assert_refused_direct(&server, answer, &inside);
}

/// A Composer package's metadata names its dist archive on another inside origin.
#[test]
fn direct_composer_dist_url_to_another_inside_origin_is_refused() {
    let inside = inside_service();
    let to = inside.port;
    let (up, _) = counting_upstream(move |line| {
        if line.starts_with("GET /p2/acme/lib.json ") {
            ok(&format!(
                r#"{{"packages":{{"acme/lib":[{{"name":"acme/lib","version":"1.0.0","version_normalized":"1.0.0.0","dist":{{"type":"zip","url":"http://127.0.0.1:{to}/secret/lib.zip","reference":"0123456789abcdef0123456789abcdef01234567","shasum":""}}}}]}}}}"#
            ))
        } else if line.starts_with("GET /packages.json ") {
            ok(r#"{"metadata-url":"/p2/%package%.json"}"#)
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("NORA_COMPOSER_ENABLED", "true"),
        ("NORA_COMPOSER_PROXY", &format!("http://127.0.0.1:{up}")),
    ]);
    let (status, body) = get(server.port, "/composer/p2/acme/lib.json");
    assert!(status.contains(" 200 "), "metadata: {status:?} {body:?}");
    let link = json_of(&body)["packages"]["acme/lib"][0]["dist"]["url"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let path = link
        .find("/composer/")
        .map(|i| link[i..].to_string())
        .unwrap_or_else(|| panic!("dist url not rewritten onto NORA: {link}"));
    let answer = get(server.port, &path);
    assert_refused_direct(&server, answer, &inside);
}

// ---- a refusal ends the request: no failover, no stale copy ----

/// PyPI walks its upstreams in order; the first one's link to the inside is refused and the
/// request ends there with 502: the next upstream is not asked to make up for it.
#[test]
fn a_refusal_ends_the_request_before_the_next_pypi_upstream() {
    let inside = inside_service();
    let to = inside.port;
    let (first, _) = counting_upstream(move |line| {
        if line.starts_with("GET /simple/pkg/ ") {
            ok(&format!(
                r#"<a href="http://127.0.0.1:{to}/secret/pkg-1.0.tar.gz">pkg-1.0.tar.gz</a>"#
            ))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let second_port = Arc::new(Mutex::new(0u16));
    let own = Arc::clone(&second_port);
    let (second, second_accepted) = counting_upstream(move |line| {
        let port = *own.lock().unwrap();
        if line.starts_with("GET /simple/pkg/ ") {
            ok(&format!(
                r#"<a href="http://127.0.0.1:{port}/files/pkg-1.0.tar.gz">pkg-1.0.tar.gz</a>"#
            ))
        } else if line.starts_with("GET /files/pkg-1.0.tar.gz ") {
            ok("PKG-FROM-SECOND")
        } else {
            NOT_FOUND.to_string()
        }
    });
    *second_port.lock().unwrap() = second;
    let server = serve(&[(
        "NORA_PYPI_PROXIES",
        &format!("http://127.0.0.1:{first}/simple/,http://127.0.0.1:{second}/simple/"),
    )]);
    let answer = get(server.port, "/simple/pkg/pkg-1.0.tar.gz");
    assert_refused_direct(&server, answer, &inside);
    let asked = second_accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        asked, 0,
        "the next upstream was asked {asked} time(s) after a refusal"
    );
}

// ---- the client of a hop is chosen by the hop's own origin, one table ----

/// Two origins the operator named and an unnamed neighbour: a hop from the first named origin to
/// the second is the operator's choice and is followed; a hop to the neighbour is refused.
#[test]
fn a_hop_between_two_named_origins_is_followed_and_to_a_neighbour_refused() {
    let inside = inside_service();
    let to = inside.port;
    let (second, _) = counting_upstream(|line| {
        if line.starts_with("GET /store/b-1.0.jar ") {
            ok("JAR-FROM-SECOND-MIRROR")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let (first, _) = counting_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/b/1.0/b-1.0.jar ") {
            found(&format!("http://127.0.0.1:{second}/store/b-1.0.jar"))
        } else if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&format!("http://127.0.0.1:{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://127.0.0.1:{first}/maven2,http://127.0.0.1:{second}/unused"),
    )]);
    let (status, body) = get(server.port, "/maven2/com/example/b/1.0/b-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains("JAR-FROM-SECOND-MIRROR"),
        "named to named: {status:?} {body:?}"
    );
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert_refused_direct(&server, answer, &inside);
}

// ---- a pooled keep-alive connection and parallel requests ----

/// An upstream that keeps its connections alive (no `Connection: close`) and counts them.
fn keep_alive_upstream(
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let answer = Arc::clone(&answer);
            std::thread::spawn(move || loop {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let reply = answer(&line).replace("Connection: close\r\n", "");
                if stream.write_all(reply.as_bytes()).is_err() {
                    return;
                }
            });
        }
    });
    (port, accepted)
}

/// With a kept-alive connection to the named origin in the pool, requests to the named origin
/// and to its neighbour run at once: the neighbour still gets no connection.
#[test]
fn by_name_parallel_requests_over_a_kept_alive_connection_do_not_open_the_neighbour() {
    let inside = inside_service();
    let to = inside.port;
    let (up, mirror_connections) = keep_alive_upstream(move |line| {
        if line.contains("/a") && line.contains(".jar ") {
            found(&format!("http://localhost:{to}/secret"))
        } else if line.starts_with("GET /maven2/com/example/") {
            ok("JAR-FROM-MIRROR")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://localhost:{up}/maven2"),
    )]);
    let port = server.port;
    let (status, _) = get(port, "/maven2/com/example/b0/1.0/b0-1.0.jar");
    assert!(status.contains(" 200 "), "warm-up: {status:?}");
    // The second request to the named origin rides the same pooled socket ...
    let (status, _) = get(port, "/maven2/com/example/bb/1.0/bb-1.0.jar");
    assert!(status.contains(" 200 "), "second named request: {status:?}");
    assert_eq!(
        mirror_connections.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the named origin's connection was not reused"
    );
    // ... and with it alive in the pool, the neighbour of the same name opens nothing.
    let answer = get(port, "/maven2/com/example/a9/1.0/a9-1.0.jar");
    assert_refused_direct(&server, answer, &inside);
    assert_eq!(
        mirror_connections.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the refused neighbour request opened a mirror connection"
    );
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut workers = Vec::new();
    for n in 0..4 {
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            let path = if n % 2 == 0 {
                format!("/maven2/com/example/a{n}/1.0/a{n}-1.0.jar")
            } else {
                format!("/maven2/com/example/b{n}/1.0/b{n}-1.0.jar")
            };
            (n, get(port, &path))
        }));
    }
    for worker in workers {
        let (n, (status, body)) = worker.join().unwrap();
        if n % 2 == 0 {
            assert!(
                status.contains(" 502 ") && !body.contains(SECRET),
                "neighbour {n}: {status:?} {body:?}"
            );
        } else {
            assert!(status.contains(" 200 "), "named {n}: {status:?}");
        }
    }
    assert_eq!(
        inside.accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "NORA connected to the neighbour"
    );
    assert_nothing_stored(&server);
}

// ---- SOCKS, classed by where the destination name is resolved ----
//
// Local resolution (socks4, socks5): NORA resolves the name and hands the proxy an address — the
// guard sees the name. Remote resolution (socks4a, socks5h, an HTTP proxy): the proxy resolves it —
// an accepted limitation for a name; a literal is still NORA's to check. The fixture records what it was asked
// to connect to (an address or a name), so each test also measures where the name was resolved.

/// A SOCKS4/4a/5 server on a thread of the test: it records each CONNECT target as it came
/// (`ip:port` or `name:port`), connects to it and relays both ways.
struct Socks {
    port: u16,
    targets: Arc<Mutex<Vec<String>>>,
}

fn socks() -> Socks {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let targets = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&targets);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(client) = stream else { continue };
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                let _ = socks_session(client, &log);
            });
        }
    });
    Socks { port, targets }
}

fn read_exact_n(stream: &mut TcpStream, n: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_until_nul(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let b = read_exact_n(stream, 1)?[0];
        if b == 0 {
            return Ok(out);
        }
        out.push(b);
    }
}

fn socks_session(mut client: TcpStream, log: &Mutex<Vec<String>>) -> std::io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let version = read_exact_n(&mut client, 1)?[0];
    let target = if version == 5 {
        let n = read_exact_n(&mut client, 1)?[0] as usize;
        read_exact_n(&mut client, n)?;
        client.write_all(&[5, 0])?;
        let head = read_exact_n(&mut client, 4)?;
        let host = match head[3] {
            1 => {
                let a = read_exact_n(&mut client, 4)?;
                format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
            }
            3 => {
                let n = read_exact_n(&mut client, 1)?[0] as usize;
                String::from_utf8_lossy(&read_exact_n(&mut client, n)?).to_string()
            }
            _ => {
                let a = read_exact_n(&mut client, 16)?;
                let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(a.as_slice()).unwrap());
                format!("[{ip}]")
            }
        };
        let p = read_exact_n(&mut client, 2)?;
        format!("{host}:{}", u16::from_be_bytes([p[0], p[1]]))
    } else {
        let head = read_exact_n(&mut client, 7)?;
        let port = u16::from_be_bytes([head[1], head[2]]);
        let ip = [head[3], head[4], head[5], head[6]];
        read_until_nul(&mut client)?;
        // hyper-util 0.1.20 writes a second NUL after the user id
        // (`client/legacy/connect/proxy/socks/v4/messages.rs:54-55`): skip it, as a lenient
        // server would have to.
        let mut peek = [0u8; 1];
        if client.peek(&mut peek)? == 1 && peek[0] == 0 {
            read_exact_n(&mut client, 1)?;
        }
        let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
            String::from_utf8_lossy(&read_until_nul(&mut client)?).to_string()
        } else {
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        };
        format!("{host}:{port}")
    };
    log.lock().unwrap().push(target.clone());
    let upstream = std::net::ToSocketAddrs::to_socket_addrs(target.as_str())?
        .filter(|a| a.is_ipv4())
        .find_map(|a| TcpStream::connect(a).ok());
    let Some(upstream) = upstream else {
        if version == 5 {
            client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
        } else {
            client.write_all(&[0, 91, 0, 0, 0, 0, 0, 0])?;
        }
        return Ok(());
    };
    if version == 5 {
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    } else {
        client.write_all(&[0, 90, 0, 0, 0, 0, 0, 0])?;
    }
    client.set_read_timeout(None)?;
    let (mut c2, mut u2) = (client.try_clone()?, upstream.try_clone()?);
    let (mut c1, mut u1) = (client, upstream);
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut c2, &mut u2);
    });
    let _ = std::io::copy(&mut u1, &mut c1);
    Ok(())
}

/// The operator's mirror on 127.0.0.1, reached through `scheme://<socks>`, redirects to
/// `location` on the inside service's port. Returns the server, the answer, the inside service
/// and the CONNECT targets the proxy saw.
fn through_socks(
    scheme: &str,
    location: impl Fn(u16) -> String,
) -> (Server, (String, String), Inside, Vec<String>) {
    let inside = inside_service();
    let to = location(inside.port);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lines);
    let (up, _) = counting_upstream(move |line| {
        seen.lock().unwrap().push(line.to_string());
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&to)
        } else {
            NOT_FOUND.to_string()
        }
    });
    let proxy = socks();
    let server = serve(&[
        ("ALL_PROXY", &format!("{scheme}://127.0.0.1:{}", proxy.port)),
        (
            "NORA_MAVEN_PROXIES",
            &format!("http://127.0.0.1:{up}/maven2"),
        ),
    ]);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    let targets = proxy.targets.lock().unwrap().clone();
    println!(
        "{scheme}: the proxy saw {targets:?}; the mirror saw {:?}",
        lines.lock().unwrap()
    );
    assert!(
        targets.iter().any(|t| t == &format!("127.0.0.1:{up}")),
        "{scheme} was not used: the proxy saw {targets:?}"
    );
    (server, answer, inside, targets)
}

/// socks5 resolves locally: the inside name reaches the guard, and is refused.
#[test]
fn socks5_local_resolution_an_inside_name_is_refused() {
    let (server, answer, inside, targets) =
        through_socks("socks5", |p| format!("http://localhost:{p}/secret"));
    assert!(
        !targets.iter().any(|t| t.starts_with("localhost:")),
        "socks5 handed the proxy a name: {targets:?}"
    );
    assert_refused_direct(&server, answer, &inside);
}

/// socks4 resolves locally too.
#[test]
fn socks4_local_resolution_an_inside_name_is_refused() {
    let (server, answer, inside, _) =
        through_socks("socks4", |p| format!("http://localhost:{p}/secret"));
    assert_refused_direct(&server, answer, &inside);
}

/// socks5h resolves at the proxy; a literal inside address is still NORA's to refuse.
#[test]
fn socks5h_remote_resolution_an_inside_literal_is_refused() {
    let (server, answer, inside, _) =
        through_socks("socks5h", |p| format!("http://127.0.0.1:{p}/secret"));
    assert_refused_direct(&server, answer, &inside);
}

/// socks4a resolves at the proxy; a literal is refused all the same.
#[test]
fn socks4a_remote_resolution_an_inside_literal_is_refused() {
    let (server, answer, inside, _) =
        through_socks("socks4a", |p| format!("http://127.0.0.1:{p}/secret"));
    assert_refused_direct(&server, answer, &inside);
}

/// An accepted limitation, held by this test: under socks5h an inside **name** goes to the proxy unresolved —
/// NORA cannot see where it leads, the proxy's egress policy decides. If this turns red, the
/// limitation changed and the documentation with it.
#[test]
fn accepted_socks5h_remote_resolution_hands_an_inside_name_to_the_proxy() {
    let (_server, (status, _), _inside, targets) =
        through_socks("socks5h", |p| format!("http://localhost:{p}/secret"));
    assert!(
        targets.iter().any(|t| t.starts_with("localhost:")),
        "socks5h did not hand the proxy the name: {targets:?}"
    );
    assert!(status.contains(" 200 "), "{status:?}");
}

// ---- a proxy by name, a CIDR, the rollback setting, credentials on hops, Maven mirrors ----

/// An `https://` proxy named by a NAME cannot be pinned without trusting a
/// second DNS answer for it, so under `refuse` NORA does not start, and says what to do instead.
#[test]
fn an_https_proxy_named_by_name_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    match common::start(
        dir.path(),
        &[
            ("HTTPS_PROXY", "https://localhost:3128"),
            ("NORA_STORAGE_PATH", data.to_str().unwrap()),
        ],
    ) {
        common::Started::Serving(_) => panic!("NORA started with an https proxy named by name"),
        common::Started::Exited(code, stderr) => {
            assert_eq!(code, Some(78), "exit code; stderr: {stderr}");
            for says in ["HTTPS_PROXY", "https://", "NORA_UPSTREAM_INSIDE=allow"] {
                assert!(
                    stderr.contains(says),
                    "stderr does not say {says:?}: {stderr}"
                );
            }
        }
    }
}

/// An IP literal inside a CIDR the operator listed is the operator's; a NAME that resolves to
/// the same address is not — a CIDR never reaches a name.
#[test]
fn a_cidr_admits_a_literal_and_never_a_name_on_the_same_address() {
    let inside = inside_service();
    let to = inside.port;
    let (up, _) = counting_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/lit/1.0/lit-1.0.jar ") {
            found(&format!("http://127.0.0.1:{to}/lit"))
        } else if line.starts_with("GET /maven2/com/example/name/1.0/name-1.0.jar ") {
            found(&format!("http://localhost:{to}/name"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        (
            "NORA_MAVEN_PROXIES",
            &format!("http://127.0.0.1:{up}/maven2"),
        ),
        ("NORA_UPSTREAM_INSIDE_HOSTS", "127.0.0.0/8"),
    ]);
    let (status, body) = get(server.port, "/maven2/com/example/lit/1.0/lit-1.0.jar");
    assert!(
        status.contains(" 200 ") && body.contains(SECRET),
        "a literal in the listed CIDR: {status:?} {body:?}"
    );
    inside
        .accepted
        .store(0, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = get(server.port, "/maven2/com/example/name/1.0/name-1.0.jar");
    let opened = inside.accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        status.contains(" 502 ") && !body.contains(SECRET) && opened == 0,
        "a name on the same address: {status:?} {body:?}, {opened} connection(s)"
    );
}

/// `allow` switches the guard off — the transport is the one before the guard, and a hop to
/// the inside is followed as it was. This is the rollback; it is meant to stay green.
#[test]
fn allow_switches_the_guard_off() {
    let (_server, (status, body), inside) =
        maven_redirected_to_with(&[("NORA_UPSTREAM_INSIDE", "allow")], |p| {
            format!("http://127.0.0.1:{p}/secret")
        });
    assert!(
        status.contains(" 200 ") && body.contains(SECRET),
        "allow: {status:?} {body:?}"
    );
    assert_eq!(inside.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// The intended difference, held as a test: once a chain leaves the upstream's origin, the
/// upstream's credential is gone for good — a later hop back to that origin does not carry it.
#[test]
fn the_credential_does_not_come_back_after_the_chain_leaves_the_origin() {
    let p = proxy(|authority, path| {
        if authority == "upstream.test" && path == "/store/a-1.0.jar" {
            ok("JAR")
        } else if authority == "upstream.test" && path.ends_with("/a-1.0.jar") {
            found("http://cdn.test/bounce")
        } else if authority == "cdn.test" && path == "/bounce" {
            found("http://upstream.test/store/a-1.0.jar")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[
        ("HTTP_PROXY", &format!("http://127.0.0.1:{}", p.port)),
        (
            "NORA_MAVEN_PROXIES",
            "http://upstream.test/maven2|user:s3cret",
        ),
    ]);
    let (status, _) = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert!(status.contains(" 200 "), "{status:?}");
    let seen = p.seen.lock().unwrap().clone();
    assert!(
        seen.first().is_some_and(
            |l| l.starts_with("upstream.test /maven2/") && l.ends_with(" +authorization")
        ),
        "the first request went without the credential: {seen:?}"
    );
    for line in seen.iter().skip(1) {
        assert!(
            !line.ends_with(" +authorization"),
            "a later hop carried the credential: {seen:?}"
        );
    }
}

/// The full origin is scheme, host and port: a hop from `https://127.0.0.1:P` to
/// `http://127.0.0.1:P` changes only the scheme, and the credential still stays behind — it
/// would otherwise cross the wire in clear. One port answers both: TLS (the operator's upstream,
/// signed by the test CA NORA is given) and plain HTTP (where the redirect leads, admitted by a
/// CIDR so the guard lets the hop through); the plain side records what it was sent.
#[test]
fn the_credential_stays_behind_when_a_hop_changes_only_the_scheme() {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    const CA: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/storage-ca/ca.pem"
    );
    const CERT: &str = include_str!("fixtures/storage-ca/store.pem");
    const KEY: &str = include_str!("fixtures/storage-ca/store-key.pem");
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { continue };
            let (config, log) = (Arc::clone(&config), Arc::clone(&log));
            std::thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let mut first = [0u8; 1];
                if tcp.peek(&mut first).unwrap_or(0) != 1 {
                    return;
                }
                let tls = first[0] == 0x16;
                let mut stream: Box<dyn ReadWrite> = if tls {
                    let connection = rustls::ServerConnection::new(config).unwrap();
                    Box::new(rustls::StreamOwned::new(connection, tcp))
                } else {
                    Box::new(tcp)
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).to_string();
                let line = head.lines().next().unwrap_or("").to_string();
                let authorized = head
                    .lines()
                    .any(|h| h.to_ascii_lowercase().starts_with("authorization:"));
                let scheme = if tls { "https" } else { "http" };
                let mark = if authorized { " +authorization" } else { "" };
                log.lock().unwrap().push(format!("{scheme} {line}{mark}"));
                let answer = if tls && line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ")
                {
                    found(&format!("http://127.0.0.1:{port}/store/a-1.0.jar"))
                } else if !tls && line.starts_with("GET /store/a-1.0.jar ") {
                    ok("JAR")
                } else {
                    NOT_FOUND.to_string()
                };
                let _ = stream.write_all(answer.as_bytes());
                let _ = stream.flush();
            });
        }
    });
    let upstream = format!("https://127.0.0.1:{port}/maven2|user:s3cret");
    let server = serve(&[
        ("NORA_MAVEN_PROXIES", upstream.as_str()),
        ("NORA_TLS_CA_CERT", CA),
        ("NORA_UPSTREAM_INSIDE_HOSTS", "127.0.0.0/8"),
    ]);
    let (status, body) = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    let seen = seen.lock().unwrap().clone();
    assert!(
        status.contains(" 200 ") && body == "JAR",
        "the client got {status:?} {body:?}; the upstream saw {seen:?}"
    );
    assert!(
        seen.first()
            .is_some_and(|l| l.starts_with("https GET /maven2/") && l.ends_with(" +authorization")),
        "the first request went without the credential: {seen:?}"
    );
    assert!(
        seen.iter()
            .filter(|l| l.starts_with("http GET "))
            .all(|l| !l.ends_with(" +authorization")),
        "the credential went to the plain-http hop: {seen:?}"
    );
    assert!(
        seen.iter().any(|l| l.starts_with("http GET /store/")),
        "the plain-http hop was never made: {seen:?}"
    );
}

/// A stream that reads and writes: a TLS session or the plain socket under it.
trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Maven moves on to its next upstream on a failure; a refusal is not a failure to move on from:
/// the request ends with 502 and the next upstream is not asked (the request's latch holds even
/// where a format would try the next one).
#[test]
fn a_refusal_ends_the_request_before_the_next_maven_upstream() {
    let inside = inside_service();
    let to = inside.port;
    let (first, _) = counting_upstream(move |line| {
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            found(&format!("http://127.0.0.1:{to}/secret"))
        } else {
            NOT_FOUND.to_string()
        }
    });
    let (second, second_accepted) = counting_upstream(|line| {
        if line.starts_with("GET /maven2/com/example/a/1.0/a-1.0.jar ") {
            ok("JAR-FROM-SECOND")
        } else {
            NOT_FOUND.to_string()
        }
    });
    let server = serve(&[(
        "NORA_MAVEN_PROXIES",
        &format!("http://127.0.0.1:{first}/maven2,http://127.0.0.1:{second}/maven2"),
    )]);
    let answer = get(server.port, "/maven2/com/example/a/1.0/a-1.0.jar");
    assert_refused_direct(&server, answer, &inside);
    let asked = second_accepted.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        asked, 0,
        "the next upstream was asked {asked} time(s) after a refusal"
    );
}

// ---- waiters share the leader's refusal ----

/// Two clients revalidate one expired packument at once: one of them asks the upstream (the
/// single-flight leader), the other waits for it. The upstream now sends NORA inside; the waiter
/// takes the leader's refusal as its own answer — 502 for both, and the upstream asked once.
#[test]
fn waiters_share_the_leaders_refusal_npm_revalidation() {
    let inside = inside_service();
    let to = inside.port;
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let switched = Arc::clone(&refuse);
    let asked_after = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked_after);
    let own = Arc::new(Mutex::new(0u16));
    let own_port = Arc::clone(&own);
    let (up, _) = counting_upstream(move |line| {
        if !line.starts_with("GET /pkg ") {
            return NOT_FOUND.to_string();
        }
        if switched.load(std::sync::atomic::Ordering::SeqCst) {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Long enough that the second client joins the flight even under a loaded test run.
            std::thread::sleep(Duration::from_secs(3));
            return found(&format!("http://localhost:{to}/pkg"));
        }
        let port = *own_port.lock().unwrap();
        ok(&format!(
            r#"{{"name":"pkg","versions":{{"1.0.0":{{"dist":{{"tarball":"http://127.0.0.1:{port}/pkg/-/pkg-1.0.0.tgz"}}}}}}}}"#
        ))
    });
    *own.lock().unwrap() = up;
    let server = serve(&[
        ("NORA_NPM_PROXY", &format!("http://127.0.0.1:{up}")),
        ("NORA_NPM_METADATA_TTL", "0"),
    ]);
    let (status, _) = get(server.port, "/npm/pkg");
    assert!(
        status.contains(" 200 "),
        "the packument is cached first: {status:?}"
    );
    // The cache write runs in the background: wait for the stored copy before the upstream turns.
    let deadline = Instant::now() + Duration::from_secs(10);
    let stored = |dir: &std::path::Path| -> bool {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if std::fs::read(&p)
                    .is_ok_and(|b| String::from_utf8_lossy(&b).contains("\"versions\""))
                {
                    return true;
                }
            }
        }
        false
    };
    while !stored(&server.dir.path().join("data")) {
        assert!(Instant::now() < deadline, "the packument was never stored");
        std::thread::sleep(Duration::from_millis(50));
    }
    refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let port = server.port;
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let clients: Vec<_> = (0..2)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                get(port, "/npm/pkg")
            })
        })
        .collect();
    for client in clients {
        let (status, body) = client.join().unwrap();
        assert!(
            status.contains(" 502 ") && !body.contains(SECRET),
            "a client got {status:?} {body:?}"
        );
    }
    assert_eq!(
        asked_after.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the waiter asked the upstream again instead of sharing the refusal"
    );
    assert_eq!(
        inside.accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "NORA connected inside"
    );
}
