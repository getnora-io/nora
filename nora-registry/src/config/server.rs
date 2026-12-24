// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Server and TLS configuration.

use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_server_host")]
    pub host: String,
    #[serde(default = "default_server_port")]
    pub port: u16,
    /// Public URL for generating pull commands (e.g., "registry.example.com")
    #[serde(default)]
    pub public_url: Option<String>,
    /// Maximum request body size in MB (default: 2048 = 2GB)
    #[serde(default = "default_body_limit_mb")]
    pub body_limit_mb: usize,
    /// Coalesce concurrent upstream fetches for the same key on a cache miss
    /// (single-flight, #595). Default `true`; set `false` to disable and let
    /// every concurrent request fetch independently (kill-switch).
    #[serde(default = "default_proxy_coalesce")]
    pub proxy_coalesce: bool,
    /// Trust upstream-provided publish dates (`published`/`time`/`created_at`/
    /// `upload_time`/etc.) when enforcing `min_release_age` curation. Default
    /// `false` (secure, ADR-8): an attacker controlling/MITM-ing an upstream
    /// registry could spoof an OLD date so a freshly-published malicious package
    /// appears old and bypasses the new-package quarantine. When `false`, NORA
    /// derives the package age from its OWN cache timestamp (mtime) instead.
    /// Set `true` to restore the legacy behavior of trusting upstream dates.
    /// NB: with `false`, age is measured from when NORA first cached the
    /// artifact (cache-age), not its real publish date — a long-published
    /// package just cached will be quarantined for `min_release_age`.
    #[serde(default = "default_trust_upstream_dates")]
    pub trust_upstream_dates: bool,
    /// Whether an upstream may send NORA to an address that is not globally reachable:
    /// `refuse` (default) or `allow` (the transport before the guard, for a rollback).
    #[serde(default = "default_upstream_inside")]
    pub upstream_inside: String,
    /// Seconds an upstream connection of `nora serve` may take to become ready (name lookup,
    /// TCP, TLS, the CONNECT of an outbound proxy) before the attempt fails and the one
    /// retry opens a new one (#1361). `0` sets no limit of its own: the attempt then ends
    /// only with the format's `proxy_timeout`, as before. Default 5. A format whose
    /// `proxy_timeout` is shorter ends the attempt at its own timeout first.
    #[serde(default = "default_upstream_connect_timeout")]
    pub upstream_connect_timeout: u64,
    /// Inside origins (`scheme://host:port`) and CIDRs (literals only) the operator names as
    /// its own, beyond the upstream URLs it configured.
    #[serde(default)]
    pub upstream_inside_hosts: Vec<String>,
    /// The network's NAT64 prefixes (RFC 6052 lengths), whose addresses carry an IPv4 one.
    #[serde(default)]
    pub nat64_prefixes: Vec<String>,
    /// Seconds in-flight requests get to finish after SIGTERM/SIGINT before the
    /// connections still open are closed and shutdown continues (#1016). A client that
    /// stops reading could otherwise hold the process until the orchestrator kills it,
    /// losing the audit drain and the token flush. Default 15: with the scheduler wait
    /// (up to 10 s) it fits Kubernetes' default 30 s grace period.
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout: u64,
    /// Seconds a client has to send a complete request head: the first one of a connection
    /// from the accept, a later one from its first byte. A client that sends its head a byte
    /// at a time cannot hold a connection longer. Default 30.
    #[serde(default = "default_header_read_timeout")]
    pub header_read_timeout: u64,
    /// Seconds an idle keep-alive connection waits for the next request before it is
    /// closed. Default 120: above the idle timeout of the reverse proxies in front (traefik
    /// keeps idle backend connections 90 s, nginx 60 s), so the proxy, not NORA, closes an
    /// idle connection and never sends a request into one NORA is closing.
    #[serde(default = "default_keep_alive_timeout")]
    pub keep_alive_timeout: u64,
    /// Open client connections at most. Past it new connections wait in the listen backlog
    /// until one closes. Keep it below the process's open-file limit. Default 4096.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Seconds without a finished maintenance tick (upload-session expiry, storage
    /// reachability; one every 30 s) after which `/health` answers 503, so an
    /// orchestrator restarts the process. A tick is cut, and counts as finished, after a third
    /// of what this leaves past one tick (90 s for the default), so one waiting on a store
    /// that does not answer fails `/ready`, not liveness. Default 300; at least 90, three
    /// ticks: one failing tick and a slow one must not fail liveness.
    #[serde(default = "default_maintenance_stall_secs")]
    pub maintenance_stall_secs: u64,
}

/// Seconds traefik, by default, keeps an idle connection to a backend. A `keep_alive_timeout`
/// not above it lets NORA close an idle connection the proxy is about to reuse.
pub const PROXY_IDLE_SECS: u64 = 90;

/// The smallest `maintenance_stall_secs`: three maintenance ticks.
pub const MIN_MAINTENANCE_STALL_SECS: u64 = 90;

pub(super) fn default_server_host() -> String {
    String::from("127.0.0.1")
}

pub(super) fn default_server_port() -> u16 {
    4000
}

pub(super) fn default_body_limit_mb() -> usize {
    2048 // 2GB - enough for any Docker image
}

pub(super) fn default_proxy_coalesce() -> bool {
    true
}

pub(super) fn default_upstream_inside() -> String {
    "refuse".to_string()
}

pub(super) fn default_upstream_connect_timeout() -> u64 {
    5
}

pub(super) fn default_trust_upstream_dates() -> bool {
    false
}

pub(super) fn default_shutdown_timeout() -> u64 {
    15
}

pub(super) fn default_header_read_timeout() -> u64 {
    30
}

pub(super) fn default_keep_alive_timeout() -> u64 {
    120
}

pub(super) fn default_max_connections() -> usize {
    4096
}

pub(super) fn default_maintenance_stall_secs() -> u64 {
    300
}

/// TLS configuration for NORA's outbound connections: upstream registries, import, and the S3 or
/// GCS storage client.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Path to a PEM-encoded CA certificate bundle, trusted in addition to the system CAs by the
    /// upstream and import clients and by the S3/GCS storage client (#1186)
    #[serde(default)]
    pub ca_cert: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_server_host(),
            port: default_server_port(),
            public_url: None,
            body_limit_mb: default_body_limit_mb(),
            proxy_coalesce: default_proxy_coalesce(),
            shutdown_timeout: default_shutdown_timeout(),
            header_read_timeout: default_header_read_timeout(),
            keep_alive_timeout: default_keep_alive_timeout(),
            max_connections: default_max_connections(),
            maintenance_stall_secs: default_maintenance_stall_secs(),
            trust_upstream_dates: default_trust_upstream_dates(),
            upstream_inside: default_upstream_inside(),
            upstream_connect_timeout: default_upstream_connect_timeout(),
            upstream_inside_hosts: Vec::new(),
            nat64_prefixes: Vec::new(),
        }
    }
}

impl ServerConfig {
    /// Format bind address for `TcpListener::bind`.
    ///
    /// IPv6 addresses contain colons and need bracket notation (`[::]:4000`)
    /// to avoid ambiguity with the host:port separator (#569).
    pub fn bind_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Build the base URL advertised to clients (npm/docker/nuget service
    /// index, UI install commands). Single source of truth for client-facing
    /// URLs — handlers and UI must not reconstruct it inline.
    ///
    /// Returns `public_url` (trailing slash trimmed) if set, otherwise falls
    /// back to `http://{host}:{port}`. The fallback only makes sense for a
    /// routable bind address; `validate()` rejects a wildcard bind without a
    /// public_url and warns on a loopback public_url (#510, #590), so a broken
    /// URL never silently ships.
    pub fn public_base_url(&self) -> String {
        let base = self
            .public_url
            .as_deref()
            .map(|u| u.trim_end_matches('/').to_string())
            // Reuse bind_addr() so IPv6 literals get bracket notation
            // (`http://[::1]:4000`) — keeping the authority format consistent
            // with the listen address and avoiding drift.
            .unwrap_or_else(|| format!("http://{}", self.bind_addr()));
        debug_assert!(
            base.starts_with("http://") || base.starts_with("https://"),
            "public_base_url must carry an http(s) scheme: {base}"
        );
        base
    }

    /// Host authority (`host[:port]`) advertised to clients, without scheme.
    ///
    /// For registry references that take no URL scheme — e.g.
    /// `docker pull {host}/repo:tag`. Derived from [`Self::public_base_url`]
    /// so it shares the single source of truth.
    pub fn public_host(&self) -> String {
        let base = self.public_base_url();
        base.strip_prefix("https://")
            .or_else(|| base.strip_prefix("http://"))
            .unwrap_or(&base)
            .trim_end_matches('/')
            .to_string()
    }

    /// Path prefix the UI must prepend to its root-absolute self-links so it
    /// works when NORA is mounted under a sub-path behind a reverse proxy
    /// (`location /nora/ { proxy_pass http://nora:4000/; }`, trailing slash
    /// strips `/nora`). Derived from the path component of `public_url`, trailing
    /// slash trimmed. Empty when `public_url` is unset or has no path — a no-op
    /// for every root-vhost deploy, which is the common case.
    pub fn base_path(&self) -> String {
        let Some(url) = self.public_url.as_deref() else {
            return String::new();
        };
        // Delegate to the shared "drop scheme + authority, keep path" helper so
        // this and the ansible metadata rewriter cannot drift; trim trailing slash.
        super::url_path_component(url)
            .trim_end_matches('/')
            .to_string()
    }

    /// Apply environment variable overrides for server config.
    pub(super) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_HOST") {
            self.host = val;
        }
        if let Ok(val) = env::var("NORA_PORT") {
            super::parse_env_warn("NORA_PORT", &val, &mut self.port);
        }
        if let Ok(val) = env::var("NORA_UPSTREAM_INSIDE") {
            self.upstream_inside = val.trim().to_ascii_lowercase();
        }
        for (var, field) in [
            (
                "NORA_UPSTREAM_INSIDE_HOSTS",
                &mut self.upstream_inside_hosts,
            ),
            ("NORA_NAT64_PREFIXES", &mut self.nat64_prefixes),
        ] {
            if let Ok(val) = env::var(var) {
                *field = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
            }
        }
        if let Ok(val) = env::var("NORA_PUBLIC_URL") {
            self.public_url = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_BODY_LIMIT_MB") {
            super::parse_env_warn("NORA_BODY_LIMIT_MB", &val, &mut self.body_limit_mb);
        }
        if let Ok(val) = env::var("NORA_SHUTDOWN_TIMEOUT") {
            super::parse_env_warn("NORA_SHUTDOWN_TIMEOUT", &val, &mut self.shutdown_timeout);
        }
        if let Ok(val) = env::var("NORA_HEADER_READ_TIMEOUT") {
            super::parse_env_warn(
                "NORA_HEADER_READ_TIMEOUT",
                &val,
                &mut self.header_read_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_KEEP_ALIVE_TIMEOUT") {
            super::parse_env_warn(
                "NORA_KEEP_ALIVE_TIMEOUT",
                &val,
                &mut self.keep_alive_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_MAX_CONNECTIONS") {
            super::parse_env_warn("NORA_MAX_CONNECTIONS", &val, &mut self.max_connections);
        }
        if let Ok(val) = env::var("NORA_MAINTENANCE_STALL_SECS") {
            super::parse_env_warn(
                "NORA_MAINTENANCE_STALL_SECS",
                &val,
                &mut self.maintenance_stall_secs,
            );
        }
        if let Ok(val) = env::var("NORA_UPSTREAM_CONNECT_TIMEOUT") {
            super::parse_env_warn(
                "NORA_UPSTREAM_CONNECT_TIMEOUT",
                &val,
                &mut self.upstream_connect_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_TRUST_UPSTREAM_DATES") {
            super::parse_env_warn(
                "NORA_TRUST_UPSTREAM_DATES",
                &val,
                &mut self.trust_upstream_dates,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The drain window defaults to 15 s (fits Kubernetes' default 30 s grace period
    /// together with the scheduler wait and the audit drain) and follows the env.
    #[test]
    fn shutdown_timeout_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        assert_eq!(ServerConfig::default().shutdown_timeout, 15);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_SHUTDOWN_TIMEOUT", "4");
        config.apply_env_overrides();
        std::env::remove_var("NORA_SHUTDOWN_TIMEOUT");
        assert_eq!(config.shutdown_timeout, 4);
    }

    /// An upstream connection gets 5 s to become ready by default; the env sets it, `0`
    /// included, and a value that is not a number of seconds keeps what was there (#1361).
    #[test]
    fn upstream_connect_timeout_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        assert_eq!(ServerConfig::default().upstream_connect_timeout, 5);
        for (val, want) in [("12", 12), ("0", 0), ("abc", 5), ("-1", 5), ("2.5", 5)] {
            let mut config = ServerConfig::default();
            std::env::set_var("NORA_UPSTREAM_CONNECT_TIMEOUT", val);
            config.apply_env_overrides();
            std::env::remove_var("NORA_UPSTREAM_CONNECT_TIMEOUT");
            assert_eq!(config.upstream_connect_timeout, want, "env {val:?}");
        }
        let from_toml: ServerConfig = toml::from_str("upstream_connect_timeout = 9").unwrap();
        assert_eq!(from_toml.upstream_connect_timeout, 9);
    }

    /// The connection limits default to a 30 s head, a 120 s idle keep-alive (above
    /// traefik's 90 s) and 4096 connections, and follow the env.
    #[test]
    fn connection_limits_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        let defaults = ServerConfig::default();
        assert_eq!(defaults.header_read_timeout, 30);
        assert_eq!(defaults.keep_alive_timeout, 120);
        assert_eq!(defaults.max_connections, 4096);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_HEADER_READ_TIMEOUT", "5");
        std::env::set_var("NORA_KEEP_ALIVE_TIMEOUT", "300");
        std::env::set_var("NORA_MAX_CONNECTIONS", "64");
        config.apply_env_overrides();
        std::env::remove_var("NORA_HEADER_READ_TIMEOUT");
        std::env::remove_var("NORA_KEEP_ALIVE_TIMEOUT");
        std::env::remove_var("NORA_MAX_CONNECTIONS");
        assert_eq!(config.header_read_timeout, 5);
        assert_eq!(config.keep_alive_timeout, 300);
        assert_eq!(config.max_connections, 64);
    }

    #[test]
    fn maintenance_stall_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        assert_eq!(ServerConfig::default().maintenance_stall_secs, 300);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_MAINTENANCE_STALL_SECS", "120");
        config.apply_env_overrides();
        std::env::remove_var("NORA_MAINTENANCE_STALL_SECS");
        assert_eq!(config.maintenance_stall_secs, 120);
    }

    fn server(host: &str, port: u16) -> ServerConfig {
        ServerConfig {
            host: host.to_string(),
            port,
            ..ServerConfig::default()
        }
    }

    #[test]
    fn bind_addr_ipv4() {
        assert_eq!(server("0.0.0.0", 4000).bind_addr(), "0.0.0.0:4000");
        assert_eq!(server("127.0.0.1", 8080).bind_addr(), "127.0.0.1:8080");
    }

    #[test]
    fn bind_addr_ipv6() {
        assert_eq!(server("::", 4000).bind_addr(), "[::]:4000");
        assert_eq!(server("::1", 4000).bind_addr(), "[::1]:4000");
        assert_eq!(
            server("2001:db8::1", 4000).bind_addr(),
            "[2001:db8::1]:4000"
        );
    }

    #[test]
    fn bind_addr_hostname() {
        assert_eq!(server("localhost", 4000).bind_addr(), "localhost:4000");
        assert_eq!(
            server("registry.example.com", 443).bind_addr(),
            "registry.example.com:443"
        );
    }

    #[test]
    fn public_base_url_falls_back_to_host_port() {
        // No public_url → http://{host}:{port}.
        assert_eq!(
            server("127.0.0.1", 4000).public_base_url(),
            "http://127.0.0.1:4000"
        );
    }

    #[test]
    fn public_base_url_brackets_ipv6_fallback() {
        // IPv6 literal host without public_url must be bracketed, matching
        // bind_addr() — otherwise the authority is ambiguous/malformed.
        assert_eq!(
            server("2001:db8::1", 4000).public_base_url(),
            "http://[2001:db8::1]:4000"
        );
        assert_eq!(server("::1", 4000).public_host(), "[::1]:4000");
    }

    #[test]
    fn base_path_extracts_public_url_path_or_empty() {
        // No public_url → empty (no-op for root-vhost deploys).
        assert_eq!(server("127.0.0.1", 4000).base_path(), "");

        let mut s = server("h", 4000);
        // public_url with no path → empty.
        s.public_url = Some("https://nora.example.com".into());
        assert_eq!(s.base_path(), "");
        s.public_url = Some("https://nora.example.com:8443".into());
        assert_eq!(s.base_path(), "");
        // Sub-path mount → the path prefix, trailing slash trimmed.
        s.public_url = Some("https://example.com/nora".into());
        assert_eq!(s.base_path(), "/nora");
        s.public_url = Some("https://example.com/nora/".into());
        assert_eq!(s.base_path(), "/nora");
        s.public_url = Some("https://example.com:8443/team/nora".into());
        assert_eq!(s.base_path(), "/team/nora");
    }

    #[test]
    fn public_base_url_uses_public_url_and_trims_slash() {
        let mut cfg = server("0.0.0.0", 4000);
        cfg.public_url = Some("https://registry.example.com/".to_string());
        // public_url wins over the bind address; trailing slash trimmed.
        assert_eq!(cfg.public_base_url(), "https://registry.example.com");
    }

    #[test]
    fn public_host_strips_scheme_for_docker_pull() {
        // Fallback case: scheme stripped, host:port kept.
        assert_eq!(
            server("registry.example.com", 4000).public_host(),
            "registry.example.com:4000"
        );

        // public_url case: scheme and trailing slash stripped — `docker pull`
        // takes a bare host, not a URL.
        let mut cfg = server("0.0.0.0", 4000);
        cfg.public_url = Some("https://nora.example.com/".to_string());
        assert_eq!(cfg.public_host(), "nora.example.com");

        cfg.public_url = Some("http://nora.example.com:8080".to_string());
        assert_eq!(cfg.public_host(), "nora.example.com:8080");
    }
}

impl TlsConfig {
    /// Apply environment variable overrides for TLS config.
    pub(super) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_TLS_CA_CERT") {
            self.ca_cert = if val.is_empty() { None } else { Some(val) };
        }
    }
}
