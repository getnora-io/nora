// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Whether an address is one an upstream may send NORA to: globally reachable, by the IANA
//! special-purpose address registries (IPv4 and IPv6, `updated 2025-10-09`), kept as CSV in
//! `iana/` and read here as they are.
//!
//! The order is one, for a literal in a URL and for an answer of the resolver alike:
//! 1. An IPv4-mapped IPv6 address (`::ffff:0:0/96`) is that IPv4 address: it is normalised first
//!    and judged by the IPv4 rules only.
//! 2. An address that is not unicast (IPv4 `224.0.0.0/4`, `255.255.255.255`; IPv6 `ff00::/8`) is
//!    not global.
//! 3. An IPv6 address that carries an IPv4 address (`::/96`, `64:ff9b::/96`, the NAT64 prefixes
//!    the operator configured) is global only if both the IPv4 address and the IPv6 entry are;
//!    a 6to4 address (`2002::/16`) is judged by its IPv4 address alone.
//! 4. Otherwise the longest registry entry decides: `True` is global; `False`, `N/A` and an empty
//!    field are not (a field that says nothing protects); an address in no entry is global.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// The verdict on one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Globally reachable: an upstream may send NORA there.
    Global,
    /// Not: the registry entry (or the rule) that said so.
    NotGlobal(&'static str),
}

impl Verdict {
    /// True for [`Verdict::Global`].
    pub fn is_global(self) -> bool {
        matches!(self, Verdict::Global)
    }
}

/// Why a NAT64 prefix was not taken.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Nat64Error {
    /// No `/length`.
    #[error("NAT64 prefix {0:?} has no /length")]
    NoLength(String),
    /// The address part is no IPv6 address.
    #[error("NAT64 prefix {0:?}: not an IPv6 address")]
    Address(String),
    /// The length is not one RFC 6052 allows.
    #[error("NAT64 prefix {0:?}: length must be 32, 40, 48, 56, 64 or 96 (RFC 6052)")]
    Length(String),
}

/// A NAT64 prefix the operator configured (RFC 6052 §2.2: length 32, 40, 48, 56, 64 or 96).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64Prefix {
    prefix: Ipv6Addr,
    len: u8,
}

impl Nat64Prefix {
    /// Parse `addr/len`; only the six lengths RFC 6052 allows.
    pub fn parse(text: &str) -> Result<Self, Nat64Error> {
        let (addr, len) = text
            .trim()
            .split_once('/')
            .ok_or_else(|| Nat64Error::NoLength(text.to_string()))?;
        let Ok(prefix) = addr.parse::<Ipv6Addr>() else {
            return Err(Nat64Error::Address(text.to_string()));
        };
        match len.parse::<u8>() {
            Ok(len) if [32, 40, 48, 56, 64, 96].contains(&len) => Ok(Self { prefix, len }),
            _ => Err(Nat64Error::Length(text.to_string())),
        }
    }
}

impl Nat64Prefix {
    /// The IPv4 address `addr` carries under this prefix, if it is under it (RFC 6052 §2.2:
    /// bits 64-71, the `u` octet, never carry address bits).
    fn embedded(&self, addr: Ipv6Addr) -> Option<Ipv4Addr> {
        if !within_v6(addr, self.prefix, self.len) {
            return None;
        }
        let b = addr.octets();
        let at: [usize; 4] = match self.len {
            32 => [4, 5, 6, 7],
            40 => [5, 6, 7, 9],
            48 => [6, 7, 9, 10],
            56 => [7, 9, 10, 11],
            64 => [9, 10, 11, 12],
            _ => [12, 13, 14, 15],
        };
        Some(Ipv4Addr::new(b[at[0]], b[at[1]], b[at[2]], b[at[3]]))
    }
}

/// The verdict on `ip`, with the operator's NAT64 prefixes.
pub fn classify(ip: IpAddr, nat64: &[Nat64Prefix]) -> Verdict {
    match ip {
        IpAddr::V4(a) => classify_v4(a),
        IpAddr::V6(a) => {
            // 1. Mapped: the IPv4 address itself.
            if let Some(v4) = a.to_ipv4_mapped() {
                return classify_v4(v4);
            }
            // 2. Not unicast.
            if a.segments()[0] & 0xff00 == 0xff00 {
                return Verdict::NotGlobal("IPv6 multicast ff00::/8");
            }
            // 3. 6to4: its IPv4 address alone.
            if a.segments()[0] == 0x2002 {
                let o = a.octets();
                return classify_v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
            }
            let mut carried: Option<Ipv4Addr> = None;
            let o = a.octets();
            if o[..12].iter().all(|b| *b == 0) && !a.is_unspecified() && !a.is_loopback() {
                carried = Some(Ipv4Addr::new(o[12], o[13], o[14], o[15])); // ::/96 compatible
            } else if within_v6(a, Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96) {
                carried = Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
            } else if let Some(v4) = nat64.iter().find_map(|p| p.embedded(a)) {
                carried = Some(v4);
            }
            let own = lookup_v6(a);
            match carried.map(classify_v4) {
                Some(Verdict::NotGlobal(why)) => Verdict::NotGlobal(why),
                _ => own,
            }
        }
    }
}

fn classify_v4(a: Ipv4Addr) -> Verdict {
    if a.is_multicast() {
        return Verdict::NotGlobal("IPv4 multicast 224.0.0.0/4");
    }
    if a.is_broadcast() {
        return Verdict::NotGlobal("IPv4 limited broadcast");
    }
    let bits = u32::from(a);
    TABLES
        .v4
        .iter()
        .filter(|e| e.len == 0 || (bits ^ e.net) >> (32 - u32::from(e.len)) == 0)
        .max_by_key(|e| e.len)
        .map_or(Verdict::Global, |e| e.verdict)
}

fn lookup_v6(a: Ipv6Addr) -> Verdict {
    TABLES
        .v6
        .iter()
        .filter(|e| within_v6(a, e.net, e.len))
        .max_by_key(|e| e.len)
        .map_or(Verdict::Global, |e| e.verdict)
}

/// Whether `addr` is inside `net/len`.
fn within_v6(addr: Ipv6Addr, net: Ipv6Addr, len: u8) -> bool {
    if len == 0 {
        return true;
    }
    (u128::from(addr) ^ u128::from(net)) >> (128 - u32::from(len)) == 0
}

struct V4Entry {
    net: u32,
    len: u8,
    verdict: Verdict,
}

struct V6Entry {
    net: Ipv6Addr,
    len: u8,
    verdict: Verdict,
}

struct Tables {
    v4: Vec<V4Entry>,
    v6: Vec<V6Entry>,
}

/// The registries, parsed once. A row that does not parse stops the process at first use: the
/// snapshot is part of the build and checked by its digest, so it cannot change underneath.
static TABLES: LazyLock<Tables> = LazyLock::new(|| Tables {
    v4: rows(IPV4_CSV)
        .map(|(block, verdict)| {
            let (net, len) = block.split_once('/').expect("IANA IPv4 block");
            let net: Ipv4Addr = net.parse().expect("IANA IPv4 address");
            V4Entry {
                net: u32::from(net),
                len: len.parse().expect("IANA IPv4 length"),
                verdict,
            }
        })
        .collect(),
    v6: rows(IPV6_CSV)
        .map(|(block, verdict)| {
            let (net, len) = block.split_once('/').expect("IANA IPv6 block");
            V6Entry {
                net: net.parse().expect("IANA IPv6 address"),
                len: len.parse().expect("IANA IPv6 length"),
                verdict,
            }
        })
        .collect(),
});

/// `(address block, verdict)` of each row of a registry CSV: the first and the
/// "Globally Reachable" fields, footnote markers (`[2]`) dropped. A block field may hold more
/// than one block (`2001::/23` style rows hold one; the IPv4 `192.88.99.0/24` row too).
fn rows(csv: &'static str) -> impl Iterator<Item = (&'static str, Verdict)> {
    let mut lines = csv.lines();
    let header = fields(lines.next().unwrap_or(""));
    let reach = header
        .iter()
        .position(|h| h == "Globally Reachable")
        .expect("IANA CSV has a Globally Reachable column");
    lines
        .filter(|l| !l.trim().is_empty())
        .flat_map(move |line| {
            let f = fields(line);
            let verdict = match f.get(reach).map(|v| strip_note(v)) {
                Some("True") => Verdict::Global,
                Some("False") => Verdict::NotGlobal("IANA: Globally Reachable = False"),
                Some("N/A") => Verdict::NotGlobal("IANA: Globally Reachable = N/A"),
                _ => Verdict::NotGlobal("IANA: Globally Reachable not given"),
            };
            let blocks: Vec<&'static str> = f
                .first()
                .map(|b| {
                    b.split(',')
                        .map(strip_note)
                        .filter(|b| b.contains('/'))
                        .map(|b| &*Box::leak(b.to_string().into_boxed_str()))
                        .collect()
                })
                .unwrap_or_default();
            blocks.into_iter().map(move |b| (b, verdict))
        })
}

/// A field without its footnote marker: `"192.0.0.0/24 [2]"` → `"192.0.0.0/24"`.
fn strip_note(field: &str) -> &str {
    field.split(" [").next().unwrap_or(field).trim()
}

/// The fields of one CSV line, quotes honoured (the RFC column holds commas inside quotes).
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Verdict {
        classify(text.parse().unwrap(), &[])
    }

    #[test]
    fn every_case_of_the_table_has_its_verdict() {
        // (address, global?) — expected values read from the registries by hand, not computed.
        let cases: &[(&str, bool)] = &[
            ("8.8.8.8", true),
            ("100.30.6.23", true),  // Docker Hub, next to CGNAT, outside it
            ("100.62.12.53", true), // likewise
            ("100.64.0.1", false),  // 100.64.0.0/10 shared address space
            ("100.127.255.255", false),
            ("100.128.0.0", true),
            ("10.0.0.1", false),
            ("127.0.0.1", false),
            ("169.254.169.254", false),
            ("172.16.0.1", false),
            ("172.32.0.1", true),
            ("192.168.1.1", false),
            ("198.18.0.1", false), // benchmarking, missing from the import blocklist
            ("198.20.0.1", true),
            ("192.0.0.8", false),  // IPv4 dummy address
            ("192.0.0.9", true),   // PCP anycast: True inside the False /24
            ("192.0.0.10", true),  // TURN anycast
            ("192.0.0.11", false), // the rest of 192.0.0.0/24
            ("192.0.2.1", false),
            ("192.88.99.1", false), // empty field: protects
            ("0.0.0.0", false),
            ("240.0.0.1", false),
            ("224.0.0.1", false),       // multicast: not unicast
            ("255.255.255.255", false), // broadcast
            ("::1", false),
            ("::", false),
            ("::ffff:8.8.8.8", true), // mapped: the IPv4 address decides
            ("::ffff:127.0.0.1", false),
            ("::ffff:224.0.0.1", false), // mapped multicast: unicast checked after normalising
            ("::127.0.0.1", false),      // IPv4-compatible carries loopback
            ("64:ff9b::808:808", true),  // well-known NAT64 of 8.8.8.8
            ("64:ff9b::a00:1", false),   // well-known NAT64 of 10.0.0.1
            ("64:ff9b:1::1", false),     // local-use NAT64
            ("2002:808:808::1", true),   // 6to4 of 8.8.8.8: its IPv4 alone decides
            ("2002:7f00:1::1", false),   // 6to4 of 127.0.0.1
            ("2001::1", false),          // Teredo: N/A protects
            ("2001:db8::1", false),
            ("3fff::1", false), // documentation (2024), absent from the old blocklist
            ("100:0:0:1::1", false), // dummy prefix
            ("100::1", false),  // discard-only
            ("fc00::1", false),
            ("fe80::1", false),
            ("ff02::1", false),    // multicast
            ("2001:1::1", true),   // PCP anycast
            ("2001:20::1", true),  // ORCHIDv2
            ("2001:10::1", false), // deprecated ORCHID: empty field protects
            ("2606:4700::6812:120c", true),
            ("2001:4860:4860::8888", true),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .filter(|(a, g)| v(a).is_global() != *g)
            .map(|(a, g)| format!("{a}: expected global={g}, got {:?}", v(a)))
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_configured_nat64_prefix_carries_the_verdict_of_its_ipv4() {
        // 2a00:1450:64::/48: the IPv4 address sits in bytes 6-7 and 9-10, byte 8 is `u`.
        let nat64 = [Nat64Prefix::parse("2a00:1450:64::/48").unwrap()];
        let of_10_0_0_1: IpAddr = "2a00:1450:64:a00:0:100::".parse().unwrap();
        let of_8_8_8_8: IpAddr = "2a00:1450:64:808:8:800::".parse().unwrap();
        assert!(!classify(of_10_0_0_1, &nat64).is_global());
        assert!(classify(of_8_8_8_8, &nat64).is_global());
        // Without the prefix configured the same addresses are plain global IPv6.
        assert!(classify(of_10_0_0_1, &[]).is_global());
        // A /96 shorter-than-registry case and a /32 one.
        let n96 = [Nat64Prefix::parse("2a00:1450:1::/96").unwrap()];
        assert!(!classify("2a00:1450:1::a9fe:a9fe".parse().unwrap(), &n96).is_global());
        let n32 = [Nat64Prefix::parse("2a00:1450::/32").unwrap()];
        assert!(!classify("2a00:1450:7f00:1::".parse().unwrap(), &n32).is_global());
    }

    #[test]
    fn only_the_rfc_6052_lengths_are_taken() {
        for ok in [
            "64:ff9b::/96",
            "2a00::/32",
            "2a00::/40",
            "2a00::/48",
            "2a00::/56",
            "2a00::/64",
        ] {
            assert!(Nat64Prefix::parse(ok).is_ok(), "{ok}");
        }
        for bad in ["2a00::/33", "2a00::", "x/96", "2a00::/128"] {
            assert!(Nat64Prefix::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_snapshot_is_the_one_reviewed() {
        use sha2::Digest;
        let v4 = hex::encode(sha2::Sha256::digest(IPV4_CSV.as_bytes()));
        let v6 = hex::encode(sha2::Sha256::digest(IPV6_CSV.as_bytes()));
        assert_eq!(
            v4,
            "cbc4b7653c8bc640ba1e8e5d4ebbf11e7c7a1d867e7f1593aad001d3f8632aac"
        );
        assert_eq!(
            v6,
            "bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66"
        );
    }
}

/// The IPv4 registry as published.
const IPV4_CSV: &str = include_str!("../iana/iana-ipv4-special-registry-1.csv");
/// The IPv6 registry as published.
const IPV6_CSV: &str = include_str!("../iana/iana-ipv6-special-registry-1.csv");
