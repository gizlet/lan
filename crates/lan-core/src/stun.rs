//! Lightweight RFC 5389 STUN wire codec and UDP hole-punch packet helpers.
//!
//! Designed to multiplex cleanly on the same UDP socket as Iroh QUIC following
//! RFC 7983: both STUN packets and `PUNCH_MAGIC` start with top two bits `00`,
//! whereas QUIC packets always have bit 6 (`0x40`) set (short header) or bit 7
//! (`0x80`) set (long header), so demultiplexing is unambiguous and zero-overhead.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ring::rand::{SecureRandom, SystemRandom};

use crate::discovery::{is_global_v6, is_public_v4};

/// Optional comma-separated `host:port` override for offline/test environments.
/// Set to `"none"` to disable STUN probing explicitly.
pub const STUN_SERVERS_ENV: &str = "GIZLET_STUN_SERVERS";

/// Default public STUN servers raced in parallel: two mainland-China servers
/// plus Cloudflare's global Anycast STUN.
pub const DEFAULT_SERVERS: [&str; 3] = [
    "stun.miwifi.com:3478",
    "stun.qq.com:3478",
    "stun.cloudflare.com:3478",
];

/// Tiny 8-byte UDP hole-punch packet (first byte `0x00`, non-QUIC per RFC 7983,
/// non-STUN because bytes 4..8 are not the STUN magic cookie `0x2112A442`).
pub const PUNCH_MAGIC: [u8; 8] = *b"\x00GZPUNCH";

const MAX_SERVERS: usize = 8;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
const MAGIC_COOKIE: u32 = 0x2112_A442;
const MAGIC_COOKIE_BYTES: [u8; 4] = MAGIC_COOKIE.to_be_bytes();
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// Returns configured STUN servers.
///
/// - When `GIZLET_STUN_SERVERS` is set, always honors it (`"none"` -> empty).
/// - Otherwise returns [`DEFAULT_SERVERS`] when `use_defaults` is true, or empty
///   for standalone offline tests.
pub fn configured_servers(use_defaults: bool) -> Vec<String> {
    if let Ok(raw) = std::env::var(STUN_SERVERS_ENV) {
        return parse_server_list(&raw);
    }
    if use_defaults {
        DEFAULT_SERVERS.iter().map(|s| (*s).to_owned()).collect()
    } else {
        Vec::new()
    }
}

pub fn parse_server_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() || entry.len() > 255 {
            continue;
        }
        let with_port = normalize_server_spec(entry);
        if !out.contains(&with_port) {
            out.push(with_port);
            if out.len() >= MAX_SERVERS {
                break;
            }
        }
    }
    out
}

fn normalize_server_spec(entry: &str) -> String {
    if entry.starts_with('[') {
        if entry.contains("]:") {
            return entry.to_owned();
        }
        return format!("{entry}:3478");
    }
    if entry
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
    {
        return entry.to_owned();
    }
    format!("{entry}:3478")
}

/// Limits resolved STUN targets to at most two addresses while preserving both
/// IPv4 and IPv6 when available (IPv4 first, then IPv6 so IPv6-only networks
/// still reach dual-stack STUN servers that publish multiple A records).
pub fn select_probe_targets(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        let canonical = canonicalize_socket_addr(addr);
        if canonical.is_ipv4() {
            if !v4.contains(&canonical) {
                v4.push(canonical);
            }
        } else if !v6.contains(&canonical) {
            v6.push(canonical);
        }
    }
    match (v4.first().copied(), v6.first().copied()) {
        (Some(a4), Some(a6)) => vec![a4, a6],
        (Some(_), None) => v4.into_iter().take(2).collect(),
        (None, Some(_)) => v6.into_iter().take(2).collect(),
        (None, None) => Vec::new(),
    }
}

/// Returns true when `buf` carries an RFC 5389 STUN header (top two bits `00`
/// and magic cookie `0x2112A442` at bytes 4..8).
#[inline]
pub fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20 && (buf[0] & 0xC0) == 0 && buf[4..8] == MAGIC_COOKIE_BYTES
}

/// Returns true when `buf` is a `gizlet-lan` UDP hole-punch packet.
#[inline]
pub fn is_punch_packet(buf: &[u8]) -> bool {
    buf == PUNCH_MAGIC
}

pub fn random_txid() -> [u8; 12] {
    let mut txid = [0u8; 12];
    let rng = SystemRandom::new();
    if rng.fill(&mut txid).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        txid[..12].copy_from_slice(&nanos.to_le_bytes()[..12]);
    }
    txid
}

/// Builds a standard 20-byte RFC 5389 STUN Binding Request.
pub fn build_binding_request(txid: [u8; 12]) -> [u8; 20] {
    let mut buf = [0u8; 20];
    buf[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&0u16.to_be_bytes());
    buf[4..8].copy_from_slice(&MAGIC_COOKIE_BYTES);
    buf[8..20].copy_from_slice(&txid);
    buf
}

/// Parses an RFC 5389 STUN Binding Success Response, preferring `XOR-MAPPED-ADDRESS`
/// over `MAPPED-ADDRESS` and validating the 96-bit transaction ID.
pub fn parse_binding_response(packet: &[u8], expected_txid: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if msg_type != BINDING_SUCCESS_RESPONSE
        || cookie != MAGIC_COOKIE
        || &packet[8..20] != expected_txid
    {
        return None;
    }
    if !msg_len.is_multiple_of(4) || 20 + msg_len > packet.len() {
        return None;
    }

    let mut offset = 20usize;
    let end = 20 + msg_len;
    let mut mapped_fallback = None;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &packet[offset..offset + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_addr_attr(val, true, expected_txid) {
                    return Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS if mapped_fallback.is_none() => {
                mapped_fallback = parse_addr_attr(val, false, expected_txid);
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        offset = offset.saturating_add(padded);
    }
    mapped_fallback
}

fn parse_addr_attr(val: &[u8], xor: bool, txid: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ (MAGIC_COOKIE >> 16) as u16
    } else {
        raw_port
    };
    match family {
        FAMILY_IPV4 => {
            if val.len() < 8 {
                return None;
            }
            let mut octets = [val[4], val[5], val[6], val[7]];
            if xor {
                for (b, m) in octets.iter_mut().zip(MAGIC_COOKIE_BYTES) {
                    *b ^= m;
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if val.len() < 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&MAGIC_COOKIE_BYTES);
                mask[4..16].copy_from_slice(txid);
                for (b, m) in octets.iter_mut().zip(mask) {
                    *b ^= m;
                }
            }
            let v6 = Ipv6Addr::from(octets);
            Some(canonicalize_socket_addr(SocketAddr::new(
                IpAddr::V6(v6),
                port,
            )))
        }
        _ => None,
    }
}

pub fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        other => other,
    }
}

/// Returns true when `addr` is a non-zero-port public IPv4 or global IPv6 address.
pub fn is_usable_public_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match canonicalize_socket_addr(addr).ip() {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

/// Builds a valid RFC 5389 Binding Success Response containing `XOR-MAPPED-ADDRESS`.
/// Used by unit and integration tests for local mock STUN servers.
pub fn build_binding_response(txid: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    let xor_port = mapped.port() ^ (MAGIC_COOKIE >> 16) as u16;
    match canonicalize_socket_addr(mapped) {
        SocketAddr::V4(v4) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0);
            attr.push(FAMILY_IPV4);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            for (b, m) in v4.ip().octets().into_iter().zip(MAGIC_COOKIE_BYTES) {
                attr.push(b ^ m);
            }
        }
        SocketAddr::V6(v6) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0);
            attr.push(FAMILY_IPV6);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&MAGIC_COOKIE_BYTES);
            mask[4..16].copy_from_slice(&txid);
            for (b, m) in v6.ip().octets().into_iter().zip(mask) {
                attr.push(b ^ m);
            }
        }
    }
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&BINDING_SUCCESS_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE_BYTES);
    out.extend_from_slice(&txid);
    out.extend_from_slice(&attr);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipv4_and_ipv6_xor_mapped_address() {
        let txid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let v4: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let resp_v4 = build_binding_response(txid, v4);
        assert!(is_stun_packet(&resp_v4));
        assert!(!is_punch_packet(&resp_v4));
        assert_eq!(parse_binding_response(&resp_v4, &txid), Some(v4));
        assert_eq!(parse_binding_response(&resp_v4, &[0u8; 12]), None);

        let v6: SocketAddr = "[240e:390::1234]:51821".parse().unwrap();
        let resp_v6 = build_binding_response(txid, v6);
        assert!(is_stun_packet(&resp_v6));
        assert_eq!(parse_binding_response(&resp_v6, &txid), Some(v6));
    }

    #[test]
    fn demux_distinguishes_stun_punch_and_quic() {
        let txid = random_txid();
        let req = build_binding_request(txid);
        assert!(is_stun_packet(&req));
        assert!(!is_punch_packet(&req));

        assert!(is_punch_packet(&PUNCH_MAGIC));
        assert!(!is_stun_packet(&PUNCH_MAGIC));

        // QUIC short-header (fixed bit 0x40) and long-header (0xC0) packets.
        let quic_short = [0x43u8; 32];
        let quic_long = [0xC3u8; 64];
        assert!(!is_stun_packet(&quic_short));
        assert!(!is_punch_packet(&quic_short));
        assert!(!is_stun_packet(&quic_long));
        assert!(!is_punch_packet(&quic_long));
    }

    #[test]
    fn select_probe_targets_keeps_both_v4_and_v6() {
        let v4_a: SocketAddr = "198.51.100.1:3478".parse().unwrap();
        let v4_b: SocketAddr = "198.51.100.2:3478".parse().unwrap();
        let v6_a: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        assert_eq!(
            select_probe_targets(vec![v4_a, v4_b, v6_a]),
            vec![v4_a, v6_a]
        );
        assert_eq!(
            select_probe_targets(vec![v6_a, v4_a, v4_b]),
            vec![v4_a, v6_a]
        );
        assert_eq!(select_probe_targets(vec![v4_a, v4_b]), vec![v4_a, v4_b]);
    }

    #[test]
    fn parse_server_list_handles_default_port_and_none() {
        assert!(parse_server_list("").is_empty());
        assert!(parse_server_list("none").is_empty());
        assert_eq!(
            parse_server_list("stun.miwifi.com, stun.qq.com:3478, [240e::1]"),
            vec!["stun.miwifi.com:3478", "stun.qq.com:3478", "[240e::1]:3478"]
        );
    }
}
