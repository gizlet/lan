//! Pure IPv4 packet inspection, checksum calculation, port guard, and broadcast/multicast rewriting.

use std::net::Ipv4Addr;

use crate::protocol::{LAN_MTU, LanNet};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const MINECRAFT_LAN_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
pub const MINECRAFT_LAN_PORT: u16 = 4445;
pub const SSDP_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    pub ihl: usize,
    pub total_len: usize,
    pub proto: u8,
    pub frag_offset: u16,
    pub more_fragments: bool,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

/// Parse and validate an IPv4 packet header. Rejects non-IPv4, truncated, or oversized (> MTU) packets.
pub fn parse_ipv4(pkt: &[u8]) -> Option<Ipv4Header> {
    if pkt.len() < 20 || pkt.len() > LAN_MTU as usize {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_fragments = (flags_frag & 0x2000) != 0;
    let frag_offset = flags_frag & 0x1fff;
    let proto = pkt[9];
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    Some(Ipv4Header {
        ihl,
        total_len,
        proto,
        frag_offset,
        more_fragments,
        src,
        dst,
    })
}

/// Extract `(src_port, dst_port)` for unfragmented TCP/UDP packets.
pub fn transport_ports(hdr: &Ipv4Header, pkt: &[u8]) -> Option<(u16, u16)> {
    if hdr.frag_offset != 0 {
        return None;
    }
    if hdr.proto != PROTO_TCP && hdr.proto != PROTO_UDP {
        return None;
    }
    if hdr.total_len < hdr.ihl + 4 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[hdr.ihl], pkt[hdr.ihl + 1]]);
    let dport = u16::from_be_bytes([pkt[hdr.ihl + 2], pkt[hdr.ihl + 3]]);
    Some((sport, dport))
}

/// True for UDP broadcast packets on `net` (`10.199.n.255` or `255.255.255.255`) excluding
/// DHCP/NetBIOS.
pub fn is_lan_broadcast(net: LanNet, hdr: &Ipv4Header, pkt: &[u8]) -> bool {
    if hdr.proto != PROTO_UDP {
        return false;
    }
    if hdr.dst != net.broadcast() && hdr.dst != Ipv4Addr::BROADCAST {
        return false;
    }
    if let Some((sport, dport)) = transport_ports(hdr, pkt)
        && (matches!(sport, 67 | 68 | 137 | 138) || matches!(dport, 67 | 68 | 137 | 138))
    {
        return false;
    }
    true
}

/// True for whitelisted LAN game/service discovery multicast UDP packets (mDNS, Minecraft/RustCraft, SSDP).
pub fn is_discovery_multicast(hdr: &Ipv4Header, pkt: &[u8]) -> bool {
    if hdr.proto != PROTO_UDP {
        return false;
    }
    let Some((_, dport)) = transport_ports(hdr, pkt) else {
        return false;
    };
    (hdr.dst == MDNS_ADDR && dport == MDNS_PORT)
        || (hdr.dst == MINECRAFT_LAN_ADDR && dport == MINECRAFT_LAN_PORT)
        || (hdr.dst == SSDP_ADDR && dport == SSDP_PORT)
}

/// True for any broadcast or discovery multicast packet on `net` replicated by the Gateway star
/// router.
pub fn is_replicated_discovery(net: LanNet, hdr: &Ipv4Header, pkt: &[u8]) -> bool {
    is_lan_broadcast(net, hdr, pkt) || is_discovery_multicast(hdr, pkt)
}

/// Client-side ingress port protection on shared Gateways (`Assigned.shared == true`):
/// blocks inbound TCP port 80 (plaintext HTTP) inside the TUN pipeline itself,
/// requiring zero kernel netfilter/nftables support. TCP port 22 (SSH) is allowed
/// because SSH is disabled by default on handhelds, explicitly enabled, and authenticated.
pub fn should_drop_shared_ingress(pkt: &[u8]) -> bool {
    let Some(hdr) = parse_ipv4(pkt) else {
        return true;
    };
    if hdr.proto != PROTO_TCP {
        return false;
    }
    // Drop non-initial TCP fragments on shared gateways so fragments cannot evade port inspection.
    if hdr.frag_offset != 0 {
        return true;
    }
    matches!(transport_ports(&hdr, pkt), Some((_, 80)) | None)
}

/// Compute standard RFC 1071 ones'-complement checksum over a byte slice.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for &c in chunks {
        sum += u16::from_be_bytes(c) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    fold_checksum(sum)
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += proto as u32;
    sum += payload.len() as u32;

    let (chunks, rem) = payload.as_chunks::<2>();
    for &c in chunks {
        sum += u16::from_be_bytes(c) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    fold_checksum(sum)
}

/// Recompute IPv4 header checksum and (for unfragmented UDP/TCP) L4 checksum in-place.
pub fn recompute_checksums(pkt: &mut [u8]) -> bool {
    let Some(hdr) = parse_ipv4(pkt) else {
        return false;
    };
    pkt[10] = 0;
    pkt[11] = 0;
    let ip_sum = internet_checksum(&pkt[..hdr.ihl]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    if hdr.frag_offset == 0 && !hdr.more_fragments {
        if hdr.proto == PROTO_UDP && hdr.total_len >= hdr.ihl + 8 {
            // Preserve 0 checksum if omitted, otherwise recompute properly (RFC 768: 0 -> 0xFFFF).
            let existing = u16::from_be_bytes([pkt[hdr.ihl + 6], pkt[hdr.ihl + 7]]);
            if existing != 0 {
                pkt[hdr.ihl + 6] = 0;
                pkt[hdr.ihl + 7] = 0;
                let mut sum =
                    transport_checksum(hdr.src, hdr.dst, PROTO_UDP, &pkt[hdr.ihl..hdr.total_len]);
                if sum == 0 {
                    sum = 0xffff;
                }
                pkt[hdr.ihl + 6..hdr.ihl + 8].copy_from_slice(&sum.to_be_bytes());
            }
        } else if hdr.proto == PROTO_TCP && hdr.total_len >= hdr.ihl + 20 {
            pkt[hdr.ihl + 16] = 0;
            pkt[hdr.ihl + 17] = 0;
            let sum = transport_checksum(hdr.src, hdr.dst, PROTO_TCP, &pkt[hdr.ihl..hdr.total_len]);
            pkt[hdr.ihl + 16..hdr.ihl + 18].copy_from_slice(&sum.to_be_bytes());
        }
    }
    true
}

/// Rewrite destination IPv4 address (e.g., macOS `utun` broadcast -> local unicast) and recompute checksums.
pub fn rewrite_dst_ipv4(pkt: &mut [u8], new_dst: Ipv4Addr) -> bool {
    if parse_ipv4(pkt).is_none() {
        return false;
    }
    pkt[16..20].copy_from_slice(&new_dst.octets());
    recompute_checksums(pkt)
}

/// Rewrite source IPv4 address (e.g., discovery reflector) and recompute checksums.
pub fn rewrite_src_ipv4(pkt: &mut [u8], new_src: Ipv4Addr) -> bool {
    if parse_ipv4(pkt).is_none() {
        return false;
    }
    pkt[12..16].copy_from_slice(&new_src.octets());
    recompute_checksums(pkt)
}

/// Build a valid raw IPv4+UDP packet (returns `None` if it exceeds `LAN_MTU`).
pub fn build_udp_ipv4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > LAN_MTU as usize {
        return None;
    }
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40; // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    // Set non-zero placeholder so recompute_checksums populates valid UDP checksum.
    pkt[26..28].copy_from_slice(&[0x00, 0x01]);
    pkt[28..].copy_from_slice(payload);

    recompute_checksums(&mut pkt);
    Some(pkt)
}

/// Build a valid minimal IPv4+TCP packet (primarily for tests).
#[cfg(test)]
pub fn build_tcp_ipv4(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20 bytes)
    pkt[33] = 0x02; // SYN
    recompute_checksums(&mut pkt);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ingress_blocks_tcp_80_but_allows_22_443_and_games() {
        let ssh = build_tcp_ipv4(
            Ipv4Addr::new(10, 199, 0, 3),
            50000,
            Ipv4Addr::new(10, 199, 0, 2),
            22,
        );
        let http = build_tcp_ipv4(
            Ipv4Addr::new(10, 199, 0, 3),
            50001,
            Ipv4Addr::new(10, 199, 0, 2),
            80,
        );
        let https = build_tcp_ipv4(
            Ipv4Addr::new(10, 199, 0, 3),
            50002,
            Ipv4Addr::new(10, 199, 0, 2),
            443,
        );
        let game = build_udp_ipv4(
            Ipv4Addr::new(10, 199, 0, 3),
            27312,
            Ipv4Addr::new(10, 199, 0, 2),
            27312,
            b"psp",
        )
        .unwrap();

        assert!(!should_drop_shared_ingress(&ssh));
        assert!(should_drop_shared_ingress(&http));
        assert!(!should_drop_shared_ingress(&https));
        assert!(!should_drop_shared_ingress(&game));

        // Non-initial TCP fragment must still be dropped so port 80 cannot evade inspection.
        let mut frag = http.clone();
        frag[6] = 0x00;
        frag[7] = 0x01; // frag_offset = 1 (8 bytes)
        assert!(should_drop_shared_ingress(&frag));

        // Truncated TCP header must be dropped.
        let mut truncated = vec![0u8; 22];
        truncated[0] = 0x45;
        truncated[2..4].copy_from_slice(&22u16.to_be_bytes());
        truncated[9] = PROTO_TCP;
        assert!(should_drop_shared_ingress(&truncated));

        // IPv4 options (IHL = 6, 24-byte header) still inspect the real TCP destination port.
        let build_tcp_with_opts = |dst_port: u16| {
            let mut pkt = vec![0u8; 44];
            pkt[0] = 0x46; // IPv4, IHL=6 (24 bytes)
            pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = PROTO_TCP;
            pkt[12..16].copy_from_slice(&Ipv4Addr::new(10, 199, 0, 3).octets());
            pkt[16..20].copy_from_slice(&Ipv4Addr::new(10, 199, 0, 2).octets());
            pkt[24..26].copy_from_slice(&50003u16.to_be_bytes());
            pkt[26..28].copy_from_slice(&dst_port.to_be_bytes());
            pkt[36] = 0x50;
            pkt[37] = 0x02;
            recompute_checksums(&mut pkt);
            pkt
        };
        assert!(should_drop_shared_ingress(&build_tcp_with_opts(80)));
        assert!(!should_drop_shared_ingress(&build_tcp_with_opts(22)));
    }

    #[test]
    fn broadcast_rewrite_preserves_valid_checksums() {
        let net = LanNet::new(3);
        let mut pkt = build_udp_ipv4(
            net.gateway(),
            4445,
            net.broadcast(),
            4445,
            b"[MOTD]RustCraft[/MOTD][AD]25565[/AD]",
        )
        .unwrap();
        let hdr = parse_ipv4(&pkt).unwrap();
        assert!(is_lan_broadcast(net, &hdr, &pkt));

        assert!(rewrite_dst_ipv4(&mut pkt, net.host(2)));
        let hdr2 = parse_ipv4(&pkt).unwrap();
        assert_eq!(hdr2.dst, Ipv4Addr::new(10, 199, 3, 2));
        // IPv4 header checksum verifies to 0 when summed with itself.
        assert_eq!(internet_checksum(&pkt[..20]), 0);
    }

    #[test]
    fn discovery_classifiers_exclude_dhcp_and_match_minecraft_mdns() {
        let dhcp = build_udp_ipv4(
            Ipv4Addr::new(10, 199, 0, 2),
            68,
            Ipv4Addr::BROADCAST,
            67,
            b"dhcp",
        )
        .unwrap();
        assert!(!is_lan_broadcast(
            LanNet::new(0),
            &parse_ipv4(&dhcp).unwrap(),
            &dhcp
        ));

        let mc = build_udp_ipv4(
            Ipv4Addr::new(10, 199, 0, 1),
            12345,
            MINECRAFT_LAN_ADDR,
            MINECRAFT_LAN_PORT,
            b"mc",
        )
        .unwrap();
        assert!(is_discovery_multicast(&parse_ipv4(&mc).unwrap(), &mc));
    }

    #[test]
    fn broadcasts_belong_to_their_own_subnet() {
        let one = LanNet::new(1);
        let two = LanNet::new(2);
        let to_two = build_udp_ipv4(two.host(7), 55435, two.broadcast(), 55435, b"ra").unwrap();
        let hdr = parse_ipv4(&to_two).unwrap();
        assert!(is_lan_broadcast(two, &hdr, &to_two));
        assert!(!is_lan_broadcast(one, &hdr, &to_two));
        assert!(!is_replicated_discovery(one, &hdr, &to_two));

        let limited =
            build_udp_ipv4(one.host(9), 55435, Ipv4Addr::BROADCAST, 55435, b"ra").unwrap();
        let hdr = parse_ipv4(&limited).unwrap();
        assert!(is_lan_broadcast(one, &hdr, &limited));
        assert!(is_lan_broadcast(two, &hdr, &limited));
    }
}
