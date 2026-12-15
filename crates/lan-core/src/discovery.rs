//! Direct-address filtering/diagnostics and cross-platform LAN game discovery reflection.
//!
//! - Direct addresses: filters out loopback, link-local, multicast, and our own `10.199.0.0/24`
//!   virtual subnet, prioritizes global IPv6 / public IPv4 / LAN IPv4, and classifies reachability
//!   for the Dashboard KPI card (warning when only LAN addresses are available).
//! - Discovery reflector: listens on game discovery multicast groups (`224.0.2.60:4445` Minecraft /
//!   RustCraft LAN, `239.255.255.250:1900` SSDP) and optional broadcast ports without stealing
//!   sockets (`SO_REUSEADDR`/`SO_REUSEPORT`), rewrites source IP to local `10.199.0.x`, and injects
//!   into the Iroh tunnel (with loopback suppression so locally reflected packets do not echo back).

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, warn};

use crate::ipv4::{MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, SSDP_ADDR, SSDP_PORT, build_udp_ipv4};

const MAX_ADVERTISED_ADDRS: usize = 16;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectReachability {
    pub has_global_ipv6: bool,
    pub has_public_ipv4: bool,
    pub has_lan_ipv4: bool,
    pub lan_only: bool,
    pub udp_port: Option<u16>,
    pub direct_addrs: Vec<String>,
}

impl DirectReachability {
    pub fn from_addrs(addrs: &[SocketAddr], extra_public: &[SocketAddr]) -> Self {
        let mut valid: Vec<SocketAddr> = Vec::new();
        for &a in extra_public.iter().chain(addrs.iter()) {
            if is_valid_direct_addr(a) && !valid.contains(&a) {
                valid.push(a);
            }
        }
        // Order: global IPv6, public IPv4, private LAN IPv4 (up to 16).
        valid.sort_by_key(|a| addr_priority(*a));
        valid.truncate(MAX_ADVERTISED_ADDRS);

        let has_global_ipv6 = valid
            .iter()
            .any(|a| matches!(a.ip(), IpAddr::V6(v6) if is_global_v6(v6)));
        let has_public_ipv4 = valid
            .iter()
            .any(|a| matches!(a.ip(), IpAddr::V4(v4) if is_public_v4(v4)));
        let has_lan_ipv4 = valid
            .iter()
            .any(|a| matches!(a.ip(), IpAddr::V4(v4) if !is_public_v4(v4)));
        let udp_port = valid.first().map(|a| a.port());
        let lan_only = !has_global_ipv6 && !has_public_ipv4;

        Self {
            has_global_ipv6,
            has_public_ipv4,
            has_lan_ipv4,
            lan_only,
            udp_port,
            direct_addrs: valid.into_iter().map(|a| a.to_string()).collect(),
        }
    }
}

fn addr_priority(a: SocketAddr) -> u8 {
    match a.ip() {
        IpAddr::V6(v6) if is_global_v6(v6) => 0,
        IpAddr::V4(v4) if is_public_v4(v4) => 1,
        IpAddr::V4(_) => 2,
        IpAddr::V6(_) => 3,
    }
}

pub fn is_valid_direct_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] >= 224
                || (o[0] == 10 && o[1] == 199 && o[2] == 0))
        }
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

pub fn is_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1])))
}

pub fn is_global_v6(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    if v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
        || v6.to_ipv4_mapped().is_some()
    {
        return false;
    }
    true
}

/// Recent-packet dedup ring preventing locally injected discovery packets from echoing back into Iroh.
#[derive(Debug, Default)]
pub struct EchoGuard {
    recent: VecDeque<(u64, Instant)>,
}

impl EchoGuard {
    pub fn record_outbound(&mut self, dst: Ipv4Addr, dport: u16, payload: &[u8]) {
        let now = Instant::now();
        self.prune(now);
        let h = hash_packet(dst, dport, payload);
        self.recent.push_back((h, now));
        if self.recent.len() > 128 {
            self.recent.pop_front();
        }
    }

    pub fn is_echo(&mut self, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> bool {
        let now = Instant::now();
        self.prune(now);
        let h = hash_packet(dst, dport, payload);
        self.recent.iter().any(|(seen, _)| *seen == h)
    }

    fn prune(&mut self, now: Instant) {
        let ttl = Duration::from_secs(2);
        while let Some((_, t)) = self.recent.front() {
            if now.saturating_duration_since(*t) > ttl {
                self.recent.pop_front();
            } else {
                break;
            }
        }
    }
}

fn hash_packet(dst: Ipv4Addr, dport: u16, payload: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dst.hash(&mut hasher);
    dport.hash(&mut hasher);
    payload.hash(&mut hasher);
    hasher.finish()
}

/// Bind a non-exclusive UDP socket joined to `group:port` so games can also bind the same port.
fn bind_multicast_listener(group: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    let _ = sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED);
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// Reflector handle allowing incoming remote multicast discovery packets to be delivered locally
/// to games listening on `224.0.2.60:4445` / `239.255.255.250:1900`, while capturing locally emitted
/// multicast advertisements and forwarding them into the Iroh tunnel.
pub struct DiscoveryReflector {
    echo: Arc<Mutex<EchoGuard>>,
    inject_sock: Option<Arc<UdpSocket>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl DiscoveryReflector {
    pub fn start(local_lan_ip: Ipv4Addr, tunnel_tx: mpsc::Sender<Bytes>) -> Self {
        let echo = Arc::new(Mutex::new(EchoGuard::default()));
        let mut tasks = Vec::new();

        // Bind a lightweight sender socket for local delivery of received multicast announcements.
        let inject_sock = UdpSocket::from_std({
            match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
                Ok(s) => {
                    let _ = s.set_nonblocking(true);
                    let _ = s.set_multicast_loop_v4(true);
                    let _ = s.set_multicast_ttl_v4(1);
                    let _ = s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into());
                    s.into()
                }
                Err(_) => {
                    return Self {
                        echo,
                        inject_sock: None,
                        tasks,
                    };
                }
            }
        })
        .ok()
        .map(Arc::new);

        for (group, port) in [
            (MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT),
            (SSDP_ADDR, SSDP_PORT),
        ] {
            match bind_multicast_listener(group, port) {
                Ok(sock) => {
                    let tx = tunnel_tx.clone();
                    let guard = echo.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut buf = [0u8; 1500];
                        loop {
                            match sock.recv_from(&mut buf).await {
                                Ok((n, from)) => {
                                    if n == 0 || n > 1100 {
                                        continue;
                                    }
                                    let payload = &buf[..n];
                                    if guard.lock().await.is_echo(group, port, payload) {
                                        continue;
                                    }
                                    // Rewrite src to our virtual LAN IPv4 so remote games connect back over TUN.
                                    if let Some(pkt) = build_udp_ipv4(
                                        local_lan_ip,
                                        from.port().max(1024),
                                        group,
                                        port,
                                        payload,
                                    ) {
                                        let _ = tx.try_send(Bytes::from(pkt));
                                    }
                                }
                                Err(e) => {
                                    debug!(?group, port, "discovery listener stopped: {e}");
                                    break;
                                }
                            }
                        }
                    }));
                }
                Err(e) => {
                    warn!(
                        ?group,
                        port, "could not bind discovery multicast listener: {e}"
                    );
                }
            }
        }

        Self {
            echo,
            inject_sock,
            tasks,
        }
    }

    /// Deliver a discovery multicast packet received from a remote peer to local UDP listeners.
    pub async fn deliver_remote_multicast(&self, dst: Ipv4Addr, dport: u16, payload: &[u8]) {
        let Some(sock) = &self.inject_sock else {
            return;
        };
        self.echo.lock().await.record_outbound(dst, dport, payload);
        let _ = sock.send_to(payload, SocketAddrV4::new(dst, dport)).await;
    }
}

impl Drop for DiscoveryReflector {
    fn drop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_reachability_filters_virtual_and_loopback_and_classifies_lan_only() {
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:51821".parse().unwrap(),
            "10.199.0.1:51821".parse().unwrap(),
            "[fe80::1]:51821".parse().unwrap(),
            "192.168.1.18:51821".parse().unwrap(),
        ];
        let r = DirectReachability::from_addrs(&addrs, &[]);
        assert!(r.lan_only);
        assert!(r.has_lan_ipv4);
        assert!(!r.has_global_ipv6);
        assert!(!r.has_public_ipv4);
        assert_eq!(r.direct_addrs, vec!["192.168.1.18:51821"]);

        let global: Vec<SocketAddr> = vec![
            "192.168.1.18:51821".parse().unwrap(),
            "[240e:390::1]:51821".parse().unwrap(),
            "203.0.113.42:51821".parse().unwrap(),
        ];
        let r2 = DirectReachability::from_addrs(&global, &[]);
        assert!(!r2.lan_only);
        assert!(r2.has_global_ipv6);
        assert!(r2.has_public_ipv4);
        assert_eq!(
            r2.direct_addrs,
            vec![
                "[240e:390::1]:51821",
                "203.0.113.42:51821",
                "192.168.1.18:51821"
            ]
        );
    }

    #[test]
    fn echo_guard_suppresses_recent_reflected_packets() {
        let mut g = EchoGuard::default();
        assert!(!g.is_echo(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"hello"));
        g.record_outbound(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"hello");
        assert!(g.is_echo(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"hello"));
        assert!(!g.is_echo(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"other"));
    }
}
