//! Direct-address filtering/diagnostics and cross-platform LAN game discovery reflection.
//!
//! - Direct addresses: filters out loopback, link-local, multicast, and the whole virtual LAN
//!   range `10.199.0.0/16` (a desktop hosting several LANs has one `10.199.n.1` interface per
//!   LAN), prioritizes global IPv6 / public IPv4 / LAN IPv4, and classifies reachability for the
//!   status page (warning when only LAN addresses are available).
//! - Discovery reflector: listens on game discovery multicast groups (`224.0.2.60:4445` Minecraft /
//!   RustCraft LAN, `239.255.255.250:1900` SSDP) without stealing sockets
//!   (`SO_REUSEADDR`/`SO_REUSEPORT`). Only announcements sent by programs on this computer are
//!   forwarded into the virtual LAN, with their source rewritten to our `10.199.n.x`; packets from
//!   other devices on the home network and packets another gizlet-lan process delivered here are
//!   not. Announcements arriving from the virtual LAN are delivered to programs on this computer
//!   only (multicast TTL 0), never onto the home network.

use std::collections::{HashSet, VecDeque};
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
use crate::protocol::{LanNet, is_virtual_lan_addr};
use crate::stun::canonicalize_socket_addr;

const MAX_ADVERTISED_ADDRS: usize = 16;

/// Start of the source-port range gizlet-lan processes deliver remote announcements from:
/// the process on `10.199.n.0/24` uses `31800 + n`, or another free port of 31800–32055 (outside
/// the ephemeral port ranges of Linux, macOS and Windows) when that one is taken. Every
/// gizlet-lan process on the computer drops announcements from this range, so one LAN's
/// announcements, once delivered to this computer, are never forwarded into another LAN.
pub const REFLECTOR_PORT_BASE: u16 = 31800;

/// The preferred reflector source port for `net`.
pub const fn reflector_port(net: LanNet) -> u16 {
    REFLECTOR_PORT_BASE + net.n() as u16
}

fn is_reflector_port(port: u16) -> bool {
    (REFLECTOR_PORT_BASE..=REFLECTOR_PORT_BASE + 255).contains(&port)
}

/// Stable diagnostic / error code reported when both sides have public UDP endpoints
/// but share neither public IPv4 nor global IPv6 (e.g. one side is public IPv4-only
/// and the other is global IPv6-only).
pub const ERR_ADDRESS_FAMILY_MISMATCH: &str = "address_family_mismatch";

/// Public IP address families discovered for an endpoint (from STUN, UPnP, static
/// `--public-addr`, or native global interface addresses).
///
/// Private/LAN IPv4 addresses (RFC 1918 / CGNAT) are intentionally excluded because
/// cross-network hole-punching requires at least one shared public address family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAddressFamilies {
    pub ipv4: bool,
    pub ipv6: bool,
}

/// Structured diagnosis when two endpoints cannot cross-network hole-punch because
/// their discovered public address families are disjoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressFamilyMismatch {
    pub local: PublicAddressFamilies,
    pub remote: PublicAddressFamilies,
}

impl PublicAddressFamilies {
    pub fn from_socket_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        let mut out = Self::default();
        for addr in addrs {
            let canonical = canonicalize_socket_addr(addr);
            if !is_valid_direct_addr(canonical) {
                continue;
            }
            match canonical.ip() {
                IpAddr::V4(v4) if is_public_v4(v4) => out.ipv4 = true,
                IpAddr::V6(v6) if is_global_v6(v6) => out.ipv6 = true,
                _ => {}
            }
        }
        out
    }

    pub fn from_addr_strs<'a>(addrs: impl IntoIterator<Item = &'a str>) -> Self {
        Self::from_socket_addrs(
            addrs
                .into_iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok()),
        )
    }

    pub const fn is_empty(self) -> bool {
        !self.ipv4 && !self.ipv6
    }

    pub const fn shares_family(self, other: Self) -> bool {
        (self.ipv4 && other.ipv4) || (self.ipv6 && other.ipv6)
    }

    /// Returns `Some` when both sides have at least one public endpoint yet share
    /// neither public IPv4 nor global IPv6.
    pub const fn diagnose_mismatch(self, remote: Self) -> Option<AddressFamilyMismatch> {
        if !self.is_empty() && !remote.is_empty() && !self.shares_family(remote) {
            Some(AddressFamilyMismatch {
                local: self,
                remote,
            })
        } else {
            None
        }
    }

    pub const fn label(self) -> &'static str {
        match (self.ipv4, self.ipv6) {
            (true, true) => "ipv4+ipv6",
            (true, false) => "ipv4",
            (false, true) => "ipv6",
            (false, false) => "none",
        }
    }
}

impl AddressFamilyMismatch {
    pub const fn code(self) -> &'static str {
        ERR_ADDRESS_FAMILY_MISMATCH
    }

    pub fn detail(self, local_role: &str, remote_role: &str) -> String {
        format!(
            "public address family mismatch ({local_role} {} only, {remote_role} {} only)",
            self.local.label(),
            self.remote.label(),
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectReachability {
    pub has_global_ipv6: bool,
    pub has_public_ipv4: bool,
    pub has_lan_ipv4: bool,
    pub lan_only: bool,
    pub udp_port: Option<u16>,
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub stun_addrs: Vec<String>,
}

impl DirectReachability {
    pub fn from_addrs(addrs: &[SocketAddr], extra_public: &[SocketAddr]) -> Self {
        Self::from_sources(addrs, extra_public, &[])
    }

    pub const fn public_families(&self) -> PublicAddressFamilies {
        PublicAddressFamilies {
            ipv4: self.has_public_ipv4,
            ipv6: self.has_global_ipv6,
        }
    }

    pub fn diagnose_peer_addrs(
        &self,
        peer_direct_addrs: &[String],
    ) -> Option<AddressFamilyMismatch> {
        let peer =
            PublicAddressFamilies::from_addr_strs(peer_direct_addrs.iter().map(String::as_str));
        self.public_families().diagnose_mismatch(peer)
    }

    pub fn from_sources(
        addrs: &[SocketAddr],
        extra_public: &[SocketAddr],
        stun_addrs: &[SocketAddr],
    ) -> Self {
        let mut valid: Vec<SocketAddr> = Vec::new();
        for &a in extra_public
            .iter()
            .chain(stun_addrs.iter())
            .chain(addrs.iter())
        {
            if is_valid_direct_addr(a) && !valid.contains(&a) {
                valid.push(a);
            }
        }
        // Order: global IPv6, public IPv4, private LAN IPv4 (up to 16).
        valid.sort_by_key(|a| addr_priority(*a));
        valid.truncate(MAX_ADVERTISED_ADDRS);

        let mut stun_list: Vec<String> = Vec::new();
        for &a in stun_addrs {
            if is_valid_direct_addr(a) {
                let s = a.to_string();
                if !stun_list.contains(&s) {
                    stun_list.push(s);
                }
            }
        }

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
            stun_addrs: stun_list,
        }
    }
}

/// Enumerates this machine's non-loopback, non-link-local, non-virtual interface socket addresses
/// for the given bound IPv4 and optional IPv6 UDP ports.
pub fn local_socket_addrs(v4_port: u16, v6_port: Option<u16>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for iface in netdev::get_interfaces() {
        for net in iface.ipv4 {
            let sa = SocketAddr::V4(SocketAddrV4::new(net.addr(), v4_port));
            if is_valid_direct_addr(sa) && !out.contains(&sa) {
                out.push(sa);
            }
        }
        if let Some(p6) = v6_port {
            for net in iface.ipv6 {
                let sa = SocketAddr::new(IpAddr::V6(net.addr()), p6);
                if is_valid_direct_addr(sa) && !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
    }
    out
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
                || is_virtual_lan_addr(v4))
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

/// Bind the socket that delivers remote announcements to programs on this computer, with
/// multicast loopback on and TTL 0 so the packets never leave this computer.
///
/// Its source port must lie in the reflector range, which every gizlet-lan process on the
/// computer refuses to forward: [`reflector_port`] first, then any other free port of the range.
/// When the whole range is taken there is no local delivery at all, rather than deliveries other
/// hosts would forward into their LANs.
fn bind_inject_socket(net: Option<LanNet>) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    sock.set_multicast_loop_v4(true)?;
    sock.set_multicast_ttl_v4(0)?;
    let preferred = net.map(reflector_port).unwrap_or(REFLECTOR_PORT_BASE);
    let candidates = std::iter::once(preferred)
        .chain((REFLECTOR_PORT_BASE..=REFLECTOR_PORT_BASE + 255).filter(|p| *p != preferred));
    let mut last_err = None;
    for port in candidates {
        match sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into()) {
            Ok(()) => {
                let std_sock: std::net::UdpSocket = sock.into();
                return UdpSocket::from_std(std_sock);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("no free reflector port")))
}

/// This computer's own interface addresses, refreshed when an unknown source shows up (at most
/// every couple of seconds), so announcements from other devices can be told apart.
#[derive(Debug, Default)]
pub struct LocalAddrs {
    addrs: HashSet<IpAddr>,
    refreshed: Option<Instant>,
}

impl LocalAddrs {
    /// How often an unknown address may read the interfaces again.
    const MIN_REFRESH: Duration = Duration::from_secs(2);
    /// How long a known address is trusted before the interfaces are read again: one this
    /// computer gave up may by then belong to another device on the network.
    const MAX_AGE: Duration = Duration::from_secs(5);

    pub fn with_addrs(addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        Self {
            addrs: addrs.into_iter().collect(),
            refreshed: Some(Instant::now()),
        }
    }

    fn refresh(&mut self, now: Instant) {
        let mut addrs: HashSet<IpAddr> = HashSet::new();
        addrs.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
        for iface in netdev::get_interfaces() {
            for v4 in &iface.ipv4 {
                addrs.insert(IpAddr::V4(v4.addr()));
            }
        }
        self.addrs = addrs;
        self.refreshed = Some(now);
    }

    /// Whether `ip` belongs to this computer. The list is read again when it is older than a few
    /// seconds, and for an unknown address when it is older than a couple of seconds.
    pub fn is_local(&mut self, ip: IpAddr, now: Instant) -> bool {
        let age = self.refreshed.map(|t| now.saturating_duration_since(t));
        if self.addrs.contains(&ip) && age.is_some_and(|a| a < Self::MAX_AGE) {
            return true;
        }
        if age.is_none_or(|a| a >= Self::MIN_REFRESH) {
            self.refresh(now);
        }
        self.addrs.contains(&ip)
    }
}

/// Whether an announcement received on a discovery group from `from` came from a program on
/// this computer and should be forwarded into the virtual LAN. Rejects other devices on the home
/// network, anything already on a virtual LAN (a program bound to one LAN's interface reaches it
/// through that LAN's TUN), and deliveries from gizlet-lan processes (sent from
/// [`reflector_port`]).
pub fn should_forward_announcement(from: SocketAddr, local: &mut LocalAddrs, now: Instant) -> bool {
    let IpAddr::V4(v4) = from.ip() else {
        return false;
    };
    if is_virtual_lan_addr(v4) || is_reflector_port(from.port()) {
        return false;
    }
    local.is_local(from.ip(), now)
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
    /// `local_lan_ip` is this side's address on the virtual LAN (`10.199.n.x`): forwarded
    /// announcements carry it as their source so peers connect back over the LAN.
    pub fn start(local_lan_ip: Ipv4Addr, tunnel_tx: mpsc::Sender<Bytes>) -> Self {
        let echo = Arc::new(Mutex::new(EchoGuard::default()));
        let local = Arc::new(Mutex::new(LocalAddrs::default()));
        let mut tasks = Vec::new();

        // Sender socket for local delivery of announcements received from the virtual LAN.
        let inject_sock = bind_inject_socket(LanNet::containing(local_lan_ip))
            .map_err(|e| warn!("could not bind discovery delivery socket: {e}"))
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
                    let local = local.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut buf = [0u8; 1500];
                        loop {
                            match sock.recv_from(&mut buf).await {
                                Ok((n, from)) => {
                                    if n == 0 || n > 1100 {
                                        continue;
                                    }
                                    let payload = &buf[..n];
                                    if !should_forward_announcement(
                                        from,
                                        &mut *local.lock().await,
                                        Instant::now(),
                                    ) {
                                        continue;
                                    }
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

    /// Deliver a discovery multicast packet received from a remote peer to programs on this
    /// computer (TTL 0: it never reaches the home network).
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
    fn local_addresses_expire() {
        // 192.0.2.77 (TEST-NET-1) is on no interface of the computer running the test.
        let gone = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        let start = Instant::now();
        let mut local = LocalAddrs::with_addrs([gone]);
        assert!(local.is_local(gone, start + Duration::from_secs(1)));
        // Once the list is old, the address must be on an interface again to count.
        assert!(!local.is_local(gone, start + LocalAddrs::MAX_AGE + Duration::from_secs(1)));
        assert!(local.is_local(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            start + LocalAddrs::MAX_AGE + Duration::from_secs(2)
        ));
    }

    #[test]
    fn direct_reachability_filters_virtual_and_loopback_and_classifies_lan_only() {
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:51821".parse().unwrap(),
            "10.199.0.1:51821".parse().unwrap(),
            "10.199.1.1:51822".parse().unwrap(),
            "10.199.255.1:51822".parse().unwrap(),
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
    fn only_announcements_from_programs_on_this_computer_are_forwarded() {
        let now = Instant::now();
        let mut local = LocalAddrs::with_addrs([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23)),
            IpAddr::V4(Ipv4Addr::new(10, 199, 1, 1)),
        ]);
        // A game on this computer announcing on the home network interface.
        assert!(should_forward_announcement(
            "192.168.1.23:54000".parse().unwrap(),
            &mut local,
            now
        ));
        // Another device on the home network.
        assert!(!should_forward_announcement(
            "192.168.1.40:54000".parse().unwrap(),
            &mut local,
            now
        ));
        // Another LAN's announcement, delivered here by that LAN's gizlet-lan process.
        assert!(!should_forward_announcement(
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23)),
                reflector_port(LanNet::new(2))
            ),
            &mut local,
            now
        ));
        // A program that bound one LAN's interface reaches that LAN through its TUN.
        assert!(!should_forward_announcement(
            "10.199.1.1:54000".parse().unwrap(),
            &mut local,
            now
        ));
        assert!(!should_forward_announcement(
            "[::1]:54000".parse().unwrap(),
            &mut local,
            now
        ));
        assert_eq!(reflector_port(LanNet::new(0)), 31800);
        assert_eq!(reflector_port(LanNet::new(255)), 32055);
    }

    #[tokio::test]
    async fn deliveries_always_come_from_the_reflector_range() {
        let net = LanNet::new(9);
        // Another program holds this LAN's preferred port.
        let squatter = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, reflector_port(net)));
        let sock = bind_inject_socket(Some(net)).unwrap();
        let port = sock.local_addr().unwrap().port();
        assert!(
            is_reflector_port(port),
            "delivery port {port} outside the range"
        );
        if squatter.is_ok() {
            assert_ne!(port, reflector_port(net));
        }
        // Whatever port it got, other hosts refuse to forward its deliveries.
        let mut local = LocalAddrs::with_addrs([IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23))]);
        assert!(!should_forward_announcement(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 23)), port),
            &mut local,
            Instant::now()
        ));
    }

    #[test]
    fn echo_guard_suppresses_recent_reflected_packets() {
        let mut g = EchoGuard::default();
        assert!(!g.is_echo(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"hello"));
        g.record_outbound(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"hello");
        assert!(g.is_echo(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"hello"));
        assert!(!g.is_echo(MINECRAFT_LAN_ADDR, MINECRAFT_LAN_PORT, b"other"));
    }

    #[test]
    fn public_address_families_filters_private_cgnat_and_canonicalizes_mapped_v6() {
        let lan_and_cgnat = PublicAddressFamilies::from_addr_strs([
            "127.0.0.1:51821",
            "10.199.1.1:51821",
            "192.168.1.18:51821",
            "172.20.10.2:52322",
            "100.64.12.34:52322",
            "[fe80::1]:51821",
            "[fd00::1]:51821",
            "203.0.113.10:0",
            "not-an-addr",
        ]);
        assert!(lan_and_cgnat.is_empty());
        assert_eq!(lan_and_cgnat.label(), "none");

        let v4_mapped = PublicAddressFamilies::from_addr_strs([
            "[::ffff:203.0.113.10]:51821",
            "192.168.1.18:51821",
        ]);
        assert_eq!(
            v4_mapped,
            PublicAddressFamilies {
                ipv4: true,
                ipv6: false
            }
        );
        assert_eq!(v4_mapped.label(), "ipv4");

        let v6_only =
            PublicAddressFamilies::from_addr_strs(["[2409:8900::42]:52322", "172.20.10.2:52322"]);
        assert_eq!(
            v6_only,
            PublicAddressFamilies {
                ipv4: false,
                ipv6: true
            }
        );
        assert_eq!(v6_only.label(), "ipv6");

        let dual =
            PublicAddressFamilies::from_addr_strs(["[2409:8900::42]:52322", "203.0.113.10:51821"]);
        assert_eq!(
            dual,
            PublicAddressFamilies {
                ipv4: true,
                ipv6: true
            }
        );
        assert_eq!(dual.label(), "ipv4+ipv6");
    }

    #[test]
    fn diagnose_mismatch_truth_table_all_16_combinations() {
        let all = [
            PublicAddressFamilies {
                ipv4: false,
                ipv6: false,
            },
            PublicAddressFamilies {
                ipv4: true,
                ipv6: false,
            },
            PublicAddressFamilies {
                ipv4: false,
                ipv6: true,
            },
            PublicAddressFamilies {
                ipv4: true,
                ipv6: true,
            },
        ];
        for local in all {
            for remote in all {
                let got = local.diagnose_mismatch(remote);
                let expected_mismatch = (local.ipv4 && !local.ipv6 && !remote.ipv4 && remote.ipv6)
                    || (!local.ipv4 && local.ipv6 && remote.ipv4 && !remote.ipv6);
                assert_eq!(
                    got.is_some(),
                    expected_mismatch,
                    "local={local:?} remote={remote:?}"
                );
                if let Some(m) = got {
                    assert_eq!(m.code(), ERR_ADDRESS_FAMILY_MISMATCH);
                    assert_eq!(m.local, local);
                    assert_eq!(m.remote, remote);
                }
            }
        }

        let host_v4_only = DirectReachability::from_addrs(
            &[
                "203.0.113.10:51821".parse().unwrap(),
                "192.168.1.18:51821".parse().unwrap(),
            ],
            &[],
        );
        let peer_v6_only = vec![
            "[2409:8900::42]:52322".to_string(),
            "172.20.10.2:52322".to_string(),
        ];
        let mismatch = host_v4_only
            .diagnose_peer_addrs(&peer_v6_only)
            .expect("v4 host vs v6 peer must diagnose mismatch");
        assert_eq!(mismatch.code(), ERR_ADDRESS_FAMILY_MISMATCH);
        assert_eq!(
            mismatch.detail("host", "peer"),
            "public address family mismatch (host ipv4 only, peer ipv6 only)"
        );

        // Private-only peer must not trigger a false mismatch.
        assert_eq!(
            host_v4_only.diagnose_peer_addrs(&["192.168.1.40:52322".to_string()]),
            None
        );

        // LAN-only host must not trigger mismatch (covered by lan_only banner).
        let lan_only_host =
            DirectReachability::from_addrs(&["192.168.1.18:51821".parse().unwrap()], &[]);
        assert_eq!(lan_only_host.diagnose_peer_addrs(&peer_v6_only), None);
    }
}
