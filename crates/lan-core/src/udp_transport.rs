//! Shared UDP transport for Iroh 1.x that multiplexes QUIC, RFC 5389 STUN probes,
//! and zero-relay UDP hole-punch packets on the exact same bound UDP socket(s).
//!
//! Wire format on UDP is 100% standard QUIC datagrams (interoperable with plain
//! `IpTransport` peers running `gizlet-lan` 0.2.x). Non-QUIC packets are demuxed
//! in [`CustomEndpoint::poll_recv`] per RFC 7983 (first byte top two bits `00`).

use std::collections::HashMap;
use std::io::{self, ErrorKind, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh_base::{CustomAddr, EndpointAddr, TransportAddr};
use n0_watcher::Watcher as _;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tracing::debug;

use crate::discovery::local_socket_addrs;
use crate::stun::{
    PUNCH_MAGIC, build_binding_request, canonicalize_socket_addr, is_punch_packet, is_stun_packet,
    is_usable_public_addr, parse_binding_response, random_txid, select_probe_targets,
};

/// Private Iroh custom transport ID for `gizlet-lan`'s shared UDP socket (`"GZUD"`).
pub const UDP_TRANSPORT_ID: u64 = 0x475A_5544;

const STUN_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(400);
const STUN_SECOND_FAMILY_GRACE: Duration = Duration::from_millis(500);
const UDP_SOCKET_BUF_BYTES: usize = 1024 * 1024;

type StunWaiters = Arc<StdMutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>>;

/// Encodes a canonical IPv4/IPv6 [`SocketAddr`] as a [`CustomAddr`] for [`UdpPunchTransport`].
pub fn encode_custom_addr(addr: SocketAddr) -> CustomAddr {
    match canonicalize_socket_addr(addr) {
        SocketAddr::V4(v4) => {
            let mut bytes = [0u8; 7];
            bytes[0] = 4;
            bytes[1..5].copy_from_slice(&v4.ip().octets());
            bytes[5..7].copy_from_slice(&v4.port().to_be_bytes());
            CustomAddr::from_parts(UDP_TRANSPORT_ID, &bytes)
        }
        SocketAddr::V6(v6) => {
            let mut bytes = [0u8; 19];
            bytes[0] = 6;
            bytes[1..17].copy_from_slice(&v6.ip().octets());
            bytes[17..19].copy_from_slice(&v6.port().to_be_bytes());
            CustomAddr::from_parts(UDP_TRANSPORT_ID, &bytes)
        }
    }
}

/// Decodes a [`CustomAddr`] produced by [`encode_custom_addr`] back into a [`SocketAddr`].
pub fn decode_custom_addr(addr: &CustomAddr) -> Option<SocketAddr> {
    if addr.id() != UDP_TRANSPORT_ID {
        return None;
    }
    let b = addr.data();
    match b.first().copied() {
        Some(4) if b.len() == 7 => {
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            let port = u16::from_be_bytes([b[5], b[6]]);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        Some(6) if b.len() == 19 => {
            let octets: [u8; 16] = b[1..17].try_into().ok()?;
            let port = u16::from_be_bytes([b[17], b[18]]);
            Some(canonicalize_socket_addr(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                0,
            ))))
        }
        _ => None,
    }
}

/// Extracts a [`SocketAddr`] from either [`TransportAddr::Ip`] or our [`UDP_TRANSPORT_ID`] custom addr.
pub fn extract_socket_addr(addr: &TransportAddr) -> Option<SocketAddr> {
    match addr {
        TransportAddr::Ip(sa) => Some(canonicalize_socket_addr(*sa)),
        TransportAddr::Custom(c) => decode_custom_addr(c),
        _ => None,
    }
}

/// Converts every IP or `UDP_TRANSPORT_ID` address in `addr` into [`TransportAddr::Custom`]
/// so an endpoint configured with [`UdpPunchTransport`] can dial it directly.
pub fn to_punch_endpoint_addr(addr: &EndpointAddr) -> EndpointAddr {
    let custom_addrs: Vec<TransportAddr> = addr
        .addrs
        .iter()
        .filter_map(extract_socket_addr)
        .map(|sa| TransportAddr::Custom(encode_custom_addr(sa)))
        .collect();
    EndpointAddr::from_parts(addr.id, custom_addrs)
}

#[derive(Debug)]
pub struct UdpPunchTransport {
    v4: Arc<UdpSocket>,
    v6: Option<Arc<UdpSocket>>,
    v4_local: SocketAddr,
    v6_local: Option<SocketAddr>,
    local_addrs: n0_watcher::Watchable<Vec<CustomAddr>>,
    stun_waiters: StunWaiters,
}

impl UdpPunchTransport {
    /// Binds the IPv4 UDP socket (on `bind_port` or ephemeral port 0) and best-effort
    /// binds a separate `IPV6_V6ONLY` IPv6 UDP socket.
    pub fn bind(bind_port: Option<u16>) -> io::Result<Arc<Self>> {
        let req_port = bind_port.unwrap_or(0);
        let v4 = Arc::new(bind_udp_v4(req_port)?);
        let v4_local = v4.local_addr()?;
        let v4_port = v4_local.port();

        let v6 = bind_udp_v6(v4_port)
            .or_else(|_| bind_udp_v6(0))
            .ok()
            .map(Arc::new);
        let v6_local = v6.as_ref().and_then(|s| s.local_addr().ok());

        let initial_custom = build_watch_addrs(v4_port, v6_local.map(|a| a.port()), &[]);
        Ok(Arc::new(Self {
            v4,
            v6,
            v4_local,
            v6_local,
            local_addrs: n0_watcher::Watchable::new(initial_custom),
            stun_waiters: Arc::new(StdMutex::new(HashMap::new())),
        }))
    }

    pub fn v4_port(&self) -> u16 {
        self.v4_local.port()
    }

    pub fn v6_port(&self) -> Option<u16> {
        self.v6_local.map(|a| a.port())
    }

    /// Returns the currently advertised custom transport addresses (including loopback for local tests).
    pub fn current_addrs(&self) -> Vec<TransportAddr> {
        self.local_addrs
            .watch()
            .get()
            .into_iter()
            .map(TransportAddr::Custom)
            .collect()
    }

    /// Re-enumerates local non-virtual interface addresses and updates the Iroh local address watcher.
    /// Returns the non-loopback local interface [`SocketAddr`]s (for [`crate::discovery::DirectReachability`]).
    pub fn refresh_local_addrs(&self, extra_public: &[SocketAddr]) -> Vec<SocketAddr> {
        let v4_port = self.v4_port();
        let v6_port = self.v6_port();
        let ifaces = local_socket_addrs(v4_port, v6_port);
        let watched = build_watch_addrs(v4_port, v6_port, extra_public);
        let _ = self.local_addrs.set(watched);
        ifaces
    }

    /// Sends one tiny 8-byte UDP hole-punch packet (`\0GZPUNCH`) from the exact same bound
    /// UDP socket used by Iroh QUIC.
    pub async fn send_punch(&self, dst: SocketAddr) -> io::Result<()> {
        let dst = canonicalize_socket_addr(dst);
        match dst {
            SocketAddr::V4(_) => {
                self.v4.send_to(&PUNCH_MAGIC, dst).await?;
                Ok(())
            }
            SocketAddr::V6(_) => {
                if let Some(v6) = &self.v6 {
                    v6.send_to(&PUNCH_MAGIC, dst).await?;
                }
                Ok(())
            }
        }
    }

    /// Races RFC 5389 STUN Binding Requests in parallel over the exact same bound UDP socket(s)
    /// used by Iroh QUIC. Must be called after `Endpoint::builder(...).bind().await` has started
    /// polling [`CustomEndpoint::poll_recv`].
    ///
    /// Returns at most one discovered public IPv4 address and one discovered global IPv6 address.
    pub async fn probe_stun(&self, servers: &[String], timeout: Duration) -> Vec<SocketAddr> {
        if servers.is_empty() || timeout.is_zero() {
            return Vec::new();
        }
        let deadline = Instant::now() + timeout;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<SocketAddr>(16);

        let mut tasks = Vec::new();
        for server in servers {
            let server = server.clone();
            let v4 = self.v4.clone();
            let v6 = self.v6.clone();
            let waiters = self.stun_waiters.clone();
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                probe_server(&server, v4, v6, waiters, deadline, tx).await;
            }));
        }
        drop(tx);

        let mut found_v4: Option<SocketAddr> = None;
        let mut found_v6: Option<SocketAddr> = None;
        let mut grace_deadline: Option<Instant> = None;

        loop {
            let eff_deadline = match grace_deadline {
                Some(g) => g.min(deadline),
                None => deadline,
            };
            let remaining = eff_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(addr)) => {
                    let canonical = canonicalize_socket_addr(addr);
                    if !is_usable_public_addr(canonical) {
                        continue;
                    }
                    match canonical {
                        SocketAddr::V4(_) if found_v4.is_none() => {
                            found_v4 = Some(canonical);
                            if self.v6.is_none() || found_v6.is_some() {
                                break;
                            }
                            grace_deadline = Some(Instant::now() + STUN_SECOND_FAMILY_GRACE);
                        }
                        SocketAddr::V6(_) if found_v6.is_none() => {
                            found_v6 = Some(canonical);
                            if found_v4.is_some() {
                                break;
                            }
                            grace_deadline = Some(Instant::now() + STUN_SECOND_FAMILY_GRACE);
                        }
                        _ => {}
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }

        for t in tasks {
            t.abort();
        }

        let mut out = Vec::new();
        if let Some(a) = found_v6 {
            out.push(a);
        }
        if let Some(a) = found_v4 {
            out.push(a);
        }
        out
    }
}

struct WaiterGuard {
    waiters: StunWaiters,
    txid: [u8; 12],
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.waiters.lock() {
            map.remove(&self.txid);
        }
    }
}

async fn probe_server(
    server: &str,
    v4: Arc<UdpSocket>,
    v6: Option<Arc<UdpSocket>>,
    waiters: StunWaiters,
    deadline: Instant,
    results: tokio::sync::mpsc::Sender<SocketAddr>,
) {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return;
    }
    let resolved = match tokio::time::timeout(rem, tokio::net::lookup_host(server)).await {
        Ok(Ok(iter)) => select_probe_targets(iter.collect()),
        _ => return,
    };
    probe_resolved_targets(resolved, v4, v6, waiters, deadline, results).await;
}

/// Probes resolved IPv4 and IPv6 STUN targets concurrently per server so a blackholed
/// or slow IPv4 target never stalls IPv6 discovery behind IPv4 retransmission timeouts.
async fn probe_resolved_targets(
    resolved: Vec<SocketAddr>,
    v4: Arc<UdpSocket>,
    v6: Option<Arc<UdpSocket>>,
    waiters: StunWaiters,
    deadline: Instant,
    results: tokio::sync::mpsc::Sender<SocketAddr>,
) {
    let (v4_targets, v6_targets): (Vec<SocketAddr>, Vec<SocketAddr>) =
        resolved.into_iter().partition(SocketAddr::is_ipv4);
    tokio::join!(
        probe_family(Some(v4), &v4_targets, &waiters, deadline, &results),
        probe_family(v6, &v6_targets, &waiters, deadline, &results),
    );
}

async fn probe_family(
    sock: Option<Arc<UdpSocket>>,
    targets: &[SocketAddr],
    waiters: &StunWaiters,
    deadline: Instant,
    results: &tokio::sync::mpsc::Sender<SocketAddr>,
) {
    let Some(sock) = sock else {
        return;
    };
    for &target in targets {
        if let Some(mapped) = probe_target(sock.clone(), target, waiters, deadline).await {
            let _ = results.send(mapped).await;
            break;
        }
    }
}

async fn probe_target(
    sock: Arc<UdpSocket>,
    target: SocketAddr,
    waiters: &StunWaiters,
    deadline: Instant,
) -> Option<SocketAddr> {
    let txid = random_txid();
    let req = build_binding_request(txid);
    let (tx, mut rx) = oneshot::channel();
    {
        let mut map = waiters.lock().ok()?;
        map.insert(txid, tx);
    }
    let _guard = WaiterGuard {
        waiters: waiters.clone(),
        txid,
    };

    for _attempt in 0..3 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let Err(err) = sock.send_to(&req, target).await {
            if is_hard_send_error(&err) {
                return None;
            }
            continue;
        }
        let step_deadline = (now + STUN_RETRANSMIT_INTERVAL).min(deadline);
        let wait = step_deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            break;
        }
        match tokio::time::timeout(wait, &mut rx).await {
            Ok(Ok(mapped)) => return Some(mapped),
            Ok(Err(_)) => return None,
            Err(_) => continue,
        }
    }
    None
}

fn build_watch_addrs(
    v4_port: u16,
    v6_port: Option<u16>,
    extra_public: &[SocketAddr],
) -> Vec<CustomAddr> {
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for sa in extra_public
        .iter()
        .copied()
        .chain(local_socket_addrs(v4_port, v6_port))
    {
        let sa = canonicalize_socket_addr(sa);
        if !addrs.contains(&sa) {
            addrs.push(sa);
        }
    }
    // Keep loopback in Iroh's watched local addrs so standalone loopback tests using
    // `HostHandle::endpoint_addr()` work out of the box; `DirectReachability::from_addrs`
    // strips loopback before reporting to gizlet.io.
    let lo4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, v4_port));
    if !addrs.contains(&lo4) {
        addrs.push(lo4);
    }
    if let Some(p6) = v6_port {
        let lo6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, p6, 0, 0));
        if !addrs.contains(&lo6) {
            addrs.push(lo6);
        }
    }
    addrs.into_iter().map(encode_custom_addr).collect()
}

fn bind_udp_v4(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

fn bind_udp_v6(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::PermissionDenied
    )
}

fn is_hard_send_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::PermissionDenied
    )
}

#[derive(Debug, Clone)]
struct UdpPunchSender {
    v4: Arc<UdpSocket>,
    v6: Option<Arc<UdpSocket>>,
}

impl CustomSender for UdpPunchSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        match decode_custom_addr(addr) {
            Some(SocketAddr::V4(_)) => true,
            Some(SocketAddr::V6(_)) => self.v6.is_some(),
            None => false,
        }
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(target) = decode_custom_addr(dst) else {
            return Poll::Ready(Ok(()));
        };
        let sock = match target {
            SocketAddr::V4(_) => &self.v4,
            SocketAddr::V6(_) => match &self.v6 {
                Some(s) => s,
                None => return Poll::Ready(Ok(())),
            },
        };
        let seg = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(seg) {
            match sock.poll_send_to(cx, chunk, target) {
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if is_transient_udp_error(&err) => {
                    debug!(%target, %err, "ignoring transient UDP send error");
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
struct UdpPunchEndpoint {
    v4: Arc<UdpSocket>,
    v6: Option<Arc<UdpSocket>>,
    v4_local: CustomAddr,
    v6_local: Option<CustomAddr>,
    local_addrs: n0_watcher::Watchable<Vec<CustomAddr>>,
    stun_waiters: StunWaiters,
    poll_turn: usize,
}

impl CustomTransport for UdpPunchTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        Ok(Box::new(UdpPunchEndpoint {
            v4: self.v4.clone(),
            v6: self.v6.clone(),
            v4_local: encode_custom_addr(self.v4_local),
            v6_local: self.v6_local.map(encode_custom_addr),
            local_addrs: self.local_addrs.clone(),
            stun_waiters: self.stun_waiters.clone(),
            poll_turn: 0,
        }))
    }
}

struct RecvBatch<'a, 'b> {
    bufs: &'a mut [IoSliceMut<'b>],
    metas: &'a mut [noq_udp::RecvMeta],
    recv_infos: &'a mut [RecvInfo],
    count: usize,
}

impl UdpPunchEndpoint {
    fn poll_socket(
        &self,
        sock: &UdpSocket,
        local_custom: &CustomAddr,
        cx: &mut Context<'_>,
        batch: &mut RecvBatch<'_, '_>,
    ) -> Poll<io::Result<()>> {
        while batch.count < batch.bufs.len() {
            let mut rb = ReadBuf::new(&mut batch.bufs[batch.count]);
            match sock.poll_recv_from(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(from)) => {
                    let pkt = rb.filled();
                    if pkt.is_empty() {
                        continue;
                    }
                    if is_stun_packet(pkt) {
                        if let Ok(txid) = <[u8; 12]>::try_from(&pkt[8..20])
                            && let Some(mapped) = parse_binding_response(pkt, &txid)
                            && let Ok(mut map) = self.stun_waiters.lock()
                            && let Some(waiter) = map.remove(&txid)
                        {
                            let _ = waiter.send(mapped);
                        }
                        continue;
                    }
                    if is_punch_packet(pkt) {
                        continue;
                    }
                    let n = pkt.len();
                    let from = canonicalize_socket_addr(from);
                    let meta = &mut batch.metas[batch.count];
                    meta.addr = match from.ip() {
                        IpAddr::V4(ip4) => {
                            SocketAddr::new(IpAddr::V6(ip4.to_ipv6_mapped()), from.port())
                        }
                        IpAddr::V6(_) => from,
                    };
                    meta.len = n;
                    meta.stride = n;
                    meta.ecn = None;
                    meta.dst_ip = None;
                    batch.recv_infos[batch.count] =
                        RecvInfo::new(encode_custom_addr(from), Some(local_custom.clone()));
                    batch.count += 1;
                }
                Poll::Ready(Err(err)) if is_transient_udp_error(&err) => {
                    debug!(%err, "ignoring transient UDP recv error");
                    continue;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl CustomEndpoint for UdpPunchEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.local_addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(UdpPunchSender {
            v4: self.v4.clone(),
            v6: self.v6.clone(),
        })
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        NonZeroUsize::MIN
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(bufs.len(), metas.len(), "non matching bufs & metas");
        assert_eq!(
            bufs.len(),
            recv_infos.len(),
            "non matching bufs & recv_infos"
        );
        if bufs.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut batch = RecvBatch {
            bufs,
            metas,
            recv_infos,
            count: 0,
        };
        let v6_first = self.v6.is_some() && (self.poll_turn & 1) == 1;
        self.poll_turn = self.poll_turn.wrapping_add(1);

        let mut first_err = None;
        for step in 0..2 {
            let poll_v6 = (step == 0) == v6_first;
            if poll_v6 {
                if let (Some(v6), Some(v6_local)) = (&self.v6, &self.v6_local)
                    && let Poll::Ready(Err(err)) = self.poll_socket(v6, v6_local, cx, &mut batch)
                {
                    first_err.get_or_insert(err);
                }
            } else if let Poll::Ready(Err(err)) =
                self.poll_socket(&self.v4, &self.v4_local, cx, &mut batch)
            {
                first_err.get_or_insert(err);
            }
            if batch.count >= batch.bufs.len() {
                break;
            }
        }

        if batch.count > 0 {
            Poll::Ready(Ok(batch.count))
        } else if let Some(err) = first_err {
            Poll::Ready(Err(err))
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::endpoint::presets;
    use iroh::{Endpoint, RelayMode};

    const TEST_ALPN: &[u8] = b"gizlet-lan-udp-test/1";

    #[test]
    fn custom_addr_roundtrips_ipv4_and_ipv6() {
        let v4: SocketAddr = "203.0.113.5:51821".parse().unwrap();
        assert_eq!(decode_custom_addr(&encode_custom_addr(v4)), Some(v4));

        let v6: SocketAddr = "[240e:390::42]:51821".parse().unwrap();
        assert_eq!(decode_custom_addr(&encode_custom_addr(v6)), Some(v6));

        let mapped_v6: SocketAddr = "[::ffff:203.0.113.5]:51821".parse().unwrap();
        assert_eq!(decode_custom_addr(&encode_custom_addr(mapped_v6)), Some(v4));
    }

    #[tokio::test]
    async fn same_socket_stun_punch_and_ip_transport_interop() {
        crate::init_crypto();

        // 1. Spawn a local mock STUN server replying with a synthetic public IPv4 endpoint.
        let mock_stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = mock_stun.local_addr().unwrap();
        let expected_public: SocketAddr = "203.0.113.77:54321".parse().unwrap();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, from)) = mock_stun.recv_from(&mut buf).await
                && n >= 20
                && is_stun_packet(&buf[..n])
            {
                let txid: [u8; 12] = buf[8..20].try_into().unwrap();
                let resp = crate::stun::build_binding_response(txid, expected_public);
                let _ = mock_stun.send_to(&resp, from).await;
            }
        });

        // 2. Bind server endpoint using UdpPunchTransport.
        let server_transport = UdpPunchTransport::bind(None).unwrap();
        let server_port = server_transport.v4_port();
        let server_ep = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .relay_mode(RelayMode::Disabled)
            .add_custom_transport(server_transport.clone())
            .alpns(vec![TEST_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();

        // 3. Probe STUN through the live Iroh UDP socket!
        let discovered = server_transport
            .probe_stun(&[stun_addr.to_string()], Duration::from_secs(2))
            .await;
        assert_eq!(discovered, vec![expected_public]);
        let _ = stun_task.await;

        // 4. Send a punch packet to the server's own socket and verify QUIC is completely unaffected.
        let lo_server: SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
        server_transport.send_punch(lo_server).await.unwrap();

        // 5. Connect from a legacy plain IpTransport client (simulating gizlet-lan v0.2.x) to our
        //    UdpPunchTransport server -> proves 100% wire compatibility!
        let accept_ep = server_ep.clone();
        let accept_task = tokio::spawn(async move {
            let inc = accept_ep.accept().await.unwrap();
            let conn = inc.await.unwrap();
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let data = r.read_to_end(64).await.unwrap();
            s.write_all(&data).await.unwrap();
            s.finish().unwrap();
            conn.closed().await;
        });

        let legacy_client = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let legacy_target =
            EndpointAddr::from_parts(server_ep.id(), [TransportAddr::Ip(lo_server)]);
        let conn = legacy_client
            .connect(legacy_target, TEST_ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"wire-compat-ok").await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(64).await.unwrap();
        assert_eq!(echoed, b"wire-compat-ok");
        conn.close(0u32.into(), b"done");

        let _ = tokio::time::timeout(Duration::from_secs(2), accept_task).await;
        legacy_client.close().await;
        server_ep.close().await;
    }

    #[tokio::test]
    async fn probe_resolved_targets_runs_ipv6_concurrently_with_blackholed_ipv4() {
        crate::init_crypto();

        let transport = UdpPunchTransport::bind(None).unwrap();
        let Some(v6_sock) = transport.v6.clone() else {
            return;
        };
        let Ok(mock_stun_v6) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let stun_v6_addr = mock_stun_v6.local_addr().unwrap();

        // Bind a silent IPv4 UDP socket that never replies to STUN packets.
        let blackhole_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_v4_addr = blackhole_v4.local_addr().unwrap();

        let expected_v6: SocketAddr = "[240e:390::42]:54321".parse().unwrap();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, from)) = mock_stun_v6.recv_from(&mut buf).await
                && n >= 20
                && is_stun_packet(&buf[..n])
            {
                let txid: [u8; 12] = buf[8..20].try_into().unwrap();
                let resp = crate::stun::build_binding_response(txid, expected_v6);
                let _ = mock_stun_v6.send_to(&resp, from).await;
            }
        });

        let ep = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .relay_mode(RelayMode::Disabled)
            .add_custom_transport(transport.clone())
            .bind()
            .await
            .unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let deadline = Instant::now() + Duration::from_secs(2);
        let probe_task = tokio::spawn(probe_resolved_targets(
            vec![blackhole_v4_addr, stun_v6_addr],
            transport.v4.clone(),
            Some(v6_sock),
            transport.stun_waiters.clone(),
            deadline,
            tx,
        ));

        // Must complete well before sequential IPv4 timeouts (3 * 400ms = 1200ms)
        // would even start probing IPv6, with headroom for loaded CI runners.
        let got = tokio::time::timeout(Duration::from_millis(800), rx.recv())
            .await
            .expect("IPv6 STUN probe must not be blocked behind blackholed IPv4 target");
        assert_eq!(got, Some(expected_v6));

        probe_task.abort();
        let _ = stun_task.await;
        drop(blackhole_v4);
        ep.close().await;
    }
}
