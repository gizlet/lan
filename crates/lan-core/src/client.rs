//! Star-topology Client runtime: single O(1) direct Iroh connection (`RelayMode::Disabled`),
//! zero-fragmentation MTU 1150 TUN, built-in shared-gateway TCP 80 ingress filter,
//! macOS broadcast->unicast rewrite, discovery reflector, and exponential-backoff auto-reconnect.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, TransportAddr};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use tracing::{debug, info, warn};

use crate::api::GizletApi;
use crate::discovery::{
    DirectReachability, DiscoveryReflector, PublicAddressFamilies, is_global_v6, is_public_v4,
    is_valid_direct_addr,
};
use crate::ipv4::{
    is_discovery_multicast, is_lan_broadcast, parse_ipv4, rewrite_dst_ipv4,
    should_drop_shared_ingress, transport_ports,
};
use crate::protocol::{
    ALPN, ClientMsg, LAN_MTU, LanNet, PeerInfo, ServerMsg, read_frame, sanitize_hostname,
    valid_lan_key, write_frame,
};
use crate::stun;
use crate::tun::{TunConfig, TunDevice};
use crate::udp_transport::{
    UdpPunchTransport, encode_custom_addr, extract_socket_addr, to_punch_endpoint_addr,
};

const RECONNECT_BACKOFF_SECS: [u64; 4] = [2, 5, 15, 30];
const INITIAL_STUN_TIMEOUT: Duration = Duration::from_millis(1500);
const REFRESH_STUN_TIMEOUT: Duration = Duration::from_secs(2);
const STUN_REFRESH_INTERVAL: Duration = Duration::from_secs(25);
const PEER_REPORT_INTERVAL: Duration = Duration::from_secs(45);
const DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_DIAL_ATTEMPTS: usize = 2;
const DIAL_PUNCH_INTERVAL: Duration = Duration::from_millis(1500);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("iroh error: {0}")]
    Iroh(String),
    #[error("{0}")]
    Api(#[from] crate::api::ApiError),
    #[error("tun error: {0}")]
    Tun(#[from] std::io::Error),
    #[error("not connected")]
    NotConnected,
    #[error("ping timed out")]
    PingTimeout,
}

impl ClientError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Api(err) => err.error_code(),
            Self::Tun(_) => "tun_failed",
            Self::Iroh(_) => "direct_dial_failed",
            Self::NotConnected | Self::PingTimeout => "disconnected",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientControlPlane {
    pub api: GizletApi,
    pub token: String,
}

#[derive(Debug, Clone)]
pub struct DirectDialTarget {
    pub addr: EndpointAddr,
    pub ticket: String,
    pub gateway_name: String,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub gateway_id: String,
    pub hostname: String,
    pub lan_key: Option<String>,
    pub wintun_path: Option<PathBuf>,
    pub control_plane: Option<ClientControlPlane>,
    pub stun_servers: Option<Vec<String>>,
    pub direct_override: Option<DirectDialTarget>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientSnapshot {
    /// `"connecting" | "connected" | "reconnecting" | "kicked" | "disconnected"`
    pub state: String,
    pub gateway_id: String,
    pub gateway_name: String,
    pub ipv4: String,
    pub gw_ipv4: String,
    pub mtu: u16,
    pub shared: bool,
    pub path: String,
    pub rtt_ms: Option<u32>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub last_error: Option<String>,
    pub peers: Vec<PeerInfo>,
    #[serde(default)]
    pub public_addrs: Vec<String>,
}

struct PingRequest {
    reply: oneshot::Sender<Result<u32, ClientError>>,
}

pub struct ClientHandle {
    shutdown_tx: watch::Sender<bool>,
    snapshot_rx: watch::Receiver<ClientSnapshot>,
    ping_tx: mpsc::Sender<PingRequest>,
    task: tokio::task::JoinHandle<()>,
}

impl ClientHandle {
    pub fn snapshot(&self) -> ClientSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<ClientSnapshot> {
        self.snapshot_rx.clone()
    }

    pub async fn ping(&self) -> Result<u32, ClientError> {
        let (tx, rx) = oneshot::channel();
        self.ping_tx
            .send(PingRequest { reply: tx })
            .await
            .map_err(|_| ClientError::NotConnected)?;
        rx.await.map_err(|_| ClientError::NotConnected)?
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }
}

pub async fn start_client(
    cfg: ClientConfig,
    tun_override: Option<TunDevice>,
) -> Result<ClientHandle, ClientError> {
    crate::init_crypto();

    let init = ClientSnapshot {
        state: "connecting".into(),
        gateway_id: cfg.gateway_id.clone(),
        mtu: LAN_MTU,
        ..Default::default()
    };
    let (snapshot_tx, snapshot_rx) = watch::channel(init);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ping_tx, ping_rx) = mpsc::channel::<PingRequest>(8);

    let task = tokio::spawn(run_client_loop(
        cfg,
        tun_override,
        shutdown_rx,
        snapshot_tx,
        ping_rx,
    ));

    Ok(ClientHandle {
        shutdown_tx,
        snapshot_rx,
        ping_tx,
        task,
    })
}

struct ClientSocket {
    ep: Endpoint,
    udp: Arc<UdpPunchTransport>,
}

async fn bind_client_endpoint() -> Result<ClientSocket, String> {
    let transport = QuicTransportConfig::builder()
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024)
        .keep_alive_interval(Duration::from_secs(15))
        .build();
    let udp = UdpPunchTransport::bind(None).map_err(|e| format!("bind failed: {e}"))?;
    let ep = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .relay_mode(RelayMode::Disabled)
        .add_custom_transport(udp.clone())
        .transport_config(transport)
        .bind()
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    Ok(ClientSocket { ep, udp })
}

async fn probe_client_addrs(
    udp_transport: &UdpPunchTransport,
    stun_servers: &[String],
    timeout: Duration,
    last_stun: &[SocketAddr],
    snapshot_tx: &watch::Sender<ClientSnapshot>,
) -> (Vec<String>, Vec<SocketAddr>) {
    let probed = if stun_servers.is_empty() {
        Vec::new()
    } else {
        udp_transport.probe_stun(stun_servers, timeout).await
    };
    let stun_addrs = if probed.is_empty() {
        last_stun.to_vec()
    } else {
        probed
    };
    let locals = udp_transport.refresh_local_addrs(&stun_addrs);
    let reach = DirectReachability::from_sources(&locals, &[], &stun_addrs);
    if snapshot_tx.borrow().public_addrs != reach.stun_addrs {
        let mut cur = snapshot_tx.borrow().clone();
        cur.public_addrs = reach.stun_addrs.clone();
        let _ = snapshot_tx.send(cur);
    }
    (reach.direct_addrs, stun_addrs)
}

async fn run_client_loop(
    cfg: ClientConfig,
    mut tun_override: Option<TunDevice>,
    mut shutdown_rx: watch::Receiver<bool>,
    snapshot_tx: watch::Sender<ClientSnapshot>,
    mut ping_rx: mpsc::Receiver<PingRequest>,
) {
    let sock = match bind_client_endpoint().await {
        Ok(sock) => sock,
        Err(reason) => {
            let mut snap = snapshot_tx.borrow().clone();
            snap.state = "disconnected".into();
            snap.error_code = Some("direct_dial_failed".into());
            snap.last_error = Some(reason);
            let _ = snapshot_tx.send(snap);
            return;
        }
    };
    let our_endpoint_id = sock.ep.id().to_string();
    let stun_servers = cfg
        .stun_servers
        .clone()
        .unwrap_or_else(|| stun::configured_servers(cfg.control_plane.is_some()));
    let (init_direct, init_stun) = probe_client_addrs(
        &sock.udp,
        &stun_servers,
        INITIAL_STUN_TIMEOUT,
        &[],
        &snapshot_tx,
    )
    .await;
    let direct_addrs_state = Arc::new(RwLock::new(init_direct));
    let stun_addrs_state = Arc::new(RwLock::new(init_stun));

    // Periodic same-socket STUN keepalive + endpoint reporter while Virtual LAN is active.
    let (reporter_stop_tx, mut reporter_stop_rx) = watch::channel(false);
    let reporter_task = cfg.control_plane.clone().map(|cp| {
        let udp = sock.udp.clone();
        let servers = stun_servers.clone();
        let gw_id = cfg.gateway_id.clone();
        let ep_id = our_endpoint_id.clone();
        let direct_state = direct_addrs_state.clone();
        let stun_state = stun_addrs_state.clone();
        let snap_tx = snapshot_tx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(STUN_REFRESH_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            let mut last_reported_at = Instant::now();
            loop {
                tokio::select! {
                    _ = reporter_stop_rx.changed() => break,
                    _ = tick.tick() => {
                        let prev_stun = stun_state.read().await.clone();
                        let (next_direct, next_stun) = probe_client_addrs(
                            &udp,
                            &servers,
                            REFRESH_STUN_TIMEOUT,
                            &prev_stun,
                            &snap_tx,
                        )
                        .await;
                        *stun_state.write().await = next_stun;
                        let changed = {
                            let mut cur = direct_state.write().await;
                            let diff = *cur != next_direct;
                            if diff {
                                *cur = next_direct.clone();
                            }
                            diff
                        };
                        if !next_direct.is_empty()
                            && (changed || last_reported_at.elapsed() >= PEER_REPORT_INTERVAL)
                        {
                            match cp
                                .api
                                .put_peer_endpoint(&cp.token, &gw_id, &ep_id, &next_direct)
                                .await
                            {
                                Ok(_) => {
                                    last_reported_at = Instant::now();
                                }
                                Err(crate::api::ApiError::Remote {
                                    status: 401 | 403 | 404,
                                    ..
                                }) => {
                                    debug!(gateway_id = %gw_id, "control plane refused periodic peer report; stopping reporter");
                                    break;
                                }
                                Err(e) => {
                                    debug!(gateway_id = %gw_id, "periodic peer endpoint report failed: {e}");
                                }
                            }
                        }
                    }
                }
            }
        })
    });

    let mut attempt: usize = 0;
    let mut kicked = false;
    let mut fatal_auth = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let our_addrs = {
            let cur = direct_addrs_state.read().await.clone();
            if cur.is_empty() && cfg.control_plane.is_some() {
                let prev_stun = stun_addrs_state.read().await.clone();
                let (next_direct, next_stun) = probe_client_addrs(
                    &sock.udp,
                    &stun_servers,
                    INITIAL_STUN_TIMEOUT,
                    &prev_stun,
                    &snapshot_tx,
                )
                .await;
                *stun_addrs_state.write().await = next_stun;
                *direct_addrs_state.write().await = next_direct.clone();
                next_direct
            } else {
                cur
            }
        };

        let target = match resolve_target(&cfg, &our_endpoint_id, &our_addrs).await {
            Ok(t) => t,
            Err(err) => {
                let fatal = matches!(
                    err,
                    ClientError::Api(crate::api::ApiError::Remote {
                        status: 401 | 403 | 404,
                        ..
                    })
                );
                let mut snap = snapshot_tx.borrow().clone();
                snap.state = if fatal {
                    "disconnected"
                } else {
                    "reconnecting"
                }
                .into();
                snap.error_code = Some(err.error_code().into());
                snap.last_error = Some(err.to_string());
                let _ = snapshot_tx.send(snap);
                if fatal {
                    fatal_auth = true;
                }
                if fatal || cfg.direct_override.is_some() {
                    break;
                }
                let delay = RECONNECT_BACKOFF_SECS[attempt.min(RECONNECT_BACKOFF_SECS.len() - 1)];
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(delay)) => continue,
                }
            }
        };

        let mut snap = snapshot_tx.borrow().clone();
        snap.gateway_name = target.gateway_name.clone();
        snap.state = if attempt == 0 {
            "connecting"
        } else {
            "reconnecting"
        }
        .into();
        let _ = snapshot_tx.send(snap);

        let local_families =
            PublicAddressFamilies::from_addr_strs(our_addrs.iter().map(String::as_str));
        let outcome = run_single_session(
            &cfg,
            &sock,
            &target,
            local_families,
            tun_override.take(),
            &mut shutdown_rx,
            &snapshot_tx,
            &mut ping_rx,
        )
        .await;

        match outcome {
            SessionEnd::Stopped => break,
            SessionEnd::Kicked => {
                kicked = true;
                break;
            }
            SessionEnd::Disconnected { code, reason } => {
                if *shutdown_rx.borrow() {
                    break;
                }
                if cfg.direct_override.is_some() {
                    let mut snap = snapshot_tx.borrow().clone();
                    snap.error_code = Some(code.into());
                    snap.last_error = Some(reason);
                    let _ = snapshot_tx.send(snap);
                    break;
                }
                let delay = RECONNECT_BACKOFF_SECS[attempt.min(RECONNECT_BACKOFF_SECS.len() - 1)];
                attempt = attempt.saturating_add(1);
                warn!(gateway_id = %cfg.gateway_id, delay, code, "disconnected ({reason}), reconnecting");
                let mut snap = snapshot_tx.borrow().clone();
                snap.state = "reconnecting".into();
                snap.error_code = Some(code.into());
                snap.last_error = Some(reason);
                snap.tx_bps = 0;
                snap.rx_bps = 0;
                let _ = snapshot_tx.send(snap);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(delay)) => {
                        let prev_stun = stun_addrs_state.read().await.clone();
                        let (next_direct, next_stun) = probe_client_addrs(
                            &sock.udp,
                            &stun_servers,
                            INITIAL_STUN_TIMEOUT,
                            &prev_stun,
                            &snapshot_tx,
                        )
                        .await;
                        *stun_addrs_state.write().await = next_stun;
                        *direct_addrs_state.write().await = next_direct;
                        continue;
                    }
                }
            }
            SessionEnd::ConnectedThenLost { code, reason } => {
                attempt = 0;
                if *shutdown_rx.borrow() || cfg.direct_override.is_some() {
                    break;
                }
                let delay = RECONNECT_BACKOFF_SECS[0];
                warn!(gateway_id = %cfg.gateway_id, delay, code, "tunnel lost ({reason}), reconnecting");
                let mut snap = snapshot_tx.borrow().clone();
                snap.state = "reconnecting".into();
                snap.error_code = Some(code.into());
                snap.last_error = Some(reason);
                snap.tx_bps = 0;
                snap.rx_bps = 0;
                let _ = snapshot_tx.send(snap);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(delay)) => {
                        let prev_stun = stun_addrs_state.read().await.clone();
                        let (next_direct, next_stun) = probe_client_addrs(
                            &sock.udp,
                            &stun_servers,
                            INITIAL_STUN_TIMEOUT,
                            &prev_stun,
                            &snapshot_tx,
                        )
                        .await;
                        *stun_addrs_state.write().await = next_stun;
                        *direct_addrs_state.write().await = next_direct;
                        continue;
                    }
                }
            }
        }
    }

    let _ = reporter_stop_tx.send(true);
    if let Some(t) = reporter_task {
        t.abort();
    }
    if !kicked
        && !fatal_auth
        && let Some(cp) = &cfg.control_plane
    {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            cp.api
                .delete_peer_endpoint(&cp.token, &cfg.gateway_id, Some(&our_endpoint_id)),
        )
        .await;
    }
    sock.ep.close().await;

    let mut snap = snapshot_tx.borrow().clone();
    snap.state = if kicked { "kicked" } else { "disconnected" }.into();
    if kicked {
        snap.error_code = Some("kicked".into());
        snap.last_error = Some("kicked".into());
    }
    snap.ipv4.clear();
    snap.peers.clear();
    snap.tx_bps = 0;
    snap.rx_bps = 0;
    let _ = snapshot_tx.send(snap);
}

enum SessionEnd {
    Stopped,
    Kicked,
    Disconnected { code: &'static str, reason: String },
    ConnectedThenLost { code: &'static str, reason: String },
}

async fn resolve_target(
    cfg: &ClientConfig,
    our_endpoint_id: &str,
    our_direct_addrs: &[String],
) -> Result<DirectDialTarget, ClientError> {
    if let Some(ov) = &cfg.direct_override {
        return Ok(DirectDialTarget {
            addr: to_punch_endpoint_addr(&ov.addr),
            ticket: ov.ticket.clone(),
            gateway_name: ov.gateway_name.clone(),
        });
    }
    let Some(cp) = &cfg.control_plane else {
        return Err(ClientError::Iroh(
            "missing control plane or direct target".into(),
        ));
    };
    let resp = match cp
        .api
        .connect_with_peer(
            &cp.token,
            &cfg.gateway_id,
            Some(our_endpoint_id),
            our_direct_addrs,
        )
        .await
    {
        Ok(r) => r,
        Err(err @ crate::api::ApiError::Remote { status: 409, .. }) => {
            // Gateway is currently offline: still publish our endpoint so the Host can punch
            // immediately the moment it comes online.
            if !our_direct_addrs.is_empty() {
                let _ = cp
                    .api
                    .put_peer_endpoint(
                        &cp.token,
                        &cfg.gateway_id,
                        our_endpoint_id,
                        our_direct_addrs,
                    )
                    .await;
            }
            return Err(err.into());
        }
        Err(err) => return Err(err.into()),
    };
    let ep_id = EndpointId::from_str(&resp.gateway.endpoint_id)
        .map_err(|e| ClientError::Iroh(format!("invalid endpoint_id: {e}")))?;
    let addrs: Vec<TransportAddr> = resp
        .gateway
        .direct_addrs
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .map(|sa| TransportAddr::Custom(encode_custom_addr(sa)))
        .collect();
    if addrs.is_empty() {
        return Err(ClientError::Iroh(
            "gateway published no direct addresses".into(),
        ));
    }
    Ok(DirectDialTarget {
        addr: EndpointAddr::from_parts(ep_id, addrs),
        ticket: resp.ticket,
        gateway_name: resp.gateway.name,
    })
}

fn classify_dial_failure(
    local_families: PublicAddressFamilies,
    target: &EndpointAddr,
    fallback_code: &'static str,
    fallback_reason: String,
) -> (&'static str, String) {
    let remote_families = PublicAddressFamilies::from_socket_addrs(
        target.addrs.iter().filter_map(extract_socket_addr),
    );
    if let Some(mismatch) = local_families.diagnose_mismatch(remote_families) {
        return (mismatch.code(), mismatch.detail("local", "gateway"));
    }
    (fallback_code, fallback_reason)
}

#[allow(clippy::too_many_arguments)]
async fn run_single_session(
    cfg: &ClientConfig,
    sock: &ClientSocket,
    target: &DirectDialTarget,
    local_families: PublicAddressFamilies,
    tun_override: Option<TunDevice>,
    shutdown_rx: &mut watch::Receiver<bool>,
    snapshot_tx: &watch::Sender<ClientSnapshot>,
    ping_rx: &mut mpsc::Receiver<PingRequest>,
) -> SessionEnd {
    let remote_families = PublicAddressFamilies::from_socket_addrs(
        target.addr.addrs.iter().filter_map(extract_socket_addr),
    );
    let has_family_mismatch = local_families.diagnose_mismatch(remote_families).is_some();

    let punch_addrs: Vec<SocketAddr> = target
        .addr
        .addrs
        .iter()
        .filter_map(extract_socket_addr)
        .filter(|sa| is_valid_direct_addr(*sa))
        .collect();
    let punch_task = if !punch_addrs.is_empty() {
        let udp = sock.udp.clone();
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(DIAL_PUNCH_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                for &addr in &punch_addrs {
                    let _ = udp.send_punch(addr).await;
                }
            }
        }))
    } else {
        None
    };

    // Keep one dial attempt even under a public address-family mismatch so same-LAN IPv4
    // or outbound connections to a port-forwarded host still succeed, while avoiding a
    // pointless second hole-punching round when cross-family punching cannot work.
    let max_attempts = if cfg.direct_override.is_some() || has_family_mismatch {
        1
    } else {
        MAX_DIAL_ATTEMPTS
    };
    let mut last_dial_code = "direct_dial_timeout";
    let mut last_dial_err = String::from("direct dial timed out");
    let mut connected = None;
    for attempt_idx in 0..max_attempts {
        let conn_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if let Some(t) = punch_task {
                    t.abort();
                }
                return SessionEnd::Stopped;
            }
            res = tokio::time::timeout(DIAL_ATTEMPT_TIMEOUT, sock.ep.connect(target.addr.clone(), ALPN)) => res,
        };
        match conn_res {
            Ok(Ok(c)) => {
                connected = Some(c);
                break;
            }
            Ok(Err(e)) => {
                last_dial_code = "direct_dial_failed";
                last_dial_err = format!("direct dial failed: {e}");
                if attempt_idx + 1 < max_attempts {
                    debug!(
                        attempt = attempt_idx + 1,
                        "dial attempt failed ({e}); retrying immediately for NAT hole-punch"
                    );
                }
            }
            Err(_) => {
                last_dial_code = "direct_dial_timeout";
                last_dial_err = "direct dial timed out".into();
                if attempt_idx + 1 < max_attempts {
                    debug!(
                        attempt = attempt_idx + 1,
                        "dial attempt timed out; starting fresh QUIC Initial for NAT hole-punch"
                    );
                }
            }
        }
    }
    if let Some(t) = punch_task {
        t.abort();
    }

    let Some(conn) = connected else {
        let (code, reason) =
            classify_dial_failure(local_families, &target.addr, last_dial_code, last_dial_err);
        return SessionEnd::Disconnected { code, reason };
    };

    let (mut send, mut recv) = match conn.open_bi().await {
        Ok(pair) => pair,
        Err(e) => {
            conn.close(1u32.into(), b"open_bi_failed");
            return SessionEnd::Disconnected {
                code: "direct_dial_failed",
                reason: format!("control stream failed: {e}"),
            };
        }
    };

    let hello = ClientMsg::Hello {
        ticket: target.ticket.clone(),
        hostname: sanitize_hostname(&cfg.hostname),
        lan_key: cfg.lan_key.clone().filter(|k| valid_lan_key(k)),
    };
    if let Err(e) = write_frame(&mut send, &hello).await {
        conn.close(2u32.into(), b"hello_failed");
        return SessionEnd::Disconnected {
            code: "direct_dial_failed",
            reason: format!("hello write failed: {e}"),
        };
    }

    let (local_ip, net, gw_ip, mtu, shared) = match tokio::time::timeout(
        Duration::from_secs(10),
        read_frame::<_, ServerMsg>(&mut recv),
    )
    .await
    {
        Ok(Ok(ServerMsg::Assigned {
            ipv4,
            gw_ipv4,
            mtu,
            shared,
        })) => {
            let Some((ip, net)) = parse_assignment(&ipv4, &gw_ipv4) else {
                conn.close(3u32.into(), b"bad_assignment");
                return SessionEnd::Disconnected {
                    code: "direct_dial_failed",
                    reason: "invalid assigned ipv4".into(),
                };
            };
            (ip, net, gw_ipv4, mtu, shared)
        }
        Ok(Ok(ServerMsg::Kick { reason })) => {
            conn.close(4u32.into(), reason.as_bytes());
            if reason == "kicked" {
                return SessionEnd::Kicked;
            }
            return SessionEnd::Disconnected {
                code: "direct_dial_failed",
                reason: format!("rejected: {reason}"),
            };
        }
        _ => {
            conn.close(5u32.into(), b"handshake_timeout");
            return SessionEnd::Disconnected {
                code: "direct_dial_timeout",
                reason: "handshake rejected or timed out".into(),
            };
        }
    };

    let tun = match tun_override {
        Some(t) => Arc::new(t),
        None => match TunDevice::open_system(&TunConfig {
            ipv4: local_ip,
            mtu,
            wintun_path: cfg.wintun_path.clone(),
            name: None,
        }) {
            Ok(t) => Arc::new(t),
            Err(e) => {
                conn.close(3u32.into(), b"tun_failed");
                return SessionEnd::Disconnected {
                    code: "tun_failed",
                    reason: format!("failed to open TUN: {e}"),
                };
            }
        },
    };

    let (reflector_tx, mut reflector_rx) = mpsc::channel::<Bytes>(128);
    let reflector = if matches!(&*tun, TunDevice::System { .. }) {
        Some(Arc::new(DiscoveryReflector::start(local_ip, reflector_tx)))
    } else {
        None
    };

    info!(gateway = %target.gateway_name, ipv4 = %local_ip, shared, "connected to Gateway");
    let (path_label, rtt_ms) = describe_client_path(&conn);
    let public_addrs = snapshot_tx.borrow().public_addrs.clone();
    let _ = snapshot_tx.send(ClientSnapshot {
        state: "connected".into(),
        gateway_id: cfg.gateway_id.clone(),
        gateway_name: target.gateway_name.clone(),
        ipv4: format!("{local_ip}/24"),
        gw_ipv4: gw_ip.clone(),
        mtu,
        shared,
        path: path_label,
        rtt_ms,
        tx_bps: 0,
        rx_bps: 0,
        error_code: None,
        last_error: None,
        peers: Vec::new(),
        public_addrs,
    });

    let tx_bytes = Arc::new(AtomicU64::new(0));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    type PendingPing = Option<(u64, Instant, oneshot::Sender<Result<u32, ClientError>>)>;
    let pending_ping: Arc<Mutex<PendingPing>> = Arc::new(Mutex::new(None));
    let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::channel::<ClientMsg>(16);
    let (session_err_tx, mut session_err_rx) = mpsc::channel::<SessionEnd>(4);

    // Control writer task (sends Ping)
    let ctrl_writer = tokio::spawn(async move {
        while let Some(msg) = ctrl_out_rx.recv().await {
            if write_frame(&mut send, &msg).await.is_err() {
                break;
            }
        }
    });

    // Control reader task (receives Peers, Kick, Pong)
    let snap_ctrl = snapshot_tx.clone();
    let ping_slot = pending_ping.clone();
    let err_ctrl = session_err_tx.clone();
    let conn_ctrl = conn.clone();
    let ctrl_reader = tokio::spawn(async move {
        loop {
            match read_frame::<_, ServerMsg>(&mut recv).await {
                Ok(ServerMsg::Peers { peers }) => {
                    let mut cur = snap_ctrl.borrow().clone();
                    cur.peers = peers;
                    let _ = snap_ctrl.send(cur);
                }
                Ok(ServerMsg::Kick { reason }) => {
                    let end = if reason == "kicked" {
                        SessionEnd::Kicked
                    } else {
                        SessionEnd::ConnectedThenLost {
                            code: "direct_dial_failed",
                            reason,
                        }
                    };
                    let _ = err_ctrl.try_send(end);
                    break;
                }
                Ok(ServerMsg::Pong { seq }) => {
                    let mut guard = ping_slot.lock().await;
                    if let Some((expected, sent_at, reply)) = guard.take() {
                        if expected == seq {
                            let ms = sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32;
                            let mut cur = snap_ctrl.borrow().clone();
                            cur.rtt_ms = Some(ms);
                            let _ = snap_ctrl.send(cur);
                            let _ = reply.send(Ok(ms));
                        } else {
                            *guard = Some((expected, sent_at, reply));
                        }
                    }
                }
                Ok(ServerMsg::Assigned { .. }) => {}
                Err(e) => {
                    let _ = err_ctrl.try_send(classify_conn_end(
                        &conn_ctrl,
                        format!("control stream closed: {e}"),
                    ));
                    break;
                }
            }
        }
    });

    // TUN -> Iroh datagram sender (plus discovery reflector)
    let tun_read = tun.clone();
    let conn_send = conn.clone();
    let tx_cnt = tx_bytes.clone();
    let err_tx = session_err_tx.clone();
    let outbound_task = tokio::spawn(async move {
        let mut buf = vec![0u8; LAN_MTU as usize + 64];
        loop {
            tokio::select! {
                maybe_reflected = reflector_rx.recv() => {
                    if let Some(pkt) = maybe_reflected {
                        let len = pkt.len() as u64;
                        if conn_send.send_datagram(pkt).is_ok() {
                            tx_cnt.fetch_add(len, Ordering::Relaxed);
                        }
                    }
                }
                res = tun_read.recv(&mut buf) => {
                    match res {
                        Ok(n) if n >= 20 && n <= LAN_MTU as usize => {
                            if (buf[0] >> 4) != 4 {
                                continue;
                            }
                            let pkt = Bytes::copy_from_slice(&buf[..n]);
                            match conn_send.send_datagram(pkt) {
                                Ok(()) => {
                                    tx_cnt.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                Err(e) => {
                                    debug!("send_datagram error: {e}");
                                    let _ = err_tx.try_send(classify_conn_end(
                                        &conn_send,
                                        format!("datagram send: {e}"),
                                    ));
                                    break;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            let _ = err_tx.try_send(SessionEnd::ConnectedThenLost {
                                code: "tun_failed",
                                reason: format!("tun recv: {e}"),
                            });
                            break;
                        }
                    }
                }
            }
        }
    });

    // Iroh datagram receiver -> shared port filter + macOS broadcast rewrite -> TUN
    let tun_write = tun.clone();
    let conn_recv = conn.clone();
    let rx_cnt = rx_bytes.clone();
    let refl_in = reflector.clone();
    let err_rx = session_err_tx.clone();
    let inbound_task = tokio::spawn(async move {
        loop {
            match conn_recv.read_datagram().await {
                Ok(pkt) => {
                    if pkt.len() < 20 || pkt.len() > LAN_MTU as usize {
                        continue;
                    }
                    let Some(hdr) = parse_ipv4(&pkt) else {
                        continue;
                    };
                    // Shared Gateway protection: block inbound TCP 80 before writing to TUN (TCP 22 SSH is allowed).
                    if shared && should_drop_shared_ingress(&pkt) {
                        continue;
                    }
                    rx_cnt.fetch_add(pkt.len() as u64, Ordering::Relaxed);

                    // Deliver whitelisted game discovery multicast packets via local UDP reflector.
                    if is_discovery_multicast(&hdr, &pkt)
                        && let (Some(refl), Some((_, dport))) =
                            (&refl_in, transport_ports(&hdr, &pkt))
                        && hdr.total_len >= hdr.ihl + 8
                    {
                        refl.deliver_remote_multicast(
                            hdr.dst,
                            dport,
                            &pkt[hdr.ihl + 8..hdr.total_len],
                        )
                        .await;
                    }

                    // macOS utun is IFF_POINTOPOINT and drops broadcast packets; rewrite to local unicast.
                    if cfg!(target_os = "macos") && is_lan_broadcast(net, &hdr, &pkt) {
                        let mut rewritten = pkt.to_vec();
                        if rewrite_dst_ipv4(&mut rewritten, local_ip) {
                            let _ = tun_write.send(&rewritten).await;
                        }
                    } else {
                        let _ = tun_write.send(&pkt).await;
                    }
                }
                Err(e) => {
                    let _ = err_rx.try_send(classify_conn_end(
                        &conn_recv,
                        format!("datagram recv closed: {e}"),
                    ));
                    break;
                }
            }
        }
    });

    // Telemetry + Ping loop
    let mut seq = 1u64;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut prev_tx = 0u64;
    let mut prev_rx = 0u64;

    let end = loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break SessionEnd::Stopped,
            Some(end) = session_err_rx.recv() => break end,
            Some(req) = ping_rx.recv() => {
                let s = seq;
                seq = seq.wrapping_add(1);
                {
                    let mut guard = pending_ping.lock().await;
                    if let Some((_, _, old)) = guard.replace((s, Instant::now(), req.reply)) {
                        let _ = old.send(Err(ClientError::PingTimeout));
                    }
                }
                let _ = ctrl_out_tx.try_send(ClientMsg::Ping { seq: s });
            }
            _ = tick.tick() => {
                let cur_tx = tx_bytes.load(Ordering::Relaxed);
                let cur_rx = rx_bytes.load(Ordering::Relaxed);
                let (path_label, rtt) = describe_client_path(&conn);
                let mut cur = snapshot_tx.borrow().clone();
                cur.tx_bps = cur_tx.saturating_sub(prev_tx);
                cur.rx_bps = cur_rx.saturating_sub(prev_rx);
                cur.path = path_label;
                if let Some(ms) = rtt {
                    cur.rtt_ms = Some(ms);
                }
                let _ = snapshot_tx.send(cur);
                prev_tx = cur_tx;
                prev_rx = cur_rx;
            }
        }
    };

    ctrl_writer.abort();
    ctrl_reader.abort();
    outbound_task.abort();
    inbound_task.abort();
    conn.close(0u32.into(), b"disconnect");
    drop(reflector);
    drop(tun);
    end
}

/// Validates the Gateway's `Assigned` addresses: both must be distinct unicast addresses of one
/// `10.199.n.0/24` subnet, so a hostile Gateway cannot route the device's home network or the
/// internet into the tunnel. Returns the device's address and the subnet.
fn parse_assignment(ipv4: &str, gw_ipv4: &str) -> Option<(Ipv4Addr, LanNet)> {
    let ip: Ipv4Addr = ipv4.split('/').next()?.parse().ok()?;
    let gw: Ipv4Addr = gw_ipv4.parse().ok()?;
    let net = LanNet::containing(ip)?;
    (net.is_unicast(ip) && net.is_unicast(gw) && ip != gw).then_some((ip, net))
}

fn classify_conn_end(conn: &Connection, fallback: String) -> SessionEnd {
    if let Some(iroh::endpoint::ConnectionError::ApplicationClosed(ac)) = conn.close_reason()
        && ac.error_code.into_inner() == 1
        && ac.reason.as_ref() == b"kicked"
    {
        return SessionEnd::Kicked;
    }
    SessionEnd::ConnectedThenLost {
        code: "direct_dial_failed",
        reason: fallback,
    }
}

fn describe_client_path(conn: &Connection) -> (String, Option<u32>) {
    let paths = conn.paths();
    let best = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next());
    let Some(p) = best else {
        return ("p2p".into(), None);
    };
    let rtt_ms = Some(p.rtt().as_millis().min(u32::MAX as u128) as u32);
    let label = match extract_socket_addr(p.remote_addr()) {
        Some(sa) => match sa.ip() {
            IpAddr::V6(v6) if is_global_v6(v6) => "ipv6",
            IpAddr::V4(v4) if is_public_v4(v4) => "p2p",
            _ => "lan",
        },
        None => "p2p",
    };
    (label.to_string(), rtt_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments_must_stay_inside_one_virtual_subnet() {
        assert_eq!(
            parse_assignment("10.199.2.5/24", "10.199.2.1"),
            Some((Ipv4Addr::new(10, 199, 2, 5), LanNet::new(2)))
        );
        // gizlet-lan 0.1 hosts all used 10.199.0.0/24.
        assert_eq!(
            parse_assignment("10.199.0.3/24", "10.199.0.1"),
            Some((Ipv4Addr::new(10, 199, 0, 3), LanNet::new(0)))
        );
        assert_eq!(parse_assignment("10.199.2.5/24", "10.199.3.1"), None);
        assert_eq!(parse_assignment("192.168.1.5/24", "192.168.1.1"), None);
        assert_eq!(parse_assignment("10.199.2.255/24", "10.199.2.1"), None);
        assert_eq!(parse_assignment("10.199.2.1/24", "10.199.2.1"), None);
        assert_eq!(parse_assignment("garbage", "10.199.2.1"), None);
    }

    #[test]
    fn client_error_codes_distinguish_control_plane_offline_and_direct_dial() {
        use crate::api::{ApiError, TransportKind};
        assert_eq!(
            ClientError::Api(ApiError::Transport {
                kind: TransportKind::DnsLoopback,
                detail: "gizlet.cc -> 127.0.0.1".into(),
            })
            .error_code(),
            "control_plane_dns_loopback"
        );
        assert_eq!(
            ClientError::Api(ApiError::Transport {
                kind: TransportKind::Tls,
                detail: "UnknownIssuer".into(),
            })
            .error_code(),
            "control_plane_tls"
        );
        assert_eq!(
            ClientError::Api(ApiError::Remote {
                status: 409,
                code: "gateway_offline".into(),
                message: "offline".into(),
            })
            .error_code(),
            "gateway_offline"
        );
        assert_eq!(
            ClientError::Api(ApiError::Remote {
                status: 401,
                code: "unauthorized".into(),
                message: "expired".into(),
            })
            .error_code(),
            "unauthorized"
        );
        assert_eq!(
            ClientError::Iroh("timeout".into()).error_code(),
            "direct_dial_failed"
        );
    }

    #[test]
    fn classify_dial_failure_reports_address_family_mismatch_only_when_disjoint() {
        let ep_id = iroh::SecretKey::from_bytes(&[9u8; 32]).public();
        let gw_v4_only = EndpointAddr::from_parts(
            ep_id,
            [
                TransportAddr::Custom(encode_custom_addr("203.0.113.10:51821".parse().unwrap())),
                TransportAddr::Custom(encode_custom_addr("192.168.1.18:51821".parse().unwrap())),
            ],
        );
        let gw_v6_only = EndpointAddr::from_parts(
            ep_id,
            [
                TransportAddr::Custom(encode_custom_addr("[240e:390::1]:51821".parse().unwrap())),
                TransportAddr::Custom(encode_custom_addr("192.168.1.18:51821".parse().unwrap())),
            ],
        );
        let gw_dual = EndpointAddr::from_parts(
            ep_id,
            [
                TransportAddr::Custom(encode_custom_addr("[240e:390::1]:51821".parse().unwrap())),
                TransportAddr::Custom(encode_custom_addr("203.0.113.10:51821".parse().unwrap())),
            ],
        );

        let local_v6 = PublicAddressFamilies {
            ipv4: false,
            ipv6: true,
        };
        let local_v4 = PublicAddressFamilies {
            ipv4: true,
            ipv6: false,
        };
        let local_dual = PublicAddressFamilies {
            ipv4: true,
            ipv6: true,
        };
        let local_none = PublicAddressFamilies::default();

        // Client IPv6-only vs Gateway IPv4-only -> address_family_mismatch
        let (code, detail) = classify_dial_failure(
            local_v6,
            &gw_v4_only,
            "direct_dial_timeout",
            "direct dial timed out".into(),
        );
        assert_eq!(code, crate::discovery::ERR_ADDRESS_FAMILY_MISMATCH);
        assert_eq!(
            detail,
            "public address family mismatch (local ipv6 only, gateway ipv4 only)"
        );

        // Client IPv4-only vs Gateway IPv6-only -> address_family_mismatch
        let (code, detail) = classify_dial_failure(
            local_v4,
            &gw_v6_only,
            "direct_dial_failed",
            "direct dial failed".into(),
        );
        assert_eq!(code, crate::discovery::ERR_ADDRESS_FAMILY_MISMATCH);
        assert_eq!(
            detail,
            "public address family mismatch (local ipv4 only, gateway ipv6 only)"
        );

        // Shared family (IPv4 or IPv6 or dual-stack) keeps original timeout/failure code.
        for (loc, gw) in [
            (local_v4, &gw_v4_only),
            (local_v6, &gw_v6_only),
            (local_v6, &gw_dual),
            (local_dual, &gw_v4_only),
            (local_none, &gw_v4_only),
        ] {
            let (code, detail) = classify_dial_failure(
                loc,
                gw,
                "direct_dial_timeout",
                "direct dial timed out".into(),
            );
            assert_eq!(code, "direct_dial_timeout");
            assert_eq!(detail, "direct dial timed out");
        }
    }

    #[tokio::test]
    async fn client_reports_address_family_mismatch_end_to_end() {
        let host_nics = PublicAddressFamilies::from_socket_addrs(
            crate::discovery::local_socket_addrs(1, Some(1)),
        );
        let (mock_public, gw_addr, expected_detail): (SocketAddr, SocketAddr, &str) =
            if !host_nics.ipv4 {
                (
                    "[240e:390::42]:54321".parse().unwrap(),
                    "198.51.100.1:51821".parse().unwrap(),
                    "public address family mismatch (local ipv6 only, gateway ipv4 only)",
                )
            } else if !host_nics.ipv6 {
                (
                    "203.0.113.10:54321".parse().unwrap(),
                    "[2001:db8::1]:51821".parse().unwrap(),
                    "public address family mismatch (local ipv4 only, gateway ipv6 only)",
                )
            } else {
                return;
            };

        let mock_stun = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let stun_addr = mock_stun.local_addr().unwrap();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let Ok((n, from)) = mock_stun.recv_from(&mut buf).await else {
                    break;
                };
                if n >= 20 && crate::stun::is_stun_packet(&buf[..n]) {
                    let txid: [u8; 12] = buf[8..20].try_into().unwrap();
                    let resp = crate::stun::build_binding_response(txid, mock_public);
                    let _ = mock_stun.send_to(&resp, from).await;
                }
            }
        });

        let gw_ep_id = iroh::SecretKey::from_bytes(&[11u8; 32]).public();
        let (tun, _tx, _rx) = TunDevice::channel_pair("mismatch-e2e");
        let client = start_client(
            ClientConfig {
                gateway_id: "gw_mismatch_e2e".into(),
                hostname: "r36-hotspot".into(),
                lan_key: None,
                wintun_path: None,
                control_plane: None,
                stun_servers: Some(vec![stun_addr.to_string()]),
                direct_override: Some(DirectDialTarget {
                    addr: EndpointAddr::from_parts(gw_ep_id, [TransportAddr::Ip(gw_addr)]),
                    ticket: "unused-ticket".into(),
                    gateway_name: "Home WiFi".into(),
                }),
            },
            Some(tun),
        )
        .await
        .unwrap();

        let mut sub = client.subscribe();
        tokio::time::timeout(Duration::from_secs(12), async {
            while sub.borrow().state != "disconnected" {
                sub.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        let snap = client.snapshot();
        assert_eq!(
            snap.error_code.as_deref(),
            Some(crate::discovery::ERR_ADDRESS_FAMILY_MISMATCH)
        );
        assert_eq!(snap.last_error.as_deref(), Some(expected_detail));

        client.stop().await;
        stun_task.abort();
    }
}
