//! Star-topology Gateway Host runtime (`10.199.n.1/24`, MTU 1150, `RelayMode::Disabled`).
//!
//! One host serves one Gateway on one subnet ([`LanNet`]); a computer hosting several Gateways
//! runs one host (one `gizlet-lan host` process) per Gateway, each with its own `n`, TUN and UDP
//! port.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use tracing::{debug, info, warn};

use crate::api::{GatewayPeerEndpoint, GizletApi};
use crate::discovery::{
    DirectReachability, DiscoveryReflector, is_global_v6, is_public_v4, is_valid_direct_addr,
};
use crate::ipv4::{
    is_discovery_multicast, is_lan_broadcast, is_replicated_discovery, parse_ipv4,
    rewrite_dst_ipv4, transport_ports,
};
use crate::pool::{Ipv4Pool, TokenBucket};
use crate::protocol::{
    ALPN, ClientMsg, LAN_MTU, LanNet, PeerInfo, ServerMsg, read_frame, sanitize_hostname,
    valid_lan_key, write_frame,
};
use crate::stun;
use crate::ticket::{KeyStore, TicketError};
use crate::tun::{TunConfig, TunDevice, host_tun_name};
use crate::udp_transport::{UdpPunchTransport, extract_socket_addr};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(45);
const STUN_REFRESH_INTERVAL: Duration = Duration::from_secs(25);
const PEER_POLL_INTERVAL: Duration = Duration::from_secs(5);
const PUNCH_INTERVAL: Duration = Duration::from_secs(2);
const INITIAL_STUN_TIMEOUT: Duration = Duration::from_millis(1500);
const REFRESH_STUN_TIMEOUT: Duration = Duration::from_secs(2);
const BROADCAST_LIMIT_PPS: f64 = 64.0;
const KEY_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum HostError {
    #[error("iroh bind error: {0}")]
    Bind(String),
    #[error("tun error: {0}")]
    Tun(#[from] std::io::Error),
    #[error("api error: {0}")]
    Api(#[from] crate::api::ApiError),
    #[error("host conflict: another host is currently online for this gateway")]
    HostConflict,
}

/// Why a running host stopped on its own: gizlet.io answered its heartbeat with a refusal.
pub const END_TAKEN_OVER: &str = "taken_over";
pub const END_GATEWAY_DELETED: &str = "gateway_deleted";
pub const END_UNAUTHORIZED: &str = "unauthorized";

#[derive(Debug, Clone)]
pub struct HostConfig {
    /// This Gateway's subnet `10.199.n.0/24`; the host is `10.199.n.1`.
    pub net: LanNet,
    pub gateway_id: String,
    pub gateway_name: String,
    pub owner_user_id: String,
    pub hostname: String,
    pub max_devices: usize,
    pub rev: u32,
    pub shared: bool,
    pub bind_port: Option<u16>,
    pub extra_public_addrs: Vec<SocketAddr>,
    pub takeover: bool,
    pub wintun_path: Option<PathBuf>,
    /// Optional control plane API + bearer token. `None` runs standalone (used in unit tests).
    pub control_plane: Option<HostControlPlane>,
    /// Optional STUN server override (`None` uses `GIZLET_STUN_SERVERS` or defaults when control plane is set).
    pub stun_servers: Option<Vec<String>>,
    /// Optional initial KeyStore override (defaults to `KeyStore::with_builtin()`).
    pub key_store: Option<KeyStore>,
}

#[derive(Debug, Clone)]
pub struct HostControlPlane {
    pub api: GizletApi,
    pub token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub running: bool,
    /// Set once the host stopped on its own (see [`END_TAKEN_OVER`] and friends).
    pub ended: Option<String>,
    /// `n` of the subnet `10.199.n.0/24`.
    pub net: u8,
    pub gateway_id: String,
    pub gateway_name: String,
    pub endpoint_id: String,
    pub ipv4: String,
    pub mtu: u16,
    pub max_devices: usize,
    pub rev: u32,
    pub shared: bool,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub broadcast_pps: u64,
    pub reachability: DirectReachability,
    pub peers: Vec<PeerInfo>,
    #[serde(default)]
    pub discovered_peers: Vec<GatewayPeerEndpoint>,
    #[serde(default)]
    pub connected_endpoint_ids: Vec<String>,
}

struct PeerSlot {
    conn_id: u64,
    endpoint_id: String,
    user_id: String,
    handle: String,
    hostname: String,
    client: String,
    ipv4: Ipv4Addr,
    lan_key: Option<String>,
    conn: Connection,
    ctrl_tx: mpsc::Sender<ServerMsg>,
    bcast_bucket: Mutex<TokenBucket>,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    last_tx: AtomicU64,
    last_rx: AtomicU64,
    tx_bps: AtomicU64,
    rx_bps: AtomicU64,
}

struct SharedHost {
    net: LanNet,
    gateway_id: String,
    gateway_name: String,
    owner_user_id: String,
    hostname: String,
    endpoint_id: String,
    rev: AtomicU32,
    shared: AtomicBool,
    pool: Mutex<Ipv4Pool>,
    peers: RwLock<HashMap<Ipv4Addr, Arc<PeerSlot>>>,
    keys: RwLock<KeyStore>,
    last_key_refresh: Mutex<Option<Instant>>,
    kicked: RwLock<HashMap<String, u64>>,
    reachability: RwLock<DirectReachability>,
    discovered_peers: RwLock<Vec<GatewayPeerEndpoint>>,
    transport: Arc<UdpPunchTransport>,
    tx_bytes_total: AtomicU64,
    rx_bytes_total: AtomicU64,
    tx_bps_total: AtomicU64,
    rx_bps_total: AtomicU64,
    bcast_packets: AtomicU64,
    bcast_pps: AtomicU64,
    next_conn_id: AtomicU64,
    tun: Arc<TunDevice>,
    reflector: Option<DiscoveryReflector>,
    control_plane: Option<HostControlPlane>,
    snapshot_tx: watch::Sender<HostSnapshot>,
    ended_tx: watch::Sender<Option<String>>,
}

pub struct HostHandle {
    endpoint: Endpoint,
    shared: Arc<SharedHost>,
    shutdown_tx: watch::Sender<bool>,
    snapshot_rx: watch::Receiver<HostSnapshot>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl HostHandle {
    pub fn endpoint_addr(&self) -> EndpointAddr {
        EndpointAddr::from_parts(self.endpoint.id(), self.shared.transport.current_addrs())
    }

    pub fn endpoint_id(&self) -> String {
        self.shared.endpoint_id.clone()
    }

    pub fn snapshot(&self) -> HostSnapshot {
        self.snapshot_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<HostSnapshot> {
        self.snapshot_rx.clone()
    }

    /// Becomes `Some(reason)` when the host stops on its own because gizlet.io refused its
    /// heartbeat: another computer took the Gateway over, the Gateway was deleted, or the token
    /// is no longer allowed to host it. The host has already disconnected every peer by then;
    /// call [`HostHandle::stop`] to release the rest.
    pub fn ended(&self) -> watch::Receiver<Option<String>> {
        self.shared.ended_tx.subscribe()
    }

    /// Immediately disconnect all active connections belonging to `user_id` and blacklist them
    /// locally without disturbing any other peer on the Gateway.
    pub async fn kick_user(&self, user_id: &str, new_rev: Option<u32>) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.shared
            .kicked
            .write()
            .await
            .insert(user_id.to_string(), now);
        if let Some(r) = new_rev {
            self.shared.rev.fetch_max(r, Ordering::SeqCst);
        }
        disconnect_user(&self.shared, user_id, "kicked").await;
        broadcast_peers(&self.shared).await;
        publish_snapshot(&self.shared, true).await;
    }

    /// Gracefully stop the Gateway: notify all peers, clear control-plane endpoint, close Iroh.
    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        disconnect_all(&self.shared).await;
        // A host that ended on its own no longer owns the endpoint record (another computer
        // took over, or the Gateway is gone), so it leaves the record alone.
        let ended = self.shared.ended_tx.borrow().is_some();
        if !ended && let Some(cp) = &self.shared.control_plane {
            let _ = cp
                .api
                .delete_endpoint(
                    &cp.token,
                    &self.shared.gateway_id,
                    Some(&self.shared.endpoint_id),
                )
                .await;
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        self.endpoint.close().await;
        publish_snapshot(&self.shared, false).await;
    }
}

pub async fn start_host(
    cfg: HostConfig,
    tun_override: Option<TunDevice>,
) -> Result<HostHandle, HostError> {
    crate::init_crypto();

    let net = cfg.net;
    let tun = match tun_override {
        Some(t) => Arc::new(t),
        None => Arc::new(TunDevice::open_system(&TunConfig {
            ipv4: net.gateway(),
            mtu: LAN_MTU,
            wintun_path: cfg.wintun_path.clone(),
            name: Some(host_tun_name(net)),
        })?),
    };

    let transport = QuicTransportConfig::builder()
        .datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024)
        .keep_alive_interval(Duration::from_secs(15))
        .build();

    let udp_transport =
        UdpPunchTransport::bind(cfg.bind_port).map_err(|e| HostError::Bind(e.to_string()))?;

    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .relay_mode(RelayMode::Disabled)
        .add_custom_transport(udp_transport.clone())
        .alpns(vec![ALPN.to_vec()])
        .transport_config(transport)
        .bind()
        .await
        .map_err(|e| HostError::Bind(e.to_string()))?;

    let endpoint_id = endpoint.id().to_string();

    // Keep UPnP/NAT-PMP/PCP working alongside STUN when connected to the control plane.
    let portmapper_client = if cfg.control_plane.is_some() {
        let pm = portmapper::Client::default();
        if let Some(p) = NonZeroU16::new(udp_transport.v4_port()) {
            pm.update_local_port(p);
            pm.procure_mapping();
        }
        Some(pm)
    } else {
        None
    };

    let stun_servers = cfg
        .stun_servers
        .clone()
        .unwrap_or_else(|| stun::configured_servers(cfg.control_plane.is_some()));
    let initial_stun = udp_transport
        .probe_stun(&stun_servers, INITIAL_STUN_TIMEOUT)
        .await;
    let initial_upnp = portmapper_client
        .as_ref()
        .and_then(|pm| *pm.watch_external_address().borrow())
        .map(SocketAddr::V4);
    let initial_extra = combine_extra_public(&cfg.extra_public_addrs, initial_upnp);
    let initial_local = udp_transport.refresh_local_addrs(&initial_stun);
    let reachability =
        DirectReachability::from_sources(&initial_local, &initial_extra, &initial_stun);

    // Register with control plane upfront so host conflicts (409) fail fast before serving.
    let mut initial_rev = cfg.rev;
    let mut initial_shared = cfg.shared;
    let mut initial_max = cfg.max_devices;
    let mut initial_kicked = HashMap::new();
    let mut initial_discovered_peers = Vec::new();
    if let Some(cp) = &cfg.control_plane {
        match cp
            .api
            .put_endpoint(
                &cp.token,
                &cfg.gateway_id,
                &endpoint_id,
                &reachability.direct_addrs,
                cfg.takeover,
            )
            .await
        {
            Ok(resp) => {
                initial_rev = resp.rev;
                initial_shared = resp.shared;
                initial_max = resp.max_devices as usize;
                for k in resp.kicked {
                    initial_kicked.insert(k.user_id, k.kicked_at);
                }
                initial_discovered_peers = resp.peers;
            }
            Err(crate::api::ApiError::Remote { status: 409, .. }) => {
                endpoint.close().await;
                return Err(HostError::HostConflict);
            }
            Err(e) => {
                endpoint.close().await;
                return Err(HostError::Api(e));
            }
        }
    }

    let (reflector_tx, mut reflector_rx) = mpsc::channel::<Bytes>(128);
    let reflector = if matches!(&*tun, TunDevice::System { .. }) {
        Some(DiscoveryReflector::start(net.gateway(), reflector_tx))
    } else {
        None
    };

    let init_snap = HostSnapshot {
        running: true,
        net: net.n(),
        gateway_id: cfg.gateway_id.clone(),
        gateway_name: cfg.gateway_name.clone(),
        endpoint_id: endpoint_id.clone(),
        ipv4: format!("{}/24", net.gateway()),
        mtu: LAN_MTU,
        max_devices: initial_max,
        rev: initial_rev,
        shared: initial_shared,
        reachability: reachability.clone(),
        discovered_peers: initial_discovered_peers.clone(),
        ..Default::default()
    };
    let (snapshot_tx, snapshot_rx) = watch::channel(init_snap);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ended_tx, _) = watch::channel(None);

    let shared = Arc::new(SharedHost {
        net,
        gateway_id: cfg.gateway_id.clone(),
        gateway_name: cfg.gateway_name.clone(),
        owner_user_id: cfg.owner_user_id.clone(),
        hostname: sanitize_hostname(&cfg.hostname),
        endpoint_id,
        rev: AtomicU32::new(initial_rev),
        shared: AtomicBool::new(initial_shared),
        pool: Mutex::new(Ipv4Pool::new(net, initial_max)),
        peers: RwLock::new(HashMap::new()),
        keys: RwLock::new(cfg.key_store.unwrap_or_else(KeyStore::with_builtin)),
        last_key_refresh: Mutex::new(None),
        kicked: RwLock::new(initial_kicked),
        reachability: RwLock::new(reachability),
        discovered_peers: RwLock::new(initial_discovered_peers),
        transport: udp_transport,
        tx_bytes_total: AtomicU64::new(0),
        rx_bytes_total: AtomicU64::new(0),
        tx_bps_total: AtomicU64::new(0),
        rx_bps_total: AtomicU64::new(0),
        bcast_packets: AtomicU64::new(0),
        bcast_pps: AtomicU64::new(0),
        next_conn_id: AtomicU64::new(1),
        tun,
        reflector,
        control_plane: cfg.control_plane.clone(),
        snapshot_tx,
        ended_tx,
    });

    let mut tasks = Vec::new();

    // Task 1: Accept incoming Iroh peer connections.
    {
        let ep = endpoint.clone();
        let st = shared.clone();
        let mut stop = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    incoming = ep.accept() => {
                        let Some(inc) = incoming else { break };
                        let st_conn = st.clone();
                        tokio::spawn(async move {
                            match inc.await {
                                Ok(conn) => handle_peer_connection(st_conn, conn).await,
                                Err(e) => debug!("incoming iroh connection failed: {e}"),
                            }
                        });
                    }
                }
            }
        }));
    }

    // Task 2: Read packets from local TUN (host OS -> peers) and discovery reflector.
    {
        let st = shared.clone();
        let mut stop = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; LAN_MTU as usize + 64];
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    maybe_reflected = reflector_rx.recv() => {
                        if let Some(pkt) = maybe_reflected {
                            route_from_host(&st, &pkt).await;
                        }
                    }
                    res = st.tun.recv(&mut buf) => {
                        match res {
                            Ok(n) if n >= 20 && n <= LAN_MTU as usize => {
                                route_from_host(&st, &buf[..n]).await;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                warn!("host TUN recv error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        }));
    }

    // Task 3: Periodic same-socket STUN keepalive/refresh + UPnP watch + 45s control-plane heartbeat.
    {
        let st = shared.clone();
        let extra_pub = cfg.extra_public_addrs.clone();
        let servers = stun_servers.clone();
        let pm = portmapper_client;
        let mut stop = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut upnp_rx = pm.as_ref().map(|c| c.watch_external_address());
            let mut stun_tick = tokio::time::interval(STUN_REFRESH_INTERVAL);
            stun_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            stun_tick.tick().await; // initial probe already completed
            let mut hb_tick = tokio::time::interval(HEARTBEAT_INTERVAL);
            hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            hb_tick.tick().await; // initial PUT already succeeded
            let mut last_stun = initial_stun;
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    Ok(()) = async {
                        match upnp_rx.as_mut() {
                            Some(rx) => rx.changed().await.map_err(|_| ()),
                            None => std::future::pending().await,
                        }
                    } => {
                        let upnp = upnp_rx.as_ref().and_then(|rx| *rx.borrow()).map(SocketAddr::V4);
                        let extra = combine_extra_public(&extra_pub, upnp);
                        let locals = st.transport.refresh_local_addrs(&last_stun);
                        let reach = DirectReachability::from_sources(&locals, &extra, &last_stun);
                        if *st.reachability.read().await != reach {
                            *st.reachability.write().await = reach.clone();
                            sync_heartbeat(&st, &reach.direct_addrs).await;
                            publish_snapshot(&st, true).await;
                        }
                    }
                    _ = stun_tick.tick() => {
                        if st.ended_tx.borrow().is_some() {
                            break;
                        }
                        if !servers.is_empty() {
                            let probed = st
                                .transport
                                .probe_stun(&servers, REFRESH_STUN_TIMEOUT)
                                .await;
                            if !probed.is_empty() {
                                last_stun = probed;
                            }
                        }
                        let upnp = upnp_rx.as_ref().and_then(|rx| *rx.borrow()).map(SocketAddr::V4);
                        let extra = combine_extra_public(&extra_pub, upnp);
                        let locals = st.transport.refresh_local_addrs(&last_stun);
                        let reach = DirectReachability::from_sources(&locals, &extra, &last_stun);
                        if *st.reachability.read().await != reach {
                            *st.reachability.write().await = reach.clone();
                            sync_heartbeat(&st, &reach.direct_addrs).await;
                            publish_snapshot(&st, true).await;
                        }
                    }
                    _ = hb_tick.tick() => {
                        if st.ended_tx.borrow().is_some() {
                            break;
                        }
                        let addrs = st.reachability.read().await.direct_addrs.clone();
                        sync_heartbeat(&st, &addrs).await;
                    }
                }
            }
            drop(pm);
        }));
    }

    // Task 5: Poll gizlet.io for active member peer endpoints and send same-socket UDP hole-punches.
    if cfg.control_plane.is_some() {
        let st = shared.clone();
        let mut stop = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            log_discovered_peer_diagnostics(&st).await;
            punch_unconnected_peers(&st).await;
            let mut poll_tick = tokio::time::interval(PEER_POLL_INTERVAL);
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            poll_tick.tick().await;
            let mut punch_tick = tokio::time::interval(PUNCH_INTERVAL);
            punch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            punch_tick.tick().await;
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = poll_tick.tick() => {
                        if st.ended_tx.borrow().is_some() {
                            break;
                        }
                        if poll_discovered_peers(&st).await {
                            publish_snapshot(&st, true).await;
                            log_discovered_peer_diagnostics(&st).await;
                            punch_unconnected_peers(&st).await;
                        }
                    }
                    _ = punch_tick.tick() => {
                        if st.ended_tx.borrow().is_some() {
                            break;
                        }
                        punch_unconnected_peers(&st).await;
                    }
                }
            }
        }));
    }

    // Task 4: 1-second telemetry ticker (TX/RX bps, broadcast pps, peer RTT snapshots).
    {
        let st = shared.clone();
        let mut stop = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            let mut prev_tx = 0u64;
            let mut prev_rx = 0u64;
            let mut prev_bcast = 0u64;
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = tick.tick() => {
                        let cur_tx = st.tx_bytes_total.load(Ordering::Relaxed);
                        let cur_rx = st.rx_bytes_total.load(Ordering::Relaxed);
                        let cur_bcast = st.bcast_packets.load(Ordering::Relaxed);
                        st.tx_bps_total.store(cur_tx.saturating_sub(prev_tx), Ordering::Relaxed);
                        st.rx_bps_total.store(cur_rx.saturating_sub(prev_rx), Ordering::Relaxed);
                        st.bcast_pps.store(cur_bcast.saturating_sub(prev_bcast), Ordering::Relaxed);
                        prev_tx = cur_tx;
                        prev_rx = cur_rx;
                        prev_bcast = cur_bcast;

                        let peers: Vec<Arc<PeerSlot>> = st.peers.read().await.values().cloned().collect();
                        for p in peers {
                            let t = p.tx_bytes.load(Ordering::Relaxed);
                            let r = p.rx_bytes.load(Ordering::Relaxed);
                            let pt = p.last_tx.swap(t, Ordering::Relaxed);
                            let pr = p.last_rx.swap(r, Ordering::Relaxed);
                            p.tx_bps.store(t.saturating_sub(pt), Ordering::Relaxed);
                            p.rx_bps.store(r.saturating_sub(pr), Ordering::Relaxed);
                        }
                        publish_snapshot(&st, true).await;
                    }
                }
            }
        }));
    }

    info!(gateway_id = %shared.gateway_id, endpoint_id = %shared.endpoint_id, subnet = %net, "Gateway Host started");

    Ok(HostHandle {
        endpoint,
        shared,
        shutdown_tx,
        snapshot_rx,
        tasks,
    })
}

fn combine_extra_public(configured: &[SocketAddr], upnp: Option<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = configured.to_vec();
    if let Some(addr) = upnp
        && !out.contains(&addr)
    {
        out.push(addr);
    }
    out
}

async fn poll_discovered_peers(st: &Arc<SharedHost>) -> bool {
    let Some(cp) = &st.control_plane else {
        return false;
    };
    if st.ended_tx.borrow().is_some() {
        return false;
    }
    match cp.api.list_peers(&cp.token, &st.gateway_id).await {
        Ok(resp) => {
            st.rev.fetch_max(resp.rev, Ordering::SeqCst);
            let mut guard = st.discovered_peers.write().await;
            if *guard != resp.peers {
                *guard = resp.peers;
                return true;
            }
            false
        }
        Err(crate::api::ApiError::Remote { status, .. }) if matches!(status, 401 | 403 | 404) => {
            let reason = if status == 404 {
                END_GATEWAY_DELETED
            } else {
                END_UNAUTHORIZED
            };
            warn!(gateway_id = %st.gateway_id, status, reason, "gizlet.io refused peer poll; stopping");
            end_host(st, reason).await;
            false
        }
        Err(e) => {
            debug!("gateway peer poll failed: {e}");
            false
        }
    }
}

async fn log_discovered_peer_diagnostics(st: &SharedHost) {
    let reach = st.reachability.read().await.clone();
    let connected_ids: HashSet<String> = st
        .peers
        .read()
        .await
        .values()
        .map(|p| p.endpoint_id.clone())
        .collect();
    let discovered = st.discovered_peers.read().await.clone();
    for peer in &discovered {
        if peer.endpoint_id == st.endpoint_id || connected_ids.contains(&peer.endpoint_id) {
            continue;
        }
        if let Some(mismatch) = reach.diagnose_peer_addrs(&peer.direct_addrs) {
            info!(
                gateway_id = %st.gateway_id,
                peer_endpoint_id = %peer.endpoint_id,
                code = mismatch.code(),
                host_families = mismatch.local.label(),
                peer_families = mismatch.remote.label(),
                "{}",
                mismatch.detail("host", "peer")
            );
        }
    }
}

async fn punch_unconnected_peers(st: &Arc<SharedHost>) {
    let connected_ids: HashSet<String> = st
        .peers
        .read()
        .await
        .values()
        .map(|p| p.endpoint_id.clone())
        .collect();
    let candidates = st.discovered_peers.read().await.clone();
    for peer in candidates {
        if peer.endpoint_id == st.endpoint_id || connected_ids.contains(&peer.endpoint_id) {
            continue;
        }
        for raw in &peer.direct_addrs {
            if let Ok(addr) = raw.parse::<SocketAddr>()
                && is_valid_direct_addr(addr)
            {
                let _ = st.transport.send_punch(addr).await;
            }
        }
    }
}

async fn sync_heartbeat(st: &Arc<SharedHost>, direct_addrs: &[String]) {
    let Some(cp) = &st.control_plane else {
        return;
    };
    // An ended host must not re-register itself if the other computer later lets go.
    if st.ended_tx.borrow().is_some() {
        return;
    }
    match cp
        .api
        .put_endpoint(
            &cp.token,
            &st.gateway_id,
            &st.endpoint_id,
            direct_addrs,
            false,
        )
        .await
    {
        Ok(resp) => {
            st.rev.fetch_max(resp.rev, Ordering::SeqCst);
            st.shared.store(resp.shared, Ordering::SeqCst);
            st.pool
                .lock()
                .await
                .set_max_devices(resp.max_devices as usize);

            let mut new_kicked = HashMap::new();
            for k in &resp.kicked {
                new_kicked.insert(k.user_id.clone(), k.kicked_at);
            }
            *st.kicked.write().await = new_kicked;

            let mut disconnected_any = false;
            for k in &resp.kicked {
                if disconnect_user(st, &k.user_id, "kicked").await {
                    disconnected_any = true;
                }
            }
            let mut peers_changed = false;
            {
                let mut guard = st.discovered_peers.write().await;
                if *guard != resp.peers {
                    *guard = resp.peers;
                    peers_changed = true;
                }
            }
            if disconnected_any {
                broadcast_peers(st).await;
            }
            if disconnected_any || peers_changed {
                publish_snapshot(st, true).await;
            }
            if peers_changed {
                log_discovered_peer_diagnostics(st).await;
                punch_unconnected_peers(st).await;
            }
        }
        Err(crate::api::ApiError::Remote { status, .. })
            if matches!(status, 401 | 403 | 404 | 409) =>
        {
            let reason = match status {
                409 => END_TAKEN_OVER,
                404 => END_GATEWAY_DELETED,
                _ => END_UNAUTHORIZED,
            };
            warn!(gateway_id = %st.gateway_id, status, reason, "gizlet.io refused the heartbeat; stopping");
            end_host(st, reason).await;
        }
        Err(e) => {
            warn!("gateway heartbeat failed: {e}");
        }
    }
}

/// Stop serving after gizlet.io refused the heartbeat: disconnect every peer (they reconnect
/// through gizlet.io, which now points at whoever hosts the Gateway) and report `reason`.
async fn end_host(st: &Arc<SharedHost>, reason: &str) {
    if st.ended_tx.borrow().is_some() {
        return;
    }
    disconnect_all(st).await;
    st.ended_tx.send_replace(Some(reason.to_string()));
    publish_snapshot(st, false).await;
}

/// Tell every peer the Gateway stopped and close their connections.
async fn disconnect_all(st: &Arc<SharedHost>) {
    let peers: Vec<Arc<PeerSlot>> = st.peers.write().await.drain().map(|(_, p)| p).collect();
    let mut pool = st.pool.lock().await;
    for p in peers {
        pool.release(p.ipv4);
        let _ = p.ctrl_tx.try_send(ServerMsg::Kick {
            reason: "gateway_stopped".into(),
        });
        p.conn.close(0u32.into(), b"gateway_stopped");
    }
}

async fn disconnect_user(st: &Arc<SharedHost>, user_id: &str, reason: &str) -> bool {
    let targets: Vec<Arc<PeerSlot>> = {
        let mut peers = st.peers.write().await;
        let ips: Vec<Ipv4Addr> = peers
            .iter()
            .filter(|(_, p)| p.user_id == user_id)
            .map(|(ip, _)| *ip)
            .collect();
        let mut removed = Vec::with_capacity(ips.len());
        for ip in ips {
            if let Some(slot) = peers.remove(&ip) {
                removed.push(slot);
            }
        }
        removed
    };
    if targets.is_empty() {
        return false;
    }
    let mut pool = st.pool.lock().await;
    for p in targets {
        pool.release(p.ipv4);
        let _ = p.ctrl_tx.try_send(ServerMsg::Kick {
            reason: reason.to_string(),
        });
        let code = if reason == "kicked" { 1u32 } else { 0u32 };
        p.conn.close(code.into(), reason.as_bytes());
    }
    true
}

async fn verify_with_refresh(
    st: &Arc<SharedHost>,
    ticket: &str,
) -> Result<crate::ticket::GatewayTicketClaims, TicketError> {
    let min_rev = st.rev.load(Ordering::SeqCst);
    let kicked = st.kicked.read().await.clone();
    let res =
        st.keys
            .read()
            .await
            .verify_gateway_ticket(ticket, &st.gateway_id, min_rev, &kicked, None);

    if let Err(TicketError::UnknownKid(_)) = &res
        && let Some(cp) = &st.control_plane
    {
        let should_refresh = {
            let mut last = st.last_key_refresh.lock().await;
            match *last {
                Some(t) if t.elapsed() < KEY_REFRESH_COOLDOWN => false,
                _ => {
                    *last = Some(Instant::now());
                    true
                }
            }
        };
        if should_refresh && let Ok(jwks) = cp.api.fetch_lan_keys().await {
            st.keys.write().await.merge_jwk_set(&jwks);
        }
        return st.keys.read().await.verify_gateway_ticket(
            ticket,
            &st.gateway_id,
            min_rev,
            &kicked,
            None,
        );
    }
    res
}

async fn handle_peer_connection(st: Arc<SharedHost>, conn: Connection) {
    if st.ended_tx.borrow().is_some() {
        conn.close(0u32.into(), b"gateway_stopped");
        return;
    }
    let (mut send, mut recv) =
        match tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await {
            Ok(Ok(pair)) => pair,
            _ => {
                conn.close(2u32.into(), b"handshake_timeout");
                return;
            }
        };

    let hello = match tokio::time::timeout(
        Duration::from_secs(10),
        read_frame::<_, ClientMsg>(&mut recv),
    )
    .await
    {
        Ok(Ok(ClientMsg::Hello {
            ticket,
            hostname,
            lan_key,
        })) => (ticket, hostname, lan_key),
        _ => {
            let _ = write_frame(
                &mut send,
                &ServerMsg::Kick {
                    reason: "unauthorized".into(),
                },
            )
            .await;
            conn.close(3u32.into(), b"bad_hello");
            return;
        }
    };

    let claims = match verify_with_refresh(&st, &hello.0).await {
        Ok(c) => c,
        Err(err) => {
            let reason = match err {
                TicketError::Kicked => "kicked",
                _ => "unauthorized",
            };
            debug!("rejected peer ticket: {err}");
            let _ = write_frame(
                &mut send,
                &ServerMsg::Kick {
                    reason: reason.into(),
                },
            )
            .await;
            conn.close(4u32.into(), reason.as_bytes());
            return;
        }
    };

    let assigned_ip = {
        let mut pool = st.pool.lock().await;
        match pool.allocate() {
            Some(ip) => ip,
            None => {
                let _ = write_frame(
                    &mut send,
                    &ServerMsg::Kick {
                        reason: "full".into(),
                    },
                )
                .await;
                conn.close(5u32.into(), b"full");
                return;
            }
        }
    };

    let hostname = sanitize_hostname(&hello.1);
    let lan_key = hello.2.filter(|k| valid_lan_key(k));
    let shared_net = st.shared.load(Ordering::SeqCst) || claims.sub != st.owner_user_id;
    let assigned_msg = ServerMsg::Assigned {
        ipv4: format!("{assigned_ip}/24"),
        gw_ipv4: st.net.gateway().to_string(),
        mtu: LAN_MTU,
        shared: shared_net,
    };
    if write_frame(&mut send, &assigned_msg).await.is_err() {
        st.pool.lock().await.release(assigned_ip);
        conn.close(6u32.into(), b"write_assigned_failed");
        return;
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ServerMsg>(32);
    let conn_id = st.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let slot = Arc::new(PeerSlot {
        conn_id,
        endpoint_id: conn.remote_id().to_string(),
        user_id: claims.sub.clone(),
        handle: claims.handle.clone(),
        hostname: hostname.clone(),
        client: claims.client.clone(),
        ipv4: assigned_ip,
        lan_key,
        conn: conn.clone(),
        ctrl_tx: ctrl_tx.clone(),
        bcast_bucket: Mutex::new(TokenBucket::new(BROADCAST_LIMIT_PPS)),
        tx_bytes: AtomicU64::new(0),
        rx_bytes: AtomicU64::new(0),
        last_tx: AtomicU64::new(0),
        last_rx: AtomicU64::new(0),
        tx_bps: AtomicU64::new(0),
        rx_bps: AtomicU64::new(0),
    });

    st.peers.write().await.insert(assigned_ip, slot.clone());
    info!(ipv4 = %assigned_ip, user = %claims.handle, hostname = %hostname, "peer joined gateway");
    broadcast_peers(&st).await;
    publish_snapshot(&st, true).await;

    // Control writer task
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = ctrl_rx.recv().await {
            if write_frame(&mut send, &msg).await.is_err() {
                break;
            }
        }
    });

    // Control reader task (handles Ping -> Pong)
    let ctrl_tx_pong = ctrl_tx.clone();
    let reader_task = tokio::spawn(async move {
        while let Ok(msg) = read_frame::<_, ClientMsg>(&mut recv).await {
            if let ClientMsg::Ping { seq } = msg {
                let _ = ctrl_tx_pong.try_send(ServerMsg::Pong { seq });
            }
        }
    });

    // Datagram receive loop: Client -> Gateway router
    while let Ok(pkt) = conn.read_datagram().await {
        let len = pkt.len() as u64;
        slot.rx_bytes.fetch_add(len, Ordering::Relaxed);
        st.rx_bytes_total.fetch_add(len, Ordering::Relaxed);
        route_from_peer(&st, &slot, pkt).await;
    }

    writer_task.abort();
    reader_task.abort();

    // Release IPv4 slot only if this exact connection still owns it.
    let mut removed = false;
    {
        let mut peers = st.peers.write().await;
        if let Some(cur) = peers.get(&assigned_ip)
            && cur.conn_id == conn_id
        {
            peers.remove(&assigned_ip);
            removed = true;
        }
    }
    if removed {
        st.pool.lock().await.release(assigned_ip);
        info!(ipv4 = %assigned_ip, user = %claims.handle, "peer left gateway");
        broadcast_peers(&st).await;
        publish_snapshot(&st, true).await;
    }
}

async fn route_from_host(st: &Arc<SharedHost>, pkt: &[u8]) {
    let Some(hdr) = parse_ipv4(pkt) else {
        return;
    };
    let net = st.net;
    if hdr.src != net.gateway() {
        return;
    }

    if net.is_unicast(hdr.dst) {
        if hdr.dst == net.gateway() {
            return;
        }
        let target = st.peers.read().await.get(&hdr.dst).cloned();
        if let Some(peer) = target {
            let bytes = Bytes::copy_from_slice(pkt);
            if peer.conn.send_datagram(bytes).is_ok() {
                let len = pkt.len() as u64;
                peer.tx_bytes.fetch_add(len, Ordering::Relaxed);
                st.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
        }
    } else if is_replicated_discovery(net, &hdr, pkt) {
        let peers: Vec<Arc<PeerSlot>> = st.peers.read().await.values().cloned().collect();
        if peers.is_empty() {
            return;
        }
        st.bcast_packets.fetch_add(1, Ordering::Relaxed);
        let bytes = Bytes::copy_from_slice(pkt);
        for peer in peers {
            if peer.conn.send_datagram(bytes.clone()).is_ok() {
                let len = pkt.len() as u64;
                peer.tx_bytes.fetch_add(len, Ordering::Relaxed);
                st.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
        }
    }
}

async fn route_from_peer(st: &Arc<SharedHost>, sender: &Arc<PeerSlot>, pkt: Bytes) {
    let Some(hdr) = parse_ipv4(&pkt) else {
        return;
    };
    // Rule 1: strict source-IP anti-spoofing check.
    if hdr.src != sender.ipv4 {
        return;
    }

    let net = st.net;
    // Rule 2: destined to Gateway host itself (10.199.n.1).
    if hdr.dst == net.gateway() {
        let _ = st.tun.send(&pkt).await;
        return;
    }

    // Rule 3: destined to another active peer inside 10.199.n.2..=254.
    if net.is_unicast(hdr.dst) {
        if hdr.dst == sender.ipv4 {
            return;
        }
        let target = st.peers.read().await.get(&hdr.dst).cloned();
        if let Some(peer) = target {
            let len = pkt.len() as u64;
            if peer.conn.send_datagram(pkt).is_ok() {
                peer.tx_bytes.fetch_add(len, Ordering::Relaxed);
                st.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
        }
        return;
    }

    // Rule 4: LAN broadcast / whitelisted discovery multicast (rate-limited to 64 pps, no echo).
    if is_replicated_discovery(net, &hdr, &pkt) {
        if !sender.bcast_bucket.lock().await.allow(Instant::now()) {
            return;
        }
        st.bcast_packets.fetch_add(1, Ordering::Relaxed);

        // Deliver to Host OS: rewrite broadcasts to unicast 10.199.n.1 on macOS utun, or reflect multicast.
        if is_discovery_multicast(&hdr, &pkt)
            && let (Some(reflector), Some((_, dport))) =
                (&st.reflector, transport_ports(&hdr, &pkt))
            && hdr.total_len >= hdr.ihl + 8
        {
            reflector
                .deliver_remote_multicast(hdr.dst, dport, &pkt[hdr.ihl + 8..hdr.total_len])
                .await;
        }
        if cfg!(target_os = "macos") && is_lan_broadcast(net, &hdr, &pkt) {
            let mut rewritten = pkt.to_vec();
            if rewrite_dst_ipv4(&mut rewritten, net.gateway()) {
                let _ = st.tun.send(&rewritten).await;
            }
        } else {
            let _ = st.tun.send(&pkt).await;
        }

        // Replicate to all other active peers (never back to sender).
        let others: Vec<Arc<PeerSlot>> = st
            .peers
            .read()
            .await
            .values()
            .filter(|p| p.conn_id != sender.conn_id)
            .cloned()
            .collect();
        for peer in others {
            let len = pkt.len() as u64;
            if peer.conn.send_datagram(pkt.clone()).is_ok() {
                peer.tx_bytes.fetch_add(len, Ordering::Relaxed);
                st.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
        }
    }
    // Rule 5: external/public destinations are silently dropped.
}

fn describe_conn_path(conn: &Connection) -> (Option<String>, Option<u32>) {
    let paths = conn.paths();
    let best = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next());
    let Some(p) = best else {
        return (Some("p2p".into()), None);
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
    (Some(label.to_string()), rtt_ms)
}

fn build_peer_list(
    st: &SharedHost,
    peers: &[Arc<PeerSlot>],
    viewer_user_id: Option<&str>,
) -> Vec<PeerInfo> {
    let mut out = Vec::with_capacity(peers.len() + 1);
    out.push(PeerInfo {
        user_id: Some(st.owner_user_id.clone()),
        handle: String::new(),
        hostname: st.hostname.clone(),
        ipv4: st.net.gateway().to_string(),
        client: "gateway".into(),
        role: "gateway".into(),
        lan_key: None,
        path: Some("local".into()),
        rtt_ms: Some(0),
        tx_bps: st.tx_bps_total.load(Ordering::Relaxed),
        rx_bps: st.rx_bps_total.load(Ordering::Relaxed),
    });
    for p in peers {
        let (path, rtt_ms) = describe_conn_path(&p.conn);
        // Privacy isolation: only include `lan_key` when viewer belongs to the same Gizlet user_id.
        let allow_lan_key = viewer_user_id == Some(p.user_id.as_str());
        out.push(PeerInfo {
            user_id: Some(p.user_id.clone()),
            handle: p.handle.clone(),
            hostname: p.hostname.clone(),
            ipv4: p.ipv4.to_string(),
            client: p.client.clone(),
            role: "member".into(),
            lan_key: if allow_lan_key {
                p.lan_key.clone()
            } else {
                None
            },
            path,
            rtt_ms,
            tx_bps: p.tx_bps.load(Ordering::Relaxed),
            rx_bps: p.rx_bps.load(Ordering::Relaxed),
        });
    }
    out.sort_by(|a, b| a.ipv4.cmp(&b.ipv4));
    out
}

async fn broadcast_peers(st: &Arc<SharedHost>) {
    let peers: Vec<Arc<PeerSlot>> = st.peers.read().await.values().cloned().collect();
    for recipient in &peers {
        let list = build_peer_list(st, &peers, Some(&recipient.user_id));
        let _ = recipient.ctrl_tx.try_send(ServerMsg::Peers { peers: list });
    }
}

async fn publish_snapshot(st: &Arc<SharedHost>, running: bool) {
    let peers: Vec<Arc<PeerSlot>> = st.peers.read().await.values().cloned().collect();
    // The status page belongs to the Host owner, so expose lan_key ONLY for owner's own handhelds.
    let peer_views = build_peer_list(st, &peers, Some(&st.owner_user_id))
        .into_iter()
        .filter(|p| p.role != "gateway")
        .collect();
    let max_devices = st.pool.lock().await.max_devices();
    let reachability = st.reachability.read().await.clone();
    let discovered_peers = st.discovered_peers.read().await.clone();
    let connected_endpoint_ids: Vec<String> = peers.iter().map(|p| p.endpoint_id.clone()).collect();
    let ended = st.ended_tx.borrow().clone();
    let snap = HostSnapshot {
        running: running && ended.is_none(),
        ended,
        net: st.net.n(),
        gateway_id: st.gateway_id.clone(),
        gateway_name: st.gateway_name.clone(),
        endpoint_id: st.endpoint_id.clone(),
        ipv4: format!("{}/24", st.net.gateway()),
        mtu: LAN_MTU,
        max_devices,
        rev: st.rev.load(Ordering::SeqCst),
        shared: st.shared.load(Ordering::SeqCst),
        tx_bps: st.tx_bps_total.load(Ordering::Relaxed),
        rx_bps: st.rx_bps_total.load(Ordering::Relaxed),
        broadcast_pps: st.bcast_pps.load(Ordering::Relaxed),
        reachability,
        peers: peer_views,
        discovered_peers,
        connected_endpoint_ids,
    };
    let _ = st.snapshot_tx.send(snap);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientConfig, DirectDialTarget, start_client};
    use crate::ipv4::{build_tcp_ipv4, build_udp_ipv4};
    use crate::ticket::{EXPECTED_TYP, GatewayTicketClaims, Jwk, sign_test_ticket};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn end_to_end_iroh_star_router_enforces_security_broadcast_and_kick() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let kid = "e2e-kid";
        let mut ks = KeyStore::empty();
        ks.insert_jwk(&Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes()),
            kid: kid.into(),
            alg: Some("EdDSA".into()),
        });

        let net = LanNet::DEFAULT_HOST;
        let gw = net.gateway();
        let (host_tun, host_os_tx, mut host_os_rx) = TunDevice::channel_pair("host-tun");
        let host = start_host(
            HostConfig {
                net,
                gateway_id: "gw_e2e_test".into(),
                gateway_name: "Weekend LAN".into(),
                owner_user_id: "u_owner".into(),
                hostname: "MacBook-Pro".into(),
                max_devices: 32,
                rev: 1,
                shared: true,
                bind_port: None,
                extra_public_addrs: vec![],
                takeover: false,
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                key_store: Some(ks),
            },
            Some(host_tun),
        )
        .await
        .unwrap();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let make_ticket = |sub: &str, handle: &str| {
            sign_test_ticket(
                &sk,
                kid,
                EXPECTED_TYP,
                &GatewayTicketClaims {
                    iss: "gizlet.io".into(),
                    aud: "gateway:gw_e2e_test".into(),
                    sub: sub.into(),
                    handle: handle.into(),
                    client: "gizlet-os".into(),
                    rev: 1,
                    iat: now,
                    exp: now + 300,
                    jti: format!("jti-{sub}"),
                },
            )
        };

        let host_addr = host.endpoint_addr();
        let owner_lan_key = "a".repeat(64);
        let (c1_tun, c1_os_tx, mut c1_os_rx) = TunDevice::channel_pair("c1-tun");
        let c1 = start_client(
            ClientConfig {
                gateway_id: "gw_e2e_test".into(),
                hostname: "gizlet-owner".into(),
                lan_key: Some(owner_lan_key.clone()),
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                direct_override: Some(DirectDialTarget {
                    addr: host_addr.clone(),
                    ticket: make_ticket("u_owner", "owner"),
                    gateway_name: "Weekend LAN".into(),
                }),
            },
            Some(c1_tun),
        )
        .await
        .unwrap();

        let (c2_tun, c2_os_tx, mut c2_os_rx) = TunDevice::channel_pair("c2-tun");
        let c2 = start_client(
            ClientConfig {
                gateway_id: "gw_e2e_test".into(),
                hostname: "r36-alice".into(),
                lan_key: Some("b".repeat(64)),
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                direct_override: Some(DirectDialTarget {
                    addr: host_addr,
                    ticket: make_ticket("u_alice", "alice"),
                    gateway_name: "Weekend LAN".into(),
                }),
            },
            Some(c2_tun),
        )
        .await
        .unwrap();

        // Wait until both clients are connected and have Peers lists.
        let mut s1 = c1.subscribe();
        let mut s2 = c2.subscribe();
        tokio::time::timeout(Duration::from_secs(10), async {
            while s1.borrow().peers.len() < 3 || s2.borrow().peers.len() < 3 {
                tokio::select! {
                    _ = s1.changed() => {}
                    _ = s2.changed() => {}
                }
            }
        })
        .await
        .unwrap();

        let ip1: Ipv4Addr = s1.borrow().ipv4.split('/').next().unwrap().parse().unwrap();
        let ip2: Ipv4Addr = s2.borrow().ipv4.split('/').next().unwrap().parse().unwrap();
        assert_ne!(ip1, ip2);

        // Privacy check: Alice's Peers list MUST NOT contain Owner's lan_key.
        let alice_sees_owner = s2
            .borrow()
            .peers
            .iter()
            .find(|p| p.hostname == "gizlet-owner")
            .unwrap()
            .clone();
        assert_eq!(alice_sees_owner.lan_key, None);

        // Host snapshot (owner) DOES see owner's handheld lan_key, NOT Alice's.
        let hsnap = host.snapshot();
        assert_eq!(
            hsnap
                .peers
                .iter()
                .find(|p| p.hostname == "gizlet-owner")
                .unwrap()
                .lan_key
                .as_deref(),
            Some(owner_lan_key.as_str())
        );
        assert_eq!(
            hsnap
                .peers
                .iter()
                .find(|p| p.hostname == "r36-alice")
                .unwrap()
                .lan_key,
            None
        );

        // 1. Client 1 -> Host unicast UDP works.
        assert!(net.is_unicast(ip1) && net.is_unicast(ip2));
        assert_eq!(s1.borrow().gw_ipv4, "10.199.1.1");
        assert_eq!(host.snapshot().net, 1);
        assert_eq!(host.snapshot().ipv4, "10.199.1.1/24");
        let p_to_host = build_udp_ipv4(ip1, 5000, gw, 27312, b"psp-host").unwrap();
        c1_os_tx.send(Bytes::from(p_to_host)).await.unwrap();
        let got_host = tokio::time::timeout(Duration::from_secs(5), host_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got_host[28..], b"psp-host");

        // 2. Spoofed source IP from Alice is dropped by Gateway.
        let spoofed = build_udp_ipv4(ip1, 5001, gw, 27312, b"spoof").unwrap();
        c2_os_tx.send(Bytes::from(spoofed)).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), host_os_rx.recv())
                .await
                .is_err()
        );

        // 3. Shared Gateway port guard: Alice -> Owner TCP:80 dropped; TCP:22 & TCP:443 allowed.
        c2_os_tx
            .send(Bytes::from(build_tcp_ipv4(ip2, 40000, ip1, 80)))
            .await
            .unwrap();
        c2_os_tx
            .send(Bytes::from(build_tcp_ipv4(ip2, 40001, ip1, 22)))
            .await
            .unwrap();
        c2_os_tx
            .send(Bytes::from(build_tcp_ipv4(ip2, 40002, ip1, 443)))
            .await
            .unwrap();
        let mut allowed_ports = Vec::with_capacity(2);
        for _ in 0..2 {
            let got_c1 = tokio::time::timeout(Duration::from_secs(5), c1_os_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let (_, dport) = transport_ports(&parse_ipv4(&got_c1).unwrap(), &got_c1).unwrap();
            allowed_ports.push(dport);
        }
        allowed_ports.sort_unstable();
        assert_eq!(allowed_ports, vec![22, 443]);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), c1_os_rx.recv())
                .await
                .is_err()
        );

        // 4. Broadcast from Host -> both clients receive it.
        let bcast = build_udp_ipv4(gw, 55435, net.broadcast(), 55435, b"retroarch").unwrap();
        host_os_tx.send(Bytes::from(bcast)).await.unwrap();
        let b1 = tokio::time::timeout(Duration::from_secs(5), c1_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let b2 = tokio::time::timeout(Duration::from_secs(5), c2_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b1[28..], b"retroarch");
        assert_eq!(&b2[28..], b"retroarch");

        // 5. Ping over control stream succeeds.
        let rtt = c1.ping().await.unwrap();
        assert!(rtt < 5_000);

        // 6. Kicking Alice disconnects Alice immediately while Owner stays connected!
        host.kick_user("u_alice", Some(2)).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while s2.borrow().state != "kicked" {
                if s2.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(s2.borrow().state, "kicked");
        assert_eq!(c1.snapshot().state, "connected");
        // Verify Owner -> Host traffic still flows seamlessly after Alice was kicked.
        let still_ok = build_udp_ipv4(ip1, 5002, gw, 27312, b"still-playing").unwrap();
        c1_os_tx.send(Bytes::from(still_ok)).await.unwrap();
        let got_after = tokio::time::timeout(Duration::from_secs(5), host_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got_after[28..], b"still-playing");

        c1.stop().await;
        c2.stop().await;
        host.stop().await;
    }

    fn test_keys() -> (SigningKey, KeyStore) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut ks = KeyStore::empty();
        ks.insert_jwk(&Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes()),
            kid: "two-hosts".into(),
            alg: Some("EdDSA".into()),
        });
        (sk, ks)
    }

    fn ticket(sk: &SigningKey, gateway_id: &str, sub: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        sign_test_ticket(
            sk,
            "two-hosts",
            EXPECTED_TYP,
            &GatewayTicketClaims {
                iss: "gizlet.io".into(),
                aud: format!("gateway:{gateway_id}"),
                sub: sub.into(),
                handle: sub.into(),
                client: "gizlet-os".into(),
                rev: 1,
                iat: now,
                exp: now + 300,
                jti: format!("jti-{gateway_id}-{sub}"),
            },
        )
    }

    async fn host_on(
        net: LanNet,
        gateway_id: &str,
        ks: KeyStore,
    ) -> (HostHandle, mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) {
        let (tun, os_tx, os_rx) = TunDevice::channel_pair(format!("host-{}", net.n()));
        let host = start_host(
            HostConfig {
                net,
                gateway_id: gateway_id.into(),
                gateway_name: gateway_id.into(),
                owner_user_id: "u_owner".into(),
                hostname: "Desk".into(),
                max_devices: 32,
                rev: 1,
                shared: true,
                bind_port: None,
                extra_public_addrs: vec![],
                takeover: false,
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                key_store: Some(ks),
            },
            Some(tun),
        )
        .await
        .unwrap();
        (host, os_tx, os_rx)
    }

    async fn client_of(
        host: &HostHandle,
        gateway_id: &str,
        ticket: String,
    ) -> (
        crate::client::ClientHandle,
        mpsc::Sender<Bytes>,
        mpsc::Receiver<Bytes>,
    ) {
        let (tun, os_tx, os_rx) = TunDevice::channel_pair(format!("client-{gateway_id}"));
        let client = start_client(
            ClientConfig {
                gateway_id: gateway_id.into(),
                hostname: format!("r36-{gateway_id}"),
                lan_key: None,
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                direct_override: Some(DirectDialTarget {
                    addr: host.endpoint_addr(),
                    ticket,
                    gateway_name: gateway_id.into(),
                }),
            },
            Some(tun),
        )
        .await
        .unwrap();
        let mut sub = client.subscribe();
        tokio::time::timeout(Duration::from_secs(10), async {
            while sub.borrow().state != "connected" {
                sub.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        (client, os_tx, os_rx)
    }

    #[tokio::test]
    async fn two_hosts_on_one_computer_serve_separate_subnets() {
        let (sk, ks) = test_keys();
        let one = LanNet::new(1);
        let two = LanNet::new(2);
        let (h1, h1_os_tx, mut h1_os_rx) = host_on(one, "gw_lan_one", ks.clone()).await;
        let (h2, _h2_os_tx, mut h2_os_rx) = host_on(two, "gw_lan_two", ks).await;
        assert_ne!(h1.endpoint_id(), h2.endpoint_id());
        assert_eq!(h1.snapshot().ipv4, "10.199.1.1/24");
        assert_eq!(h2.snapshot().ipv4, "10.199.2.1/24");

        let (c1, c1_os_tx, mut c1_os_rx) =
            client_of(&h1, "gw_lan_one", ticket(&sk, "gw_lan_one", "u_owner")).await;
        let (c2, c2_os_tx, mut c2_os_rx) =
            client_of(&h2, "gw_lan_two", ticket(&sk, "gw_lan_two", "u_owner")).await;
        let ip1: Ipv4Addr = c1
            .snapshot()
            .ipv4
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let ip2: Ipv4Addr = c2
            .snapshot()
            .ipv4
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 199, 1, 2));
        assert_eq!(ip2, Ipv4Addr::new(10, 199, 2, 2));
        assert_eq!(c1.snapshot().gw_ipv4, "10.199.1.1");
        assert_eq!(c2.snapshot().gw_ipv4, "10.199.2.1");

        // A ticket for one Gateway is refused by the other.
        let (tun, _tx, _rx) = TunDevice::channel_pair("wrong-gw");
        let wrong = start_client(
            ClientConfig {
                gateway_id: "gw_lan_two".into(),
                hostname: "r36-wrong".into(),
                lan_key: None,
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                direct_override: Some(DirectDialTarget {
                    addr: h2.endpoint_addr(),
                    ticket: ticket(&sk, "gw_lan_one", "u_owner"),
                    gateway_name: "gw_lan_two".into(),
                }),
            },
            Some(tun),
        )
        .await
        .unwrap();
        let mut ws = wrong.subscribe();
        tokio::time::timeout(Duration::from_secs(10), async {
            while ws.borrow().state != "disconnected" {
                ws.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert!(wrong.snapshot().ipv4.is_empty());

        // Each device reaches its own Gateway (the computer) at 10.199.n.1.
        c1_os_tx
            .send(Bytes::from(
                build_udp_ipv4(ip1, 5000, one.gateway(), 27312, b"to-one").unwrap(),
            ))
            .await
            .unwrap();
        c2_os_tx
            .send(Bytes::from(
                build_udp_ipv4(ip2, 5000, two.gateway(), 27312, b"to-two").unwrap(),
            ))
            .await
            .unwrap();
        let got1 = tokio::time::timeout(Duration::from_secs(5), h1_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let got2 = tokio::time::timeout(Duration::from_secs(5), h2_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got1[28..], b"to-one");
        assert_eq!(&got2[28..], b"to-two");

        // A device cannot address the other LAN: LAN 1's host drops a packet for 10.199.2.2.
        c1_os_tx
            .send(Bytes::from(
                build_udp_ipv4(ip1, 5001, ip2, 27312, b"cross").unwrap(),
            ))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), c2_os_rx.recv())
                .await
                .is_err()
        );

        // A LAN 1 broadcast reaches LAN 1's device only; a LAN 2-style broadcast sent into
        // LAN 1 is not treated as a broadcast there.
        h1_os_tx
            .send(Bytes::from(
                build_udp_ipv4(one.gateway(), 4445, one.broadcast(), 4445, b"world-1").unwrap(),
            ))
            .await
            .unwrap();
        let b1 = tokio::time::timeout(Duration::from_secs(5), c1_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b1[28..], b"world-1");
        assert!(
            tokio::time::timeout(Duration::from_millis(300), c2_os_rx.recv())
                .await
                .is_err()
        );
        h1_os_tx
            .send(Bytes::from(
                build_udp_ipv4(one.gateway(), 4445, two.broadcast(), 4445, b"wrong-bcast").unwrap(),
            ))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), c1_os_rx.recv())
                .await
                .is_err()
        );

        wrong.stop().await;
        c1.stop().await;
        c2.stop().await;
        h1.stop().await;
        h2.stop().await;
    }

    /// Minimal stand-in for gizlet.io's endpoint API: answers each `PUT` with the next status in
    /// `statuses` (200 bodies are a valid upsert response) and `DELETE` with 204.
    async fn fake_control_plane(
        statuses: Vec<u16>,
    ) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let mut statuses = statuses.into_iter();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                let request_line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                log.lock().unwrap().push(request_line.clone());
                let (status, body) = if request_line.starts_with("PUT ") {
                    match statuses.next().unwrap_or(200) {
                        200 => (
                            200,
                            r#"{"subnet_v4":"10.199.0.0/24","max_devices":32,"rev":1,"owner_user_id":"u_owner","shared":false,"kicked":[]}"#.to_string(),
                        ),
                        409 => (
                            409,
                            r#"{"error":{"code":"host_conflict","message":"another host is online"}}"#.to_string(),
                        ),
                        other => (other, r#"{"error":{"code":"x","message":"x"}}"#.to_string()),
                    }
                } else {
                    (204, String::new())
                };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        (base, seen)
    }

    #[tokio::test]
    async fn host_ends_when_another_computer_takes_the_gateway_over() {
        let (base, seen) = fake_control_plane(vec![200, 409]).await;
        let (_sk, ks) = test_keys();
        let (tun, _os_tx, _os_rx) = TunDevice::channel_pair("taken-over");
        let host = start_host(
            HostConfig {
                net: LanNet::new(3),
                gateway_id: "gw_taken_over".into(),
                gateway_name: "Taken".into(),
                owner_user_id: "u_owner".into(),
                hostname: "Desk".into(),
                max_devices: 32,
                rev: 1,
                shared: false,
                bind_port: None,
                extra_public_addrs: vec![],
                takeover: false,
                wintun_path: None,
                control_plane: Some(HostControlPlane {
                    api: GizletApi::new(&base).unwrap(),
                    token: "token".into(),
                }),
                stun_servers: Some(vec![]),
                key_store: Some(ks),
            },
            Some(tun),
        )
        .await
        .unwrap();
        let mut ended = host.ended();
        assert_eq!(*ended.borrow(), None);

        // The next heartbeat is refused with 409: another computer hosts the Gateway now.
        sync_heartbeat(&host.shared, &[]).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while ended.borrow().is_none() {
                ended.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(ended.borrow().as_deref(), Some(END_TAKEN_OVER));
        assert!(!host.snapshot().running);
        assert_eq!(host.snapshot().ended.as_deref(), Some(END_TAKEN_OVER));

        // Stopping a taken-over host leaves the other computer's endpoint record alone.
        host.stop().await;
        let requests = seen.lock().unwrap().clone();
        let puts: Vec<&String> = requests.iter().filter(|r| r.starts_with("PUT ")).collect();
        assert_eq!(puts.len(), 2, "{requests:?}");
        assert!(
            !requests.iter().any(|r| r.starts_with("DELETE ")),
            "{requests:?}"
        );
    }

    #[tokio::test]
    async fn stun_peer_discovery_and_same_socket_udp_hole_punching_end_to_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (sk, ks) = test_keys();
        let mock_stun = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let stun_addr = mock_stun.local_addr().unwrap();
        let seen_stun_ports = Arc::new(std::sync::Mutex::new(Vec::<u16>::new()));
        let stun_ports_bg = seen_stun_ports.clone();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let Ok((n, from)) = mock_stun.recv_from(&mut buf).await else {
                    break;
                };
                if n >= 20 && crate::stun::is_stun_packet(&buf[..n]) {
                    let txid: [u8; 12] = buf[8..20].try_into().unwrap();
                    stun_ports_bg.lock().unwrap().push(from.port());
                    let synth =
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), from.port());
                    let resp = crate::stun::build_binding_response(txid, synth);
                    let _ = mock_stun.send_to(&resp, from).await;
                }
            }
        });

        // Optional probe socket bound on a real local non-loopback IPv4 so we can observe an
        // actual same-socket `\0GZPUNCH` datagram sent by `punch_unconnected_peers`.
        let punch_probe = crate::discovery::local_socket_addrs(1, None)
            .into_iter()
            .find_map(|sa| match sa {
                SocketAddr::V4(v4) => std::net::UdpSocket::bind((*v4.ip(), 0)).ok(),
                SocketAddr::V6(_) => None,
            })
            .and_then(|s| {
                s.set_nonblocking(true).ok()?;
                tokio::net::UdpSocket::from_std(s).ok()
            });
        let probe_addr = punch_probe.as_ref().and_then(|s| s.local_addr().ok());

        #[derive(Default)]
        struct CpState {
            host_endpoint_id: String,
            host_direct_addrs: Vec<String>,
            host_connect_addr: String,
            peers: Vec<GatewayPeerEndpoint>,
            deleted_peer_queries: Vec<String>,
        }
        let cp_state = Arc::new(std::sync::Mutex::new(CpState::default()));
        if let Some(pa) = probe_addr {
            cp_state.lock().unwrap().peers.push(GatewayPeerEndpoint {
                user_id: "u_probe".into(),
                handle: Some("probe".into()),
                name: "Probe Handheld".into(),
                client: "gizlet-os".into(),
                endpoint_id: "probe_unconnected_ep".into(),
                direct_addrs: vec![pa.to_string()],
                seen_at: "2026-12-22T00:00:00Z".into(),
            });
        }

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let cp_bg = cp_state.clone();
        let ticket_sk = sk.clone();
        let cp_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        content_len = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                    }
                    if let Some(pos) = header_end
                        && buf.len() >= pos + 4 + content_len
                    {
                        break;
                    }
                }
                let head_end = header_end.unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let body_bytes = if head_end + 4 <= buf.len() {
                    &buf[head_end + 4..]
                } else {
                    &[]
                };
                let req_line = head.lines().next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();

                let (status, resp_body) = match (method, path) {
                    ("PUT", p) if p.ends_with("/endpoint") => {
                        let v: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap_or_default();
                        let mut st = cp_bg.lock().unwrap();
                        st.host_endpoint_id =
                            v["endpoint_id"].as_str().unwrap_or_default().to_string();
                        st.host_direct_addrs = v["direct_addrs"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let body = serde_json::json!({
                            "subnet_v4": "10.199.4.0/24",
                            "max_devices": 32,
                            "rev": 1,
                            "owner_user_id": "u_owner",
                            "shared": false,
                            "kicked": [],
                            "peers": st.peers,
                        })
                        .to_string();
                        (200, body)
                    }
                    ("GET", p) if p.ends_with("/peers") => {
                        let st = cp_bg.lock().unwrap();
                        let body = serde_json::json!({
                            "gateway_id": "gw_punch_e2e",
                            "rev": 1,
                            "ttl_seconds": 120,
                            "peers": st.peers,
                        })
                        .to_string();
                        (200, body)
                    }
                    ("POST", p) if p.ends_with("/connect") => {
                        let v: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap_or_default();
                        let mut st = cp_bg.lock().unwrap();
                        let peer_ep = v["endpoint_id"].as_str().unwrap_or_default().to_string();
                        let peer_addrs: Vec<String> = v["direct_addrs"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        if !peer_ep.is_empty() && !peer_addrs.is_empty() {
                            st.peers.retain(|p| p.endpoint_id != peer_ep);
                            st.peers.push(GatewayPeerEndpoint {
                                user_id: "u_alice".into(),
                                handle: Some("alice".into()),
                                name: "Alice".into(),
                                client: "gizlet-os".into(),
                                endpoint_id: peer_ep.clone(),
                                direct_addrs: peer_addrs.clone(),
                                seen_at: "2026-12-22T00:00:01Z".into(),
                            });
                        }
                        let body = serde_json::json!({
                            "gateway": {
                                "id": "gw_punch_e2e",
                                "name": "Punch LAN",
                                "owner_user_id": "u_owner",
                                "shared": false,
                                "endpoint_id": st.host_endpoint_id,
                                "direct_addrs": [st.host_connect_addr],
                            },
                            "ticket": ticket(&ticket_sk, "gw_punch_e2e", "u_alice"),
                            "peer": {
                                "gateway_id": "gw_punch_e2e",
                                "endpoint_id": peer_ep,
                                "direct_addrs": peer_addrs,
                                "seen_at": "2026-12-22T00:00:01Z",
                                "expires_at": "2026-12-22T00:02:01Z",
                                "ttl_seconds": 120,
                            }
                        })
                        .to_string();
                        (200, body)
                    }
                    ("PUT", p) if p.ends_with("/peers/me") => {
                        let v: serde_json::Value =
                            serde_json::from_slice(body_bytes).unwrap_or_default();
                        let body = serde_json::json!({
                            "gateway_id": "gw_punch_e2e",
                            "endpoint_id": v["endpoint_id"].as_str().unwrap_or_default(),
                            "direct_addrs": v["direct_addrs"],
                            "seen_at": "2026-12-22T00:00:02Z",
                            "expires_at": "2026-12-22T00:02:02Z",
                            "ttl_seconds": 120,
                        })
                        .to_string();
                        (200, body)
                    }
                    ("DELETE", p) if p.contains("/peers/me") => {
                        cp_bg
                            .lock()
                            .unwrap()
                            .deleted_peer_queries
                            .push(p.to_string());
                        (204, String::new())
                    }
                    ("DELETE", p) if p.contains("/endpoint") => (204, String::new()),
                    _ => (404, "{}".into()),
                };
                let reply = format!(
                    "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });

        // 1. Start Host with mock STUN + mock control plane.
        let net = LanNet::new(4);
        let (host_tun, _host_os_tx, mut host_os_rx) = TunDevice::channel_pair("host-punch");
        let host = start_host(
            HostConfig {
                net,
                gateway_id: "gw_punch_e2e".into(),
                gateway_name: "Punch LAN".into(),
                owner_user_id: "u_owner".into(),
                hostname: "Desk".into(),
                max_devices: 32,
                rev: 1,
                shared: false,
                bind_port: None,
                extra_public_addrs: vec![],
                takeover: false,
                wintun_path: None,
                control_plane: Some(HostControlPlane {
                    api: GizletApi::new(&base).unwrap(),
                    token: "host-tok".into(),
                }),
                stun_servers: Some(vec![stun_addr.to_string()]),
                key_store: Some(ks),
            },
            Some(host_tun),
        )
        .await
        .unwrap();

        let host_v4_port = host.shared.transport.v4_port();
        let expected_host_pub = format!("203.0.113.10:{host_v4_port}");
        assert!(
            seen_stun_ports.lock().unwrap().contains(&host_v4_port),
            "host STUN probe must originate from its exact QUIC UDP port"
        );
        assert_eq!(
            host.snapshot().reachability.stun_addrs,
            vec![expected_host_pub.clone()]
        );
        assert!(!host.snapshot().reachability.lan_only);
        assert!(
            cp_state
                .lock()
                .unwrap()
                .host_direct_addrs
                .contains(&expected_host_pub),
            "host must publish STUN public endpoint to control plane"
        );
        // Point mock /connect response at the Host's exact bound loopback port so the local
        // client connects directly through UdpPunchTransport.
        cp_state.lock().unwrap().host_connect_addr = format!("127.0.0.1:{host_v4_port}");

        // 2. Verify Host sends `\0GZPUNCH` from its exact bound UDP port to the unconnected probe peer.
        if let Some(probe_sock) = punch_probe {
            let mut buf = [0u8; 64];
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(4), probe_sock.recv_from(&mut buf))
                    .await
                    .expect("host should punch unconnected discovered peer")
                    .unwrap();
            assert_eq!(&buf[..n], crate::stun::PUNCH_MAGIC);
            assert_eq!(from.port(), host_v4_port);
        }

        // 3. Start Client with mock STUN + mock control plane (no direct_override!).
        let (c_tun, c_os_tx, _c_os_rx) = TunDevice::channel_pair("client-punch");
        let client = start_client(
            ClientConfig {
                gateway_id: "gw_punch_e2e".into(),
                hostname: "r36-alice".into(),
                lan_key: None,
                wintun_path: None,
                control_plane: Some(crate::client::ClientControlPlane {
                    api: GizletApi::new(&base).unwrap(),
                    token: "client-tok".into(),
                }),
                stun_servers: Some(vec![stun_addr.to_string()]),
                direct_override: None,
            },
            Some(c_tun),
        )
        .await
        .unwrap();

        let mut csub = client.subscribe();
        tokio::time::timeout(Duration::from_secs(10), async {
            while csub.borrow().state != "connected" {
                csub.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // Client discovered its public address via STUN on its own socket and reported it on /connect.
        let csnap = client.snapshot();
        assert_eq!(csnap.public_addrs.len(), 1, "{csnap:?}");
        assert!(csnap.public_addrs[0].starts_with("203.0.113.10:"));
        assert!(
            cp_state
                .lock()
                .unwrap()
                .peers
                .iter()
                .any(|p| p.direct_addrs.contains(&csnap.public_addrs[0])),
            "client should report its STUN public endpoint inline on POST /connect"
        );

        // Verify real IPv4 TUN traffic flows over the UdpPunchTransport QUIC tunnel.
        let cip: Ipv4Addr = csnap.ipv4.split('/').next().unwrap().parse().unwrap();
        let pkt = build_udp_ipv4(cip, 5555, net.gateway(), 27312, b"punched-ok").unwrap();
        c_os_tx.send(Bytes::from(pkt)).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), host_os_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got[28..], b"punched-ok");

        // Trigger Host peer poll and confirm discovered_peers exposes Alice's reported public endpoint.
        assert!(poll_discovered_peers(&host.shared).await);
        publish_snapshot(&host.shared, true).await;
        assert!(
            host.snapshot()
                .discovered_peers
                .iter()
                .any(|p| p.handle.as_deref() == Some("alice")
                    && p.direct_addrs.contains(&csnap.public_addrs[0]))
        );

        // Clean client disconnect sends DELETE /peers/me?endpoint_id=...
        client.stop().await;
        assert!(
            cp_state
                .lock()
                .unwrap()
                .deleted_peer_queries
                .iter()
                .any(|q| q.starts_with("/api/v1/gateways/gw_punch_e2e/peers/me?endpoint_id=")),
            "client stop must clear its peer endpoint on gizlet.io"
        );

        host.stop().await;
        cp_task.abort();
        stun_task.abort();
    }
}
