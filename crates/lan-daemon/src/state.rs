//! Shared in-memory daemon state: credentials (never persisted to disk), active Host or Client
//! runtime (strict single-TUN mutual exclusion), live telemetry snapshots, and one-time dashboard
//! launch tokens / session cookies.

use std::collections::HashMap;
#[cfg(feature = "dashboard")]
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use lan_core::api::GizletApi;
#[cfg(feature = "dashboard")]
use lan_core::api::{MyGatewaysResponse, UpdateGatewayRequest};
use lan_core::client::{
    ClientConfig, ClientControlPlane, ClientHandle, ClientSnapshot, start_client,
};
use lan_core::discovery::DirectReachability;
use lan_core::host::{HostConfig, HostControlPlane, HostHandle, HostSnapshot, start_host};
use lan_core::protocol::{GW_IPV4, LAN_MTU, PeerInfo};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, watch};

const LAUNCH_TOKEN_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct AuthCredentials {
    pub token: String,
    pub api_base: String,
    pub user_id: Option<String>,
    pub handle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub signed_in: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    pub dashboard_port: u16,
    /// `"idle" | "host" | "client"`
    pub mode: String,
    /// `"idle" | "running" | "connecting" | "connected" | "reconnecting" | "kicked" | "disconnected"`
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gw_ipv4: Option<String>,
    pub mtu: u16,
    pub max_devices: usize,
    pub rev: u32,
    pub shared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub broadcast_pps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachability: Option<DirectReachability>,
    pub peers: Vec<PeerInfo>,
}

enum ActiveTunnel {
    Idle,
    Host {
        handle: HostHandle,
        forwarder: tokio::task::JoinHandle<()>,
    },
    Client {
        handle: ClientHandle,
        forwarder: tokio::task::JoinHandle<()>,
    },
}

pub struct DaemonState {
    dashboard_port: AtomicU16,
    pub bind_port: Option<u16>,
    pub extra_public_addrs: Vec<SocketAddr>,
    pub wintun_path: Option<PathBuf>,
    pub default_hostname: String,
    auth: RwLock<Option<AuthCredentials>>,
    tunnel: Mutex<ActiveTunnel>,
    launch_tokens: Mutex<HashMap<String, Instant>>,
    #[cfg(feature = "dashboard")]
    sessions: Mutex<HashSet<String>>,
    status_tx: watch::Sender<DaemonStatus>,
    status_rx: watch::Receiver<DaemonStatus>,
}

impl DaemonState {
    pub fn new(
        dashboard_port: u16,
        bind_port: Option<u16>,
        extra_public_addrs: Vec<SocketAddr>,
        wintun_path: Option<PathBuf>,
        initial_auth: Option<AuthCredentials>,
    ) -> Arc<Self> {
        let default_hostname = detect_hostname();
        let init = make_idle_status(dashboard_port, initial_auth.as_ref());
        let (status_tx, status_rx) = watch::channel(init);
        Arc::new(Self {
            dashboard_port: AtomicU16::new(dashboard_port),
            bind_port,
            extra_public_addrs,
            wintun_path,
            default_hostname,
            auth: RwLock::new(initial_auth),
            tunnel: Mutex::new(ActiveTunnel::Idle),
            launch_tokens: Mutex::new(HashMap::new()),
            #[cfg(feature = "dashboard")]
            sessions: Mutex::new(HashSet::new()),
            status_tx,
            status_rx,
        })
    }

    pub fn dashboard_port(&self) -> u16 {
        self.dashboard_port.load(Ordering::Relaxed)
    }

    #[cfg(feature = "dashboard")]
    pub fn set_dashboard_port(&self, port: u16) {
        self.dashboard_port.store(port, Ordering::Relaxed);
        let mut cur = self.status();
        cur.dashboard_port = port;
        let _ = self.status_tx.send(cur);
    }

    pub fn status(&self) -> DaemonStatus {
        self.status_rx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<DaemonStatus> {
        self.status_rx.clone()
    }

    pub async fn set_auth(&self, creds: AuthCredentials) -> DaemonStatus {
        *self.auth.write().await = Some(creds.clone());
        let mut cur = self.status();
        cur.signed_in = true;
        cur.user_id = creds.user_id;
        cur.handle = creds.handle;
        cur.api_base = Some(creds.api_base);
        let _ = self.status_tx.send(cur.clone());
        cur
    }

    pub async fn clear_auth(&self) -> DaemonStatus {
        *self.auth.write().await = None;
        self.stop_tunnel().await
    }

    pub async fn mint_launch_token(&self) -> String {
        let token = random_hex_32();
        let mut map = self.launch_tokens.lock().await;
        map.retain(|_, t| t.elapsed() < LAUNCH_TOKEN_TTL);
        map.insert(token.clone(), Instant::now());
        token
    }

    #[cfg(feature = "dashboard")]
    pub async fn redeem_launch_token(&self, token: &str) -> Option<String> {
        let mut map = self.launch_tokens.lock().await;
        map.retain(|_, t| t.elapsed() < LAUNCH_TOKEN_TTL);
        map.remove(token)?;
        let sid = random_hex_32();
        self.sessions.lock().await.insert(sid.clone());
        Some(sid)
    }

    #[cfg(feature = "dashboard")]
    pub async fn has_session(&self, sid: &str) -> bool {
        self.sessions.lock().await.contains(sid)
    }

    pub async fn api_and_token(&self) -> Result<(GizletApi, AuthCredentials), String> {
        let creds = self
            .auth
            .read()
            .await
            .clone()
            .ok_or_else(|| "not signed in".to_string())?;
        let api = GizletApi::new(&creds.api_base).map_err(|e| e.to_string())?;
        Ok((api, creds))
    }

    #[cfg(feature = "dashboard")]
    pub async fn list_gateways(&self) -> Result<MyGatewaysResponse, String> {
        let (api, creds) = self.api_and_token().await?;
        api.list_my_gateways(&creds.token)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn create_gateway(
        &self,
        name: &str,
    ) -> Result<lan_core::api::GatewaySummary, String> {
        let (api, creds) = self.api_and_token().await?;
        api.create_gateway(&creds.token, name, None, None)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn update_gateway(
        &self,
        id: &str,
        patch: &UpdateGatewayRequest,
    ) -> Result<lan_core::api::GatewaySummary, String> {
        let (api, creds) = self.api_and_token().await?;
        api.update_gateway(&creds.token, id, patch)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn delete_gateway(&self, id: &str) -> Result<(), String> {
        let (api, creds) = self.api_and_token().await?;
        api.delete_gateway(&creds.token, id)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn list_members(&self, id: &str) -> Result<lan_core::api::MembersResponse, String> {
        let (api, creds) = self.api_and_token().await?;
        api.list_members(&creds.token, id)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn apply_join_code(&self, join_code: &str) -> Result<serde_json::Value, String> {
        let (api, creds) = self.api_and_token().await?;
        api.apply(&creds.token, join_code)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn invite_member(&self, id: &str, handle: &str) -> Result<serde_json::Value, String> {
        let (api, creds) = self.api_and_token().await?;
        api.invite(&creds.token, id, handle)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "dashboard")]
    pub async fn approve_member(
        &self,
        id: &str,
        user_id: &str,
    ) -> Result<serde_json::Value, String> {
        let (api, creds) = self.api_and_token().await?;
        api.approve_member(&creds.token, id, user_id)
            .await
            .map_err(|e| e.to_string())
    }

    /// Remove or kick a member on gizlet.io AND immediately disconnect them locally if this daemon
    /// is currently hosting that Gateway (no waiting for the 45s heartbeat).
    #[cfg(feature = "dashboard")]
    pub async fn remove_member(
        &self,
        gateway_id: &str,
        user_id: &str,
    ) -> Result<serde_json::Value, String> {
        let (api, creds) = self.api_and_token().await?;
        let res = api
            .remove_member(&creds.token, gateway_id, user_id)
            .await
            .map_err(|e| e.to_string())?;
        let new_rev = res.get("rev").and_then(|v| v.as_u64()).map(|v| v as u32);
        let guard = self.tunnel.lock().await;
        if let ActiveTunnel::Host { handle, .. } = &*guard
            && handle.snapshot().gateway_id == gateway_id
        {
            handle.kick_user(user_id, new_rev).await;
        }
        Ok(res)
    }

    pub async fn stop_tunnel(&self) -> DaemonStatus {
        let prev = {
            let mut guard = self.tunnel.lock().await;
            std::mem::replace(&mut *guard, ActiveTunnel::Idle)
        };
        match prev {
            ActiveTunnel::Idle => {}
            ActiveTunnel::Host { handle, forwarder } => {
                forwarder.abort();
                handle.stop().await;
            }
            ActiveTunnel::Client { handle, forwarder } => {
                forwarder.abort();
                handle.stop().await;
            }
        }
        let creds = self.auth.read().await.clone();
        let next = make_idle_status(self.dashboard_port(), creds.as_ref());
        let _ = self.status_tx.send(next.clone());
        next
    }

    pub async fn start_host_mode(
        self: &Arc<Self>,
        gateway_id: String,
        hostname: Option<String>,
        takeover: bool,
    ) -> Result<DaemonStatus, String> {
        let (api, creds) = self.api_and_token().await?;
        let list = api
            .list_my_gateways(&creds.token)
            .await
            .map_err(|e| e.to_string())?;
        let gw = list
            .gateways
            .into_iter()
            .find(|g| g.id == gateway_id)
            .ok_or_else(|| "gateway not found in your account".to_string())?;
        if gw.role != "admin" {
            return Err("only gateway admins can start host mode".to_string());
        }

        // Enforce strict single-TUN mutual exclusion.
        self.stop_tunnel().await;

        let handle = start_host(
            HostConfig {
                gateway_id: gw.id.clone(),
                gateway_name: gw.name.clone(),
                owner_user_id: gw.owner_user_id.clone(),
                hostname: hostname.unwrap_or_else(|| self.default_hostname.clone()),
                max_devices: gw.max_devices as usize,
                rev: gw.rev,
                shared: gw.shared,
                bind_port: self.bind_port,
                extra_public_addrs: self.extra_public_addrs.clone(),
                takeover,
                wintun_path: self.wintun_path.clone(),
                control_plane: Some(HostControlPlane {
                    api,
                    token: creds.token.clone(),
                }),
                key_store: None,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        let mut rx = handle.subscribe();
        let initial = host_to_daemon_status(self.dashboard_port(), Some(&creds), &rx.borrow());
        let _ = self.status_tx.send(initial.clone());

        let me = self.clone();
        let forwarder = tokio::spawn(async move {
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let snap = rx.borrow().clone();
                let cur_auth = me.auth.read().await.clone();
                let next = host_to_daemon_status(me.dashboard_port(), cur_auth.as_ref(), &snap);
                let _ = me.status_tx.send(next);
            }
        });

        *self.tunnel.lock().await = ActiveTunnel::Host { handle, forwarder };
        Ok(initial)
    }

    pub async fn start_client_mode(
        self: &Arc<Self>,
        gateway_id: String,
        api_base_override: Option<String>,
        token_override: Option<String>,
        hostname: Option<String>,
        lan_key: Option<String>,
    ) -> Result<DaemonStatus, String> {
        let creds = if let (Some(base), Some(tok)) = (api_base_override, token_override) {
            let c = AuthCredentials {
                token: tok,
                api_base: base,
                user_id: self
                    .auth
                    .read()
                    .await
                    .as_ref()
                    .and_then(|a| a.user_id.clone()),
                handle: self
                    .auth
                    .read()
                    .await
                    .as_ref()
                    .and_then(|a| a.handle.clone()),
            };
            *self.auth.write().await = Some(c.clone());
            c
        } else {
            self.auth
                .read()
                .await
                .clone()
                .ok_or_else(|| "not signed in".to_string())?
        };
        let api = GizletApi::new(&creds.api_base).map_err(|e| e.to_string())?;

        // Enforce strict single-TUN mutual exclusion.
        self.stop_tunnel().await;

        let handle = start_client(
            ClientConfig {
                gateway_id,
                hostname: hostname.unwrap_or_else(|| self.default_hostname.clone()),
                lan_key,
                wintun_path: self.wintun_path.clone(),
                control_plane: Some(ClientControlPlane {
                    api,
                    token: creds.token.clone(),
                }),
                direct_override: None,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        let mut rx = handle.subscribe();
        let initial = client_to_daemon_status(self.dashboard_port(), Some(&creds), &rx.borrow());
        let _ = self.status_tx.send(initial.clone());

        let me = self.clone();
        let forwarder = tokio::spawn(async move {
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let snap = rx.borrow().clone();
                let cur_auth = me.auth.read().await.clone();
                let next = client_to_daemon_status(me.dashboard_port(), cur_auth.as_ref(), &snap);
                let _ = me.status_tx.send(next);
            }
        });

        *self.tunnel.lock().await = ActiveTunnel::Client { handle, forwarder };
        Ok(initial)
    }

    pub async fn ping(&self) -> Result<u32, String> {
        let guard = self.tunnel.lock().await;
        match &*guard {
            ActiveTunnel::Client { handle, .. } => handle.ping().await.map_err(|e| e.to_string()),
            ActiveTunnel::Host { .. } => Ok(0),
            ActiveTunnel::Idle => Err("not connected".to_string()),
        }
    }
}

fn make_idle_status(dashboard_port: u16, auth: Option<&AuthCredentials>) -> DaemonStatus {
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        signed_in: auth.is_some(),
        user_id: auth.and_then(|a| a.user_id.clone()),
        handle: auth.and_then(|a| a.handle.clone()),
        api_base: auth.map(|a| a.api_base.clone()),
        dashboard_port,
        mode: "idle".into(),
        state: "idle".into(),
        gateway_id: None,
        gateway_name: None,
        endpoint_id: None,
        ipv4: None,
        gw_ipv4: None,
        mtu: LAN_MTU,
        max_devices: 32,
        rev: 1,
        shared: false,
        path: None,
        rtt_ms: None,
        tx_bps: 0,
        rx_bps: 0,
        broadcast_pps: 0,
        last_error: None,
        reachability: None,
        peers: Vec::new(),
    }
}

fn host_to_daemon_status(
    dashboard_port: u16,
    auth: Option<&AuthCredentials>,
    snap: &HostSnapshot,
) -> DaemonStatus {
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        signed_in: auth.is_some(),
        user_id: auth.and_then(|a| a.user_id.clone()),
        handle: auth.and_then(|a| a.handle.clone()),
        api_base: auth.map(|a| a.api_base.clone()),
        dashboard_port,
        mode: if snap.running { "host" } else { "idle" }.into(),
        state: if snap.running { "running" } else { "idle" }.into(),
        gateway_id: Some(snap.gateway_id.clone()),
        gateway_name: Some(snap.gateway_name.clone()),
        endpoint_id: Some(snap.endpoint_id.clone()),
        ipv4: Some(snap.ipv4.clone()),
        gw_ipv4: Some(GW_IPV4.to_string()),
        mtu: snap.mtu,
        max_devices: snap.max_devices,
        rev: snap.rev,
        shared: snap.shared,
        path: Some("host".into()),
        rtt_ms: Some(0),
        tx_bps: snap.tx_bps,
        rx_bps: snap.rx_bps,
        broadcast_pps: snap.broadcast_pps,
        last_error: None,
        reachability: Some(snap.reachability.clone()),
        peers: snap.peers.clone(),
    }
}

fn client_to_daemon_status(
    dashboard_port: u16,
    auth: Option<&AuthCredentials>,
    snap: &ClientSnapshot,
) -> DaemonStatus {
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        signed_in: auth.is_some(),
        user_id: auth.and_then(|a| a.user_id.clone()),
        handle: auth.and_then(|a| a.handle.clone()),
        api_base: auth.map(|a| a.api_base.clone()),
        dashboard_port,
        mode: if snap.state == "disconnected" || snap.state == "kicked" {
            "idle"
        } else {
            "client"
        }
        .into(),
        state: snap.state.clone(),
        gateway_id: Some(snap.gateway_id.clone()),
        gateway_name: if snap.gateway_name.is_empty() {
            None
        } else {
            Some(snap.gateway_name.clone())
        },
        endpoint_id: None,
        ipv4: if snap.ipv4.is_empty() {
            None
        } else {
            Some(snap.ipv4.clone())
        },
        gw_ipv4: Some(snap.gw_ipv4.clone()),
        mtu: snap.mtu,
        max_devices: 32,
        rev: 1,
        shared: snap.shared,
        path: if snap.path.is_empty() {
            None
        } else {
            Some(snap.path.clone())
        },
        rtt_ms: snap.rtt_ms,
        tx_bps: snap.tx_bps,
        rx_bps: snap.rx_bps,
        broadcast_pps: 0,
        last_error: snap.last_error.clone(),
        reachability: None,
        peers: snap.peers.clone(),
    }
}

fn random_hex_32() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn detect_hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        unsafe {
            if libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) == 0 {
                let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                if let Ok(s) = std::str::from_utf8(&buf[..len]) {
                    let trimmed = s.trim().trim_end_matches(".local");
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "gizlet-host".to_string())
}
