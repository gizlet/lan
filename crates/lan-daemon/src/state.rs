//! Shared in-memory daemon state: client-mode credentials (never persisted to disk), the active
//! client tunnel (a handheld is in one Gateway at a time), its live telemetry snapshot, and the
//! supervisor of the `host` processes a desktop runs.

use std::path::PathBuf;
use std::sync::Arc;

use lan_core::api::GizletApi;
use lan_core::client::{
    ClientConfig, ClientControlPlane, ClientHandle, ClientSnapshot, start_client,
};
use lan_core::protocol::{LAN_MTU, PeerInfo};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, watch};

use crate::hosts::Supervisor;

#[derive(Debug, Clone)]
pub struct AuthCredentials {
    pub token: String,
    pub api_base: String,
    pub user_id: Option<String>,
    pub handle: Option<String>,
}

/// Client-mode status, as `status`, `connect`, `disconnect` and `subscribe` report it.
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
    /// `"idle" | "client"`
    pub mode: String,
    /// `"idle" | "connecting" | "connected" | "reconnecting" | "kicked" | "disconnected"`
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gw_ipv4: Option<String>,
    pub mtu: u16,
    pub shared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub peers: Vec<PeerInfo>,
}

enum ActiveTunnel {
    Idle,
    Client {
        handle: ClientHandle,
        forwarder: tokio::task::JoinHandle<()>,
    },
}

pub struct DaemonState {
    pub wintun_path: Option<PathBuf>,
    pub default_hostname: String,
    pub hosts: Arc<Supervisor>,
    auth: RwLock<Option<AuthCredentials>>,
    tunnel: Mutex<ActiveTunnel>,
    status_tx: watch::Sender<DaemonStatus>,
    status_rx: watch::Receiver<DaemonStatus>,
}

impl DaemonState {
    pub fn new(wintun_path: Option<PathBuf>, initial_auth: Option<AuthCredentials>) -> Arc<Self> {
        let default_hostname = detect_hostname();
        let init = make_idle_status(initial_auth.as_ref());
        let (status_tx, status_rx) = watch::channel(init);
        Arc::new(Self {
            hosts: Supervisor::new(wintun_path.clone()),
            wintun_path,
            default_hostname,
            auth: RwLock::new(initial_auth),
            tunnel: Mutex::new(ActiveTunnel::Idle),
            status_tx,
            status_rx,
        })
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

    pub async fn stop_tunnel(&self) -> DaemonStatus {
        let prev = {
            let mut guard = self.tunnel.lock().await;
            std::mem::replace(&mut *guard, ActiveTunnel::Idle)
        };
        if let ActiveTunnel::Client { handle, forwarder } = prev {
            forwarder.abort();
            handle.stop().await;
        }
        let creds = self.auth.read().await.clone();
        let next = make_idle_status(creds.as_ref());
        let _ = self.status_tx.send(next.clone());
        next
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
            let (user_id, handle) = {
                let auth = self.auth.read().await;
                (
                    auth.as_ref().and_then(|a| a.user_id.clone()),
                    auth.as_ref().and_then(|a| a.handle.clone()),
                )
            };
            let c = AuthCredentials {
                token: tok,
                api_base: base,
                user_id,
                handle,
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

        // A device is in one Gateway at a time.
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
        let initial = client_to_daemon_status(Some(&creds), &rx.borrow());
        let _ = self.status_tx.send(initial.clone());

        let me = self.clone();
        let forwarder = tokio::spawn(async move {
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let snap = rx.borrow().clone();
                let cur_auth = me.auth.read().await.clone();
                let next = client_to_daemon_status(cur_auth.as_ref(), &snap);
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
            ActiveTunnel::Idle => Err("not connected".to_string()),
        }
    }
}

fn make_idle_status(auth: Option<&AuthCredentials>) -> DaemonStatus {
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        signed_in: auth.is_some(),
        user_id: auth.and_then(|a| a.user_id.clone()),
        handle: auth.and_then(|a| a.handle.clone()),
        api_base: auth.map(|a| a.api_base.clone()),
        mode: "idle".into(),
        state: "idle".into(),
        gateway_id: None,
        gateway_name: None,
        ipv4: None,
        gw_ipv4: None,
        mtu: LAN_MTU,
        shared: false,
        path: None,
        rtt_ms: None,
        tx_bps: 0,
        rx_bps: 0,
        last_error: None,
        peers: Vec::new(),
    }
}

fn client_to_daemon_status(auth: Option<&AuthCredentials>, snap: &ClientSnapshot) -> DaemonStatus {
    let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_string());
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        signed_in: auth.is_some(),
        user_id: auth.and_then(|a| a.user_id.clone()),
        handle: auth.and_then(|a| a.handle.clone()),
        api_base: auth.map(|a| a.api_base.clone()),
        mode: if snap.state == "disconnected" || snap.state == "kicked" {
            "idle"
        } else {
            "client"
        }
        .into(),
        state: snap.state.clone(),
        gateway_id: Some(snap.gateway_id.clone()),
        gateway_name: non_empty(&snap.gateway_name),
        ipv4: non_empty(&snap.ipv4),
        gw_ipv4: non_empty(&snap.gw_ipv4),
        mtu: snap.mtu,
        shared: snap.shared,
        path: non_empty(&snap.path),
        rtt_ms: snap.rtt_ms,
        tx_bps: snap.tx_bps,
        rx_bps: snap.rx_bps,
        last_error: snap.last_error.clone(),
        peers: snap.peers.clone(),
    }
}

pub(crate) fn detect_hostname() -> String {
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
