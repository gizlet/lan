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

use crate::hosts::{HostEntry, HostStart, StartError, Supervisor};

#[derive(Debug, Clone)]
pub struct AuthCredentials {
    pub token: String,
    pub api_base: String,
    pub fallback_api_base: Option<String>,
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
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub peers: Vec<PeerInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_addrs: Vec<String>,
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
    /// Held while a host or the client tunnel starts. A computer hosts LANs or is in one as a
    /// client, never both: each would install its own route for a `10.199.n.0/24`, and the
    /// traffic of one of them would go to the wrong TUN.
    role: Mutex<()>,
    client_on: std::sync::atomic::AtomicBool,
    status_tx: watch::Sender<DaemonStatus>,
    status_rx: watch::Receiver<DaemonStatus>,
}

impl DaemonState {
    pub fn new(wintun_path: Option<PathBuf>, initial_auth: Option<AuthCredentials>) -> Arc<Self> {
        let hosts = Supervisor::new(wintun_path.clone());
        Self::with_supervisor(wintun_path, initial_auth, hosts)
    }

    fn with_supervisor(
        wintun_path: Option<PathBuf>,
        initial_auth: Option<AuthCredentials>,
        hosts: Arc<Supervisor>,
    ) -> Arc<Self> {
        let default_hostname = detect_hostname();
        let init = make_idle_status(initial_auth.as_ref());
        let (status_tx, status_rx) = watch::channel(init);
        Arc::new(Self {
            hosts,
            wintun_path,
            default_hostname,
            auth: RwLock::new(initial_auth),
            tunnel: Mutex::new(ActiveTunnel::Idle),
            role: Mutex::new(()),
            client_on: std::sync::atomic::AtomicBool::new(false),
            status_tx,
            status_rx,
        })
    }

    /// Starts hosting for IPC connection `owner`, unless this computer is in a LAN as a client.
    pub async fn start_host(&self, owner: u64, req: HostStart) -> Result<HostEntry, StartError> {
        let _role = self.role.lock().await;
        if self.client_on.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StartError::new(
                "client_active",
                "this computer is in a LAN as a client; disconnect before hosting",
            ));
        }
        self.hosts.start(owner, req).await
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
        let _role = self.role.lock().await;
        self.stop_tunnel_locked().await
    }

    /// `stop_tunnel` with `role` held: this computer counts as a client until the client's TUN
    /// is gone, so no host starts on its subnet while it is torn down.
    async fn stop_tunnel_locked(&self) -> DaemonStatus {
        let prev = {
            let mut guard = self.tunnel.lock().await;
            std::mem::replace(&mut *guard, ActiveTunnel::Idle)
        };
        if let ActiveTunnel::Client { handle, forwarder } = prev {
            forwarder.abort();
            handle.stop().await;
        }
        self.client_on
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let creds = self.auth.read().await.clone();
        let next = make_idle_status(creds.as_ref());
        let _ = self.status_tx.send(next.clone());
        next
    }

    pub async fn start_client_mode(
        self: &Arc<Self>,
        gateway_id: String,
        api_base_override: Option<String>,
        fallback_api_base_override: Option<String>,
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
                fallback_api_base: fallback_api_base_override,
                user_id,
                handle,
            };
            *self.auth.write().await = Some(c.clone());
            c
        } else {
            let mut c = self
                .auth
                .read()
                .await
                .clone()
                .ok_or_else(|| "not signed in".to_string())?;
            if let Some(fb) = fallback_api_base_override {
                c.fallback_api_base = Some(fb);
            }
            c
        };
        let api = GizletApi::with_fallback(&creds.api_base, creds.fallback_api_base.as_deref())
            .map_err(|e| e.to_string())?;

        let _role = self.role.lock().await;
        if self.hosts.any_live() {
            return Err(
                "this computer hosts a LAN; a computer that hosts does not join one".to_string(),
            );
        }
        // A device is in one Gateway at a time.
        self.stop_tunnel_locked().await;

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
                stun_servers: None,
                direct_override: None,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        let rx = handle.subscribe();
        let initial = client_to_daemon_status(Some(&creds), &rx.borrow());
        let _ = self.status_tx.send(initial.clone());
        let forwarder = self.forward_client_status(rx);

        *self.tunnel.lock().await = ActiveTunnel::Client { handle, forwarder };
        self.client_on
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(initial)
    }

    /// Passes the client's state on to `status` subscribers until the client task ends (kicked,
    /// refused for good, or stopped). Ending on its own drops its TUN, so this computer is no
    /// longer a client and may host.
    fn forward_client_status(
        self: &Arc<Self>,
        mut rx: watch::Receiver<ClientSnapshot>,
    ) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let snap = rx.borrow().clone();
                let cur_auth = me.auth.read().await.clone();
                let next = client_to_daemon_status(cur_auth.as_ref(), &snap);
                let _ = me.status_tx.send(next);
            }
            me.client_on
                .store(false, std::sync::atomic::Ordering::SeqCst);
        })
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
        error_code: None,
        last_error: None,
        peers: Vec::new(),
        public_addrs: Vec::new(),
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
        error_code: snap.error_code.clone(),
        last_error: snap.last_error.clone(),
        peers: snap.peers.clone(),
        public_addrs: snap.public_addrs.clone(),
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::hosts::tests::{fake_host, request};

    #[tokio::test]
    async fn a_computer_hosts_or_joins_a_lan_never_both() {
        let dir = std::env::temp_dir().join(format!("gizlet-lan-role-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = DaemonState::with_supervisor(
            None,
            None,
            Supervisor::with_program(fake_host(&dir), None),
        );

        // Hosting first: joining a LAN as a client is refused before anything is set up.
        state
            .start_host(1, request("gw_lan_aaaaaaaa", 1))
            .await
            .unwrap();
        let refused = state
            .start_client_mode(
                "gw_lan_bbbbbbbb".into(),
                Some("https://gizlet.io".into()),
                None,
                Some("tok".into()),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert!(refused.contains("hosts a LAN"), "{refused}");
        assert!(!state.client_on.load(std::sync::atomic::Ordering::SeqCst));

        // In a LAN as a client first: hosting is refused until it disconnects.
        state.hosts.stop("gw_lan_aaaaaaaa");
        state
            .client_on
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = state
            .start_host(1, request("gw_lan_cccccccc", 2))
            .await
            .unwrap_err();
        assert_eq!(err.code, "client_active");
        state.stop_tunnel().await;
        state
            .start_host(1, request("gw_lan_cccccccc", 2))
            .await
            .unwrap();

        // A disconnect still tearing the client down holds hosting back until its TUN is gone.
        state.hosts.stop("gw_lan_cccccccc");
        state
            .client_on
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let teardown = state.role.lock().await;
        let waiting = {
            let state = state.clone();
            tokio::spawn(async move { state.start_host(1, request("gw_lan_dddddddd", 4)).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!waiting.is_finished());
        state
            .client_on
            .store(false, std::sync::atomic::Ordering::SeqCst);
        drop(teardown);
        waiting.await.unwrap().unwrap();

        // A client that ends on its own (kicked, or refused for good) lets this computer host.
        state.hosts.stop("gw_lan_dddddddd");
        state
            .client_on
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (snapshots, rx) = watch::channel(ClientSnapshot::default());
        let forwarder = state.forward_client_status(rx);
        drop(snapshots);
        forwarder.await.unwrap();
        assert!(!state.client_on.load(std::sync::atomic::Ordering::SeqCst));
        state
            .start_host(1, request("gw_lan_eeeeeeee", 5))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
