//! A host's status page: like a router's built-in page, it shows this one Gateway's live state
//! (subnet, ports, direct reachability, throughput, the devices online) and nothing else. It has
//! no sign-in and no actions: who may join is decided by gizlet.io, and managing the Gateway
//! happens in the launcher or on gizlet.io.
//!
//! Security boundaries for a page without sign-in:
//! - Binds strictly to `127.0.0.1:<port>`, never `0.0.0.0` or the virtual `10.199.n.1`.
//! - Strict `Host` header check (`127.0.0.1:<port>` / `localhost:<port>`) against DNS rebinding.
//! - Read-only: only `GET`/`HEAD` of `/`, `/api/status` and `/ws`. No CORS headers, so other web
//!   pages cannot read `/api/status`; the WebSocket, which browsers open cross-origin, requires a
//!   same-origin `Origin`.
//! - `no-store`, `nosniff`, no framing, and a CSP that only lets the inlined page talk to itself.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HOST, ORIGIN, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use lan_core::discovery::{AddressFamilyMismatch, DirectReachability, PublicAddressFamilies};
use lan_core::host::{HostHandle, HostSnapshot};
use lan_core::protocol::{LanNet, PeerInfo};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

const STATUS_HTML: &str = include_str!("../../../web/dist/index.html");

/// One member peer endpoint read from gizlet.io, annotated with whether it is currently connected
/// and any structured direct hole-punching diagnostic.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredPeerStatus {
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    pub name: String,
    pub client: String,
    pub endpoint_id: String,
    pub direct_addrs: Vec<String>,
    pub seen_at: String,
    pub connected: bool,
    pub public_families: PublicAddressFamilies,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<&'static str>,
}

/// What `/api/status` and `/ws` report.
#[derive(Debug, Clone, Serialize)]
pub struct HostStatus {
    pub version: &'static str,
    /// `"running" | "ended"`
    pub state: &'static str,
    /// Why the host stopped on its own (`taken_over`, `gateway_deleted`, `unauthorized`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    pub gateway_id: String,
    pub gateway_name: String,
    /// This computer's name on the LAN.
    pub hostname: String,
    pub net: u8,
    pub subnet: String,
    /// This computer's address on the LAN, `10.199.n.1`.
    pub ipv4: String,
    pub udp_port: u16,
    pub status_port: u16,
    pub endpoint_id: String,
    pub mtu: u16,
    pub max_devices: usize,
    pub rev: u32,
    pub shared: bool,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub broadcast_pps: u64,
    pub reachability: DirectReachability,
    /// Devices online, without this computer. `lan_key` is only set for the Gateway owner's own
    /// handhelds.
    pub peers: Vec<PeerInfo>,
    /// Active member peer endpoints reported to gizlet.io for zero-relay UDP hole-punching.
    pub discovered_peers: Vec<DiscoveredPeerStatus>,
}

#[derive(Clone)]
pub struct StatusPage {
    snapshots: watch::Receiver<HostSnapshot>,
    hostname: Arc<str>,
    udp_port: u16,
    status_port: u16,
}

impl StatusPage {
    pub fn new(host: &HostHandle, hostname: String, udp_port: u16, status_port: u16) -> Self {
        Self {
            snapshots: host.subscribe(),
            hostname: hostname.into(),
            udp_port,
            status_port,
        }
    }

    fn status(&self, snap: &HostSnapshot) -> HostStatus {
        let net = LanNet::new(snap.net);
        let discovered_peers = build_discovered_peer_statuses(snap);
        HostStatus {
            version: env!("CARGO_PKG_VERSION"),
            state: if snap.running { "running" } else { "ended" },
            ended: snap.ended.clone(),
            gateway_id: snap.gateway_id.clone(),
            gateway_name: snap.gateway_name.clone(),
            hostname: self.hostname.to_string(),
            net: snap.net,
            subnet: net.cidr(),
            ipv4: net.gateway().to_string(),
            udp_port: self.udp_port,
            status_port: self.status_port,
            endpoint_id: snap.endpoint_id.clone(),
            mtu: snap.mtu,
            max_devices: snap.max_devices,
            rev: snap.rev,
            shared: snap.shared,
            tx_bps: snap.tx_bps,
            rx_bps: snap.rx_bps,
            broadcast_pps: snap.broadcast_pps,
            reachability: snap.reachability.clone(),
            peers: snap.peers.clone(),
            discovered_peers,
        }
    }

    fn current(&self) -> HostStatus {
        self.status(&self.snapshots.borrow())
    }
}

fn build_discovered_peer_statuses(snap: &HostSnapshot) -> Vec<DiscoveredPeerStatus> {
    let connected_ids: HashSet<&str> = snap
        .connected_endpoint_ids
        .iter()
        .map(String::as_str)
        .collect();
    let host_families = snap.reachability.public_families();
    snap.discovered_peers
        .iter()
        .map(|p| {
            let connected = connected_ids.contains(p.endpoint_id.as_str());
            let public_families =
                PublicAddressFamilies::from_addr_strs(p.direct_addrs.iter().map(String::as_str));
            let diagnostic_code = (!connected)
                .then(|| {
                    host_families
                        .diagnose_mismatch(public_families)
                        .map(AddressFamilyMismatch::code)
                })
                .flatten();
            DiscoveredPeerStatus {
                user_id: p.user_id.clone(),
                handle: p.handle.clone(),
                name: p.name.clone(),
                client: p.client.clone(),
                endpoint_id: p.endpoint_id.clone(),
                direct_addrs: p.direct_addrs.clone(),
                seen_at: p.seen_at.clone(),
                connected,
                public_families,
                diagnostic_code,
            }
        })
        .collect()
}

/// Bind the status page to `127.0.0.1:port`.
pub async fn bind(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await
}

pub async fn serve(listener: TcpListener, page: StatusPage) -> std::io::Result<()> {
    let port = listener.local_addr()?.port();
    info!(url = %format!("http://127.0.0.1:{port}/"), "status page listening");
    axum::serve(listener, router(page, port)).await
}

#[derive(Clone)]
struct WebState {
    page: StatusPage,
    port: u16,
}

fn router(page: StatusPage, port: u16) -> Router {
    let st = WebState { page, port };
    Router::new()
        .route("/", get(index))
        .route("/api/status", get(api_status))
        .route("/ws", get(ws_handler))
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        .with_state(st)
}

fn allowed_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}")
        || lower == format!("localhost:{port}")
        || (port == 80 && (lower == "127.0.0.1" || lower == "localhost"))
}

fn allowed_origin(origin: &str, port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == format!("http://127.0.0.1:{port}") || lower == format!("http://localhost:{port}")
}

async fn guard(State(st): State<WebState>, req: Request, next: Next) -> Response {
    // 1. DNS rebinding: only requests addressed to 127.0.0.1 / localhost on our port.
    let host_ok = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| allowed_host(h, st.port));
    if !host_ok {
        return (StatusCode::FORBIDDEN, "invalid Host header").into_response();
    }
    // 2. Read-only page.
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (StatusCode::METHOD_NOT_ALLOWED, "read-only status page").into_response();
    }
    // 3. Browsers open WebSockets cross-origin; only this page may.
    if req.uri().path() == "/ws"
        && let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok())
        && !allowed_origin(origin, st.port)
    {
        return (StatusCode::FORBIDDEN, "invalid Origin header").into_response();
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

async fn index(State(st): State<WebState>) -> Response {
    let port = st.port;
    let csp = format!(
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
         img-src data:; connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    let mut resp = Html(STATUS_HTML).into_response();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        resp.headers_mut().insert(CONTENT_SECURITY_POLICY, v);
    }
    resp
}

async fn api_status(State(st): State<WebState>) -> Response {
    Json(st.page.current()).into_response()
}

async fn ws_handler(ws: WebSocketUpgrade, State(st): State<WebState>) -> Response {
    ws.on_upgrade(move |socket| handle_ws(socket, st.page))
}

async fn handle_ws(socket: WebSocket, page: StatusPage) {
    let (mut sink, mut stream) = socket.split();
    let mut rx = page.snapshots.clone();
    loop {
        let status = page.status(&rx.borrow_and_update());
        if let Ok(txt) = serde_json::to_string(&status)
            && sink.send(Message::Text(txt.into())).await.is_err()
        {
            return;
        }
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = sink.send(Message::Pong(p)).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lan_core::host::{HostConfig, start_host};
    use lan_core::tun::TunDevice;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn raw_http(port: u16, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        // Refused upgrades may keep the connection open; the status line is all we need.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut buf),
        )
        .await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn status_page_is_read_only_local_and_needs_no_sign_in() {
        let (tun, _tx, _rx) = TunDevice::channel_pair("status-page");
        let host = start_host(
            HostConfig {
                net: LanNet::new(2),
                gateway_id: "gw_status_page".into(),
                gateway_name: "周末开黑服".into(),
                owner_user_id: "u_owner".into(),
                hostname: "Desk".into(),
                max_devices: 32,
                rev: 1,
                shared: false,
                bind_port: None,
                extra_public_addrs: vec![],
                takeover: false,
                wintun_path: None,
                control_plane: None,
                stun_servers: None,
                key_store: None,
            },
            Some(tun),
        )
        .await
        .unwrap();
        let listener = bind(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let page = StatusPage::new(&host, "Desk".into(), 51822, port);
        let server = tokio::spawn(serve(listener, page));

        // 1. DNS rebinding Host rejected.
        let resp = raw_http(
            port,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

        // 2. Status needs no sign-in and describes this LAN.
        let resp = raw_http(
            port,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        assert!(resp.contains("\"subnet\":\"10.199.2.0/24\""), "got: {resp}");
        assert!(resp.contains("\"ipv4\":\"10.199.2.1\""), "got: {resp}");
        assert!(resp.contains("\"udp_port\":51822"), "got: {resp}");
        assert!(resp.contains("\"state\":\"running\""), "got: {resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("cache-control: no-store")
        );
        assert!(
            !resp
                .to_ascii_lowercase()
                .contains("access-control-allow-origin")
        );

        // 3. The page itself is served with a CSP and no framing.
        let resp = raw_http(
            port,
            &format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        let lower = resp.to_ascii_lowercase();
        assert!(lower.contains("content-security-policy: default-src 'none'"));
        assert!(lower.contains("x-frame-options: deny"));

        // 4. Nothing can be changed.
        let resp = raw_http(
            port,
            &format!("POST /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 405"), "got: {resp}");
        for gone in ["/api/gateways", "/api/stop", "/auth/launch?token=x"] {
            let resp = raw_http(
                port,
                &format!(
                    "GET {gone} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 404"), "{gone} got: {resp}");
        }

        // 5. Other sites cannot open the WebSocket.
        let resp = raw_http(
            port,
            &format!(
                "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

        server.abort();
        host.stop().await;
    }

    #[tokio::test]
    async fn status_api_reports_address_family_mismatch_for_unconnected_disjoint_peers() {
        use lan_core::api::GatewayPeerEndpoint;
        use lan_core::discovery::ERR_ADDRESS_FAMILY_MISMATCH;

        let reachability = DirectReachability::from_addrs(
            &[
                "203.0.113.10:51821".parse().unwrap(),
                "192.168.1.18:51821".parse().unwrap(),
            ],
            &[],
        );
        let snap = HostSnapshot {
            running: true,
            net: 1,
            gateway_id: "gw_diag".into(),
            gateway_name: "Diag LAN".into(),
            endpoint_id: "ep_host".into(),
            ipv4: "10.199.1.1/24".into(),
            mtu: 1150,
            max_devices: 32,
            rev: 1,
            reachability,
            discovered_peers: vec![
                GatewayPeerEndpoint {
                    user_id: "u_mismatch".into(),
                    handle: Some("rg353v".into()),
                    name: "R36S V30".into(),
                    client: "gizlet-os".into(),
                    endpoint_id: "ep_v6_unconnected".into(),
                    direct_addrs: vec!["[2409:8900::42]:52322".into(), "172.20.10.2:52322".into()],
                    seen_at: "2026-12-31T05:51:19Z".into(),
                },
                GatewayPeerEndpoint {
                    user_id: "u_connected".into(),
                    handle: Some("same_lan".into()),
                    name: "Same LAN".into(),
                    client: "gizlet-os".into(),
                    endpoint_id: "ep_v6_connected".into(),
                    direct_addrs: vec!["[2409:8900::99]:52322".into(), "192.168.1.40:52322".into()],
                    seen_at: "2026-12-31T05:51:20Z".into(),
                },
                GatewayPeerEndpoint {
                    user_id: "u_compat".into(),
                    handle: Some("v4peer".into()),
                    name: "IPv4 Peer".into(),
                    client: "gizlet-os".into(),
                    endpoint_id: "ep_v4_unconnected".into(),
                    direct_addrs: vec!["198.51.100.77:54321".into()],
                    seen_at: "2026-12-31T05:51:21Z".into(),
                },
            ],
            connected_endpoint_ids: vec!["ep_v6_connected".into()],
            ..Default::default()
        };

        let (_tx, rx) = watch::channel(snap);
        let listener = bind(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let page = StatusPage {
            snapshots: rx,
            hostname: "Desk".into(),
            udp_port: 51821,
            status_port: port,
        };
        let server = tokio::spawn(serve(listener, page));

        let resp = raw_http(
            port,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or_default();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        let peers = json["discovered_peers"].as_array().unwrap();
        assert_eq!(peers.len(), 3);

        // 1. Unconnected IPv6-only peer on IPv4-only host reports address_family_mismatch.
        assert_eq!(peers[0]["endpoint_id"], "ep_v6_unconnected");
        assert_eq!(peers[0]["connected"], false);
        assert_eq!(peers[0]["diagnostic_code"], ERR_ADDRESS_FAMILY_MISMATCH);
        assert_eq!(peers[0]["public_families"]["ipv4"], false);
        assert_eq!(peers[0]["public_families"]["ipv6"], true);

        // 2. Connected peer never reports a mismatch diagnostic.
        assert_eq!(peers[1]["endpoint_id"], "ep_v6_connected");
        assert_eq!(peers[1]["connected"], true);
        assert!(peers[1].get("diagnostic_code").is_none());

        // 3. Compatible IPv4 peer keeps punching without diagnostic_code.
        assert_eq!(peers[2]["endpoint_id"], "ep_v4_unconnected");
        assert_eq!(peers[2]["connected"], false);
        assert!(peers[2].get("diagnostic_code").is_none());
        assert_eq!(peers[2]["public_families"]["ipv4"], true);
        assert_eq!(peers[2]["public_families"]["ipv6"], false);

        server.abort();
    }
}
