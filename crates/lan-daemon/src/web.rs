//! Local-only (`127.0.0.1`) shadcn/ui Router Dashboard HTTP + WebSocket server.
//!
//! Security boundaries:
//! - Binds strictly to `127.0.0.1:<port>` (never exposed on `0.0.0.0` or virtual `10.199.0.1`).
//! - Strict `Host` header check (`127.0.0.1:<port>` / `localhost:<port>`) preventing DNS rebinding.
//! - One-time launch token (`/auth/launch?token=...`) exchanged for an `HttpOnly; SameSite=Strict` cookie.
//! - Proxies `gizlet.io` / `gizlet.cc` API calls server-side using in-memory credentials; the browser
//!   never sees the user's Gizlet session token.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::header::{COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use lan_core::api::UpdateGatewayRequest;
use serde::Deserialize;
use tracing::info;

use crate::state::DaemonState;

const DASHBOARD_HTML: &str = include_str!("../../../web/dist/index.html");
const COOKIE_NAME: &str = "gizlet_lan_sid";

#[derive(Clone)]
struct WebState {
    daemon: Arc<DaemonState>,
    require_auth: bool,
    port: u16,
}

pub async fn serve_dashboard(
    port: u16,
    require_auth: bool,
    daemon: Arc<DaemonState>,
) -> std::io::Result<()> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let actual_port = listener.local_addr()?.port();
    daemon.set_dashboard_port(actual_port);
    info!(%addr, actual_port, require_auth, "Router Dashboard listening on 127.0.0.1");

    let app = build_router(WebState {
        daemon,
        require_auth,
        port: actual_port,
    });

    axum::serve(listener, app).await
}

fn build_router(st: WebState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/auth/launch", get(auth_launch))
        .route("/ws", get(ws_handler))
        .route("/api/status", get(api_status))
        .route(
            "/api/gateways",
            get(api_list_gateways).post(api_create_gateway),
        )
        .route("/api/gateways/apply", post(api_apply))
        .route(
            "/api/gateways/{id}",
            patch(api_update_gateway).delete(api_delete_gateway),
        )
        .route("/api/gateways/{id}/members", get(api_list_members))
        .route("/api/gateways/{id}/invite", post(api_invite))
        .route(
            "/api/gateways/{id}/members/{user_id}/approve",
            post(api_approve_member),
        )
        .route(
            "/api/gateways/{id}/members/{user_id}",
            delete(api_remove_member),
        )
        .route("/api/host/start", post(api_host_start))
        .route("/api/client/connect", post(api_client_connect))
        .route("/api/stop", post(api_stop))
        .route("/api/ping", post(api_ping))
        .route("/api/dashboard/launch-url", post(api_launch_url))
        .layer(middleware::from_fn_with_state(st.clone(), security_guard))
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

fn extract_cookie(req: &Request) -> Option<String> {
    let raw = req.headers().get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        if kv.next()?.trim() == COOKIE_NAME {
            return Some(kv.next()?.trim().to_string());
        }
    }
    None
}

async fn security_guard(State(st): State<WebState>, req: Request, next: Next) -> Response {
    // 1. Prevent DNS Rebinding via strict Host check.
    let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return (StatusCode::FORBIDDEN, "missing Host header").into_response();
    };
    if !allowed_host(host, st.port) {
        return (StatusCode::FORBIDDEN, "invalid Host header").into_response();
    }

    // 2. Verify Origin header on state-changing requests and WebSocket upgrades.
    let path = req.uri().path();
    let is_mutation = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if (is_mutation || path == "/ws")
        && let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok())
        && !allowed_origin(origin, st.port)
    {
        return (StatusCode::FORBIDDEN, "invalid Origin header").into_response();
    }

    // 3. Enforce session cookie on /api/* and /ws (and /auth/launch is always open to redeem a token).
    if st.require_auth && path != "/auth/launch" {
        let authed = match extract_cookie(&req) {
            Some(sid) => st.daemon.has_session(&sid).await,
            None => false,
        };
        if !authed {
            if path == "/" {
                return (
                    StatusCode::UNAUTHORIZED,
                    Html("<!doctype html><meta charset=utf-8><body style='font-family:system-ui;padding:48px;text-align:center'><h2>Gizlet LAN Dashboard</h2><p>Open this page from the Gizlet Launcher (requires one-time launch token).</p></body>"),
                )
                    .into_response();
            }
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": { "code": "unauthorized", "message": "dashboard session required" } })),
            )
                .into_response();
        }
    }

    next.run(req).await
}

async fn index() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn auth_launch(
    State(st): State<WebState>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Some(token) = params.get("token") else {
        return (StatusCode::BAD_REQUEST, "missing token").into_response();
    };
    let Some(sid) = st.daemon.redeem_launch_token(token).await else {
        return (StatusCode::UNAUTHORIZED, "invalid or expired launch token").into_response();
    };
    let mut dest = String::from("/");
    let mut sep = '?';
    for key in ["theme", "lang"] {
        if let Some(val) = params.get(key)
            && val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            dest.push(sep);
            dest.push_str(key);
            dest.push('=');
            dest.push_str(val);
            sep = '&';
        }
    }
    let cookie = format!("{COOKIE_NAME}={sid}; Path=/; HttpOnly; SameSite=Strict");
    let mut resp = (StatusCode::FOUND, "").into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&dest) {
        resp.headers_mut().insert(LOCATION, v);
    }
    resp
}

async fn ws_handler(ws: WebSocketUpgrade, State(st): State<WebState>) -> Response {
    ws.on_upgrade(move |socket| handle_ws(socket, st.daemon))
}

async fn handle_ws(socket: WebSocket, daemon: Arc<DaemonState>) {
    let (mut sink, mut stream) = socket.split();
    let mut rx = daemon.subscribe();

    let init = rx.borrow().clone();
    if let Ok(txt) = serde_json::to_string(&init)
        && sink.send(Message::Text(txt.into())).await.is_err()
    {
        return;
    }

    loop {
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let snap = rx.borrow().clone();
                if let Ok(txt) = serde_json::to_string(&snap)
                    && sink.send(Message::Text(txt.into())).await.is_err()
                {
                    break;
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = sink.send(Message::Pong(p)).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

fn err_resp(msg: String) -> Response {
    let status = if msg.contains("409") || msg.to_lowercase().contains("conflict") {
        StatusCode::CONFLICT
    } else if msg.contains("not signed in") {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::BAD_GATEWAY
    };
    (
        status,
        Json(serde_json::json!({ "error": { "message": msg } })),
    )
        .into_response()
}

async fn api_status(State(st): State<WebState>) -> Response {
    Json(st.daemon.status()).into_response()
}

async fn api_list_gateways(State(st): State<WebState>) -> Response {
    match st.daemon.list_gateways().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn api_create_gateway(State(st): State<WebState>, Json(body): Json<NameBody>) -> Response {
    match st.daemon.create_gateway(&body.name).await {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_update_gateway(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(patch): Json<UpdateGatewayRequest>,
) -> Response {
    match st.daemon.update_gateway(&id, &patch).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_delete_gateway(State(st): State<WebState>, Path(id): Path<String>) -> Response {
    match st.daemon.delete_gateway(&id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_list_members(State(st): State<WebState>, Path(id): Path<String>) -> Response {
    match st.daemon.list_members(&id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct ApplyBody {
    join_code: String,
}

async fn api_apply(State(st): State<WebState>, Json(body): Json<ApplyBody>) -> Response {
    match st.daemon.apply_join_code(&body.join_code).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct InviteBody {
    handle: String,
}

async fn api_invite(
    State(st): State<WebState>,
    Path(id): Path<String>,
    Json(body): Json<InviteBody>,
) -> Response {
    match st.daemon.invite_member(&id, &body.handle).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_approve_member(
    State(st): State<WebState>,
    Path((id, user_id)): Path<(String, String)>,
) -> Response {
    match st.daemon.approve_member(&id, &user_id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_remove_member(
    State(st): State<WebState>,
    Path((id, user_id)): Path<(String, String)>,
) -> Response {
    match st.daemon.remove_member(&id, &user_id).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct HostStartBody {
    gateway_id: String,
    #[serde(default)]
    takeover: bool,
}

async fn api_host_start(State(st): State<WebState>, Json(body): Json<HostStartBody>) -> Response {
    match st
        .daemon
        .start_host_mode(body.gateway_id, None, body.takeover)
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

#[derive(Deserialize)]
struct ClientConnectBody {
    gateway_id: String,
}

async fn api_client_connect(
    State(st): State<WebState>,
    Json(body): Json<ClientConnectBody>,
) -> Response {
    match st
        .daemon
        .start_client_mode(body.gateway_id, None, None, None, None)
        .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_stop(State(st): State<WebState>) -> Response {
    Json(st.daemon.stop_tunnel().await).into_response()
}

async fn api_ping(State(st): State<WebState>) -> Response {
    match st.daemon.ping().await {
        Ok(rtt_ms) => Json(serde_json::json!({ "rtt_ms": rtt_ms })).into_response(),
        Err(e) => err_resp(e),
    }
}

async fn api_launch_url(State(st): State<WebState>) -> Response {
    let token = st.daemon.mint_launch_token().await;
    let url = format!("http://127.0.0.1:{}/auth/launch?token={token}", st.port);
    Json(serde_json::json!({ "url": url })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn raw_http(port: u16, req: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn dashboard_enforces_host_origin_and_one_time_launch_token() {
        let daemon = DaemonState::new(0, None, vec![], None, None);
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        daemon.set_dashboard_port(port);

        let app = build_router(WebState {
            daemon: daemon.clone(),
            require_auth: true,
            port,
        });
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. DNS rebinding Host rejected with 403.
        let resp = raw_http(
            port,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

        // 2. Unauthenticated /api/status rejected with 401.
        let resp = raw_http(
            port,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401"), "got: {resp}");

        // 3. Mint one-time launch token, redeem it for HttpOnly cookie.
        let token = daemon.mint_launch_token().await;
        let resp = raw_http(
            port,
            &format!("GET /auth/launch?token={token}&theme=dark HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 302"), "got: {resp}");
        let set_cookie_line = resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .expect("Set-Cookie header");
        assert!(set_cookie_line.contains("HttpOnly"));
        assert!(set_cookie_line.contains("SameSite=Strict"));
        let cookie_kv = set_cookie_line
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 4. Reusing the same launch token fails with 401.
        let resp = raw_http(
            port,
            &format!("GET /auth/launch?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401"), "got: {resp}");

        // 5. Cross-origin POST with valid cookie rejected with 403.
        let resp = raw_http(
            port,
            &format!(
                "POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nCookie: {cookie_kv}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

        // 6. Authenticated /api/status with valid Host & cookie returns 200.
        let resp = raw_http(
            port,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_kv}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        assert!(resp.contains("\"mode\":\"idle\""), "got: {resp}");

        server.abort();
    }
}
