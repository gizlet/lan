//! `gizlet-lan host`: host one Gateway on `10.199.n.0/24` with its own TUN, UDP port and
//! 127.0.0.1 status page, until stopped (signal, or stdin closing when supervised) or until
//! gizlet.io refuses the heartbeat (taken over, deleted, no longer allowed).
//!
//! Exit codes: 0 stopped, 1 could not start, 3 ended on its own.
//!
//! With `--supervised` (how `serve` runs it) the host reports its state as JSON lines on stdout:
//! `{"event":"running","endpoint_id":...,"udp_port":...,"status_port":...}`,
//! `{"event":"failed","code":...,"message":...}`, `{"event":"ended","reason":...}` and
//! `{"event":"stopped"}`.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

use lan_core::api::{ApiError, GizletApi};
use lan_core::host::{HostConfig, HostControlPlane, HostError, start_host};
use lan_core::protocol::LanNet;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tracing::{error, info, warn};

use crate::state::detect_hostname;

pub const EXIT_STOPPED: i32 = 0;
pub const EXIT_FAILED: i32 = 1;
pub const EXIT_ENDED: i32 = 3;

pub struct HostArgs {
    pub gateway_id: String,
    pub net: LanNet,
    pub api_base: String,
    pub fallback_api_base: Option<String>,
    pub token: String,
    pub hostname: Option<String>,
    pub udp_port: u16,
    /// `None` turns the status page off.
    pub status_port: Option<u16>,
    pub public_addrs: Vec<SocketAddr>,
    pub takeover: bool,
    pub wintun_path: Option<PathBuf>,
    pub supervised: bool,
}

/// State reports on stdout for the supervising daemon (only with `--supervised`).
struct Events {
    enabled: bool,
}

impl Events {
    fn send(&self, value: serde_json::Value) {
        if !self.enabled {
            return;
        }
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{value}");
        let _ = out.flush();
    }

    fn failed(&self, code: &str, message: &str) -> i32 {
        error!(code, "could not start hosting: {message}");
        self.send(json!({ "event": "failed", "code": code, "message": message }));
        EXIT_FAILED
    }
}

fn api_failure(e: &ApiError) -> &'static str {
    match e {
        ApiError::Remote { status: 401, .. } | ApiError::Remote { status: 403, .. } => {
            "unauthorized"
        }
        ApiError::Remote { status: 404, .. } => "not_found",
        ApiError::Remote { status: 409, .. } => "host_conflict",
        ApiError::Transport { .. } => "network",
        ApiError::BadUrl => "bad_request",
        ApiError::Remote { .. } => "api_error",
    }
}

pub async fn run(args: HostArgs) -> i32 {
    let events = Events {
        enabled: args.supervised,
    };
    let net = args.net;

    let api = match GizletApi::with_fallback(&args.api_base, args.fallback_api_base.as_deref()) {
        Ok(api) => api,
        Err(e) => return events.failed("bad_request", &e.to_string()),
    };
    let list = match api.list_my_gateways(&args.token).await {
        Ok(list) => list,
        Err(e) => return events.failed(api_failure(&e), &e.to_string()),
    };
    let Some(gw) = list.gateways.into_iter().find(|g| g.id == args.gateway_id) else {
        return events.failed("not_found", "this Gateway is not in your account");
    };
    if gw.role != "admin" {
        return events.failed("not_admin", "only the Gateway's admin can host it");
    }

    // Claim the status page port before registering with gizlet.io, so a port clash fails fast.
    #[cfg(feature = "dashboard")]
    let status_listener = match args.status_port {
        Some(port) => match crate::web::bind(port).await {
            Ok(l) => Some(l),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return events.failed(
                    "port_in_use",
                    &format!("127.0.0.1:{port} is used by another program"),
                );
            }
            Err(e) => return events.failed("error", &format!("status page: {e}")),
        },
        None => None,
    };

    let hostname = args.hostname.clone().unwrap_or_else(detect_hostname);
    let host = match start_host(
        HostConfig {
            net,
            gateway_id: gw.id.clone(),
            gateway_name: gw.name.clone(),
            owner_user_id: gw.owner_user_id.clone(),
            hostname: hostname.clone(),
            max_devices: gw.max_devices as usize,
            rev: gw.rev,
            shared: gw.shared,
            bind_port: Some(args.udp_port),
            extra_public_addrs: args.public_addrs.clone(),
            takeover: args.takeover,
            wintun_path: args.wintun_path.clone(),
            control_plane: Some(HostControlPlane {
                api,
                token: args.token.clone(),
            }),
            stun_servers: None,
            key_store: None,
        },
        None,
    )
    .await
    {
        Ok(h) => h,
        Err(HostError::HostConflict) => {
            return events.failed("host_conflict", "another computer is hosting this Gateway");
        }
        Err(HostError::Bind(msg)) => {
            let lower = msg.to_ascii_lowercase();
            let code = if lower.contains("in use") || lower.contains("addrinuse") {
                "port_in_use"
            } else {
                "bind_failed"
            };
            return events.failed(code, &format!("UDP {}: {msg}", args.udp_port));
        }
        Err(HostError::Tun(e)) => {
            return events.failed("tun_failed", &format!("virtual network interface: {e}"));
        }
        Err(HostError::Api(e)) => return events.failed(api_failure(&e), &e.to_string()),
    };

    #[cfg(feature = "dashboard")]
    if let Some(listener) = status_listener {
        let page = crate::web::StatusPage::new(
            &host,
            hostname.clone(),
            args.udp_port,
            listener.local_addr().map(|a| a.port()).unwrap_or(0),
        );
        tokio::spawn(async move {
            if let Err(e) = crate::web::serve(listener, page).await {
                error!("status page server failed: {e}");
            }
        });
    }
    #[cfg(not(feature = "dashboard"))]
    let _ = &hostname;

    info!(
        gateway = %gw.name,
        subnet = %net,
        udp_port = args.udp_port,
        status_page = ?args.status_port.map(|p| format!("http://127.0.0.1:{p}/")),
        "hosting"
    );
    events.send(json!({
        "event": "running",
        "endpoint_id": host.endpoint_id(),
        "udp_port": args.udp_port,
        "status_port": args.status_port,
    }));

    let mut ended = host.ended();
    let reason = tokio::select! {
        _ = crate::wait_for_shutdown() => None,
        _ = stdin_closed(), if args.supervised => None,
        reason = async {
            loop {
                if let Some(r) = ended.borrow_and_update().clone() {
                    return r;
                }
                if ended.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => Some(reason),
    };
    host.stop().await;
    match reason {
        Some(reason) => {
            warn!(reason = %reason, "stopped hosting");
            events.send(json!({ "event": "ended", "reason": reason }));
            EXIT_ENDED
        }
        None => {
            info!("stopped hosting");
            events.send(json!({ "event": "stopped" }));
            EXIT_STOPPED
        }
    }
}

/// Resolves when stdin reaches end of file: the supervising daemon closed it, or died.
async fn stdin_closed() {
    let mut stdin = tokio::io::stdin();
    let mut buf = [0u8; 256];
    loop {
        match stdin.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}
