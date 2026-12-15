//! `gizlet-lan` daemon & headless CLI (`serve`, `host`, `connect`, `version`).

mod ipc;
mod state;
#[cfg(feature = "dashboard")]
mod web;

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tracing::{error, info};

use crate::state::{AuthCredentials, DaemonState};

#[derive(Debug, Parser)]
#[command(
    name = "gizlet-lan",
    version,
    about = "Gizlet direct star-topology virtual LAN daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run as a local daemon serving Unix socket / Named Pipe IPC and (when compiled with
    /// `dashboard` feature) the 127.0.0.1 shadcn Router Dashboard.
    Serve {
        /// Unix domain socket path (Linux/macOS).
        #[cfg(unix)]
        #[arg(long, default_value = "/run/gizlet/lan.sock")]
        socket: PathBuf,

        /// Allow the logged-in macOS console user to connect to the root daemon socket.
        #[cfg(unix)]
        #[arg(long, default_value_t = cfg!(target_os = "macos"))]
        allow_console_user: bool,

        /// Windows Named Pipe path.
        #[cfg(windows)]
        #[arg(long, default_value = r"\\.\pipe\gizlet-lan")]
        pipe: String,

        /// Explicit Windows user SID allowed to connect to the Named Pipe alongside SYSTEM/Admins.
        #[cfg(windows)]
        #[arg(long)]
        allow_sid: Option<String>,

        /// Localhost port for the embedded shadcn Router Dashboard (127.0.0.1 only).
        #[arg(long, default_value_t = 7780)]
        dashboard_port: u16,

        /// Disable the HTTP Router Dashboard even if compiled in.
        #[arg(long, default_value_t = false)]
        no_dashboard: bool,

        /// Disable launch-token auth on 127.0.0.1 dashboard (for SSH-tunneled VPS only).
        #[arg(long, default_value_t = false)]
        no_dashboard_auth: bool,

        /// Fixed UDP port for Iroh direct listening (optional; defaults to OS-assigned).
        #[arg(long, env = "GIZLET_LAN_UDP_PORT")]
        udp_port: Option<u16>,

        /// Explicit public socket addresses (`ip:port` or `[ipv6]:port`) to advertise alongside auto-detected ones.
        #[arg(
            long = "public-addr",
            env = "GIZLET_LAN_PUBLIC_ADDRS",
            value_delimiter = ','
        )]
        public_addrs: Vec<SocketAddr>,

        /// Explicit path to verified `wintun.dll` on Windows.
        #[arg(long)]
        wintun_path: Option<PathBuf>,

        /// Optional initial Gizlet API base URL (normally injected via IPC).
        #[arg(long, env = "GIZLET_API_BASE")]
        api_base: Option<String>,

        /// Optional initial Gizlet bearer token (normally injected via IPC; never written to disk).
        #[arg(long, env = "GIZLET_TOKEN")]
        token: Option<String>,
    },

    /// Headless VPS / Docker single-Gateway Host mode.
    Host {
        #[arg(long, env = "GIZLET_GATEWAY_ID")]
        gateway_id: String,

        #[arg(long, env = "GIZLET_API_BASE", default_value = "https://gizlet.io")]
        api_base: String,

        #[arg(long, env = "GIZLET_TOKEN")]
        token: String,

        #[arg(long, env = "GIZLET_LAN_HOSTNAME")]
        hostname: Option<String>,

        #[arg(long, env = "GIZLET_LAN_UDP_PORT", default_value_t = 51821)]
        udp_port: u16,

        #[arg(
            long = "public-addr",
            env = "GIZLET_LAN_PUBLIC_ADDRS",
            value_delimiter = ','
        )]
        public_addrs: Vec<SocketAddr>,

        #[arg(long, default_value_t = false)]
        takeover: bool,

        /// Optional local dashboard port on 127.0.0.1 (0 disables).
        #[arg(long, env = "GIZLET_LAN_DASHBOARD_PORT", default_value_t = 7780)]
        dashboard_port: u16,

        #[arg(long)]
        wintun_path: Option<PathBuf>,
    },

    /// Headless Client mode (connects directly to one Gateway).
    Connect {
        #[arg(long, env = "GIZLET_GATEWAY_ID")]
        gateway_id: String,

        #[arg(long, env = "GIZLET_API_BASE", default_value = "https://gizlet.io")]
        api_base: String,

        #[arg(long, env = "GIZLET_TOKEN")]
        token: String,

        #[arg(long, env = "GIZLET_LAN_HOSTNAME")]
        hostname: Option<String>,

        #[arg(long, env = "GIZLET_LAN_KEY")]
        lan_key: Option<String>,

        #[arg(long)]
        wintun_path: Option<PathBuf>,
    },

    /// Print version and compiled features.
    Version,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,iroh=warn,noq=warn".into()),
        )
        .init();

    lan_core::init_crypto();
    let cli = Cli::parse();

    match cli.command {
        Command::Version => {
            println!(
                "gizlet-lan {} (dashboard={})",
                env!("CARGO_PKG_VERSION"),
                cfg!(feature = "dashboard")
            );
        }
        Command::Serve {
            #[cfg(unix)]
            socket,
            #[cfg(unix)]
            allow_console_user,
            #[cfg(windows)]
            pipe,
            #[cfg(windows)]
            allow_sid,
            dashboard_port,
            no_dashboard,
            no_dashboard_auth,
            udp_port,
            public_addrs,
            wintun_path,
            api_base,
            token,
        } => {
            let initial_auth = match (api_base, token) {
                (Some(base), Some(tok)) => Some(AuthCredentials {
                    token: tok,
                    api_base: base,
                    user_id: None,
                    handle: None,
                }),
                _ => None,
            };
            let state = DaemonState::new(
                dashboard_port,
                udp_port,
                public_addrs,
                wintun_path,
                initial_auth,
            );

            #[cfg(feature = "dashboard")]
            if !no_dashboard {
                let st_web = state.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        web::serve_dashboard(dashboard_port, !no_dashboard_auth, st_web).await
                    {
                        error!("dashboard server failed: {e}");
                    }
                });
            }
            #[cfg(not(feature = "dashboard"))]
            let _ = (no_dashboard, no_dashboard_auth);

            let st_ipc = state.clone();
            let ipc_task = tokio::spawn(async move {
                #[cfg(unix)]
                if let Err(e) = ipc::serve_unix(socket, allow_console_user, st_ipc).await {
                    error!("IPC unix server failed: {e}");
                }
                #[cfg(windows)]
                if let Err(e) = ipc::serve_named_pipe(pipe, allow_sid, st_ipc).await {
                    error!("IPC named pipe server failed: {e}");
                }
            });

            wait_for_shutdown().await;
            info!("shutting down gizlet-lan daemon");
            ipc_task.abort();
            state.stop_tunnel().await;
        }
        Command::Host {
            gateway_id,
            api_base,
            token,
            hostname,
            udp_port,
            public_addrs,
            takeover,
            dashboard_port,
            wintun_path,
        } => {
            let state = DaemonState::new(
                dashboard_port,
                Some(udp_port),
                public_addrs,
                wintun_path,
                Some(AuthCredentials {
                    token,
                    api_base,
                    user_id: None,
                    handle: None,
                }),
            );
            #[cfg(feature = "dashboard")]
            if dashboard_port > 0 {
                let st_web = state.clone();
                let launch = state.mint_launch_token().await;
                info!(
                    url = format!("http://127.0.0.1:{dashboard_port}/auth/launch?token={launch}"),
                    "Router Dashboard one-time URL (127.0.0.1 only)"
                );
                tokio::spawn(async move {
                    if let Err(e) = web::serve_dashboard(dashboard_port, true, st_web).await {
                        error!("dashboard server failed: {e}");
                    }
                });
            }
            if let Err(e) = state.start_host_mode(gateway_id, hostname, takeover).await {
                error!("failed to start Gateway Host: {e}");
                std::process::exit(1);
            }
            wait_for_shutdown().await;
            state.stop_tunnel().await;
        }
        Command::Connect {
            gateway_id,
            api_base,
            token,
            hostname,
            lan_key,
            wintun_path,
        } => {
            let state = DaemonState::new(
                0,
                None,
                vec![],
                wintun_path,
                Some(AuthCredentials {
                    token: token.clone(),
                    api_base: api_base.clone(),
                    user_id: None,
                    handle: None,
                }),
            );
            if let Err(e) = state
                .start_client_mode(gateway_id, Some(api_base), Some(token), hostname, lan_key)
                .await
            {
                error!("failed to connect to Gateway: {e}");
                std::process::exit(1);
            }
            wait_for_shutdown().await;
            state.stop_tunnel().await;
        }
    }
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("sigterm handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
