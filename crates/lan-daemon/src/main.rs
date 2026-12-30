//! `gizlet-lan` daemon & headless CLI (`serve`, `host`, `connect`, `version`).
//!
//! - `host`: hosts one Gateway on its own subnet `10.199.n.0/24` (`--net n`) with its own TUN,
//!   UDP port (`51820 + n`) and 127.0.0.1 status page (`7779 + n`). Servers run it directly, one
//!   process per Gateway.
//! - `serve`: the privileged local daemon. Over IPC it connects a handheld to one Gateway
//!   (client mode) and, on desktops, starts and stops one `host` process per hosted Gateway.
//! - `connect`: headless client of one Gateway.

mod host;
mod hosts;
mod ipc;
mod state;
#[cfg(feature = "dashboard")]
mod web;

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use lan_core::protocol::LanNet;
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
    /// Run as the local daemon serving Unix socket / Named Pipe IPC: client mode for handhelds,
    /// and one supervised `host` process per Gateway a desktop hosts.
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

        /// Explicit path to verified `wintun.dll` on Windows (also passed to `host` processes).
        #[arg(long)]
        wintun_path: Option<PathBuf>,

        /// Optional initial Gizlet API base URL for client mode (normally sent over IPC).
        #[arg(long, env = "GIZLET_API_BASE")]
        api_base: Option<String>,

        /// Optional canonical fallback HTTPS origin when `api_base` is an official mirror.
        #[arg(long, env = "GIZLET_FALLBACK_API_BASE")]
        fallback_api_base: Option<String>,

        /// Optional initial Gizlet bearer token for client mode (normally sent over IPC; never
        /// written to disk).
        #[arg(long, env = "GIZLET_TOKEN")]
        token: Option<String>,

        /// Accepted for older launchers and service units and ignored: `serve` has no web page
        /// any more; each `host` process serves its own status page.
        #[arg(long, hide = true)]
        dashboard_port: Option<u16>,
        #[arg(long, hide = true)]
        no_dashboard: bool,
        #[arg(long, hide = true)]
        no_dashboard_auth: bool,
        #[arg(long, hide = true)]
        udp_port: Option<u16>,
        #[arg(long = "public-addr", hide = true, value_delimiter = ',')]
        public_addrs: Vec<SocketAddr>,
    },

    /// Host one Gateway (servers run one `host` per Gateway; desktops start it through `serve`).
    Host {
        #[arg(long, env = "GIZLET_GATEWAY_ID")]
        gateway_id: String,

        /// Subnet number n: the LAN is 10.199.n.0/24 and this computer is 10.199.n.1.
        #[arg(
            long,
            env = "GIZLET_LAN_NET",
            default_value_t = LanNet::DEFAULT_HOST.n(),
            value_parser = clap::value_parser!(u8).range(1..=255)
        )]
        net: u8,

        #[arg(long, env = "GIZLET_API_BASE", default_value = "https://gizlet.io")]
        api_base: String,

        /// Optional canonical fallback HTTPS origin when `api_base` is an official mirror.
        #[arg(long, env = "GIZLET_FALLBACK_API_BASE")]
        fallback_api_base: Option<String>,

        #[arg(long, env = "GIZLET_TOKEN", hide_env_values = true)]
        token: String,

        #[arg(long, env = "GIZLET_LAN_HOSTNAME")]
        hostname: Option<String>,

        /// UDP port handhelds connect to (default 51820 + n).
        #[arg(long, env = "GIZLET_LAN_UDP_PORT")]
        udp_port: Option<u16>,

        #[arg(
            long = "public-addr",
            env = "GIZLET_LAN_PUBLIC_ADDRS",
            value_delimiter = ','
        )]
        public_addrs: Vec<SocketAddr>,

        /// Take the Gateway over from another computer that is hosting it.
        #[arg(long, default_value_t = false)]
        takeover: bool,

        /// Port of the 127.0.0.1 status page (default 7779 + n; 0 turns it off).
        #[arg(long, env = "GIZLET_LAN_DASHBOARD_PORT")]
        dashboard_port: Option<u16>,

        #[arg(long)]
        wintun_path: Option<PathBuf>,

        /// Started by `serve`: report state as JSON lines on stdout and stop when stdin closes.
        #[arg(long, hide = true, default_value_t = false)]
        supervised: bool,
    },

    /// Headless Client mode (connects directly to one Gateway).
    Connect {
        #[arg(long, env = "GIZLET_GATEWAY_ID")]
        gateway_id: String,

        #[arg(long, env = "GIZLET_API_BASE", default_value = "https://gizlet.io")]
        api_base: String,

        /// Optional canonical fallback HTTPS origin when `api_base` is an official mirror.
        #[arg(long, env = "GIZLET_FALLBACK_API_BASE")]
        fallback_api_base: Option<String>,

        #[arg(long, env = "GIZLET_TOKEN", hide_env_values = true)]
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
    // Logs go to stderr: a supervised `host` reports its state on stdout.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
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
            wintun_path,
            api_base,
            fallback_api_base,
            token,
            dashboard_port: _,
            no_dashboard: _,
            no_dashboard_auth: _,
            udp_port: _,
            public_addrs: _,
        } => {
            let initial_auth = match (api_base, token) {
                (Some(base), Some(tok)) => Some(AuthCredentials {
                    token: tok,
                    api_base: base,
                    fallback_api_base,
                    user_id: None,
                    handle: None,
                }),
                _ => None,
            };
            let state = DaemonState::new(wintun_path, initial_auth);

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
            state.hosts.stop_all().await;
            state.stop_tunnel().await;
        }
        Command::Host {
            gateway_id,
            net,
            api_base,
            fallback_api_base,
            token,
            hostname,
            udp_port,
            public_addrs,
            takeover,
            dashboard_port,
            wintun_path,
            supervised,
        } => {
            let net = LanNet::for_host(net).unwrap_or(LanNet::DEFAULT_HOST);
            let status_port = match dashboard_port {
                Some(0) => None,
                Some(port) => Some(port),
                None => Some(net.default_status_port()),
            };
            let code = host::run(host::HostArgs {
                gateway_id,
                net,
                api_base,
                fallback_api_base,
                token,
                hostname,
                udp_port: udp_port.unwrap_or(net.default_udp_port()),
                status_port,
                public_addrs,
                takeover,
                wintun_path,
                supervised,
            })
            .await;
            std::process::exit(code);
        }
        Command::Connect {
            gateway_id,
            api_base,
            fallback_api_base,
            token,
            hostname,
            lan_key,
            wintun_path,
        } => {
            let state = DaemonState::new(
                wintun_path,
                Some(AuthCredentials {
                    token: token.clone(),
                    api_base: api_base.clone(),
                    fallback_api_base: fallback_api_base.clone(),
                    user_id: None,
                    handle: None,
                }),
            );
            if let Err(e) = state
                .start_client_mode(
                    gateway_id,
                    Some(api_base),
                    fallback_api_base,
                    Some(token),
                    hostname,
                    lan_key,
                )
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

pub(crate) async fn wait_for_shutdown() {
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
