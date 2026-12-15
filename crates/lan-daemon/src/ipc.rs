//! Local privileged NDJSON IPC server:
//! - Linux / macOS: Unix domain socket (`/run/gizlet/lan.sock` or `--socket`), with peer-UID check.
//! - Windows: ACL-protected Named Pipe (`\\.\pipe\gizlet-lan` or `--pipe`), rejecting remote clients.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{debug, info, warn};

use crate::state::{AuthCredentials, DaemonState};

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    AuthSync {
        token: String,
        api_base: String,
        #[serde(default)]
        user_id: Option<String>,
        #[serde(default)]
        handle: Option<String>,
    },
    AuthClear,
    Connect {
        gateway_id: String,
        #[serde(default)]
        api_base: Option<String>,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        lan_key: Option<String>,
    },
    HostStart {
        gateway_id: String,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        takeover: bool,
    },
    Disconnect,
    Stop,
    Status,
    Ping,
    DashboardToken,
    Subscribe,
}

#[derive(Debug, Serialize)]
struct IpcResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

async fn handle_connection<S>(stream: S, state: Arc<DaemonState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break,
            Ok(n) if n > 64 * 1024 => {
                let _ = write_json_line(
                    &mut write_half,
                    &IpcResponse {
                        ok: false,
                        error: Some("request too large".into()),
                        data: None,
                    },
                )
                .await;
                break;
            }
            Ok(_) => {}
            Err(e) => {
                debug!("ipc read error: {e}");
                break;
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: IpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_json_line(
                    &mut write_half,
                    &IpcResponse {
                        ok: false,
                        error: Some(format!("bad request: {e}")),
                        data: None,
                    },
                )
                .await;
                continue;
            }
        };

        if matches!(req, IpcRequest::Subscribe) {
            let mut rx = state.subscribe();
            let initial = rx.borrow().clone();
            if write_json_line(&mut write_half, &initial).await.is_err() {
                break;
            }
            while rx.changed().await.is_ok() {
                let snap = rx.borrow().clone();
                if write_json_line(&mut write_half, &snap).await.is_err() {
                    break;
                }
            }
            break;
        }

        let resp = dispatch_request(req, &state).await;
        if write_json_line(&mut write_half, &resp).await.is_err() {
            break;
        }
    }
}

async fn dispatch_request(req: IpcRequest, state: &Arc<DaemonState>) -> IpcResponse {
    match req {
        IpcRequest::AuthSync {
            token,
            api_base,
            user_id,
            handle,
        } => {
            let st = state
                .set_auth(AuthCredentials {
                    token,
                    api_base,
                    user_id,
                    handle,
                })
                .await;
            IpcResponse {
                ok: true,
                error: None,
                data: serde_json::to_value(st).ok(),
            }
        }
        IpcRequest::AuthClear => {
            let st = state.clear_auth().await;
            IpcResponse {
                ok: true,
                error: None,
                data: serde_json::to_value(st).ok(),
            }
        }
        IpcRequest::Connect {
            gateway_id,
            api_base,
            token,
            hostname,
            lan_key,
        } => match state
            .start_client_mode(gateway_id, api_base, token, hostname, lan_key)
            .await
        {
            Ok(st) => IpcResponse {
                ok: true,
                error: None,
                data: serde_json::to_value(st).ok(),
            },
            Err(e) => IpcResponse {
                ok: false,
                error: Some(e),
                data: None,
            },
        },
        IpcRequest::HostStart {
            gateway_id,
            hostname,
            takeover,
        } => match state.start_host_mode(gateway_id, hostname, takeover).await {
            Ok(st) => IpcResponse {
                ok: true,
                error: None,
                data: serde_json::to_value(st).ok(),
            },
            Err(e) => IpcResponse {
                ok: false,
                error: Some(e),
                data: None,
            },
        },
        IpcRequest::Disconnect | IpcRequest::Stop => {
            let st = state.stop_tunnel().await;
            IpcResponse {
                ok: true,
                error: None,
                data: serde_json::to_value(st).ok(),
            }
        }
        IpcRequest::Status => IpcResponse {
            ok: true,
            error: None,
            data: serde_json::to_value(state.status()).ok(),
        },
        IpcRequest::Ping => match state.ping().await {
            Ok(rtt_ms) => IpcResponse {
                ok: true,
                error: None,
                data: Some(serde_json::json!({ "rtt_ms": rtt_ms })),
            },
            Err(e) => IpcResponse {
                ok: false,
                error: Some(e),
                data: None,
            },
        },
        IpcRequest::DashboardToken => {
            let token = state.mint_launch_token().await;
            let port = state.dashboard_port();
            let url = format!("http://127.0.0.1:{port}/auth/launch?token={token}");
            IpcResponse {
                ok: true,
                error: None,
                data: Some(serde_json::json!({ "token": token, "port": port, "url": url })),
            }
        }
        IpcRequest::Subscribe => unreachable!(),
    }
}

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    val: &T,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(val)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    w.write_all(&bytes).await?;
    w.flush().await
}

#[cfg(unix)]
pub async fn serve_unix(
    path: std::path::PathBuf,
    allow_console_user: bool,
    state: Arc<DaemonState>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }

    let listener = UnixListener::bind(&path)?;
    // On Linux handheld (root-only), enforce 0600; on macOS LaunchDaemon serving GUI user, allow
    // socket open (0666) while strictly enforcing peer UID check via getpeereid() below.
    let mode = if allow_console_user { 0o666 } else { 0o600 };
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    info!(socket = %path.display(), mode = format!("{mode:o}"), "IPC Unix socket listening");

    loop {
        let (stream, _) = listener.accept().await?;
        if !peer_authorized(&stream, allow_console_user) {
            warn!("rejected unauthorized Unix IPC peer");
            continue;
        }
        let st = state.clone();
        tokio::spawn(async move {
            handle_connection(stream, st).await;
        });
    }
}

#[cfg(unix)]
fn peer_authorized(stream: &tokio::net::UnixStream, allow_console_user: bool) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let peer_uid = cred.uid();
    let my_uid = unsafe { libc::geteuid() };
    if peer_uid == 0 || peer_uid == my_uid {
        return true;
    }
    if allow_console_user {
        // On macOS, /dev/console is owned by the currently logged-in GUI user.
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = std::fs::metadata("/dev/console")
                && meta.uid() == peer_uid
            {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
pub async fn serve_named_pipe(
    pipe_name: String,
    allow_sid: Option<String>,
    state: Arc<DaemonState>,
) -> std::io::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    info!(pipe = %pipe_name, "IPC Named Pipe listening");
    let sddl = build_pipe_sddl(allow_sid.as_deref());
    let mut first = true;
    loop {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true);
        first = false;
        let server = create_acl_pipe(&opts, &pipe_name, &sddl)?;
        server.connect().await?;
        let st = state.clone();
        tokio::spawn(async move {
            handle_connection(server, st).await;
        });
    }
}

#[cfg(windows)]
fn build_pipe_sddl(allow_sid: Option<&str>) -> String {
    // Allow LocalSystem (SY) and Builtin Administrators (BA), plus explicitly allowed user SID (or Interactive IU).
    let extra = match allow_sid {
        Some(sid)
            if sid.starts_with("S-1-")
                && sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') =>
        {
            format!("(A;;GRGW;;;{sid})")
        }
        _ => "(A;;GRGW;;;OW)".to_string(),
    };
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA){extra}")
}

#[cfg(windows)]
fn create_acl_pipe(
    opts: &tokio::net::windows::named_pipe::ServerOptions,
    pipe_name: &str,
    sddl: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = OsStr::new(sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let res = opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut _);
        let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(sd.0)));
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn ipc_status_auth_sync_and_dashboard_token() {
        let state = DaemonState::new(7780, None, vec![], None, None);
        let (client, server) = tokio::io::duplex(4096);
        let srv_state = state.clone();
        let srv = tokio::spawn(async move {
            handle_connection(server, srv_state).await;
        });

        let (rd, mut wr) = tokio::io::split(client);
        let mut lines = BufReader::new(rd).lines();

        wr.write_all(b"{\"op\":\"status\"}\n").await.unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["signed_in"], false);
        assert_eq!(v["mode"], "idle");

        wr.write_all(
            b"{\"op\":\"auth_sync\",\"token\":\"tok-123\",\"api_base\":\"https://gizlet.io\",\"user_id\":\"u1\",\"handle\":\"alice\"}\n",
        )
        .await
        .unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["signed_in"], true);
        assert_eq!(v["handle"], "alice");

        wr.write_all(b"{\"op\":\"dashboard_token\"}\n")
            .await
            .unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["port"], 7780);
        assert!(
            v["url"]
                .as_str()
                .unwrap()
                .starts_with("http://127.0.0.1:7780/auth/launch?token=")
        );

        wr.write_all(b"{\"op\":\"auth_clear\"}\n").await.unwrap();
        let line = lines.next_line().await.unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["signed_in"], false);

        drop(wr);
        drop(lines);
        srv.await.unwrap();
    }
}
