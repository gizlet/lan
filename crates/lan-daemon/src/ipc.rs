//! Local privileged NDJSON IPC server:
//! - Linux / macOS: Unix domain socket (`/run/gizlet/lan.sock` or `--socket`), with peer-UID check.
//! - Windows: ACL-protected Named Pipe (`\\.\pipe\gizlet-lan` or `--pipe`), rejecting remote clients.
//!
//! One JSON request per line, one JSON reply per line (`{"ok":true,...}` or
//! `{"ok":false,"error":"...","code":"..."}`), except `subscribe` and `hosts_subscribe`, which turn
//! the connection into a stream of updates until the client closes it.
//!
//! - Client mode (handhelds): `auth_sync`, `auth_clear`, `connect`, `disconnect`, `status`,
//!   `ping`, `subscribe`.
//! - Hosting (desktops): `host_start` starts one `gizlet-lan host` for a Gateway on
//!   `10.199.<net>.0/24`; `host_stop` stops it; `hosts` lists them; `hosts_subscribe` streams
//!   `{"hosts":[...]}` on every change. A host belongs to the connection that sent
//!   `host_start` and stops when that connection closes, so a launcher keeps one connection open
//!   while it hosts.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::{debug, info, warn};

use crate::hosts::HostStart;
use crate::state::{AuthCredentials, DaemonState};

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    AuthSync {
        token: String,
        api_base: String,
        #[serde(default)]
        fallback_api_base: Option<String>,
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
        fallback_api_base: Option<String>,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        lan_key: Option<String>,
    },
    /// Host a Gateway: one `gizlet-lan host` on `10.199.<net>.0/24` (UDP `51820 + net`, status
    /// page `127.0.0.1:7779 + net`), signed in with `token` against `api_base`.
    HostStart {
        gateway_id: String,
        net: u8,
        token: String,
        api_base: String,
        #[serde(default)]
        fallback_api_base: Option<String>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        takeover: bool,
    },
    HostStop {
        gateway_id: String,
    },
    Hosts,
    HostsSubscribe,
    Disconnect,
    Stop,
    Status,
    Ping,
    Subscribe,
}

#[derive(Debug, Serialize)]
struct IpcResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

impl IpcResponse {
    fn ok(data: Option<serde_json::Value>) -> Self {
        Self {
            ok: true,
            error: None,
            code: None,
            data,
        }
    }

    fn err(error: String) -> Self {
        Self {
            ok: false,
            error: Some(error),
            code: None,
            data: None,
        }
    }
}

async fn handle_connection<S>(stream: S, state: Arc<DaemonState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let conn = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
    serve_connection(stream, &state, conn).await;
    // Hosts started over this connection stop with it (the launcher quit or crashed).
    state.hosts.stop_owned_by(conn);
}

async fn serve_connection<S>(stream: S, state: &Arc<DaemonState>, conn: u64)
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
                    &IpcResponse::err("request too large".into()),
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
                    &IpcResponse::err(format!("bad request: {e}")),
                )
                .await;
                continue;
            }
        };

        match req {
            IpcRequest::Subscribe => {
                let rx = state.subscribe();
                stream_updates(&mut reader, &mut write_half, rx, |s| {
                    serde_json::to_value(s).ok()
                })
                .await;
                break;
            }
            IpcRequest::HostsSubscribe => {
                let rx = state.hosts.subscribe();
                stream_updates(&mut reader, &mut write_half, rx, |hosts| {
                    Some(serde_json::json!({ "hosts": hosts }))
                })
                .await;
                break;
            }
            req => {
                let resp = dispatch_request(req, state, conn).await;
                if write_json_line(&mut write_half, &resp).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Write the current value and then every change, until the client closes the connection (or a
/// write fails). Reading at the same time notices the close even when nothing changes.
async fn stream_updates<R, W, T, F>(
    reader: &mut R,
    writer: &mut W,
    mut rx: tokio::sync::watch::Receiver<T>,
    render: F,
) where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWrite + Unpin,
    T: Clone,
    F: Fn(&T) -> Option<serde_json::Value>,
{
    let mut ignored = String::new();
    loop {
        let value = rx.borrow_and_update().clone();
        if let Some(v) = render(&value)
            && write_json_line(writer, &v).await.is_err()
        {
            return;
        }
        loop {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    break;
                }
                read = reader.read_line(&mut ignored) => {
                    match read {
                        Ok(0) | Err(_) => return,
                        Ok(_) => ignored.clear(),
                    }
                }
            }
        }
    }
}

async fn dispatch_request(req: IpcRequest, state: &Arc<DaemonState>, conn: u64) -> IpcResponse {
    let status = |st| IpcResponse::ok(serde_json::to_value(st).ok());
    match req {
        IpcRequest::AuthSync {
            token,
            api_base,
            fallback_api_base,
            user_id,
            handle,
        } => status(
            state
                .set_auth(AuthCredentials {
                    token,
                    api_base,
                    fallback_api_base,
                    user_id,
                    handle,
                })
                .await,
        ),
        IpcRequest::AuthClear => status(state.clear_auth().await),
        IpcRequest::Connect {
            gateway_id,
            api_base,
            fallback_api_base,
            token,
            hostname,
            lan_key,
        } => match state
            .start_client_mode(
                gateway_id,
                api_base,
                fallback_api_base,
                token,
                hostname,
                lan_key,
            )
            .await
        {
            Ok(st) => status(st),
            Err(e) => IpcResponse::err(e),
        },
        IpcRequest::Disconnect | IpcRequest::Stop => status(state.stop_tunnel().await),
        IpcRequest::Status => status(state.status()),
        IpcRequest::Ping => match state.ping().await {
            Ok(rtt_ms) => IpcResponse::ok(Some(serde_json::json!({ "rtt_ms": rtt_ms }))),
            Err(e) => IpcResponse::err(e),
        },
        IpcRequest::HostStart {
            gateway_id,
            net,
            token,
            api_base,
            fallback_api_base,
            hostname,
            takeover,
        } => {
            let req = HostStart {
                gateway_id,
                net,
                token,
                api_base,
                fallback_api_base,
                hostname: hostname.or_else(|| Some(state.default_hostname.clone())),
                takeover,
            };
            match state.start_host(conn, req).await {
                Ok(entry) => IpcResponse::ok(Some(serde_json::json!({ "host": entry }))),
                Err(e) => IpcResponse {
                    ok: false,
                    error: Some(e.message),
                    code: Some(e.code.to_string()),
                    data: None,
                },
            }
        }
        IpcRequest::HostStop { gateway_id } => {
            let found = state.hosts.stop(&gateway_id);
            IpcResponse::ok(Some(serde_json::json!({ "stopped": found })))
        }
        IpcRequest::Hosts => {
            IpcResponse::ok(Some(serde_json::json!({ "hosts": state.hosts.list() })))
        }
        IpcRequest::Subscribe | IpcRequest::HostsSubscribe => unreachable!(),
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
    async fn ipc_status_auth_and_host_requests() {
        let state = DaemonState::new(None, None);
        let (client, server) = tokio::io::duplex(4096);
        let srv_state = state.clone();
        let srv = tokio::spawn(async move {
            handle_connection(server, srv_state).await;
        });

        let (rd, mut wr) = tokio::io::split(client);
        let mut lines = BufReader::new(rd).lines();
        let mut call = async |req: &str| -> serde_json::Value {
            wr.write_all(req.as_bytes()).await.unwrap();
            wr.write_all(b"\n").await.unwrap();
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap()
        };

        let v = call(r#"{"op":"status"}"#).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["signed_in"], false);
        assert_eq!(v["mode"], "idle");

        let v = call(r#"{"op":"auth_sync","token":"tok-123","api_base":"https://gizlet.io","user_id":"u1","handle":"alice"}"#).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["signed_in"], true);
        assert_eq!(v["handle"], "alice");

        // The old one-time dashboard token is gone.
        let v = call(r#"{"op":"dashboard_token"}"#).await;
        assert_eq!(v["ok"], false);

        let v = call(r#"{"op":"hosts"}"#).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["hosts"], serde_json::json!([]));

        let v = call(r#"{"op":"host_start","gateway_id":"--takeover","net":1,"token":"t","api_base":"https://gizlet.io"}"#).await;
        assert_eq!(v["ok"], false);
        assert_eq!(v["code"], "bad_request");

        let v = call(r#"{"op":"host_start","gateway_id":"gw_abcdefghijkl","net":0,"token":"t","api_base":"https://gizlet.io"}"#).await;
        assert_eq!(v["ok"], false);

        let v = call(r#"{"op":"host_start","gateway_id":"gw_abcdefghijkl","net":1,"token":"t","api_base":"https://gizlet.cc","fallback_api_base":"http://gizlet.io"}"#).await;
        assert_eq!(v["ok"], false);
        assert_eq!(v["code"], "bad_request");

        let v = call(r#"{"op":"host_start","gateway_id":"gw_abcdefghijkl","net":1,"token":"t","api_base":"https://gizlet.cc","fallback_api_base":"--takeover"}"#).await;
        assert_eq!(v["ok"], false);
        assert_eq!(v["code"], "bad_request");

        let v = call(r#"{"op":"host_stop","gateway_id":"gw_abcdefghijkl"}"#).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["stopped"], false);

        let v = call(r#"{"op":"auth_clear"}"#).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["signed_in"], false);

        drop(call);
        drop(wr);
        drop(lines);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn hosts_subscribe_streams_and_ends_when_the_client_leaves() {
        let state = DaemonState::new(None, None);
        let (client, server) = tokio::io::duplex(4096);
        let srv_state = state.clone();
        let srv = tokio::spawn(async move {
            handle_connection(server, srv_state).await;
        });
        let (rd, mut wr) = tokio::io::split(client);
        let mut lines = BufReader::new(rd).lines();
        wr.write_all(b"{\"op\":\"hosts_subscribe\"}\n")
            .await
            .unwrap();
        let first: serde_json::Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(first, serde_json::json!({ "hosts": [] }));
        // Closing the client ends the stream even though nothing changed.
        drop(wr);
        drop(lines);
        tokio::time::timeout(std::time::Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
    }
}
