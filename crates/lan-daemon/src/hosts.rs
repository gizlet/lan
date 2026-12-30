//! Supervisor of the `gizlet-lan host` processes a desktop runs: one per Gateway it hosts.
//!
//! `serve` starts each one as `gizlet-lan host --supervised ...` with the account token in the
//! environment. A supervised host reports its state as JSON lines on stdout (`running`,
//! `failed`, `ended`), logs to the inherited stderr, and stops gracefully when its stdin closes,
//! so it also stops when this daemon dies. A host belongs to the IPC connection that started it:
//! when that connection closes (the launcher quit or crashed), its hosts stop.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lan_core::protocol::{LanNet, sanitize_hostname};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tracing::{info, warn};

/// How long a stopping host may take to leave gizlet.io and its peers before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(5);
/// How long `host_start` waits for a stopping host that holds the same Gateway or subnet.
const RELEASE_WAIT: Duration = Duration::from_secs(8);
/// Environment a supervised host must not inherit from the daemon: it would give every host the
/// same ports or override the arguments `serve` passes.
const HOST_ENV: [&str; 9] = [
    "GIZLET_GATEWAY_ID",
    "GIZLET_LAN_NET",
    "GIZLET_API_BASE",
    "GIZLET_FALLBACK_API_BASE",
    "GIZLET_LAN_HOSTNAME",
    "GIZLET_LAN_UDP_PORT",
    "GIZLET_LAN_PUBLIC_ADDRS",
    "GIZLET_LAN_DASHBOARD_PORT",
    "GIZLET_TOKEN",
];

/// One hosted Gateway as `hosts` / `hosts_subscribe` report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    pub gateway_id: String,
    /// `n` of the subnet `10.199.n.0/24`.
    pub net: u8,
    pub subnet: String,
    /// The computer's address on the LAN, `10.199.n.1`.
    pub ipv4: String,
    pub udp_port: u16,
    /// Port of the 127.0.0.1 status page.
    pub status_port: u16,
    /// `"starting" | "running" | "stopping" | "failed" | "ended"`
    pub state: String,
    /// `failed`: why it could not start (`host_conflict`, `port_in_use`, `tun_failed`,
    /// `unauthorized`, `not_found`, `not_admin`, `network`, `exited`, ...). `ended`: why it
    /// stopped on its own (`taken_over`, `gateway_deleted`, `unauthorized`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

impl HostEntry {
    pub(crate) fn is_live(&self) -> bool {
        matches!(self.state.as_str(), "starting" | "running" | "stopping")
    }
}

/// What `host_start` asks for.
#[derive(Debug, Clone)]
pub struct HostStart {
    pub gateway_id: String,
    pub net: u8,
    pub token: String,
    pub api_base: String,
    pub fallback_api_base: Option<String>,
    pub hostname: Option<String>,
    pub takeover: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartError {
    pub code: &'static str,
    pub message: String,
}

impl StartError {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// A host's state report on stdout (see `host::Events`).
#[derive(Debug, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum ChildEvent {
    Running {
        endpoint_id: String,
    },
    Failed {
        code: String,
        #[serde(default)]
        message: String,
    },
    Ended {
        reason: String,
    },
    #[serde(other)]
    Other,
}

struct Slot {
    entry: HostEntry,
    owner: u64,
    generation: u64,
    stop_tx: watch::Sender<bool>,
}

pub struct Supervisor {
    program: PathBuf,
    wintun_path: Option<PathBuf>,
    slots: Mutex<BTreeMap<String, Slot>>,
    next_generation: AtomicU64,
    tx: watch::Sender<Vec<HostEntry>>,
}

impl Supervisor {
    pub fn new(wintun_path: Option<PathBuf>) -> Arc<Self> {
        let program = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("gizlet-lan"));
        Self::with_program(program, wintun_path)
    }

    /// A supervisor that runs `program` instead of this executable (tests).
    pub fn with_program(program: PathBuf, wintun_path: Option<PathBuf>) -> Arc<Self> {
        let (tx, _) = watch::channel(Vec::new());
        Arc::new(Self {
            program,
            wintun_path,
            slots: Mutex::new(BTreeMap::new()),
            next_generation: AtomicU64::new(1),
            tx,
        })
    }

    pub fn list(&self) -> Vec<HostEntry> {
        self.tx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Vec<HostEntry>> {
        self.tx.subscribe()
    }

    /// Whether any host is starting, running or stopping.
    pub fn any_live(&self) -> bool {
        self.tx.borrow().iter().any(HostEntry::is_live)
    }

    fn publish(&self, slots: &BTreeMap<String, Slot>) {
        let list: Vec<HostEntry> = slots.values().map(|s| s.entry.clone()).collect();
        self.tx.send_if_modified(|cur| {
            if *cur == list {
                false
            } else {
                *cur = list;
                true
            }
        });
    }

    /// Start hosting `req.gateway_id` on `10.199.<req.net>.0/24` for IPC connection `owner`.
    /// Starting a Gateway that is already starting or running on the same subnet returns it
    /// unchanged and hands it to `owner`: a launcher that reconnects and asks again before its
    /// earlier connection has closed keeps the host, which that connection's cleanup no longer
    /// stops.
    pub async fn start(
        self: &Arc<Self>,
        owner: u64,
        req: HostStart,
    ) -> Result<HostEntry, StartError> {
        let req = validate(req)?;
        let net = LanNet::for_host(req.net)
            .ok_or_else(|| StartError::new("bad_request", "net must be 1-255"))?;
        self.wait_released(&req.gateway_id, net).await?;

        let mut slots = self.slots.lock().unwrap();
        if let Some(slot) = slots.get_mut(&req.gateway_id) {
            if slot.entry.is_live() {
                if slot.entry.net == net.n() && slot.entry.state != "stopping" {
                    if slot.owner != owner {
                        info!(
                            gateway_id = %req.gateway_id,
                            from = slot.owner,
                            to = owner,
                            "host handed to another IPC connection"
                        );
                        slot.owner = owner;
                    }
                    return Ok(slot.entry.clone());
                }
                return Err(StartError::new(
                    "already_hosting",
                    format!("this Gateway is already hosted on {}", slot.entry.subnet),
                ));
            }
            slots.remove(&req.gateway_id);
        }
        if let Some(other) = slots
            .values()
            .find(|s| s.entry.is_live() && s.entry.net == net.n())
        {
            return Err(StartError::new(
                "net_in_use",
                format!("{} is used by {}", net, other.entry.gateway_id),
            ));
        }

        let mut cmd = Command::new(&self.program);
        cmd.arg("host")
            .arg("--supervised")
            .arg(format!("--gateway-id={}", req.gateway_id))
            .arg(format!("--net={}", net.n()))
            .arg(format!("--api-base={}", req.api_base));
        if let Some(fb) = &req.fallback_api_base {
            cmd.arg(format!("--fallback-api-base={fb}"));
        }
        if let Some(h) = &req.hostname {
            cmd.arg(format!("--hostname={h}"));
        }
        if req.takeover {
            cmd.arg("--takeover");
        }
        if let Some(p) = &self.wintun_path {
            cmd.arg("--wintun-path").arg(p);
        }
        for key in HOST_ENV {
            cmd.env_remove(key);
        }
        cmd.env("GIZLET_TOKEN", &req.token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            // The daemon runs without a console; keep each host from opening one.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let child = cmd
            .spawn()
            .map_err(|e| StartError::new("spawn_failed", format!("could not start host: {e}")))?;

        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let (stop_tx, stop_rx) = watch::channel(false);
        let entry = HostEntry {
            gateway_id: req.gateway_id.clone(),
            net: net.n(),
            subnet: net.cidr(),
            ipv4: net.gateway().to_string(),
            udp_port: net.default_udp_port(),
            status_port: net.default_status_port(),
            state: "starting".into(),
            code: None,
            message: None,
            endpoint_id: None,
            pid: child.id(),
        };
        info!(gateway_id = %entry.gateway_id, subnet = %entry.subnet, pid = ?entry.pid, "starting host");
        slots.insert(
            req.gateway_id.clone(),
            Slot {
                entry: entry.clone(),
                owner,
                generation,
                stop_tx,
            },
        );
        self.publish(&slots);
        drop(slots);

        tokio::spawn(monitor(
            self.clone(),
            req.gateway_id,
            generation,
            child,
            stop_rx,
        ));
        Ok(entry)
    }

    /// Wait until no stopping host holds `gateway_id` or `net`, so a host toggled off and on
    /// again does not race its predecessor for the ports and interface.
    async fn wait_released(&self, gateway_id: &str, net: LanNet) -> Result<(), StartError> {
        let mut rx = self.tx.subscribe();
        let deadline = tokio::time::Instant::now() + RELEASE_WAIT;
        loop {
            let busy = rx
                .borrow_and_update()
                .iter()
                .any(|e| e.state == "stopping" && (e.gateway_id == gateway_id || e.net == net.n()));
            if !busy {
                return Ok(());
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                _ => {
                    return Err(StartError::new(
                        "busy",
                        "the previous host of this Gateway is still stopping",
                    ));
                }
            }
        }
    }

    /// Stop hosting `gateway_id`. Its entry disappears once the host has exited. Returns whether
    /// there was such a host.
    pub fn stop(&self, gateway_id: &str) -> bool {
        let mut slots = self.slots.lock().unwrap();
        let found = stop_locked(&mut slots, gateway_id);
        self.publish(&slots);
        found
    }

    /// Stop every host started over IPC connection `owner`.
    pub fn stop_owned_by(&self, owner: u64) {
        let mut slots = self.slots.lock().unwrap();
        let ids: Vec<String> = slots
            .iter()
            .filter(|(_, s)| s.owner == owner)
            .map(|(id, _)| id.clone())
            .collect();
        if ids.is_empty() {
            return;
        }
        for id in &ids {
            stop_locked(&mut slots, id);
        }
        info!(
            count = ids.len(),
            "IPC connection closed; stopping its hosts"
        );
        self.publish(&slots);
    }

    /// Stop every host and wait (bounded) until they have exited.
    pub async fn stop_all(&self) {
        let mut rx = self.tx.subscribe();
        {
            let mut slots = self.slots.lock().unwrap();
            let ids: Vec<String> = slots.keys().cloned().collect();
            for id in &ids {
                stop_locked(&mut slots, id);
            }
            self.publish(&slots);
        }
        let _ = tokio::time::timeout(STOP_GRACE + Duration::from_secs(1), async {
            while rx.borrow_and_update().iter().any(HostEntry::is_live) {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
    }

    fn update(
        &self,
        gateway_id: &str,
        generation: u64,
        f: impl FnOnce(&mut BTreeMap<String, Slot>),
    ) {
        let mut slots = self.slots.lock().unwrap();
        if slots
            .get(gateway_id)
            .is_some_and(|s| s.generation == generation)
        {
            f(&mut slots);
            self.publish(&slots);
        }
    }

    fn apply_event(&self, gateway_id: &str, generation: u64, line: &str) {
        let Ok(event) = serde_json::from_str::<ChildEvent>(line) else {
            return;
        };
        self.update(gateway_id, generation, |slots| {
            let Some(slot) = slots.get_mut(gateway_id) else {
                return;
            };
            let e = &mut slot.entry;
            match event {
                ChildEvent::Running { endpoint_id } => {
                    if e.state == "starting" {
                        e.state = "running".into();
                    }
                    e.endpoint_id = Some(endpoint_id);
                }
                ChildEvent::Failed { code, message } => {
                    if e.state != "stopping" {
                        e.state = "failed".into();
                    }
                    e.code = Some(code);
                    e.message = (!message.is_empty()).then_some(message);
                }
                ChildEvent::Ended { reason } => {
                    if e.state != "stopping" {
                        e.state = "ended".into();
                    }
                    e.code = Some(reason);
                }
                ChildEvent::Other => {}
            }
        });
    }

    fn finish(&self, gateway_id: &str, generation: u64, status: Option<std::process::ExitStatus>) {
        self.update(gateway_id, generation, |slots| {
            let stopping = slots
                .get(gateway_id)
                .is_some_and(|s| s.entry.state == "stopping");
            if stopping {
                slots.remove(gateway_id);
                return;
            }
            if let Some(slot) = slots.get_mut(gateway_id) {
                let e = &mut slot.entry;
                e.pid = None;
                if matches!(e.state.as_str(), "starting" | "running") {
                    e.state = "failed".into();
                    e.code = Some("exited".into());
                    e.message = Some(match status {
                        Some(s) => format!("host exited ({s})"),
                        None => "host exited".into(),
                    });
                }
            }
        });
    }
}

fn stop_locked(slots: &mut BTreeMap<String, Slot>, gateway_id: &str) -> bool {
    let Some(slot) = slots.get_mut(gateway_id) else {
        return false;
    };
    if matches!(slot.entry.state.as_str(), "starting" | "running") {
        slot.entry.state = "stopping".into();
        let _ = slot.stop_tx.send(true);
    } else if slot.entry.state != "stopping" {
        // Already exited (failed or ended): nothing to stop, drop the record.
        slots.remove(gateway_id);
    }
    true
}

/// Watch one host: apply its state reports, close its stdin when asked to stop, kill it if it
/// has not exited `STOP_GRACE` later, and record how it ended.
async fn monitor(
    sup: Arc<Supervisor>,
    gateway_id: String,
    generation: u64,
    mut child: Child,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut stdin = child.stdin.take();
    let mut lines = child.stdout.take().map(|s| BufReader::new(s).lines());
    let mut kill_at: Option<tokio::time::Instant> = None;
    let status = loop {
        tokio::select! {
            line = async { lines.as_mut().unwrap().next_line().await }, if lines.is_some() => {
                match line {
                    Ok(Some(l)) => sup.apply_event(&gateway_id, generation, &l),
                    _ => lines = None,
                }
            }
            status = child.wait() => break status.ok(),
            changed = stop_rx.changed(), if kill_at.is_none() => {
                if changed.is_err() || *stop_rx.borrow() {
                    // Closing stdin asks the host to leave gizlet.io and its peers, then exit.
                    drop(stdin.take());
                    kill_at = Some(tokio::time::Instant::now() + STOP_GRACE);
                }
            }
            _ = async { tokio::time::sleep_until(kill_at.unwrap()).await }, if kill_at.is_some() => {
                warn!(gateway_id = %gateway_id, "host did not stop in time; killing it");
                let _ = child.start_kill();
                kill_at = Some(tokio::time::Instant::now() + Duration::from_secs(3600));
            }
        }
    };
    // Reports written just before exiting may still be buffered.
    if let Some(mut rest) = lines {
        while let Ok(Ok(Some(l))) =
            tokio::time::timeout(Duration::from_millis(500), rest.next_line()).await
        {
            sup.apply_event(&gateway_id, generation, &l);
        }
    }
    drop(stdin);
    info!(gateway_id = %gateway_id, ?status, "host exited");
    sup.finish(&gateway_id, generation, status);
}

/// Check a `host_start` request before turning it into a command line: identifiers and URLs
/// must look like what gizlet.io issues, and nothing may start with `-` or carry control
/// characters.
fn validate(mut req: HostStart) -> Result<HostStart, StartError> {
    let id_ok = req.gateway_id.len() <= 64
        && req.gateway_id.strip_prefix("gw_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    if !id_ok {
        return Err(StartError::new("bad_request", "invalid gateway_id"));
    }
    let base = req.api_base.trim().trim_end_matches('/').to_string();
    let base_ok = base.len() <= 256
        && (base.starts_with("https://") || base.starts_with("http://"))
        && base.bytes().all(|b| b.is_ascii_graphic());
    if !base_ok {
        return Err(StartError::new("bad_request", "invalid api_base"));
    }
    req.api_base = base;
    if let Some(raw_fb) = req.fallback_api_base.take() {
        let fb = raw_fb.trim().trim_end_matches('/').to_string();
        if !fb.is_empty() {
            let fb_ok = fb.len() <= 256
                && fb.starts_with("https://")
                && fb.bytes().all(|b| b.is_ascii_graphic());
            if !fb_ok {
                return Err(StartError::new("bad_request", "invalid fallback_api_base"));
            }
            req.fallback_api_base = Some(fb);
        }
    }
    let token_ok = !req.token.is_empty()
        && req.token.len() <= 8192
        && req.token.bytes().all(|b| b.is_ascii_graphic());
    if !token_ok {
        return Err(StartError::new("bad_request", "invalid token"));
    }
    req.hostname = req
        .hostname
        .map(|h| sanitize_hostname(&h))
        .filter(|h| !h.starts_with('-'));
    Ok(req)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn request(gateway_id: &str, net: u8) -> HostStart {
        HostStart {
            gateway_id: gateway_id.into(),
            net,
            token: "tok-123".into(),
            api_base: "https://gizlet.io/".into(),
            fallback_api_base: None,
            hostname: Some("Desk".into()),
            takeover: false,
        }
    }

    #[test]
    fn validation_rejects_flags_and_control_characters() {
        let ok = validate(request("gw_abcdefghijkl", 1)).unwrap();
        assert_eq!(ok.api_base, "https://gizlet.io");
        let mut with_fb = request("gw_abcdefghijkl", 1);
        with_fb.api_base = "https://gizlet.cc/".into();
        with_fb.fallback_api_base = Some("https://gizlet.io/".into());
        let ok_fb = validate(with_fb).unwrap();
        assert_eq!(
            ok_fb.fallback_api_base.as_deref(),
            Some("https://gizlet.io")
        );
        let mut bad_fb = request("gw_abcdefghijkl", 1);
        bad_fb.fallback_api_base = Some("http://gizlet.io".into());
        assert!(validate(bad_fb).is_err());
        let mut flag_fb = request("gw_abcdefghijkl", 1);
        flag_fb.fallback_api_base = Some("--takeover".into());
        assert!(validate(flag_fb).is_err());
        assert!(validate(request("--takeover", 1)).is_err());
        assert!(validate(request("gw_", 1)).is_err());
        assert!(validate(request("gw_a b", 1)).is_err());
        let mut bad_base = request("gw_abcdefghijkl", 1);
        bad_base.api_base = "file:///etc/passwd".into();
        assert!(validate(bad_base).is_err());
        let mut bad_token = request("gw_abcdefghijkl", 1);
        bad_token.token = "tok\nGIZLET=1".into();
        assert!(validate(bad_token).is_err());
        let mut dash_host = request("gw_abcdefghijkl", 1);
        dash_host.hostname = Some("--takeover".into());
        assert_eq!(validate(dash_host).unwrap().hostname, None);
    }

    /// A stand-in host: a shell script that reports `running` (or fails for one Gateway), then
    /// waits for stdin to close like a supervised `gizlet-lan host`.
    #[cfg(unix)]
    pub(crate) fn fake_host(dir: &std::path::Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("fake-gizlet-lan");
        std::fs::write(
            &path,
            r#"#!/bin/sh
for a in "$@"; do case "$a" in --gateway-id=*) gw="${a#--gateway-id=}";; esac; done
[ -n "$GIZLET_TOKEN" ] || { echo '{"event":"failed","code":"no_token"}'; exit 1; }
if [ "$gw" = "gw_conflicted" ]; then
  echo '{"event":"failed","code":"host_conflict","message":"another computer hosts it"}'
  exit 1
fi
echo '{"event":"running","endpoint_id":"ep-'"$gw"'"}'
cat >/dev/null
exit 0
"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    async fn wait_for(sup: &Supervisor, pred: impl Fn(&[HostEntry]) -> bool) -> Vec<HostEntry> {
        let mut rx = sup.subscribe();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let cur = rx.borrow_and_update().clone();
                if pred(&cur) {
                    return cur;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("supervisor state")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervises_hosts_per_gateway_and_connection() {
        let dir = std::env::temp_dir().join(format!("gizlet-lan-sup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sup = Supervisor::with_program(fake_host(&dir), None);

        let a = sup.start(1, request("gw_lan_aaaaaaaa", 1)).await.unwrap();
        assert_eq!(a.state, "starting");
        assert_eq!(a.subnet, "10.199.1.0/24");
        assert_eq!(a.ipv4, "10.199.1.1");
        assert_eq!((a.udp_port, a.status_port), (51821, 7780));
        sup.start(2, request("gw_lan_bbbbbbbb", 2)).await.unwrap();
        let both = wait_for(&sup, |l| {
            l.len() == 2 && l.iter().all(|e| e.state == "running")
        })
        .await;
        assert_eq!(both[0].endpoint_id.as_deref(), Some("ep-gw_lan_aaaaaaaa"));

        // Same Gateway and subnet again: unchanged. Another Gateway on a used subnet: refused.
        let again = sup.start(1, request("gw_lan_aaaaaaaa", 1)).await.unwrap();
        assert_eq!(again.state, "running");
        assert_eq!(
            sup.start(1, request("gw_lan_cccccccc", 2))
                .await
                .unwrap_err()
                .code,
            "net_in_use"
        );
        assert_eq!(
            sup.start(1, request("gw_lan_aaaaaaaa", 3))
                .await
                .unwrap_err()
                .code,
            "already_hosting"
        );

        // A host that cannot start reports why and stays listed until stopped.
        sup.start(1, request("gw_conflicted", 4)).await.unwrap();
        let failed = wait_for(&sup, |l| {
            l.iter()
                .any(|e| e.gateway_id == "gw_conflicted" && e.state == "failed")
        })
        .await;
        let f = failed
            .iter()
            .find(|e| e.gateway_id == "gw_conflicted")
            .unwrap();
        assert_eq!(f.code.as_deref(), Some("host_conflict"));
        assert!(sup.stop("gw_conflicted"));

        // Stopping one host leaves the other running; its entry goes once it exits.
        assert!(sup.stop("gw_lan_aaaaaaaa"));
        let left = wait_for(&sup, |l| l.len() == 1).await;
        assert_eq!(left[0].gateway_id, "gw_lan_bbbbbbbb");

        // Toggling straight back on reuses the subnet once the old host is gone.
        sup.start(1, request("gw_lan_aaaaaaaa", 1)).await.unwrap();
        wait_for(&sup, |l| {
            l.len() == 2 && l.iter().all(|e| e.state == "running")
        })
        .await;

        // A launcher that reconnected (connection 3) asks for the same host before connection 1
        // has closed: the host is handed over, and closing connection 1 leaves it running.
        let adopted = sup.start(3, request("gw_lan_aaaaaaaa", 1)).await.unwrap();
        assert_eq!(adopted.state, "running");
        sup.stop_owned_by(1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let still = sup.list();
        assert_eq!(still.len(), 2);
        assert!(
            still
                .iter()
                .any(|e| e.gateway_id == "gw_lan_aaaaaaaa" && e.state == "running")
        );
        // Its new connection closing stops it.
        sup.stop_owned_by(3);
        let left = wait_for(&sup, |l| l.len() == 1).await;
        assert_eq!(left[0].gateway_id, "gw_lan_bbbbbbbb");
        sup.start(1, request("gw_lan_aaaaaaaa", 1)).await.unwrap();
        wait_for(&sup, |l| {
            l.len() == 2 && l.iter().all(|e| e.state == "running")
        })
        .await;

        // Closing connection 2 stops only the host it started.
        sup.stop_owned_by(2);
        let left = wait_for(&sup, |l| l.len() == 1).await;
        assert_eq!(left[0].gateway_id, "gw_lan_aaaaaaaa");

        sup.stop_all().await;
        assert!(sup.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
