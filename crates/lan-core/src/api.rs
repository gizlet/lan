//! Control-plane HTTP client for `gizlet.io` and official Gizlet mirrors.
//!
//! Security and reliability invariants:
//! - Public HTTPS control-plane origins install [`PublicDnsResolver`], which filters out loopback
//!   and unspecified DNS answers (including IPv4-mapped IPv6) so a hijacked hotspot DNS returning
//!   `127.0.0.1` never reaches a device's own self-signed `:443` service. Explicit loopback /
//!   `localhost` origins used in tests and local development keep default resolution.
//! - Redirects are disabled (`Policy::none()`) so credentialed `/api/v1/*` requests never follow
//!   captive-portal or reverse-proxy redirects.
//! - Official mirror origins (`https://gizlet.cc` by default, or an explicit HTTPS
//!   `fallback_api_base` passed by a caller that knows the official mirror table) fail over to the
//!   canonical origin on transport errors (and 3xx / 502-504 for idempotent endpoints), with a
//!   10-minute monotonic sticky window that clears automatically if the fallback itself fails.

use std::error::Error as StdError;
use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, StatusCode, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;

use crate::ticket::JwkSet;

/// Canonical Gizlet control-plane origin (`iss: "gizlet.io"`).
pub const CANONICAL_API_BASE: &str = "https://gizlet.io";
/// Default built-in official mirror host (matches Gizlet OS / Windows / macOS `DEFAULT_MIRROR_HOST`).
const DEFAULT_OFFICIAL_MIRROR_HOST: &str = "gizlet.cc";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_FALLBACK_TTL: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    DnsLoopback,
    Tls,
    Dns,
    Timeout,
    Redirect,
    Network,
}

impl TransportKind {
    pub fn error_code(self) -> &'static str {
        match self {
            Self::DnsLoopback => "control_plane_dns_loopback",
            Self::Tls => "control_plane_tls",
            Self::Dns => "control_plane_dns",
            Self::Timeout => "control_plane_timeout",
            Self::Redirect | Self::Network => "control_plane_network",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::DnsLoopback => "control plane DNS blocked (loopback)",
            Self::Tls => "control plane TLS error",
            Self::Dns => "control plane DNS error",
            Self::Timeout => "control plane timeout",
            Self::Redirect => "control plane unexpected redirect",
            Self::Network => "control plane unreachable",
        }
    }
}

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{detail}")]
    Transport { kind: TransportKind, detail: String },
    #[error("api error ({status} {code}): {message}")]
    Remote {
        status: u16,
        code: String,
        message: String,
    },
    #[error("invalid api base URL")]
    BadUrl,
}

impl ApiError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Transport { kind, .. } => kind.error_code(),
            Self::Remote { status, code, .. } => match *status {
                401 | 403 => "unauthorized",
                404 => "not_found",
                409 if code == "gateway_offline" => "gateway_offline",
                500..=599 => "control_plane_network",
                _ => "api_error",
            },
            Self::BadUrl => "bad_request",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewaySummary {
    pub id: String,
    pub name: String,
    pub owner_user_id: String,
    pub owner_handle: Option<String>,
    pub owner_name: String,
    pub role: String,
    pub status: String,
    pub join_code: Option<String>,
    pub accept_applies: bool,
    pub max_devices: u32,
    pub rev: u32,
    pub shared: bool,
    pub member_count: u32,
    pub pending_count: u32,
    pub online: bool,
    pub host_seen_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayInvite {
    pub gateway_id: String,
    pub gateway_name: String,
    pub owner_user_id: String,
    pub owner_handle: Option<String>,
    pub owner_name: String,
    pub invited_by_handle: Option<String>,
    pub invited_by_name: Option<String>,
    pub online: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayApplication {
    pub gateway_id: String,
    pub gateway_name: String,
    pub owner_user_id: String,
    pub owner_handle: Option<String>,
    pub owner_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MyGatewaysResponse {
    pub gateways: Vec<GatewaySummary>,
    pub invites: Vec<GatewayInvite>,
    pub applications: Vec<GatewayApplication>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayMember {
    pub user_id: String,
    pub handle: Option<String>,
    pub name: String,
    pub role: String,
    pub status: String,
    pub invited_by: Option<String>,
    pub invited_by_handle: Option<String>,
    pub kicked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MembersResponse {
    pub gateway_id: String,
    pub rev: u32,
    pub members: Vec<GatewayMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KickedEntry {
    pub user_id: String,
    pub kicked_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPeerEndpoint {
    pub user_id: String,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub client: String,
    pub endpoint_id: String,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub seen_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPeersResponse {
    pub gateway_id: String,
    pub rev: u32,
    pub ttl_seconds: u64,
    #[serde(default)]
    pub peers: Vec<GatewayPeerEndpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRegistrationResponse {
    pub gateway_id: String,
    pub endpoint_id: String,
    pub direct_addrs: Vec<String>,
    pub seen_at: String,
    pub expires_at: String,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointUpsertResponse {
    pub subnet_v4: String,
    pub max_devices: u32,
    pub rev: u32,
    pub owner_user_id: String,
    pub shared: bool,
    pub kicked: Vec<KickedEntry>,
    #[serde(default)]
    pub peers: Vec<GatewayPeerEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectGatewayInfo {
    pub id: String,
    pub name: String,
    pub owner_user_id: String,
    pub shared: bool,
    pub endpoint_id: String,
    pub direct_addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectResponse {
    pub gateway: ConnectGatewayInfo,
    pub ticket: String,
    #[serde(default)]
    pub peer: Option<PeerRegistrationResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGatewayRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_applies: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_devices: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_join_code: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ErrorEnvelope {
    error: Option<ErrorBody>,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    code: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Clone)]
struct LoopbackDnsError {
    host: String,
    addrs: Vec<IpAddr>,
}

impl fmt::Display for LoopbackDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> ", self.host)?;
        for (i, ip) in self.addrs.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{ip}")?;
        }
        Ok(())
    }
}

impl std::error::Error for LoopbackDnsError {}

/// DNS resolver for public HTTPS control-plane hosts that drops loopback and unspecified
/// addresses (including IPv4-mapped IPv6) while leaving private/RFC1918 and proxy Fake-IP
/// ranges (`198.18.0.0/15`) untouched.
struct PublicDnsResolver;

fn is_blocked_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

fn filter_public_addrs(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, LoopbackDnsError> {
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();
    for addr in addrs {
        if is_blocked_public_ip(addr.ip()) {
            if !blocked.contains(&addr.ip()) {
                blocked.push(addr.ip());
            }
        } else {
            allowed.push(addr);
        }
    }
    if !allowed.is_empty() {
        return Ok(allowed);
    }
    if !blocked.is_empty() {
        return Err(LoopbackDnsError {
            host: host.to_string(),
            addrs: blocked,
        });
    }
    Ok(allowed)
}

impl Resolve for PublicDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let filtered = filter_public_addrs(&host, resolved)?;
            if filtered.is_empty() {
                return Err(std::io::Error::new(
                    ErrorKind::NotFound,
                    format!("no DNS addresses for {host}"),
                )
                .into());
            }
            let iter: Addrs = Box::new(filtered.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryPolicy {
    /// Safe/idempotent operations (`GET`, `PUT`, `DELETE`, `POST /connect`): fail over on any
    /// transport error as well as reverse-proxy 3xx / 502 / 503 / 504 responses.
    Idempotent,
    /// Non-idempotent management writes: fail over only when the request failed strictly before
    /// any HTTP bytes were sent (DNS / TCP connect / TLS handshake) or while sticky fallback is
    /// already active.
    PreConnectOnly,
}

#[derive(Debug, Clone)]
pub struct GizletApi {
    http: Client,
    base: String,
    fallback_base: Option<String>,
    sticky_until: Arc<Mutex<Option<Instant>>>,
    fallback_ttl: Duration,
}

fn normalize_origin(raw: &str, require_https: bool) -> Result<String, ApiError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).map_err(|_| ApiError::BadUrl)?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => !require_https,
        _ => false,
    };
    if !scheme_ok
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        return Err(ApiError::BadUrl);
    }
    Ok(trimmed.to_string())
}

fn is_explicit_loopback_origin(base: &str) -> bool {
    let Ok(url) = Url::parse(base) else {
        return false;
    };
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    let trimmed = raw_host.trim_matches(['[', ']']);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Returns `Some(CANONICAL_API_BASE)` only for the built-in official production mirror
/// (`https://gizlet.cc` on default port 443), never for `gizlet.io`, staging, custom domains,
/// non-default ports, or plaintext `http://`.
fn default_canonical_fallback(primary: &str) -> Option<String> {
    let url = Url::parse(primary).ok()?;
    if url.scheme() != "https" || url.port().is_some_and(|p| p != 443) {
        return None;
    }
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    (host == DEFAULT_OFFICIAL_MIRROR_HOST).then(|| CANONICAL_API_BASE.to_string())
}

fn host_label(base: &str) -> String {
    Url::parse(base)
        .ok()
        .and_then(|u| {
            let h = u.host_str()?.to_string();
            match u.port() {
                Some(p) => Some(format!("{h}:{p}")),
                None => Some(h),
            }
        })
        .unwrap_or_else(|| base.to_string())
}

/// Walks both `Error::source()` and `std::io::Error::get_ref()` because `io::Error::source()`
/// skips its own custom payload, which hides `rustls::Error` when `hyper-rustls` wraps
/// `tokio-rustls`'s `io::Error` in another `io::Error::other(...)`.
fn find_typed_error<'a, T: std::error::Error + 'static>(
    e: &'a (dyn std::error::Error + 'static),
) -> Option<&'a T> {
    if let Some(found) = e.downcast_ref::<T>() {
        return Some(found);
    }
    if let Some(io_err) = e.downcast_ref::<std::io::Error>()
        && let Some(inner) = io_err.get_ref()
        && let Some(found) = find_typed_error::<T>(inner)
    {
        return Some(found);
    }
    e.source().and_then(find_typed_error::<T>)
}

fn is_tls_error_chain(err: &reqwest::Error) -> bool {
    let Some(root) = err.source() else {
        return false;
    };
    if find_typed_error::<rustls::Error>(root).is_some() {
        return true;
    }
    // Walk only `err.source()`, never the top-level `reqwest::Error` display text
    // (which embeds the request URL and would falsely match hostnames containing "tls").
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(root);
    while let Some(e) = cur {
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("certificate")
            || msg.contains("unknownissuer")
            || msg.contains("invalid peer")
            || msg.contains("handshake failure")
            || msg.contains("tls")
            || msg.contains("webpki")
        {
            return true;
        }
        cur = e.source();
    }
    false
}

fn find_loopback_dns_error(err: &reqwest::Error) -> Option<String> {
    err.source()
        .and_then(find_typed_error::<LoopbackDnsError>)
        .map(ToString::to_string)
}

fn root_cause_message(err: &reqwest::Error) -> String {
    let mut deepest: Option<String> = None;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = err.source();
    while let Some(e) = cur {
        let text = e.to_string();
        if !text.trim().is_empty() {
            deepest = Some(text);
        }
        cur = e.source();
    }
    deepest.unwrap_or_else(|| {
        if err.is_timeout() {
            "request timed out".into()
        } else if err.is_connect() {
            "connection failed".into()
        } else {
            "network request failed".into()
        }
    })
}

fn classify_reqwest_error(err: &reqwest::Error) -> (TransportKind, bool, String) {
    if let Some(lb) = find_loopback_dns_error(err) {
        return (TransportKind::DnsLoopback, true, lb);
    }
    // Keep write-retry safety (`pre_connect`) strictly grounded in connection-establishment
    // failure rather than diagnostic text matching, so a post-write timeout or mid-stream TLS
    // error can never replay a non-idempotent POST.
    let pre_connect = err.is_connect() || err.is_dns();
    if is_tls_error_chain(err) {
        return (TransportKind::Tls, pre_connect, root_cause_message(err));
    }
    if err.is_dns() {
        return (TransportKind::Dns, true, root_cause_message(err));
    }
    if err.is_timeout() {
        return (TransportKind::Timeout, pre_connect, root_cause_message(err));
    }
    (TransportKind::Network, pre_connect, root_cause_message(err))
}

fn is_mirror_gateway_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504)
}

impl GizletApi {
    pub fn new(api_base: &str) -> Result<Self, ApiError> {
        Self::with_fallback(api_base, None)
    }

    pub fn with_fallback(
        api_base: &str,
        fallback_api_base: Option<&str>,
    ) -> Result<Self, ApiError> {
        let base = normalize_origin(api_base, false)?;
        let fallback = match fallback_api_base.map(str::trim).filter(|s| !s.is_empty()) {
            Some(fb) => {
                let normalized = normalize_origin(fb, true)?;
                if normalized.eq_ignore_ascii_case(&base) {
                    None
                } else {
                    Some(normalized)
                }
            }
            None => default_canonical_fallback(&base),
        };
        Self::build(base, fallback, DEFAULT_FALLBACK_TTL)
    }

    fn build(
        base: String,
        fallback_base: Option<String>,
        fallback_ttl: Duration,
    ) -> Result<Self, ApiError> {
        crate::init_crypto();
        let allow_loopback = is_explicit_loopback_origin(&base)
            || fallback_base
                .as_deref()
                .is_some_and(is_explicit_loopback_origin);
        let mut builder = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .user_agent(concat!("gizlet-lan/", env!("CARGO_PKG_VERSION")));
        if !allow_loopback {
            builder = builder.dns_resolver(Arc::new(PublicDnsResolver));
        }
        let http = builder.build().map_err(|e| ApiError::Transport {
            kind: TransportKind::Network,
            detail: format!("failed to build HTTP client: {e}"),
        })?;
        Ok(Self {
            http,
            base,
            fallback_base,
            sticky_until: Arc::new(Mutex::new(None)),
            fallback_ttl,
        })
    }

    #[cfg(test)]
    fn with_test_fallback(
        api_base: &str,
        fallback_api_base: Option<&str>,
        fallback_ttl: Duration,
    ) -> Result<Self, ApiError> {
        let base = normalize_origin(api_base, false)?;
        let fallback = match fallback_api_base {
            Some(fb) => Some(normalize_origin(fb, false)?),
            None => None,
        };
        Self::build(base, fallback, fallback_ttl)
    }

    #[cfg(test)]
    fn with_test_client(
        http: Client,
        api_base: &str,
        fallback_api_base: Option<&str>,
        fallback_ttl: Duration,
    ) -> Result<Self, ApiError> {
        let base = normalize_origin(api_base, false)?;
        let fallback = match fallback_api_base {
            Some(fb) => Some(normalize_origin(fb, false)?),
            None => None,
        };
        Ok(Self {
            http,
            base,
            fallback_base: fallback,
            sticky_until: Arc::new(Mutex::new(None)),
            fallback_ttl,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn fallback_base(&self) -> Option<&str> {
        self.fallback_base.as_deref()
    }

    fn is_sticky_active(&self) -> bool {
        let mut guard = self.sticky_until.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = *guard {
            if Instant::now() < until {
                return true;
            }
            *guard = None;
        }
        false
    }

    fn set_sticky(&self) {
        if let Ok(mut guard) = self.sticky_until.lock() {
            *guard = Some(Instant::now() + self.fallback_ttl);
        }
    }

    fn clear_sticky(&self) {
        if let Ok(mut guard) = self.sticky_until.lock() {
            *guard = None;
        }
    }

    async fn send_once(
        &self,
        base: &str,
        method: &Method,
        path: &str,
        token: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> Result<(StatusCode, String), reqwest::Error> {
        let mut req = self.http.request(method.clone(), format!("{base}{path}"));
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        if let Some(json) = body {
            req = req.json(json);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_redirection() {
            return Ok((status, String::new()));
        }
        let text = if status.is_success() {
            resp.text().await?
        } else {
            resp.text().await.unwrap_or_default()
        };
        Ok((status, text))
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&serde_json::Value>,
        policy: RetryPolicy,
    ) -> Result<(StatusCode, String), ApiError> {
        let using_sticky = self.fallback_base.is_some() && self.is_sticky_active();
        let (first, second) = match (using_sticky, self.fallback_base.as_deref()) {
            (true, Some(fb)) => (fb, Some(self.base.as_str())),
            _ => (self.base.as_str(), self.fallback_base.as_deref()),
        };

        let first_attempt = self.send_once(first, &method, path, token, body).await;
        let (first_kind, first_pre_connect, first_detail) = match first_attempt {
            Ok((status, _)) if status.is_redirection() => (
                TransportKind::Redirect,
                false,
                format!("HTTP {}", status.as_u16()),
            ),
            Ok((status, _))
                if policy == RetryPolicy::Idempotent
                    && second.is_some()
                    && is_mirror_gateway_status(status) =>
            {
                (
                    TransportKind::Network,
                    false,
                    format!("HTTP {}", status.as_u16()),
                )
            }
            Ok(resp) => return Ok(resp),
            Err(err) => classify_reqwest_error(&err),
        };

        let can_failover =
            second.is_some() && (policy == RetryPolicy::Idempotent || first_pre_connect);
        let Some(alt) = second.filter(|_| can_failover) else {
            if using_sticky {
                self.clear_sticky();
            }
            return Err(ApiError::Transport {
                kind: first_kind,
                detail: format!(
                    "{}: {} ({})",
                    first_kind.label(),
                    host_label(first),
                    first_detail
                ),
            });
        };

        if using_sticky {
            self.clear_sticky();
        }
        warn!(
            from = first,
            to = alt,
            kind = first_kind.error_code(),
            detail = %first_detail,
            "control-plane origin failed; retrying alternate origin"
        );

        match self.send_once(alt, &method, path, token, body).await {
            Ok((status, _)) if status.is_redirection() => Err(ApiError::Transport {
                kind: first_kind,
                detail: format!(
                    "{}: {} ({}); {} (HTTP {})",
                    first_kind.label(),
                    host_label(first),
                    first_detail,
                    host_label(alt),
                    status.as_u16()
                ),
            }),
            Ok((status, text)) => {
                if !using_sticky && status.as_u16() < 500 {
                    self.set_sticky();
                }
                Ok((status, text))
            }
            Err(err2) => {
                let (_, _, detail2) = classify_reqwest_error(&err2);
                Err(ApiError::Transport {
                    kind: first_kind,
                    detail: format!(
                        "{}: {} ({}); {} ({})",
                        first_kind.label(),
                        host_label(first),
                        first_detail,
                        host_label(alt),
                        detail2
                    ),
                })
            }
        }
    }

    fn decode_json<T: for<'de> Deserialize<'de>>(
        (status, text): (StatusCode, String),
    ) -> Result<T, ApiError> {
        if status.is_success() {
            return serde_json::from_str(&text).map_err(|e| ApiError::Transport {
                kind: TransportKind::Network,
                detail: format!("invalid control-plane response: {e}"),
            });
        }
        Err(Self::parse_error(status, text))
    }

    fn check_empty((status, text): (StatusCode, String)) -> Result<(), ApiError> {
        if status.is_success() {
            return Ok(());
        }
        Err(Self::parse_error(status, text))
    }

    fn parse_error(status: StatusCode, text: String) -> ApiError {
        if let Ok(env) = serde_json::from_str::<ErrorEnvelope>(&text)
            && let Some(err) = env.error
        {
            return ApiError::Remote {
                status: status.as_u16(),
                code: err.code.unwrap_or_else(|| "error".into()),
                message: err.message.unwrap_or(text),
            };
        }
        ApiError::Remote {
            status: status.as_u16(),
            code: format!("http_{}", status.as_u16()),
            message: text,
        }
    }

    pub async fn fetch_lan_keys(&self) -> Result<JwkSet, ApiError> {
        let res = self
            .send(
                Method::GET,
                "/api/v1/lan/keys",
                None,
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn list_my_gateways(&self, token: &str) -> Result<MyGatewaysResponse, ApiError> {
        let res = self
            .send(
                Method::GET,
                "/api/v1/me/gateways",
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn create_gateway(
        &self,
        token: &str,
        name: &str,
        accept_applies: Option<bool>,
        max_devices: Option<u32>,
    ) -> Result<GatewaySummary, ApiError> {
        let mut body = serde_json::json!({ "name": name });
        if let Some(a) = accept_applies {
            body["accept_applies"] = serde_json::Value::Bool(a);
        }
        if let Some(m) = max_devices {
            body["max_devices"] = serde_json::Value::Number(m.into());
        }
        let res = self
            .send(
                Method::POST,
                "/api/v1/gateways",
                Some(token),
                Some(&body),
                RetryPolicy::PreConnectOnly,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn update_gateway(
        &self,
        token: &str,
        id: &str,
        patch: &UpdateGatewayRequest,
    ) -> Result<GatewaySummary, ApiError> {
        let body = serde_json::to_value(patch).map_err(|_| ApiError::BadUrl)?;
        let res = self
            .send(
                Method::PATCH,
                &format!("/api/v1/gateways/{id}"),
                Some(token),
                Some(&body),
                RetryPolicy::PreConnectOnly,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn delete_gateway(&self, token: &str, id: &str) -> Result<(), ApiError> {
        let res = self
            .send(
                Method::DELETE,
                &format!("/api/v1/gateways/{id}"),
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::check_empty(res)
    }

    pub async fn list_members(&self, token: &str, id: &str) -> Result<MembersResponse, ApiError> {
        let res = self
            .send(
                Method::GET,
                &format!("/api/v1/gateways/{id}/members"),
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn apply(&self, token: &str, join_code: &str) -> Result<serde_json::Value, ApiError> {
        let body = serde_json::json!({ "join_code": join_code });
        let res = self
            .send(
                Method::POST,
                "/api/v1/gateways/apply",
                Some(token),
                Some(&body),
                RetryPolicy::PreConnectOnly,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn invite(
        &self,
        token: &str,
        id: &str,
        handle: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let body = serde_json::json!({ "handle": handle });
        let res = self
            .send(
                Method::POST,
                &format!("/api/v1/gateways/{id}/invite"),
                Some(token),
                Some(&body),
                RetryPolicy::PreConnectOnly,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn approve_member(
        &self,
        token: &str,
        gateway_id: &str,
        user_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let body = serde_json::json!({});
        let res = self
            .send(
                Method::POST,
                &format!("/api/v1/gateways/{gateway_id}/members/{user_id}/approve"),
                Some(token),
                Some(&body),
                RetryPolicy::PreConnectOnly,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn remove_member(
        &self,
        token: &str,
        gateway_id: &str,
        user_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let res = self
            .send(
                Method::DELETE,
                &format!("/api/v1/gateways/{gateway_id}/members/{user_id}"),
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn put_endpoint(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: &str,
        direct_addrs: &[String],
        takeover: bool,
    ) -> Result<EndpointUpsertResponse, ApiError> {
        let body = serde_json::json!({
            "endpoint_id": endpoint_id,
            "direct_addrs": direct_addrs,
            "takeover": takeover,
        });
        let res = self
            .send(
                Method::PUT,
                &format!("/api/v1/gateways/{gateway_id}/endpoint"),
                Some(token),
                Some(&body),
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn delete_endpoint(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut path = format!("/api/v1/gateways/{gateway_id}/endpoint");
        if let Some(ep) = endpoint_id {
            path.push_str("?endpoint_id=");
            path.push_str(ep);
        }
        let res = self
            .send(
                Method::DELETE,
                &path,
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::check_empty(res)
    }

    pub async fn connect(
        &self,
        token: &str,
        gateway_id: &str,
    ) -> Result<ConnectResponse, ApiError> {
        self.connect_with_peer(token, gateway_id, None, &[]).await
    }

    pub async fn connect_with_peer(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: Option<&str>,
        direct_addrs: &[String],
    ) -> Result<ConnectResponse, ApiError> {
        let body = match endpoint_id {
            Some(ep) if !direct_addrs.is_empty() => serde_json::json!({
                "endpoint_id": ep,
                "direct_addrs": direct_addrs,
            }),
            _ => serde_json::json!({}),
        };
        let res = self
            .send(
                Method::POST,
                &format!("/api/v1/gateways/{gateway_id}/connect"),
                Some(token),
                Some(&body),
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn list_peers(
        &self,
        token: &str,
        gateway_id: &str,
    ) -> Result<GatewayPeersResponse, ApiError> {
        let res = self
            .send(
                Method::GET,
                &format!("/api/v1/gateways/{gateway_id}/peers"),
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn put_peer_endpoint(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: &str,
        direct_addrs: &[String],
    ) -> Result<PeerRegistrationResponse, ApiError> {
        let body = serde_json::json!({
            "endpoint_id": endpoint_id,
            "direct_addrs": direct_addrs,
        });
        let res = self
            .send(
                Method::PUT,
                &format!("/api/v1/gateways/{gateway_id}/peers/me"),
                Some(token),
                Some(&body),
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::decode_json(res)
    }

    pub async fn delete_peer_endpoint(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut path = format!("/api/v1/gateways/{gateway_id}/peers/me");
        if let Some(ep) = endpoint_id {
            path.push_str("?endpoint_id=");
            path.push_str(ep);
        }
        let res = self
            .send(
                Method::DELETE,
                &path,
                Some(token),
                None,
                RetryPolicy::Idempotent,
            )
            .await?;
        Self::check_empty(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http(
        handler: impl Fn(String) -> (u16, String, Option<String>) + Send + Sync + 'static,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (status, body, location) = handler(req);
                    let mut resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    if let Some(loc) = location {
                        resp.push_str(&format!("Location: {loc}\r\n"));
                    }
                    resp.push_str("\r\n");
                    resp.push_str(&body);
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), hits, task)
    }

    #[test]
    fn public_dns_filter_blocks_loopback_and_unspecified_only() {
        let blocked_only = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 0),
            SocketAddr::new(IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()), 0),
        ];
        let err = filter_public_addrs("gizlet.cc", blocked_only).unwrap_err();
        assert!(err.to_string().contains("gizlet.cc"));
        assert!(err.to_string().contains("127.0.0.1"));

        // Mixed loopback + valid public IP drops loopback and keeps the public IP.
        let mixed = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(144, 34, 144, 189)), 0),
        ];
        let kept = filter_public_addrs("gizlet.cc", mixed).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].ip(), IpAddr::V4(Ipv4Addr::new(144, 34, 144, 189)));

        // Proxy Fake-IP (198.18.0.0/15) and RFC1918 are preserved (no false positives).
        let special = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 0),
        ];
        assert_eq!(filter_public_addrs("gizlet.cc", special).unwrap().len(), 2);
    }

    #[test]
    fn default_canonical_fallback_only_matches_official_mirror() {
        assert_eq!(
            GizletApi::new("https://gizlet.cc").unwrap().fallback_base(),
            Some(CANONICAL_API_BASE)
        );
        assert_eq!(
            GizletApi::new("https://GIZLET.CC/")
                .unwrap()
                .fallback_base(),
            Some(CANONICAL_API_BASE)
        );
        assert_eq!(
            GizletApi::new("https://gizlet.io").unwrap().fallback_base(),
            None
        );
        assert_eq!(
            GizletApi::new("https://staging.gizlet.io")
                .unwrap()
                .fallback_base(),
            None
        );
        assert_eq!(
            GizletApi::new("https://gizlet.cc:8443")
                .unwrap()
                .fallback_base(),
            None
        );
        assert_eq!(
            GizletApi::new("http://gizlet.cc").unwrap().fallback_base(),
            None
        );
        assert_eq!(
            GizletApi::new("http://127.0.0.1:8787")
                .unwrap()
                .fallback_base(),
            None
        );
        // Explicit HTTPS fallback overrides default and rejects plaintext HTTP fallback.
        assert_eq!(
            GizletApi::with_fallback("https://jp.gizlet.io", Some("https://gizlet.io"))
                .unwrap()
                .fallback_base(),
            Some("https://gizlet.io")
        );
        assert!(matches!(
            GizletApi::with_fallback("https://jp.gizlet.io", Some("http://gizlet.io")),
            Err(ApiError::BadUrl)
        ));
    }

    #[tokio::test]
    async fn failover_sticks_and_self_heals_when_fallback_fails() {
        let primary_mode = Arc::new(AtomicUsize::new(0)); // 0 = 502, 1 = 200
        let fallback_mode = Arc::new(AtomicUsize::new(0)); // 0 = 200, 1 = 503

        let p_mode = primary_mode.clone();
        let (primary_url, primary_hits, p_task) = spawn_mock_http(move |_| {
            if p_mode.load(Ordering::SeqCst) == 0 {
                (502, "bad gateway".into(), None)
            } else {
                (200, r#"{"keys":[]}"#.into(), None)
            }
        })
        .await;

        let f_mode = fallback_mode.clone();
        let (fallback_url, fallback_hits, f_task) = spawn_mock_http(move |_| {
            if f_mode.load(Ordering::SeqCst) == 0 {
                (200, r#"{"keys":[]}"#.into(), None)
            } else {
                (503, "unavailable".into(), None)
            }
        })
        .await;

        let api = GizletApi::with_test_fallback(
            &primary_url,
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();

        // 1. Primary 502 -> fails over to fallback and activates sticky window.
        let keys = api.fetch_lan_keys().await.unwrap();
        assert!(keys.keys.is_empty());
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);

        // 2. While sticky, subsequent request goes straight to fallback without hitting primary.
        let _ = api.fetch_lan_keys().await.unwrap();
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 2);

        // 3. When sticky fallback fails and primary has recovered, self-heal back to primary.
        primary_mode.store(1, Ordering::SeqCst);
        fallback_mode.store(1, Ordering::SeqCst);
        let _ = api.fetch_lan_keys().await.unwrap();
        assert_eq!(primary_hits.load(Ordering::SeqCst), 2);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 3);

        // 4. Stickiness is now cleared, so next request hits primary directly.
        let _ = api.fetch_lan_keys().await.unwrap();
        assert_eq!(primary_hits.load(Ordering::SeqCst), 3);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 3);

        p_task.abort();
        f_task.abort();
    }

    #[tokio::test]
    async fn redirects_are_rejected_and_fail_over_for_idempotent_calls() {
        let (primary_url, primary_hits, p_task) = spawn_mock_http(|_| {
            (
                302,
                String::new(),
                Some("https://captive.invalid/login".into()),
            )
        })
        .await;
        let (fallback_url, fallback_hits, f_task) =
            spawn_mock_http(|_| (200, r#"{"keys":[]}"#.into(), None)).await;

        let api = GizletApi::with_test_fallback(
            &primary_url,
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let keys = api.fetch_lan_keys().await.unwrap();
        assert!(keys.keys.is_empty());
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);

        p_task.abort();
        f_task.abort();
    }

    #[tokio::test]
    async fn non_idempotent_post_does_not_replay_on_502_but_fails_over_on_pre_connect() {
        // Case A: Primary returns 502 (post-connect) -> must NOT replay create_gateway on fallback.
        let (primary_url, p_hits, p_task) =
            spawn_mock_http(|_| (502, "bad gateway".into(), None)).await;
        let (fallback_url, f_hits, f_task) = spawn_mock_http(|_| (200, "{}".into(), None)).await;
        let api = GizletApi::with_test_fallback(
            &primary_url,
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let err = api
            .create_gateway("secret-tok", "Room", None, None)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Remote { status: 502, .. }));
        assert_eq!(p_hits.load(Ordering::SeqCst), 1);
        assert_eq!(f_hits.load(Ordering::SeqCst), 0);
        p_task.abort();
        f_task.abort();

        // Case B: Primary port closed (pre-connect) -> safe to fail over to fallback.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = closed.local_addr().unwrap();
        drop(closed);
        let (fallback_url, f_hits, f_task) = spawn_mock_http(|_| {
            (
                200,
                r#"{"id":"gw_1234567890ab","name":"Room","owner_user_id":"u1","owner_handle":"alice","owner_name":"Alice","role":"admin","status":"active","join_code":null,"accept_applies":true,"max_devices":8,"rev":1,"shared":false,"member_count":1,"pending_count":0,"online":false,"host_seen_at":null,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#
                    .into(),
                None,
            )
        })
        .await;
        let api = GizletApi::with_test_fallback(
            &format!("http://{dead_addr}"),
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let gw = api
            .create_gateway("secret-tok", "Room", None, None)
            .await
            .unwrap();
        assert_eq!(gw.id, "gw_1234567890ab");
        assert_eq!(f_hits.load(Ordering::SeqCst), 1);
        f_task.abort();
    }

    #[tokio::test]
    async fn business_409_does_not_fail_over_and_maps_to_gateway_offline() {
        let (primary_url, p_hits, p_task) = spawn_mock_http(|_| {
            (
                409,
                r#"{"error":{"code":"gateway_offline","message":"gateway host is currently offline"}}"#
                    .into(),
                None,
            )
        })
        .await;
        let (fallback_url, f_hits, f_task) = spawn_mock_http(|_| (200, "{}".into(), None)).await;
        let api = GizletApi::with_test_fallback(
            &primary_url,
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let err = api
            .connect("secret-tok", "gw_1234567890ab")
            .await
            .unwrap_err();
        assert_eq!(err.error_code(), "gateway_offline");
        assert!(!err.to_string().contains("secret-tok"));
        assert_eq!(p_hits.load(Ordering::SeqCst), 1);
        assert_eq!(f_hits.load(Ordering::SeqCst), 0);
        p_task.abort();
        f_task.abort();
    }

    #[tokio::test]
    async fn post_write_timeout_on_tls_origin_does_not_replay_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = listener.local_addr().unwrap();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let p_hits = primary_hits.clone();
        let slow_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                p_hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        let (fallback_url, f_hits, f_task) = spawn_mock_http(|_| (200, "{}".into(), None)).await;

        let http = Client::builder()
            .resolve("tls.example.com", slow_addr)
            .timeout(Duration::from_millis(150))
            .redirect(Policy::none())
            .build()
            .unwrap();
        let api = GizletApi::with_test_client(
            http,
            &format!("http://tls.example.com:{}", slow_addr.port()),
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();

        let err = api
            .create_gateway("secret-tok", "Room", None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApiError::Transport {
                    kind: TransportKind::Timeout,
                    ..
                }
            ),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(f_hits.load(Ordering::SeqCst), 0);

        slow_task.abort();
        f_task.abort();
    }

    #[tokio::test]
    async fn pre_connect_tls_handshake_failure_classifies_as_tls_and_fails_over() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_tls_addr = listener.local_addr().unwrap();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let p_hits = primary_hits.clone();
        let bad_tls_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                p_hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let (fallback_url, f_hits, f_task) = spawn_mock_http(|_| {
            (
                200,
                r#"{"id":"gw_1234567890ab","name":"Room","owner_user_id":"u1","owner_handle":"alice","owner_name":"Alice","role":"admin","status":"active","join_code":null,"accept_applies":true,"max_devices":8,"rev":1,"shared":false,"member_count":1,"pending_count":0,"online":false,"host_seen_at":null,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#
                    .into(),
                None,
            )
        })
        .await;

        let no_fb = GizletApi::with_test_fallback(
            &format!("https://{bad_tls_addr}"),
            None,
            Duration::from_secs(600),
        )
        .unwrap();
        let err = no_fb
            .create_gateway("secret-tok", "Room", None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ApiError::Transport {
                    kind: TransportKind::Tls,
                    ..
                }
            ),
            "expected Tls transport error, got {err:?}"
        );

        let with_fb = GizletApi::with_test_fallback(
            &format!("https://{bad_tls_addr}"),
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let gw = with_fb
            .create_gateway("secret-tok", "Room", None, None)
            .await
            .unwrap();
        assert_eq!(gw.id, "gw_1234567890ab");
        assert_eq!(primary_hits.load(Ordering::SeqCst), 2);
        assert_eq!(f_hits.load(Ordering::SeqCst), 1);

        bad_tls_task.abort();
        f_task.abort();
    }

    #[tokio::test]
    async fn truncated_body_fails_over_for_idempotent_calls_but_never_replays_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trunc_addr = listener.local_addr().unwrap();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let p_hits = primary_hits.clone();
        let trunc_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                p_hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"keys\":",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let (fallback_url, f_hits, f_task) =
            spawn_mock_http(|_| (200, r#"{"keys":[]}"#.into(), None)).await;

        // 1. Non-idempotent POST must NOT replay on fallback when body truncates after 200 headers.
        let api_write = GizletApi::with_test_fallback(
            &format!("http://{trunc_addr}"),
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let err = api_write
            .create_gateway("secret-tok", "Room", None, None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ApiError::Transport {
                kind: TransportKind::Network,
                ..
            }
        ));
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(f_hits.load(Ordering::SeqCst), 0);

        // 2. Idempotent GET must fail over to fallback when body truncates after 200 headers.
        let api_read = GizletApi::with_test_fallback(
            &format!("http://{trunc_addr}"),
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let keys = api_read.fetch_lan_keys().await.unwrap();
        assert!(keys.keys.is_empty());
        assert_eq!(primary_hits.load(Ordering::SeqCst), 2);
        assert_eq!(f_hits.load(Ordering::SeqCst), 1);

        trunc_task.abort();
        f_task.abort();
    }

    #[tokio::test]
    async fn truncated_error_response_preserves_http_refusal_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let primary_hits = Arc::new(AtomicUsize::new(0));
        let p_hits = primary_hits.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                p_hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"error\":",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let (fallback_url, f_hits, f_task) =
            spawn_mock_http(|_| (200, r#"{"keys":[]}"#.into(), None)).await;

        let api = GizletApi::with_test_fallback(
            &format!("http://{addr}"),
            Some(&fallback_url),
            Duration::from_secs(600),
        )
        .unwrap();
        let err = api
            .put_endpoint("secret-tok", "gw_1234567890ab", "ep1", &[], false)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ApiError::Remote { status: 401, .. }),
            "expected Remote 401, got {err:?}"
        );
        assert_eq!(err.error_code(), "unauthorized");
        assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
        assert_eq!(f_hits.load(Ordering::SeqCst), 0);

        task.abort();
        f_task.abort();
    }
}
