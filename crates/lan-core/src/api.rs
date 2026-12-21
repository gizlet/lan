//! Control-plane HTTP client for `gizlet.io` / `gizlet.cc` virtual LAN Gateway APIs.

use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ticket::JwkSet;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("network error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("api error ({status} {code}): {message}")]
    Remote {
        status: u16,
        code: String,
        message: String,
    },
    #[error("invalid api base URL")]
    BadUrl,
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
pub struct GizletApi {
    http: Client,
    base: String,
}

impl GizletApi {
    pub fn new(api_base: &str) -> Result<Self, ApiError> {
        crate::init_crypto();
        let trimmed = api_base.trim().trim_end_matches('/');
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            return Err(ApiError::BadUrl);
        }
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("gizlet-lan/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            base: trimmed.to_string(),
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    async fn decode_json<T: for<'de> Deserialize<'de>>(
        res: reqwest::Response,
    ) -> Result<T, ApiError> {
        let status = res.status();
        if status.is_success() {
            return Ok(res.json().await?);
        }
        Err(Self::parse_error(status, res).await)
    }

    async fn check_empty(res: reqwest::Response) -> Result<(), ApiError> {
        let status = res.status();
        if status.is_success() {
            return Ok(());
        }
        Err(Self::parse_error(status, res).await)
    }

    async fn parse_error(status: StatusCode, res: reqwest::Response) -> ApiError {
        let text = res.text().await.unwrap_or_default();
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
        let res = self.http.get(self.url("/api/v1/lan/keys")).send().await?;
        Self::decode_json(res).await
    }

    pub async fn list_my_gateways(&self, token: &str) -> Result<MyGatewaysResponse, ApiError> {
        let res = self
            .http
            .get(self.url("/api/v1/me/gateways"))
            .bearer_auth(token)
            .send()
            .await?;
        Self::decode_json(res).await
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
            .http
            .post(self.url("/api/v1/gateways"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn update_gateway(
        &self,
        token: &str,
        id: &str,
        patch: &UpdateGatewayRequest,
    ) -> Result<GatewaySummary, ApiError> {
        let res = self
            .http
            .patch(self.url(&format!("/api/v1/gateways/{id}")))
            .bearer_auth(token)
            .json(patch)
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn delete_gateway(&self, token: &str, id: &str) -> Result<(), ApiError> {
        let res = self
            .http
            .delete(self.url(&format!("/api/v1/gateways/{id}")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::check_empty(res).await
    }

    pub async fn list_members(&self, token: &str, id: &str) -> Result<MembersResponse, ApiError> {
        let res = self
            .http
            .get(self.url(&format!("/api/v1/gateways/{id}/members")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn apply(&self, token: &str, join_code: &str) -> Result<serde_json::Value, ApiError> {
        let res = self
            .http
            .post(self.url("/api/v1/gateways/apply"))
            .bearer_auth(token)
            .json(&serde_json::json!({ "join_code": join_code }))
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn invite(
        &self,
        token: &str,
        id: &str,
        handle: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let res = self
            .http
            .post(self.url(&format!("/api/v1/gateways/{id}/invite")))
            .bearer_auth(token)
            .json(&serde_json::json!({ "handle": handle }))
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn approve_member(
        &self,
        token: &str,
        gateway_id: &str,
        user_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let res = self
            .http
            .post(self.url(&format!(
                "/api/v1/gateways/{gateway_id}/members/{user_id}/approve"
            )))
            .bearer_auth(token)
            .json(&serde_json::json!({}))
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn remove_member(
        &self,
        token: &str,
        gateway_id: &str,
        user_id: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let res = self
            .http
            .delete(self.url(&format!("/api/v1/gateways/{gateway_id}/members/{user_id}")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn put_endpoint(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: &str,
        direct_addrs: &[String],
        takeover: bool,
    ) -> Result<EndpointUpsertResponse, ApiError> {
        let res = self
            .http
            .put(self.url(&format!("/api/v1/gateways/{gateway_id}/endpoint")))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "endpoint_id": endpoint_id,
                "direct_addrs": direct_addrs,
                "takeover": takeover,
            }))
            .send()
            .await?;
        Self::decode_json(res).await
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
            .http
            .delete(self.url(&path))
            .bearer_auth(token)
            .send()
            .await?;
        Self::check_empty(res).await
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
            .http
            .post(self.url(&format!("/api/v1/gateways/{gateway_id}/connect")))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn list_peers(
        &self,
        token: &str,
        gateway_id: &str,
    ) -> Result<GatewayPeersResponse, ApiError> {
        let res = self
            .http
            .get(self.url(&format!("/api/v1/gateways/{gateway_id}/peers")))
            .bearer_auth(token)
            .send()
            .await?;
        Self::decode_json(res).await
    }

    pub async fn put_peer_endpoint(
        &self,
        token: &str,
        gateway_id: &str,
        endpoint_id: &str,
        direct_addrs: &[String],
    ) -> Result<PeerRegistrationResponse, ApiError> {
        let res = self
            .http
            .put(self.url(&format!("/api/v1/gateways/{gateway_id}/peers/me")))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "endpoint_id": endpoint_id,
                "direct_addrs": direct_addrs,
            }))
            .send()
            .await?;
        Self::decode_json(res).await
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
            .http
            .delete(self.url(&path))
            .bearer_auth(token)
            .send()
            .await?;
        Self::check_empty(res).await
    }
}
