//! Wire protocol for `gizlet/lan` over Iroh QUIC (`ALPN = "gizlet/lan/1"`).
//!
//! Uses one bidirectional QUIC control stream with 4-byte big-endian length-prefixed JSON frames
//! for admission handshake, IPv4 assignment, peer presence, kick notifications, and RTT pings.
//! Data-plane packets travel directly as raw IPv4 frames inside QUIC Datagrams (zero header, MTU 1150).

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"gizlet/lan/1";
pub const SUBNET_V4: &str = "10.199.0.0/24";
pub const GW_IPV4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 199, 0, 1);
pub const BCAST_IPV4: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 199, 0, 255);
pub const LAN_MTU: u16 = 1150;
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("control frame too large ({0} bytes)")]
    TooLarge(usize),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    Hello {
        ticket: String,
        hostname: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lan_key: Option<String>,
    },
    Ping {
        seq: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    pub handle: String,
    pub hostname: String,
    pub ipv4: String,
    pub client: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub tx_bps: u64,
    #[serde(default)]
    pub rx_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Assigned {
        ipv4: String,
        gw_ipv4: String,
        mtu: u16,
        shared: bool,
    },
    Peers {
        peers: Vec<PeerInfo>,
    },
    Kick {
        reason: String,
    },
    Pong {
        seq: u64,
    },
}

pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
        return Err(FrameError::TooLarge(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Sanitize a peer hostname to 1..=63 printable non-control characters.
pub fn sanitize_hostname(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "gizlet-device".to_string();
    }
    trimmed.chars().take(63).collect()
}

/// Validate a 64-character lowercase hex SPKI SHA-256 `lan_key`.
pub fn valid_lan_key(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn control_frame_round_trip() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        let msg = ClientMsg::Hello {
            ticket: "a.b.c".into(),
            hostname: "gizlet-a1b2".into(),
            lan_key: Some("a".repeat(64)),
        };
        write_frame(&mut tx, &msg).await.unwrap();
        let decoded: ClientMsg = read_frame(&mut rx).await.unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn lan_key_validation() {
        assert!(valid_lan_key(&"0123456789abcdef".repeat(4)));
        assert!(!valid_lan_key(&"0123456789ABCDEF".repeat(4)));
        assert!(!valid_lan_key("short"));
    }
}
