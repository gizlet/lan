//! Wire protocol for `gizlet/lan` over Iroh QUIC (`ALPN = "gizlet/lan/1"`).
//!
//! Uses one bidirectional QUIC control stream with 4-byte big-endian length-prefixed JSON frames
//! for admission handshake, IPv4 assignment, peer presence, kick notifications, and RTT pings.
//! Data-plane packets travel directly as raw IPv4 frames inside QUIC Datagrams (zero header, MTU 1150).

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"gizlet/lan/1";
pub const LAN_MTU: u16 = 1150;
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// One virtual LAN's subnet `10.199.n.0/24`: the Gateway host is `10.199.n.1` and devices get
/// `10.199.n.2..=254`.
///
/// A host picks its `n` (`gizlet-lan host --net`, 1–255) and tells each device its address in
/// [`ServerMsg::Assigned`]; gizlet.io never assigns subnets. A desktop hosting several LANs gives
/// each its own `n`, so the computer has one virtual interface per LAN and is `10.199.n.1` in
/// each. Clients derive the subnet from the address they were assigned, which also covers
/// gizlet-lan 0.1 hosts that all used `10.199.0.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LanNet(u8);

impl LanNet {
    /// Smallest `n` a host may use. `10.199.0.0/24` stays free because a handheld sharing a
    /// computer's network over USB uses `10.199.0.2/30`.
    pub const HOST_MIN: u8 = 1;
    /// The `n` a host uses unless told otherwise.
    pub const DEFAULT_HOST: LanNet = LanNet(1);

    pub const fn new(n: u8) -> Self {
        Self(n)
    }

    /// `n` as a host subnet (1–255).
    pub fn for_host(n: u8) -> Option<Self> {
        (n >= Self::HOST_MIN).then_some(Self(n))
    }

    /// The subnet of `ip` when it lies in the virtual LAN range `10.199.0.0/16`.
    pub fn containing(ip: Ipv4Addr) -> Option<Self> {
        let o = ip.octets();
        (o[0] == 10 && o[1] == 199).then_some(Self(o[2]))
    }

    pub const fn n(self) -> u8 {
        self.0
    }

    pub const fn network(self) -> Ipv4Addr {
        Ipv4Addr::new(10, 199, self.0, 0)
    }

    /// The Gateway host's own address, `10.199.n.1`.
    pub const fn gateway(self) -> Ipv4Addr {
        Ipv4Addr::new(10, 199, self.0, 1)
    }

    /// Directed broadcast `10.199.n.255`.
    pub const fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::new(10, 199, self.0, 255)
    }

    /// `10.199.n.<last>`.
    pub const fn host(self, last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 199, self.0, last)
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0] == 10 && o[1] == 199 && o[2] == self.0
    }

    /// Unicast addresses of this subnet: the Gateway `10.199.n.1` and devices `.2..=.254`.
    pub fn is_unicast(self, ip: Ipv4Addr) -> bool {
        self.contains(ip) && (1..=254).contains(&ip.octets()[3])
    }

    /// `"10.199.n.0/24"`.
    pub fn cidr(self) -> String {
        format!("10.199.{}.0/24", self.0)
    }

    /// UDP port a host on this subnet listens on by default: `51820 + n`.
    pub const fn default_udp_port(self) -> u16 {
        51820 + self.0 as u16
    }

    /// 127.0.0.1 port of a host's status page by default: `7779 + n`.
    pub const fn default_status_port(self) -> u16 {
        7779 + self.0 as u16
    }
}

impl fmt::Display for LanNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "10.199.{}.0/24", self.0)
    }
}

/// True for any address in the virtual LAN range `10.199.0.0/16`, which every host carves its
/// `10.199.n.0/24` from. Such addresses are never direct (outer) paths between machines.
pub fn is_virtual_lan_addr(ip: Ipv4Addr) -> bool {
    LanNet::containing(ip).is_some()
}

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
    fn lan_net_addresses_ports_and_ranges() {
        let net = LanNet::for_host(2).unwrap();
        assert_eq!(net.n(), 2);
        assert_eq!(net.network(), Ipv4Addr::new(10, 199, 2, 0));
        assert_eq!(net.gateway(), Ipv4Addr::new(10, 199, 2, 1));
        assert_eq!(net.broadcast(), Ipv4Addr::new(10, 199, 2, 255));
        assert_eq!(net.cidr(), "10.199.2.0/24");
        assert_eq!(net.to_string(), "10.199.2.0/24");
        assert_eq!(net.default_udp_port(), 51822);
        assert_eq!(net.default_status_port(), 7781);
        assert_eq!(LanNet::DEFAULT_HOST.default_udp_port(), 51821);
        assert_eq!(LanNet::DEFAULT_HOST.default_status_port(), 7780);
        assert_eq!(LanNet::new(255).default_udp_port(), 52075);
        assert_eq!(LanNet::new(255).default_status_port(), 8034);

        assert!(net.is_unicast(Ipv4Addr::new(10, 199, 2, 1)));
        assert!(net.is_unicast(Ipv4Addr::new(10, 199, 2, 254)));
        assert!(!net.is_unicast(Ipv4Addr::new(10, 199, 2, 0)));
        assert!(!net.is_unicast(Ipv4Addr::new(10, 199, 2, 255)));
        assert!(!net.is_unicast(Ipv4Addr::new(10, 199, 1, 7)));
        assert!(!net.contains(Ipv4Addr::new(10, 198, 2, 7)));

        assert_eq!(LanNet::for_host(0), None);
        assert_eq!(
            LanNet::containing(Ipv4Addr::new(10, 199, 0, 4)),
            Some(LanNet::new(0))
        );
        assert_eq!(LanNet::containing(Ipv4Addr::new(192, 168, 1, 4)), None);
        assert!(is_virtual_lan_addr(Ipv4Addr::new(10, 199, 37, 1)));
        assert!(!is_virtual_lan_addr(Ipv4Addr::new(10, 200, 0, 1)));
    }

    #[test]
    fn lan_key_validation() {
        assert!(valid_lan_key(&"0123456789abcdef".repeat(4)));
        assert!(!valid_lan_key(&"0123456789ABCDEF".repeat(4)));
        assert!(!valid_lan_key("short"));
    }
}
