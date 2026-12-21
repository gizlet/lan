//! Core virtual LAN engine for Gizlet (`github.com/gizlet/lan`).
//!
//! Provides:
//! - Direct-only Iroh 1.x QUIC transport (`RelayMode::Disabled` + built-in `portmapper`).
//! - Offline EdDSA (`gizlet-gw+jwt`) admission verification with automatic `/api/v1/lan/keys` refresh.
//! - Star-topology pure-IPv4 (`10.199.n.0/24` per Gateway, MTU 1150) zero-fragmentation TUN router and client.
//! - Cross-platform LAN game discovery reflection (directed broadcast, limited broadcast, multicast).
//! - Built-in shared-Gateway TCP 22/80 ingress filtering (requires no kernel netfilter/nftables).

pub mod api;
pub mod client;
pub mod discovery;
pub mod host;
pub mod ipv4;
pub mod pool;
pub mod protocol;
pub mod stun;
pub mod ticket;
pub mod tun;
pub mod udp_transport;

use std::sync::Once;

/// Install the `ring` rustls crypto provider once per process so both `iroh` and `reqwest`
/// share a single pure-Rust/ring crypto stack across Linux, macOS, and Windows.
pub fn init_crypto() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
