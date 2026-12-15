# AGENTS.md

`gizlet/lan` builds the cross-platform `gizlet-lan` binary (Rust + Iroh 1.x direct QUIC star-topology IPv4 TUN router/client + embedded shadcn/ui Router Dashboard) shared by `gizlet/os`, `gizlet/macos`, `gizlet/windows`, and headless VPS / Docker deployments.

## Architecture invariants

- **Zero relay (`RelayMode::Disabled`)**: never connect to third-party public relays; use direct Iroh QUIC over LAN, global IPv6, UPnP/NAT-PMP/PCP (`portmapper`), or public IPv4.
- **Pure IPv4 `10.199.0.0/24`, MTU 1150, zero fragmentation**: single raw IPv4 packet per QUIC Datagram; Gateway is always `10.199.0.1`, active clients receive ephemeral `10.199.0.2..=254` slots released on disconnect.
- **User-level admission only**: verify offline EdDSA JWTs (`typ: "gizlet-gw+jwt"`, `aud: "gateway:<id>"`, `iss: "gizlet.io"`, `rev >= known_rev`, not in `kicked`). Never store or require device IDs.
- **Security boundaries**:
  - Gateway enforces strict source-IP validation (drops spoofed source IPv4 packets) and per-peer broadcast/multicast rate limiting (64 pps, no loopback to sender).
  - Client drops inbound TCP ports 22 and 80 inside the TUN packet pipeline whenever `Assigned.shared == true` (works without kernel netfilter/nftables).
  - `lan_key` in `Peers` messages is ONLY forwarded to connections sharing the same `user_id`.
  - Management HTTP/WS dashboard binds strictly to `127.0.0.1`, checks `Host` against DNS rebinding, requires a one-time launch token exchanged for an `HttpOnly; SameSite=Strict` cookie, and never persists account session tokens to disk.
  - Handheld builds (`--no-default-features`) omit the HTTP dashboard completely to stay within the <= 15 MiB RSS budget.
