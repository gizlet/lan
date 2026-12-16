# AGENTS.md

`gizlet/lan` builds the cross-platform `gizlet-lan` binary (Rust + Iroh 1.x direct QUIC star-topology IPv4 TUN router/client + a read-only status page) shared by `gizlet/os`, `gizlet/macos`, `gizlet/windows`, and headless VPS / Docker deployments.

## Architecture invariants

- **One Gateway per host process, one subnet per Gateway**: `gizlet-lan host --net n` hosts one Gateway on `10.199.n.0/24` (n = 1–255). The host is `10.199.n.1`; devices get ephemeral `10.199.n.2..=254` slots released on disconnect. Defaults derive from n: UDP port `51820 + n`, status page `127.0.0.1:7779 + n`, TUN `gizlet-lan<n>` (Linux) / `Gizlet LAN <n>` (Windows) / `utunN` (macOS). Whoever starts the host picks n (the desktop launcher per computer, the operator per server); gizlet.io never assigns subnets or addresses. `10.199.0.0/24` is left to the handheld's USB network (`10.199.0.2/30`). Clients take their subnet from `Assigned` and accept only two distinct unicast addresses of one `10.199.n.0/24`.
- **Zero relay (`RelayMode::Disabled`)**: never connect to third-party public relays; use direct Iroh QUIC over LAN, global IPv6, UPnP/NAT-PMP/PCP (`portmapper`), or public IPv4. Direct addresses reported to gizlet.io never include `10.199.0.0/16`.
- **Pure IPv4, MTU 1150, zero fragmentation**: single raw IPv4 packet per QUIC Datagram.
- **User-level admission only**: verify offline EdDSA JWTs (`typ: "gizlet-gw+jwt"`, `aud: "gateway:<id>"`, `iss: "gizlet.io"`, `rev >= known_rev`, not in `kicked`). Never store or require device IDs.
- **No management in gizlet-lan**: Gateways, membership, join codes, invites and kicks live on gizlet.io and are managed through its API (its web page, the desktop launchers, the handheld). gizlet-lan only hosts and forwards; it learns kicks and revisions from the 45 s heartbeat. A heartbeat refused with 409 / 404 / 401 / 403 ends the host (`taken_over`, `gateway_deleted`, `unauthorized`).
- **Desktop supervision**: `gizlet-lan serve` starts one `gizlet-lan host --supervised` child per hosted Gateway (IPC `host_start`; the token goes in the child's environment, never on its command line or to disk). A child reports JSON lines on stdout, logs to stderr, and stops gracefully when its stdin closes. It belongs to the IPC connection that started it and stops when that connection closes.
- **Security boundaries**:
  - Gateway enforces strict source-IP validation (drops spoofed source IPv4 packets) and per-peer broadcast/multicast rate limiting (64 pps, no loopback to sender).
  - Client drops inbound TCP ports 22 and 80 inside the TUN packet pipeline whenever `Assigned.shared == true` (works without kernel netfilter/nftables).
  - `lan_key` in `Peers` messages is ONLY forwarded to connections sharing the same `user_id`; the status page shows it only for the Gateway owner's own devices.
  - The status page is read-only and has no sign-in by design, like a router's own status page: it binds strictly to `127.0.0.1`, checks `Host` against DNS rebinding, requires a same-origin `Origin` for the WebSocket, sends no CORS headers, serves only `GET`/`HEAD` of `/`, `/api/status` and `/ws`, and never exposes tokens.
  - IPC `host_start` validates every field before building the child's argument vector (no shell; no value may start with `-` or contain control characters).
  - Discovery reflection forwards only announcements sent by programs on this computer (not other home-network devices, not another LAN's deliveries, which come from source port `31800 + n`) and delivers announcements from the LAN with multicast TTL 0, so they never reach the home network.
  - Handheld builds (`--no-default-features`) omit the HTTP status page completely to stay within the <= 15 MiB RSS budget.
