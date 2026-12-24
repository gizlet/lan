# gizlet-lan

Virtual LAN daemon and star-router for [Gizlet](https://gizlet.io), built on [Iroh](https://iroh.computer/) QUIC direct transport and OS TUN interfaces.

## Overview

`gizlet-lan` lets players form virtual IPv4 LANs across Gizlet handhelds, macOS, Windows, and Linux/Docker hosts. A computer or server hosts each LAN (the Gateway); handhelds join one LAN at a time.

- **One host per LAN, one subnet per LAN**: `gizlet-lan host --net n` hosts one Gateway on `10.199.n.0/24` (n = 1–255). The host is `10.199.n.1` and forwards IPv4 unicast between devices (`10.199.n.2–254`), the subnet broadcast `10.199.n.255`, `255.255.255.255`, and whitelisted discovery multicast, over authenticated Iroh QUIC streams and datagrams. A desktop hosting several LANs runs one host per LAN; each has its own TUN interface, so programs on the computer (game servers, the launcher's handheld page) reach every hosted LAN at its `10.199.n.1`.
- **Defaults derived from n**:

  | n | Subnet | Host address | UDP port | Status page | TUN |
  | --- | --- | --- | --- | --- | --- |
  | 1 | `10.199.1.0/24` | `10.199.1.1` | 51821 | `127.0.0.1:7780` | `gizlet-lan1` / `Gizlet LAN 1` / `utunN` |
  | 2 | `10.199.2.0/24` | `10.199.2.1` | 51822 | `127.0.0.1:7781` | `gizlet-lan2` / `Gizlet LAN 2` / `utunN` |
  | n | `10.199.n.0/24` | `10.199.n.1` | 51820 + n | `127.0.0.1:(7779 + n)` | `gizlet-lan<n>` (Linux) / `Gizlet LAN <n>` (Windows) / `utunN` (macOS) |

  Whoever starts the host picks n: the desktop launcher allocates one per Gateway on that computer; an operator passes `--net` on a server. gizlet.io never assigns subnets or addresses. `10.199.0.0/24` is not used by hosts, because a handheld sharing a computer's network over USB uses `10.199.0.2/30`. Clients take their address and Gateway from the host's `Assigned` message and accept only addresses inside one `10.199.n.0/24`.
- **Control plane & zero-relay UDP hole-punching**: gizlet.io keeps the Gateways and their members, issues short-lived EdDSA (`gizlet-gw+jwt`) tickets that the host verifies offline against the embedded Gizlet JWKS, and exchanges ephemeral UDP endpoints (Iroh endpoint ID and up to 16 direct addresses; addresses in `10.199.0.0/16` are never reported). Both host and clients probe RFC 5389 STUN (`stun.miwifi.com:3478`, `stun.qq.com:3478`, `stun.cloudflare.com:3478` in parallel, overridable via `GIZLET_STUN_SERVERS`) directly over the exact same UDP socket used by Iroh QUIC (`RelayMode::Disabled`, 100% wire-compatible with 0.2.x). Clients report their public endpoint when joining (`POST /connect`) and refresh it periodically (`PUT /peers/me`, cleared on disconnect); the host polls active member endpoints (`GET /peers`) and sends same-socket UDP hole-punch packets to unconnected peers so NAT1/2/3 peers connect directly without any data relay. gizlet-lan has no management features; membership changes made anywhere (gizlet.io, the launchers, the handheld) reach the host on its next heartbeat. When gizlet.io refuses a heartbeat because another computer took the Gateway over, the Gateway was deleted, or the token may no longer host it, the host stops.
- **Shared-gateway security**: when a device joins a Gateway owned by another user (`shared` mode), TCP ingress to local port `80` (handheld web server) is dropped in the TUN ingress pipeline before packets reach the OS network stack. TCP port `22` (SSH) is allowed because SSH is disabled by default on handhelds, explicitly enabled, and authenticated.
- **Discovery reflection**: Minecraft / Rustcraft LAN worlds (`224.0.2.60:4445`) and SSDP announced by programs on the hosting computer are forwarded into every LAN it hosts; announcements from a LAN reach programs on that computer only (multicast TTL 0), never the home network or another hosted LAN.
- **Status page**: each host serves a read-only page with that LAN's live state (subnet, ports, direct reachability including STUN public endpoints, throughput, devices online, and discovered member public endpoints for UDP hole-punching) on `127.0.0.1` only, in Simplified Chinese, Traditional Chinese, English and Japanese (`?lang=zh-CN|zh-TW|en|ja`, `?theme=light|dark`). Like a router's own page it has no sign-in and no actions; it checks `Host` against DNS rebinding and the WebSocket `Origin`.

## Local IPC (`gizlet-lan serve`)

`serve` is the privileged daemon (LaunchDaemon `io.gizlet.lan` on macOS, `Gizlet.FlashHelper.exe --lan` on Windows, `gizlet-lan.service` on Gizlet OS). It listens on a Unix socket (`/run/gizlet/lan.sock` on Linux, `/var/run/gizlet-lan/lan.sock` on macOS, both with a peer-UID check) or a Windows Named Pipe (`\\.\pipe\gizlet-lan`, ACL to SYSTEM, Administrators and one allowed SID), speaking line-delimited JSON: one request per line, one reply per line (`{"ok":true,...}` or `{"ok":false,"error":"...","code":"..."}`).

Hosting (desktop launchers):

| Request | Reply |
| --- | --- |
| `{"op":"host_start","gateway_id":"gw_…","net":2,"token":"…","api_base":"https://gizlet.io","hostname":"Desk","takeover":false}` | `{"ok":true,"host":{…}}`; errors carry `code` (`net_in_use`, `already_hosting`, `busy`, `client_active`, `bad_request`, `spawn_failed`) |
| `{"op":"host_stop","gateway_id":"gw_…"}` | `{"ok":true,"stopped":true}` |
| `{"op":"hosts"}` | `{"ok":true,"hosts":[…]}` |
| `{"op":"hosts_subscribe"}` | a stream of `{"hosts":[…]}` lines, the current list first, then on every change |

Each `host_start` runs one `gizlet-lan host --supervised` child with the token in its environment. A host entry:

```json
{
  "gateway_id": "gw_…", "net": 2, "subnet": "10.199.2.0/24", "ipv4": "10.199.2.1",
  "udp_port": 51822, "status_port": 7781,
  "state": "starting | running | stopping | failed | ended",
  "code": "host_conflict | port_in_use | tun_failed | unauthorized | not_found | not_admin | network | exited | taken_over | gateway_deleted",
  "message": "…", "endpoint_id": "…", "pid": 4242
}
```

A host belongs to the IPC connection that sent `host_start` and stops when that connection closes, so a launcher keeps one connection open while it hosts (and uses another for `hosts_subscribe`). A `host_start` for a Gateway already starting or running on the same subnet returns it and hands it to the connection that asked, so a launcher that reconnects keeps its hosts once the earlier connection closes. A computer hosts LANs or is in one as a client, never both, since each would route its own `10.199.n.0/24`: `connect` is refused while a host is live, and `host_start` (`client_active`) while the client tunnel is up. `failed` and `ended` entries stay listed until `host_stop` or the next `host_start` for that Gateway. Read a running host's devices from its status page API, `GET http://127.0.0.1:<status_port>/api/status` (or `/ws` for updates).

Client mode (handhelds): `connect` (`gateway_id`, `api_base`, `token`, `hostname`, `lan_key`), `disconnect`, `status`, `ping`, `auth_sync`, `auth_clear`, and `subscribe` (a stream of status lines).

## Building

```bash
# Build the status page (desktop/server builds embed it)
cd web && pnpm install --frozen-lockfile && pnpm build && cd ..

# Build the full binary (with the status page)
cargo build --release -p gizlet-lan

# Build the minimal handheld binary (without the status page)
cargo build --release --no-default-features -p gizlet-lan

# Run workspace tests
cargo test --workspace
```

## Headless / Server / Docker

```bash
# Host one Gateway on 10.199.1.0/24 (UDP 51821, status page 127.0.0.1:7780)
gizlet-lan host --gateway-id <gateway-id> --token <api-key>

# Host a second Gateway on the same machine
gizlet-lan host --gateway-id <other-gateway-id> --net 2 --token <api-key>

# Join a Gateway as a client
gizlet-lan connect --gateway-id <gateway-id> --token <api-key>
```

Every option also reads an environment variable: `GIZLET_GATEWAY_ID`, `GIZLET_LAN_NET`, `GIZLET_TOKEN` (a personal API key works), `GIZLET_API_BASE`, `GIZLET_LAN_HOSTNAME`, `GIZLET_LAN_UDP_PORT`, `GIZLET_LAN_DASHBOARD_PORT` (0 turns the status page off), `GIZLET_LAN_PUBLIC_ADDRS`, and `GIZLET_STUN_SERVERS` (comma-separated `host:port` list, or `none` to disable STUN). Forward each Gateway's UDP port when the server has no public address of its own. To see the status page of a remote server, forward it over SSH, for example `ssh -L 7780:127.0.0.1:7780 server`.

Run one container per Gateway; see [`packaging/Dockerfile`](packaging/Dockerfile), [`packaging/gizlet-lan.service`](packaging/gizlet-lan.service), and [`packaging/io.gizlet.lan.plist`](packaging/io.gizlet.lan.plist).

Exit codes of `host`: 0 stopped, 1 could not start, 3 stopped because gizlet.io refused the heartbeat (taken over, deleted, unauthorized).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
