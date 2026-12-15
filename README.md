# gizlet-lan

Virtual LAN daemon and star-router for [Gizlet](https://gizlet.io), built on [Iroh](https://iroh.computer/) QUIC P2P/relay transport and OS TUN interfaces.

## Overview

`gizlet-lan` lets players and developers form virtual `10.199.0.0/24` networks across Gizlet handhelds, macOS, Windows, and Linux/Docker hosts:

- **Star-router data plane (`crates/lan-core`)**: one elected Host owns `10.199.0.1` and forwards IPv4 unicast (`10.199.0.2–254`), subnet broadcast (`10.199.0.255`), global broadcast (`255.255.255.255`), and multicast (`224.0.0.0/4`) over authenticated Iroh QUIC streams + datagrams.
- **Control plane authentication**: verifies `gizlet.io` / `gizlet.cc` short-lived EdDSA (`gizlet-gw+jwt`) gateway tickets against the embedded Gizlet JWKS public key.
- **Shared-gateway security**: when joining a gateway owned by another user (`shared` mode), TCP ingress to local ports `22` (SSH) and `80` (handheld web server) is dropped in the TUN ingress pipeline before packets reach the OS network stack.
- **Local IPC & embedded Dashboard (`crates/lan-daemon`, `web/`)**:
  - Unix socket (`/run/gizlet/lan.sock` on Linux, `/var/run/gizlet-lan/lan.sock` on macOS) or Windows Named Pipe (`\\.\pipe\gizlet-lan`) speaking line-delimited JSON.
  - Desktop/server builds embed a single-file React Router Dashboard served on `127.0.0.1:<port>` behind Host-header validation and one-time launch token authentication.
  - Handheld builds compile with `--no-default-features` to omit the embedded web dashboard and keep the binary small.

## Building

```bash
# Build the embedded web dashboard (desktop/server builds)
cd web && pnpm install --frozen-lockfile && pnpm build && cd ..

# Build full daemon (with embedded dashboard)
cargo build --release -p gizlet-lan

# Build minimal handheld daemon (without embedded dashboard)
cargo build --release --no-default-features -p gizlet-lan

# Run workspace tests
cargo test --workspace
```

## Headless / Server / Docker

```bash
# Run as a Gateway Host (10.199.0.1)
gizlet-lan host --gateway-id <gateway-id> --token <session-token>

# Run as a Gateway Client (10.199.0.2–254)
gizlet-lan connect --gateway-id <gateway-id> --token <session-token>
```

See [`packaging/Dockerfile`](packaging/Dockerfile), [`packaging/gizlet-lan.service`](packaging/gizlet-lan.service), and [`packaging/io.gizlet.lan.plist`](packaging/io.gizlet.lan.plist).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
