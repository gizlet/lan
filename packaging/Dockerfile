FROM node:24-slim AS web
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml* ./
RUN corepack enable && pnpm install --frozen-lockfile || npm install
COPY web/ ./
RUN npm run build

FROM rust:1.91-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates/ ./crates/
COPY --from=web /src/web/dist ./web/dist
RUN cargo build --release --locked -p gizlet-lan

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/gizlet-lan /usr/local/bin/gizlet-lan
EXPOSE 51821/udp
# Run one container per Gateway with --cap-add=NET_ADMIN --device=/dev/net/tun, passing
# GIZLET_GATEWAY_ID and GIZLET_TOKEN (a personal API key). It hosts 10.199.1.0/24 on UDP 51821
# unless GIZLET_LAN_NET / GIZLET_LAN_UDP_PORT say otherwise; with --network host, the status
# page is on the server's 127.0.0.1:7779+n (reach it with `ssh -L`).
ENTRYPOINT ["/usr/local/bin/gizlet-lan"]
CMD ["host"]
