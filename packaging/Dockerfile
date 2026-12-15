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
# Run one container per Gateway with --cap-add=NET_ADMIN --device=/dev/net/tun
ENTRYPOINT ["/usr/local/bin/gizlet-lan"]
CMD ["host"]
