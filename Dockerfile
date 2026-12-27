# syntax=docker/dockerfile:1
#
# The image of `pyled`. The `pyle` CLI is not in it: it is released as
# binaries (.github/workflows/release.yml).
#
#   docker build -t pyled .
#
# cargo-chef builds the dependencies in a layer of their own: it is reused as
# long as Cargo.lock does not change.

# Keep in step with rust-toolchain.toml (left out of the build context: the
# toolchain is the one of the base image).
ARG RUST_VERSION=1.99
ARG CHEF_VERSION=0.1.73

# The web console (docs/observability/console.md): static files, embedded in the binary.
FROM oven/bun:1-alpine AS console
WORKDIR /console
COPY console/package.json console/bun.lock ./
RUN bun install --frozen-lockfile
COPY console .
RUN bun run build

FROM rust:${RUST_VERSION}-bookworm AS chef
ARG CHEF_VERSION
# cmake: aws-lc, the crypto provider of TLS (docs/connections/post-quantum.md).
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/* \
    && cargo install cargo-chef --locked --version ${CHEF_VERSION}
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked -p pyle-proxy --recipe-path recipe.json
COPY . .
# Read by the build script of pyle-proxy.
COPY --from=console /console/dist console/dist
RUN cargo build --release --locked -p pyle-proxy

# glibc, libgcc, CA certificates, tzdata; no shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/pyled /usr/local/bin/pyled
# application.yaml is read from the working directory.
COPY deploy/application.yaml /etc/pyle/application.yaml
WORKDIR /etc/pyle
USER nonroot
# Control API, PostgreSQL, MySQL (Doris), ClickHouse HTTPS.
EXPOSE 8080 6432 6306 8443 9440
# SIGTERM: open sessions get pyle.listener.drain_timeout_secs to finish.
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/pyled", "health"]
ENTRYPOINT ["/usr/local/bin/pyled"]
