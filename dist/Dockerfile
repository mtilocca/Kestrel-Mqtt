# syntax=docker/dockerfile:1
#
# Kestrel MQTT 5 broker: a static musl binary on an empty (`scratch`) image.
#
#   docker build -f dist/Dockerfile -t kestrel .
#   docker run --rm -p 1884:1884 kestrel
#
# Build from the repository root (the context needs the workspace).
# `dist/Dockerfile.dockerignore` keeps target/, .git and the toolchain file
# out of the context.
#
# Not published anywhere until 0.1.0 (ADR-045); CI only builds it.

# --- Stage 1: build ---------------------------------------------------------
# Alpine's Rust targets musl: the binary is fully static (no libc to ship).
ARG RUST_VERSION=1.100
FROM rust:${RUST_VERSION}-alpine AS build
# musl-dev: the C runtime objects the linker needs, even for pure Rust.
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
# No .git in the context: CI passes the commit for `kestrel broker version`.
ARG KESTREL_GIT_HASH=unknown
ENV KESTREL_GIT_HASH=${KESTREL_GIT_HASH}
# Cache mounts: re-builds reuse downloaded crates and compiled dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p kestrel-cli \
    && cp target/release/kestrel /kestrel

# --- Stage 2: run -----------------------------------------------------------
# `scratch` = nothing at all: no shell, no package manager, no libc. The
# only file is the broker. Smallest attack surface (and size) possible.
FROM scratch
COPY --from=build /kestrel /kestrel
# Unprivileged numeric user (scratch has no /etc/passwd for names).
USER 10001:10001
# Containers reach the broker through a published port: listen on every
# interface. No config file in the image: built-in defaults + KESTREL_*
# environment, or mount one and set KESTREL_CONFIG=/path/kestrel.toml.
ENV KESTREL_BIND=0.0.0.0:1884
# Behind Docker's port publishing (userland proxy, or some NAT setups) every
# client may reach the broker from the same IP (the bridge gateway), and the
# per-IP limit (default 32) then caps the *whole* broker. Use host
# networking, or raise it: -e KESTREL_MAX_CONNECTIONS_PER_IP=1000 (ADR-053).
EXPOSE 1884
# `kestrel health` does a real CONNECT/CONNACK (the image has no shell or
# curl for anything else). It reads KESTREL_BIND, mapping 0.0.0.0 to
# 127.0.0.1.
# Kestrel is ready in well under a second, so a short start period with a
# fast interval reports "healthy" quickly. (`--start-interval` would be
# better but needs Docker Engine 25+.)
HEALTHCHECK --interval=10s --timeout=5s --start-period=2s --retries=3 \
    CMD ["/kestrel", "health", "--quiet", "--timeout", "3s"]
# SIGTERM (docker stop) = graceful shutdown: clients get DISCONNECT 0x8B,
# 5 s grace. docker stop waits 10 s by default before SIGKILL.
STOPSIGNAL SIGTERM
ENTRYPOINT ["/kestrel", "broker"]
CMD ["run"]
