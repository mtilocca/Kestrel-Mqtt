# syntax=docker/dockerfile:1
#
# Kestrel MQTT 5 broker: a static musl binary on an empty (`scratch`) image.
#
#   docker build -f dist/Dockerfile -t kestrel .
#   docker run --rm -p 127.0.0.1:8883:8883 -v kestrel-state:/var/lib/kestrel kestrel
#   docker run --rm -v kestrel-state:/var/lib/kestrel kestrel ... (see below
#   for reading the generated admin password)
#
# TLS + authentication even here (ADR-058): with no certificate configured,
# the first start generates development credentials in the
# /var/lib/kestrel volume (dev CA, localhost certificate, user `admin` with
# a random password in /var/lib/kestrel/admin-password). Clients on the host:
#   docker cp <container>:/var/lib/kestrel/dev-ca.pem .
#   docker cp <container>:/var/lib/kestrel/admin-password .
#   mosquitto_sub -h localhost -p 8883 --cafile dev-ca.pem -u admin -P "$(cat admin-password)" -t '#'
# Production: mount a config at /etc/kestrel/kestrel.toml with
# tls.cert_file / tls.key_file and auth.password_file (and your [acl]).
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
# (`ring` compiles some C and assembly: the alpine image's gcc does it.)
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
# No .git in the context: CI passes the commit for `kestrel broker version`.
ARG KESTREL_GIT_HASH=unknown
ENV KESTREL_GIT_HASH=${KESTREL_GIT_HASH}
# Cache mounts: re-builds reuse downloaded crates and compiled dependencies.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p kestrel-mqtt \
    && cp target/release/kestrel /kestrel
# The state directory, owned by the runtime user, mode 0700: `scratch` has
# no `mkdir`, so it is prepared here and copied over. A new named volume
# starts with this owner and mode.
RUN mkdir -p /rootfs/var/lib/kestrel /rootfs/etc/kestrel \
    && chown 10001:10001 /rootfs/var/lib/kestrel \
    && chmod 0700 /rootfs/var/lib/kestrel
# The container listens on every interface (port publishing needs it), so
# development credentials there need the explicit flag (ADR-058). The dev
# CA only certifies `localhost` / loopback addresses, so this is for local
# use; replace this file for production.
RUN printf '%s\n' \
    '# Kestrel in Docker: development defaults. Mount your own file here' \
    '# (tls.cert_file, tls.key_file, auth.password_file, [acl]) for production.' \
    '[listener]' \
    'bind = "0.0.0.0:8883"' \
    '[tls]' \
    'allow_insecure_dev_credentials = true' \
    > /rootfs/etc/kestrel/kestrel.toml

# --- Stage 2: run -----------------------------------------------------------
# `scratch` = nothing at all: no shell, no package manager, no libc. The
# only files are the broker, its default config and the state directory.
FROM scratch
COPY --from=build /kestrel /kestrel
COPY --from=build /rootfs/ /
# Unprivileged numeric user (scratch has no /etc/passwd for names).
USER 10001:10001
ENV KESTREL_CONFIG=/etc/kestrel/kestrel.toml
ENV KESTREL_STATE_DIR=/var/lib/kestrel
VOLUME ["/var/lib/kestrel"]
# Behind Docker's port publishing (userland proxy, or some NAT setups) every
# client may reach the broker from the same IP (the bridge gateway), and the
# per-IP limits (32 connections, 50 new ones per 10 s) then cap the *whole*
# broker. Use host networking, or raise them with
# -e KESTREL_MAX_CONNECTIONS_PER_IP=1000 and
# -e KESTREL_MAX_CONNECTION_RATE_PER_IP=500/10s (ADR-053, ADR-066, ADR-068).
EXPOSE 8883
# `kestrel health` does a real TLS handshake and CONNECT; any CONNACK (even
# "not authorized") proves the broker is alive, so it needs no password.
# `--insecure`: a liveness check of our own process on loopback, no need to
# verify the certificate (the image has no shell or curl for anything else).
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/kestrel", "health", "--insecure", "--quiet", "--timeout", "3s"]
# SIGTERM (docker stop) = graceful shutdown: clients get DISCONNECT 0x8B,
# 5 s grace. docker stop waits 10 s by default before SIGKILL.
# SIGHUP (docker kill -s HUP) reloads certificates, passwords and the ACL.
STOPSIGNAL SIGTERM
# `docker run IMAGE` runs the broker; arguments replace CMD, so
# `docker run IMAGE broker --config /path` and `docker run IMAGE health`
# work too.
ENTRYPOINT ["/kestrel"]
CMD ["broker", "run"]
