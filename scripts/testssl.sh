#!/usr/bin/env bash
# Scans Kestrel's TLS listener with testssl.sh (exit criterion S2): only
# TLS 1.2/1.3, no weak ciphers, forward secrecy, ALPN `mqtt`.
#
#   scripts/testssl.sh              # needs Docker; run by hand, not in CI
#   PORT=19883 scripts/testssl.sh   # another port
#   TESTSSL_IMAGE=drwetter/testssl.sh:3.2 scripts/testssl.sh
#
# It starts a broker with development credentials in a temporary state
# directory, listening on 0.0.0.0 so the testssl container can reach it
# (allow_insecure_dev_credentials, for this scan only), runs the scan, and
# stops the broker. What to look for in the report:
#   * "SSLv2/SSLv3/TLS 1/TLS 1.1  not offered", "TLS 1.2/1.3 offered";
#   * no "VULNERABLE" lines; cipher categories NULL/aNULL/EXPORT/LOW/3DES/
#     "obsoleted CBC" not offered;
#   * ALPN: mqtt. (The certificate is the self-signed dev CA's, so the
#     "chain of trust" finding is expected.)
set -euo pipefail
cd "$(dirname "$0")/.."

PORT="${PORT:-19883}"
IMAGE="${TESTSSL_IMAGE:-drwetter/testssl.sh:3.2}"
STATE="$(mktemp -d "${TMPDIR:-/tmp}/kestrel-testssl.XXXXXX")"
LOG="$STATE/broker.log"

cat >"$STATE/kestrel.toml" <<EOF
[listener]
bind = "0.0.0.0:$PORT"
[tls]
allow_insecure_dev_credentials = true
EOF

cargo build -q --release -p kestrel-mqtt
KESTREL_STATE_DIR="$STATE" target/release/kestrel broker -c "$STATE/kestrel.toml" >"$LOG" 2>&1 &
BROKER=$!
trap 'kill $BROKER 2>/dev/null; wait $BROKER 2>/dev/null; rm -rf "$STATE"' EXIT
for _ in $(seq 100); do grep -q listening "$LOG" && break; sleep 0.1; done

# Docker Desktop (macOS, Windows) reaches the host as host.docker.internal;
# on Linux the container shares the host network instead.
if [ "$(uname -s)" = "Linux" ]; then
  docker run --rm --network host "$IMAGE" --quiet --color 0 "127.0.0.1:$PORT"
else
  docker run --rm "$IMAGE" --quiet --color 0 "host.docker.internal:$PORT"
fi
