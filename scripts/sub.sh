#!/usr/bin/env bash
# Terminal 1 of the manual end-to-end test: start Kestrel and subscribe.
#
#   scripts/sub.sh                 # subscribe to test/# on 127.0.0.1:1884
#   TOPIC='sensors/#' scripts/sub.sh
#   PORT=18840 scripts/sub.sh      # another port
#
# Then run scripts/pub.sh in a second terminal. Stop with Ctrl-C: this also
# stops the broker if this script started it.
#
# What you see:
#   [broker] ...   the broker's log (one span per connection: peer, client id)
#   Client ...     mosquitto_sub's debug output (-d): every packet it sends
#                  and receives (CONNECT, CONNACK, SUBSCRIBE, SUBACK, PINGREQ...)
#   topic payload  a delivered message (-v)
#
# Phase 2: the broker accepts and acknowledges everything but does NOT route
# messages yet, so no "topic payload" lines appear. From Phase 3 on, messages
# sent with scripts/pub.sh show up here.
set -euo pipefail
cd "$(dirname "$0")/.."

HOST=127.0.0.1
PORT="${PORT:-1884}"
TOPIC="${TOPIC:-test/#}"
BROKER_LOG=""
BROKER_PID=""
TAIL_PID=""

cleanup() {
    # Stopping `tail` also ends the `sed` reading from it (see below).
    [[ -n "$TAIL_PID" ]] && kill "$TAIL_PID" 2>/dev/null || true
    if [[ -n "$BROKER_PID" ]]; then
        echo; echo "== stopping the broker we started (pid $BROKER_PID)"
        kill "$BROKER_PID" 2>/dev/null || true
        wait "$BROKER_PID" 2>/dev/null || true
    fi
    [[ -n "$BROKER_LOG" ]] && rm -f "$BROKER_LOG"
}
trap cleanup EXIT

command -v mosquitto_sub >/dev/null || { echo "mosquitto_sub not found (brew install mosquitto)"; exit 1; }

if nc -z "$HOST" "$PORT" 2>/dev/null; then
    echo "== something is already listening on $HOST:$PORT, using it"
    echo "   (if that's not Kestrel, pick another port: PORT=18840 $0)"
else
    # Random, private log file (mktemp), deleted on exit. A fixed name in /tmp
    # could be pre-created as a symlink by another user on a shared machine.
    BROKER_LOG="$(mktemp "${TMPDIR:-/tmp}/kestrel-broker.XXXXXX")"
    echo "== building and starting Kestrel on $HOST:$PORT (log: $BROKER_LOG)"
    cargo build -q --release -p kestrel-mqtt
    target/release/kestrel broker --bind "$HOST:$PORT" >>"$BROKER_LOG" 2>&1 &
    BROKER_PID=$!
    # Wait for the "listening" log line. (Probing with `nc -z` would work too,
    # but each probe is an empty connection the broker logs as ConnectionLost.)
    for _ in $(seq 50); do grep -q "listening" "$BROKER_LOG" && break; sleep 0.1; done
    grep -q "listening" "$BROKER_LOG" || { echo "broker did not start, see $BROKER_LOG"; exit 1; }
    # Show the broker log in this terminal too, prefixed, so you see both sides.
    # `> >(sed ...)` (process substitution) instead of `| sed ... &`: with a
    # pipeline, `$!` would be the PID of `sed` and `tail` would be orphaned on
    # exit. This way `$!` is `tail` itself, and `sed` ends when `tail` does.
    tail -n +1 -f "$BROKER_LOG" > >(sed -u 's/^/[broker] /') &
    TAIL_PID=$!
fi

echo "== subscribing to '$TOPIC' (QoS 1, keep-alive 5 s: watch the PINGREQ/PINGRESP)"
echo "   now run scripts/pub.sh in another terminal; Ctrl-C to stop"
echo
mosquitto_sub -V mqttv5 -h "$HOST" -p "$PORT" -i kestrel-manual-sub \
    -t "$TOPIC" -q 1 -k 5 -d -v
