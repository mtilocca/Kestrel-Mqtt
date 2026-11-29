#!/usr/bin/env bash
# Runs the Kestrel broker and checks it against real Eclipse Mosquitto clients.
#
#   scripts/interop.sh            # needs mosquitto_pub / mosquitto_sub on PATH
#   PORT=19999 scripts/interop.sh # pick another port
#
# Phase 2 scope: connect, ping, keep-alive, stubbed SUBACK/PUBACK/PUBREC/PUBCOMP,
# and clean refusals. Message delivery between clients arrives in Phase 3.
#
# Manual check with a GUI client: MQTTX (https://mqttx.app), new connection to
# 127.0.0.1:<port>, MQTT version 5.0. Connect, subscribe and ping should work;
# "Retain" / shared subscriptions are reported as unsupported.
set -uo pipefail
cd "$(dirname "$0")/.."

PORT="${PORT:-18830}"
HOST=127.0.0.1
# Template with a path: portable between macOS and Linux `mktemp`.
LOG="$(mktemp "${TMPDIR:-/tmp}/kestrel-interop.XXXXXX")"
FAILED=0

cargo build -q -p kestrel-broker || exit 1
KESTREL_LOG=debug target/debug/kestrel-broker "$HOST:$PORT" >"$LOG" 2>&1 &
BROKER=$!
trap 'kill $BROKER 2>/dev/null; wait $BROKER 2>/dev/null' EXIT

# Wait until the port accepts connections (`nc -z` connects without sending data).
for _ in $(seq 50); do nc -z $HOST $PORT 2>/dev/null && break; sleep 0.1; done

check() { # check NAME EXPECTED_REGEX OUTPUT
  if grep -Eq "$2" <<<"$3"; then echo "PASS  $1"; else echo "FAIL  $1"; echo "$3" | sed 's/^/      /'; FAILED=1; fi
}

# -k 5: ping every 5 s (mosquitto's minimum); -W 12: stop after 12 s.
out=$(mosquitto_sub -V mqttv5 -h $HOST -p $PORT -t sensors/# -k 5 -W 12 -d 2>&1)
check "mosquitto_sub: CONNACK"                     "received CONNACK"   "$out"
check "mosquitto_sub: SUBACK"                      "received SUBACK"    "$out"
check "mosquitto_sub: keep-alive pings answered"   "received PINGRESP"  "$out"

for q in 0 1 2; do
  out=$(mosquitto_pub -V mqttv5 -h $HOST -p $PORT -t sensors/a -m "qos $q" -q $q -d 2>&1)
  rc=$?
  check "mosquitto_pub QoS $q: exit 0" "^0$" "$rc"
  case $q in
    1) check "mosquitto_pub QoS 1: PUBACK"           "received PUBACK"  "$out" ;;
    2) check "mosquitto_pub QoS 2: PUBREC + PUBCOMP" "received PUBCOMP" "$out" ;;
  esac
done

out=$(mosquitto_pub -V mqttv311 -h $HOST -p $PORT -t t -m x 2>&1)
check "MQTT 3.1.1 client refused cleanly" "unacceptable protocol version|Unsupported protocol version" "$out"

# CONNACK says Retain Available = 0, so a well-behaved client clears RETAIN
# itself (sends r0). The broker-side 0x9A refusal is covered by unit tests.
out=$(mosquitto_pub -V mqttv5 -h $HOST -p $PORT -t t -m x -r -d 2>&1)
check "client honours Retain Available = 0 (sends r0)" "sending PUBLISH \\(d0, q0, r0" "$out"

out=$(mosquitto_sub -V mqttv5 -h $HOST -p $PORT -t '$share/g/t' -W 3 2>&1)
check "shared subscription refused in SUBACK" "denied" "$out"

echo
if [ "$FAILED" -eq 0 ]; then
  rm -f "$LOG"
  echo "All checks passed."
else
  echo "Some checks failed. Broker log kept at: $LOG"
fi
exit $FAILED
