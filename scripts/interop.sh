#!/usr/bin/env bash
# Runs the Kestrel broker and checks it against real Eclipse Mosquitto clients.
#
#   scripts/interop.sh             # needs mosquitto_pub / mosquitto_sub on PATH
#   PORT=19999 scripts/interop.sh  # pick another port
#   ROUTING=0 scripts/interop.sh   # skip the message-delivery checks
#
# Phase 3 scope: connect, ping, keep-alive, the QoS 0/1/2 handshakes, clean
# refusals, and message delivery between clients (delivered at QoS 0):
# live messages, retained messages for late subscribers, and Wills.
# ROUTING=0 runs only the checks that work without a real router (useful
# while the router is being built).
#
# Phase 6: everything runs over TLS with authentication, like a fresh
# install (ADR-058): the broker generates development credentials in a
# temporary state directory, and the clients use its CA (--cafile) and the
# generated `admin` user (-u / -P). Message delivery needs the ACL engine
# (the dev `admin` user has the built-in admin role).
#
# Manual check with a GUI client: MQTTX (https://mqttx.app), new connection to
# localhost:<port>, MQTT version 5.0, SSL/TLS on with the CA file
# <state>/dev-ca.pem, user admin, password from <state>/admin-password.
set -uo pipefail
cd "$(dirname "$0")/.."

PORT="${PORT:-18830}"
ROUTING="${ROUTING:-1}"
# The development certificate is for `localhost` (and 127.0.0.1 / ::1).
HOST=localhost
# Template with a path: portable between macOS and Linux `mktemp`.
LOG="$(mktemp "${TMPDIR:-/tmp}/kestrel-interop.XXXXXX")"
STATE="$(mktemp -d "${TMPDIR:-/tmp}/kestrel-interop-state.XXXXXX")"
CONFIG="$STATE/kestrel.toml"
FAILED=0

# This script opens many connections in a few seconds: lift the per-IP
# connection rate limit (20/10 s by default).
cat >"$CONFIG" <<EOF
[listener]
bind = "127.0.0.1:$PORT"
[limits]
max_connection_rate_per_ip = "1000/1s"
EOF

cargo build -q -p kestrel-mqtt || exit 1
KESTREL_STATE_DIR="$STATE" KESTREL_LOG=debug target/debug/kestrel broker -c "$CONFIG" >"$LOG" 2>&1 &
BROKER=$!
trap 'kill $BROKER 2>/dev/null; wait $BROKER 2>/dev/null; rm -rf "$STATE"' EXIT

# Wait for the "listening" log line (a `nc -z` probe would show up in the
# broker log as an empty connection). The first start generates the dev
# credentials (an Argon2 hash in a debug build): allow a few seconds.
for _ in $(seq 150); do grep -q listening "$LOG" && break; sleep 0.1; done
if ! grep -q listening "$LOG"; then echo "broker did not start:"; cat "$LOG"; exit 1; fi
ADMIN_PASSWORD="$(cat "$STATE/admin-password")"
TLS=(--cafile "$STATE/dev-ca.pem" -u admin -P "$ADMIN_PASSWORD")

check() { # check NAME EXPECTED_REGEX OUTPUT
  if grep -Eq "$2" <<<"$3"; then echo "PASS  $1"; else echo "FAIL  $1"; echo "$3" | sed 's/^/      /'; FAILED=1; fi
}
check_absent() { # check_absent NAME UNEXPECTED_REGEX OUTPUT
  if grep -Eq "$2" <<<"$3"; then echo "FAIL  $1"; echo "$3" | sed 's/^/      /'; FAILED=1; else echo "PASS  $1"; fi
}
sub() { mosquitto_sub -V mqttv5 -h $HOST -p $PORT "${TLS[@]}" "$@"; }
pub() { mosquitto_pub -V mqttv5 -h $HOST -p $PORT "${TLS[@]}" "$@"; }

# --- TLS and authentication (Phase 6) ----------------------------------------

out=$(mosquitto_pub -V mqttv5 -h $HOST -p $PORT --cafile "$STATE/dev-ca.pem" -u admin -P wrong -t t -m x 2>&1)
check "wrong password refused (CONNACK 0x86)" "Bad User Name or Password" "$out"
sleep 1.1 # past the failed-login backoff for `admin` and this address
out=$(mosquitto_pub -V mqttv5 -h $HOST -p $PORT --cafile "$STATE/dev-ca.pem" -t t -m x 2>&1)
check "anonymous refused (CONNACK 0x87)" "Not authorized" "$out"
out=$(mosquitto_pub -V mqttv5 -h 127.0.0.1 -p $PORT -t t -m x 2>&1)
check "plain MQTT on the TLS port fails" "Error|error" "$out"

# --- Connection basics -------------------------------------------------------

# -k 5: ping every 5 s (mosquitto's minimum); -W 12: stop after 12 s.
out=$(sub -t sensors/# -q 1 -k 5 -W 12 -d 2>&1)
check "mosquitto_sub: CONNACK"                     "received CONNACK"        "$out"
check "mosquitto_sub: SUBACK"                      "received SUBACK"         "$out"
# Granted QoS: 0 with the Phase 3 router, 1 (as asked) with Phase 4's.
check "mosquitto_sub: SUBACK grants a QoS"         "Subscribed \(mid: 1\): [01]" "$out"
check "mosquitto_sub: keep-alive pings answered"   "received PINGRESP"       "$out"

for q in 0 1 2; do
  out=$(pub -t sensors/a -m "qos $q" -q $q -d 2>&1)
  rc=$?
  check "mosquitto_pub QoS $q: exit 0" "^0$" "$rc"
  case $q in
    1) check "mosquitto_pub QoS 1: PUBACK Success"   "received PUBACK \(Mid: [0-9]+, RC:0\)"  "$out" ;;
    2) check "mosquitto_pub QoS 2: PUBREC + PUBCOMP" "received PUBCOMP"                       "$out" ;;
  esac
done

out=$(mosquitto_pub -V mqttv311 -h $HOST -p $PORT "${TLS[@]}" -t t -m x 2>&1)
check "MQTT 3.1.1 client refused cleanly" "unacceptable protocol version|Unsupported protocol version" "$out"

# Retain Available is no longer 0, so the client keeps RETAIN (sends r1).
out=$(pub -t interop/retain-flag -m x -r -d 2>&1)
check "retained PUBLISH accepted (client sends r1)" "sending PUBLISH \(d0, q0, r1" "$out"
pub -t interop/retain-flag -r -n >/dev/null 2>&1 # delete it again (empty retained message)

out=$(sub -t '$share/g/t' -W 3 -d 2>&1)
if [ "${QOS12:-0}" = "1" ]; then
  # Phase 4 router: shared subscriptions are granted.
  check "shared subscription granted in SUBACK" "Subscribed \(mid: 1\): 0" "$out"
else
  check "shared subscription refused in SUBACK" "denied" "$out"
fi

# --- Message delivery (needs the router) -------------------------------------

if [ "$ROUTING" = "1" ]; then
  TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/kestrel-interop-sub.XXXXXX")"

  # Live delivery: one subscriber (QoS 0 subscription, so everything is
  # delivered at QoS 0), three publishes at QoS 0/1/2. -C 3: exit after 3.
  sub -t interop/live/# -C 3 -W 8 -v >"$TMP_OUT" 2>&1 &
  SUB=$!
  sleep 0.5
  for q in 0 1 2; do pub -t interop/live/a -m "hello qos $q" -q $q >/dev/null 2>&1; done
  wait $SUB
  out=$(cat "$TMP_OUT")
  check "delivery: QoS 0 publish reaches the subscriber" "interop/live/a hello qos 0" "$out"
  check "delivery: QoS 1 publish reaches the subscriber" "interop/live/a hello qos 1" "$out"
  check "delivery: QoS 2 publish reaches the subscriber" "interop/live/a hello qos 2" "$out"

  # Phase 4: QoS 1/2 delivery and persistent sessions. They need the
  # Phase 4 router (sessions, QoS-aware grants): QOS12=1 scripts/interop.sh.
  if [ "${QOS12:-0}" = "1" ]; then
    sub -t interop/q/# -q 2 -C 2 -W 8 -d >"$TMP_OUT" 2>&1 &
    SUB=$!
    sleep 0.5
    pub -t interop/q/a -m one -q 1 >/dev/null 2>&1
    pub -t interop/q/b -m two -q 2 >/dev/null 2>&1
    wait $SUB
    out=$(cat "$TMP_OUT")
    check "QoS 1 delivered at QoS 1" "received PUBLISH \(d0, q1" "$out"
    check "QoS 2 delivered at QoS 2" "received PUBLISH \(d0, q2" "$out"
    check "QoS 2 handshake completed by the subscriber" "sending PUBCOMP" "$out"

    # Persistent session: subscribe, go away, a message arrives, come back.
    sub -i kestrel-interop-offline -c -x 600 -t interop/off/# -q 1 -W 1 >/dev/null 2>&1
    pub -t interop/off/a -m queued -q 1 >/dev/null 2>&1
    out=$(sub -i kestrel-interop-offline -c -x 600 -t interop/off/# -q 1 -C 1 -W 5 -v 2>&1)
    check "offline QoS 1 message delivered on resume" "interop/off/a queued" "$out"
    # End the session (clean start, expiry 0) so reruns start fresh.
    sub -i kestrel-interop-offline -t interop/none -W 1 >/dev/null 2>&1
  else
    echo "SKIP  QoS 1/2 delivery and persistent session checks (QOS12=1 after the Phase 4 merge)"
  fi

  # Retained message for a subscriber that arrives later.
  pub -t interop/retained -m kept -r >/dev/null 2>&1
  out=$(sub -t interop/retained -C 1 -W 3 -v 2>&1)
  check "retained message delivered to a late subscriber" "interop/retained kept" "$out"
  pub -t interop/retained -r -n >/dev/null 2>&1 # clean up

  # Will published when the client is killed without a DISCONNECT.
  # The victim runs mosquitto_sub directly, not through the `sub` function:
  # `sub ... &` forks a subshell, so `$!` would be the subshell's PID and the
  # kill would miss the real client (which then never triggers its Will).
  sub -t interop/will/# -C 1 -W 6 -v >"$TMP_OUT" 2>&1 &
  WATCH=$!
  sleep 0.5
  mosquitto_sub -V mqttv5 -h $HOST -p $PORT "${TLS[@]}" -t interop/x --will-topic interop/will/killed --will-payload bye -W 30 >/dev/null 2>&1 &
  VICTIM=$!
  sleep 0.5
  kill -9 $VICTIM 2>/dev/null
  wait $WATCH
  check "Will published when a client is killed (SIGKILL)" "interop/will/killed bye" "$(cat "$TMP_OUT")"

  # mosquitto_sub on Ctrl-C (SIGINT) sends DISCONNECT 0x04 "with Will
  # Message": the Will must be published.
  sub -t interop/will/# -C 1 -W 6 -v >"$TMP_OUT" 2>&1 &
  WATCH=$!
  sleep 0.5
  mosquitto_sub -V mqttv5 -h $HOST -p $PORT "${TLS[@]}" -t interop/x --will-topic interop/will/ctrl-c --will-payload bye -W 30 >/dev/null 2>&1 &
  VICTIM=$!
  sleep 0.5
  kill -INT $VICTIM 2>/dev/null
  wait $WATCH
  check "Will published on DISCONNECT 0x04 (mosquitto_sub Ctrl-C)" "interop/will/ctrl-c bye" "$(cat "$TMP_OUT")"

  # A normal DISCONNECT (0x00, what mosquitto_pub sends at QoS 0) deletes
  # the Will: nothing may arrive within 3 s.
  sub -t interop/will/# -C 1 -W 3 -v >"$TMP_OUT" 2>&1 &
  WATCH=$!
  sleep 0.5
  pub -t interop/x -m x --will-topic interop/will/normal --will-payload bye >/dev/null 2>&1
  wait $WATCH
  check_absent "Will NOT published after a normal DISCONNECT" "interop/will/normal" "$(cat "$TMP_OUT")"

  rm -f "$TMP_OUT"
else
  echo "SKIP  message delivery checks (ROUTING=0)"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  rm -f "$LOG"
  echo "All checks passed."
else
  echo "Some checks failed. Broker log kept at: $LOG"
fi
exit $FAILED
