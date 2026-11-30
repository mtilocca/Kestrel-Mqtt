#!/usr/bin/env bash
# Smoke test: what a user does in the first ten minutes, in a terminal.
#   write a config -> check it -> start the broker -> health check ->
#   publish/subscribe with `kestrel` and with Mosquitto's clients ->
#   make mistakes (bad config, busy port) -> stop it with SIGTERM.
#
# usage: tests/e2e/smoke.sh            (needs target/release/kestrel)
# Exit 0 if every check passed.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
K="${KESTREL_BIN:-$REPO/target/release/kestrel}"
# A template with a path works with both macOS and GNU (Linux) mktemp.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kestrel-smoke.XXXXXX")"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
ADDR="127.0.0.1:$PORT"
BROKER_PID=""
pass=0; fail=0

ok()   { echo "  ok    $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got [$2] want [$3]"; fi; }
cleanup() { [ -n "$BROKER_PID" ] && kill "$BROKER_PID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

[ -x "$K" ] || { echo "no $K: run 'cargo build --release -p kestrel-cli'"; exit 2; }
HAVE_MOSQ=1; command -v mosquitto_pub >/dev/null || HAVE_MOSQ=0

echo "== 1. configuration"
cat > "$WORK/kestrel.toml" <<EOF
# A cautious setup for a small gateway: local only, tight limits.
[listener]
bind = "$ADDR"
[limits]
max_connections = 50
max_packet_size = "64KiB"
max_subscriptions_per_client = 20
[memory]
memory_target = "128MiB"
outbox_budget = "8MiB"
[log]
format = "json"
EOF
"$K" broker version >/dev/null; check "kestrel broker version" "$?" "0"
"$K" broker check-config -c "$WORK/kestrel.toml" > "$WORK/effective.toml"; check "check-config accepts it" "$?" "0"
grep -q "max_connections = 50" "$WORK/effective.toml"; check "check-config shows our value" "$?" "0"
grep -q "memory budgets add up to" "$WORK/effective.toml"; check "check-config prints the memory total" "$?" "0"

printf '[limits]\nmax_connections = 0\n' > "$WORK/zero.toml"
"$K" broker check-config -c "$WORK/zero.toml" >/dev/null 2>"$WORK/err"; rc=$?
check "unbounded value (0 connections) refused, exit 2" "$rc" "2"
printf '[limits]\nmax_conections = 5\n' > "$WORK/typo.toml"
"$K" broker check-config -c "$WORK/typo.toml" >/dev/null 2>"$WORK/err"; rc=$?
check "typo in a key refused, exit 2" "$rc" "2"
grep -qE "line 2|2:" "$WORK/err"; check "error names the line" "$?" "0"

echo "== 2. start"
"$K" broker -c "$WORK/kestrel.toml" 2>"$WORK/broker.log" &
BROKER_PID=$!
for _ in $(seq 50); do "$K" health -a "$ADDR" --timeout 1s -q && break; sleep 0.1; done
"$K" health -a "$ADDR" -q; check "kestrel health (as Docker/systemd would)" "$?" "0"
grep -q '"Kestrel broker listening"' "$WORK/broker.log"; check "JSON log says listening" "$?" "0"

echo "== 3. publish / subscribe with kestrel"
H="-H 127.0.0.1 -p $PORT"
"$K" sub $H -t 'home/#' -v -C 3 -W 5 > "$WORK/sub.out" & SP=$!
sleep 0.4
"$K" pub $H -t home/kitchen/temp -m 21.5
"$K" pub $H -t home/garage/door -m open -q 1
"$K" pub $H -t home/garden/rain -m 0 -q 2
wait $SP; check "kestrel sub got QoS 0/1/2 (exit 0)" "$?" "0"
check "kestrel sub output" "$(tr '\n' '|' < "$WORK/sub.out")" "home/kitchen/temp 21.5|home/garage/door open|home/garden/rain 0|"

"$K" pub $H -t home/status -m online -r -q 1
check "retained message to a late subscriber" "$("$K" sub $H -t home/status -C 1 -W 3)" "online"

if [ "$HAVE_MOSQ" = 1 ]; then
  echo "== 4. Mosquitto's clients against Kestrel"
  mosquitto_sub -V mqttv5 -h 127.0.0.1 -p "$PORT" -t 'mixed/#' -C 2 -W 5 -v > "$WORK/mosq.out" & MP=$!
  sleep 0.4
  mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$PORT" -t mixed/a -m from-mosquitto -q 1
  "$K" pub $H -t mixed/b -m from-kestrel -q 1
  wait $MP
  check "mosquitto_sub sees both publishers" "$(tr '\n' '|' < "$WORK/mosq.out")" "mixed/a from-mosquitto|mixed/b from-kestrel|"
  mosquitto_pub -V mqttv311 -h 127.0.0.1 -p "$PORT" -t x -m y 2>/dev/null
  [ $? -ne 0 ]; check "MQTT 3.1.1 client refused" "$?" "0"
else
  echo "== 4. (skipped: mosquitto clients not installed)"
fi

echo "== 5. mistakes"
"$K" broker -c "$WORK/kestrel.toml" 2>/dev/null; check "second broker on a busy port exits 1" "$?" "1"
head -c 70000 /dev/zero | tr '\0' x > "$WORK/big"
"$K" pub $H -t home/big -f "$WORK/big" 2>/dev/null; rc=$?
[ "$rc" -ne 0 ]; check "70 KB message over the 64 KiB limit fails" "$?" "0"
"$K" health -a "$ADDR" -q; check "broker still healthy afterwards" "$?" "0"
if grep -q "21.5\|from-mosquitto" "$WORK/broker.log"; then bad "payload found in the log"; else ok "no payloads in the log"; fi

echo "== 6. stop (SIGTERM, like systemd stop)"
"$K" sub $H -t never -W 30 >/dev/null 2>"$WORK/substop" & SP=$!
sleep 0.3
kill -TERM "$BROKER_PID"; wait "$BROKER_PID"; check "broker exits 0 on SIGTERM" "$?" "0"
BROKER_PID=""
wait $SP
grep -qi "shutting" "$WORK/substop"; check "connected subscriber told 'server shutting down'" "$?" "0"
grep -q '"Kestrel stopped"' "$WORK/broker.log"; check "log says stopped" "$?" "0"

echo
echo "smoke: $pass passed, $fail failed"
[ "$fail" = 0 ]
