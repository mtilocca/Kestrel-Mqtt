#!/usr/bin/env bash
# Smoke test: what a user does in the first ten minutes, in a terminal.
#
#   A. first run, no config: TLS + login with generated dev credentials,
#      `kestrel pub/sub` find them by themselves, Mosquitto with --cafile.
#   B. a real deployment: own CA and server certificate (openssl), users from
#      `kestrel admin passwd`, ACL roles; then what must be refused
#      (anonymous, wrong password, plain TCP, someone else's topic, a
#      world-readable key), a SIGHUP reload, mistakes, and SIGTERM.
#
# usage: tests/e2e/smoke.sh            (needs target/release/kestrel, openssl)
# Exit 0 if every check passed.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
K="${KESTREL_BIN:-$REPO/target/release/kestrel}"
# A template with a path works with both macOS and GNU (Linux) mktemp.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kestrel-smoke.XXXXXX")"
freeport() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
BROKER_PID=""
pass=0; fail=0

ok()   { echo "  ok    $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got [$2] want [$3]"; fi; }
refused() { if [ "$2" -ne 0 ]; then ok "$1"; else bad "$1: it was accepted"; fi; }
stop_broker() { [ -n "$BROKER_PID" ] && kill -TERM "$BROKER_PID" 2>/dev/null && wait "$BROKER_PID"; local rc=$?; BROKER_PID=""; return $rc; }
cleanup() { [ -n "$BROKER_PID" ] && kill "$BROKER_PID" 2>/dev/null; if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK"; else rm -rf "$WORK"; fi; }
trap cleanup EXIT
wait_healthy() {  # address, extra health flags...
  local a=$1; shift
  for _ in $(seq 50); do "$K" health -a "$a" --timeout 1s -q "$@" && return 0; sleep 0.1; done
  return 1
}

[ -x "$K" ] || { echo "no $K: run 'cargo build --release -p kestrel-mqtt'"; exit 2; }
command -v openssl >/dev/null || { echo "openssl is needed"; exit 2; }
HAVE_MOSQ=1; command -v mosquitto_pub >/dev/null || HAVE_MOSQ=0
# Never touch the user's real state directory (~/.local/state/kestrel).
export KESTREL_STATE_DIR="$WORK/dev-state"

echo "== 0. configuration checks"
"$K" broker version >/dev/null; check "kestrel broker version" "$?" "0"
printf '[limits]\nmax_connections = 0\n' > "$WORK/zero.toml"
"$K" broker check-config -c "$WORK/zero.toml" >/dev/null 2>&1; check "unbounded value (0 connections) refused, exit 2" "$?" "2"
printf '[limits]\nmax_conections = 5\n' > "$WORK/typo.toml"
"$K" broker check-config -c "$WORK/typo.toml" >/dev/null 2>"$WORK/err"; check "typo in a key refused, exit 2" "$?" "2"
grep -qE "line 2|2:" "$WORK/err"; check "error names the line" "$?" "0"

echo "== A. first run, no config (development credentials)"
PA=$(freeport); A="127.0.0.1:$PA"
KESTREL_CONFIG=/dev/null "$K" broker --bind "$A" 2>"$WORK/dev.log" &
BROKER_PID=$!
wait_healthy "$A"; check "broker up; kestrel health finds the dev CA by itself" "$?" "0"
for f in dev-ca.pem passwd admin-password; do [ -f "$KESTREL_STATE_DIR/$f" ] || bad "missing $f"; done
check "admin-password is private (0600)" "$(stat -c %a "$KESTREL_STATE_DIR/admin-password" 2>/dev/null || stat -f %Lp "$KESTREL_STATE_DIR/admin-password")" "600"
if grep -qF "$(cat "$KESTREL_STATE_DIR/admin-password")" "$WORK/dev.log"; then bad "generated password found in the log"; else ok "generated password not in the log"; fi
H="-H 127.0.0.1 -p $PA"
"$K" sub $H -t 'home/#' -v -C 3 -W 5 > "$WORK/sub.out" & SP=$!
sleep 0.5
"$K" pub $H -t home/kitchen/temp -m 21.5
"$K" pub $H -t home/garage/door -m open -q 1
"$K" pub $H -t home/garden/rain -m 0 -q 2
wait $SP; check "kestrel sub/pub over TLS with no flags (QoS 0/1/2)" "$(tr '\n' '|' < "$WORK/sub.out")" "home/kitchen/temp 21.5|home/garage/door open|home/garden/rain 0|"
if [ "$HAVE_MOSQ" = 1 ]; then
  M="-V mqttv5 -h 127.0.0.1 -p $PA --cafile $KESTREL_STATE_DIR/dev-ca.pem"
  mosquitto_pub $M -u admin -P "$(cat "$KESTREL_STATE_DIR/admin-password")" -t home/x -m y -q 1
  check "mosquitto_pub with --cafile and the admin password" "$?" "0"
  mosquitto_pub $M -t home/x -m y -q 1 2>/dev/null; refused "mosquitto_pub without a password refused" $?
  mosquitto_pub -V mqttv5 -h 127.0.0.1 -p "$PA" -t home/x -m y 2>/dev/null; refused "plain TCP to the TLS port refused" $?
fi
stop_broker; check "SIGTERM: exit 0" "$?" "0"

echo "== B. a real deployment: own certificates, users, ACLs"
D="$WORK/etc"; mkdir -p "$D"
# A private CA and a server certificate for localhost, as an operator would make them.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj "/CN=Smoke Test CA" -keyout "$D/ca-key.pem" -out "$D/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
  -keyout "$D/server-key.pem" -out "$D/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$D/ext.cnf"
openssl x509 -req -in "$D/server.csr" -CA "$D/ca.pem" -CAkey "$D/ca-key.pem" -CAcreateserial \
  -days 30 -extfile "$D/ext.cnf" -out "$D/server.pem" 2>/dev/null
chmod 600 "$D/server-key.pem"
for u in sensor-1:pw-sensor-1 sensor-2:pw-sensor-2 dashboard:pw-dashboard; do
  printf '%s\n' "${u#*:}" | "$K" admin passwd add "${u%%:*}" --password-stdin -f "$D/passwd" >/dev/null 2>&1
done
check "3 users added with kestrel admin passwd" "$(grep -c '^[a-z].*:\$argon2id\$' "$D/passwd")" "3"
PB=$(freeport); B="127.0.0.1:$PB"
cat > "$D/kestrel.toml" <<EOF
state_dir = "$WORK/state"
[listener]
bind = "$B"
[tls]
cert_file = "$D/server.pem"
key_file = "$D/server-key.pem"
[auth]
password_file = "$D/passwd"
[limits]
max_connections = 50
max_packet_size = "64KiB"
# This script opens many short connections from 127.0.0.1 in a few seconds;
# the default (20 per 10 s per address) would refuse some of them.
max_connection_rate_per_ip = "200/10s"
[log]
format = "json"
[[acl.role]]
name = "sensor"
rules = [{ allow = "write", topic = "sensors/%u/#" }]
[[acl.role]]
name = "viewer"
rules = [{ allow = "read", topic = "sensors/#" }]
[[acl.user]]
name = "sensor-1"
roles = ["sensor"]
[[acl.user]]
name = "sensor-2"
roles = ["sensor"]
[[acl.user]]
name = "dashboard"
roles = ["viewer"]
EOF
"$K" broker check-config -c "$D/kestrel.toml" > "$WORK/effective.toml"; check "check-config accepts the deployment" "$?" "0"
chmod 644 "$D/server-key.pem"
"$K" broker -c "$D/kestrel.toml" 2>"$WORK/keyperm" ; refused "world-readable private key: broker refuses to start" $?
chmod 600 "$D/server-key.pem"

"$K" broker -c "$D/kestrel.toml" 2>"$WORK/broker.log" &
BROKER_PID=$!
CA="--cafile $D/ca.pem"
wait_healthy "$B" $CA; check "broker up with our own certificate (health --cafile)" "$?" "0"
H="-H localhost -p $PB $CA"
"$K" sub $H -u dashboard -P pw-dashboard -t 'sensors/#' -v -C 2 -W 5 > "$WORK/dash.out" & SP=$!
sleep 0.5
"$K" pub $H -u sensor-1 -P pw-sensor-1 -t sensors/sensor-1/temp -m SECRET-20.5 -q 1; check "sensor-1 publishes its own topic" "$?" "0"
"$K" pub $H -u sensor-1 -P pw-sensor-1 -t sensors/sensor-2/temp -m FORGED -q 1 2>/dev/null; refused "sensor-1 refused on sensor-2's topic (PUBACK 0x87)" $?
"$K" pub $H -u dashboard -P pw-dashboard -t sensors/sensor-1/temp -m FORGED -q 1 2>/dev/null; refused "dashboard (read-only) refused to publish" $?
"$K" pub $H -u sensor-2 -P pw-sensor-2 -t sensors/sensor-2/temp -m 19.0 -q 1
wait $SP; check "dashboard got exactly the two genuine readings" "$(tr '\n' '|' < "$WORK/dash.out")" "sensors/sensor-1/temp SECRET-20.5|sensors/sensor-2/temp 19.0|"
"$K" sub $H -u sensor-1 -P pw-sensor-1 -t 'sensors/#' -C 1 -W 2 >/dev/null 2>&1; refused "sensor-1 can't read everyone's data (SUBACK 0x87)" $?
"$K" pub $H -t sensors/x -m y 2>/dev/null; refused "anonymous refused" $?
"$K" pub -H 127.0.0.1 -p "$PB" --no-tls -t sensors/x -m y 2>/dev/null; refused "plain TCP refused" $?
"$K" pub -H 127.0.0.1 -p "$PB" -u dashboard -P pw-dashboard -t x -m y 2>/dev/null; refused "an untrusted CA (no --cafile) refused by the client" $?
if [ "$HAVE_MOSQ" = 1 ]; then
  mosquitto_sub -V mqttv5 -h localhost -p "$PB" --cafile "$D/ca.pem" -u dashboard -P pw-dashboard -t 'sensors/#' -C 1 -W 5 > "$WORK/mosq.out" & MP=$!
  sleep 0.5
  mosquitto_pub -V mqttv5 -h localhost -p "$PB" --cafile "$D/ca.pem" -u sensor-2 -P pw-sensor-2 -t sensors/sensor-2/hum -m 55 -q 1
  wait $MP; check "Mosquitto clients over TLS with passwords" "$(cat "$WORK/mosq.out")" "55"
fi

echo "== B2. change users without a restart (SIGHUP)"
printf 'pw-sensor-3\n' | "$K" admin passwd add sensor-3 --password-stdin -f "$D/passwd" >/dev/null 2>&1
printf '[[acl.user]]\nname = "sensor-3"\nroles = ["sensor"]\n' >> "$D/kestrel.toml"
kill -HUP "$BROKER_PID"; sleep 1
"$K" pub $H -u sensor-3 -P pw-sensor-3 -t sensors/sensor-3/temp -m 18 -q 1; check "new user works after SIGHUP" "$?" "0"
echo 'this is = not valid toml [' >> "$D/kestrel.toml"
kill -HUP "$BROKER_PID"; sleep 1
"$K" pub $H -u sensor-3 -P pw-sensor-3 -t sensors/sensor-3/temp -m 18 -q 1; check "broken config on SIGHUP: old config kept, still serving" "$?" "0"
grep -q '"ERROR"' "$WORK/broker.log"; check "broken reload logged as ERROR" "$?" "0"

echo "== C. mistakes"
"$K" broker -c "$D/kestrel.toml" >/dev/null 2>&1; check "a broken config file is refused (exit 2)" "$?" "2"
head -c 70000 /dev/zero | tr '\0' x > "$WORK/big"
"$K" pub $H -u sensor-1 -P pw-sensor-1 -t sensors/sensor-1/big -f "$WORK/big" 2>/dev/null; refused "70 KB message over the 64 KiB limit" $?
"$K" health -a "$B" $CA -q; check "broker still healthy" "$?" "0"
# Fixed strings (-F): as a pattern, "20.5" would also match timestamps like 10:20:53.
if grep -qF -e SECRET-20.5 -e FORGED -e pw-sensor -e pw-dashboard "$WORK/broker.log"; then bad "payload or password in the log"; else ok "no payloads or passwords in the log"; fi
# Last: a wrong password puts this address into a short backoff.
"$K" pub $H -u sensor-1 -P wrong -t sensors/sensor-1/x -m y 2>/dev/null; refused "wrong password refused" $?

echo "== D. stop (SIGTERM, like systemd stop)"
sleep 2.5   # past the failed-login backoff
"$K" sub $H -u dashboard -P pw-dashboard -t sensors/never -W 30 >/dev/null 2>"$WORK/substop" & SP=$!
sleep 0.5
stop_broker; check "broker exits 0 on SIGTERM" "$?" "0"
wait $SP
grep -qi "shutting" "$WORK/substop"; check "connected subscriber told 'server shutting down'" "$?" "0"

echo
echo "smoke: $pass passed, $fail failed"
[ "$fail" = 0 ]
