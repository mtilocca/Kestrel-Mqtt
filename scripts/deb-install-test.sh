#!/bin/sh
# Install test for the kestrel .deb, run INSIDE a Debian/Ubuntu container
# (ADR-070, exit criterion R3). The release workflow runs it for every
# image and architecture; by hand:
#
#   docker run --rm -v "$PWD/target/debian:/debs:ro" -v "$PWD/scripts:/s:ro" \
#     --platform linux/arm64 debian:12 sh /s/deb-install-test.sh /debs/kestrel_0.1.0-1_arm64.deb
#
# Installs the package, checks what it installed, runs the broker with a
# scratch state directory, checks it answers (`kestrel health --insecure`),
# stops it, then purges the package and checks it cleaned up.
set -eu
DEB="$1"
fail() { echo "FAIL: $*"; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq "$DEB" >/dev/null || fail "apt install"

command -v kestrel >/dev/null || fail "no kestrel on PATH"
kestrel broker version
[ -f /etc/kestrel/kestrel.toml ] || fail "no /etc/kestrel/kestrel.toml"
dpkg-query -W -f='${Conffiles}\n' kestrel | grep -q /etc/kestrel/kestrel.toml \
  || fail "kestrel.toml is not a conffile"
[ -f /usr/lib/systemd/system/kestrel.service ] || [ -f /lib/systemd/system/kestrel.service ] \
  || fail "no systemd unit"
getent passwd kestrel >/dev/null || fail "no kestrel user"
[ "$(stat -c %a /var/lib/kestrel)" = 700 ] || fail "/var/lib/kestrel not 0700"
kestrel broker check-config --config /etc/kestrel/kestrel.toml >/dev/null || fail "check-config"

# Run it as the packaged service would (as user kestrel), with a scratch state dir.
STATE=/tmp/kestrel-state
install -d -m 0700 -o kestrel -g kestrel "$STATE"
su -s /bin/sh kestrel -c "KESTREL_STATE_DIR=$STATE kestrel broker --config /etc/kestrel/kestrel.toml" \
  >/tmp/broker.log 2>&1 &
PID=$!
ok=0
for _ in $(seq 1 120); do
  if KESTREL_STATE_DIR="$STATE" kestrel health --insecure -q 2>/dev/null; then ok=1; break; fi
  sleep 0.5
done
[ "$ok" = 1 ] || { cat /tmp/broker.log; fail "broker not healthy"; }
echo "health: ok"
kill -TERM "$PID" 2>/dev/null || pkill -TERM -x kestrel || true
wait "$PID" 2>/dev/null || true

apt-get purge -y -qq kestrel >/dev/null || fail "purge"
[ ! -e /usr/bin/kestrel ] || fail "binary left after purge"
[ ! -e /etc/kestrel/kestrel.toml ] || fail "conffile left after purge"
[ ! -e /var/lib/kestrel ] || fail "state dir left after purge"
echo "deb install test: PASS"
