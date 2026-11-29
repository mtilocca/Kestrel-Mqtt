#!/usr/bin/env bash
# Terminal 2 of the manual end-to-end test: publish to Kestrel at QoS 0, 1, 2.
# Start scripts/sub.sh first (it starts the broker).
#
#   scripts/pub.sh                       # 3 messages to test/hello, QoS 0, 1, 2
#   scripts/pub.sh "my message"          # your own payload
#   QOS=2 scripts/pub.sh "only qos 2"    # a single QoS
#   TOPIC=test/kitchen PORT=18840 scripts/pub.sh
#
# Each publish runs mosquitto_pub with -d, so you see the handshake:
#   QoS 0  PUBLISH                                  (no answer, by design)
#   QoS 1  PUBLISH -> PUBACK
#   QoS 2  PUBLISH -> PUBREC -> PUBREL -> PUBCOMP
#
# Phase 2: acknowledgements carry reason code 16 (0x10, "No matching
# subscribers") because the broker doesn't route messages yet. From Phase 3
# on they reach scripts/sub.sh and the code becomes 0 (Success).
#
# Note: at QoS 1/2 mosquitto_pub prints "sending DISCONNECT" but closes the
# socket before the packet leaves, so the broker logs those clients as
# ConnectionLost. That's mosquitto_pub's behaviour (our golden captures show
# it too), not a broker bug.
set -euo pipefail

HOST=127.0.0.1
PORT="${PORT:-1884}"
TOPIC="${TOPIC:-test/hello}"
MESSAGE="${1:-hello from pub.sh}"
QOS_LEVELS="${QOS:-0 1 2}"

command -v mosquitto_pub >/dev/null || { echo "mosquitto_pub not found (brew install mosquitto)"; exit 1; }
for qos in $QOS_LEVELS; do
    echo "== QoS $qos -> '$TOPIC': \"$MESSAGE (qos $qos, $(date +%T))\""
    mosquitto_pub -V mqttv5 -h "$HOST" -p "$PORT" -i "kestrel-manual-pub-q$qos" \
        -t "$TOPIC" -q "$qos" -m "$MESSAGE (qos $qos, $(date +%T))" \
        -D publish user-property sent-by pub.sh -d || {
        echo "publish failed: is the broker running? Start scripts/sub.sh first (same PORT)."
        exit 1
    }
    echo
done
echo "== done. Check terminal 1: the broker log shows each connection."
