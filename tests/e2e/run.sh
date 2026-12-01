#!/usr/bin/env bash
# Runs the test levels, the way a user would exercise Kestrel:
#   unit         cargo nextest (every crate)
#   smoke        tests/e2e/smoke.sh: CLI, config, start/stop, kestrel + mosquitto clients
#   integration  pytest + Paho: MQTT features one by one against a real broker
#   e2e          e2e_scenario.py: sensors, dashboard, actuators, CLI at once
#
# usage: tests/e2e/run.sh [unit|smoke|integration|e2e ...]   (default: all)
set -u
cd "$(dirname "$0")/../.."
E2E=tests/e2e
LEVELS=("$@"); [ ${#LEVELS[@]} -eq 0 ] && LEVELS=(unit smoke integration e2e)
declare -a SUMMARY
status=0

echo "== build (release)"
cargo build --release -p kestrel-mqtt -q || exit 1

if [ ! -x "$E2E/.venv/bin/python" ]; then
  echo "== python venv (paho-mqtt, pytest)"
  # Paho 2.1 uses ssl.PROTOCOL_TLSv1_2, which newer Pythons removed: prefer
  # a version it supports (override with PYTHON=...).
  PYTHON="${PYTHON:-}"
  if [ -z "$PYTHON" ]; then
    for p in python3.13 python3.12 python3.11 python3.10 python3; do
      command -v "$p" >/dev/null && { PYTHON=$p; break; }
    done
  fi
  "$PYTHON" -m venv "$E2E/.venv" && "$E2E/.venv/bin/pip" install -q -r "$E2E/requirements.txt" || exit 1
fi
PY="$E2E/.venv/bin/python"

run() {  # name, command...
  local name=$1; shift
  echo; echo "################ $name"
  local t0=$SECONDS
  if "$@"; then SUMMARY+=("PASS  $name ($((SECONDS-t0)) s)"); else SUMMARY+=("FAIL  $name ($((SECONDS-t0)) s)"); status=1; fi
}

for level in "${LEVELS[@]}"; do
  case $level in
    unit)        run unit cargo nextest run --workspace --all-features --no-fail-fast ;;
    smoke)       run smoke bash "$E2E/smoke.sh" ;;
    integration) run integration "$PY" -m pytest -q -p no:cacheprovider "$E2E" ;;
    e2e)         run e2e "$PY" "$E2E/e2e_scenario.py" ;;
    *) echo "unknown level: $level"; exit 2 ;;
  esac
done

echo; echo "################ summary"
printf '  %s\n' "${SUMMARY[@]}"
exit $status
