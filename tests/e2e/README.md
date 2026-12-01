# End-to-end tests

Tests that use Kestrel the way a user does: a real `kestrel broker` process
with a config file, real clients over TCP (Eclipse Paho for Python,
Mosquitto's `mosquitto_pub`/`sub`, `kestrel pub`/`sub`), and its logs.

| Level | File | What it checks |
| --- | --- | --- |
| unit | `cargo nextest` | every crate's own tests |
| smoke | [`smoke.sh`](smoke.sh) | config check, start, health, pub/sub with `kestrel` and Mosquitto clients, mistakes (bad config, busy port, oversized message), SIGTERM |
| integration | [`test_integration.py`](test_integration.py) | MQTT features one by one: QoS 0/1/2, wildcards, retained, Wills, persistent sessions, shared subscriptions, takeover, properties, limits, MQTT 3.1.1 refused, garbage input, no payloads in logs, graceful shutdown |
| e2e | [`e2e_scenario.py`](e2e_scenario.py) | a factory gateway: 8 sensors, a dashboard that reboots mid-run, actuators taking QoS 2 commands, `kestrel sub` and a late `mosquitto_sub`; nothing lost, nothing corrupted, memory small, clean stop |

## Running

```sh
tests/e2e/run.sh                 # all levels (builds the release binary, creates .venv)
tests/e2e/run.sh smoke e2e       # some levels
make e2e                         # smoke + integration + e2e
tests/e2e/.venv/bin/python tests/e2e/e2e_scenario.py --seconds 30   # longer soak
```

Needs Python 3.10+, and optionally the Mosquitto clients (`brew install
mosquitto`, `apt install mosquitto-clients`); their checks are skipped
without them. `KESTREL_BIN` points the tests at another binary.

The broker's config in these tests is the "safe" one in
[`harness.py`](harness.py): local-only listener, tight limits, JSON logs.
Phase 6 adds TLS and authentication to it.

## In CI

[`.github/workflows/e2e.yml`](../../.github/workflows/e2e.yml) runs smoke,
integration and e2e plus `scripts/interop.sh` on every push to `main` and
every pull request (Ubuntu, Mosquitto clients from apt). Nightly and on
manual dispatch the scenario runs as a 5-minute soak. On failure the broker
logs are uploaded as a workflow artifact. Unit tests run in `ci.yml`.

## Known client quirk

Paho Python 2.1 reads a DISCONNECT's reason code only when the packet is
longer than 2 bytes, but MQTT 5 allows the 1-byte form Kestrel sends, so
Paho reports "Normal disconnection" for a takeover or a shutdown. The tests
that check reason codes read raw bytes (`raw_*` in `harness.py`).
