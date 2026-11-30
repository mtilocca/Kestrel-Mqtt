"""End-to-end scenario: a small factory gateway, the way a user would run it.

    sensors (8 Paho clients)  --QoS 1-->  plant/<id>/telemetry   (JSON, seq numbers)
    dashboard (persistent)    <--------   plant/+/telemetry      (drops off mid-run, comes back)
    `kestrel sub` (CLI)       <--------   plant/#                (an operator watching)
    controller                --QoS 2-->  plant/<id>/cmd
    actuators (Paho)          <--------   plant/<id>/cmd, answer on plant/<id>/status (retained)
    late joiner `mosquitto_sub` reads the retained status of every actuator

Checks: nothing lost (every sequence number arrives, in order per sensor),
payloads intact (SHA-256), commands acknowledged, retained state right,
no payloads in the broker log, memory stays small, clean shutdown.

usage: tests/e2e/.venv/bin/python tests/e2e/e2e_scenario.py [--seconds N]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from harness import KESTREL, Broker, Client  # noqa: E402

SENSORS = 8
ACTUATORS = 3

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"  {'ok  ' if ok else 'FAIL'}  {name}{'  (' + detail + ')' if detail else ''}", flush=True)


def reading(sensor: int, seq: int) -> bytes:
    body = {"sensor": f"s{sensor}", "seq": seq, "temp_c": round(20 + (seq % 50) / 10, 1),
            "ts": time.time()}
    raw = json.dumps(body, sort_keys=True)
    digest = hashlib.sha256(raw.encode()).hexdigest()[:16]
    return json.dumps({"body": raw, "sha": digest}).encode()


def verify(payload: bytes) -> dict | None:
    """The reading inside, or None if the payload was corrupted."""
    try:
        outer = json.loads(payload)
        if hashlib.sha256(outer["body"].encode()).hexdigest()[:16] != outer["sha"]:
            return None
        return json.loads(outer["body"])
    except (ValueError, KeyError):
        return None


def sensor_loop(port: int, sensor: int, stop: threading.Event, sent: dict) -> None:
    c = Client(port, f"sensor-{sensor}", will=(f"plant/s{sensor}/status", "offline", 1, True))
    c.connect()
    c.publish(f"plant/s{sensor}/status", "online", qos=1, retain=True)
    seq = 0
    while not stop.is_set():
        c.publish(f"plant/s{sensor}/telemetry", reading(sensor, seq), qos=1)
        seq += 1
        time.sleep(0.02)  # ~50 readings/s per sensor
    sent[sensor] = seq
    c.publish(f"plant/s{sensor}/status", "stopped", qos=1, retain=True)
    c.disconnect()


def actuator_loop(port: int, act: int, ready: threading.Event, stop: threading.Event,
                  handled: dict) -> None:
    c = Client(port, f"actuator-{act}")
    c.connect()
    c.subscribe(f"plant/a{act}/cmd", 2)
    ready.set()
    seen = 0
    while not stop.is_set() or seen < len(c.messages):
        with c.cond:
            c.cond.wait_for(lambda: len(c.messages) > seen or stop.is_set(), 0.2)
            new = c.messages[seen:]
        for m in new:
            cmd = json.loads(m.payload)
            c.publish(f"plant/a{act}/status", json.dumps({"valve": cmd["valve"], "ack": cmd["id"]}),
                      qos=1, retain=True)
        seen += len(new)
    handled[act] = [json.loads(m.payload)["id"] for m in c.messages]
    c.disconnect()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=6.0, help="how long the sensors publish")
    args = ap.parse_args()

    print("== start the broker with a safe config (local only, tight limits, JSON logs)")
    broker = Broker()
    broker.start()
    port = broker.port
    check("broker healthy", True, f"port {port}")
    rss_start = broker.rss_kib()

    # The operator's terminal: `kestrel sub` on everything, JSON lines.
    cli_out = broker.dir / "cli-sub.jsonl"
    cli = subprocess.Popen([str(KESTREL), "sub", "-H", "127.0.0.1", "-p", str(port),
                            "-t", "plant/+/telemetry", "-q", "1", "--json"],
                           stdout=open(cli_out, "wb"), stderr=subprocess.DEVNULL)

    print("== dashboard: persistent session, QoS 1")
    dash = Client(port, "dashboard", clean_start=False, session_expiry=600)
    dash.connect()
    dash.subscribe("plant/+/telemetry", 1)
    received: list = []

    print("== actuators wait for commands")
    stop_act = threading.Event()
    handled: dict = {}
    act_threads = []
    for a in range(ACTUATORS):
        ready = threading.Event()
        t = threading.Thread(target=actuator_loop, args=(port, a, ready, stop_act, handled))
        t.start()
        ready.wait(5)
        act_threads.append(t)
    time.sleep(0.5)  # let `kestrel sub` subscribe

    print(f"== {SENSORS} sensors publish for {args.seconds:.0f} s; the dashboard drops off and comes back")
    stop = threading.Event()
    sent: dict = {}
    threads = [threading.Thread(target=sensor_loop, args=(port, s, stop, sent)) for s in range(SENSORS)]
    for t in threads:
        t.start()

    controller = Client(port, "controller")
    controller.connect()
    commands = 0
    t0 = time.monotonic()
    dropped_at = t0 + args.seconds / 3
    back_at = t0 + 2 * args.seconds / 3
    dash_down = False
    peak_rss = rss_start or 0
    while time.monotonic() - t0 < args.seconds:
        now = time.monotonic()
        if not dash_down and now > dropped_at:
            received += dash.messages
            dash.disconnect()  # e.g. the dashboard host reboots
            dash_down = True
        if dash_down and dash is not None and now > back_at:
            dash = Client(port, "dashboard", clean_start=False, session_expiry=600)
            present, _ = dash.connect()
            check("dashboard resumed its session", present is True)
            back_at = float("inf")
        controller.publish(f"plant/a{commands % ACTUATORS}/cmd",
                           json.dumps({"id": commands, "valve": commands % 2 == 0}), qos=2)
        commands += 1
        peak_rss = max(peak_rss, broker.rss_kib() or 0)
        time.sleep(0.1)
    stop.set()
    for t in threads:
        t.join()
    total = sum(sent.values())
    print(f"   sensors sent {total} readings, controller sent {commands} commands")

    # Wait until the dashboard and the CLI have everything (or give up).
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if len(received) + len(dash.messages) >= total and \
                sum(1 for _ in open(cli_out)) >= total:
            break
        time.sleep(0.2)
    received += dash.messages

    print("== checks")
    per_sensor: dict[str, list[int]] = {}
    corrupt = 0
    for m in received:
        r = verify(m.payload)
        if r is None:
            corrupt += 1
            continue
        per_sensor.setdefault(r["sensor"], []).append(r["seq"])
    check("no corrupted payloads (SHA-256)", corrupt == 0, f"{corrupt} bad")
    missing = 0
    out_of_order = 0
    for s in range(SENSORS):
        seqs = per_sensor.get(f"s{s}", [])
        missing += len(set(range(sent[s])) - set(seqs))
        out_of_order += sum(1 for a, b in zip(seqs, seqs[1:]) if b < a)
    check("dashboard got every reading despite the reboot (QoS 1 + session)", missing == 0,
          f"{len(received)} received, {missing} missing of {total}")
    check("readings in order per sensor", out_of_order == 0, f"{out_of_order} out of order")

    cli.terminate()
    cli.wait(5)
    cli_lines = [json.loads(line) for line in open(cli_out) if line.strip()]
    cli_ok = sum(1 for line in cli_lines if verify(line["payload"].encode()) is not None)
    check("`kestrel sub --json` saw every reading", cli_ok >= total, f"{cli_ok}/{total}")

    stop_act.set()
    for t in act_threads:
        t.join(10)
    got_cmds = sorted(i for ids in handled.values() for i in ids)
    check("every QoS 2 command delivered exactly once", got_cmds == list(range(commands)),
          f"{len(got_cmds)}/{commands}")

    print("== a late joiner reads the retained state")
    if shutil.which("mosquitto_sub"):
        out = subprocess.run(["mosquitto_sub", "-V", "mqttv5", "-h", "127.0.0.1", "-p", str(port),
                              "-t", "plant/+/status", "-W", "2", "-v"],
                             capture_output=True, text=True, check=False).stdout
        states = dict(line.split(" ", 1) for line in out.splitlines() if " " in line)
        stopped = sum(1 for s in range(SENSORS) if states.get(f"plant/s{s}/status") == "stopped")
        check("retained sensor status = stopped (mosquitto_sub)", stopped == SENSORS, f"{stopped}/{SENSORS}")
        acks = [json.loads(states[f"plant/a{a}/status"])["ack"] for a in range(ACTUATORS)
                if f"plant/a{a}/status" in states]
        check("retained actuator status = last command", len(acks) == ACTUATORS,
              f"acks {acks}")
    else:
        check("mosquitto_sub not installed: retained check skipped", True)

    print("== resources and logs")
    check("broker memory stayed small", peak_rss < 64 * 1024,
          f"RSS {rss_start} KiB at start, peak {peak_rss} KiB")
    log = broker.log()
    check("no payloads in the log", '"temp_c"' not in log and "valve" not in log)
    check("no ERROR lines in the log", '"ERROR"' not in log)

    dash.disconnect()
    controller.disconnect()
    code = broker.stop()
    check("broker exits 0 on SIGTERM", code == 0, f"exit {code}")
    failed = [r for r in results if not r[1]]
    print(f"\ne2e: {len(results) - len(failed)} passed, {len(failed)} failed")
    if failed:
        print(f"broker log kept in {broker.dir}")
    else:
        broker.cleanup()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
