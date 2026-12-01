"""Integration tests: one real `kestrel broker` process, real Paho MQTT 5
clients over TCP. Each test is something an application relies on.

Run: tests/e2e/run.sh integration   (or: pytest tests/e2e -q)
"""

from __future__ import annotations

import socket
import time

import pytest
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

from harness import Broker, Client, raw_connect, raw_disconnect_reason, raw_publish

# MQTT 5 reason codes used below.
SUCCESS, GRANTED_QOS1, GRANTED_QOS2 = 0x00, 0x01, 0x02
QUOTA_EXCEEDED = 0x97
SERVER_SHUTTING_DOWN = 0x8B
PACKET_TOO_LARGE = 0x95


@pytest.fixture(scope="module")
def broker():
    b = Broker().start()
    yield b
    code = b.stop()
    assert code == 0, f"broker exit code {code}\n{b.log()[-3000:]}"
    b.cleanup()


@pytest.fixture
def clients(broker):
    made: list[Client] = []

    def make(client_id: str = "", **kw) -> Client:
        c = Client(broker.port, client_id, **kw)
        made.append(c)
        return c

    yield make
    for c in made:
        try:
            c.disconnect()
        except Exception:
            pass


@pytest.mark.parametrize("qos", [0, 1, 2])
def test_publish_subscribe_each_qos(clients, qos):
    sub = clients(f"sub-q{qos}")
    sub.connect()
    assert sub.subscribe(f"it/qos{qos}", qos) == [qos]
    pub = clients(f"pub-q{qos}")
    pub.connect()
    for i in range(20):
        pub.publish(f"it/qos{qos}", f"m{i}", qos=qos)
    got = sub.wait_messages(20)
    assert [m.payload.decode() for m in got] == [f"m{i}" for i in range(20)]
    assert all(m.qos == qos for m in got)


def test_wildcards(clients):
    sub = clients("wild")
    sub.connect()
    sub.subscribe("plant/+/temp", 1)
    sub.subscribe("alarms/#", 1)
    pub = clients()
    pub.connect()
    for topic in ["plant/a/temp", "plant/b/temp", "plant/a/humidity", "alarms", "alarms/fire/1", "other"]:
        pub.publish(topic, topic, qos=1)
    time.sleep(0.5)
    assert sorted(m.topic for m in sub.messages) == ["alarms", "alarms/fire/1", "plant/a/temp", "plant/b/temp"]


def test_retained_set_replace_clear(clients):
    pub = clients()
    pub.connect()
    pub.publish("it/ret", "v1", qos=1, retain=True)
    pub.publish("it/ret", "v2", qos=1, retain=True)
    late = clients()
    late.connect()
    late.subscribe("it/ret", 1)
    (m,) = late.wait_messages(1)
    assert (m.payload, m.retain) == (b"v2", True)
    pub.publish("it/ret", b"", qos=1, retain=True)  # empty payload clears it
    later = clients()
    later.connect()
    later.subscribe("it/ret", 1)
    time.sleep(0.5)
    assert later.messages == []


def test_will_on_abrupt_close_not_on_clean_disconnect(clients):
    watcher = clients("watcher")
    watcher.connect()
    watcher.subscribe("status/+", 1)
    dev = clients("dev-1", will=("status/dev-1", "offline", 1, False))
    dev.connect()
    dev.drop()  # power loss
    (m,) = watcher.wait_messages(1)
    assert (m.topic, m.payload) == ("status/dev-1", b"offline")
    polite = clients("dev-2", will=("status/dev-2", "offline", 1, False))
    polite.connect()
    polite.disconnect()
    time.sleep(0.7)
    assert [m.topic for m in watcher.messages] == ["status/dev-1"]


def test_persistent_session_queues_while_offline(clients):
    app = clients("durable-app", clean_start=False, session_expiry=300)
    assert app.connect()[0] is False  # no session yet
    app.subscribe("orders/#", 1)
    app.disconnect()
    pub = clients()
    pub.connect()
    for i in range(10):
        pub.publish(f"orders/{i}", f"order {i}", qos=1)
    back = clients("durable-app", clean_start=False, session_expiry=300)
    session_present, rc = back.connect()
    assert (session_present, rc) == (True, SUCCESS)
    got = back.wait_messages(10)
    assert [m.payload.decode() for m in got] == [f"order {i}" for i in range(10)]


def test_shared_subscription_splits_work(clients):
    workers = [clients(f"worker-{i}") for i in range(3)]
    for w in workers:
        w.connect()
        w.subscribe("$share/pool/jobs", 1)
    pub = clients()
    pub.connect()
    for i in range(30):
        pub.publish("jobs", f"job {i}", qos=1)
    time.sleep(1)
    counts = [len(w.messages) for w in workers]
    assert sum(counts) == 30, counts          # every job delivered once
    assert all(c > 0 for c in counts), counts  # and spread over the workers


def test_takeover_same_client_id(broker):
    first = raw_connect(broker.port, "same-id")
    second = raw_connect(broker.port, "same-id")
    assert raw_disconnect_reason(first) == 0x8E  # Session taken over
    first.close()
    second.close()


def test_properties_pass_through(clients):
    sub = clients()
    sub.connect()
    sub.subscribe("it/props", 1)
    pub = clients()
    pub.connect()
    props = Properties(PacketTypes.PUBLISH)
    props.ContentType = "application/json"
    props.UserProperty = [("site", "plant-7")]
    pub.publish("it/props", b'{"t": 21.5}', qos=1, properties=props)
    (m,) = sub.wait_messages(1)
    assert m.properties["ContentType"] == "application/json"
    assert ("site", "plant-7") in m.properties["UserProperty"]


def test_limits_subscription_quota_and_topic_depth(clients):
    c = clients("greedy")
    c.connect()
    codes = [c.subscribe(f"q/{i}", 0)[0] for i in range(21)]  # config: 20 per client
    assert codes[:20] == [SUCCESS] * 20
    assert codes[20] == QUOTA_EXCEEDED
    deep = clients("deep")
    deep.connect()
    assert deep.subscribe("/".join(["l"] * 9), 0)[0] != SUCCESS  # config: 8 levels


def test_oversized_publish_disconnects(broker):
    s = raw_connect(broker.port, "big")
    raw_publish(s, "it/big", b"x" * (70 * 1024))  # config: 64 KiB
    assert raw_disconnect_reason(s) == PACKET_TOO_LARGE
    s.close()


def test_mqtt_311_client_is_refused(broker):
    # A raw MQTT 3.1.1 CONNECT: Kestrel is MQTT 5 only and says so in the
    # 3.1.1 CONNACK format the old client can read: return code 0x01
    # "unacceptable protocol version" (allowed by MQTT 5 spec 3.1.2.2).
    connect = bytes([0x10, 12, 0, 4]) + b"MQTT" + bytes([4, 2, 0, 30, 0, 0])
    with socket.create_connection(("127.0.0.1", broker.port), timeout=3) as s:
        s.sendall(connect)
        reply = s.recv(16)
    assert reply == b"\x20\x02\x00\x01", reply.hex()


def test_garbage_does_not_hurt_broker(broker, clients):
    for junk in [b"\xff" * 64, b"GET / HTTP/1.1\r\n\r\n", b"\x10\xff\xff\xff\xff\x7f"]:
        with socket.create_connection(("127.0.0.1", broker.port), timeout=3) as s:
            s.sendall(junk)
            try:
                s.recv(16)
            except OSError:
                pass
    ok = clients()
    assert ok.connect()[1] == SUCCESS  # still serving


def test_no_payload_in_logs(broker, clients):
    pub = clients("log-check")
    pub.connect()
    pub.publish("it/secret", "TOP-SECRET-PAYLOAD-7731", qos=1)
    time.sleep(0.3)
    assert "TOP-SECRET-PAYLOAD-7731" not in broker.log()


def test_graceful_shutdown_tells_clients():
    with Broker() as b:
        s = raw_connect(b.port, "bye")
        b.stop()  # SIGTERM, like systemd
        assert raw_disconnect_reason(s) == SERVER_SHUTTING_DOWN
        s.close()
    assert b.exit_code == 0
    b.cleanup()
