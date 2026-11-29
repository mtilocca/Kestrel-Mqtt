#!/usr/bin/env python3
"""Capture real MQTT 5 client traffic for the kestrel-codec golden tests.

Runs a tiny fake broker on 127.0.0.1 that answers just enough for
`mosquitto_pub` / `mosquitto_sub` to finish (CONNACK, PUBACK, PUBREC, PUBCOMP,
SUBACK, UNSUBACK, and one PUBLISH for subscribers), and saves every byte the
client sent to `<scenario>.bin` next to this script.

Usage (needs the mosquitto clients on PATH, e.g. `brew install mosquitto`):

    python3 crates/kestrel-codec/tests/golden/capture.py

The .bin files are test fixtures and ARE committed: tests/golden.rs embeds
them with include_bytes!. Re-run this only when adding or changing scenarios.
"""

import pathlib
import socket
import subprocess
import threading

HERE = pathlib.Path(__file__).parent

# name -> (client tool, extra arguments, topic to publish to subscribers)
SCENARIOS = {
    "pub_qos0": ("mosquitto_pub", ["-t", "sensors/kitchen/temp", "-m", "21.5"], None),
    "pub_qos1_props": (
        "mosquitto_pub",
        [
            "-q", "1", "-r",
            "-t", "sensors/kitchen/temp", "-m", "{\"t\":21.5}",
            "-D", "publish", "content-type", "application/json",
            "-D", "publish", "message-expiry-interval", "60",
            "-D", "publish", "user-property", "unit", "celsius",
        ],
        None,
    ),
    "pub_qos2": ("mosquitto_pub", ["-q", "2", "-t", "orders/42", "-m", "exactly once"], None),
    "connect_full": (
        "mosquitto_pub",
        [
            "-i", "kestrel-golden", "-c", "-k", "30",
            "-u", "alice", "-P", "s3cret",
            # -c already sends Session Expiry Interval; adding it again is a
            # duplicate property, which mosquitto_pub itself refuses to send.
            "-D", "connect", "receive-maximum", "10",
            "--will-topic", "status/kestrel-golden", "--will-payload", "offline",
            "--will-qos", "1", "--will-retain",
            "-D", "will", "user-property", "reason", "lost",
            "-t", "t", "-m", "x",
        ],
        None,
    ),
    "sub_options": (
        "mosquitto_sub",
        [
            "-C", "1", "-q", "1",
            "-t", "sensors/+/temp", "-t", "alerts/#",
            "--retain-as-published", "--retain-handling", "new",
            "-D", "subscribe", "subscription-identifier", "5",
        ],
        "sensors/kitchen/temp",
    ),
    "sub_shared_unsub": (
        "mosquitto_sub",
        [
            "-C", "1", "-i", "kestrel-golden-sub", "-c",
            "-U", "old/topic",
            "-t", "$share/workers/jobs/#",
        ],
        "jobs/1",
    ),
}


def read_vbi(data, pos):
    """Variable byte integer at data[pos:]. Returns (value, new_pos)."""
    value, shift = 0, 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def read_packet(f):
    """Reads one whole packet. Returns (bytes, header_len) or None at EOF."""
    first = f.read(1)
    if not first:
        return None
    raw = bytearray(first)
    while True:
        b = f.read(1)
        if not b:
            return None
        raw += b
        if not b[0] & 0x80:
            break
    length, header_len = read_vbi(raw, 1)
    raw += f.read(length)
    return bytes(raw), header_len


def count_filters(packet, header_len, with_options):
    """Number of topic filters in a SUBSCRIBE / UNSUBSCRIBE."""
    pos = header_len + 2  # skip packet id
    props_len, pos = read_vbi(packet, pos)
    pos += props_len
    count = 0
    while pos < len(packet):
        pos += 2 + int.from_bytes(packet[pos:pos + 2], "big")
        if with_options:
            pos += 1
        count += 1
    return count


def publish_qos0(topic):
    body = len(topic).to_bytes(2, "big") + topic.encode() + b"\x00" + b"hello"
    return bytes([0x30, len(body)]) + body


def fake_broker(listener, captured, publish_topic):
    conn, _ = listener.accept()
    conn.settimeout(5)
    f = conn.makefile("rb")
    while True:
        result = read_packet(f)
        if result is None:
            break
        packet, header_len = result
        captured.append(packet)
        kind = packet[0] >> 4
        pid = packet[header_len:header_len + 2]
        if kind == 1:  # CONNECT -> CONNACK success
            conn.sendall(bytes([0x20, 3, 0, 0, 0]))
        elif kind == 3:  # PUBLISH -> PUBACK / PUBREC
            qos = (packet[0] >> 1) & 3
            if qos:
                topic_len = int.from_bytes(pid, "big")  # pid slot holds the topic length here
                start = header_len + 2 + topic_len
                conn.sendall(bytes([0x40 if qos == 1 else 0x50, 2]) + packet[start:start + 2])
        elif kind == 6:  # PUBREL -> PUBCOMP
            conn.sendall(bytes([0x70, 2]) + pid)
        elif kind == 8:  # SUBSCRIBE -> SUBACK (grant QoS 0 to every filter), then one message
            n = count_filters(packet, header_len, with_options=True)
            conn.sendall(bytes([0x90, 3 + n]) + pid + b"\x00" + bytes(n))
            if publish_topic:
                conn.sendall(publish_qos0(publish_topic))
        elif kind == 10:  # UNSUBSCRIBE -> UNSUBACK (success for every filter)
            n = count_filters(packet, header_len, with_options=False)
            conn.sendall(bytes([0xB0, 3 + n]) + pid + b"\x00" + bytes(n))
        elif kind == 14:  # DISCONNECT
            break
    conn.close()


def capture(name, tool, args, publish_topic):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)  # never hang if the client fails to connect
    port = listener.getsockname()[1]
    captured = []
    thread = threading.Thread(
        target=fake_broker, args=(listener, captured, publish_topic), daemon=True
    )
    thread.start()
    subprocess.run(
        [tool, "-V", "mqttv5", "-h", "127.0.0.1", "-p", str(port), *args],
        check=True,
        timeout=10,
        stdout=subprocess.DEVNULL,
    )
    thread.join(timeout=10)
    listener.close()
    data = b"".join(captured)
    (HERE / f"{name}.bin").write_bytes(data)
    kinds = [p[0] >> 4 for p in captured]
    print(f"{name}: {len(data)} bytes, packet types {kinds}")


if __name__ == "__main__":
    for scenario, (client, extra, topic) in SCENARIOS.items():
        capture(scenario, client, extra, topic)
