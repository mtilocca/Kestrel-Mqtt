#!/usr/bin/env python3
"""Capture what a REAL MQTT 5 broker (Eclipse Mosquitto) sends to its clients.

capture.py records client -> server bytes. This script covers the other
direction: it starts a local `mosquitto` broker, puts a recording TCP proxy
in front of it, runs a small pub/sub scenario through the proxy, and saves
the server -> client bytes of two connections:

  broker_to_subscriber.bin   CONNACK, SUBACK, retained PUBLISH, QoS 2 PUBLISH
                             (+ PUBREL), QoS 0 PUBLISH, all with the
                             Subscription Identifier the subscriber asked for
  broker_to_qos2_publisher.bin  CONNACK, PUBREC, PUBCOMP

Usage (needs `mosquitto`, `mosquitto_pub`, `mosquitto_sub` on PATH):

    python3 crates/kestrel-codec/tests/golden/capture_broker.py
"""

import pathlib
import socket
import subprocess
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).parent


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class RecordingProxy:
    """Forwards TCP connections to the broker and records server->client bytes."""

    def __init__(self, broker_port):
        self.broker_port = broker_port
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.connections = []  # one bytearray of server->client bytes per connection
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            server = socket.create_connection(("127.0.0.1", self.broker_port))
            recorded = bytearray()
            self.connections.append(recorded)
            threading.Thread(target=self._pump, args=(client, server, None), daemon=True).start()
            threading.Thread(target=self._pump, args=(server, client, recorded), daemon=True).start()

    @staticmethod
    def _pump(src, dst, record):
        try:
            while data := src.recv(4096):
                if record is not None:
                    record += data
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def pub(port, *args):
    subprocess.run(
        ["mosquitto_pub", "-V", "mqttv5", "-h", "127.0.0.1", "-p", str(port), *args],
        check=True,
        timeout=10,
    )


def main():
    broker_port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        conf = pathlib.Path(tmp) / "mosquitto.conf"
        conf.write_text(f"listener {broker_port} 127.0.0.1\nallow_anonymous true\n")
        broker = subprocess.Popen(
            ["mosquitto", "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            time.sleep(0.5)
            proxy = RecordingProxy(broker_port)

            # Connection 0: a retained message, so the subscriber gets one on subscribe.
            pub(proxy.port, "-q", "1", "-r", "-t", "sensors/a", "-m", "retained")

            # Connection 1: the subscriber (expects 3 messages, then exits).
            sub = subprocess.Popen(
                [
                    "mosquitto_sub", "-V", "mqttv5", "-h", "127.0.0.1", "-p", str(proxy.port),
                    "-t", "sensors/#", "-q", "2", "-C", "3",
                    "-D", "subscribe", "subscription-identifier", "7",
                ],
                stdout=subprocess.DEVNULL,
            )
            time.sleep(0.5)

            # Connection 2: QoS 2 publish with a user property.
            pub(proxy.port, "-q", "2", "-t", "sensors/b", "-m", "exactly-once",
                "-D", "publish", "user-property", "origin", "golden")
            # Connection 3: QoS 0 publish.
            pub(proxy.port, "-t", "sensors/c", "-m", "fire-and-forget")

            sub.wait(timeout=10)
            time.sleep(0.3)
        finally:
            broker.terminate()
            broker.wait(timeout=5)

    files = {
        "broker_to_subscriber.bin": proxy.connections[1],
        "broker_to_qos2_publisher.bin": proxy.connections[2],
    }
    for name, data in files.items():
        (HERE / name).write_bytes(bytes(data))
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
