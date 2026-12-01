"""Shared helpers for the end-to-end tests: start a real `kestrel broker`
the way a user would (config file, local-only listener), and MQTT 5 clients
built on Eclipse Paho, the Python client most applications use.

Nothing here talks to the broker's internals: only the network, the
`kestrel` binary and its log output, like a user's application.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

REPO = Path(__file__).resolve().parents[2]
KESTREL = Path(os.environ.get("KESTREL_BIN", REPO / "target" / "release" / "kestrel"))
HOST = "127.0.0.1"


def free_port() -> int:
    """A TCP port nobody listens on right now (the OS picks it)."""
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


# A "safe" configuration as a cautious operator would write it: local-only
# listener, tight limits for a small gateway, JSON logs for a log shipper.
# Phase 6: the broker always has a TLS listener (here on `tls_port`, with
# development credentials in the test's directory). These tests speak plain
# MQTT with anonymous Paho clients, so the config adds a `[listener.plain]`
# on `port` and lets anonymous clients do everything except `$`-topics
# (both flags are logged as WARN; never in production).
SAFE_CONFIG = """\
state_dir = "{state_dir}"

[listener]
bind = "{host}:{tls_port}"

[listener.plain]
bind = "{host}:{port}"
allow_insecure_plain = true

[auth]
allow_insecure_anonymous = true

[acl]
anonymous_roles = ["e2e"]

[[acl.role]]
name = "e2e"
rules = [{{ allow = "readwrite", topic = "#" }}]

[limits]
max_connections = 200
max_connections_per_ip = 100
max_connection_rate_per_ip = "1000/1s"
max_packet_size = "64KiB"
max_keep_alive = "2m"
max_subscriptions_per_client = 20
max_topic_levels = 8

[memory]
memory_target = "128MiB"
large_packet_budget = "8MiB"
large_write_budget = "8MiB"
inflight_budget = "8MiB"
outbox_budget = "8MiB"
session_queue_budget = "8MiB"
subscription_budget = "16MiB"

[sessions]
max_persistent = 100
max_session_expiry = "1h"

[retained]
max_messages = 1000
max_bytes = "1MiB"

[log]
level = "{log_level}"
format = "json"

[runtime]
shutdown_grace = "3s"
"""


# The secure setup a user follows for a real deployment (docs/04-security.md):
# TLS only (no plain listener), no anonymous access, a password file made
# with `kestrel admin passwd`, and least-privilege ACL roles. TLS uses the
# broker's development certificate (ADR-058) so the tests need no CA tooling;
# smoke.sh also runs the variant with an OpenSSL-made CA.
SECURE_CONFIG = """\
state_dir = "{state_dir}"

[listener]
bind = "{host}:{tls_port}"

[auth]
password_file = "{password_file}"

[limits]
max_connections = 200
max_connections_per_ip = 100
max_connection_rate_per_ip = "1000/1s"
max_packet_size = "64KiB"

[log]
level = "{log_level}"
format = "json"

[runtime]
shutdown_grace = "3s"

{acl}
"""


class Broker:
    """A `kestrel broker` process with its own config file and log.

    Use as a context manager; on exit it sends SIGTERM (like systemd) and
    records the exit code in `.exit_code`.
    """

    def __init__(self, config: str | None = None, log_level: str = "info", **fmt):
        self.port = free_port()
        self.tls_port = free_port()
        self.dir = Path(tempfile.mkdtemp(prefix="kestrel-e2e-"))
        self.config_path = self.dir / "kestrel.toml"
        text = config if config is not None else SAFE_CONFIG
        self.config_path.write_text(
            text.format(host=HOST, port=self.port, tls_port=self.tls_port,
                        state_dir=self.dir / "state", log_level=log_level, **fmt)
        )
        self.log_path = self.dir / "broker.log"
        self.proc: subprocess.Popen | None = None
        self.exit_code: int | None = None

    def _ready(self) -> bool:
        return subprocess.run(
            [str(KESTREL), "health", "--no-tls", "-a", f"{HOST}:{self.port}",
             "--timeout", "1s", "-q"], check=False).returncode == 0

    # Every broker started in this process, so scripts can stop them all
    # even after a crash.
    started: list["Broker"] = []

    def start(self) -> "Broker":
        Broker.started.append(self)
        log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(KESTREL), "broker", "--config", str(self.config_path)],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        # Ready when `kestrel health` gets a CONNACK (what Docker's
        # HEALTHCHECK does).
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"broker exited early:\n{self.log()}")
            if self._ready():
                return self
            time.sleep(0.1)
        raise RuntimeError(f"broker not healthy after 10 s:\n{self.log()}")

    def stop(self, sig: int = signal.SIGTERM, timeout: float = 10) -> int:
        if self.proc is None or self.proc.poll() is not None:
            self.exit_code = self.proc.returncode if self.proc else None
            return self.exit_code
        self.proc.send_signal(sig)
        try:
            self.exit_code = self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.exit_code = self.proc.wait()
        return self.exit_code

    def log(self) -> str:
        return self.log_path.read_text(errors="replace") if self.log_path.exists() else ""

    def rss_kib(self) -> int | None:
        """Resident memory of the broker process (ps, KiB)."""
        if self.proc is None:
            return None
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(self.proc.pid)],
                             capture_output=True, text=True, check=False).stdout.strip()
        return int(out) if out else None

    def cleanup(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self) -> "Broker":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


@dataclass
class Received:
    topic: str
    payload: bytes
    qos: int
    retain: bool
    properties: dict = field(default_factory=dict)


class Client:
    """A Paho MQTT 5 client with blocking helpers for tests."""

    def __init__(self, port: int, client_id: str = "", *, clean_start: bool = True,
                 session_expiry: int = 0, will: tuple | None = None,
                 username: str | None = None, password: str | None = None,
                 keepalive: int = 30, ca_file: Path | str | None = None):
        self.port = port
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                             protocol=mqtt.MQTTv5)
        if username is not None:
            self.c.username_pw_set(username, password)
        if ca_file is not None:
            # TLS, verifying the broker's certificate against this CA (the
            # standard library's `ssl`, which Paho uses underneath).
            # Our own SSLContext (TLS 1.2+, certificate and hostname checks on)
            # instead of Paho's `tls_set`, which uses `ssl.PROTOCOL_TLSv1_2`,
            # removed in recent Pythons.
            ctx = ssl.create_default_context(cafile=str(ca_file))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self.c.tls_set_context(ctx)
        if will is not None:
            topic, payload, qos, retain = will
            self.c.will_set(topic, payload, qos=qos, retain=retain)
        self.messages: list[Received] = []
        self.cond = threading.Condition()
        self.connack: tuple | None = None
        self.disconnect_reason = None
        self.c.on_connect = self._on_connect
        self.c.on_message = self._on_message
        self.c.on_disconnect = self._on_disconnect
        self._clean_start = clean_start
        self._session_expiry = session_expiry
        self._keepalive = keepalive

    # --- callbacks (Paho's network thread) ---
    def _on_connect(self, _c, _u, flags, reason_code, _props):
        with self.cond:
            self.connack = (flags.session_present, reason_code.value)
            self.cond.notify_all()

    def _on_message(self, _c, _u, msg):
        props = {}
        if msg.properties is not None:
            for name in ("UserProperty", "ContentType", "SubscriptionIdentifier"):
                if hasattr(msg.properties, name):
                    props[name] = getattr(msg.properties, name)
        with self.cond:
            self.messages.append(Received(msg.topic, msg.payload, msg.qos, msg.retain, props))
            self.cond.notify_all()

    def _on_disconnect(self, _c, _u, _flags, reason_code, _props):
        with self.cond:
            self.disconnect_reason = reason_code.value
            self.cond.notify_all()

    # --- blocking API ---
    def connect(self, timeout: float = 5) -> tuple:
        props = Properties(PacketTypes.CONNECT)
        if self._session_expiry:
            props.SessionExpiryInterval = self._session_expiry
        self.c.connect(HOST, self.port, keepalive=self._keepalive,
                       clean_start=self._clean_start, properties=props)
        self.c.loop_start()
        self.wait(lambda: self.connack is not None, timeout, "CONNACK")
        return self.connack

    def wait(self, pred, timeout: float, what: str):
        with self.cond:
            if not self.cond.wait_for(pred, timeout):
                raise TimeoutError(f"timed out waiting for {what}")

    def subscribe(self, topic: str, qos: int = 0, **opts) -> list[int]:
        """Subscribes and waits for SUBACK; returns the reason codes."""
        result: list = []
        done = threading.Event()

        def on_sub(_c, _u, _mid, reason_codes, _props):
            result.extend(rc.value for rc in reason_codes)
            done.set()

        self.c.on_subscribe = on_sub
        options = mqtt.SubscribeOptions(qos=qos, **opts)
        self.c.subscribe(topic, options=options)
        if not done.wait(5):
            raise TimeoutError("SUBACK")
        return result

    def publish(self, topic: str, payload, qos: int = 0, retain: bool = False,
                properties: Properties | None = None, wait: bool = True):
        info = self.c.publish(topic, payload, qos=qos, retain=retain, properties=properties)
        if wait and qos > 0:
            info.wait_for_publish(5)
        return info

    def wait_messages(self, n: int, timeout: float = 5) -> list[Received]:
        self.wait(lambda: len(self.messages) >= n, timeout, f"{n} messages (have {len(self.messages)})")
        return list(self.messages)

    def disconnect(self):
        self.c.disconnect()
        self.c.loop_stop()

    def drop(self):
        """Vanish without DISCONNECT (power loss, cable pulled): the Will fires."""
        sock = self.c.socket()
        self.c.loop_stop()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


# --- Raw MQTT 5, for checks a client library hides ---------------------------
#
# Paho Python 2.1 reads a DISCONNECT's reason code only when the packet is
# longer than 2 bytes, but MQTT 5 allows the 1-byte form (spec 3.14.2.1), so
# Paho reports "Normal disconnection" for e.g. a takeover. Tests that check
# reason codes read the bytes themselves.


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte, n = n % 128, n // 128
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _utf8(s: str) -> bytes:
    b = s.encode()
    return len(b).to_bytes(2, "big") + b


def raw_connect(port: int, client_id: str, timeout: float = 5) -> socket.socket:
    """Opens an MQTT 5 connection (clean start, no properties); returns the
    socket after a successful CONNACK."""
    body = _utf8("MQTT") + bytes([5, 0x02]) + (60).to_bytes(2, "big") + b"\x00" + _utf8(client_id)
    s = socket.create_connection((HOST, port), timeout=timeout)
    s.sendall(b"\x10" + _varint(len(body)) + body)
    ptype, payload = raw_read(s)
    assert ptype == 0x20 and payload[1] == 0, f"CONNACK refused: {payload.hex()}"
    return s


def raw_read(s: socket.socket) -> tuple[int, bytes]:
    """Reads one packet: (first byte & 0xF0, body)."""
    def exact(n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise EOFError("connection closed")
            buf += chunk
        return buf
    first = exact(1)[0]
    length, shift = 0, 0
    while True:
        byte = exact(1)[0]
        length |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
    return first & 0xF0, exact(length)


def raw_disconnect_reason(s: socket.socket) -> int:
    """Waits for the server's DISCONNECT, skipping other packets; returns
    its reason code (0 when the body is empty, per the spec)."""
    while True:
        ptype, body = raw_read(s)
        if ptype == 0xE0:
            return body[0] if body else 0


def raw_publish(s: socket.socket, topic: str, payload: bytes) -> None:
    """QoS 0 PUBLISH, no properties."""
    body = _utf8(topic) + b"\x00" + payload
    s.sendall(b"\x30" + _varint(len(body)) + body)


class SecureBroker(Broker):
    """A broker set up the secure way: TLS only, users with passwords, ACLs.

    `users` maps username -> password; each is added with
    `kestrel admin passwd add --password-stdin`, as an operator would.
    `acl` is the `[acl]` TOML. Clients connect to `.tls_port` and verify the
    broker with `.ca_file` (the development CA, created on first start).
    """

    def __init__(self, users: dict[str, str], acl: str, log_level: str = "info"):
        self.users = users
        self.acl = acl
        super().__init__(config=SECURE_CONFIG, log_level=log_level,
                         password_file="{password_file}", acl="{acl}")
        self.password_file = self.dir / "passwd"
        # Fill in the two secure-only placeholders now that `dir` exists.
        text = self.config_path.read_text()
        text = text.replace("{password_file}", str(self.password_file)).replace("{acl}", acl)
        self.config_path.write_text(text)
        for name, password in users.items():
            subprocess.run([str(KESTREL), "admin", "passwd", "add", name, "--password-stdin",
                            "-f", str(self.password_file)],
                           input=password + "\n", text=True, check=True,
                           capture_output=True)
        self.ca_file = self.dir / "state" / "dev-ca.pem"
        self.port = self.tls_port  # there is no plain listener

    def _ready(self) -> bool:
        if not self.ca_file.exists():
            return False
        return subprocess.run(
            [str(KESTREL), "health", "-a", f"{HOST}:{self.tls_port}", "--cafile",
             str(self.ca_file), "--timeout", "1s", "-q"], check=False).returncode == 0
