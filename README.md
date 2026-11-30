<!-- markdownlint-disable MD033 MD041 -->
<p align="center">
  <img src="docs/assets/kestrel-logo.svg" alt="Kestrel logo" width="200">
</p>

<h1 align="center">Kestrel</h1>

<p align="center">
  <a href="https://github.com/mtilocca/kestrel-mqtt/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mtilocca/kestrel-mqtt/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="license: Apache-2.0 OR MIT" src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue"></a>
  <img alt="rust 1.85+ (edition 2024)" src="https://img.shields.io/badge/rust-1.85%2B%20%C2%B7%20edition%202024-orange?logo=rust">
  <img alt="MQTT 5.0" src="https://img.shields.io/badge/MQTT-5.0-660066?logo=mqtt">
  <img alt="unsafe forbidden" src="https://img.shields.io/badge/unsafe-forbidden-success">
  <br>
  <img alt="no_std client and codec" src="https://img.shields.io/badge/no__std-client%20%2B%20codec-purple">
  <img alt="targets" src="https://img.shields.io/badge/targets-x86__64%20%C2%B7%20aarch64%20%C2%B7%20armv7-informational">
  <img alt="binary about 1.5 MB" src="https://img.shields.io/badge/binary-~1.5%20MB-brightgreen">
  <img alt="status: pre-release" src="https://img.shields.io/badge/status-pre--release-yellow">
</p>

<p align="center">
  <b>A lightweight, secure-by-default MQTT 5 broker for embedded Linux, written in safe Rust.</b>
</p>

Kestrel is built for gateways and edge devices with 256–512 MB of RAM
(armv7, aarch64): one small binary, every queue and buffer memory-bounded,
and no `unsafe` code. Think "Mosquitto-sized, written in Rust".

> [!WARNING]
> **Pre-release.** Kestrel is under active development. There is **no TLS
> and no authentication yet** (planned), so only run it on `localhost` or a
> trusted network. Interfaces and defaults may still change.

## Why Kestrel

- **Small.** One static binary of about 1.5 MB (broker and tools), a
  Docker image under 2 MB, about 13 KB of memory per idle connection.
- **Bounded memory.** Designed for 256 MB devices: connections, queues,
  subscriptions and retained messages all have byte budgets, and the broker
  is tested against memory-exhaustion attacks.
- **Safe and tested.** No `unsafe`; the MQTT decoder is fuzzed and tested
  byte-for-byte against real Eclipse Mosquitto clients and brokers.
- **MQTT 5, done properly.** Reason codes, properties, Subscription
  Identifiers, retained messages and Wills, all checked against the spec.
- **Built for the edge.** Its protocol libraries also run on
  microcontrollers (`no_std`), and an MQTT ↔ DDS bridge for ROS 2 / robotics
  is planned.

## How Kestrel compares

Good MQTT brokers already exist, and for many uses one of them is the right
choice. Kestrel aims at one niche: **a broker that runs on a small,
network-facing embedded gateway**, where a single misbehaving client must not
take the device down and where the code has to be memory-safe and auditable.

| | Kestrel | Typical alternatives |
| --- | --- | --- |
| Language | Safe Rust; `unsafe` is forbidden by a lint; the MQTT parser is fuzzed | C (Mosquitto, NanoMQ): very efficient, but parsing network input in C is where memory-corruption bugs come from. Erlang (EMQX), Java (HiveMQ): memory-safe, but much larger runtimes |
| Memory under attack | Every queue, buffer, session and store has a **byte budget** sized for a 256 MB device; exhaustion attacks are part of the test suite | Limits are usually counts (messages, connections) rather than bytes, and defaults are often sized for servers (some ship with unlimited subscriptions or topic levels) |
| Size | One static binary of about 1.5 MB, broker and tools included | from a few hundred KB (Mosquitto, plus OpenSSL) to hundreds of MB (JVM / BEAM brokers) |
| Defaults | Local-only listener; a configuration that would make memory unbounded is refused | Mosquitto 2.x is also local-only by default; other brokers vary |
| Devices | The same fuzzed MQTT code powers a `no_std` client SDK for ESP32 / STM32 (planned) | broker and device clients usually come from different projects |

**Choose an established broker instead if you need, today:**

- production maturity and a long security track record (Mosquitto has
  more than 15 years of deployment; Kestrel is pre-release);
- TLS, authentication and access control (Kestrel adds them in its next
  phase, before its first release);
- MQTT 3.1 / 3.1.1 clients, clustering, WebSockets, bridging to cloud
  brokers, or plugins.

## Features

| Feature | Status |
| --- | --- |
| MQTT 5 connect, keep-alive, clean disconnect | ✅ |
| Publish / subscribe with `+` and `#` wildcards (QoS 0 delivery) | ✅ |
| Retained messages, Will messages, client takeover | ✅ |
| Memory and DoS limits (connections, packet sizes, queues, topics) | ✅ |
| QoS 1 / 2 end-to-end delivery, persistent sessions, shared subscriptions | ✅ |
| `kestrel` command-line tool: broker, `pub`, `sub`, `health`, shell completions | ✅ |
| Configuration file (TOML) with validation, structured logs, graceful shutdown | ✅ |
| TLS / mTLS, username + password (Argon2id), ACLs | ⏳ planned |
| `$SYS` status topics, metrics, admin commands | ⏳ planned |
| Persistence across restarts | ⏳ planned |
| MQTT ↔ DDS bridge | ⏳ planned |
| MQTT 3.1 / 3.1.1 clients | ✖ not supported (MQTT 5 only; refused with a clear error) |

## Install

| Channel | Status |
| --- | --- |
| Build from source | ✅ available now (below) |
| Pre-built binaries (Linux x86_64, aarch64, armv7) | ⏳ with the first release |
| Docker image (multi-arch) | ⏳ with the first release (build it yourself today: `dist/Dockerfile`) |
| Debian / Ubuntu package (`.deb`, with systemd service) | ⏳ with the first release (systemd unit today: `dist/kestrel.service`) |

How the packages will be built and published: [release plan](docs/12-release-plan.md).

### Build from source

Requirements: [Rust](https://rustup.rs) (stable; the repository pins the
version it needs) and `git`.

```sh
git clone https://github.com/mtilocca/kestrel-mqtt.git
cd kestrel-mqtt
cargo build --release -p kestrel-cli
```

The binary is `target/release/kestrel`: one command for the broker and its
tools (`kestrel --help`).

## Quick start

**1. Start the broker** (listens on `127.0.0.1:1884` by default):

```sh
./target/release/kestrel broker
```

**2. Subscribe** in a second terminal:

```sh
./target/release/kestrel sub -t 'demo/#' -v
```

**3. Publish** in a third terminal:

```sh
./target/release/kestrel pub -t demo/hello -m 'Hello, Kestrel'
```

The subscriber prints `demo/hello Hello, Kestrel`. Stop the broker with
Ctrl-C: clients are told it's shutting down, and it exits cleanly.

Any MQTT 5 client works too, for example Mosquitto's:
`mosquitto_sub -V mqttv5 -p 1884 -t 'demo/#' -v`. Note `-V mqttv5`:
Kestrel speaks MQTT 5 only.

## Configuration

Kestrel runs with safe defaults and no configuration file. To change
anything, use a TOML file: [`dist/kestrel.toml`](dist/kestrel.toml) lists
every setting with its default and limits.

```sh
kestrel broker --config kestrel.toml       # or /etc/kestrel/kestrel.toml, found automatically
kestrel broker check-config -c kestrel.toml  # validate and print the effective settings
```

A mistake in the file is reported with its line and column, and the broker
refuses to start. Settings that would make memory unbounded (for example a
budget of 0) are refused too.

Common settings can also come from the command line or the environment
(command line > environment > file > defaults):

| Setting | Flag | Environment | Default |
| --- | --- | --- | --- |
| Listen address | `--bind` | `KESTREL_BIND` | `127.0.0.1:1884` (local only; `0.0.0.0` exposes the broker **without authentication**) |
| Log level | `--log-level`, `-v` | `KESTREL_LOG` | `info` |
| Log format | `--log-format` | `KESTREL_LOG_FORMAT` | `text` (or `json`) |
| Config file | `-c`, `--config` | `KESTREL_CONFIG` | `/etc/kestrel/kestrel.toml` if present |
| Worker threads | | `KESTREL_WORKER_THREADS` | one per CPU core |
| Max connections | | `KESTREL_MAX_CONNECTIONS` | 1,000 |

Logs go to stderr (text, or JSON for log shippers), so systemd's journal and
`docker logs` pick them up. Payloads and passwords are never logged.

Some defaults, all configurable:

| Limit | Default |
| --- | --- |
| Connections / per IP address | 1,000 / 32 |
| Maximum packet size | 256 KiB (16 KiB before login) |
| Keep-alive | capped at 600 s |
| Topic length / levels | 1 KiB / 16 |
| Subscriptions per client | 100 |
| Persistent sessions | 2,000, expiring after at most 1 day |
| Retained messages | 10,000 or 8 MiB |

At startup Kestrel logs the total of its memory budgets, so you can check
it against the device's RAM.

## Running as a service

`dist/` has a hardened systemd unit (`kestrel.service`: dedicated user,
read-only system, no privileges) and a `Dockerfile` that builds a ~2 MB
image with a health check (`kestrel health`). Packaged versions of both come
with the first release.

## Client libraries

`kestrel pub` and `kestrel sub` cover scripting and testing: QoS 0/1/2,
retained messages, persistent sessions, user properties and JSON output
(`kestrel pub --help`). For applications, any MQTT 5 client works: Eclipse Paho (C, Python, Java, Go…), MQTT.js,
mosquitto, rumqttc.

For **microcontroller firmware** (ESP32, STM32), a Kestrel embedded client
SDK is planned: a small `no_std` MQTT 5 client in Rust with a C API, built
on the same fuzzed codec as the broker. See the
[release plan](docs/12-release-plan.md).

## Documentation

| | |
| --- | --- |
| [Roadmap](docs/03-roadmap.md) | phases, what's next, estimates |
| [Architecture](docs/01-architecture.md) and [diagrams](docs/diagrams/README.md) | how the broker works inside |
| [Design decisions](docs/00-decisions.md) | every decision record (ADR), with its reasons |
| [Security model](docs/04-security.md) | threat model and planned protections |
| [Handbook index](docs/README.md) | all design documents |

A user guide (installation, configuration, deployment, SDKs) is planned
alongside the first packaged release.

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the
development setup, the crate layout, the rules the code follows, and how
changes are tested and reviewed.

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT),
at your option.
