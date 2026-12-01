<!-- markdownlint-disable MD033 MD041 -->
<p align="center">
  <img src="docs/assets/kestrel-logo.svg" alt="Kestrel logo" width="200">
</p>

<h1 align="center">Kestrel</h1>

<p align="center">
  <a href="https://github.com/mtilocca/kestrel-mqtt/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mtilocca/kestrel-mqtt/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mtilocca/kestrel-mqtt/actions/workflows/e2e.yml"><img alt="E2E" src="https://github.com/mtilocca/kestrel-mqtt/actions/workflows/e2e.yml/badge.svg"></a>
  <a href="https://github.com/mtilocca/kestrel-mqtt/releases/latest"><img alt="latest release" src="https://img.shields.io/github/v/release/mtilocca/kestrel-mqtt?label=release"></a>
  <a href="https://crates.io/crates/kestrel-mqtt"><img alt="crates.io" src="https://img.shields.io/crates/v/kestrel-mqtt?logo=rust"></a>
  <a href="https://docs.rs/kestrel-client"><img alt="docs.rs" src="https://img.shields.io/docsrs/kestrel-client?label=docs.rs"></a>
  <a href="#license"><img alt="license: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <img alt="rust 1.88+ (edition 2024)" src="https://img.shields.io/badge/rust-1.88%2B%20%C2%B7%20edition%202024-orange?logo=rust">
  <img alt="MQTT 5.0" src="https://img.shields.io/badge/MQTT-5.0-660066?logo=mqtt">
  <img alt="unsafe forbidden" src="https://img.shields.io/badge/unsafe-forbidden-success">
  <br>
  <img alt="no_std client and codec" src="https://img.shields.io/badge/no__std-client%20%2B%20codec-purple">
  <img alt="targets" src="https://img.shields.io/badge/targets-x86__64%20%C2%B7%20aarch64%20%C2%B7%20armv7-informational">
  <img alt="binary about 3 MB" src="https://img.shields.io/badge/binary-~3%20MB-brightgreen">
  <img alt="0.x preview" src="https://img.shields.io/badge/stage-0.x%20preview-yellow">
</p>

<p align="center">
  <b>A lightweight, secure-by-default MQTT 5 broker for embedded Linux, written in safe Rust.</b>
</p>

Kestrel is built for gateways and edge devices with 256–512 MB of RAM
(armv7, aarch64): one small binary, TLS and login on by default, every queue
and buffer memory-bounded, and no `unsafe` code. Think "Mosquitto-sized,
written in Rust, secure out of the box".

> [!NOTE]
> **0.1.0 is a preview.** It's the first public release: secure by default and
> tested hard, but young. Configuration keys may still change between `0.x`
> releases (the [changelog](CHANGELOG.md) lists every change).

## Why Kestrel

- **Secure by default.** TLS 1.2/1.3 only, login required, access denied
  unless a rule allows it, even with no configuration at all. Plain TCP or
  anonymous access need an explicit `allow_insecure_*` setting.
- **Small.** One static binary of about 3 MB (broker and tools), a Docker
  image of about 3 MB, about 13 KB of memory per idle connection.
- **Bounded memory.** Designed for 256 MB devices: connections, queues,
  subscriptions and retained messages all have byte budgets, and the broker
  is tested against memory-exhaustion and login-flooding attacks.
- **Safe and tested.** No `unsafe`; the MQTT decoder is fuzzed and tested
  byte for byte against Eclipse Mosquitto; an independent security review
  ran before release.
- **MQTT 5, done properly.** QoS 0/1/2, persistent sessions, shared
  subscriptions, reason codes, properties, Subscription Identifiers,
  retained messages and Wills, all checked against the spec.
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
| Out of the box | TLS, login and deny-by-default ACLs even with no config file; first-run development credentials so the quick start still works | Mosquitto 2.x is local-only by default but plain-text and anonymous; others vary |
| Memory under attack | Every queue, buffer, session and store has a **byte budget** sized for a 256 MB device; exhaustion attacks are part of the test suite | Limits are usually counts (messages, connections) rather than bytes, and defaults are often sized for servers |
| Size | One static binary of about 3 MB, TLS and tools included | from a few hundred KB (Mosquitto, plus OpenSSL) to hundreds of MB (JVM / BEAM brokers) |
| Supply chain | Releases signed with cosign (keyless), build provenance, SBOM, dependencies embedded in the binary | varies |
| Devices | The same fuzzed MQTT code powers a `no_std` client for microcontrollers | broker and device clients usually come from different projects |

**Choose an established broker instead if you need, today:**

- production maturity and a long security track record (Mosquitto has
  more than 15 years of deployment; Kestrel is a 0.x preview);
- MQTT 3.1 / 3.1.1 clients, clustering, WebSockets, bridging to cloud
  brokers, persistence across restarts, or plugins.

## Features

| Feature | Status |
| --- | --- |
| MQTT 5: QoS 0/1/2, retained, Wills, persistent sessions, shared subscriptions, takeover | ✅ |
| TLS 1.2/1.3, client certificates (mTLS) with CRLs | ✅ |
| Users and passwords (Argon2id), `kestrel admin passwd` | ✅ |
| Access control lists on publish, subscribe and every delivery | ✅ |
| Memory and DoS limits: connections, rates, login throttling, packet sizes, queues, topics | ✅ |
| `kestrel` tool: broker, `pub`, `sub`, `health`, `admin`, shell completions | ✅ |
| TOML configuration with validation, JSON logs, graceful shutdown, reload on SIGHUP | ✅ |
| Packages: static binaries, Docker, `.deb`, crates.io; signed releases | ✅ |
| `$SYS` status topics, metrics, admin commands | ⏳ planned (0.2) |
| Embedded client SDK: board adapters, ESP32/STM32 examples, C API | ⏳ planned (0.2); the `no_std` Rust core ships now |
| Persistence across restarts | ⏳ planned |
| MQTT ↔ DDS bridge | ⏳ planned |
| MQTT 3.1 / 3.1.1 clients | ✖ not supported (MQTT 5 only; refused with a clear error) |

## Install

| Channel | How |
| --- | --- |
| Debian / Ubuntu / Raspberry Pi OS | `sudo apt install ./kestrel_0.1.0-1_<arch>.deb` ([releases](https://github.com/mtilocca/kestrel-mqtt/releases); `amd64`, `arm64`, `armhf`) |
| Any Linux | static binary: `kestrel-0.1.0-<target>.tar.gz` ([releases](https://github.com/mtilocca/kestrel-mqtt/releases); x86_64, aarch64, armv7) |
| Docker | `docker pull ghcr.io/mtilocca/kestrel-mqtt:0.1.0` (amd64, arm64, arm/v7) |
| Rust toolchain (Linux, macOS) | `cargo install kestrel-mqtt` |
| From source | `git clone https://github.com/mtilocca/kestrel-mqtt.git && cd kestrel-mqtt && cargo build --release -p kestrel-mqtt` (Rust 1.88+) |

Every release file is signed: see
[verifying a download](docs/guide/security.md#verifying-a-download).

## Quick start

Three terminals, no configuration:

**1. Start the broker:**

```sh
kestrel broker
```

On the first run it creates development credentials (a local CA, a
`localhost` certificate and an `admin` user with a random password) and
listens with TLS on `127.0.0.1:8883`, this machine only.

**2. Subscribe:**

```sh
kestrel sub -t 'demo/#' -v
```

**3. Publish:**

```sh
kestrel pub -t demo/hello -m 'Hello, Kestrel'
```

The subscriber prints `demo/hello Hello, Kestrel`. On the same machine the
tools find the development credentials by themselves. Stop the broker with
Ctrl-C: clients are told it's shutting down, and it exits cleanly.

Any MQTT 5 client works too; it needs the CA file and the password:

```sh
mosquitto_sub -V mqttv5 -h localhost -p 8883 --cafile ~/.local/state/kestrel/dev-ca.pem -u admin -P "$(cat ~/.local/state/kestrel/admin-password)" -t 'demo/#' -v
```

The [getting-started guide](docs/guide/getting-started.md) has more, and a
troubleshooting table. On a real gateway, use your own certificate and users:
[security guide](docs/guide/security.md).

## Configuration

Kestrel runs with safe defaults and no configuration file. To change
anything, write a TOML file: [`dist/kestrel.toml`](dist/kestrel.toml) lists
every setting with its default.

```sh
kestrel broker check-config -c kestrel.toml
kestrel broker -c kestrel.toml
```

`check-config` validates the file and prints the effective settings and the
memory total; without `-c`, both commands use `/etc/kestrel/kestrel.toml` if
it exists. A mistake is reported with its line and column, and settings that would make
memory unbounded are refused. Common settings also come from flags or
`KESTREL_*` environment variables (flag > environment > file > defaults):

| Setting | Flag | Environment | Default |
| --- | --- | --- | --- |
| TLS listen address | `--bind` | `KESTREL_BIND` | `127.0.0.1:8883` |
| Log level / format | `--log-level`, `-v` / `--log-format` | `KESTREL_LOG` / `KESTREL_LOG_FORMAT` | `info` / `text` (or `json`) |
| Config file | `-c`, `--config` | `KESTREL_CONFIG` | `/etc/kestrel/kestrel.toml` if present |
| State directory (dev credentials) | | `KESTREL_STATE_DIR` | `/var/lib/kestrel`, else `~/.local/state/kestrel` |
| Connections (total / per address / rate) | | `KESTREL_MAX_CONNECTIONS` / `_PER_IP` / `KESTREL_MAX_CONNECTION_RATE_PER_IP` | 1,000 / 32 / 50 per 10 s |

Logs go to stderr (text, or JSON for log shippers), so journald and
`docker logs` pick them up. Payloads and passwords are never logged. More in
the [configuration guide](docs/guide/configuration.md): access control
rules, reloading, memory sizing.

## Running as a service

The `.deb` installs a hardened systemd unit (dedicated `kestrel` user,
read-only system, no privileges) and the Docker image runs as non-root with
a health check. See the [deployment guide](docs/guide/deployment.md).

## Client libraries

`kestrel pub` and `kestrel sub` cover scripting and testing: QoS 0/1/2,
retained messages, persistent sessions, user properties and JSON output
(`kestrel pub --help`). For applications, any MQTT 5 client works: Eclipse
Paho (C, Python, Java, Go…), MQTT.js, mosquitto, rumqttc.

For **microcontroller firmware**, [`kestrel-client`](crates/kestrel-client)
is a `no_std` MQTT 5 client core in Rust, built on the same fuzzed codec as
the broker: a preview of the embedded SDK. Board adapters (ESP32, STM32),
examples and a C API come next ([release plan](docs/12-release-plan.md)).

## Documentation

| | |
| --- | --- |
| [User guide](docs/guide/README.md) | getting started, configuration, security, deployment |
| [Changelog](CHANGELOG.md) | what changed in each release |
| [Roadmap](docs/03-roadmap.md) | phases, what's next |
| [Architecture](docs/01-architecture.md) and [diagrams](docs/diagrams/README.md) | how the broker works inside |
| [Design decisions](docs/00-decisions.md) | every decision record (ADR), with its reasons |
| [Security model](docs/04-security.md) | threat model and protections |
| [Handbook index](docs/README.md) | all design documents |

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the
development setup, the crate layout, the rules the code follows, and how
changes are tested and reviewed.

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
