# Kestrel

**A lightweight, secure-by-default MQTT 5 broker for embedded Linux, written in safe Rust.**

Kestrel is built for gateways and edge devices with 256–512 MB of RAM
(armv7, aarch64): one small binary, every queue and buffer memory-bounded,
and no `unsafe` code. Think "Mosquitto-sized, written in Rust".

> [!WARNING]
> **Pre-release.** Kestrel is under active development. There is **no TLS
> and no authentication yet** (planned), so only run it on `localhost` or a
> trusted network. Interfaces and defaults may still change.

## Why Kestrel

- **Small.** A single binary of well under 1 MB (0.64 MB today), about
  13 KB of memory per idle connection.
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

## Features

| Feature | Status |
| --- | --- |
| MQTT 5 connect, keep-alive, clean disconnect | ✅ |
| Publish / subscribe with `+` and `#` wildcards (QoS 0 delivery) | ✅ |
| Retained messages, Will messages, client takeover | ✅ |
| Memory and DoS limits (connections, packet sizes, queues, topics) | ✅ |
| QoS 1 / 2 end-to-end delivery, persistent sessions, shared subscriptions | 🚧 in progress |
| Configuration file and `kestrel` command-line tool | ⏳ planned |
| TLS / mTLS, username + password (Argon2id), ACLs | ⏳ planned |
| `$SYS` status topics, metrics, admin commands | ⏳ planned |
| Persistence across restarts | ⏳ planned |
| MQTT ↔ DDS bridge | ⏳ planned |
| MQTT 3.1 / 3.1.1 clients | ✖ not supported (MQTT 5 only; refused with a clear error) |

## Install

| Channel | Status |
| --- | --- |
| Build from source | ✅ available now (below) |
| Pre-built binaries (Linux x86_64, aarch64, armv7) | ⏳ coming |
| Docker image (multi-arch) | ⏳ coming |
| Debian / Ubuntu package (`.deb`, with systemd service) | ⏳ coming |

How the packages will be built and published: [release plan](docs/12-release-plan.md).

### Build from source

Requirements: [Rust](https://rustup.rs) (stable; the repository pins the
version it needs) and `git`.

```sh
git clone https://github.com/OWNER/kestrel.git   # TODO: final repository URL
cd kestrel
cargo build --release -p kestrel-broker
```

The binary is `target/release/kestrel-broker`.

## Quick start

You need an MQTT 5 client. The examples use Mosquitto's command-line clients
(`brew install mosquitto` on macOS, `sudo apt install mosquitto-clients` on
Debian/Ubuntu).

**1. Start the broker** (listens on `127.0.0.1:1884` by default):

```sh
./target/release/kestrel-broker
```

**2. Subscribe** in a second terminal:

```sh
mosquitto_sub -V mqttv5 -p 1884 -t 'demo/#' -v
```

**3. Publish** in a third terminal:

```sh
mosquitto_pub -V mqttv5 -p 1884 -t demo/hello -m 'Hello, Kestrel'
```

The subscriber prints `demo/hello Hello, Kestrel`. Note `-V mqttv5`:
Kestrel speaks MQTT 5 only.

From a checkout you can also use `scripts/sub.sh` and `scripts/pub.sh`,
which start the broker and show each packet exchanged.

## Configuration

Until the configuration file arrives, Kestrel is configured with one
argument and two environment variables:

```sh
kestrel-broker [ADDRESS]          # default 127.0.0.1:1884
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `ADDRESS` | `127.0.0.1:1884` | Where to listen. Local-only by default; `0.0.0.0:1884` exposes the broker **without authentication**. |
| `KESTREL_LOG` | `info` | `error`, `warn`, `info`, `debug` or `trace` |
| `KESTREL_WORKER_THREADS` | one per CPU core | `1` runs everything on one thread (single-core devices) |

Built-in limits (set in code today, in the configuration file later):

| Limit | Default |
| --- | --- |
| Concurrent connections | 1,000 |
| Maximum packet size | 256 KiB (16 KiB before login) |
| Keep-alive | capped at 600 s |
| Topic length / levels | 1 KiB / 16 |
| Subscriptions per client | 100 |
| Retained messages | 10,000 or 32 MiB |

## Client libraries

Any MQTT 5 client works: Eclipse Paho (C, Python, Java, Go…), MQTT.js,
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
