# Project Kestrel — Lightweight MQTT 5 Broker in Rust (for Embedded Linux)

> **Kestrel** is a placeholder codename (small, fast, efficient bird). Rename freely.

This folder is the planning and learning handbook for building a small, secure
MQTT 5 broker plus CLI tooling in Rust. The project has two goals of equal
weight:

1. **Ship a real, secure, embedded-grade broker** for embedded Linux gateways
   (256–512 MB RAM, armv7 / aarch64).
2. **Learn Rust properly** — coming from Go, C++ and Python — by building
   something non-trivial, one concept at a time.

Later it adds an **MQTT ↔ DDS bridge**, since DDS is the other common protocol on embedded systems (robots, ROS 2); AMQP is out of scope (see
[08-future-protocols.md](08-future-protocols.md)). It is *not* meant to compete
with RabbitMQ, EMQX or HiveMQ. Think "Mosquitto-sized, written in safe Rust,
secure by default".

## Documents

| # | Document | What it covers |
|---|----------|----------------|
| 00 | [Decisions log](00-decisions.md) | Every decision made so far, why, and the **open questions** still to answer |
| 01 | [Architecture](01-architecture.md) | Workspace layout, crates, data flow, concurrency model, resource budgets |
| 02 | [Rust for Go / C++ / Python devs](02-rust-for-go-cpp-python.md) | Concept map from what you know to Rust, and the traps |
| 03 | [Roadmap: phases & steps](03-roadmap.md) | **The main plan**: 10 phases, each with Rust learning goals, deliverables and exit criteria |
| 04 | [Security](04-security.md) | Threat model, TLS/mTLS, auth, ACLs, DoS limits, supply chain, CRA & IEC 62443 mapping |
| 05 | [Libraries](05-libraries.md) | Crate choices with rationale and alternatives |
| 06 | [CLI design](06-cli.md) | `kestrel` command tree: broker, pub, sub, admin, bench |
| 07 | [Testing, quality & CI](07-testing-and-quality.md) | Unit/property/fuzz/interop tests, cross-compilation, release pipeline |
| 08 | [DDS support plan](08-future-protocols.md) | MQTT 5 + DDS only: the MQTT ↔ DDS bridge, the `hdds` library spike, Phase 10 plan |
| 09 | [Reading the code](09-reading-the-code.md) | How a Rust project is laid out (no `main.rs` yet!) and the syntax you meet in this repo, explained on our own code |
| 10 | [Phase 3 plan](10-phase-3-plan.md) | Router and QoS 0 pub/sub: design, interface contract, how two writer agents split the work, memory budget |
| 11 | [Phase 4 plan](11-phase-4-plan.md) | Sessions, QoS 1/2 delivery, MQTT 5 features: exit criteria (Paho suite), memory budget, work split |
| 12 | [Release plan](12-release-plan.md) | Binaries, Docker image, `.deb` package, SDKs for other languages, user guide, release timeline and open questions |
| 13 | [Phase 5 plan](13-phase-5-plan.md) | `kestrel` CLI, config file, logging (Q11: stderr), graceful shutdown, `kestrel-client` (embedded SDK core): exit criteria and work split |
| 14 | [Phase 6 plan](14-phase-6-plan.md) | security: TLS (ring), mTLS + CRL, Argon2id passwords, ACLs on every path, first-run dev credentials, hot reload, then the 0.1.0 release: exit criteria and work split |
| 15 | [Release 0.1.0 plan](15-release-0.1.0-plan.md) | first public release: packages (tarballs, Docker, .deb, crates.io), cosign signing, crate renames, polish, work split |
| — | [Diagrams](diagrams/README.md) | All Mermaid diagrams: architecture, topic, codec, connections, router |

## How to use this handbook

- Work through [03-roadmap.md](03-roadmap.md) **in order**. Each step names the
  Rust concept it teaches, so the code drives the learning.
- Keep [02-rust-for-go-cpp-python.md](02-rust-for-go-cpp-python.md) open while
  coding; when the borrow checker argues with you, the answer is usually there.
- When you make a design choice, add it to [00-decisions.md](00-decisions.md)
  as a short ADR. Future-you (and contributors) will thank you.

## Project at a glance

| Item | Value |
|------|-------|
| Language | Rust, edition 2024, stable toolchain |
| Runtime | `tokio` (std, embedded Linux) |
| Protocol | MQTT 5.0 only (OASIS standard) |
| Targets | `aarch64-unknown-linux-gnu/musl`, `armv7-unknown-linux-gnueabihf/musleabihf`, `x86_64` for dev |
| Memory goal | < 10 MB RSS idle, < 64 MB with 1,000 connected clients |
| Binary goal | < 6 MB stripped, single binary |
| Security | TLS 1.2/1.3, mTLS, user/password (Argon2id), per-topic ACLs, secure defaults |
| Persistence | In-memory first; disk persistence in Phase 9 |
| License | Apache-2.0 (ADR-007) |
| Effort | ~10 h/week, code-first; v1.0 in roughly 6–8 months |
