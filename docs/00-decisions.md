# 00 — Decisions Log & Open Questions

Lightweight ADR (Architecture Decision Record) log. One entry per decision:
context → decision → consequences. Add new entries at the bottom; never delete,
mark as *Superseded* instead.

---

## Decided

### ADR-001 — Target platform: embedded Linux (std Rust)
- **Context:** Choice between bare-metal MCUs (`no_std`, embassy) and embedded Linux.
- **Decision:** Broker runs on **embedded Linux** (Yocto/Buildroot/Debian-based
  gateways). Use the standard library and `tokio`.
- **Consequences:** Full access to std, threads, filesystem, OpenSSL-free TLS via
  rustls. We still keep the **protocol codec crate free of I/O** (and ideally
  `no_std + alloc` compatible) so an MCU client could reuse it later at no cost.

### ADR-002 — Protocol: MQTT 5.0 only
- **Decision:** Implement MQTT 5.0 only; no 3.1.1.
- **Consequences:** Simpler codec (one version), modern features (reason codes,
  properties, session expiry, topic aliases, flow control, shared subscriptions).
  Clients that only speak 3.1.1 are rejected at CONNECT with reason code
  `0x84 Unsupported Protocol Version`. Revisit only if a real device needs 3.1.1.

### ADR-003 — Minimum hardware: 256–512 MB RAM
- **Decision:** Design for **256 MB** devices as the floor, aarch64 and armv7.
- **Consequences:** Hard limits on per-connection buffers, bounded queues
  everywhere, Argon2 parameters tuned for low memory, no unbounded caches.
  Not chasing sub-1 MB footprints (that would over-complicate the design).

### ADR-004 — Security baseline for v1.0
- **Decision:** TLS 1.2/1.3, mTLS (X.509 client certificates), username/password
  with Argon2id hashes, per-topic ACLs, and a documented CRA / IEC 62443-4-2
  mapping.
- **Consequences:** Security is a first-class phase (Phase 6), not an
  afterthought, and security-relevant design (limits, timeouts) starts in Phase 3.
  See [04-security.md](04-security.md).

### ADR-005 — Persistence: in-memory first
- **Decision:** Sessions, in-flight QoS 1/2 messages and retained messages live
  in memory until Phase 9.
- **Consequences:** Define a `SessionStore` / `RetainStore` **trait** early
  (Phase 4) with an in-memory implementation, so a disk backend slots in later
  without touching the router.

### ADR-006 — CLI scope: pub/sub client, broker admin, bench tool
- **Decision:** One `kestrel` binary with subcommands (`broker`, `pub`, `sub`,
  `admin`, `bench`). See [06-cli.md](06-cli.md).
- **Consequences:** Cargo features allow stripping `bench` from production
  images to save flash.

### ADR-007 — Solo, open source, dual licensed Apache-2.0 OR MIT
- **Consequences:** Public repo, `SECURITY.md`, `cargo-deny` license policy,
  conventional commits. Note: under the EU CRA, free open-source software that
  is **not monetised** is generally out of scope — but we design for CRA
  readiness anyway so that anyone (including you, later) can ship it inside a
  commercial product. See [04-security.md](04-security.md#cra).

### ADR-008 — Learning style: code first, ~10 h/week
- **Consequences:** Every roadmap step produces running code. Theory is
  introduced "just in time" via the concept box in each step.

### ADR-009 — Async runtime: tokio
- **Decision:** `tokio` with a configurable flavour: `current_thread` for
  single-core devices, `multi_thread` with N workers otherwise.
- **Alternatives:** `smol` (smaller, but smaller ecosystem), `embassy` (MCU-only),
  hand-rolled `mio` (great learning, too much yak-shaving).

### ADR-010 — TLS: rustls (no OpenSSL)
- **Decision:** `rustls` via `tokio-rustls`. Crypto provider decided in Phase 6
  (see open question Q3).
- **Consequences:** Memory-safe TLS stack, no system OpenSSL dependency, easy
  static musl builds.

### ADR-011 — Codec validates topic names with `kestrel-topic`
- **Context:** Will Topic, Response Topic (and later PUBLISH topics) must be
  valid topic names. The codec could store raw `String`s and let the broker
  validate, or validate while decoding.
- **Decision:** `kestrel-codec` depends on `kestrel-topic` and decodes those
  fields straight into `TopicName`. Invalid ones fail with
  `DecodeError::InvalidTopicName` (reason code `0x90`).
- **Consequences:** "Parse, don't validate": once a packet is decoded its topics
  are known-good, so router and ACL code never re-check. `kestrel-topic` must
  stay dependency-free and `no_std + alloc` friendly, like the codec.

### ADR-012 — Secrets get a redacting newtype from day one
- **Context:** `#[derive(Debug)]` on `Connect` would print the password in logs,
  test failures and panic messages (threat model: "Logs → credential leakage").
- **Decision:** `Password(Bytes)` with a hand-written `Debug` that prints
  `Password(<redacted>)`; raw access only via `Password::expose()`.
- **Consequences:** Leaks need deliberate code. Phase 6 adds `zeroize` (wipe on
  drop) and constant-time comparison to the same type.

### ADR-013 — Topic names may not start with `$share/`
- **Context:** `cargo fuzz` found that `$share/` was a valid topic *name* but an
  invalid topic *filter*, breaking the invariant "every valid name is a valid
  filter" (used by retained-message lookup and ACL checks).
- **Decision:** `TopicName::parse` rejects names starting with `$share/`
  (`TopicError::SharePrefixInName`). A message published there could never be
  delivered: the prefix is reserved for shared subscription filters.
- **Consequences:** A PUBLISH to `$share/...` fails decoding with reason code
  `0x90 Topic Name invalid`. The invariant holds again and is tested by a
  property test with targeted prefixes plus a fuzz target.

### ADR-014 — `kestrel-codec` and `kestrel-topic` are `no_std + alloc`
- **Context:** ADR-001 asked for a codec an MCU client could reuse. Neither
  crate used anything from `std` beyond what `core` and `alloc` provide.
- **Decision:** both crates are `#![cfg_attr(not(test), no_std)]` with
  `extern crate alloc`; `bytes` and `thiserror` are used without their `std`
  feature. Unit tests still get `std`.
- **Consequences:** the same parser, tests and fuzzing serve the broker and a
  future firmware client. Enforced by building for `thumbv7em-none-eabihf`
  (a target with no `std`) in `make check` and CI. New code in these crates
  imports `String`/`Vec`/`Box` from `alloc::` explicitly. An allocator is
  still required on the device (e.g. `embedded-alloc`).

### ADR-015 — Clients on microcontrollers, broker on Linux only
- **Context:** Devices like ESP32 / STM32 should talk MQTT to the Kestrel
  gateway using our own code. The broker itself stays on embedded Linux
  (ADR-001, ADR-003); running it on an MCU is explicitly out of scope.
- **Decision:** `kestrel-client` (Phase 5) is split in two:
  1. a **sans-I/O client core** (`no_std + alloc`, like the codec): the
     connect / keep-alive / QoS 1-2 / subscribe state machine. It takes
     bytes and time in, gives bytes and events out, and owns no socket or clock;
  2. a thin **tokio adapter** for Linux (used by `kestrel pub/sub` and tests).
  An MCU adapter (`embassy-net`, or ESP-IDF sockets) can be added later on
  top of the same core.
- **Consequences:** The firmware and the CLI share one tested client
  implementation. The core gets the same treatment as the codec: no `std`,
  property tests, fuzzing, `thumbv7em` build in CI.

---

## Open questions (to answer when we reach the phase)

These are **deliberately not assumed**. I'll ask you about each when we get there.

| ID | Question | Needed by | Notes |
|----|----------|-----------|-------|
| Q1 | **musl or glibc** target builds? | Phase 8 | musl = fully static, simpler deploy; glibc = slightly faster allocator, matches Yocto images. Can do both. |
| Q2 | **Admin API transport**: MQTT control topics (`$CONTROL/...`, Mosquitto dynsec style) vs. Unix domain socket vs. local HTTP? | Phase 7 | Recommendation: MQTT control topics — reuses auth/TLS/ACL, zero extra deps. |
| Q3 | rustls **crypto provider**: `aws-lc-rs` (default, FIPS-capable, needs cmake + C toolchain to cross-compile) vs. `ring` (easier cross-compile)? | Phase 6 | Do you need FIPS 140-3 anywhere? |
| Q4 | **Certificate revocation**: CRL files, OCSP, or short-lived certs only? | Phase 6 | Embedded fleets often have no OCSP reachability; CRL file reload is the pragmatic default. |
| Q5 | Do you need **MQTT over WebSockets** (browser dashboards)? | Phase 7+ | Adds `tokio-tungstenite`. |
| Q6 | **Persistence backend**: `redb`, `fjall`, or a custom append-only log? Flash type (eMMC, SD, raw NAND/UBIFS)? | Phase 9 | Drives write-amplification strategy. |
| Q7 | **DDS scope**: MQTT↔DDS bridge, or a native minimal DDS participant? Interop with ROS 2 needed? | Phase 10 | DDS is brokerless — see [08](08-future-protocols.md). |
| Q8 | **AMQP version**: 1.0 (ISO standard, peer-to-peer capable) or 0-9-1 (RabbitMQ classic)? | Phase 10 | Recommendation: 1.0. |
| Q9 | Is there a **real product / device** this will ship in (affects CRA classification, support period)? | Phase 8 | |
| Q10 | Should the broker support **bridging** to an upstream cloud broker (edge → cloud)? | Phase 7+ | Very common on gateways. |
| Q11 | Logging target on device: journald, syslog, file with rotation, or stdout only? | Phase 5 | |
