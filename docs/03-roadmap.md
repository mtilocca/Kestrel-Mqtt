# 03 — Roadmap: Phases & Steps

Each phase has a **goal**, the **Rust concepts** it teaches (with an analogy to
Go/C++/Python), concrete **steps**, and **exit criteria**. Don't move on until
the exit criteria pass; that is how the learning sticks.

Estimates assume ~10 h/week, code first.

| Phase | Name | Est. | Milestone |
|-------|------|------|-----------|
| 0 | Toolchain & Rust warm-up | 1–2 wk | Topic-filter matcher crate with tests |
| 1 | MQTT 5 codec (sans-I/O) | 3–4 wk | Encode/decode every MQTT 5 packet, fuzzed |
| 2 | First async server | 1–2 wk | `mosquitto_sub` connects and pings |
| 3 | Router: multi-client QoS 0 | 2–3 wk | Pub/sub works between real clients |
| 4 | Sessions, QoS 1/2, MQTT 5 features | 4–5 wk | Passes the Paho MQTT 5 interop tests (core set) |
| 5 | CLI pub/sub, config, logging | 2 wk | `kestrel pub/sub` + TOML config + graceful shutdown |
| 6 | Security | 4 wk | TLS, mTLS, Argon2 passwords, ACLs, DoS limits |
| 7 | Admin, observability, bench | 3 wk | `kestrel admin`, `$SYS`, `kestrel bench` |
| 8 | Embedded hardening & v1.0 release | 3 wk | Cross-compiled, sized, SBOM, signed release |
| 9 | Persistence | 3 wk | Sessions/retained survive reboot |
| 10 | DDS: MQTT ↔ DDS bridge | 7–9 wk | See [08](08-future-protocols.md) |

**v1.0 ≈ end of Phase 8 (~6–7 months).**

---

## Phase 0 — Toolchain & Rust warm-up (1–2 weeks)

**Goal:** Get fluent with cargo and the ownership basics on a tiny, useful piece of
the broker.

**Rust concepts:** ownership & borrowing, `&str` vs `String`, `Vec`, slices,
iterators, `Option`/`Result`, modules, unit tests, doc tests.

### Steps
1. Install via `rustup`; add `rust-analyzer` to your editor; `cargo install
   cargo-watch cargo-nextest`.
2. Do ~30 Rustlings exercises (move semantics, structs, enums, error handling).
3. `cargo new --lib kestrel-topic` inside a workspace.
4. Implement `TopicName::parse(&str) -> Result<TopicName, TopicError>` following
   MQTT 5 §4.7: no wildcards, no NUL, length ≤ 65,535 bytes UTF-8.
5. Implement `TopicFilter::parse` with `+` and `#` rules (`#` last only,
   wildcards occupy a whole level, `$share/` prefix recognised but kept separate).
6. Implement `fn matches(filter: &TopicFilter, topic: &TopicName) -> bool`,
   including the rule that `#`/`+` don't match topics starting with `$` at the
   first level.
7. Table-driven tests (like Go) plus a `proptest` property:
   "a filter built by replacing any level of a topic with `+` always matches it".

> **Analogy:** `TopicName` is a "newtype": like a Go `type TopicName string`
> with a validating constructor, except the compiler makes it impossible to get
> one without validation.

**Exit criteria:** `cargo test`, `cargo clippy -- -D warnings` and `cargo fmt
--check` are clean; ≥ 40 test cases; you can explain why `fn first_level(&self)
-> &str` doesn't need an explicit lifetime.

---

## Phase 1 — MQTT 5 codec, sans-I/O (3–4 weeks)

**Goal:** A pure library that turns bytes into typed packets and back. It must
never panic on any input.

**Rust concepts:** enums with data, exhaustive `match`, custom error types
(`thiserror`), traits (`Encode`/`Decode`), the `bytes` crate (`Buf`/`BufMut`),
**lifetimes** for zero-copy decoding, `#[derive]`, `checked_*` arithmetic,
property tests and fuzzing.

### Steps
1. Read MQTT 5.0 spec chapters 1–3 (data representation, packet format). Make a
   one-page cheat sheet of fixed header, variable byte integer and properties.
2. Primitives: variable byte integer (max 4 bytes; reject 5th), two-byte int,
   four-byte int, UTF-8 string (reject U+0000 and surrogates), binary data,
   string pair.
3. `enum Packet { Connect(Connect), ConnAck(ConnAck), Publish(Publish), PubAck(..),
   PubRec(..), PubRel(..), PubComp(..), Subscribe(..), SubAck(..), Unsubscribe(..),
   UnsubAck(..), PingReq, PingResp, Disconnect(..), Auth(..) }`.
4. Properties: a typed `Properties` struct per packet type. Reject duplicate
   properties where the spec forbids them, and properties not allowed on that
   packet (protocol error `0x82`).
5. Reason codes as a `#[repr(u8)] enum ReasonCode` with `TryFrom<u8>`.
6. `fn decode(buf: &mut BytesMut, max_packet_size: u32) -> Result<Option<Packet>,
   DecodeError>`. `Ok(None)` means "need more bytes" (streaming-friendly).
7. Encoder writing into `BytesMut`; compute remaining length first.
8. Round-trip tests: `decode(encode(p)) == p` with `proptest` strategies that
   generate arbitrary valid packets.
9. Golden tests: capture real packets from `mosquitto_pub -V mqttv5` with
   Wireshark and assert byte-exact decode.
10. `cargo fuzz` target: feed arbitrary bytes to `decode`; run it for ≥ 1 hour.
    No panics, no OOM (enforce `max_packet_size` *before* allocating).

> **Analogy:** `match` on `Packet` is a Go type switch that the compiler
> guarantees is complete. Add a new packet variant and every `match` that forgot
> it fails to compile. In C++ terms, `std::variant` + `std::visit`, minus the pain.

> **Security note:** this crate parses untrusted input. Lint
> `clippy::indexing_slicing` and `arithmetic_side_effects` here. Use `buf.get(..)`
> and `checked_add`.

**Exit criteria:** all 15 packet types round-trip; fuzzing finds nothing in 1 h;
codec crate has zero `unwrap()` in non-test code; `kestrel-codec` builds with
`#![no_std]` + `alloc` (optional stretch goal, behind a feature flag).

---

## Phase 2 — First async server (1–2 weeks)

**Goal:** Accept TCP connections, decode CONNECT, answer CONNACK, handle
PINGREQ, enforce keep-alive. One client at a time is fine.

**Rust concepts:** `async`/`await`, futures are lazy, `tokio::main`,
`TcpListener`, `tokio::spawn`, `Send + 'static` bounds, `tokio_util::codec::
{Decoder, Encoder, Framed}`, `tokio::select!`, `tokio::time::timeout`.

### Steps
1. **Do the Tokio tutorial (mini-redis) first.** ~6–8 hours, worth it.
2. Implement `tokio_util::codec::Decoder/Encoder` for your Phase 1 codec, so
   `Framed<TcpStream, MqttCodec>` yields `Packet`s.
3. Accept loop → `tokio::spawn(handle_connection(stream))`.
4. CONNECT must be the first packet, within `connect_timeout`; otherwise close.
5. Reply CONNACK with server properties (Receive Maximum, Maximum Packet Size,
   Topic Alias Maximum, Retain Available, Shared Subscription Available...).
6. Keep-alive: if nothing received in 1.5 × keep-alive, disconnect (`0x8D`).
   Use `select!` between "next packet" and "keepalive deadline".
7. Test with `mosquitto_sub -V mqttv5 -t test -d` and watch the debug output.

> **Analogy:** `tokio::spawn` ≈ `go func()`. `select!` ≈ Go `select`. The big
> difference: a Rust future does nothing until awaited/spawned, and dropping a
> future cancels it. That is how timeouts work.

**Exit criteria:** `mosquitto_sub` and MQTTX connect, stay connected, ping and
disconnect cleanly; a silent TCP client is dropped after `connect_timeout`.

---

## Phase 3 — Router: multi-client pub/sub at QoS 0 (2–3 weeks)

**Goal:** Real publish/subscribe across many clients, retained messages and
will messages, all bounded.

**Rust concepts:** `Arc`, `mpsc` (bounded), the actor pattern, `HashMap`, a trie
with `Box`/`HashMap` children, `Drop` for cleanup, `bytes::Bytes` zero-copy
sharing, `tracing` spans.

### Steps
1. Create `kestrel-core` with `Message`, `RouterCmd`, and the router task.
2. Subscription trie: node = `HashMap<String, Node>` + `plus: Option<Box<Node>>`
   + `hash: Vec<SubscriberRef>` + `subscribers: Vec<SubscriberRef>`. Match a
   topic level by level.
3. Each connection gets a bounded `mpsc::Sender<Outbound>` registered with the
   router on CONNECT; the connection task `select!`s between socket reads and
   its outbound receiver.
4. SUBSCRIBE/SUBACK, UNSUBSCRIBE/UNSUBACK (QoS 0 granted for now).
5. PUBLISH QoS 0 fan-out; respect MQTT 5 subscription option **No Local**.
6. Retained messages: store on publish with retain flag; empty payload deletes;
   deliver on subscribe according to **Retain Handling** option (0/1/2).
7. Will message: publish on abnormal disconnect; honour **Will Delay Interval**.
8. Client ID takeover: a second CONNECT with the same ID disconnects the first
   (`0x8E Session taken over`).
9. Enforce limits from [01-architecture.md §6](01-architecture.md#6-resource-budget-targets-for-a-256-mb-device).
10. Integration test: spin up broker on port 0, connect 100 `rumqttc` clients,
    publish, assert delivery.

> **Analogy:** this is exactly the Go pattern of a goroutine that owns a map and
> receives commands over a channel. Rust makes it *the* path of least resistance
> because the router state has one owner and no lock.

**Exit criteria:** 100 concurrent clients pub/sub correctly; retained + will
work; a slow subscriber can't make broker memory grow without bound (test it!).

---

## Phase 4 — Sessions, QoS 1/2 and MQTT 5 features (4–5 weeks)

**Goal:** Feature-complete MQTT 5 broker (minus enhanced auth).

**Rust concepts:** state machines with enums, traits + `dyn Trait`
(`SessionStore`), generics vs trait objects, `Instant`/timers, `HashMap`
entry API, `BTreeMap` for ordered packet IDs, typestate pattern (optional).

### Steps
1. Packet identifier allocator per session (1..=65535, skip in-use).
2. **QoS 1:** PUBLISH → PUBACK in both directions; retry on reconnect
   (MQTT 5: resend unacked only on reconnect, with DUP=1).
3. **QoS 2:** PUBREC/PUBREL/PUBCOMP state machine. Model it as
   `enum InflightState { AwaitPubRec, AwaitPubComp, .. }`; exactly-once
   semantics on inbound by tracking received packet IDs.
4. Sessions: Clean Start + **Session Expiry Interval**; offline queueing for
   persistent sessions (bounded!); `SessionStore` trait + `MemorySessionStore`.
5. Flow control: **Receive Maximum** both ways; **Maximum Packet Size** (don't
   send packets the client can't take; drop + log per spec).
6. **Message Expiry Interval:** drop expired queued messages; decrement on forward.
7. **Topic Aliases** (inbound from clients; outbound optional).
8. **Shared subscriptions** `$share/{group}/{filter}`: round-robin first, then
   least-loaded.
9. **Subscription Identifiers**, **User Properties**, **Request/Response**
   (Response Topic + Correlation Data pass-through), **Payload Format Indicator**
   (validate UTF-8 if set to 1), **Server Keep Alive**, **Assigned Client
   Identifier** for empty client IDs.
10. DISCONNECT with reason codes from both sides; **Reason String** only when the
    client allows (Request Problem Information).
11. Run the **Eclipse Paho MQTT 5 interoperability test suite** (Python
    `paho.mqtt.testing` client tests) against the broker. Fix failures.

**Exit criteria:** Paho MQTT 5 client test suite passes (excluding enhanced auth);
QoS 2 exactly-once proven by a test that kills and reconnects the client mid-flow.

---

## Phase 5 — CLI pub/sub, config, logging, shutdown (2 weeks)

**Goal:** Usable tooling and an operable daemon.

**Rust concepts:** `clap` derive macros, `serde` derive, `anyhow` in binaries vs
`thiserror` in libraries, `tracing` + `tracing-subscriber`, signal handling,
`CancellationToken`, feature flags in `Cargo.toml`.

### Steps
1. `kestrel-client`: a minimal client built on your codec (connect,
   publish QoS 0/1/2, subscribe, auto ping). It's also your test client.
   Per ADR-015, build it as a **sans-I/O, `no_std` core** (state machine:
   bytes + time in, bytes + events out) plus a thin tokio adapter, so the
   same core can later run in ESP32 / STM32 firmware.
2. `kestrel pub` and `kestrel sub` per [06-cli.md](06-cli.md).
3. `kestrel broker --config /etc/kestrel/kestrel.toml`: typed config, validation
   errors with line numbers (`toml` gives spans).
4. Structured logging with `tracing`: JSON or compact text; per-connection span
   with client ID and remote address. Never log passwords or payloads by default.
5. Graceful shutdown: SIGTERM/SIGINT → cancel token → listeners stop → clients get
   DISCONNECT `0x8B` → wait up to N s → exit 0.
6. Answer open question **Q11** (log target).

**Exit criteria:** you can run the broker with a config file, use `kestrel sub`
and `kestrel pub` against it and Mosquitto interchangeably, and `systemctl stop`
is clean.

---

## Phase 6 — Security (4 weeks)

**Goal:** Meet the v1.0 security baseline. Details in [04-security.md](04-security.md).

**Rust concepts:** working with external crypto crates safely, `zeroize`,
constant-time comparison (`subtle`), `spawn_blocking` for CPU-bound work,
`Arc<ArcSwap<T>>` (or `RwLock`) for hot-reloadable config, newtypes for
secrets (`struct Password(SecretString)` with redacted `Debug`).

### Steps
1. Write the **threat model** (STRIDE table in 04-security.md). Before code!
2. TLS listener (`tokio-rustls`): TLS 1.2 + 1.3, configurable cipher suites,
   PEM cert/key loading, decide **Q3** (crypto provider).
3. **mTLS**: `WebPkiClientVerifier` with a CA bundle; map certificate identity
   (CN or SAN URI/DNS, configurable) → username; optionally require
   cert-identity == MQTT client ID.
4. **Revocation:** CRL file support (decide **Q4**).
5. Password file: `kestrel admin passwd add` writes Argon2id PHC strings. Verify
   in `spawn_blocking`. Tune params for 256 MB devices (e.g. m=19 MiB, t=2, p=1
   per OWASP, configurable).
6. **ACL engine:** rules by user/role with `read`/`write`/`deny`, topic patterns
   with `%u` (username) and `%c` (client ID) substitution. Deny by default.
   Enforce on PUBLISH (write), SUBSCRIBE (read) **and** at delivery time
   (in case rules changed).
7. **DoS hardening:** connection rate limit per IP, max connections per IP,
   CONNECT timeout, auth-failure backoff, max inflight, max packet size, max
   subscriptions — all tested.
8. Hot reload on SIGHUP: certs, CRL, password file, ACLs; existing connections
   re-evaluated against new ACLs.
9. Security tests: invalid certs, expired certs, wrong CA, revoked cert,
   brute-force attempt, ACL bypass attempts (`+`/`#` subscribe, `$SYS` access,
   shared subscription filter tricks).

**Exit criteria:** anonymous and plain-TCP are off by default; every item in
04-security.md §5 checklist is ticked; `testssl.sh` against the listener shows
no weak protocols/ciphers.

---

## Phase 7 — Admin, observability, bench (3 weeks)

**Rust concepts:** serde JSON, designing a small internal API, `hdrhistogram`,
measuring before optimising, `criterion` microbenchmarks.

### Steps
1. Decide **Q2** (admin transport). Implement admin commands: list clients,
   kick client, user add/remove/passwd, role/ACL edit, reload, stats.
2. `$SYS/broker/...` topics: uptime, clients connected, messages in/out,
   bytes in/out, dropped, retained count, memory (from `/proc/self/statm`).
   Restricted by ACL.
3. Optional Prometheus text endpoint behind a Cargo feature.
4. `kestrel admin ...` CLI.
5. `kestrel bench`: N publishers, M subscribers, payload size, QoS, rate;
   output throughput and p50/p99/p999 latency.
6. Benchmark on real hardware (Pi 3/4 class). Record baselines in
   `docs/benchmarks.md`. **Only now** consider the shared-state router (see
   architecture §4).
7. Decide **Q5** (WebSockets) and **Q10** (bridging) — implement if needed.

**Exit criteria:** admin works end-to-end over TLS with an admin role; bench
numbers recorded on target hardware.

---

## Phase 8 — Embedded hardening & v1.0 release (3 weeks)

**Rust concepts:** cross-compilation, target triples, `[profile.release]` tuning,
`cargo-bloat`, allocators, release engineering.

### Steps
1. Decide **Q1** (musl/glibc). Cross-build with `cargo-zigbuild` or `cross` for
   armv7 and aarch64. CI builds all targets.
2. Size: `opt-level = "s"` or `"z"`, `lto = "fat"`, `codegen-units = 1`,
   `panic = "abort"`, `strip = true`. Measure with `cargo bloat`.
3. Memory profiling on target (`heaptrack`, or `dhat` feature build); hit the
   budget in architecture §6.
4. Long-running soak test (≥ 72 h) with bench tool; watch RSS for leaks.
5. systemd unit + hardening; example Yocto/Buildroot recipe (stretch).
6. Supply chain: `cargo deny check`, `cargo audit`, **SBOM** (CycloneDX via
   `cargo cyclonedx`), embed dependency info with `cargo auditable`.
7. Signed releases (Sigstore/cosign or minisign), reproducible-ish builds,
   checksums, `CHANGELOG.md`.
8. `SECURITY.md` with disclosure policy; CRA/IEC 62443 mapping doc finished.
   Answer **Q9**.
9. Tag **v1.0.0**.

**Exit criteria:** release artifacts for 3+ targets, SBOM, signatures, docs;
soak test shows flat memory.

---

## Phase 9 — Persistence (3 weeks)

**Rust concepts:** trait-based backends, serialisation formats (`postcard`/
`bincode`), crash consistency, `fsync` semantics, `spawn_blocking` for disk I/O.

### Steps
1. Decide **Q6** (backend + flash type).
2. Implement `SessionStore`/`RetainStore` on disk. Batch writes; configurable
   flush interval vs. durability trade-off (document it).
3. Flash-wear awareness: append-only log + periodic compaction, or a store with
   low write amplification; avoid rewriting on every QoS 0 message.
4. Power-loss test: `kill -9` and real power cuts on a test device in a loop;
   verify no corruption and QoS 1/2 guarantees.

**Exit criteria:** sessions, in-flight QoS 1/2 and retained messages survive
`kill -9` and power loss in 100 consecutive trials.

---

## Phase 10 — DDS: MQTT ↔ DDS bridge (7–9 weeks)

Kestrel supports MQTT 5 and DDS only (ADR-027). Kestrel joins a DDS domain as
one participant (candidate library: `hdds`) and maps selected DDS topics ⇄
MQTT topics, e.g. ROS 2 robot data to MQTT dashboards and the cloud.
The full plan is in [08-future-protocols.md](08-future-protocols.md):
10.1 library spike (can run earlier, e.g. during Phase 5), 10.2 core
preparation, 10.3 `kestrel-dds` bridge MVP, 10.4 security and hardening,
10.5 interop CI with Cyclone DDS and ROS 2.
