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

### ADR-007 — Solo, open source, licensed Apache-2.0
- **Changed 2026-11-30:** originally dual Apache-2.0 OR MIT; now
  **Apache-2.0 only** (decided by the user). Apache-2.0 includes an explicit
  patent grant, which matters for a broker shipped inside commercial
  devices. Dependencies may still be MIT, BSD, ISC… (`deny.toml`).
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

### ADR-016 — Phase 2 crate layout, binary and development port
- **Context:** Phase 2 brings the first async code and the first `main()`.
- **Decision:** `kestrel-mqtt` holds the tokio side of the protocol
  (`MqttCodec`, `handle_connection`, `Session`); `kestrel-broker` holds the
  accept loop, broker-wide limits and a thin `kestrel-broker` binary. The
  connection code is generic over `AsyncRead + AsyncWrite`, so TLS (Phase 6)
  and in-memory test pipes reuse it unchanged. Default bind is
  `127.0.0.1:1884`: localhost only (secure by default), and not 1883 so it
  doesn't clash with a Mosquitto already running during development.
- **Consequences:** `kestrel-cli` (Phase 5) replaces the temporary binary and
  brings a config file; the standard port 1883 becomes the configured default
  there. The runtime flavour is chosen with `KESTREL_WORKER_THREADS`
  (`1` = current-thread, ADR-009).

### ADR-017 — Connection = async I/O shell around a synchronous `Session`
- **Context:** Protocol rules (what to answer, when to disconnect) are easy
  to get wrong and hard to test through sockets and timers.
- **Decision:** `Session::handle(packet) -> Action` is plain synchronous code
  with no I/O (same sans-I/O idea as the codec). `handle_connection` only reads,
  writes and runs timers. Async behaviour (timeouts, keep-alive) is tested over
  `tokio::io::duplex` with a paused clock (`start_paused = true`), real TCP
  only for the accept loop.
- **Consequences:** fast deterministic tests (a 45 s keep-alive test runs in
  microseconds). Phase 3 grows `Session` (subscriptions, routing commands);
  the I/O shell gains a second `select!` branch for outbound messages.

### ADR-018 — CONNACK advertises only what the broker really does
- **Context:** Until Phase 3 there is no routing, no retained store, no shared
  subscriptions, no subscription identifiers, no topic aliases.
- **Decision:** CONNACK sends Retain Available = 0, Shared Subscription
  Available = 0, Subscription Identifiers Available = 0, no Topic Alias Maximum
  (= 0). Clients that use them anyway are disconnected with the matching reason
  code (`0x9A`, `0xA1`, `0x94`). A CONNECT whose **Will has Retain = 1** is refused
  with CONNACK `0x9A` [MQTT-3.2.2-13]. SUBSCRIBE / PUBLISH get honest stub acks
  (QoS 0 granted; `0x10 No matching subscribers`); UNSUBSCRIBE gets `0x00 Success`
  to mirror the granted SUBACK (there is no subscription table to consult yet),
  except `0x11 No subscription existed` for `$share/` filters, which SUBACK refused.
- **Shared subscription filters:** the spec allows either DISCONNECT `0x9E` or a
  per-filter `0x9E` in SUBACK. We chose the lenient per-filter reading: the other
  filters of the same SUBSCRIBE still succeed and the client stays connected.
- **Wills** (without Retain) are accepted but **not published yet**: there is
  no router before Phase 3. A client relying on its Will today gets nothing.
- **Consequences:** real clients work and adapt (mosquitto_pub clears RETAIN
  itself when Retain Available = 0). Each flag flips as its phase lands.

### ADR-019 — Every connection is bounded
- **Context:** Security baseline (docs/04): limits from the first line of
  network code.
- **Decision:** connect timeout (10 s), keep-alive enforcement (1.5 × K),
  **keep-alive capped at 600 s by default** (a client asking for more, or for 0,
  is told 600 via Server Keep Alive), write timeout (10 s: a client that never
  reads can't pin a task), max connections via a semaphore, memory bounds of
  ADR-020. Over the connection limit, sockets are closed right after accept (no
  CONNACK: that would require reading CONNECT first). MQTT 3.x clients get a
  3.1.1-format CONNACK "unacceptable protocol version" they can parse. After
  any final packet (DISCONNECT, refusing CONNACK) the socket is closed
  **gracefully**: write half shut down (FIN), then input drained for at most
  1 s / 64 KiB, so a TCP reset can't destroy the final packet before the client
  reads it.
- **Keep-alive trade-off:** without a cap, `keep_alive = 0` lets a vanished
  client (power cut, half-open TCP) hold a connection slot forever. With 600 s
  it's freed within 15 minutes; battery devices that wanted to ping less often
  must ping every 10 minutes. Configurable (`max_keep_alive`, `None` = no cap).
- **Consequences:** per-IP limits, rate limiting and a polite `0x97`/`0x89`
  refusal for overload are Phase 6 refinements. Accept errors (e.g. EMFILE) back
  off from 10 ms to 1 s and are logged at most every 10 s.

### ADR-020 — Memory per connection is bounded, not just limited
- **Context:** Review findings F1 and N1–N3: 1,000 clients each sending one
  256 KiB packet left the broker at 277 MB, because the read buffer kept that
  packet's allocation; half-sent packets or CONNECTs held 260 MB; a legal 16 KiB
  CONNECT of tiny User Properties, kept for the whole connection, decoded to
  ~190 KB (209 MB for 1,000); a 256 KiB UNSUBSCRIBE left an 87 KB reply buffer
  behind (114 MB). docs/01 §6 targets < 64 MB with 1,000 clients.
- **Decision:**
  1. **Before CONNACK only small packets** (`small_packet_limit`, 16 KiB): an
     unauthenticated socket can't make us buffer more. 16 KiB fits any realistic
     CONNECT (client id, credentials, a will message up to ~15 KiB).
  2. **Large packets reserve from a broker-wide budget** (`large_packet_budget`,
     32 MiB) while they arrive, sized from the fixed header before the body is
     buffered (`kestrel_codec::packet_size`). If the budget is used up: DISCONNECT
     `0x97 Quota exceeded`. Reservations are semaphore permits, returned by
     `Drop` when the packet completes or the connection ends, so they can't leak.
  3. **Exact buffer growth:** the read buffer grows to the announced packet size,
     not by doubling.
  4. **Shrink after use:** after a large packet the read buffer is replaced by a
     fresh 4 KiB one. Checking `capacity()` is not enough: after `split_to` the
     emptied buffer still shares the packet's allocation and reclaims it on the
     next read, so the codec flags large packets explicitly.
  5. **Client ids** over `max_client_id_len` (256 bytes) are refused with CONNACK
     `0x85`; client-chosen strings are truncated to 64 characters in logs.
  6. **The client's Maximum Packet Size** is honoured on everything we send
     [MQTT-3.1.2-24]. We send no optional properties (Reason String, User
     Property) that could be dropped to make a packet fit; the remaining
     CONNACK properties can't be left out (Assigned Client Identifier is
     mandatory for an empty client id, and absent capability properties mean
     "supported"). A CONNACK that doesn't fit isn't sent and the connection is
     closed; any later reply that doesn't fit is replaced by a 3-byte
     DISCONNECT `0x95` (plain close if even that doesn't fit).
  7. **The CONNECT is not kept** (N1): after CONNACK only the keep-alive and the
     Will survive, the Will with its `Bytes` fields copied out of the receive
     buffer (`Bytes::copy_from_slice`) so they don't pin it.
  8. **Per-packet limits** (N1, N2): at most `max_user_properties` = 32 User
     Properties per packet (CONNECT: its own plus the Will's) and
     `max_topic_filters` = 32 filters per SUBSCRIBE / UNSUBSCRIBE. Over the limit:
     CONNACK `0x95` before connect, DISCONNECT `0x95` after. `0x95 Packet too
     large` was chosen over `0x99 Payload format invalid` (which is about the
     application payload): the packet is legal MQTT but bigger, in structure,
     than this server accepts. The limits are checked after decoding, so one
     oversized packet still costs a transient allocation (up to a few MB for
     256 KiB of tiny items) while it's decoded and refused; that's bounded by
     the number of worker threads, and freed at once.
  9. **The write buffer** starts at 1 KiB (not `Framed`'s 8 KiB) and, like the
     read buffer, is swapped for a fresh one after a reply over 16 KiB. It has
     the same shared-allocation trap (after a write, `advance` moves its start
     inside the same allocation), so the codec flags large encodes too.
  10. **Large packets must complete within `large_packet_timeout`** (30 s,
      ≥ ~9 KB/s for 256 KiB) or get DISCONNECT `0x97` (N3). Trade-off: without
      it, 128 clients sending 256 KiB minus 10 bytes could hold the whole budget
      for 1.5 × keep-alive (up to 900 s) and lock every other client out of
      large messages; with it, the lock-out lasts at most ~60 s (the check
      runs at least once per period, so a stall is noticed within 2 × 30 s), and
      clients on links slower than ~9 KB/s can't send 256 KiB messages.
- **Measured** (macOS `phys_footprint`, 1,000 clients, release build, reviewer
  scripts; before → after):

  | Attack | Before | After |
  | --- | --- | --- |
  | idle clients (reference) | 12 MB | 10 MB |
  | one 256 KiB PUBLISH each, then idle (`big`) | 277 MB | 11 MB |
  | 256 KiB PUBLISH minus 10 bytes each (`partial`) | 260 MB | 34 MB (budget-capped) |
  | 256 KiB CONNECT header (`preconnect`) | 260 MB | 1.5 MB (refused from the header) |
  | 16383 of 16384 CONNECT bytes (`pre16k`) | 24 MB | 22 MB |
  | 16383 of 16384 PUBLISH bytes (`under16k`) | 30 MB | 27 MB |
  | 16 KiB CONNECT of tiny User Properties (`props`) | 209 MB | 2 MB (refused, `0x95`) |
  | 16 KiB CONNECT with ~16 KB Will (`willpin`) | 29 MB | 38 MB (Will copied and kept) |
  | 256 KiB UNSUBSCRIBE, read the UNSUBACK (`unsub_read`) | 114 MB | 8 MB (refused, `0x95`) |
  | 256 KiB SUBSCRIBE, read the SUBACK (`sub_read`) | 94 MB | 7 MB (refused, `0x95`) |
  | `unsub_read` then `under16k` (`combo`) | 123 MB | 10 MB |
  | all at once: 128 budget holders + 872 × (16 KB Will + 16383-byte PUBLISH) | (n/a) | 47 MB |

- **Worst case on paper** (defaults): 1,000 × (≤ 16 KiB pending read + ≤ 16 KiB
  copied Will + 1 KiB write + task) + 32 MiB budget ≈ 65 MB; the combined attack
  above measured 47 MB. Not counted: the transient decode cost of a refused
  oversized packet (point 8). Lowering `large_packet_budget` or
  `small_packet_limit` lowers the bound proportionally.
- **Consequences:** a client sending large messages while the budget is full is
  disconnected rather than slowed down (simpler; backpressure can be revisited
  with Phase 7 benchmarks). Phase 3 must keep in mind that a queued message's
  payload `Bytes` keeps its whole receive allocation alive, and must count
  retained Wills and queued messages against a memory budget of their own.

### ADR-021 — Router fan-out: try_send, three outbox limits, one budget
- **Context:** Phase 3 fans each PUBLISH out to every matching subscriber
  through one router task (actor, docs/01 §4). A subscriber that doesn't read
  must not stall the router, and queued messages must not grow without bound
  on a 256 MB device. A count limit alone isn't enough (1,000 × 256 KB).
- **Decision:**
  1. The router never awaits a connection: deliveries are `try_send` into a
     per-connection outbox. If a limit is hit, the QoS 0 delivery is dropped
     and counted (`RouterStats::dropped_deliveries`).
  2. Each outbox is bounded by **messages** (default 1,000, docs/01 §6) and
     **bytes** (default 1 MiB: `Message::size` plus each delivery's own
     overhead, see ADR-029). One message larger than
     the byte limit is still accepted into an *empty* outbox, so every
     message can make progress.
  3. A **broker-wide byte budget** for everything queued (default 32 MiB,
     `RouterConfig::outbox_budget_bytes`). A message fanned out to N
     subscribers is one `Arc` in memory, so it is charged **once** (an
     `Arc<Charge>` shared by its queued copies) and released when the last
     copy is received or its outbox is dropped. If it doesn't fit, nobody
     gets it.
  4. Disconnect orders (takeover) use a separate control lane that the
     receiver checks first, so a full queue can't hold up `0x8E`.
- **Why 32 MiB:** the same size as the retained store and Phase 2's
  large-packet budget. *Correction (Phase 3 review):* the earlier claim
  "~130 MB in all" was wrong. It left out the per-delivery overhead, the
  router command channel, write buffers of stalled subscribers and stored
  subscriptions, which the review pushed to 129–572 MB. ADR-028 to ADR-030
  bound each of those; the measured worst cases after the fixes are in
  ADR-029.
- **Consequences:** under overload, QoS 0 subscribers lose messages instead
  of the broker running out of memory or slowing every client down. QoS 1/2
  (Phase 4) will need flow control instead of dropping (Receive Maximum,
  offline queues).

### ADR-022 — Takeover and Wills without sessions (Phase 3)
- **Context:** Phase 3 has no session state (Phase 4). Spec 3.1.4: a CONNECT
  with a client id already connected closes the old connection (`0x8E`).
  Spec 3.1.2.5: the Will is published when the connection closes without a
  normal DISCONNECT, after the Will Delay Interval, *unless* a new connection
  for the same client id is opened before the delay elapses.
- **Decision:**
  - Takeover: the old connection gets `Outbound::Disconnect(SessionTakenOver)`
    on its control lane; its subscriptions are removed (no sessions). Its
    later `disconnect(old_connection, ..)` doesn't touch the new connection.
  - *Revised after the Phase 3 review (P7):* the old connection's Will **is
    published** if its delay is 0. Spec 3.1.4 says the existing client's Will
    "is published as described in section 3.1.2.5", and with Session Expiry
    granted as 0 its session ends with it; Mosquitto behaves the same. A
    Will with a delay > 0 is discarded: the client reconnected before the
    delay elapsed, which cancels it (spec 3.1.3.2.2). The router remembers
    taken-over connections (`taken_over`) until they report their
    disconnect.
  - Delayed Wills wait in the router (timer inside the actor's `select!`),
    one per client id; reconnecting cancels it. Delay capped at
    `max_will_delay_secs` (default 1 day, docs/01 §6).
  - At most `max_pending_wills` (default 1,000, the connection limit) wait at
    once. Beyond that a Will is published immediately rather than lost
    (counted in `RouterStats::wills_published_early`).
- **Consequences:** bounded memory for wills.
- *Revised in Phase 4 (ADR-031):* the router itself publishes a Will at the
  earlier of Will Delay and the session's granted expiry (a session ending
  ends the wait). With Clean Start 0, a takeover keeps the session: the new
  connection inherits subscriptions, queued messages and the old connection's
  unacknowledged QoS 1/2 deliveries; with Clean Start 1 the session is
  discarded. In both cases the old connection's delay-0 Will is published and
  a delayed one is cancelled, because the client is back ([MQTT-3.1.3-9]).

### ADR-023 — Subscription tree and retained store
- **Context:** fan-out must find matching subscriptions without testing every
  filter; retained messages must be found by filter on SUBSCRIBE; both must
  stay bounded and must not crash on hostile input.
- **Decision:**
  - `kestrel_topic::SubscriptionTree<V>`: a trie over topic levels (literal
    children in a sorted `Vec`, see ADR-028; a `+` child; `#` values per
    node). `no_std`, and binary search can't be degraded by colliding keys. Matching, removal **and dropping** are iterative: a recursive walk
    or the default recursive `Drop` overflowed the stack on a 30,000-level
    filter in testing, which would abort the broker. Property-tested against
    brute-force `matches()`.
  - One delivery per client per publish even when several of its filters
    match, carrying all their Subscription Identifiers. Its RETAIN flag is
    the published flag if any matching subscription has Retain As Published.
  - `RetainedStore` trait (Phase 9 adds disk) with `MemoryRetainedStore`:
    10,000 messages / 32 MiB. Over a limit the new message is refused *and*
    the topic's previous value removed, so subscribers never get a stale
    value. Lookups walk a topic trie (ADR-030; originally a full scan, which
    the review showed one client could use to slow everyone down). No Local doesn't apply to retained
    messages sent on SUBSCRIBE (stored state, not a forwarded publish).
  - Every subscription is granted QoS 0 in Phase 3; `$share/` filters are
    refused (`SharedNotSupported`) until Phase 4.
- **Consequences:** fan-out cost depends on topic depth and matches, not on
  the number of subscriptions.
- **Known gap, Phase 4 (P8):** Message Expiry Interval is forwarded
  unchanged. It is not decremented by the time a message spends queued in an
  outbox or stored as retained [MQTT-3.3.2-6], and retained messages never
  expire [MQTT-3.3.2-5]. Fixing it needs a publication timestamp on
  `Message` and an expiry check on delivery and on retained lookup.

---

### ADR-024 — The connection asks the router; the session stays synchronous
- **Context:** Phase 3 routes SUBSCRIBE / UNSUBSCRIBE / PUBLISH through the
  async `RouterHandle`, but `Session` is deliberately sync and I/O-free
  (ADR-017), and the connection loop must also deliver what the router sends.
- **Decision:** `Session::handle` returns *requests* (`Action::Subscribe`,
  `Action::Unsubscribe`, `Action::Publish { message, ack }`); the connection
  makes the router call and builds SUBACK / UNSUBACK from the answer with pure
  functions (`suback`, `unsuback`). The loop's `select!` has three branches:
  socket (`framed.next()`), outbox (`outbox.recv()`), timers. Branches only
  report an `Event`; every send happens after `select!`, never inside it (a
  cancelled half-write would corrupt the stream). PUBLISH payloads and
  Correlation Data are copied once into their own `Bytes`
  (`message_from_publish`) so queued or retained messages don't pin the
  publisher's read buffer (ADR-020). PUBACK / PUBREC now answer Success; a QoS 2
  retransmission (same id before PUBREL) is acknowledged again but not
  forwarded twice. A client PUBLISH carrying Subscription Identifiers is a
  protocol error ([MQTT-3.3.4-6]).
- **Consequences:** the protocol rules stay unit-testable without sockets.
  The connection waits on the router for SUBSCRIBE / UNSUBSCRIBE replies and
  when the router's command channel is full (back-pressure on publishers); the
  router never waits on a connection. If the router stops, clients get
  DISCONNECT `0x8B` Server shutting down.

### ADR-025 — Wills: published unless DISCONNECT 0x00; no sessions, so no delay
- **Context:** spec 3.1.2.5 / 3.14.4: the Will is published when the
  connection closes, except after the client's DISCONNECT with reason `0x00`.
  Spec 3.1.3.2.2: it is published when the Will Delay Interval ends *or* the
  session ends, whichever comes first.
- **Decision:** on every exit path the connection calls
  `router.disconnect(connection, will)` with the Will for any close except
  `Closed::ClientDisconnect(Success)`: lost connection, keep-alive timeout,
  protocol errors, write failures, DISCONNECT `0x04` (what `mosquitto_sub`
  sends on Ctrl-C) or any other client reason. On a takeover the Will is
  passed too; the router discards it (ADR-022), so that rule lives in one
  place. Phase 3 keeps no sessions: CONNACK answers a client asking for a
  non-zero Session Expiry with Session Expiry Interval 0 (the value the server
  uses, spec 3.2.2.3.2), Session Present is always 0, and so the Will's
  effective delay is min(Will Delay, 0) = 0: `Will::delay_secs` is always 0
  for now.
- **Consequences:** Wills go out immediately in Phase 3; the router's delay
  machinery (router ADRs 021–023) is exercised by its unit tests until Phase 4
  sessions grant a real Session Expiry, at which point `delay_secs` becomes
  `min(Will Delay Interval, granted Session Expiry)`.

### ADR-026 — CONNACK in Phase 3, and what deliveries look like
- **Context:** CONNACK must only advertise what the broker does (ADR-018).
- **Decision:** Retain Available, Wildcard Subscription Available and
  Subscription Identifiers Available are left **absent**, which means
  "supported" (spec defaults); Shared Subscription Available stays 0
  (Phase 4); Topic Alias Maximum stays absent (= 0, no aliases). The Phase 2
  refusals of retained PUBLISH (`0x9A`), retained Wills (`0x9A`) and
  Subscription Identifiers (`0xA1`) are removed. Deliveries are always sent at
  **QoS 0** without a packet id (QoS 1/2 delivery needs per-subscriber retry
  state, Phase 4), with the RETAIN flag and Subscription Identifiers the
  router put in the `Delivery`. A delivery bigger than the client's Maximum
  Packet Size is discarded silently ([MQTT-3.1.2-25]; the connection
  continues), whereas a too-big *reply* still ends the connection with
  DISCONNECT `0x95`.
- **Consequences:** `mosquitto_pub -r` keeps RETAIN set and late subscribers
  get retained messages. SUBACK grants QoS 0 whatever was asked (the router
  decides), so a client asking for QoS 1 sees "Granted QoS 0".

---

### ADR-027 — Protocols: MQTT 5 and DDS only (AMQP dropped)
- **Context:** Phase 10 planned "DDS and AMQP lite". The product targets
  embedded systems: MQTT for devices, gateways and the cloud; DDS for robots,
  vehicles and ROS 2. AMQP is a data-centre / enterprise protocol with little
  use on embedded devices.
- **Decision:** Kestrel supports **MQTT 5 and DDS only**. DDS support is an
  **MQTT ↔ DDS bridge** (Kestrel joins a DDS domain as one participant), not
  an own RTPS implementation. Candidate library: `hdds` (pure Rust,
  Apache-2.0 OR MIT), to be confirmed by the Phase 10.1 spike against
  `rustdds` and `dust_dds` (open question Q7).
- **Consequences:** about 10 weeks of AMQP work removed from Phase 10. The
  bridge is a router client behind a `dds` Cargo feature, so MQTT-only
  builds don't grow. The library sits behind a `DdsBackend` trait, so it can
  be replaced. `kestrel-core` needs only small changes for the bridge
  (content type, bridge identity, loop prevention). The full
  "protocol-neutral core" refactor planned for AMQP is no longer needed.
  Plan: [docs/08](08-future-protocols.md).

---

### ADR-028 — Topic limits and subscription memory (Phase 3 review P1)
- **Context:** docs/01 §6 sets topic length ≤ 1 KiB and ≤ 16 levels, but
  nothing enforced it. The router *stores* filters level by level, so one
  client sending six 64 KiB filters of `/` characters (65,000 levels each)
  took the broker to **517 MB** in 0.1 s.
- **Decision:**
  - `ConnectionConfig::max_topic_len` (1,024) and `max_topic_levels` (16),
    checked by the session (kestrel-mqtt), not the codec: the codec follows
    the protocol (65,535 bytes), the limits are this broker's policy.
    Levels of a shared filter are counted after `$share/{group}/`.
  - Refusals: a filter over a limit gets SUBACK / UNSUBACK `0x8F` Topic
    Filter invalid (per filter; the others are processed). A PUBLISH topic
    or Response Topic gets DISCONNECT `0x90` Topic Name invalid: QoS 0 has
    no ack to carry a refusal, and a client sending kilobyte-long topics is
    misbehaving, not making a mistake. A Will topic or Will Response Topic
    gets CONNACK `0x90`.
  - Subscription tree nodes keep their children in a **sorted `Vec`**
    (binary search) instead of a `BTreeMap`: a `BTreeMap` allocates a whole
    node (~1.2 KB) for its first key, and most trie nodes have one child.
  - A broker-wide **subscription byte budget**
    (`RouterConfig::max_subscription_bytes`, 48 MiB). Each subscription is
    charged an estimate (filter bytes × 2 + 128) plus 160 bytes per tree
    node; nodes are counted exactly by the tree (`node_count`), so filters
    shared by many clients cost their nodes once. Over the budget: SUBACK
    `0x97`. The budget check assumes every level is a new node, so it's a
    safe upper bound.
  - "Store each filter once" was **not** done. The filter is kept whole in
    `Client::filters` and split into levels as tree keys; both copies are
    counted in the estimate and bounded by the length limit and the budget,
    which the coordinator accepted as sufficient.
- **Measured** (1,000 clients unless noted): the original deep/long-filter
  attacks now cost nothing (2–3 MB, refused with `0x8F`). The worst *allowed*
  case (1,000 clients × 100 unique 1 KiB / 16-level filters) peaks at
  **42 MB**: 7,242 subscriptions granted, the remaining 92,758 refused with
  `0x97` (measured with the first default, 32 MiB). The re-review (N2)
  showed 32 MiB refused 15% of docs/01 §6's normal load (1,000 × 100
  filters unique per client, ~52 bytes, 6 levels: ~400 bytes each), so the
  default is **48 MiB**: the normal load (~40 MB) fits with ~25% headroom.

### ADR-029 — Every queued byte is budgeted (Phase 3 review P2–P4)
- **Context:** the outbox budget counted each *message* once but nothing
  else. The review found three uncounted paths, each over the 256 MB device:
  per-delivery overhead (**572 MB** with 1,000 × 100 subscriptions with
  identifiers), the router command channel bounded only by count
  (**385–540 MB**), and encoded deliveries sitting in stalled subscribers'
  write buffers (**129 MB** with 500 clients, ~260 MB projected at 1,000).
- **Decision:**
  1. **Per-delivery overhead (P2):** each queued delivery is charged its own
     slot plus its subscription-identifier list (`delivery_overhead`), to
     its outbox's `max_bytes` and to the broker-wide budget, on top of the
     message's one-time charge. Released when the delivery is received or
     the outbox dropped.
  2. **In-flight publishes (P3):** `RouterHandle::publish` first takes the
     message's size from a byte semaphore
     (`RouterConfig::max_in_flight_publish_bytes`, 8 MiB), released when the
     router has processed it. A publisher waits while the router is behind,
     instead of queueing payloads. On the connection side, a large PUBLISH
     (over `small_packet_limit`) keeps its large-packet reservation (ADR-020)
     until the router has accepted it; one that arrived in a single read
     reserves on completion. So waiting publishers are bounded by the 32 MiB
     large-packet budget too. The router still never waits on a connection.
  3. **Write buffers (P4):** a large delivery reserves its size from a
     **separate write budget** (`BrokerConfig::large_write_budget`, 32 MiB)
     while it is being written; the reservation is released after the write.
     If the budget is full, the QoS 0 delivery is discarded (the same rule as
     a full outbox). The first version shared the inbound large-packet budget;
     the re-review (N1) reproduced ~200 slow subscribers of 200 KB messages
     exhausting it and getting an *honest publisher* disconnected with
     `0x97`. With separate pools, slow subscribers only lose their own
     deliveries (as ADR-021 promises). Cost: up to 32 MiB more on paper.
- **Measured after:** the bench (1,000 × 100 subscriptions with ids, 1,000
  publishes) **572 → 51 MB**, queued bytes stop at exactly 32 MiB;
  `stallflood` within the topic limits (5,000 retained 16-level topics,
  4 router stallers, 50 publishers × 256 KiB) **385 → 39 MB**; `wbuf` 500
  stalled subscribers × 6 × 256 KiB **129 → 48 MB**, 900 × 8 **106 → 52 MB**.
  The in-process bench with 1,000 publisher tasks that each build a 256 KiB
  message before calling `publish` still peaks at 305 MB. That memory is the
  bench's own waiting messages, outside the router; in the broker those
  messages are held under the large-packet reservation (point 2).
- **Consequences:** the router's memory is now bounded by configured
  budgets (outbox 32 MiB, in-flight 8 MiB, subscriptions 32 MiB, retained
  32 MiB, large packets 32 MiB) plus per-connection buffers (ADR-020).
  Under overload, QoS 0 deliveries are dropped and publishers slowed down,
  instead of memory growing.

### ADR-030 — Retained store as a topic trie, bounded walk (Phase 3 review P5, P6)
- **Context:** retained lookups scanned all 10,000 entries per filter inside
  the single router task, kept scanning after the subscriber's outbox was
  full, and repeated for every re-SUBSCRIBE. 20 clients repeating SUBSCRIBE
  raised everyone's delivery latency from 0.2 ms to **383 ms** (3.2 s with
  deep topics). The store also kept each topic twice and counted it once.
- **Decision:**
  - `MemoryRetainedStore` stores topics in a trie (sorted-`Vec` children,
    iterative walk and drop). The *filter* walks it: a literal level follows
    one branch, `+` every branch, `#` the subtree; the `$` rule applies.
  - `RetainedStore::for_each_matching` takes a `max_visits` cap
    (`RouterConfig::max_retained_scan`, 20,000 nodes per filter) and a
    callback that returns `false` to stop. The router stops at the first
    delivery that doesn't fit (outbox or budget full).
  - The store's bytes count `Message::size()` plus 96 bytes and the level
    bytes per trie node on the topic's path (P6).
  - Not done: rate-limiting repeated RH = 0 re-subscribes. With the early
    stop and the visit cap, each SUBSCRIBE's router work is bounded, which
    the measurement below shows is enough.
- **Measured after:** probe latency under the same attack **383 → 12 ms**
  median (20 attackers × 200 SUBSCRIBEs of 32 × `r/+` over 10,000 retained
  messages); deep topics within the limits (5,000 × 16 levels, 8 attackers)
  **3.2 s → 1.1 ms**. Memory stayed at 8–10 MB.
- **Consequences:** a SUBSCRIBE's cost is bounded by what the subscriber can
  receive and by the visit cap, not by the store's size.

### ADR-031 — Sessions in the router: store, expiry, offline queue (Phase 4)
- **Context:** MQTT 5 sessions (spec 4.1) outlive a connection when Session
  Expiry Interval > 0: subscriptions, QoS 1/2 state and messages that arrive
  while the client is offline. All of it must stay bounded on a 256 MB device.
- **Decision:**
  - Sessions live in a `SessionStore` (trait, ADR-005); `MemorySessionStore`
    keeps them in RAM, Phase 9 adds a disk store. The subscription tree keeps
    an offline session's subscriptions (they stay charged to the
    subscription budget, ADR-028), so messages keep matching it.
  - `connect_session`: Clean Start 1 discards a stored session; Clean Start 0
    resumes it (`session_present`, the saved `ConnectionState` in `resumed`,
    queued messages pushed into the new outbox before the reply). A reconnect
    cancels the pending Will and the expiry timer ([MQTT-3.1.3-9]).
  - Granted expiry = min(requested, `max_session_expiry_secs`, default 1 day
    per docs/01 §6). A client asking for "never" (`u32::MAX`) gets the cap.
    At most `max_persistent_sessions` (default 2,000) sessions with expiry > 0;
    a new one beyond that is granted expiry 0 (counted in
    `RouterStats::persistent_refused`). The connection learns the granted
    value from `Connected::granted_expiry_secs` and must announce it in CONNACK.
  - `disconnect_session`: expiry 0 removes the session; otherwise its
    `ConnectionState` is stored and an expiry timer starts (in the actor's
    `select!`, like delayed Wills). At expiry the session, its subscriptions
    and queue are removed.
  - **Offline queue:** only **QoS 1/2** is queued. QoS 0 is "at most once",
    and queuing it would let idle sessions hoard memory. Per session
    `session_queue` (1,000 messages / 1 MiB, docs/01 §6), broker-wide
    `session_queue_budget_bytes` (32 MiB; a message counts once however many
    queues hold it, plus each item's overhead, as in ADR-029). Full: the
    **newest** message is dropped (`RouterStats::dropped_session_queue`), so
    the client gets an unbroken prefix of what it missed.
  - Takeover with Clean Start 0: the new connection takes the session over
    (subscriptions survive). The old connection's unacknowledged QoS 1/2
    deliveries (`AwaitPubAck` / `AwaitPubRec` in the `ConnectionState` it
    reports) are delivered again to the new connection as *new* deliveries;
    `AwaitPubComp` ones are done. Limitation: a QoS 2 message the client had
    already received may be delivered a second time with a new packet id.
- **Consequences:** sessions cost at most ~32 MiB of queued messages plus their
  subscriptions (inside the existing subscription budget). Message Expiry is
  checked when queued messages are moved to an outbox and when retained
  messages are sent (ADR-034).

### ADR-032 — QoS-aware fan-out and the slow-client policy
- **Context:** Phase 3 delivered everything at QoS 0 and dropped what didn't
  fit. QoS 1/2 messages may not be dropped silently, but the router must still
  never wait for a connection (ADR-021).
- **Decision:**
  - SUBACK grants the requested QoS. A delivery's QoS = min(published QoS,
    highest granted QoS among the client's matching subscriptions), one
    delivery per client (spec 3.3.4).
  - Outbox full: QoS 0 is dropped and counted (as before). QoS 1/2 goes to the
    client's session queue (also for online, non-persistent sessions), and
    stays there in order: later messages queue behind it.
  - The router can't be told when an outbox drains (it never waits on
    connections), so while an online client has queued messages it retries
    every 50 ms (`QUEUE_RETRY`) from its timer.
  - Queue full too: the client is told to close with
    `DisconnectReason::QuotaExceeded` (`0x97`), the slow-client policy of
    docs/01 §4 (`RouterStats::slow_clients_disconnected`).
- **Consequences:** QoS 1/2 is not lost while a client is merely slow, memory
  stays bounded, and a client that can't keep up is disconnected instead of
  slowing the broker. Plan §5's N1 residual (large QoS 0 messages discarded
  when the write budget is full) is unchanged here; the connection side owns
  the write path.

### ADR-033 — Shared subscriptions
- **Context:** `$share/{group}/{filter}` (spec 4.8.2) lets several clients
  share one stream: each message goes to one member.
- **Decision:**
  - Stored in the same tree under the inner filter, tagged with the full
    `$share/...` string (an entry is identified by client + full filter, so a
    client can hold `t` and `$share/g/t` at once).
  - Per message: one delivery per group, round-robin (members sorted by client
    id, a cursor per group). A member that can't take it now (offline, outbox
    full, or messages already queued) is skipped. If none can: QoS 1/2 goes
    to the round-robin member's session queue, QoS 0 is dropped.
  - No retained messages for shared subscriptions (spec 4.8.2). SUBACK no
    longer returns `0x9E` (`SubscribeOutcome::SharedNotSupported` stays in the
    enum for compatibility).
- **Consequences:** "least-loaded" balancing (roadmap) is approximated by
  skipping full members; true load-awareness can come with Phase 7
  benchmarks.

### ADR-034 — Message Expiry
- **Context:** Phase 3 review P8: Message Expiry Interval was forwarded but
  never counted down, and retained messages never expired.
- **Decision:** `Message::published_at` (when the broker received it) plus the
  interval gives the deadline. Expired messages are dropped when a session
  queue is moved into an outbox and skipped when retained messages are sent on
  SUBSCRIBE (`RouterStats::expired`). Expiry is checked lazily: an expired
  retained message keeps its memory until it is replaced or deleted. The
  *remaining* interval in the outgoing PUBLISH (spec 3.3.2.3.3) is set by the
  connection when it writes the delivery.
- **Consequences:** no extra timers. Retained memory is still bounded by the
  store's limits; eager purging can come with Phase 9's storage.

---

### ADR-035 — Sessions on the connection side: grant, resume, hand back
- **Context:** Phase 4 keeps sessions in the router (Writer A). The connection
  must negotiate them in CONNECT/CONNACK and keep the per-session QoS 1/2
  state (spec 4.1) while connected.
- **Decision:**
  - Session Expiry is granted as requested, capped by
    `ConnectionConfig::max_session_expiry_secs` (1 day, docs/01 §6; "never",
    `u32::MAX`, is capped too). CONNACK carries the granted value whenever it
    differs from the request. (Merge: the router's own grant,
    `Connected::granted_expiry_secs`, takes over.)
  - The router is asked (`connect_session`) **before** CONNACK, because
    CONNACK must carry Session Present. If CONNACK then fails to go out, the
    state goes straight back to the router.
  - An empty client id gets an Assigned Client Identifier, also with Clean
    Start 0 and Session Expiry > 0: MQTT 5 allows it [MQTT-3.1.3-6], and the
    client can resume with the assigned id later. Not refused with 0x85.
  - Will Delay = min(Will Delay Interval, granted Session Expiry)
    (spec 3.1.3.2.2).
  - The connection's `Session` owns the inbound QoS 2 ids awaiting PUBREL
    and the outbound in-flight window, and hands both back as a
    `ConnectionState` on **every** exit path; a resumed session re-sends
    what was in flight first, PUBLISH with DUP = 1 / PUBREL (spec 4.4).
  - A DISCONNECT raising a zero Session Expiry is a protocol error
    [MQTT-3.14.2-2]. A DISCONNECT *changing* a non-zero expiry is accepted but
    not applied: the contract has no way to pass it to the router yet.
- **Consequences:** exactly-once survives reconnects (unit tests now, TCP tests
  enabled at merge). Known gap: Session Expiry updates at DISCONNECT.

### ADR-036 — Outbound QoS 1/2: in-flight window, flow control, stall
- **Context:** QoS 1/2 deliveries need packet ids, acknowledgement tracking
  and flow control, and the client's Receive Maximum must be respected
  [MQTT-3.3.4-9].
- **Decision:**
  - `Outflight` (sans-I/O, in `kestrel-mqtt/src/inflight.rs`): packet ids
    1..=65535 round-robin, skipping ids in use (`BTreeMap`); the handshake
    stage is `kestrel_core::InflightStage` (`AwaitPubAck` / `AwaitPubRec` /
    `AwaitPubComp`). PUBREC with a reason ≥ 0x80 ends the flow (no PUBREL);
    a duplicate PUBREC is answered with PUBREL again; an unknown id gets
    PUBREL 0x92; unknown PUBACK / PUBCOMP are ignored.
  - Window = min(client's Receive Maximum, `max_outbound_inflight`, default
    32). Our own cap bounds memory: each entry keeps its message alive.
  - **Flow control:** while the window is full, a QoS 1/2 delivery taken from
    the outbox is *parked* (one slot) and the outbox is not read again until
    an acknowledgement frees a slot; the router sees the outbox fill up.
    Parking (instead of not reading at all) matters because takeover orders
    arrive through the same outbox.
  - **Stall:** parked for `inflight_stall_timeout` (60 s) without any
    acknowledgement → DISCONNECT 0x97. The parked delivery gets a packet id
    and goes back with the session state (re-sent with DUP = 1 after a resume,
    harmless for the receiver).
  - Message Expiry: the remaining interval is sent [MQTT-3.3.2-6]; a message
    that expired while queued is not sent; a re-send after resume goes out
    even if expired (its delivery had started), with 1 s.
  - A delivery over the client's Maximum Packet Size is not sent and counts
    as delivered [MQTT-3.1.2-25] (a QoS 1/2 one stops being tracked).
- **Consequences:** a client that never acknowledges is bounded by the window
  and dropped after a minute. Contract wish (not blocking): a way to read only
  the outbox's control lane would let takeover orders through even while a
  delivery is parked; today the stall timeout covers it.

### ADR-037 — Inbound topic aliases and payload format
- **Decision:**
  - Topic Alias Maximum 16 by default (`topic_alias_maximum`), announced in
    CONNACK. A PUBLISH with topic + alias (re)defines it, empty topic + alias
    uses it. Alias 0 or above the maximum → DISCONNECT 0x94; an undefined
    alias → 0x82. The topic limits (ADR-028) are checked before an alias is
    stored, so the map holds ≤ 16 topics of ≤ 1 KiB. No outbound aliases.
  - Payload Format Indicator = 1 with invalid UTF-8: PUBACK / PUBREC 0x99
    (not routed) for QoS 1/2, DISCONNECT 0x99 for QoS 0.
  - CONNACK leaves Shared Subscription Available absent (= supported, the
    router implements groups) and Maximum QoS absent (= 2).
  - Reason String / User Properties on errors: we send none at all, so
    Request Problem Information = 0 is respected trivially.

### ADR-038 — Handshake cap, keep-alive floor, slow large writes
- **Decision:**
  - **`max_handshaking`** (`BrokerConfig`, default 100; `HandshakeLimit`):
    a slot is taken once a *complete* CONNECT has arrived and held until
    CONNACK is out. Taking it at accept would let 100 silent sockets lock
    everyone out; slow sockets are bounded by `connect_timeout` instead. No
    slot within the connect timeout → CONNACK 0x89 Server busy. It protects
    Phase 6's Argon2id checks (~19 MB each).
  - **Keep-alive:** `min_keep_alive` (default 0 = off) and
    `allow_zero_keep_alive` (default true; only matters without a maximum).
    Out-of-range values are *corrected* via Server Keep Alive (the client
    must use it), never refused.
  - **Slow large writes (Phase 3 N1):** a delivery over `small_packet_limit`
    must be read within `slow_client_timeout` (5 s, vs. 10 s normally), so a
    stuck client gives its share of the 32 MiB write budget back sooner. A
    QoS 1/2 large delivery waits up to that long for write-budget room; if
    none, DISCONNECT 0x97 and the message stays in the session.

### ADR-039 — Assigned client ids are random; sessions bind to a principal in Phase 6
- **Context:** Phase 4 audit C1. Assigned ids were `prefix-<counter>`: an
  attacker connected once, guessed the neighbouring ids, and resumed another
  client's persistent session (Session Present = 1, queued messages read),
  or pre-created the *next* id's session (fixation).
- **Decision:** an assigned id is `kestrel-` + 32 hex digits from 128 bits
  of OS randomness (`getrandom`); if the OS can't provide randomness the
  CONNECT is refused (0x83) rather than given a guessable id. A connection
  with an assigned id is always treated as Clean Start, so a session planted
  under that id can never be inherited.
- **Phase 6 (must):** today any client that *knows* a client id can resume
  its session; randomness only stops guessing. With authentication, a stored
  session records the principal that created it, and a resume (or takeover)
  by a different principal is refused / starts clean. See ADR-044.

### ADR-040 — Takeover hands over the exact state; nothing taken is dropped
- **Context:** audit C3, C4, C5. (1) Deliveries in the outbox, or parked
  because the window was full, were dropped when a connection ended: 2 of
  200 messages arrived after a reconnect. (2) On takeover the new connection
  got its answer before the old one had reported its state, so the old
  in-flight messages came back later as *new* deliveries with new packet ids:
  a QoS 2 message was delivered twice. (3) A connection with a parked
  delivery stopped reading its outbox, so it never saw the takeover order
  (0x8E came after the 59 s stall timeout), and the stale connection could
  still publish meanwhile.
- **Decision:**
  - The connection loop reads the outbox's **control lane** while a delivery
    is parked: takeover and router disconnects act at once.
  - On exit the connection hands back `ConnectionState::unsent`: the parked
    delivery, then everything still in the outbox (QoS 1/2; QoS 0 dropped).
    The router puts them at the **front** of the session queue, in order.
    The parked delivery no longer gets a packet id at exit (that grew the
    in-flight state by one per reconnect, audit C8).
  - **Deferred takeover:** a connect that resumes a session held by another
    connection is not answered at once. The router tells the old connection
    to close, parks the reply (`DeferredConnect`, router-actor state, no
    await) and answers when the old connection's `disconnect_session` arrives,
    resuming exactly its state: same packet ids, PUBLISH with DUP = 1 or
    PUBREL, inbound QoS 2 ids awaiting PUBREL. Bounded: after 5 s
    (`TAKEOVER_WAIT`) the new connection is answered anyway and a late report
    falls back to re-delivering as new (the old behaviour, now rare).
  - The router drops PUBLISH (`publish_from`) and refuses SUBSCRIBE from a
    connection that is no longer its client's current one.
- **Contract change:** `ConnectionState` gained `unsent` and
  `session_expiry`; `RouterHandle::publish_from`; `OutboxReceiver::
  recv_control` and `drain`.

### ADR-041 — In-flight messages are charged to budgets
- **Context:** audit C2, C8. Unacknowledged outbound messages were counted
  nowhere: online, window (32) × 256 KiB per connection; offline, kept a day
  in the saved session state. 40 sessions held 365 MB.
- **Decision:**
  - Online: the outbound window is also capped in bytes, per connection
    (`max_inflight_bytes`, 1 MiB; one message always fits) and broker-wide
    (`BrokerConfig::inflight_budget`, 32 MiB). A delivery that doesn't fit
    is parked like one for a full window (the outbox fills: the router's
    usual back-pressure); with nothing in flight it is retried every 50 ms.
    PUBREC releases the message's bytes (only the id stays).
  - Offline: saved in-flight messages are charged to the session-queue
    budget (`session_queue_budget`), capped per session by the queue's byte
    limit; what doesn't fit is dropped and counted. PUBREL-stage entries are
    free (no payload). The charge ends when the state goes back to a
    connection.
  - The stall timer (`inflight_stall_timeout`, 0x97) runs whenever anything
    is in flight, not only while a delivery is parked.
- **Measured:** s1 (40 sessions × 250 KB unacked): 365 MB → 39 MB plateau.

### ADR-042 — Queue retries and subscription removal are bounded in time
- **Context:** audit C6, C7. (1) The session-queue retry deadline moved
  forward on every publish, so at a steady 100 msg/s it never fired: 33 of
  1,616 messages arrived, then 0x97. (2) Removing one subscription scanned
  every entry on its tree node (O(n)); 900 clients × 100 shared
  subscriptions on one node stalled the router for 8.5 s.
- **Decision:** (1) the retry deadline is absolute: set when the first
  message is queued, not moved by later ones. (2) Tree node values are keyed
  (`SubscriptionTree<K, V>`, key = client id + share group): a small `Vec` up
  to 16 entries, a `BTreeMap` above. Insert replaces the same key; remove is
  O(log n).

### ADR-043 — DISCONNECT may change the Session Expiry Interval
- **Context:** audit C9. The value in DISCONNECT (spec 3.14.2.2.2) was
  ignored, so "expiry 0 on DISCONNECT" still left a resumable session.
- **Decision:** the connection hands it to the router (`ConnectionState::
  session_expiry`), which applies it, capped by `max_session_expiry_secs`;
  0 ends the session at once. Raising it from 0 stays a protocol error
  [MQTT-3.14.2-2] (checked by the connection).

### ADR-044 — Phase 6 authorisation: one check, every path (design only)
- **Context:** audit C10. Phase 6 adds authentication and ACLs. Retrofitting
  checks one path at a time misses paths: Wills, retained replay, shared
  groups, session-queue flush.
- **Decision (to implement in Phase 6):**
  - The authenticated **principal** is recorded on `Message` (publisher),
    `StoredSession` (owner, ADR-039) and subscription entries (subscriber).
  - One function, `authorize(principal, action, topic) -> bool`, called at:
    publish (including Wills, checked against the Will's owner when it is
    *published*, not only at CONNECT); subscribe (filter); **delivery**
    (every message to every subscriber, including retained replay,
    shared-group picks and session-queue flushes after a reconnect), so a
    revoked or changed rule takes effect for stored messages too.
  - Deny by default; `$SYS/#` and `$CONTROL/#` only by explicit rule.
  - Tested as a table (principal, action, topic) → decision, plus one test
    per path above.

---

### ADR-045 — First public release after Phase 6
- **Context:** the broker has no TLS or authentication until Phase 6. A
  public preview after Phase 5 was considered (docs/12-release-plan.md §7).
- **Decision:** no public release before Phase 6. Phases 5–6 build the
  artifacts (tarballs, Docker image) in CI without publishing them; **0.1.0**
  is the first public release, after Phase 6, with tarballs, Docker image,
  `.deb`, and the getting-started, configuration and security guides.
- **Consequences:** the first thing users can download is safe to expose on
  a network. The release plan's timeline follows this (§7).

### ADR-046 — SDK: a client SDK for embedded systems only
- **Context:** an SDK "for other languages" could mean bindings for PC
  languages (Python, Node, Go), an embeddable broker, or a client for
  microcontrollers. PC languages already have good MQTT 5 clients that work
  with Kestrel.
- **Decision:** the Kestrel SDK is a **client SDK for embedded systems**
  (ESP32, STM32): the `no_std` client core (ADR-015) with Rust adapters
  (`embassy-net`, `esp-idf`) and a C API (static library + `cbindgen`
  header). No bindings for PC languages, no embeddable broker.
- **Consequences:** the SDK reuses the fuzzed codec; TLS comes from the
  platform (mbedTLS, `embedded-tls`). Order: Rust core (Phase 5) → ESP32
  example → C API → STM32 example (docs/12-release-plan.md §5).

---

### ADR-047 — Client core API: sans-I/O, poll style, time as `u64` ms
- **Context:** the client core (ADR-015) must run on tokio, `embassy-net`,
  `esp-idf` and behind a C API (ADR-046). Each has its own sockets, timers
  and threading; a core that owns any of them fits only one.
- **Decision:** `kestrel_client::Client` owns no socket and no clock.
  Input: `handle_bytes(&[u8], now)`, `handle_timeout(now)`, and calls
  (`connect`, `publish`, `subscribe`, …). Output: `poll_transmit()` (bytes
  to write) and `poll_event()` (`Connected`, `Message`, `Published`,
  `Subscribed`, …), plus `next_deadline()` for the timer. Time is a
  monotonic `u64` in milliseconds that the caller passes in (no
  `Instant` in `no_std`). Errors are one `thiserror` enum (`ClientError`)
  that works without `std`. The crate is `no_std + alloc` unless the `std`
  or `tokio` feature is on, and CI builds it for `thumbv7em-none-eabihf`.
- **Consequences:** every flow is unit-tested by feeding bytes and times,
  with no sockets or sleeps; adapters are thin loops (read → feed, poll →
  write, sleep until the deadline). Callers must drain `poll_transmit` /
  `poll_event` after each input; forgetting is back-pressure, not loss
  (ADR-048). The same shape as the broker's sans-I/O connection core.

### ADR-048 — Client bounds, back-pressure and protocol choices
- **Context:** a microcontroller has kilobytes, so every queue in the core
  needs a limit, and the core must stay correct when one is hit.
- **Decision:** limits in `ClientOptions`: `receive_maximum` (32, inbound
  QoS 1/2 window, which also bounds the QoS 2 "awaiting PUBREL" set),
  `max_inflight` (32, further capped by the server's Receive Maximum),
  `max_pending_acks` (16 SUBSCRIBE/UNSUBSCRIBE), `max_events` (256) and
  `max_transmit_buffer` (512 KiB). When the event queue or transmit buffer
  is full, the core **stops decoding** (bytes stay buffered, and
  `receive_capacity()` tells the adapter how much more it may feed) rather
  than dropping anything; a full in-flight window returns `InflightFull`.
  Inbound QoS 1/2 is acked automatically once the message is queued as an
  event; QoS 2 is reported exactly once (duplicates are re-acked, not
  re-delivered). On resume (Session Present 1) unacknowledged messages are
  resent in their original order (PUBLISH with DUP, or PUBREL), but only
  as many as the server's *new* Receive Maximum allows; the rest go out as
  acks free slots, and new publishes wait behind them. Session Present 0
  reports every in-flight message as `PublishFailed`. Topic aliases are
  not used in either direction (we announce no Topic Alias Maximum; an
  alias from the server is a protocol error, `0x94`).
- **Consequences:** memory is bounded by configuration, a slow application
  slows the TCP reader instead of growing a queue, and a server that
  shrank its window after a restart is never overrun. Skipping aliases
  costs a few bytes per message on the wire for much simpler state.

### ADR-049 — Tokio adapter and `kestrel pub` / `kestrel sub`
- **Context:** the CLI (docs/06-cli.md) and PC applications need an async
  client; the core is sans-I/O.
- **Decision:** feature `tokio` adds `AsyncClient`: one driver task owns the
  `TcpStream` and the core (the actor pattern) and `select!`s over socket
  reads, a bounded command channel (64) and the core's deadline. Methods
  send a command with a `oneshot` reply: `publish` resolves on PUBACK /
  PUBCOMP (QoS 0: once written) and waits for room when the window is
  full; messages arrive on a bounded channel (1024), so a slow reader
  back-pressures the socket. No automatic reconnect: the caller decides.
  `kestrel pub` / `kestrel sub` use it on a single-threaded runtime.
  Phase 5 defaults: host `localhost`, port 1884, plain TCP (TLS in
  Phase 6). `pub` sends QoS 1/2 messages one at a time and fails if the
  broker refuses one; `sub` prints the payload (`-v`: `topic payload`,
  `--json`: one object per line, non-UTF-8 payloads as base64). `-c`
  (persistent session) requires `-i` and, without `--session-expiry`, asks
  for a session that never expires. Exit codes: 0 success (including
  Ctrl-C, `-C` reached, a closed stdout pipe), 1 connection or protocol
  failure (refused, unreachable, dropped, message/subscription refused,
  `-W` before `-C` was reached), 2 usage.
- **Consequences:** scripts can rely on exit codes; the actor keeps the
  core single-owner with no locks. Not in Phase 5: `--wait-response`,
  `--topic-alias`, `--format raw|verbose` and profiles from docs/06-cli.md,
  and TLS flags (Phase 6).

---

### ADR-050 — Configuration: one TOML file, few env overrides, bounded values only
- **Context:** Phases 2–4 added ~50 limits and memory budgets, all fixed in
  code. Operators need to tune them per device without rebuilding, and a
  bad value must not silently become "unlimited" on a 256 MB gateway.
- **Decision:** `kestrel broker` reads one TOML file: `--config`, else
  `$KESTREL_CONFIG`, else `/etc/kestrel/kestrel.toml` if it exists, else
  built-in defaults (a file named explicitly must exist).
  - Tables `[listener] [limits] [memory] [outbox] [sessions] [retained]
    [wills] [log] [runtime]`; every key optional; `deny_unknown_fields`, so
    a typo is an error, not an ignored setting.
  - Human units: sizes `"256KiB"` (binary units only: `KB` is refused as
    ambiguous), durations `"10s"`, `"5m"`, `"1d"`; plain integers mean
    bytes / seconds.
  - Every value has a range. Values that would make memory unbounded are
    refused: a 0 budget, `max_keep_alive = 0` (no cap), a packet size above
    MQTT's 268,435,455. Cross-checks: `small_packet_limit ≤
    max_packet_size`, `max_connections_per_ip ≤ max_connections`,
    `min_keep_alive ≤ max_keep_alive`.
  - Errors name the file, line and column (toml spans) and exit with code
    **2** (1 = runtime failure), so systemd's `RestartPreventExitStatus=2`
    and scripts can tell "fix the config" from "crashed".
  - Environment overrides, deliberately few (containers, quick changes):
    `KESTREL_CONFIG`, `KESTREL_BIND`, `KESTREL_LOG`, `KESTREL_LOG_FORMAT`,
    `KESTREL_WORKER_THREADS`, `KESTREL_MAX_CONNECTIONS`. Precedence: flags >
    env > file > defaults.
  - `sessions.max_session_expiry` sets both the connection's and the
    router's cap (one value, two places that enforce it).
  - At startup the broker logs the sum of the memory budgets (+ retained
    bytes + `max_connections` × ~40 KiB) and warns if it exceeds the
    optional `memory.memory_target`. `kestrel broker check-config` prints
    the same sum and the effective config as a valid TOML file.
  - `dist/kestrel.toml` lists every key with its default; a unit test keeps
    it in sync with the code.
- **Consequences:** no hot reload yet (restart to apply; Phase 7 admin
  API). The config schema is part of the public interface from 0.1.0:
  renaming a key needs a deprecation period.

### ADR-051 — Logging: stderr only, text or JSON (answers Q11)
- **Context:** Q11 asked journald, syslog, files with rotation, or stdout.
  Kestrel runs under systemd, in Docker/Kubernetes, and on Yocto images.
- **Decision:** logs go to **stderr** only, never to a file, as **text**
  (default; ANSI colours only when stderr is a terminal) or **JSON**, one
  object per line (`log.format`, `--log-format`, `KESTREL_LOG_FORMAT`).
  Level from `log.level`, `KESTREL_LOG`, `--log-level` or `-v`/`-vv`.
  stdout is reserved for command output (`check-config`).
  Never logged, at any level: message payloads, passwords, auth data.
- **Consequences:** journald, Docker and Kubernetes already collect stderr,
  rotate and ship it: no rotation code, no file permissions, no disk
  filling up on a device. Syslog users go through journald. Per-module
  filters (`EnvFilter`) are left out for now (fewer dependencies); add
  them if `debug` proves too noisy.

### ADR-052 — Graceful shutdown; no Wills on shutdown
- **Context:** systemd and `docker stop` send SIGTERM, then SIGKILL after a
  timeout. Killing the broker outright leaves clients guessing (TCP reset)
  and, with Wills, would tell every subscriber that every device failed.
- **Decision:**
  - SIGTERM or SIGINT cancels a `CancellationToken`. The accept loop stops
    and drops the listener; every connection (through a child token in
    `ConnectionConfig::shutdown`) sends **DISCONNECT 0x8B Server shutting
    down** and closes; sockets that haven't finished CONNECT are just
    closed (no DISCONNECT before CONNACK). The broker waits up to
    `runtime.shutdown_grace` (default 5 s) for all connection tasks
    (detected by getting every connection permit back), then exits **0**.
  - A **second signal exits immediately** (code 130).
  - **Wills are not published** when the broker shuts down (a deliberate
    deviation from spec 3.1.2.5, which publishes a Will whenever the
    server closes the connection without a client DISCONNECT 0x00): the
    client did nothing wrong, every subscriber is disconnected at the same
    moment so nobody would receive it, and sessions are in memory until
    Phase 9, so a delayed Will could not survive the restart anyway.
- **Consequences:** a clean, quick stop (measured: ~1 ms with clients
  connected). Revisit the Will rule with persistence (Phase 9): a stored
  delayed Will could then be published after a restart if the client
  doesn't come back.

### ADR-053 — Per-IP connection limit; packaging built in CI, not published
- **Context:** the Phase 4 audit found one host could take every
  connection slot, and that a resumed session could re-send more QoS 1/2
  messages than the client's new Receive Maximum. Phase 5 also prepares
  packaging (ADR-045: build, don't publish).
- **Decision:**
  - `limits.max_connections_per_ip` (default **32**): a connection from an
    IP already at the limit is closed right after accept, like the global
    limit. The count map only holds IPs with open connections (bounded by
    `max_connections`). 32 leaves room for NAT'd device groups; behind a
    proxy that hides client IPs, set it to `max_connections`.
  - On resume, re-sends beyond the client's current Receive Maximum wait in
    the session and go out, in order, as acknowledgements free the window
    (spec 4.9).
  - `dist/`: a hardened systemd unit (`DynamicUser`, `ProtectSystem=strict`,
    syscall filter, no capabilities, `RestartPreventExitStatus=2`); an
    example `kestrel.toml`; a multi-stage Dockerfile building a static musl
    binary on Alpine into a `scratch` image (~1.6 MB), non-root (UID
    10001), `HEALTHCHECK` with `kestrel health` (a real CONNECT/CONNACK).
  - CI job `package`: static x86_64 musl binary (kept 7 days as a workflow
    artifact) and the Docker image, built and smoke-tested, **not pushed**.
- **Consequences:** a test or tool opening many connections from
  127.0.0.1 must raise the per-IP limit. Image publishing (GHCR, Q15),
  tarballs and `.deb` come with 0.1.0 after Phase 6.
- **Phase 5 review:** behind Docker port publishing (the userland proxy,
  some NAT setups) all clients can reach the broker from one address, the
  bridge gateway, so the per-IP limit would cap the whole broker at 32.
  `KESTREL_MAX_CONNECTIONS_PER_IP` overrides it without a config file (at
  most `max_connections`), and the Dockerfile says so; host networking
  avoids the issue. A refused connection logs one WARN per IP per minute,
  the rest at debug (at most 1,024 addresses remembered), so a client
  retrying in a loop can't flood the log.

### ADR-054 — Default budgets fit a 256 MB device (Phase 5 review)
- **Context:** the default memory budgets added up to **287 MiB** (six
  32 MiB budgets, subscriptions 48, in-flight publishes 8, retained 32,
  1,000 connections × ~40 KiB), more than the 256 MB device Kestrel is
  built for, and pending Wills weren't counted at all.
- **Decision:** smaller defaults, totalling **~183 MiB**:

  | Budget | Before | Now | Why this much |
  | --- | --- | --- | --- |
  | `large_packet_budget` | 32 MiB | 32 MiB | unchanged: honest large publishes must not be refused (ADR-020) |
  | `large_write_budget` | 32 MiB | 12 MiB | 48 concurrent 256 KiB writes; past it only slow subscribers' QoS 0 copies drop (ADR-029) |
  | `inflight_budget` | 32 MiB | 12 MiB | 12 clients with a full 1 MiB window; past it deliveries park (ADR-041) |
  | `outbox_budget` | 32 MiB | 12 MiB | overload protection: past it QoS 0 drops, QoS 1/2 back-pressure (ADR-021) |
  | `session_queue_budget` | 32 MiB | 12 MiB | offline queues; past it messages are dropped and counted (ADR-031) |
  | `subscription_budget` | 48 MiB | **44 MiB** | see below |
  | `in_flight_publish_budget` | 8 MiB | 8 MiB | unchanged |
  | `retained.max_bytes` | 32 MiB | 8 MiB | 10,000 retained messages of ~700 bytes; typical retained state is far smaller |
  | `wills.max_pending` | 1,000 | 256 | × 16 KiB (`small_packet_limit`) = 4 MiB, now counted |
  | connections (estimate) | 39 MiB | 39 MiB | 1,000 × 40 KiB, unchanged |
  | **Total** | **287 MiB** (Wills not counted) | **~183 MiB** | |

  - **Subscriptions:** ADR-028's normal load (1,000 clients × 100 filters
    unique per client, ~400 bytes each) is charged ~38 MiB. 16 MiB would
    refuse more than half of it, so the budget stays large enough to keep
    it: 44 MiB leaves ~15% headroom (48 MiB had ~25%). The trade-off is
    that the queue budgets above went to 12 MiB rather than 16: under
    overload they drop or slow down sooner, while a subscription refused
    in normal operation would be a functional failure.
  - **Pending Wills** are counted in the memory summary as
    `wills.max_pending × limits.small_packet_limit` (a Will comes from a
    CONNECT, which is never larger than the pre-CONNACK limit). No separate
    Will byte budget: the count limit already bounds it. Past
    `max_pending`, a Will is published at once instead of waiting.
  - `memory.memory_target` now defaults to **192 MiB**: the defaults stay
    under it, and raising budgets or `max_connections` past it logs a
    warning at startup (and in `check-config`).
  - systemd `MemoryMax=200M`: just above the total, so a bug can't take the
    whole device; raise it with the budgets.
- **Consequences:** on bigger devices raise the budgets and
  `memory_target` together. `README.md` and docs/01 §6 still mention the
  old retained default (32 MiB); updated with the next docs pass.

### ADR-055 — Client: nothing decoded is lost; unanswered requests fail (Phase 5 review)
- **Context:** the review found three client-side failures: a server
  DISCONNECT in the same read as earlier packets made the tokio adapter
  drop the messages and acks before it (`kestrel pub -q 1` failed although
  its PUBACK had arrived); SUBSCRIBE / UNSUBSCRIBE packet ids waiting for
  an ack were never freed across reconnects, so after 16 lost connections
  `subscribe` failed with `TooManyPending`; and a resumed session whose
  server lowered its Maximum Packet Size failed the whole resume.
- **Decision:**
  - The adapter, on an error from `handle_bytes` / `handle_timeout`, first
    hands over every event already decoded (messages, publish outcomes,
    SUBACKs) and flushes queued acks (best effort), then returns the error.
    `kestrel pub` treats a server DISCONNECT *after* all its messages were
    sent and acknowledged as success (exit 0, with a note on stderr).
  - On `connect` and `connection_lost`, every pending SUBSCRIBE /
    UNSUBSCRIBE is reported as the new event `Event::RequestFailed` and its
    packet id freed (MQTT 5 never answers them on a new connection).
  - On resume, a held PUBLISH larger than the server's new Maximum Packet
    Size is dropped with `PublishFailed { reason_code: Some(PacketTooLarge) }`;
    the client stays connected and sends the remaining held messages.

### ADR-056 — TLS crypto provider: `ring` (answers Q3)
- **Context:** rustls needs a crypto provider. `aws-lc-rs` is its default
  and FIPS 140-3 capable, but cross-compiling it for armv7/aarch64 musl
  needs cmake (and Go/NASM on some targets) on top of a C cross-compiler, and it is larger. `ring` still needs the C cross-compiler (`cc`), nothing else. No deployment needs FIPS.
- **Decision:** `ring`, everywhere (broker, `kestrel` tools, client
  adapter, `rcgen`). Every rustls-family crate is declared with
  `default-features = false` so aws-lc-rs never enters the tree. TLS 1.3
  and 1.2 only, rustls' default (strong) cipher suites, ALPN `mqtt`.
- **Consequences:** simple cross builds; no FIPS mode. Switching later is a
  feature flag on the same crates, if a customer needs FIPS.
- **Also:** MSRV raised from 1.85 to **1.88** (partly answers Q16): the fix
  for RUSTSEC-2026-0009 (`time` ≥ 0.3.47, pulled in by `x509-parser` and
  `rcgen`) needs it. Policy: raise the MSRV only when a dependency or a
  security fix requires it, and say so in the changelog.

### ADR-057 — Certificate revocation: CRL files (answers Q4)
- **Context:** gateways often can't reach an OCSP responder; short-lived
  certificates alone leave a stolen certificate valid until it expires.
- **Decision:** `tls.crl_files`: PEM/DER CRLs given to rustls'
  `WebPkiClientVerifier`, checked for every client certificate, reloaded on
  SIGHUP with the certificates. An unreadable or expired CRL at startup is a
  configuration error; at reload the old CRL stays and an ERROR is logged.
  OCSP stays out of scope (post-1.0).

### ADR-058 — Secure by default: TLS + authentication even with no config; first-run development credentials
- **Context:** docs/04 §1 requires no plain TCP and no anonymous access by
  default. A broker that refuses to start without certificates breaks the
  three-command quick start. Decided with the user (2026-11-30): require
  TLS + authentication always, and generate development credentials on the
  first run.
- **Decision:**
  - Default listener: **TLS on 127.0.0.1:8883**. Plain TCP only with an
    explicit `[listener.plain]` section and `allow_insecure_plain = true`
    (WARN at startup). Anonymous access only with `auth.allow_insecure_anonymous
    = true` (WARN at startup).
  - If no `tls.cert_file` / `tls.key_file` are configured, Kestrel uses
    **development credentials** in its state directory (`state_dir`,
    default `$KESTREL_STATE_DIR`, then systemd's `$STATE_DIRECTORY`, then
    `/var/lib/kestrel` if it exists, else `$XDG_STATE_HOME/kestrel` or
    `~/.local/state/kestrel`; if the broker can't write there it stops
    with a clear error, no silent fallback), creating them
    on the first run: a dev CA (`dev-ca.pem`), a server certificate for
    `localhost`, `127.0.0.1`, `::1` signed by it (1 year), a password file
    with user **`admin`** (role `admin`) and a random 24-character password
    stored in `admin-password` (mode 0600, never logged). The startup log
    says where they are, with a WARN that they are for development.
    Existing files are reused, never overwritten.
  - With development credentials the listener stays on loopback unless the
    operator also sets `allow_insecure_dev_credentials = true`.
  - `kestrel pub` / `sub` / `health`, connecting to `localhost`, use the
    dev CA and the admin credentials automatically if they can read them
    (`--cafile`, `-u`, `-P` override), so the quick start stays three
    commands.
  - Key files must not be group/world readable (refused at startup, docs/04
    §2). The state directory is created 0700; dev files are created with
    their final mode at open (`create_new`, no symlink following, never
    chmod afterwards): keys and `admin-password` 0600, certificates 0644.
    The dev CA is name-constrained to `localhost`/loopback addresses, so
    its key can't sign certificates for real hosts. The tools refuse an
    `admin-password` file that is group/world readable or owned by another
    user.
- **Consequences:** a fresh install is never plain-text or anonymous; the
  quick start works; production configs set real certificates and a real
  password file. The Docker image keeps its state in a `/var/lib/kestrel`
  volume.

### ADR-059 — Phase 6 contract: principal, authorizer, refusals
- **Context:** ADR-044 designed "one check, every path". Phase 6 splits
  authentication (Writer B: connection and broker) from authorisation
  (Writer A: router), so they need a shared contract.
- **Decision (`kestrel-core::auth`):**
  - `Principal { username: Option<Arc<str>>, method: AuthMethod, client_id }`,
    cheap to clone; `same_user` compares username + method (not client id).
  - `Authorizer::authorize(&Principal, Action, &str) -> bool` with
    `Action::{Publish, Subscribe, Receive}`; deny by default; `AllowAll`
    (everything except `$`-topics) for tests and the library default.
  - One `Arc<dyn Authorizer>` is shared: the connection checks PUBLISH
    before PUBACK/PUBREC (`0x87`, QoS 0 dropped silently) via
    `ConnectionConfig::authorizer`; the router gets the same `Arc` through
    `spawn_router_with_authorizer` and checks Wills (when published),
    SUBSCRIBE (`SubscribeOutcome::NotAuthorized` → SUBACK `0x87`) and
    every delivery (dropped silently, counted).
  - `SessionRequest::principal` carries the identity to the router (the
    struct is no longer `Copy`). **Session ownership:** any CONNECT for a
    client id whose live connection *or* stored session belongs to another
    principal (`!same_user`) is refused with `ConnectError::NotAuthorized`
    → CONNACK `0x87`, **whatever Clean Start says**: another user can
    neither resume, take over, nor wipe (Clean Start 1) a session. All
    anonymous principals count as one user; acceptable only because
    anonymous access needs `allow_insecure_anonymous`.
  - The principal is recorded on `StoredSession` (owner) and on
    subscriptions, **not on `Message`** (review of step 0): PUBLISH is
    checked in the connection, a Will against its session's owner, and a
    delivery against the subscriber. This keeps `Message` literals in
    Writer B's crate unchanged (amends ADR-044's "recorded on `Message`").
  - **No username is special.** The ACL engine never grants anything
    because a username is `admin`; only `UserRoles` entries give roles.
    With development credentials (ADR-058), Writer B adds
    `UserRoles { username: "admin", roles: ["admin"] }` to the rules;
    otherwise the operator's `[acl]` decides. `Acl::compile` refuses the
    `admin` role in `anonymous_roles`.
  - **Substitutions are safe:** a rule with `%u` / `%c` doesn't match when
    the substituted value is empty, contains `/`, `+` or `#`, or starts
    with `$` (so `devices/%c/#` with client id `a` can't cover `a/b`).
    With passwords the client chooses its client id, so `%c` isolates
    devices only with `require_identity_matches_client_id` or one user
    per device; examples use `%u`.
  - Pattern `+` and `#` never match a first level starting with `$`
    (spec 4.7.2), in rules as in subscriptions.
  - A reload (SIGHUP) swaps the ACL inside the authorizer (`arc-swap`), so
    both checks change at once and stored messages are re-checked at
    delivery.
  - The library defaults (`AllowAll` in `spawn_router` and
    `ConnectionConfig::default()`) are fail-open for tests; `kestrel broker`
    must always wire a `SharedAcl`, logs which authorizer it uses at
    startup, and a test through the real binary proves an unlisted user is
    denied.

### ADR-060 — ACL semantics: filter ⊆ pattern, deny wins, overlapping denies enforced per message
- **Context:** ADR-044/059 fix *where* the check runs; the engine must also
  fix *what* a rule means for a topic name versus a subscription filter,
  and stay cheap enough to run on every delivery.
- **Decision:** `Acl::compile` turns each pattern into levels (literal,
  `+`, `#`, or a template with `%u`/`%c`, also inside a level such as
  `dev-%u`) and validates once: empty pattern, `#` not last, `+`/`#` mixed
  with text, `%` not followed by `u`/`c`, a `$share/…` pattern, a redefined
  or anonymous `admin` role, a duplicate role or user, or an unknown role
  are all `AclError`s. Checks never allocate.
  - `Publish` / `Receive`: the topic name matches the pattern (`a/#`
    matches `a`).
  - `Subscribe`: the whole filter must lie inside one allowed read pattern
    (pattern `a/+/c` allows `a/b/c` and `a/+/c`, not `a/#` or `a/b/+`).
    When unsure, the answer is "not covered" (filter `#` vs pattern `+/#`).
    Shared subscriptions are checked without `$share/<group>/`. The engine
    strips that prefix itself too, in case a caller forgets.
  - **Deny wins**, over every allow and over the built-in `admin` role.
    A deny that covers the whole filter refuses the SUBSCRIBE. A deny that
    only *overlaps* it (`allow read sensors/#`, `deny sensors/private/#`,
    subscribe `sensors/#`) does not; it is enforced per message at
    `Receive`, which the router checks on every delivery. Clients can use
    broad filters and still never see denied topics.
  - `+`/`#` never match a first level starting with `$`; only `admin` or a
    literal `$SYS/…` rule reaches `$`-topics. A `%u`/`%c` value that is
    empty, contains `/`, `+`, `#` or starts with `$` makes the rule not
    match (anonymous `%u` never matches).
  - `SharedAcl` holds the compiled ACL in an `ArcSwap`: lock-free reads, a
    reload replaces it whole.
- **Consequences:** proven by a firewall-style table test and two property
  tests: an allowed filter only ever delivers topics allowed at `Receive`,
  and `devices/%u/#` can't escape the user's level. Checks are a linear scan
  of the principal's rules; fine for tens of rules per user, revisit (a
  per-role tree) if configs grow to thousands.

### ADR-061 — Router enforcement: owner on sessions and subscriptions, silent drops, ownership before anything
- **Context:** ADR-044/059 require the check on Wills, SUBSCRIBE and every
  delivery, and session ownership whatever Clean Start says.
- **Decision:** `RouterState` holds the `Arc<dyn Authorizer>` from
  `spawn_router_with_authorizer`. The principal is stored as the
  `StoredSession` owner and copied onto each subscription entry (and
  shared-group member). `connect_or_defer` refuses a client id whose
  session (stored, or live: an online client always has one) belongs to
  another user (`!same_user`) **before changing anything**: no takeover,
  no Clean Start wipe, no deferred-takeover side effects. Then:
  - **SUBSCRIBE** → `NotAuthorized` per refused filter; the filter isn't
    stored.
  - **Deliveries**, checked with `Receive` against the subscriber: live
    fan-out (once per client, not per matching filter); retained replay on
    subscribe (skipped, the scan continues); shared groups (the round-robin
    pick is made among allowed members only, so a denied member can't
    swallow a message); session-queue flush (checked at flush time, so a
    reload applies to messages queued before it); resumed in-flight
    PUBLISHes handed back on reconnect (a denied one is dropped and its
    packet id freed; PUBREL-stage entries carry no message and stay); and
    the late-takeover requeue path. Refusals are dropped silently and
    counted in `RouterStats::denied_deliveries`. A subscriber can't tell a
    denied message from one never published.
  - **Wills** are checked with `Publish` against the session owner when
    they are *published* (immediately or after the delay), with the rules
    current at that moment. A delayed Will is stored with its owner, so the
    check still works after the session is gone. Refused (or owner
    unknown): dropped, `RouterStats::denied_wills`.
- **Consequences:** one test per path plus ownership and reload tests
  (`state/authz_tests.rs`). The connection-side PUBLISH check (Writer B)
  stays the only check for client PUBLISH. The router doesn't re-check the
  publisher, because `Message` carries no principal (ADR-059).

### ADR-062 — Client TLS, CLI security defaults and development-credential discovery
- **Context:** Phase 6 makes the tools TLS-first (docs/06-cli.md) while
  the quick start must keep working with no flags (ADR-058). The `no_std`
  client core must stay free of TLS.
- **Decision:**
  - The tokio adapter gets `Transport::{Tcp, Tls { config, server_name }}`
    and `AsyncClient::connect_with`; the driver is generic over the
    stream (`TcpStream` or `TlsStream<TcpStream>`). `tls_config(ca_pem,
    identity)` builds a rustls/ring config: TLS 1.3 + 1.2, ALPN `mqtt`,
    the given CAs only (no system roots), and an optional client
    certificate + key for mTLS (a mismatched key is refused). The server
    name is the host (SNI and certificate check; an IP is checked against
    IP SANs). The TCP connect and the handshake both count against
    `connect_timeout_ms`. New error `ClientError::Tls`. The core and
    `make nostd` are unchanged.
  - `kestrel pub` / `sub` / `health`: TLS to port **8883** by default;
    `--no-tls` (default port 1883) for a broker's `[listener.plain]`;
    `--cafile`, `--cert`/`--key`, `-u`, `-P`/`--password-file` (first
    line) or `KESTREL_PASSWORD`. `-P` is documented as visible in `ps`.
    `--insecure` (skip server verification, connection still encrypted)
    exists **only on `health`**. TLS without any CA is a usage error
    (exit 2) with a hint; common failures get hints (untrusted CA, wrong
    name, bad credentials).
  - **Discovery (ADR-058)**, only for loopback hosts (`localhost`,
    127.0.0.0/8, `::1`), per item: no `--cafile` → `<state_dir>/dev-ca.pem`;
    no `-u`/`-P`/`--password-file`/`KESTREL_PASSWORD` → user `admin` with
    `<state_dir>/admin-password`. The state directory comes from
    `dev_credentials::default_state_dir`. An `admin-password` file that is
    group/world readable or owned by another uid is refused with a clear
    error (exit 2); one we can't open is simply not used. The checks run on
    the opened file (no swap between check and read). The process uid comes
    from the owner of a file it creates, so no `unsafe` and no new
    dependency. `--debug` prints which files were used.
  - `kestrel health` treats any authentication answer as alive: CONNACK
    Success, `0x86` and `0x87` mean the broker parsed CONNECT and decided.
    So a Docker health check needs no credentials. Other refusals, TLS
    failures and timeouts are unhealthy.
- **Consequences:** the quick start (`kestrel sub` / `kestrel pub` with no
  flags on the broker's host) works over TLS with authentication. Remote
  use needs `--cafile` (and credentials). Plain TCP is an explicit opt-in
  on both sides.
- **Addendum (Phase 6 review, finding F2, Major):** the first version sent
  the development admin password to any loopback server, also with
  `--insecure` (no verification) or an operator `--cafile`. The Docker
  HEALTHCHECK sent it every 10 s unverified: a local process squatting the
  port during a broker restart could collect it. Each probe also cost the
  broker an Argon2 hash and a failed-login record, and against a non-dev
  broker it triggered the login backoff. Now:
  - `kestrel health` **never sends credentials** and has no credential
    flags (`TlsArgs`); any CONNACK, `0x86`/`0x87` included, still means
    alive.
  - `pub` / `sub` attach the development `admin` credentials only when the
    server is verified against the **development CA itself**: no
    `--cafile`, or one byte-identical to `<state_dir>/dev-ca.pem`. Not with
    a different CA, and not with `--no-tls`. Otherwise they connect
    anonymously unless `-u`/`-P`/`--password-file`/`KESTREL_PASSWORD` are
    given. The quick start (no flags, dev broker) is unchanged.

### ADR-063 — TLS listener, mTLS and certificate identities
- **Context:** docs/14 tasks 1–2 and exit criteria S2, S3, S6. ADR-056
  chose rustls with `ring`; ADR-057 chose CRL files.
- **Decision:**
  - **Listeners.** The main listener (`listener.bind`, default
    `127.0.0.1:8883`) always speaks TLS. A `[listener.plain]` exists only with
    `allow_insecure_plain = true` in that section (config error otherwise),
    and every start logs a WARN for it. Both run the same accept loop and the
    same `handle_connection_with_peer`, which is generic over the stream
    (`TcpStream` or `TlsStream<TcpStream>`).
  - **TLS.** `tokio-rustls` with `ring`, TLS 1.3 + 1.2 (`tls.min_version =
    "1.3"` drops 1.2), rustls' default AEAD suites, ALPN `mqtt`. A client
    that offers ALPN without `mqtt` is refused; one that offers none is
    accepted (mosquitto doesn't send ALPN). Certificates and keys are PEM. A
    key file that group or others can access (mode & 0o077) is refused
    ("chmod 600"). An expired or not-yet-valid server certificate is a
    configuration error.
  - **Reload.** The listener holds an `ArcSwap<TlsState>`. Each handshake
    takes the state current at accept time. A reload builds a complete new
    `rustls::ServerConfig` (certificate, key, client CA, CRLs) and stores it
    atomically, or changes nothing. This deviates from the plan's
    `ResolvesServerCert`: the client CA and the CRLs live in the verifier,
    which is part of the `ServerConfig`, so the whole config is swapped.
  - **Handshake bounds (S6).** The deadline for CONNECT is set at TCP
    accept, so the TLS handshake counts inside `connect_timeout`. The
    handshake also holds one of the `max_handshaking` slots, which is
    released before MQTT starts; the CONNECT-to-CONNACK slot is taken again
    as before. The connection rate, `max_connections` and the per-IP limit
    are all checked before any TLS work.
  - **mTLS.** `tls.client_auth` is `off`, `optional` (clients without a
    certificate use a password) or `required`. Verification uses rustls'
    `WebPkiClientVerifier` with `client_ca_file` and `crl_files`, with
    `enforce_revocation_expiration`: a CRL that expires while the broker runs
    refuses clients (fail closed). At startup an unreadable or expired CRL
    is a configuration error (ADR-057).
  - **Identity.** `tls.identity` is `cn`, `san_dns` (the first DNS SAN) or
    `san_uri` (the first URI SAN), read with `x509-parser`. A verified
    certificate whose configured field is missing or unusable (empty, over
    256 characters, control characters) has its connection closed. A
    certificate identity wins over a CONNECT user name and password. With
    `require_identity_matches_client_id`, a different client id gets CONNACK
    `0x85`.
- **Consequences:** a TLS 1.3 client learns that its certificate was refused
  only on its first read (the alert follows the handshake). Tests therefore
  check for "no CONNACK" rather than a handshake error. `scripts/testssl.sh`
  scans the listener by hand (S2).

### ADR-064 — The authentication seam; PUBLISH and Will checks; Reason Strings
- **Context:** the connection task (kestrel-mqtt) must authenticate, but
  password files and Argon2 belong to the broker. ADR-059 asks for the
  PUBLISH check before PUBACK. docs/14 §7 adds the Will check and the
  Reason String.
- **Decision:**
  - `kestrel_mqtt::Authenticator` is a trait object returning a boxed future
    (`AuthFuture`), the counterpart of `Authorizer`.
    - It receives an `AuthRequest`: user name; password as a
      `secrecy::SecretSlice` (redacted `Debug`, wiped on drop); client id,
      possibly assigned; and `PeerInfo` (address, certificate identity,
      CONNECT deadline).
    - It answers `Allow(Principal)` or `Refuse(reason)`.
    - It runs after the CONNECT's own checks, while holding the handshake
      slot, bounded by `connect_timeout` (`0x89` if exceeded). The principal
      goes into `SessionRequest::principal`.
    - The library default `NoAuthentication` (anonymous, or the certificate
      identity) is for tests only. `kestrel broker` always installs the
      broker's authenticator.
  - **Will at CONNECT.** A Will whose topic the principal may not publish
    gets CONNACK `0x87`. The router still checks it when it is published.
  - **PUBLISH.** Checked in `Session::publish` after topic-alias resolution,
    so an alias can't hide a topic.
    - QoS 1 gets PUBACK `0x87`.
    - QoS 2 gets PUBREC `0x87`, and the packet id is not kept waiting for
      PUBREL (the exchange ends).
    - QoS 0 is dropped silently.
  - **Reason String.** Server DISCONNECTs carry a short Reason String
    ("server shutting down", "session taken over by another connection"…).
    If that packet is larger than the client's Maximum Packet Size, the bare
    form is sent instead. Paho Python 2.1 reports the text where it ignores
    the code.

### ADR-065 — Passwords: Argon2id file, bounded hashing, `kestrel admin passwd`
- **Context:** S4. A password check must be slow for an attacker and
  harmless for the broker.
- **Decision:**
  - **File format.** `auth.password_file`, one `user:$argon2id$…` PHC line
    per user; `#` comments and blank lines allowed.
    - Only Argon2id is accepted, with parameters at most m = 64 MiB, t = 10,
      p = 4.
    - User names: 1–256 characters, no `:` `/` `+` `#`, no whitespace or
      control characters, no leading `$`.
    - Errors name the line.
  - **Verification.** Runs on tokio's blocking pool (`spawn_blocking`),
    behind a semaphore of `auth.max_concurrent_hashes`.
    - An unknown user is checked against a dummy hash of a random password
      with the default parameters, so it costs the same time. A test checks
      the timings are of the same order.
    - The hash comparison inside `password-hash` is constant-time.
    - A password without a user name is refused with `0x86`.
    - Anonymous clients get in only with `auth.allow_insecure_anonymous`
      (WARN at startup); otherwise they get `0x87`.
  - **Default `max_concurrent_hashes = 1`, not the plan's 2.** Each check
    holds ~19 MiB. The memory summary adds `max_concurrent_hashes × 19 MiB`:
    ~202 MiB with the defaults. `memory.memory_target` rises from 192 to
    **208 MiB** and systemd `MemoryMax` from 200M to 220M. One check takes
    tens of milliseconds, which is plenty for a gateway's login rate.
  - **`kestrel admin passwd add|delete|list`.**
    - Parameters m = 19 MiB, t = 2, p = 1 (OWASP) unless flags change them.
    - The password is prompted twice without echo (via `stty`; no extra
      crate, no `unsafe`), or read from `--password-stdin`.
    - The file is `--file`, else `auth.password_file`, else the development
      one.
    - Changes are written to a new 0600 file and renamed over the old one,
      then applied with SIGHUP.

### ADR-066 — Connection rate, failed-login backoff, IPv6 /64, upper bounds
- **Context:** S6, and Phase 5 review minors 6 and 8.
- **Decision:**
  - **Address key.** All per-address limits key IPv4 as is (also when
    IPv4-mapped) and IPv6 by its **/64**, so one host can't spread over its
    2^64 addresses.
  - **Connection rate.** `limits.max_connection_rate_per_ip` (default
    `"20/10s"`) counts new connections in fixed windows. It is checked at
    accept, before TLS; past it the socket is closed.
  - **Failed-login backoff.** After a failed login, both the address and the
    attempted user name are blocked: 1 s (`auth.failure_backoff`), doubling
    per failure up to `auth.failure_backoff_max` (60 s).
    - While blocked, a login gets CONNACK `0x9F` without its password being
      checked, so a guess earns no answer and costs no Argon2 time.
    - Unknown user names are tracked like known ones, so the backoff doesn't
      reveal which names exist.
    - A success clears the entries; ten maxima of quiet forget them.
  - **Bounded maps.** Every map holds at most 16,384 live entries. When full
    of live entries, a new key is not tracked (the global limits still
    apply).
  - **Upper bounds.** `sessions.max_session_expiry` ≤ 365 days (no
    "never expires") and `wills.max_delay` ≤ 30 days.
- **Consequences:** behind Docker port publishing or a NAT, every client can
  share one address. Raise the per-IP limits there (documented in the
  Dockerfile).

### ADR-067 — Development credentials, SIGHUP reload, packaging
- **Context:** ADR-058's decisions need a concrete implementation, and S7
  asks for hot reload.
- **Decision:**
  - **Dev credentials.** Created by `dev_credentials::ensure` exactly as
    ADR-058 says.
    - Mode-0700 directory. Files created with `create_new` and their final
      mode; existing files reused. A half pair is an error that names both
      files.
    - Dev CA: 10 years, name-constrained to `localhost`, 127.0.0.0/8 and
      `::1`. Server certificate: 1 year.
    - Admin password: 24 alphanumeric characters from `getrandom`.
  - **Admin role.** The `admin` role is added for user `admin` only when the
    generated password file is the one in use.
  - **Checks.** `check-config` validates the TLS files, password file and
    ACL without creating anything. "Nobody can log in" (no password users,
    no client certificates, no anonymous) is a configuration error.
  - **Reload (SIGHUP).** The config file is read again with the same flags.
    1. Everything that can fail runs first: config, dev files, password
       file, `Acl::compile`, then the TLS build, which swaps only if it
       succeeds.
    2. Then the infallible swaps: password file (`ArcSwap`), then
       `SharedAcl::reload`.

    Any error leaves the previous configuration in use and logs an ERROR.
    Listeners, limits, budgets and the `[auth]` policy flags need a restart.
  - **systemd.** `StateDirectory=kestrel` (0700) and
    `ExecReload=kill -HUP`; the rest of the hardening is unchanged.
  - **Docker.**
    - `/var/lib/kestrel` is a volume, prepared 0700 for UID 10001.
    - The image ships `/etc/kestrel/kestrel.toml` binding `0.0.0.0:8883`
      with `allow_insecure_dev_credentials = true`, because port publishing
      needs a non-loopback bind. The dev CA only certifies localhost; mount
      a real config for production.
    - `HEALTHCHECK` runs `kestrel health --insecure` (liveness: any CONNACK
      counts).
  - **CI.** A `msrv` job runs `cargo +1.88 check`. The `package` smoke test
    checks TLS on 8883 and that the image's HEALTHCHECK reaches `healthy`.

### ADR-068 — Phase 6 review fixes: login throttling, logging, systemd secrets
- **Context:** the Phase 6 review found:
  - F1: one failed login blocked every user from that address, and the
    right password too.
  - Per-user lockout: any address could lock out a user.
  - M1: parallel guesses raced past the backoff.
  - F3: backoff refusals were logged at debug as 0x9F.
  - F4: refused PUBLISH and SUBSCRIBE were not logged.
  - F5: the connection rate had no env override.
  - M2: client-controlled log fields could contain newlines.
  - M3: the shipped systemd unit (DynamicUser) couldn't read a root-owned
    production key or password file.
  - Minors: the hash permit was freed on auth timeout while the hash still
    ran, and a fresh `connect_timeout` was used for each pre-CONNACK step.
- **Decision (amends ADR-064..067):**
  - **Login throttling** (`limits::LoginLimiter`). Failures are counted per
    (address /64, username), per username and per address. Each key starts
    blocking only at its threshold:

    | Key | Blocks from |
    | --- | --- |
    | (address, user) | the 3rd failure |
    | user, from any address | the 5th failure |
    | address, any user | the 10th failure within a minute |

    - The block then doubles from `auth.failure_backoff` up to
      `failure_backoff_max`.
    - A typo corrected at once works; other users from the address are
      untouched.
    - A key is forgotten a minute after its last failure, once any block is
      over.
  - **Race-free, without refusing honest logins.** An attempt being checked
    counts as a *pending failure*. A new attempt is checked at once only
    while completed failures + pending attempts stay below each key's
    threshold. Otherwise it **waits** (inside the CONNECT deadline) for
    earlier attempts to finish:
    - if they were right, their pending counts go away and the waiting login
      is checked, so 10 simultaneous correct logins of one user from one
      address all succeed, a few at a time;
    - if they were wrong, their failures block the key and the waiting
      login is refused without hashing, so 15 simultaneous wrong guesses from
      one address cost at most 3 Argon2 runs.

    Only completed failures refuse a login. After a block ends, one attempt
    at a time is checked; its failure blocks the key again for twice as long.
    A success forgets the user's failures, both for that address and
    everywhere; the address keeps its own count. A connection dropped
    mid-check counts as a failure. Maps stay capped at 16,384 live entries.
    *Amended after the e2e run:* the first version refused any second
    simultaneous attempt for the same (address, user) outright, which
    refused correct parallel logins (a service with several connections, or
    devices behind one NAT reconnecting at once).
  - **On the wire:** a throttled login gets **0x86**, the same as a wrong
    password. ADR-066's 0x9F is replaced, so a guess learns nothing about the
    throttle.
  - **In the log:** "login refused: throttled after N failed logins for
    this user from this address / this user / this address", with the
    remaining time, at INFO, at most once per username per 10 s (the rest at
    debug). Failed logins are rate-limited the same way.
  - **Denial logging (F4).**
    - A PUBLISH or SUBSCRIBE refused by the ACL is logged at INFO with
      principal and topic (escaped, truncated, never the payload), at most
      once per connection per 10 s. The rest go to debug, with a count of
      the suppressed ones.
    - Deliveries and Wills the router dropped (`RouterStats`) are reported
      at INFO once a minute when non-zero.
    - kestrel-core is unchanged except `Debug for Principal`.
  - **Connection rate (F5):** default **50/10s** (20 was too tight for
    services restarting together or clients behind one NAT); env override
    `KESTREL_MAX_CONNECTION_RATE_PER_IP`.
  - **Log injection (M2).** Every client-controlled field is logged as
    `?for_log(…)`: Debug escapes newlines and control characters, cut to 64
    characters. This covers client id (span field), user name, certificate
    identity, topics and decode errors. `Debug for Principal` (kestrel-core)
    escapes and truncates its user name and client id the same way.
  - **Argon2 memory.**
    - The permit now moves into the `spawn_blocking` closure, so a timed-out
      login keeps its slot until its hash really ends.
    - Measured on macOS: RSS is 21 MB right after start (the dummy hash),
      flat after 1 and after 11 logins. The allocator keeps one 19 MiB
      buffer per concurrent hash. That is bounded by
      `max_concurrent_hashes × 19 MiB`, which the memory summary already
      counts; no buffer pool was added. On Linux, allocations this large are
      unmapped when freed.
    - `max_concurrent_hashes` stays **1**: with 2, the defaults reach ~221 MiB,
      over `memory_target` (208 MiB) and `MemoryMax=220M`.
  - **systemd secrets (M3).**
    - The unit runs as a static user `kestrel` (`dist/kestrel-sysusers.conf`)
      instead of `DynamicUser`, so production secrets can be `root:kestrel
      0640`.
    - The key-permission check accepts 0600, or 0640 **only when root owns
      the file** (only root can change it, only the group reads it); the
      group must contain the broker's user alone. Everything else is refused.
    - `kestrel admin passwd` gives the new file the old file's owner, group
      and mode (`fchown` / `fchmod` before the rename), and fails rather than
      silently changing them.
    - Rejected: `LoadCredential=`. Credentials are copied only at service
      start, so SIGHUP couldn't reload certificates or passwords.
  - **Deadline (minor).** The handshake-slot wait and the authentication use
    the accept-time CONNECT deadline, so TLS, CONNECT, slot and Argon2
    together fit in `connect_timeout`.

### ADR-069 — Release 0.1.0: packages, signing, crate names
- **Context:** first public release (ADR-045), decided with the user on
  2026-12-01; plan in [15-release-0.1.0-plan.md](15-release-0.1.0-plan.md).
- **Decision:**
  - **Packages:** static musl tarballs (x86_64, aarch64, armv7), a
    multi-arch Docker image on GitHub Container Registry, `.deb` packages
    (amd64, arm64, armhf), and the crates on crates.io. Built only by CI
    from a `vX.Y.Z` tag (answers Q1: musl; Q15: GHCR only for now, no APT
    repository yet).
  - **Signing:** cosign keyless (Sigstore, the workflow's GitHub OIDC
    identity) for blobs and images, build-provenance attestations,
    `SHA256SUMS`, a CycloneDX SBOM, binaries built with `cargo auditable`.
    No long-lived signing key exists.
  - **crates.io names (answers Q12):** `kestrel-cli` is taken (an unrelated
    file-encryption tool that also installs a `kestrel` binary), so the
    binary crate is published as **`kestrel-mqtt`** (`cargo install
    kestrel-mqtt`; the binary stays `kestrel`) and the former library
    `kestrel-mqtt` is renamed **`kestrel-session`**. Earlier ADRs and phase
    plans keep the names of their time. Publishing uses crates.io Trusted
    Publishing (GitHub OIDC), after one manual first publish per crate.
  - **MSRV (answers Q16):** 1.88, raised only when a dependency or a
    security fix requires it, and announced in the changelog.
  - The co-author trailers are removed from the git history before the
    tag, so the tag and its signatures point at the final history.
- **Consequences:** `cargo install kestrel-mqtt` and the `kestrel` binary of
  the encryption tool can't be installed side by side with cargo; the
  `.deb`/Docker/tarballs are unaffected. The name "Kestrel" also belongs to
  ASP.NET's web server: searchability suffers, but there is no clash in
  MQTT/IoT.

### ADR-070 — Release pipeline; loopback listener on both families
- **Context:** release 0.1.0 (ADR-069, docs/15). Everything must be built,
  signed and published by CI from a tag. The user's manual test also showed
  that `localhost` can reach another broker on the same port.
- **Decision:**
  - **Workflow.** `.github/workflows/release.yml` runs on tags `vX.Y.Z` and
    by hand (`workflow_dispatch`, input `dry_run`, default `true`).
    - It publishes only for a tag ref and only when it isn't a dry run.
    - A dry run builds and tests everything and keeps the would-be release
      files as a workflow artifact. It publishes nothing: no GitHub Release,
      no image push, no cosign signature (it would land in the public Rekor
      log), no attestation, no crates.io.
    - Hardening: `permissions: {}` at the top, and each job gets only what
      it needs. `contents: write` only in `release`. `packages: write`,
      `id-token: write` and `attestations: write` only where they are used.
    - Hardening: no caches, so a poisoned cache can't reach a release.
    - Hardening: every action is pinned to the full commit SHA of its latest
      release tag (resolved on 2026-12-01; the tag is kept in a comment), and
      checkouts don't keep the token.
  - **Cross builds: cargo-zigbuild, not `cross`.**
    - Zig serves as the C cross-linker for musl. One Ubuntu runner builds
      all three targets (x86_64, aarch64, armv7 musl) natively, with no
      Docker-in-Docker and no third-party build images to trust.
    - `cargo auditable zigbuild` composes, because cargo-auditable wraps any
      cargo subcommand.
    - Verified locally: static ELF binaries for all three targets, with the
      `.dep-v0` audit section.
    - Zig comes from PyPI (`ziglang`, pinned) and the cargo tools from
      `taiki-e/install-action`.
    - `KESTREL_GIT_HASH` is the tag commit.
  - **Tarballs.** `kestrel-X.Y.Z-<target>.tar.gz` holds the binary, LICENSE,
    README.md, CHANGELOG.md, `kestrel.toml`, `kestrel.service` and
    `kestrel-sysusers.conf`. Order, owner and mtime are fixed (the commit
    time), so the same commit gives the same bytes.
  - **.deb** (cargo-deb, `[package.metadata.deb]` in kestrel-mqtt), built
    from the same musl binaries.
    - Contents: `/usr/bin/kestrel`; `/etc/kestrel/kestrel.toml` as a
      conffile; the systemd unit, **enabled but not started** (configure
      first; with the shipped config it would start loopback-only with
      development credentials).
    - User: the postinst creates system user `kestrel` with `useradd`.
      cargo-deb would run `systemd-sysusers` unconditionally for a
      sysusers.d file, which fails in containers.
    - The postinst creates `/var/lib/kestrel` (0700). `purge` removes it;
      the user stays.
    - The unit now uses `/usr/bin/kestrel` for both the .deb and tarball
      installs, and `dist/kestrel.sysusers` was renamed
      `dist/kestrel-sysusers.conf`.
    - CI runs `scripts/deb-install-test.sh` (install, conffile, user,
      check-config, broker plus `kestrel health --insecure`, purge) on
      debian:12 and ubuntu:24.04 for amd64, arm64 and armhf (via QEMU).
  - **Docker.** `dist/Dockerfile.release` copies the prebuilt binary per
    platform into `scratch`, so nothing is compiled under QEMU.
    - The image is pushed to `ghcr.io/mtilocca/kestrel-mqtt:{X.Y.Z,latest}`
      for amd64, arm64 and arm/v7.
    - It is signed with `cosign sign` (keyless) by digest and gets a
      provenance attestation pushed to the registry.
    - The amd64 smoke test checks user 10001, size under 5 MB, `healthy`,
      and exit 0 on stop.
    - Both Dockerfiles now use `ENTRYPOINT ["/kestrel"]` and
      `CMD ["broker", "run"]`, so `docker run IMAGE broker --config …` and
      `docker run IMAGE health` work.
  - **Checksums and signatures.**
    - `SHA256SUMS` covers the tarballs, the .debs and the SBOM
      (`kestrel-X.Y.Z.cdx.json`, CycloneDX 1.5 from cargo-cyclonedx).
    - `SHA256SUMS.sigstore.json` and `kestrel-X.Y.Z.cdx.json.sigstore.json`
      are cosign keyless bundles. The certificate identity is
      `https://github.com/mtilocca/kestrel-mqtt/.github/workflows/release.yml@refs/tags/vX.Y.Z`,
      the issuer `https://token.actions.githubusercontent.com`.
    - Tarballs, .debs and the SBOM get build-provenance attestations
      (`gh attestation verify`).
  - **GitHub Release.** Title "Kestrel vX.Y.Z". The notes come from
    `scripts/release-notes.sh`: the `## [X.Y.Z]` section of CHANGELOG.md (a
    missing section fails the run, dry runs included), a "0.x: preview" line
    for 0.x versions, the download table, and the exact verify commands.
    It is a normal release, not a pre-release.
  - **crates.io.** Trusted Publishing (`rust-lang/crates-io-auth-action`,
    no stored token), in dependency order: topic, codec, core, session,
    broker, client, mqtt.
    - The broker comes before the client because the client's tests depend
      on it.
    - `cargo publish` waits until each crate is in the index; a version
      already on crates.io is skipped, so a re-run can resume.
    - A dry run runs `cargo package --workspace --locked` instead.
  - **Loopback listener (release polish 1).**
    - A listener bound to `127.0.0.1:PORT` also binds `[::1]:PORT`. If that
      fails (IPv6 off, or the address is taken), it logs a WARN and serves
      IPv4 only. `bind` stays a single address in the config.
    - Before binding, the broker connects to `127.0.0.1:PORT` and
      `[::1]:PORT`. Anything that answers is another process, and a WARN
      names it and suggests `lsof -i :PORT`. The check is best effort,
      300 ms per probe, never fatal.
    - No `SO_EXCLUSIVEADDRUSE`: it exists only on Windows.
- **Consequences:** a tag is the only way to publish; the dry run proves
  the whole pipeline first. What only GitHub can prove: OIDC signing,
  attestations, the GHCR push and crates.io Trusted Publishing.

---

## Open questions (to answer when we reach the phase)

These are **deliberately not assumed**. I'll ask you about each when we get there.

| ID | Question | Needed by | Notes |
|----|----------|-----------|-------|
| ~~Q1~~ | ~~musl or glibc~~ | — | **Closed:** static musl for tarballs, Docker and `.deb` (ADR-069). |
| Q2 | **Admin API transport**: MQTT control topics (`$CONTROL/...`, Mosquitto dynsec style) vs. Unix domain socket vs. local HTTP? | Phase 7 | Recommendation: MQTT control topics — reuses auth/TLS/ACL, zero extra deps. |
| ~~Q3~~ | ~~rustls crypto provider~~ | — | **Closed:** `ring` (ADR-056). |
| ~~Q4~~ | ~~Certificate revocation~~ | — | **Closed:** CRL files, reloaded on SIGHUP (ADR-057). |
| Q5 | Do you need **MQTT over WebSockets** (browser dashboards)? | Phase 7+ | Adds `tokio-tungstenite`. |
| Q6 | **Persistence backend**: `redb`, `fjall`, or a custom append-only log? Flash type (eMMC, SD, raw NAND/UBIFS)? | Phase 9 | Drives write-amplification strategy. |
| Q7 | **DDS library**: `hdds`, `rustdds` or `dust_dds`? Does it support dynamic types in Rust, armv7, our `cargo deny` policy? Interop with ROS 2? | Phase 10.1 spike (can run earlier) | Scope decided in ADR-027 (MQTT ↔ DDS bridge); candidate `hdds`. See [08](08-future-protocols.md) §3. |
| ~~Q8~~ | ~~AMQP version~~ | — | **Closed:** AMQP dropped (ADR-027). |
| Q9 | Is there a **real product / device** this will ship in (affects CRA classification, support period)? | Phase 8 | |
| Q10 | Should the broker support **bridging** to an upstream cloud broker (edge → cloud)? | Phase 7+ | Very common on gateways. |
| ~~Q11~~ | ~~Logging target on device~~ | — | **Closed:** stderr only, text or JSON (ADR-051). |
| ~~Q12~~ | ~~Project name availability~~ | — | **Closed:** `kestrel-*` crates free except `kestrel-cli`; binary crate published as `kestrel-mqtt` (ADR-069). |
| ~~Q15~~ | ~~Registries~~ | — | **Closed for 0.1.0:** GHCR only; APT repository at 1.0 (ADR-069). |
| ~~Q16~~ | ~~MSRV~~ | — | **Closed:** 1.88, raised only when a dependency or security fix requires it (ADR-069). |
| Q17 | **First SDK boards**: which ESP32 variant (S3? RISC-V C3?) and which STM32 family? | Phase 5 (core) / after 0.1.0 (examples) | The boards you actually ship. |
