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
- **Consequences:** bounded memory for wills. Phase 4 (sessions) must revisit:
  publish at the earlier of Will Delay and Session Expiry, and decide
  takeover with Clean Start = 1 vs 0. Until then the connection side should
  pass `delay_secs = min(Will Delay, Session Expiry)` it grants.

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
| Q7 | **DDS library**: `hdds`, `rustdds` or `dust_dds`? Does it support dynamic types in Rust, armv7, our `cargo deny` policy? Interop with ROS 2? | Phase 10.1 spike (can run earlier) | Scope decided in ADR-027 (MQTT ↔ DDS bridge); candidate `hdds`. See [08](08-future-protocols.md) §3. |
| ~~Q8~~ | ~~AMQP version~~ | — | **Closed:** AMQP dropped (ADR-027). |
| Q9 | Is there a **real product / device** this will ship in (affects CRA classification, support period)? | Phase 8 | |
| Q10 | Should the broker support **bridging** to an upstream cloud broker (edge → cloud)? | Phase 7+ | Very common on gateways. |
| Q11 | Logging target on device: journald, syslog, file with rotation, or stdout only? | Phase 5 | |
