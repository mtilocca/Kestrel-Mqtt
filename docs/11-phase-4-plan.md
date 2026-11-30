# 11 — Phase 4 Plan: Sessions, QoS 1/2 delivery, MQTT 5 features

Phase 4 makes Kestrel a **feature-complete MQTT 5 broker** (minus extended
authentication): messages survive a client reconnecting, QoS 1 and 2 are
delivered end to end, and the remaining MQTT 5 features are in.
Roadmap: [03-roadmap.md](03-roadmap.md), Phase 4. Builds on the Phase 3
router ([10-phase-3-plan.md](10-phase-3-plan.md)) and its memory budgets
(ADR-028 to ADR-030).

## 1. Goal and exit criteria

| # | Exit criterion | How it's proven |
| --- | --- | --- |
| E1 | **Eclipse Paho MQTT 5 client test suite passes** (`client_test5.py`, excluding extended auth) | run in CI against the broker; config tweaks it needs are documented (rmqtt notes some tests need e.g. a short max keep-alive) |
| E2 | **QoS 2 exactly-once** survives killing and reconnecting the client mid-flow | TCP test: kill between PUBREC and PUBREL, and between PUBLISH and PUBACK, in both directions |
| E3 | A persistent session (Clean Start 0, Session Expiry > 0) keeps subscriptions and queues messages while the client is offline, bounded | TCP test + memory measurement: 1000 offline sessions with full queues stay inside the budget |
| E4 | Flow control: Receive Maximum respected both ways; nothing larger than the client's Maximum Packet Size is ever sent | tests + the review's attack scripts |
| E5 | Shared subscriptions `$share/group/filter` deliver each message to one member | TCP test with 3 members, round-robin |
| E6 | `scripts/sub.sh` / `pub.sh` with `-q 1` / `-q 2` show QoS 1/2 delivery and offline delivery after a reconnect | manual test by you |

Out of scope: disk persistence (Phase 9: sessions live in memory behind the
`SessionStore` trait, as planned in ADR-005), extended authentication (AUTH
exchange), authorisation (Phase 6).

## 2. What changes

| Area | Work | Notes |
| --- | --- | --- |
| **Sessions** | `SessionStore` trait + `MemorySessionStore`: subscriptions, offline queue, in-flight QoS 1/2 state, pending Will; Clean Start, Session Expiry Interval, Session Present in CONNACK | replaces "session expiry granted as 0" (ADR-025); takeover keeps the session instead of dropping it (ADR-022 revisited); Will Delay vs Session Expiry becomes real |
| **QoS 1/2 outbound** | per-session packet id allocator (1..=65535, skip in-use; `BTreeMap`), in-flight window = client's Receive Maximum, PUBACK / PUBREC / PUBREL / PUBCOMP state machine, resend with DUP=1 on reconnect | `enum InflightState { AwaitPubAck, AwaitPubRec, AwaitPubComp }` (typestate optional) |
| **QoS 1/2 inbound** | already acknowledged since Phase 2/3; now the message is routed at its real QoS (min with the subscription's granted QoS) | SUBACK grants the requested QoS instead of always 0 |
| **Delivery semantics** | outboxes stop dropping QoS 1/2: a full outbox moves the message to the session's offline/pending queue (bounded) or, past the bound, disconnects the slow client with `0x97` (docs/01 §4) | QoS 0 still drop-and-count |
| **Message Expiry** | count down Message Expiry Interval while queued; drop expired messages; expire retained messages (review P8) | needs a clock in the session; sans-I/O style: time passed in |
| **Topic aliases** | inbound (client → server), Topic Alias Maximum > 0 in CONNACK; bounded per connection | outbound aliases optional |
| **Shared subscriptions** | `$share/{group}/{filter}`: round-robin first, then least-loaded; SUBACK stops returning `0x9E`, CONNACK advertises them | uses the existing `SubscriptionTree` |
| **Remaining MQTT 5 details** | Assigned Client Identifier for persistent sessions, Server Keep Alive, Reason String only if Request Problem Information = 1, Payload Format Indicator = 1 → validate UTF-8 (`0x99`), Request/Response pass-through | most plumbing exists since Phase 1–3 |
| **Connection hardening (from rmqtt)** | `max_handshaking`: cap on CONNECTs in progress (protects Phase 6's Argon2 checks, ~19 MB each); `min_keep_alive` / refuse keep-alive 0 (configurable) | small, cheap, both config knobs |

## 3. Memory budget additions

| Item | Limit (proposal) | Why |
| --- | --- | --- |
| Offline queue per session | 1,000 messages / 1 MiB (same as an outbox) | docs/01 §6 |
| Offline queues, broker-wide | shared budget, e.g. 32 MiB | same pattern as ADR-029 |
| Persistent sessions | max count (e.g. 2,000) + Session Expiry max 1 day (docs/01 §6) | a client could otherwise create sessions with random ids forever |
| In-flight QoS 1/2 per session | Receive Maximum (32 by default) | already advertised since Phase 2 |
| Packet id table | ≤ 65,535 per session, in practice ≤ Receive Maximum | |

## 4. Work split (same setup as Phase 3)

| Step | Who | What |
| --- | --- | --- |
| 0 | me | contract: `SessionStore` trait, `Session` state types, changes to `RouterHandle` (QoS-aware deliveries, session resume), committed on a branch only if you say so (otherwise left uncommitted for you) |
| 1a | Writer A (worktree) | `kestrel-core`: session store, offline queues, shared subscriptions, message expiry, QoS-aware fan-out |
| 1b | Writer B (worktree) | `kestrel-mqtt`: in-flight state machines, packet ids, resend on reconnect, topic aliases, CONNACK/flow control, handshake cap, min keep-alive |
| 2 | me | merge, Paho suite (E1), exactly-once kill test (E2), memory floods |
| 3 | reviewer | one independent review |
| 4 | writer(s) | one fix round |
| 5 | you | manual test with `sub.sh` / `pub.sh` at QoS 1/2, then commit and merge |

Disk: worktrees each build their own `target/` (~1.5 GB). Free space before
starting, and remove worktrees as soon as they're merged.

## 5. Known items carried over from Phase 3 (re-review, not fixed by choice)

| Item | What | Where it gets solved |
| --- | --- | --- |
| N1 residual | With ~160+ subscribers *simultaneously* stuck on large (200 KB) deliveries, the 32 MiB write budget is full and other subscribers' large QoS 0 deliveries are discarded (measured: 803 discards, healthy subscriber got 3 of 8). Publishers are no longer refused (fixed). | **Slow-client policy** (docs/01 §4): disconnect a client stuck on a write for `slow_client_timeout` (shorter than the 10 s write timeout for large writes), together with QoS 1/2 flow control |
| N3 | No tests for the new P3/P4 mechanisms: `publish` waiting on the in-flight budget, the large-packet permit held across `router.publish`, a large delivery discarded when the write budget is full; CONNACK `0x90` (Will topic) and UNSUBACK `0x8F` only unit-tested | add with the Phase 4 flow-control tests |
| N4 | Stale comments contradicting revised ADR-022 (connection.rs `will_on_close`, router.rs `disconnect` docs, ADR-025 text); cite [MQTT-3.1.3-9] for cancelling a delayed Will | when sessions revise ADR-022 |
| N5 | Large deliveries discarded for a full write budget aren't counted in `RouterStats`; the retained walk's early stop counts one drop for many skipped messages | with the `$SYS` counters (Phase 7), or earlier if cheap |
| N6 | The retained walk cap (20,000 nodes) can miss matching retained messages for sparse wildcards over large stores; ADR-030 should say so | document now-ish; revisit with Phase 7 benchmarks |
| P8 | Message Expiry not decremented while queued; retained messages never expire | Phase 4 (in scope above) |

### Phase 4 audit: minor items (not fixed in the fix round)

Critical/major findings C1–C10 were fixed (ADR-039 – ADR-044). Left for later:

| Item | What | When |
| --- | --- | --- |
| $SYS publish | Clients may publish (and retain) under `$SYS/...`; no `$SYS` tree exists yet | Phase 6 ACLs (ADR-044) / Phase 7 `$SYS` |
| Window clamp | A resumed session whose client lowered Receive Maximum re-sends more than the new window (spec-legal re-send, but over the limit until acked) | revisit with Phase 7 |
| Late takeover | After `TAKEOVER_WAIT` (5 s) the old connection's state is re-delivered as new (possible QoS 2 duplicate) | only if measured in practice |
| Allocator | macOS footprint keeps the peak after budgets are released (116 MB after 50 × 32 × 200 KB, unchanged once sessions are discarded) | Phase 7 memory benchmarks (allocator choice) |
| Stale-publish stats | Dropped stale PUBLISHes are counted in the general drop counter only | with `$SYS` counters |

## 6. Risks

| Risk | Mitigation |
| --- | --- |
| Biggest phase so far (roadmap: 4–5 weeks) | split into the two writers as above; the Paho suite is the objective finish line |
| QoS 1/2 brings back unbounded queues (a slow QoS 1 subscriber can't just be dropped) | bounded offline queue + broker-wide budget + disconnect `0x97` past the bound, decided before coding (ADR) |
| Exactly-once bugs only show under reconnects | the kill-and-reconnect test (E2) and proptest over random disconnect points |
| Contract churn between the writers | contract first (step 0); writers stop and report instead of changing it |
