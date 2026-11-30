# 10 — Phase 3 Plan: Router, QoS 0 pub/sub (two writers in parallel)

Phase 3 turns Kestrel from "a server clients can talk to" into a broker:
messages published by one client reach the clients subscribed to them.
Roadmap: [03-roadmap.md](03-roadmap.md), Phase 3.
Architecture: [01-architecture.md §4](01-architecture.md#4-concurrency-model) (actor router).

## 1. Goal and exit criteria

| # | Exit criterion (roadmap) | How it's proven |
| --- | --- | --- |
| E1 | 100 concurrent clients pub/sub correctly | integration test: 100 clients over TCP, every subscriber gets exactly the expected messages |
| E2 | Retained messages work (incl. Retain Handling 0/1/2, Retain As Published, empty payload deletes) | unit tests on the store + TCP tests + `mosquitto_sub` / `mosquitto_pub -r` |
| E3 | Will messages work (abnormal close, DISCONNECT `0x04`, Will Delay Interval, no will on normal DISCONNECT) | TCP tests, paused clock for the delay |
| E4 | A slow subscriber can't make broker memory grow without bound | test + `footprint` measurement: 1 subscriber that never reads, 1 publisher flooding |
| E5 | Client-id takeover: a second CONNECT with the same id disconnects the first with `0x8E` | TCP test |
| E6 | `scripts/sub.sh` + `scripts/pub.sh` show messages arriving | manual test by you, two terminals |

Out of scope (Phase 4): QoS 1/2 *delivery* to subscribers, sessions and
offline queues, shared subscriptions, topic aliases. In Phase 3 every
subscription is granted **QoS 0**, so messages are delivered at QoS 0
whatever QoS they were published with.

## 2. Target design

```mermaid
flowchart LR
    subgraph Broker["kestrel-broker process"]
        CA["Connection task A<br/>(publisher)"]
        R["Router task (kestrel-core)<br/>owns: SubscriptionTree,<br/>RetainedStore, client registry,<br/>pending Wills"]
        CB["Connection task B<br/>(subscriber)"]
        CC["Connection task C<br/>(subscriber)"]
    end
    CA -- "RouterCmd::Publish<br/>bounded mpsc" --> R
    R -- "Outbound::Deliver<br/>bounded outbox (msgs + bytes)" --> CB
    R -- "Outbound::Deliver" --> CC
    R -. "Outbound::Disconnect(0x8E)<br/>on takeover" .-> CA
```

* **One router task** owns all routing state. Connections talk to it only
  through a bounded `mpsc` channel (`RouterCmd`). No locks, one owner: the
  actor pattern from the architecture doc.
* **The router never waits for a slow client.** It uses `try_send` into each
  subscriber's *outbox*. When an outbox is full, the QoS 0 message is
  dropped and counted, not queued.
* **Outboxes are bounded by messages *and* bytes.** A count limit alone isn't
  enough: 1000 queued 256 KB payloads is 256 MB.
* **Payloads are shared, not copied, during fan-out.** `Arc<Message>` /
  `bytes::Bytes`: 1000 subscribers cost 1000 pointers, not 1000 copies.
  Exactly one copy happens at publish time, so the payload doesn't pin the
  publisher's whole read buffer (ADR-020).
* **The pure parts are sans-I/O**, like the codec and `Session`: the
  `SubscriptionTree` (no_std, in `kestrel-topic`) and a synchronous
  `RouterState` (in `kestrel-core`) take commands and return what to send, so
  they are tested without sockets or timers. The async router task is a thin
  shell around them.

## 3. The interface contract (written first, before the writers start)

The two writers work in parallel on different crates. That only works if
the types between them are fixed up front. Step 0 is a small, compiling
`kestrel-core` skeleton with the shared types and their documentation:

| Type | Purpose |
| --- | --- |
| `ClientId` | cheap-to-clone client identifier (`Arc<str>`) |
| `ConnectionId` | unique per TCP connection (needed to tell an old and a new connection with the same `ClientId` apart during takeover) |
| `Message` | topic (`TopicName`), payload (`Bytes`), published QoS, retain flag, the PUBLISH properties that must be forwarded (payload format, expiry, content type, response topic, correlation data, user properties), origin `ClientId` |
| `RouterCmd` | `Connect`, `Subscribe`, `Unsubscribe`, `Publish`, `Disconnect` (with the optional Will and its delay) |
| `Outbound` | what the router sends a connection: `Deliver(Delivery)` or `Disconnect(ReasonCode)` |
| `Delivery` | `Arc<Message>` + per-subscriber bits: retain flag as delivered (Retain As Published), subscription identifiers |
| `Outbox` / `OutboxReceiver` | the bounded per-connection queue (message *and* byte limits); bytes are released when the receiver takes a delivery |
| `RouterHandle` | the connection-side handle: `connect()`, `subscribe()`, `unsubscribe()`, `publish()`, `disconnect()` |

The skeleton compiles and has stub bodies. Writer A fills in the router,
Writer B only *uses* these types.

## 4. Work split

```mermaid
flowchart TD
    S0["Step 0 (me, ~30 min)<br/>branch phase-3-router,<br/>kestrel-core skeleton = the contract,<br/>commit on the branch"]:::me
    S0 --> A["Writer A (worktree A)<br/>kestrel-topic: SubscriptionTree<br/>kestrel-core: RouterState, retained,<br/>wills, takeover, outbox, router task"]:::a
    S0 --> B["Writer B (worktree B)<br/>kestrel-mqtt: real SUBSCRIBE/PUBLISH,<br/>select! on socket + outbox,<br/>Will hand-off, CONNACK flags<br/>kestrel-broker: spawn router"]:::b
    A --> M["Merge A + B (me)<br/>integration tests E1–E5,<br/>interop, memory"]:::me
    B --> M
    M --> R["Independent reviewer<br/>(fresh agent)"]:::rev
    R --> F["One fix round<br/>(the writer owning the code)"]:::a
    F --> U["You: sub.sh + pub.sh<br/>then merge to main"]:::you

    classDef me fill:#e7f5ff,stroke:#1971c2,color:#000
    classDef a fill:#d3f9d8,stroke:#2b8a3e,color:#000
    classDef b fill:#fff3bf,stroke:#e67700,color:#000
    classDef rev fill:#f3d9fa,stroke:#9c36b5,color:#000
    classDef you fill:#ffe3e3,stroke:#c92a2a,color:#000
```

### Writer A: the router (pure logic + router task)

| Area | Work |
| --- | --- |
| `kestrel-topic` | `SubscriptionTree<V>`: insert / remove / for-each-match over topic levels, `+` and `#`, the `$` rule; `no_std + alloc` (`BTreeMap`, not `HashMap`; ADR-014). Property test: the tree returns exactly what brute-force `matches()` over all filters returns. |
| `kestrel-core` | `RouterState` (sync): client registry, subscriptions per client (cap: 100, docs/01 §6), No Local, Subscription Identifiers, takeover → `Outbound::Disconnect(0x8E)` to the old connection. |
| retained | `RetainedStore` (sync, behind a small trait for Phase 9): set / delete-on-empty, matching by filter, limits 10,000 messages / 32 MiB total, Retain Handling 0/1/2. |
| wills | pending Wills with Will Delay Interval; cancelled if the client reconnects in time (the reconnect half is Phase 4 sessions; in Phase 3 a delay just postpones). |
| outbox | `Outbox` with message + byte limits, drop-and-count when full. |
| router task | the async loop around `RouterState`; timers for delayed Wills. |
| tests | unit + property tests for everything above, without sockets. |

### Writer B: the connection side (I/O + wiring)

| Area | Work |
| --- | --- |
| `session.rs` | replace the Phase 2 stubs: SUBSCRIBE → router → SUBACK (QoS 0 granted; `0x9E` for `$share/` until Phase 4; `0x97` past the subscription cap); UNSUBSCRIBE → UNSUBACK `0x00`/`0x11`; PUBLISH → `Message` → router; PUBACK / PUBREC become Success. |
| `connection.rs` | register with the router after CONNACK, `select!` over socket / outbox / keep-alive (cancel-safe!), encode deliveries as PUBLISH QoS 0 (retain flag per RAP, subscription identifiers), skip deliveries bigger than the client's Maximum Packet Size (spec: the server MUST NOT send them; it discards them). |
| wills | hand the Will to the router on abnormal close and on DISCONNECT `0x04`; drop it on DISCONNECT `0x00`. |
| CONNACK | advertise Retain Available = 1 and Subscription Identifier Available = 1; Will Retain no longer refused (Phase 2's F2 refusal goes away). |
| payload copy | copy each published payload into its own `Bytes` once (ADR-020). |
| `kestrel-broker` | spawn the router task in `serve()`, hand a `RouterHandle` to each connection. |
| tests | TCP integration tests E1, E3, E5; update `scripts/interop.sh` for real delivery. |

### File ownership (prevents merge conflicts)

| Owner | Files |
| --- | --- |
| Writer A | `crates/kestrel-topic/**`, `crates/kestrel-core/**` (except the contract types' *signatures*) |
| Writer B | `crates/kestrel-mqtt/**`, `crates/kestrel-broker/**`, `scripts/interop.sh` |
| Me | the contract (step 0), `Cargo.toml` workspace deps (added in step 0), `README.md`, `scripts/sub.sh` / `pub.sh`, merging |
| ADR numbers | A: ADR-021–ADR-023; B: ADR-024–ADR-026 (reserved, so the two don't collide) |

A writer that thinks the contract must change stops and reports it, instead
of changing it alone. I change the contract and tell both.

### Why worktrees

Each writer works in its own git worktree (a separate checkout of the
branch), so one writer's half-finished code never breaks the other's
`cargo build`. B can't run end-to-end tests against A's router until the
merge, so B tests against the stub router from the skeleton plus a small
fake in its tests. The real end-to-end tests run after the merge.

## 5. Memory budget for Phase 3 (on top of Phase 2's ~65 MB worst case)

Final numbers after the review fixes (ADR-021, ADR-028 to ADR-030). The
first version of this table called the command channel "small": the review
showed it could hold 256 MiB (1,024 × 256 KiB), hence the in-flight budget.

| Item | Limit | Worst case |
| --- | --- | --- |
| Router command channel | 1,024 commands **and** 8 MiB of in-flight PUBLISH bytes | 8 MiB; publishers wait when full (back-pressure on the *publisher*, never the router) |
| Outboxes | 1,000 messages / 1 MiB per client, **32 MiB broker-wide**, per-delivery overhead included | 32 MiB; over it, QoS 0 deliveries are dropped and counted |
| Large deliveries being written | own write budget, 32 MiB (`BrokerConfig::large_write_budget`, ADR-029); full → delivery discarded | 32 MiB; separate from inbound so slow subscribers never get publishers refused (re-review N1) |
| Retained store | 10,000 messages / 32 MiB (trie nodes included) | 32 MiB |
| Subscriptions | 100 per client; topics ≤ 1 KiB, ≤ 16 levels; **48 MiB broker-wide** | 48 MiB; docs/01 §6's 100 k typical subscriptions use ~40 MB |
| Pending Wills | 1 per client, payload copied (≤ 16 KiB, the pre-CONNACK limit) | ≤ 16 MB |

Measured worst cases (macOS `phys_footprint`, release build): every attack
from the Phase 3 review now stays at 1–52 MB; see ADR-028 to ADR-030.

## 6. Risks and how they're handled

| Risk | Mitigation |
| --- | --- |
| The router becomes a bottleneck | Expected and accepted for Phase 3 (architecture §4: measure in Phase 7 before optimising). The router does no I/O and no allocation per subscriber beyond an `Arc` clone. |
| Deadlock: router waits on a connection that waits on the router | The router **never** awaits a connection (`try_send` only); connections may wait on the router channel. Reviewer checks this specifically. |
| Cancel-safety in the bigger `select!` | Only cancel-safe futures inside `select!` (`framed.next()`, `outbox.recv()`, `sleep`); sends happen outside it, as in Phase 2. |
| Contract turns out wrong mid-way | Writers stop and report; I adjust the contract once, for both. |
| Rabbit holes | One review round, one fix round. Anything else becomes a "known item" for Phase 4+. |

## 7. Order of work and rough timing

| Step | Who | Est. |
| --- | --- | --- |
| 0. Contract skeleton on `phase-3-router`, committed on the branch | me | ~30 min |
| 1. Writer A and Writer B in parallel | 2 agents | ~1 h each |
| 2. Merge, integration tests E1–E5, interop, memory floods | me | ~30 min |
| 3. Independent review | reviewer agent | ~15 min |
| 4. One fix round | writer(s) | ~30 min |
| 5. Manual test with `sub.sh` / `pub.sh`, merge to `main` | you | — |
