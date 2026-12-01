# Architecture overview

[← Diagrams index](README.md) · [Project README](../../README.md)

The roadmap, the runtime picture of the finished broker, how the crates depend on each other, and the path of one PUBLISH.

**Legend:** 🟩 done · 🟨 in progress · ⬜ planned

## Where we are

```mermaid
flowchart LR
    P0["Phase 0<br/>Topic names & filters"]:::done
    P1["Phase 1<br/>MQTT 5 codec"]:::done
    P2["Phase 2<br/>First async server"]:::done
    P3["Phase 3<br/>Router, QoS 0"]:::wip
    P4["Phase 4<br/>Sessions, QoS 1/2"]:::todo
    P5["Phase 5<br/>CLI, config, logs"]:::todo
    P6["Phase 6<br/>Security"]:::todo
    P7["Phase 7<br/>Admin, bench"]:::todo
    P8["Phase 8<br/>v1.0 release"]:::todo
    P9["Phase 9<br/>Persistence"]:::todo
    P10["Phase 10<br/>MQTT ↔ DDS bridge"]:::todo

    P0 --> P1 --> P2 --> P3 --> P4 --> P5 --> P6 --> P7 --> P8 --> P9 --> P10

    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#000
    classDef wip fill:#fff3bf,stroke:#e67700,color:#000
    classDef todo fill:#f1f3f5,stroke:#868e96,color:#000
```

Each phase introduces new Rust concepts *because the code needs them*:
ownership and `&str` (Phase 0) → enums, traits, `Bytes` (Phase 1) →
`async`/`tokio` (Phase 2) → channels and the actor pattern (Phase 3) → and so on.

---

## The big picture (target for v1.0)

What the finished broker looks like at runtime. Each box in the middle is a
**tokio task** (a lightweight green thread, like a goroutine). Tasks never
share mutable state; they talk over **bounded channels**.

```mermaid
flowchart LR
    subgraph Clients
        PUB["Publisher<br/>(sensor)"]
        SUB1["Subscriber<br/>(dashboard)"]
        SUB2["Subscriber<br/>(logger)"]
    end

    subgraph Broker["kestrel broker process"]
        L["Listener<br/>TCP / TLS accept"]
        CA["Connection task A<br/>decode · session · auth"]
        CB["Connection task B"]
        CC["Connection task C"]
        R["Router task<br/>subscription trie<br/>retained messages"]
    end

    PUB -- "MQTT bytes" --> L
    L -- "spawn per client" --> CA
    L -.-> CB
    L -.-> CC
    CA -- "RouterCmd::Publish<br/>(bounded mpsc)" --> R
    R -- "Outbound msg" --> CB
    R -- "Outbound msg" --> CC
    CB -- "MQTT bytes" --> SUB1
    CC -- "MQTT bytes" --> SUB2
```

Why this shape (details in [docs/01-architecture.md](../01-architecture.md)):

| Rule | Why |
| --- | --- |
| One task per connection | A slow or malicious client can only block itself |
| One router task owns the trie | Single owner → no locks, borrow checker is happy ("share memory by communicating", like Go) |
| Every channel is **bounded** | On a 256 MB device, an unbounded queue is a memory leak waiting for a slow subscriber |
| Payloads are `bytes::Bytes` | Fan-out to 1,000 subscribers clones a pointer, not the payload |

---

## Crates: what exists and what's coming

The project is a Cargo **workspace**: several crates (libraries) in one repo,
like Go packages. Arrows mean "depends on". Lower crates know nothing about
the ones above them.

```mermaid
flowchart TD
    CLI["kestrel-mqtt<br/>the kestrel binary"]:::todo
    BROKER["kestrel-broker<br/>accept loop, limits, main()"]:::done
    CLIENT["kestrel-client<br/>no_std core + tokio adapter"]:::todo
    MQTT["kestrel-session<br/>MqttCodec, connection task"]:::done
    AUTH["kestrel-auth<br/>passwords, ACLs"]:::todo
    TLS["kestrel-tls<br/>rustls config"]:::todo
    CORE["kestrel-core<br/>Message, Router, stores"]:::wip
    CODEC["kestrel-codec<br/>bytes ⇄ packets"]:::done
    TOPIC["kestrel-topic<br/>topic validation & matching"]:::done

    CLI --> BROKER
    CLI --> CLIENT
    BROKER --> MQTT
    BROKER --> TLS
    BROKER --> AUTH
    MQTT --> CODEC
    MQTT -->|"Phase 3: RouterCmd"| CORE
    MQTT --> AUTH
    CLIENT --> CODEC
    CORE --> TOPIC
    AUTH --> TOPIC
    CODEC -->|"validates topic names"| TOPIC

    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#000
    classDef wip fill:#fff3bf,stroke:#e67700,color:#000
    classDef todo fill:#f1f3f5,stroke:#868e96,color:#000
```

The two bottom crates are **pure**: no network, no files, no clock, no
`async`. That is deliberate ("sans-I/O"): pure code is trivial to unit test,
property test and fuzz, and can be reused by a future microcontroller client.

| Crate | Introduced in | Status |
| --- | --- | --- |
| `kestrel-topic` | Phase 0 | 🟩 done |
| `kestrel-codec` | Phase 1 | 🟩 all 15 packet types; golden-tested against Mosquitto clients **and** broker; fuzzed |
| `kestrel-session` | Phase 2 | 🟩 framing, CONNECT/CONNACK, keep-alive, protocol checks, memory bounds; routing stubs replaced in Phase 3 |
| `kestrel-broker` | Phase 2 | 🟩 accept loop, connection and per-IP limits, graceful shutdown (library) |
| `kestrel-mqtt` | Phase 5 | 🟩 the `kestrel` binary: `broker`, `pub`, `sub`, `health`, `completions` |
| `kestrel-client` | Phase 5 | 🟩 MQTT 5 client: `no_std` core + tokio adapter |
| `kestrel-core` | Phases 3–4 | 🟨 router, subscriptions, retained messages, wills ([plan](../10-phase-3-plan.md)) |
| `kestrel-tls`, `kestrel-auth` | Phase 6 | ⬜ |

---

## Life of one PUBLISH (Phase 3 onwards)

How a message from a sensor reaches a dashboard, and which crate does each step.

```mermaid
sequenceDiagram
    autonumber
    participant S as Sensor (client)
    participant A as Connection task A
    participant R as Router task
    participant B as Connection task B
    participant D as Dashboard (client)

    Note over D,B: Earlier: Dashboard subscribed to "home/+/temp"
    S->>A: TCP bytes [0x30, len, topic, payload]
    A->>A: kestrel-codec::decode() → Packet::Publish
    A->>A: kestrel-topic: TopicName::parse("home/kitchen/temp")
    A->>A: kestrel-auth: may this client write here?
    A->>R: RouterCmd::Publish(Message) over bounded channel
    R->>R: trie lookup, kestrel-topic::matches(filter, topic)
    R->>B: Outbound(Message), payload shared, not copied
    B->>B: kestrel-codec::encode() → bytes
    B->>D: TCP bytes
```

---
