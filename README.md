# Kestrel

A small, secure MQTT 5 broker in Rust for embedded Linux gateways
(256–512 MB RAM, armv7 / aarch64). Status: **Phase 2 done, Phase 3 in
progress** (pre-release). The broker runs, real MQTT 5 clients connect, ping
and stay connected, and every connection is memory- and time-bounded.
Routing messages between clients is Phase 3: see the
[Phase 3 plan](docs/10-phase-3-plan.md).

The full handbook lives in [docs/](docs/README.md); the plan is
[docs/03-roadmap.md](docs/03-roadmap.md). New to Rust? Read
[docs/09-reading-the-code.md](docs/09-reading-the-code.md) first. This README is the visual map:
what exists today, how data moves through it, and where it is going.

```sh
make check   # fmt + clippy + tests (what CI runs)
make fuzz    # fuzz the decoder and topic parser (nightly + cargo-fuzz; FUZZ_SECS=300)
make test    # tests only
cargo test -p kestrel-codec   # one crate

# Decode raw MQTT bytes (hex) and print the packet:
cargo run -p kestrel-codec --example decode_hex -- e0 01 8e

# Run the broker (default 127.0.0.1:1884) and talk to it with Mosquitto's clients:
cargo run -p kestrel-broker                       # KESTREL_LOG=debug for more detail
mosquitto_sub -V mqttv5 -p 1884 -t 'sensors/#' -d # connects, subscribes, pings
scripts/interop.sh                                # automated check against mosquitto_pub/sub
```

**Legend used in all diagrams:** 🟩 done · 🟨 in progress · ⬜ planned

---

## 1. Where we are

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

## 2. The big picture (target for v1.0)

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

Why this shape (details in [docs/01-architecture.md](docs/01-architecture.md)):

| Rule | Why |
| --- | --- |
| One task per connection | A slow or malicious client can only block itself |
| One router task owns the trie | Single owner → no locks, borrow checker is happy ("share memory by communicating", like Go) |
| Every channel is **bounded** | On a 256 MB device, an unbounded queue is a memory leak waiting for a slow subscriber |
| Payloads are `bytes::Bytes` | Fan-out to 1,000 subscribers clones a pointer, not the payload |

---

## 3. Crates: what exists and what's coming

The project is a Cargo **workspace**: several crates (libraries) in one repo,
like Go packages. Arrows mean "depends on". Lower crates know nothing about
the ones above them.

```mermaid
flowchart TD
    CLI["kestrel-cli<br/>the kestrel binary"]:::todo
    BROKER["kestrel-broker<br/>accept loop, limits, main()"]:::done
    CLIENT["kestrel-client<br/>no_std core + tokio adapter"]:::todo
    MQTT["kestrel-mqtt<br/>MqttCodec, connection task"]:::done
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
| `kestrel-mqtt` | Phase 2 | 🟩 framing, CONNECT/CONNACK, keep-alive, protocol checks, memory bounds; routing stubs replaced in Phase 3 |
| `kestrel-broker` | Phase 2 | 🟩 accept loop, connection limit, runnable `kestrel-broker` binary |
| `kestrel-core` | Phases 3–4 | 🟨 router, subscriptions, retained messages, wills ([plan](docs/10-phase-3-plan.md)) |
| `kestrel-client`, `kestrel-cli` | Phase 5 | ⬜ |
| `kestrel-tls`, `kestrel-auth` | Phase 6 | ⬜ |

---

## 4. Life of one PUBLISH (Phase 3 onwards)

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

## 5. Code today

### 5.1 `kestrel-topic` (Phase 0, 🟩 done)

Validates topic strings and decides whether a subscription matches a topic.

```mermaid
flowchart LR
    subgraph kestrel-topic
        LIB["lib.rs<br/>re-exports, validate_common()<br/>MAX_TOPIC_LEN"]
        ERR["error.rs<br/>enum TopicError"]
        NAME["name.rs<br/>struct TopicName"]
        FILTER["filter.rs<br/>struct TopicFilter<br/>+ $share/ handling"]
        MATCH["matching.rs<br/>fn matches()"]
    end
    NAME --> LIB
    FILTER --> LIB
    NAME --> ERR
    FILTER --> ERR
    MATCH --> NAME
    MATCH --> FILTER
```

**The newtype idea.** `TopicName` wraps a `String`, but its field is private,
so the *only* way to get one is `TopicName::parse()`. Any function that
receives a `&TopicName` can therefore trust it is valid:

```mermaid
flowchart LR
    IN["&str from the network<br/>(untrusted)"] --> P{"TopicName::parse()"}
    P -- "Ok" --> T["TopicName<br/>(valid by construction)"]
    P -- "Err" --> E["TopicError<br/>Empty / TooLong /<br/>NullCharacter / WildcardInName"]
    T --> USE["matches(), router, ACLs...<br/>no re-checking needed"]
```

**How `matches(filter, topic)` works.** Walk both level by level:

```mermaid
flowchart TD
    START(["matches(filter, topic)"]) --> SYS{"topic starts with $<br/>and filter starts with + or #35;?"}
    SYS -- yes --> NO(["false"])
    SYS -- no --> NEXT{"next filter level?"}
    NEXT -- "none left" --> END{"topic levels<br/>also exhausted?"}
    END -- yes --> YES(["true"])
    END -- no --> NO
    NEXT -- "#35;" --> YES
    NEXT -- "+" --> PLUS{"topic has<br/>another level?"}
    PLUS -- yes --> NEXT
    PLUS -- no --> NO
    NEXT -- "literal" --> LIT{"next topic level<br/>equals it?"}
    LIT -- yes --> NEXT
    LIT -- no --> NO
```

| Filter | Topic | Match? | Why |
| --- | --- | --- | --- |
| `home/+/temp` | `home/kitchen/temp` | ✅ | `+` takes exactly one level |
| `home/#` | `home` | ✅ | `#` also matches the parent level |
| `+` | `a/b` | ❌ | `+` is one level only |
| `#` | `$SYS/uptime` | ❌ | wildcards never match a leading `$` |
| `$share/g/jobs/#` | `jobs/1` | ✅ | only the part after `$share/g/` is matched |

### 5.2 `kestrel-codec` (Phase 1, 🟩 done)

Turns bytes into `Packet` values and back. Never does I/O.

```mermaid
flowchart TD
    subgraph public["Public API (lib.rs re-exports)"]
        DEC["decode.rs<br/>fn decode(buf, max) "]
        ENC["encode.rs<br/>fn encode(packet, buf)"]
        PKT["packet.rs<br/>enum Packet, enum PacketType"]
        CONN["packet/connect.rs<br/>Connect, Will, Password"]
        CACK["packet/connack.rs<br/>ConnAck"]
        DISC["packet/disconnect.rs<br/>Disconnect"]
        PUBL["packet/publish.rs<br/>Publish"]
        PACK["packet/publish_ack.rs<br/>PublishAck (x4 types)"]
        SUBS["packet/subscribe.rs<br/>Subscribe, Unsubscribe"]
        SACK["packet/subscribe_ack.rs<br/>SubscribeAck (x2 types)"]
        QOS["qos.rs<br/>enum QoS"]
        RC["reason.rs<br/>enum ReasonCode"]
        ERRS["error.rs<br/>DecodeError, EncodeError"]
    end
    subgraph internal["Internal (pub(crate))"]
        HDR["header.rs<br/>FixedHeader: type + flags"]
        PROPS["properties.rs<br/>PropertyId, Property,<br/>read_block / write_block"]
        PRIM["primitives.rs<br/>var int, u16, u32,<br/>string, binary, string pair"]
        MAC["macros.rs<br/>byte_enum! generator"]
    end

    DEC --> HDR
    DEC --> PKT
    ENC --> HDR
    ENC --> PKT
    PKT --> CONN
    PKT --> CACK
    PKT --> DISC
    PKT --> PUBL
    PKT --> PACK
    PUBL --> PROPS
    PUBL -->|"topic"| TOPICCRATE
    PACK --> PROPS
    PKT --> SUBS
    PKT --> SACK
    SUBS --> PROPS
    SUBS -->|"filters"| TOPICCRATE
    SACK --> PROPS
    CONN --> PROPS
    CONN --> QOS
    CONN -->|"Will topic"| TOPICCRATE["kestrel-topic<br/>TopicName"]
    CACK --> PROPS
    DISC --> PROPS
    DISC --> RC
    PROPS --> PRIM
    DEC --> PRIM
    ENC --> PRIM
    HDR --> PKT
    ERRS --> RC
    RC -.-> MAC
    PROPS -.-> MAC
```

**Anatomy of an MQTT packet** (what `decode` reads, in order):

```text
 byte 0          bytes 1..=4                 rest
┌───────────┬──────────────────────┬────────────────────────────────────────┐
│ type|flags│ Remaining Length     │ variable header + properties + payload │
│ 4b  | 4b  │ variable byte int    │ (exactly "Remaining Length" bytes)     │
└───────────┴──────────────────────┴────────────────────────────────────────┘
  header.rs   primitives.rs            packet/*.rs + properties.rs

 PINGREQ = [0xC0, 0x00]  →  type 12, flags 0, empty body
```

**Properties: three layers.** Most packets end their variable header with
a property block. Each layer has one job:

```mermaid
flowchart LR
    W["wire bytes<br/>len · id · value · id · value"] --> L1
    subgraph properties.rs
        L1["PropertyIter<br/>(Iterator)"] --> L2["Property enum<br/>id + typed value<br/>checks: 0/1 bytes, non-zero"]
    end
    subgraph "packet/disconnect.rs"
        L3["DisconnectProperties<br/>named Option fields<br/>checks: allowed here? only once?"]
    end
    L2 --> L3
    L3 --> APP["your code:<br/>d.properties.reason_string"]
```

**What `decode()` does with the bytes it has so far.** It returns
`Ok(None)` ("need more") rather than blocking, because TCP can split a
packet across any number of reads:

```mermaid
flowchart TD
    S(["decode(buf, max_packet_size)"]) --> E{"buf empty?"}
    E -- yes --> NEED(["Ok(None)<br/>need more bytes"])
    E -- no --> H{"first byte valid?<br/>type 1-15, correct flags"}
    H -- no --> ERR(["Err(DecodeError)<br/>close connection"])
    H -- yes --> L{"Remaining Length<br/>complete?"}
    L -- "not yet" --> NEED
    L -- "malformed" --> ERR
    L -- yes --> MAX{"total size ><br/>max_packet_size?"}
    MAX -- "yes (checked BEFORE<br/>waiting for the body)" --> ERR
    MAX -- no --> FULL{"whole packet<br/>in buf?"}
    FULL -- no --> NEED
    FULL -- yes --> CUT["split_to(total)<br/>zero-copy cut"]
    CUT --> BODY["decode_body()<br/>per packet type"]
    BODY --> OK(["Ok(Some(packet))<br/>bytes consumed"])
    BODY --> ERR
```

The same loop over time, as the socket delivers bytes:

```mermaid
sequenceDiagram
    participant Net as TCP socket
    participant Buf as BytesMut buffer
    participant D as decode()
    Net->>Buf: [0xC0]
    Buf->>D: decode(buf)
    D-->>Buf: Ok(None), nothing consumed
    Net->>Buf: [0x00, 0xD0, 0x00]
    Buf->>D: decode(buf)
    D-->>Buf: Ok(Some(PingReq)), 2 bytes consumed
    Buf->>D: decode(buf)
    D-->>Buf: Ok(Some(PingResp)), buffer empty
    Buf->>D: decode(buf)
    D-->>Buf: Ok(None)
```

---

### 5.3 `kestrel-mqtt` and `kestrel-broker` (Phase 2, 🟩 done)

The first async code: a TCP listener, one tokio task per client, and the
MQTT connection rules. No messages are routed between clients yet (Phase 3).

```mermaid
flowchart LR
    subgraph broker["kestrel-broker"]
        L["TcpListener::accept"] --> LIM{"under<br/>max_connections?"}
        LIM -- no --> DROP["close socket"]
        LIM -- yes --> SP["tokio::spawn"]
    end
    subgraph mqtt["kestrel-mqtt (one task per client)"]
        HC["handle_connection"] --> FR["Framed + MqttCodec"]
        HC --> SES["Session<br/>(sync rules, no I/O)"]
    end
    SP --> HC
    FR --> CODEC["kestrel-codec<br/>decode / encode"]
```

**Lifecycle of one connection** (`crates/kestrel-mqtt/src/connection.rs`):

```mermaid
sequenceDiagram
    participant C as MQTT client
    participant T as connection task
    C->>T: TCP connect
    Note over T: CONNECT must arrive within connect_timeout (10 s)
    C->>T: CONNECT (MQTT 5, keep alive K)
    T->>C: CONNACK Success + server limits
    loop while connected
        C->>T: PINGREQ
        T->>C: PINGRESP
        Note over T: every packet resets the keep-alive timer
    end
    alt silent for 1.5 x K seconds
        T->>C: DISCONNECT 0x8D Keep Alive timeout
    else client sends a server-only packet or a second CONNECT
        T->>C: DISCONNECT 0x82 Protocol Error
    else client says goodbye
        C->>T: DISCONNECT
    end
    Note over C,T: connection closed, task ends, slot freed
```

How each way in is answered:

| Client does | Kestrel answers |
| --- | --- |
| Nothing for 10 s after TCP connect | closes (no bytes sent) |
| Sends something other than CONNECT first | closes (no bytes sent) |
| CONNECT with MQTT 3.1 / 3.1.1 | 3.1.1-format CONNACK "unacceptable protocol version", closes |
| Malformed CONNECT | CONNACK with the reason code (e.g. `0x81`), closes |
| CONNECT over 16 KiB (before login only small packets) | CONNACK `0x95` Packet too large |
| CONNECT asking for extended auth | CONNACK `0x8C` Bad authentication method |
| CONNECT with a retained Will | CONNACK `0x9A` Retain not supported |
| Client id over 256 bytes | CONNACK `0x85` Client Identifier not valid |
| Valid CONNECT | CONNACK Success: Receive Maximum, Maximum Packet Size, Retain / Shared / Subscription-Identifier *not* available, assigned client id if it sent none, Server Keep Alive 600 if it asked for more (or 0) |
| Says it accepts only tiny packets (Maximum Packet Size) | nothing bigger is ever sent; if even CONNACK doesn't fit, closes |
| PINGREQ | PINGRESP |
| SUBSCRIBE / UNSUBSCRIBE | stub SUBACK (QoS 0 granted, `0x9E` for `$share/`) / UNSUBACK (Success, `0x11` for `$share/`) until Phase 3 |
| PUBLISH QoS 0 / 1 / 2 | dropped / PUBACK `0x10` / PUBREC `0x10` → PUBCOMP, until Phase 3 |
| Oversize or malformed packet | DISCONNECT `0x95` / `0x81`, closes |
| Large packet while the shared 32 MiB buffer budget is full | DISCONNECT `0x97` Quota exceeded |
| Large packet (> 16 KiB) not completed within 30 s | DISCONNECT `0x97` Quota exceeded |
| More than 32 User Properties in a packet, or 32 filters in a SUBSCRIBE / UNSUBSCRIBE | CONNACK / DISCONNECT `0x95` Packet too large |
| A reply that would exceed the client's Maximum Packet Size | DISCONNECT `0x95` (CONNACK: closes without sending) |
| Never reads our replies | gives up after `write_timeout` (10 s) |

After every final packet (DISCONNECT or a refusing CONNACK) the socket is
closed gracefully, so the client can read it before the connection goes away.
**Memory is bounded** (ADR-020). Measured with 1,000 clients (release build):
10 MB idle, 11 MB after one 256 KiB message each, 34 MB with 1,000 half-sent
256 KiB messages (the shared budget caps it), 38 MB with a 16 KB Will each, and
47 MB with every attack combined. Packets built to blow up in memory (thousands
of tiny User Properties, 87,000 topic filters) are refused with `0x95`. On paper
the worst case with defaults is ~65 MB; the ADR has the full table and the
knobs to lower it.

The protocol decisions live in `Session` (synchronous, unit-tested without a
network); `handle_connection` only does I/O and timers. Tests run on an
in-memory pipe with a paused clock, so a 45-second keep-alive test takes
microseconds. `scripts/interop.sh` checks all of this against real
`mosquitto_sub` / `mosquitto_pub`.

---

## 6. How the codec grows

`Packet` is an `enum`. Every `match` on it must handle every variant, so each
new packet type makes the compiler list every place that needs updating.

```mermaid
flowchart LR
    S1["Slice 1<br/>primitives, header,<br/>reason codes, PING"]:::done
    S2["Slice 2<br/>Properties +<br/>DISCONNECT"]:::done
    S3["Slice 3<br/>CONNECT / CONNACK"]:::done
    S4["Slice 4<br/>PUBLISH + PUBACK,<br/>PUBREC, PUBREL, PUBCOMP"]:::done
    S5["Slice 5<br/>SUBSCRIBE / SUBACK,<br/>UNSUBSCRIBE / UNSUBACK"]:::done
    S6["Slice 6<br/>AUTH"]:::done
    S7["Slice 7<br/>broker golden captures,<br/>cargo fuzz ≥ 1 h"]:::done

    S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> S7

    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#000
    classDef wip fill:#fff3bf,stroke:#e67700,color:#000
    classDef todo fill:#f1f3f5,stroke:#868e96,color:#000
```

```mermaid
classDiagram
    direction LR
    class Packet {
        <<enum>>
        PingReq ✅
        PingResp ✅
        Connect(Box~Connect~) ✅
        ConnAck(Box~ConnAck~) ✅
        Publish(Publish) ✅
        PubAck(PublishAck) ✅
        PubRec(PublishAck) ✅
        PubRel(PublishAck) ✅
        PubComp(PublishAck) ✅
        Subscribe(Subscribe) ✅
        SubAck(SubscribeAck) ✅
        Unsubscribe(Unsubscribe) ✅
        UnsubAck(SubscribeAck) ✅
        Disconnect(Disconnect) ✅
        Auth(Auth) ✅
    }
    class Publish {
        topic: Option~TopicName~
        payload: Bytes
        qos: QoS
        retain: bool
        dup: bool
        packet_id: Option~PacketId~
        properties: PublishProperties
    }
    class Connect {
        client_id: String
        keep_alive: u16
        clean_start: bool
        will: Option~Will~
        username: Option~String~
        password: Option~Password~
        properties: ConnectProperties
    }
    Packet --> Publish : carries
    Packet --> Connect : carries
```

Field lists are a sketch; the real structs are designed in their slice.

Phase 2 wraps the codec for `tokio`, so a TCP stream becomes a stream of
`Packet`s (details in section 5.3):

```mermaid
flowchart LR
    TCP["TcpStream<br/>(bytes)"] --> FR["tokio_util Framed<br/>+ MqttCodec<br/>(calls our decode / encode)"]
    FR --> PK["Stream of Packet"]
    PK --> CONN["connection task<br/>CONNECT → CONNACK,<br/>PINGREQ → PINGRESP,<br/>keep-alive timer"]
```

---

## 7. Rules the code follows

| Rule | Enforced by |
| --- | --- |
| No `unwrap()` / `expect()` outside tests | workspace clippy lints, `-D warnings` in CI |
| No `buf[i]` or unchecked `a + b` in the codec | `clippy::indexing_slicing`, `arithmetic_side_effects` in `kestrel-codec` |
| No `unsafe` | `unsafe_code = "forbid"` |
| Every connection is bounded | connect timeout, keep-alive (capped at 600 s), write timeout, max packet size (16 KiB before CONNACK), shared large-packet budget, max connections (`ConnectionConfig`, `BrokerConfig`, ADR-019/020) |
| Protocol crates run without an OS (`no_std + alloc`) | `make nostd` / CI build for `thumbv7em-none-eabihf`, a microcontroller target with no `std` (ADR-014) |
| Untrusted input never panics | property tests + `cargo fuzz` (`make fuzz`; decoder fuzzed ≥ 1 h with a round-trip oracle) |
| Interoperates with Mosquitto | golden tests replay bytes captured from `mosquitto_pub` / `mosquitto_sub` ([capture.py](crates/kestrel-codec/tests/golden/capture.py)) and from a real `mosquitto` broker ([capture_broker.py](crates/kestrel-codec/tests/golden/capture_broker.py)); the `.bin` fixtures are committed on purpose |
| Size limits checked before allocating | `decode()` rejects oversize packets from the header alone |
| Licenses and advisories checked | `cargo deny check` |

---

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
