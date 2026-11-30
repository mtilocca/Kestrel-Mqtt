# kestrel-codec: bytes ⇄ packets

[← Diagrams index](README.md) · [Project README](../../README.md)

Phase 1. The sans-I/O MQTT 5 codec: module layout, packet anatomy, properties, the streaming decoder, and how it grew.

**Legend:** 🟩 done · 🟨 in progress · ⬜ planned

## `kestrel-codec` (Phase 1, 🟩 done)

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

## How the codec grows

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
