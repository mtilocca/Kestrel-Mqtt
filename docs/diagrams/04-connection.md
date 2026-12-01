# kestrel-session and kestrel-broker: connections

[← Diagrams index](README.md) · [Project README](../../README.md)

Phase 2. TCP accept loop, one task per client, the connection lifecycle and its memory bounds.

**Legend:** 🟩 done · 🟨 in progress · ⬜ planned

## `kestrel-session` and `kestrel-broker` (Phase 2, 🟩 done)

The first async code: a TCP listener, one tokio task per client, and the
MQTT connection rules. No messages are routed between clients yet (Phase 3).

```mermaid
flowchart LR
    subgraph broker["kestrel-broker"]
        L["TcpListener::accept"] --> LIM{"under<br/>max_connections?"}
        LIM -- no --> DROP["close socket"]
        LIM -- yes --> SP["tokio::spawn"]
    end
    subgraph mqtt["kestrel-session (one task per client)"]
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
