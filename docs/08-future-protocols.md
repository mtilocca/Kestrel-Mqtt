# 08 — Future Protocols: DDS & AMQP (Lightweight)

Goal: Kestrel becomes a **small multi-protocol edge messaging hub**, not a
RabbitMQ or RTI Connext competitor. Each protocol is an optional front-end crate
behind a Cargo feature, sharing `kestrel-core` (router, auth, ACL, limits, TLS).

## 1. Prepare the core during MQTT phases (cheap now, expensive later)

| Do this early | Why |
|---------------|-----|
| `kestrel-core::Message` has no MQTT types (QoS → `Delivery { AtMostOnce, AtLeastOnce, ExactlyOnce }`) | AMQP/DDS map onto the same delivery semantics |
| Topic abstraction is a trait or a neutral `Address` type | AMQP uses addresses/queues; DDS uses topic names + types |
| Auth gives a protocol-neutral `Principal` (user, roles, cert identity) | SASL (AMQP) and DDS-Security map to the same principal |
| ACL actions are `Read`/`Write`/`Admin` on an address | Reused as-is |
| Properties map: content-type, correlation-id, reply-to, user props | These exist in MQTT 5 *and* AMQP 1.0 almost 1:1 |
| Listeners are generic over a `ProtocolHandler` trait | Adding a protocol = new listener type |

The Phase 10 entry task is a refactor: grep `kestrel-core` for any `mqtt`
reference and remove it.

## 2. AMQP — "lite"

### Which AMQP? (open question Q8)
- **AMQP 0-9-1**: RabbitMQ's classic model (exchanges, bindings, queues). Not an
  ISO standard; big surface (exchanges types, channels, many methods).
- **AMQP 1.0** (OASIS / ISO/IEC 19464): a symmetric, link-based transfer
  protocol. Containers, connections, sessions, links, with explicit flow control
  (credit). Supported by Azure Service Bus, ActiveMQ Artemis, Qpid, and
  RabbitMQ 4.x natively.
- **Recommendation: AMQP 1.0.** It's the standard, it fits the "broker or
  peer" model, and its message properties map cleanly onto MQTT 5.

### Scope for "Kestrel AMQP lite"
- In: connection/session/link lifecycle, SASL PLAIN + EXTERNAL (mTLS), TLS,
  link credit flow control, at-most-once and at-least-once settlement,
  addresses mapped onto Kestrel topics (so an MQTT publisher can feed an AMQP
  receiver and vice versa), simple bounded in-memory queues.
- Out (initially): transactions, exactly-once settlement modes, distributed
  queues/clustering, management spec, filters beyond simple address matching.

### Library approach
- Study `fe2o3-amqp` (serde/tokio-based AMQP 1.0, includes a listener/acceptor
  API) and `serde_amqp` for type encoding. Decide in Phase 10: write our own
  codec (learning, consistent with MQTT) or build on `fe2o3-amqp-types`.
- Interop testing against Qpid Proton clients, RabbitMQ 4.x AMQP 1.0 clients,
  and the .NET/Java AMQP 1.0 clients.

## 3. DDS — "lite"

### The key conceptual difference
**DDS has no broker.** It's a decentralised, peer-to-peer data bus: participants
discover each other (SPDP/SEDP over UDP multicast) and exchange typed samples
using **RTPS** (DDSI-RTPS wire protocol) with rich QoS (reliability, durability,
history, deadline, liveliness...). So "Kestrel does DDS" can mean two different
things (open question Q7):

| Option | What it is | Effort | Use case |
|--------|------------|--------|----------|
| **A. MQTT↔DDS bridge** | Kestrel joins a DDS domain as a participant and maps selected DDS topics ⇄ MQTT topics | Medium | Get ROS 2 / DDS robot data to MQTT dashboards and the cloud |
| **B. Native minimal DDS participant** | Own RTPS implementation (minimum profile) | Very high | Deep learning; rarely needed |
| **C. Zenoh instead** | Evaluate Eclipse Zenoh (Rust-native, has DDS/ROS 2 bridges) | Low–medium | If the real need is "efficient edge pub/sub", not DDS specifically |

**Recommendation:** Option A, using an existing pure-Rust DDS implementation
(`rustdds` by Atostek, or `dust_dds`, which implements the DDS minimum profile
in safe Rust). Write a small spike with both before choosing.

### Bridge design notes
- Config maps `dds_topic + type → mqtt_topic` with direction and QoS mapping
  (DDS Reliable ↔ MQTT QoS 1; Best Effort ↔ QoS 0; Transient Local durability ↔
  MQTT retained).
- Payload encoding: CDR → JSON or CBOR (configurable) for MQTT consumers; types
  from IDL (needs codegen or dynamic types; ROS 2 messages are the common case).
- Security: DDS-Security (authentication/access control plugins) is complex;
  initially run the bridge only on a trusted, segmented DDS domain and document
  that clearly. Treat it as a threat-model update in Phase 10.
- Multicast on embedded Linux: check the network stack and firewall; allow
  unicast-only discovery as a fallback.

## 4. Suggested Phase 10 sub-phases

| Sub-phase | Content | Est. |
|-----------|---------|------|
| 10.0 | Core refactor: protocol-neutral `Message`, `Principal`, `Address`, `ProtocolHandler` | 2 wk |
| 10.1 | AMQP 1.0 codec (types, frames, performatives) + fuzzing | 4 wk |
| 10.2 | AMQP connection/session/link state machines, SASL, TLS | 4 wk |
| 10.3 | AMQP ↔ MQTT address mapping + interop tests | 2 wk |
| 10.4 | DDS spike: `rustdds` vs `dust_dds` vs Zenoh, decide Q7 | 1–2 wk |
| 10.5 | DDS bridge MVP (config-driven topic mapping, JSON/CBOR) | 3–4 wk |
| 10.6 | Threat model + security checklist update for both | 1 wk |

## 5. Rust concepts these phases teach

- **Trait design at scale:** `ProtocolHandler`, generic listeners, object safety.
- **Advanced serde:** writing a custom `Serializer`/`Deserializer` (AMQP types).
- **Complex state machines:** AMQP link credit and settlement.
- **UDP + multicast** in tokio, and integrating a non-tokio library (some DDS
  crates use `mio` directly), running it on a dedicated thread with channels.
- **Feature-gated architecture:** keeping binary size small when protocols are off.
