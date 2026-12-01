# 08 — DDS Support Plan

**Decision (ADR-027):** besides MQTT 5, Kestrel supports **only DDS**. Both
are common on embedded systems: MQTT for devices ↔ gateway ↔ cloud, DDS for
robots, vehicles and ROS 2. AMQP is dropped.

Goal: data published in a DDS domain (e.g. ROS 2 robots) can be read over
MQTT (dashboards, cloud), and selected MQTT topics can be published into DDS,
through the Kestrel gateway. Not a goal: Kestrel being a full DDS
implementation or a DDS-to-DDS router.

## 1. What "Kestrel supports DDS" means

**DDS has no broker.** Participants discover each other (SPDP/SEDP over UDP
multicast) and exchange typed samples peer-to-peer over RTPS, with rich QoS
(reliability, durability, history, deadline, liveliness...). So Kestrel can't
"be a DDS broker". The options:

| Option | What | Effort | Verdict |
| --- | --- | --- | --- |
| **A. MQTT ↔ DDS bridge** | Kestrel joins a DDS domain as one participant and maps selected DDS topics ⇄ MQTT topics | medium | **chosen** |
| B. Own RTPS implementation | write the DDS wire protocol ourselves | very high | no: a project of its own |
| C. Zenoh instead of DDS | Eclipse Zenoh + its DDS/ROS 2 bridge | low-medium | no: you decided on DDS |

```mermaid
flowchart LR
    subgraph Domain["DDS domain (LAN, multicast)"]
        R1["ROS 2 robot<br/>(Cyclone / Fast DDS)"]
        R2["Sensor node<br/>(any DDS vendor)"]
    end
    subgraph GW["Kestrel gateway (embedded Linux)"]
        DDSP["kestrel-dds<br/>DDS participant<br/>(own thread, hdds)"]
        RT["Router<br/>(kestrel-core)"]
        MQ["MQTT connections<br/>(kestrel-session)"]
    end
    Cloud["MQTT clients:<br/>dashboards, cloud,<br/>ESP32 / STM32 devices"]
    R1 <-- "RTPS / UDP" --> DDSP
    R2 <-- "RTPS / UDP" --> DDSP
    DDSP <-- "RouterHandle +<br/>outbox (bounded)" --> RT
    RT <--> MQ
    MQ <-- "MQTT 5 (TLS)" --> Cloud
```

The bridge is **one more client of the router**, from the router's point of
view: it subscribes to the MQTT topics it maps into DDS and publishes what it
reads from DDS. It reuses the router, limits and (Phase 6) ACLs unchanged.

## 2. The library: `hdds` (candidate) vs alternatives

[`hdds`](https://github.com/hdds-team/hdds) is a from-scratch, pure-Rust DDS
(Apache-2.0 OR MIT). From its README (read 2026-11-29):

| | `hdds` |
| --- | --- |
| Specs | DDS 1.4, RTPS 2.4, XTypes 1.3, DDS-Security 1.1 (HDDS-to-HDDS only) |
| Interop claims | Cyclone DDS 11, Fast DDS 3.6, OpenDDS 3.34; ROS 2 via `rmw_hdds` (Humble measured) |
| Runtime | own `mio` event loop (not tokio) |
| Discovery | SPDP multicast; unicast static peers; discovery server; Linux shared memory |
| `no_std` | only `hdds-micro`: no discovery, not vendor-interoperable (not usable for our MCU clients) |
| Targets | Linux x86_64 tested; aarch64/armv6/ESP32 intended; **armv7 not mentioned**; **Apple Silicon untested** |
| Maturity | v1.5.0, 36 stars, small team; README recommends a path dependency (crates.io may lag) |
| Limits | no IPv6; TCP transport not transparent; some QoS policies "accepted" but not enforced |
| **Unknown** | **dynamic types in the Rust API**; footprint of the full crate; dependency tree; MSRV |

Alternatives kept as a fallback, evaluated in the same spike: `rustdds`
(Atostek) and `dust_dds` (both pure Rust). The bridge talks to DDS through a
small internal trait (`DdsBackend`), so swapping the library later doesn't
touch the rest of Kestrel.

## 3. Phase 10 plan

### 10.1 Spike: decide the library (1–2 weeks, can start any time)

A throwaway crate under `spikes/dds/`, outside the workspace. It answers these
questions with evidence; the answers go into an ADR.

| # | Question | How | Must pass |
| --- | --- | --- | --- |
| S1 | **Dynamic types:** can the Rust API read and write samples of a type unknown at compile time (raw serialized CDR + XTypes TypeObject)? | try reading a ROS 2 `std_msgs/String` and a custom IDL type without generated code | yes, or a workable fallback (see 10.3) |
| S2 | Interop | Cyclone DDS and Fast DDS publishers/subscribers, and ROS 2 `demo_nodes_cpp` talker/listener in Docker on Linux | samples flow both ways |
| S3 | Builds for our targets | `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf` | builds; runs on a Pi |
| S4 | Supply chain | `cargo deny` with our policy; `cargo tree` (no OpenSSL / C deps); crates.io release vs git pin | passes, or a documented exception |
| S5 | Footprint | RSS idle and with 50 topics; binary size added | fits the gateway budget (target: < 20 MB, < 3 MB binary) |
| S6 | Threading | how many threads, can it be shut down cleanly, does it block | runs on its own thread, stops cleanly |
| S7 | Limits | history depth, max samples, behaviour when a reader is slow | memory can be bounded |

Same checklist for `rustdds` and `dust_dds`. Decision rule: pick the library
that passes S1–S4. If none passes S1, the bridge starts with known types only
(10.3, option 2).

### 10.2 Core preparation (1 week)

* Keep `kestrel-core` free of MQTT-only concepts where the bridge needs it:
  `Message` already carries topic, payload, properties; add a neutral
  "content type" for payload encodings.
* Give the bridge a router identity (`ClientId` like `$bridge/dds`) and loop
  prevention: a message that came *from* DDS is never sent back *to* DDS
  (the bridge subscribes with No Local).
* Router config gets limits for the bridge like any other client.

### 10.3 Bridge MVP: `crates/kestrel-dds` (3–4 weeks)

Optional Cargo feature `dds`, so MQTT-only builds stay small.

* **Config-driven mapping**, e.g.

  ```toml
  [[dds.bridge]]
  dds_topic   = "rt/chatter"          # ROS 2 topics are prefixed rt/
  dds_type    = "std_msgs::msg::dds_::String_"
  mqtt_topic  = "robots/r1/chatter"
  direction   = "dds_to_mqtt"         # or mqtt_to_dds, both
  encoding    = "json"                # or cdr
  ```

* **Payload encoding**, two options depending on S1:
  1. *dynamic types available:* decode CDR → JSON generically using the
     type's TypeObject; any topic works without recompiling;
  2. *no dynamic types:* forward raw CDR bytes (`content-type:
     application/cdr`), and offer JSON only for types compiled in (generated
     from IDL, e.g. common ROS 2 messages).
* **QoS mapping:** DDS Reliable ⇄ MQTT QoS 1, Best Effort ⇄ QoS 0;
  Transient Local durability ⇄ MQTT retained; DDS keys → MQTT topic levels
  (optional).
* **Threading:** the DDS library runs on its own thread(s); a small adapter
  moves samples into the router through `RouterHandle` and takes MQTT
  messages from its outbox. Bounded channels both ways (same rule as the
  router: never block the router).

### 10.4 Security and hardening (1–2 weeks)

* Threat model update (docs/04): DDS discovery is unauthenticated by
  default, and anyone on the LAN can join the domain. MVP rule: run the bridge
  only on a **trusted, segmented network**, bind discovery to one interface,
  and use unicast static peers where possible.
* ACLs (Phase 6) apply to the bridge's MQTT side.
* DDS-Security: `hdds` only supports it HDDS-to-HDDS. Revisit when
  cross-vendor security is verified.
* Fuzz the CDR → JSON conversion (it parses untrusted bytes).
* Memory: bounded DDS history/samples (S7) plus the router's outbox limits.

### 10.5 Interop CI (1 week)

Docker-based tests on Linux CI: Cyclone DDS and ROS 2 containers ⇄ Kestrel
⇄ `mosquitto_sub` / `mosquitto_pub`, like the Phase 2/3 interop scripts.

## 4. When

Phase 10 stays **after v1.0** (Phase 8). Exception: the **10.1 spike** can be
done earlier, e.g. during Phase 5. It's independent of the broker, and its
answers (especially S1 and S3) are worth knowing early. If the spike shows
`hdds` doesn't fit, there's time to pick an alternative.

| Sub-phase | Content | Est. |
| --- | --- | --- |
| 10.1 | Spike: `hdds` vs `rustdds` vs `dust_dds`, S1–S7, ADR | 1–2 wk |
| 10.2 | Core preparation, bridge identity, loop prevention | 1 wk |
| 10.3 | `kestrel-dds` bridge MVP | 3–4 wk |
| 10.4 | Security, threat model, fuzzing, memory bounds | 1–2 wk |
| 10.5 | Interop CI with Cyclone DDS and ROS 2 | 1 wk |

## 5. Rust concepts these phases teach

* **Integrating a non-tokio library:** a dedicated thread, channels between
  sync and async code (`tokio::sync::mpsc::blocking_send` / `blocking_recv`).
* **Trait design:** `DdsBackend` as a seam to swap implementations, and object safety.
* **serde:** a custom serializer for CDR → JSON driven by runtime type info.
* **UDP and multicast** on embedded Linux.
* **Cargo features** that keep an optional protocol out of the default binary.
