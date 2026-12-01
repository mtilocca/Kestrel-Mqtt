# 01 — Architecture

## 1. Guiding principles

1. **Bounded everything.** Every buffer, queue, map and string has a configured
   maximum. On a 256 MB device, "unbounded" is a bug and a DoS vector.
2. **Sans-I/O protocol core.** The MQTT codec and session state machines never
   touch sockets or clocks directly. They take bytes/events in and emit
   bytes/actions out. This makes them testable, fuzzable, and reusable for
   the DDS bridge and future MCU clients.
3. **Secure by default.** Out of the box: no anonymous access, TLS-only listener
   recommended, strict limits. Insecure options must be explicitly enabled and
   are logged loudly at startup.
4. **Protocol-agnostic core router.** The router deals in an internal `Message`
   type, not MQTT packets, so the DDS bridge (Phase 10) plugs in as one more client.
5. **Learn-friendly first, optimise second.** Start with clear designs
   (actor + channels), measure, then optimise hot paths.

## 2. Cargo workspace layout

```
kestrel/
├── Cargo.toml                # [workspace]
├── crates/
│   ├── kestrel-codec/        # MQTT 5 packet encode/decode. No I/O. no_std+alloc ready.
│   ├── kestrel-topic/        # Topic name/filter validation + subscription trie
│   ├── kestrel-core/         # Protocol-agnostic: Message, Router, SessionStore & RetainStore traits
│   ├── kestrel-auth/         # Authn (password, mTLS identity), ACL engine, password file format
│   ├── kestrel-session/         # MQTT front-end: connection task, session state machine, keepalive
│   ├── kestrel-tls/          # rustls config loading, cert reload, client-identity extraction
│   ├── kestrel-broker/       # Wires it all: config, listeners, shutdown, metrics, $SYS
│   ├── kestrel-client/       # MQTT 5 client: no_std sans-I/O core + tokio adapter (ADR-015)
│   └── kestrel-mqtt/          # The `kestrel` binary: broker | pub | sub | admin | bench
├── tests/                    # Workspace-level integration & interop tests
├── fuzz/                     # cargo-fuzz targets (codec, topic parser, config)
├── docs/                     # This handbook
├── deny.toml                 # cargo-deny policy (licenses, advisories, bans)
└── SECURITY.md
```

**Why so many crates?** Same reason you'd split Go packages: clear boundaries and
faster incremental builds. In Rust it also enforces visibility (`pub` vs
`pub(crate)`) at crate edges and lets the codec stay dependency-light.

> Learning note: don't create all crates on day one. The roadmap introduces each
> one when you need it.

## 3. High-level data flow

```
            ┌──────────────── kestrel-broker ────────────────┐
 TCP/TLS    │                                                │
 client ───►│ Listener ──► Connection task (1 per client)    │
            │               │  read half: framed decode      │
            │               │  ─ kestrel-codec               │
            │               │  session state machine         │
            │               │  ─ kestrel-session                │
            │               │  authz check ─ kestrel-auth    │
            │               ▼                                │
            │        Router (kestrel-core)                   │
            │          • subscription trie (kestrel-topic)   │
            │          • retained store                      │
            │          • shared-subscription groups          │
            │               │ fan-out via bounded mpsc       │
            │               ▼                                │
            │      other Connection tasks ──► write half ───►│──► subscribers
            └────────────────────────────────────────────────┘
```

## 4. Concurrency model

### Phase 3 design (learning-first): actor router
- **One tokio task per connection.** It owns its socket, its session state and an
  outbound `mpsc::Receiver<Outbound>`.
- **One router task** owns the subscription trie and retained messages. Connections
  send it `RouterCmd::{Subscribe, Unsubscribe, Publish, Disconnect}` over a
  bounded `mpsc` channel.
- This is basically Go's "share memory by communicating". It maps directly onto
  what you know, and the borrow checker stays happy because each piece of state
  has exactly one owner.

### Later (only if profiling says so): shared-state router
- Subscription trie behind `Arc<RwLock<..>>` (or `arc-swap` for read-mostly
  snapshots) so publishers match topics on their own task without a router hop.
- Tradeoff: higher throughput vs. more complex locking. We decide based on
  bench numbers from Phase 7, not guesses.

### Backpressure rules
- Per-client outbound queue is bounded (`max_queued_messages`, default 1000).
- When full: QoS 0 → drop and count (`$SYS/.../dropped`); QoS 1/2 → the client
  is "slow". After `slow_client_timeout`, disconnect with reason `0x97 Quota exceeded`.
- MQTT 5 **Receive Maximum** limits in-flight QoS 1/2 in both directions.

### Payloads: zero-copy fan-out
- Payloads are `bytes::Bytes` (reference-counted, cheap to clone). Fan-out to
  1,000 subscribers clones a pointer, not the payload. (Compare: Go slices that
  share a backing array, but with safe shared ownership.)

## 5. Core types (sketch)

```rust
// kestrel-core
pub struct Message {
    pub topic: TopicName,          // validated, Arc<str> inside
    pub payload: bytes::Bytes,
    pub qos: QoS,
    pub retain: bool,
    pub props: MessageProps,       // expiry, content type, response topic, user props...
    pub origin: ClientId,
}

pub trait SessionStore: Send + Sync {
    fn load(&self, id: &ClientId) -> Option<SessionState>;
    fn save(&self, id: &ClientId, state: SessionState);
    fn remove(&self, id: &ClientId);
}

pub trait RetainStore: Send + Sync {
    fn set(&self, msg: Message);            // empty payload = delete
    fn matching(&self, filter: &TopicFilter) -> Vec<Message>;
}
```

The traits let Phase 9 add a disk backend without changing the router, and give
you natural practice with traits, generics and `dyn Trait`.

## 6. Resource budget (targets for a 256 MB device)

| Resource | Default limit | Configurable |
|----------|---------------|--------------|
| Max connections | 1,000 | yes |
| Max packet size (inbound) | 256 KiB | yes (MQTT 5 *Maximum Packet Size*) |
| Max packet size before CONNACK | 16 KiB (`small_packet_limit`) | yes |
| Buffer for partially received packets > 16 KiB, all clients together | 32 MiB (`large_packet_budget`) | yes |
| Read buffer per connection | 4 KiB, grows to exactly one packet, shrinks back after a large one | yes |
| Max keep-alive (Server Keep Alive) | 600 s | yes |
| Client Identifier length | 256 bytes | yes |
| Write timeout (client not reading) | 10 s | yes |
| Write buffer per connection | 1 KiB, grows for a big reply, shrinks back | no |
| Large packet (> 16 KiB) completion time | 30 s (`large_packet_timeout`) | yes |
| User Properties per packet | 32 | yes |
| Topic filters per SUBSCRIBE / UNSUBSCRIBE | 32 | yes |
| Outbound queue per client | 1,000 messages | yes |
| Receive Maximum (in-flight QoS 1/2) | 32 | yes |
| Topic length | 1 KiB | yes |
| Topic levels | 16 | yes |
| Subscriptions per client | 100 | yes |
| Retained messages total | 10,000 / 8 MiB (ADR-054) | yes |
| Session expiry max | 1 day | yes |
| CONNECT timeout after TCP accept | 10 s | yes |

**Memory targets:** < 10 MB RSS idle; < 64 MB with 1,000 clients, each holding
10 subscriptions, at 1 kmsg/s. Measured in Phase 8 with `heaptrack` / `dhat`.

## 7. Configuration

TOML file, parsed with `serde`. Example in [06-cli.md](06-cli.md#broker-config).
Validation happens once at startup into a typed `Config` struct. Invalid config
means the process refuses to start (fail closed).

## 8. Process & deployment model

- Single static binary, runs as an unprivileged user (`kestrel`).
- `systemd` unit with `NotifyAccess`, `ProtectSystem=strict`, `NoNewPrivileges`,
  `CapabilityBoundingSet=` (empty) — or `CAP_NET_BIND_SERVICE` only if binding to
  port < 1024.
- Graceful shutdown on SIGTERM: stop accepting, send DISCONNECT `0x8B Server
  shutting down`, flush, exit.
- `SIGHUP` reloads TLS certificates, password file and ACLs without dropping
  connections.
