# 05 — Libraries (Crates)

Selection rules:
1. **Prefer fewer dependencies.** Every crate is attack surface, flash space and
   compile time. Check with `cargo tree` and `cargo bloat`.
2. Prefer widely-used, actively maintained crates with a security track record.
3. Pure Rust preferred (easy cross-compile and static musl builds).
4. Pin via `Cargo.lock` (committed); `cargo deny` enforces licenses
   (Apache-2.0, MIT, BSD, ISC, Unicode, Zlib allowed) and bans duplicates
   where practical.

> Versions intentionally omitted. Use `cargo add <crate>` to get the current
> release, and check `cargo outdated` monthly.

## Runtime & networking

| Crate | Used for | Phase | Notes / alternatives |
|-------|----------|-------|----------------------|
| `tokio` | Async runtime, TCP, timers, signals, sync | 2 | Enable only needed features (`rt`, `net`, `time`, `sync`, `signal`, `macros`). Alt: `smol`. |
| `tokio-util` | `codec::Framed`, `CancellationToken` | 2 | |
| `bytes` | `Bytes`/`BytesMut` zero-copy buffers | 1 | Core to codec and fan-out |
| `futures-util` | `SinkExt`/`StreamExt` on `Framed` | 2 | Only `futures-util`, not all of `futures` |

## Protocol & data

| Crate | Used for | Phase | Notes |
|-------|----------|-------|-------|
| *(own)* `kestrel-codec` | MQTT 5 codec | 1 | We write it ourselves: best learning, full control. Reference: `mqttbytes` / `rumqttd` source to compare approaches *after* writing yours. |
| `thiserror` | Library error enums | 1 | |
| `anyhow` | Error handling in the binary only | 5 | |
| `serde` | Config, admin JSON | 5 | |
| `toml` | Config file | 5 | |
| `serde_json` | Admin API payloads, JSON logs | 7 | |
| `postcard` | Compact binary persistence format | 9 | `no_std`-friendly; alt `bincode` |

## Security

| Crate | Used for | Phase | Notes |
|-------|----------|-------|-------|
| `rustls` | TLS 1.2/1.3 | 6 | Crypto provider: `aws-lc-rs` (default, FIPS option, needs C toolchain + cmake for cross builds) or `ring` (simpler cross). Open question Q3. |
| `tokio-rustls` | Async TLS streams | 6 | |
| `rustls-pki-types` | PEM parsing (`PemObject`) | 6 | Replaces the archived `rustls-pemfile` |
| `webpki-roots` | *Not used by broker*; only for CLI connecting to public brokers | 6 | Optional feature |
| `x509-parser` | Extract CN/SAN for identity mapping | 6 | |
| `argon2` (RustCrypto) | Argon2id password hashing | 6 | Includes `password-hash` PHC support |
| `rand` / `getrandom` | Salts, client-ID assignment | 4/6 | OS CSPRNG |
| `secrecy` + `zeroize` | Secret wrappers, wipe on drop | 6 | |
| `subtle` | Constant-time comparisons | 6 | |
| `arc-swap` | Lock-free hot reload of certs/ACLs | 6 | |

## CLI, config & observability

| Crate | Used for | Phase | Notes |
|-------|----------|-------|-------|
| `clap` (derive) | CLI parsing, shell completions (`clap_complete`) | 5 | Disable unused features for size. Alt: `argh` (smaller) |
| `tracing` + `tracing-subscriber` | Structured logging | 3 | `tracing-journald` if Q11 = journald |
| `sd-notify` | systemd readiness/watchdog | 8 | Tiny |
| `hdrhistogram` | Latency percentiles in `bench` | 7 | |

## Testing & tooling (dev-dependencies / cargo tools)

| Tool / crate | Purpose |
|--------------|---------|
| `proptest` | Property-based tests (codec round-trips, topic matching) |
| `cargo-fuzz` (libFuzzer) | Fuzzing codec/topic/config parsers |
| `rumqttc` | Independent MQTT 5 client for integration tests (don't only test against your own client!) |
| `paho.mqtt.testing` (Python) | MQTT 5 interop test suite |
| `mosquitto` clients, MQTTX | Manual interop |
| `cargo-nextest` | Faster test runner |
| `criterion` or `divan` | Microbenchmarks |
| `insta` | Snapshot tests (CLI output, config errors) |
| `cargo-deny`, `cargo-audit` | License/advisory/supply-chain policy |
| `cargo-auditable`, `cargo-cyclonedx` | Embed dep list; SBOM |
| `cargo-bloat`, `cargo-llvm-lines` | Binary size analysis |
| `cargo-zigbuild` or `cross` | Cross-compilation |
| `cargo-llvm-cov` | Coverage |
| `heaptrack`, `dhat` | Memory profiling |
| `tokio-console` | Debugging async tasks (dev builds) |

## Later phases

| Crate | Purpose | Phase |
|-------|---------|-------|
| `tokio-tungstenite` | MQTT over WebSockets (if Q5 = yes) | 7+ |
| `redb` / `fjall` | Embedded KV store for persistence (Q6) | 9 |
| `fe2o3-amqp` (+ `serde_amqp`) | AMQP 1.0 reference / possible building block | 10 |
| `rustdds` or `dust_dds` | DDS/RTPS (pure Rust) for a DDS bridge | 10 |
| `zenoh` | Alternative to DDS for edge pub/sub; worth evaluating | 10 |

## Deliberately avoided

- **OpenSSL** bindings: C dependency, cross-compile pain, larger attack surface.
- **Full MQTT broker crates as dependencies** (`rumqttd`, `ntex-mqtt`): defeats
  the learning goal. Read their source for comparison instead.
- **`dashmap` / heavy concurrent maps** until profiling proves we need them.
- **`async-trait` macro**: native `async fn` in traits is stable (Rust 1.75+);
  use that where possible.
