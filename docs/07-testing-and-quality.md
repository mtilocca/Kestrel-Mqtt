# 07 — Testing, Quality & CI

## 1. Test pyramid

| Layer | Tool | What | From phase |
|-------|------|------|------------|
| Unit | `#[test]`, `cargo nextest` | Pure functions: codec primitives, topic matching, ACL decisions, state machines | 0 |
| Property | `proptest` | Round-trips (`decode(encode(x)) == x`), topic match invariants, packet-ID allocator never duplicates | 0–1 |
| Fuzz | `cargo fuzz` | Codec decode, topic/filter parse, config parse, ACL pattern parse | 1 |
| Integration | `tokio::test` + `rumqttc` + `kestrel-client` | Full broker on an ephemeral port: pub/sub, QoS flows, sessions, limits | 3 |
| Interop | Paho MQTT 5 test suite, `mosquitto_pub/sub`, MQTTX | Spec conformance against independent implementations | 4 |
| Security | Custom tests + `testssl.sh` | Bad certs, ACL bypass attempts, floods, slowloris | 6 |
| Performance | `kestrel bench`, `criterion` | Throughput/latency baselines on target hardware; regressions | 7 |
| Soak | bench for 72 h on device | Memory leaks, fd leaks, timer drift | 8 |
| Power-loss | scripted kill/power-cut loop | Persistence consistency | 9 |

**Rule:** every bug fix lands with a regression test. Every fuzz crash becomes a
unit test plus a corpus entry.

## 2. Testing async code tips

- `#[tokio::test(start_paused = true)]` + `tokio::time::advance` to test keep-
  alive, session expiry and message expiry without real waiting.
- Bind to `127.0.0.1:0` and read the actual port. Tests stay parallel-safe.
- Use `tokio::time::timeout` around every await in tests, so a bug fails rather
  than hangs.

## 3. CI pipeline (GitHub Actions)

On every PR:
1. `cargo fmt --check`
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo nextest run --workspace`
4. `cargo test --doc`
5. `cargo deny check` (licenses, advisories, bans, sources)
6. `cargo build` for `aarch64-unknown-linux-musl` and `armv7-unknown-linux-musleabihf`
   (via `cargo-zigbuild`)
7. Binary size report (fail if > budget + 10 %)
8. MSRV check (pin a minimum supported Rust version in `Cargo.toml` `rust-version`)

Nightly:
- Fuzz each target for 30 min (corpus cached), `cargo audit`, coverage
  (`cargo llvm-cov`), Paho interop suite, 1 h mini-soak.

On tag `v*`:
- Build all targets with `cargo auditable build --release`
- Generate CycloneDX SBOM
- Sign artifacts (cosign keyless or minisign), publish checksums
- GitHub Release with changelog

## 4. Release profile

```toml
[profile.release]
opt-level = "s"        # try "z" and compare size vs throughput
lto = "fat"
codegen-units = 1
panic = "abort"        # smaller; a panic is a bug anyway (systemd restarts us)
strip = true
debug = false

[profile.release-debug]   # for profiling on device
inherits = "release"
debug = true
strip = false
```

## 5. Repository hygiene (solo, open source)

- Conventional Commits (`feat:`, `fix:`, `sec:`...) → automated changelog
  (`git-cliff`).
- PR template with a self-review security checklist (input validation? limits?
  unwraps? logging secrets?).
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `LICENSE-APACHE`,
  `LICENSE-MIT`.
- GitHub: branch protection on `main`, required CI, Dependabot (or Renovate) for
  Cargo and Actions, private vulnerability reporting enabled, secret scanning on.
- Pin GitHub Actions to commit SHAs.

## 6. Definition of done (per roadmap step)

- [ ] Code + tests merged, CI green
- [ ] No new `unwrap`/`expect` outside tests
- [ ] Limits considered for any new buffer/collection
- [ ] Docs updated (rustdoc + handbook if design changed)
- [ ] ADR added if a decision was made
- [ ] You can explain the Rust concept the step was meant to teach
