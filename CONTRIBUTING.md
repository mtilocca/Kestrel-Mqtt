# Contributing

Thanks for helping with Kestrel. The design handbook lives in [docs/](docs/README.md),
and the plan in [docs/03-roadmap.md](docs/03-roadmap.md). New to Rust? Start with
[docs/09-reading-the-code.md](docs/09-reading-the-code.md).

## Development setup

You need Rust via [rustup](https://rustup.rs): `rust-toolchain.toml` installs the
right stable toolchain, components and the `thumbv7em-none-eabihf` target
automatically. Optional tools: `cargo-nextest`, `cargo-deny`, `cargo-fuzz`
(+ nightly), and the Mosquitto clients for the interop tests.

```sh
make check   # fmt + clippy + tests + no_std build (what CI runs)
make test    # tests only
make fuzz    # fuzz the decoder and topic parser (nightly; FUZZ_SECS=300)
make deny    # licenses and advisories
cargo test -p kestrel-codec      # one crate

# Decode raw MQTT bytes (hex) and print the packet:
cargo run -p kestrel-codec --example decode_hex -- e0 01 8e

# Broker + real clients:
cargo run -p kestrel-mqtt -- broker   # -v for debug logs; --help for options
cargo run -p kestrel-mqtt -- sub -t '#' -v   # and `pub` in another terminal
scripts/interop.sh               # automated check against mosquitto_pub/sub
scripts/sub.sh / scripts/pub.sh  # manual end-to-end test in two terminals
```

## Crates

A Cargo workspace: several crates in one repo, like Go packages. The
protocol crates (`kestrel-topic`, `kestrel-codec`) are pure, with no I/O and
`no_std`, so they're easy to test and fuzz, and reusable by microcontroller
clients.

| Crate | Introduced in | Status |
| --- | --- | --- |
| `kestrel-topic` | Phase 0 | 🟩 done |
| `kestrel-codec` | Phase 1 | 🟩 all 15 packet types; golden-tested against Mosquitto clients **and** broker; fuzzed |
| `kestrel-session` | Phase 2 | 🟩 framing, CONNECT/CONNACK, keep-alive, protocol checks, memory bounds; routing stubs replaced in Phase 3 |
| `kestrel-broker` | Phase 2 | 🟩 accept loop, connection and per-IP limits, graceful shutdown (library) |
| `kestrel-mqtt` | Phase 5 | 🟩 the `kestrel` binary: `broker` (config file, logging), `pub`, `sub`, `health`, `completions` |
| `kestrel-client` | Phase 5 | 🟩 MQTT 5 client: `no_std` sans-I/O core (embedded SDK) + tokio adapter |
| `kestrel-core` | Phases 3–4 | 🟩 router, subscriptions, retained messages, wills, byte budgets · 🟨 sessions, QoS 1/2 ([plan](docs/11-phase-4-plan.md)) |
| `kestrel-tls`, `kestrel-auth` | Phase 6 | ⬜ |

How the pieces fit together, with diagrams:

| Diagrams | |
| --- | --- |
| [Architecture overview](docs/diagrams/01-architecture.md) | the big picture, crate graph, life of one PUBLISH |
| [kestrel-topic](docs/diagrams/02-kestrel-topic.md) | topic validation and matching |
| [kestrel-codec](docs/diagrams/03-kestrel-codec.md) | packets, properties, the streaming decoder |
| [Connections](docs/diagrams/04-connection.md) | accept loop, connection lifecycle, memory bounds |
| [Router](docs/diagrams/05-router.md) | router task, outboxes, budgets |


## Rules the code follows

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

## Workflow

- Branch from `main`, open a PR, keep CI green.
- Use [Conventional Commits](https://www.conventionalcommits.org/):
  `feat:`, `fix:`, `sec:`, `docs:`, `test:`, `refactor:`, `perf:`, `chore:`, `ci:`.
- Run `make check` before pushing (fmt, clippy, tests).
- Every bug fix lands with a regression test.
- Record design decisions as a short ADR in `docs/00-decisions.md`.

## Definition of done

- [ ] Code + tests merged, CI green
- [ ] No new `unwrap`/`expect` outside tests
- [ ] Limits considered for any new buffer/collection
- [ ] Docs updated (rustdoc + handbook if design changed)
- [ ] ADR added if a decision was made
- [ ] You can explain the Rust concept the step was meant to teach

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Kestrel is licensed under [Apache-2.0](LICENSE). Contributions are accepted
under the same license (Apache-2.0, section 5).
