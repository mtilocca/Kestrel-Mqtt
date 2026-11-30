# 13 — Phase 5 Plan: `kestrel` CLI, config, logging, shutdown, client

Phase 5 turns Kestrel into an operable daemon with its own tools: one
`kestrel` binary (`broker`, `pub`, `sub`, `health`…), a TOML config file,
structured logs, a clean shutdown, and the MQTT client that becomes the core
of the embedded SDK (ADR-015, ADR-046).
Roadmap: [03-roadmap.md](03-roadmap.md), Phase 5. CLI design:
[06-cli.md](06-cli.md). Release needs: [12-release-plan.md](12-release-plan.md).

## 1. Decisions taken for this phase

| Topic | Decision |
| --- | --- |
| Q11 log target | **stderr**, human-readable text by default (colour only on a terminal), `--log-format json` for log shippers. systemd/journald and Docker capture stderr; no own log files or rotation. Native journald/syslog can come later behind a Cargo feature. (ADR in this phase.) |
| CLI defaults until Phase 6 | `kestrel pub` / `sub`: host `localhost`, port **1884**, plain TCP (matches the broker's default). Phase 6 switches to 8883 + TLS per docs/06. |
| Binary | `kestrel` (crate `kestrel-cli`) replaces the `kestrel-broker` binary; `kestrel-broker` stays a library. |
| No public release | Phase 5 artifacts are built by CI but not published (ADR-045). |

## 2. Exit criteria

| # | Exit criterion | How it's proven |
| --- | --- | --- |
| E1 | `kestrel broker --config kestrel.toml` runs with every Phase 2–4 limit configurable; bad config → clear error with line/column, exit code 2 | tests + `kestrel broker check-config` |
| E2 | `kestrel pub` / `kestrel sub` work against Kestrel **and** Mosquitto, QoS 0/1/2, retained, persistent sessions | interop script (`mosquitto` broker + `kestrel pub/sub`, and `kestrel` broker + `mosquitto_pub/sub`) |
| E3 | Graceful shutdown: SIGTERM/SIGINT → stop accepting → every client gets DISCONNECT `0x8B` → wait up to `shutdown_grace` → exit 0; persistent sessions' Wills behave per spec | TCP test + a real `kill -TERM` |
| E4 | Logs: text/JSON on stderr, per-connection span with client id and peer, no payloads or passwords | test capturing output |
| E5 | `kestrel-client` core is `no_std + alloc`, sans-I/O, builds for `thumbv7em-none-eabihf`, property-tested; the tokio adapter passes against both brokers | `make nostd`, tests, interop |
| E6 | `kestrel health` exits 0 if the local broker answers CONNECT/CONNACK (for Docker/systemd) | test |

## 3. Work split (two writers, same setup as Phases 3–4)

| Step | Who | What |
| --- | --- | --- |
| 0 | me | contract: `kestrel-cli` crate skeleton (clap command tree, one module per subcommand, owners marked), `kestrel-client` crate skeleton, new workspace dependencies. **You commit it**, then the writers start from that commit. |
| 1a | Writer A | `kestrel-client`: `no_std` sans-I/O core (connect, keep-alive, publish QoS 0/1/2 with in-flight state, subscribe, unsubscribe, session resume, Receive Maximum, Maximum Packet Size), the tokio adapter, and the `kestrel pub` / `kestrel sub` subcommands |
| 1b | Writer B | `kestrel broker` (`run`, `check-config`, `version`), the config system (TOML + `KESTREL_*` env overrides, validation with spans), logging (Q11), graceful shutdown in `kestrel-broker` (`CancellationToken`), `kestrel health`, `kestrel completions`, a systemd unit and example config, the interop script, and a CI job that builds (not publishes) release tarballs and a Docker image |
| 2 | me | merge into your folder (uncommitted), integration: E1–E6, interop both directions, Paho suite still 24/27, memory spot checks |
| 3 | 1 reviewer | one review, focus: config validation (no limit can be disabled into an unbounded state), shutdown races, client core correctness |
| 4 | writer(s) | one fix round, critical/major only |
| 5 | you | manual test, commit, merge |

File ownership: Writer A owns `crates/kestrel-client/**` and
`crates/kestrel-cli/src/cmd/{pub_cmd,sub}.rs`; Writer B owns the rest of
`crates/kestrel-cli/**`, `crates/kestrel-broker/**`, `crates/kestrel-mqtt/**`
(config plumbing only), `scripts/interop.sh`, `dist/` (systemd unit, example
config, Dockerfile) and `.github/workflows/`. I update `scripts/sub.sh` /
`pub.sh`, README and the diagrams after the merge. ADR numbers: A gets
ADR-047–049, B gets ADR-050–053. Nobody commits.

## 4. Config file sketch (Writer B refines it)

```toml
[listener]
bind = "127.0.0.1:1884"

[limits]
max_connections = 1000
max_packet_size = "256KiB"
max_keep_alive = "600s"
max_topic_len = 1024
max_topic_levels = 16
max_subscriptions_per_client = 100

[memory]                 # broker-wide budgets (ADR-020, 028, 029, 030)
large_packet_budget = "32MiB"
large_write_budget = "32MiB"
outbox_budget = "32MiB"
session_queue_budget = "32MiB"
inflight_budget = "32MiB"
retained_max_bytes = "32MiB"
subscription_budget = "48MiB"

[sessions]
max_persistent = 2000
max_session_expiry = "1d"

[log]
level = "info"           # KESTREL_LOG overrides
format = "text"          # or "json"

[runtime]
worker_threads = 0       # 0 = one per core; 1 = single-threaded
shutdown_grace = "5s"
```

Rules: every limit has a safe default; zero or "unlimited" is **refused**
where it would make memory unbounded (ADR-019/020); the sum of the memory
budgets is printed at startup and warned about if it exceeds a configured
`memory_target` (the Phase 4 audit noted the budgets already add up to
~216 MiB).

## 5. Known items carried into Phase 5

From the Phase 4 audit (docs/11 §5), only what fits this phase:

| Item | Where |
| --- | --- |
| Resumed in-flight window not clamped to a lower Receive Maximum | Writer A checks the client side; Writer B the broker side (small) |
| Budgets add up to ~216 MiB | config: startup summary + warning (above) |
| No per-IP connection limit | `limits.max_connections_per_ip` (Writer B), default e.g. 32 |

Everything else stays with Phase 6 (`$SYS` reservation, ACLs) and Phase 7
(stats, allocator, benchmarks).

## 6. Rust concepts this phase teaches

`clap` derive macros, `serde` derive and custom deserializers (sizes like
`"256KiB"`, durations like `"10s"`), `anyhow` in binaries vs `thiserror` in
libraries, `tracing-subscriber` layers, signal handling and
`CancellationToken`, Cargo features (`kestrel-client` with and without
`tokio`), and designing a `no_std` state machine with a borrow-friendly API.

## 7. Known items after the Phase 5 review

The fix round handled the major items (ADR-053 addendum, ADR-054, ADR-055)
and minor items 1, 7, and 9. These stay open:

| Item | Status |
| --- | --- |
| E2: interop against Mosquitto, both directions, isn't automated in CI | **Partly done:** `.github/workflows/e2e.yml` runs `scripts/interop.sh` (Mosquitto clients → Kestrel) and the tests/e2e suite on every push and PR. `kestrel pub/sub` → a Mosquitto *broker* is still by hand |
| E4: no automated test captures the log output (spans, no payloads/passwords) | checked by hand. Add a test that captures stderr |
| Minor 2: `kestrel sub` writes stdout synchronously on a current-thread runtime; a stalled pipe stops keep-alive pings | Phase 7 (write stdout from a blocking task) |
| Minor 3: adapter awaits `messages.send()` in `dispatch_events`; an app that awaits `publish()` without draining `Messages` can deadlock at 1,024 queued | document in the SDK guide; revisit with the embedded SDK |
| Minor 4: client core doesn't enforce `max_transmit_buffer` on `publish`/`subscribe`; zero `max_events` / `max_inflight` / `receive_maximum` not validated; inbound QoS 1 not checked against Receive Maximum | embedded SDK work (ADR-046) |
| Minor 5: broker `next_deferred_resend` can miscount the window by one if a deferred id not at the front is acked | edge case, Phase 7 |
| Minor 6: `max_session_expiry` / `wills.max_delay` accept `u32::MAX` (session expiry = never; still bounded by `max_persistent`); sub-second keep-alive durations are truncated | add upper bounds in the next config pass |
| Minor 8: the per-IP limit is per address; IPv6 clients can spread over one /64 | Phase 6 (limit per /64 prefix) |
| Minor 10: `KESTREL_LOG` refuses tracing filters like `kestrel=debug` | docs only, or accept `EnvFilter` syntax later |
