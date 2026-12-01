# 14 — Phase 6 Plan: security (TLS, mTLS, passwords, ACLs) and 0.1.0

Phase 6 makes Kestrel safe to expose on a network: TLS on every connection,
authentication (passwords or client certificates), deny-by-default ACLs on
every path, DoS hardening and hot reload. After its review, **0.1.0** is the
first public release (ADR-045).
Roadmap: [03-roadmap.md](03-roadmap.md), Phase 6. Threat model and
checklist: [04-security.md](04-security.md) §2 and §5.

## 1. Decisions taken for this phase

| Topic | Decision |
| --- | --- |
| Q3 crypto provider | **`ring`** (ADR-056): easy armv7/aarch64 cross builds, no FIPS need. MSRV 1.85 → 1.88 for a `time` security fix |
| Q4 revocation | **CRL files**, reloaded on SIGHUP (ADR-057). No OCSP |
| No config at all | **TLS + authentication anyway**, with development credentials generated on the first run: dev CA, `localhost` server certificate, user `admin` with a random password in the state directory (ADR-058) |
| Plain TCP / anonymous | Only with explicit `allow_insecure_plain` / `allow_insecure_anonymous`, WARN at startup |
| Default port | 8883 (TLS) on 127.0.0.1. `kestrel pub/sub` default to 8883 + TLS |
| Contract | `Principal`, `Authorizer`, ACL data types, refusals (ADR-059); done in step 0 |

## 2. Exit criteria

| # | Exit criterion | How it's proven |
| --- | --- | --- |
| S1 | A fresh `kestrel broker` with no config serves **only TLS** on 127.0.0.1:8883 and refuses anonymous clients; the quick start (`kestrel sub` / `kestrel pub` in two terminals) still works with no flags | test + manual |
| S2 | TLS 1.2/1.3 only, ALPN `mqtt`; `testssl.sh` shows no weak protocol or cipher | `scripts/testssl.sh` (by hand; Docker) |
| S3 | mTLS: `required` / `optional` / `off`; identity from CN, SAN DNS or SAN URI; optional cert-id == client-id; revoked (CRL), expired, wrong-CA and self-signed client certificates refused | TLS tests with `rcgen`-made certificates |
| S4 | Passwords: Argon2id PHC file managed by `kestrel admin passwd`; verification off the async threads with a concurrency cap; unknown users cost the same time as known ones | tests (incl. a timing sanity check) |
| S5 | ACLs deny by default and are enforced on publish (incl. Wills), subscribe and **every delivery** (retained, shared groups, session queue); `$`-topics only by explicit rule; sessions belong to their principal, Clean Start included; no username is special; `%u`/`%c` substitution can't escape a level | table test + one test per path (ADR-044), and a test through the real `kestrel broker` proving an unlisted user is denied (no fail-open wiring) |
| S6 | DoS: connection rate per IP, auth-failure backoff per IP and per user, TLS handshake inside the connect timeout and the handshake cap | tests |
| S7 | SIGHUP reloads certificates, CRLs, password file and ACLs atomically; a broken file keeps the old config and logs ERROR; new ACLs apply to stored messages | tests + a real `kill -HUP` |
| S8 | Every item in docs/04 §5 for this phase ticked (the release items: §5 below) | checklist in the review |

## 3. Work split (the two Phase 5 writers, resumed)

| Step | Who | What |
| --- | --- | --- |
| 0 | me | contract (§4), ADR-056–059, threat model rows, new dependencies (locked, `cargo deny` clean). **You commit it**, then the writers start from that commit |
| 1a | Writer A (Phase 5 client writer) | **authorisation + client side:** the ACL engine (`kestrel-core::acl`: compile, `%u`/`%c`, filter ⊆ pattern for subscribe, deny wins, built-in `admin` role, `arc-swap` reload); principal on `StoredSession` and subscriptions (not on `Message`, ADR-059); `authorize` at Wills, subscribe and every delivery path; session ownership (`ConnectError::NotAuthorized`); `$`-topic rules; TLS + credentials in the client's tokio adapter and in `kestrel pub` / `sub` / `health` (`--cafile`, `--cert`, `--key`, `-u`, `-P`/`--password-file`, `--insecure` for health only, dev-credential discovery) |
| 1b | Writer B (Phase 5 broker writer) | **transport + authentication:** TLS listener (`tokio-rustls`, ALPN, PEM, key-file permission check), optional plain listener, mTLS + identity mapping + CRL, password file + Argon2id in `spawn_blocking` behind a semaphore + dummy hash, `kestrel admin passwd add/delete/list`, first-run dev credentials, the `[tls]` / `[auth]` / `[acl]` / `state_dir` config (mapping `[acl]` to `AclRules`), the PUBLISH check before PUBACK, connection-rate and auth-failure backoff, SIGHUP reload, `dist/` (systemd `StateDirectory`, Docker volume, example config), `scripts/interop.sh` over TLS, `scripts/testssl.sh` |
| 2 | me | merge into your folder (uncommitted), integration: S1–S8, interop over TLS both directions, Paho suite (via a plain listener), memory spot check with Argon2 load |
| 3 | 1 reviewer | security review: authentication bypass, ACL bypass (`+`/`#`, `$SYS`, `$share` tricks, Wills, retained, session queue), TLS config, reload races, DoS |
| 4 | writer(s) | one fix round, critical/major only |
| 5 | you | manual test, commit, merge |
| 6 | me + you | **0.1.0 release prep:** CHANGELOG, getting-started / configuration / security guides, README, release workflow (tag → tarballs, Docker image, checksums, SBOM). You push the tag |

**File ownership.** Writer A: `crates/kestrel-core/**`, `crates/kestrel-topic/**`,
`crates/kestrel-client/**`, `crates/kestrel-cli/src/cmd/{pub_cmd,sub,conn,health}.rs`.
Writer B: `crates/kestrel-mqtt/**`, `crates/kestrel-broker/**`, the rest of
`crates/kestrel-cli/**` (config, `broker`, new `admin`, `main.rs`,
`dev_credentials.rs` creation side), `dist/**`, `scripts/interop.sh`,
`scripts/testssl.sh`, `.github/workflows/`. I update `scripts/sub.sh` /
`pub.sh`, README and diagrams after the merge. ADRs: A gets 060–062, B gets
063–067. Nobody commits.

## 4. The contract (step 0, in the code)

| Piece | Where | Who uses it |
| --- | --- | --- |
| `Principal { username, method, client_id }`, `same_user` | `kestrel-core/src/auth.rs` | B builds it after authentication; A stores it and checks it |
| `Authorizer::authorize(&Principal, Action, &str)`, `Action::{Publish, Subscribe, Receive}`, `AllowAll` | same | one `Arc` shared by router and connections |
| `SessionRequest::principal` (no longer `Copy`) | `types.rs` | B fills it; A records the owner |
| `SubscribeOutcome::NotAuthorized` → SUBACK `0x87` | `types.rs`, mapped in `kestrel-mqtt/src/session.rs` | A returns it |
| `ConnectError::{RouterClosed, NotAuthorized}` → CONNACK `0x88` / `0x87` | `router.rs`, mapped in `connection.rs` | A returns it |
| `spawn_router_with_authorizer(config, authorizer)` | `router.rs` (stub) | B calls it; A implements |
| `ConnectionConfig::authorizer` | `kestrel-mqtt/src/config.rs` | B checks PUBLISH with it |
| `AclRules`, `Role`, `Rule`, `Permission`, `UserRoles`, `ADMIN_ROLE`; `Acl::compile`, `SharedAcl::{new, reload}` (stubs) | `kestrel-core/src/acl.rs` | B fills the data from TOML and calls `reload` on SIGHUP; A implements the engine |
| state directory and dev-credential file names | `kestrel-cli/src/dev_credentials.rs` | B creates the files; A's tools read them |

## 5. Config sketch (Writer B refines it)

```toml
state_dir = "/var/lib/kestrel"   # dev credentials; default: see dev_credentials.rs

[listener]
bind = "127.0.0.1:8883"          # always TLS

[listener.plain]                 # absent = no plain listener
bind = "127.0.0.1:1883"
allow_insecure_plain = true      # required, WARN at startup

[tls]
cert_file = "/etc/kestrel/server.pem"   # both absent = dev credentials (ADR-058)
key_file  = "/etc/kestrel/server-key.pem"
min_version = "1.2"              # or "1.3"
client_auth = "optional"         # off | optional | required
client_ca_file = "/etc/kestrel/clients-ca.pem"
crl_files = ["/etc/kestrel/clients.crl"]
identity = "cn"                  # cn | san_dns | san_uri
require_identity_matches_client_id = false
allow_insecure_dev_credentials = false  # dev credentials on a non-loopback address

[auth]
password_file = "/etc/kestrel/passwd"
allow_insecure_anonymous = false
max_concurrent_hashes = 2        # each Argon2id check needs ~19 MiB
failure_backoff = "1s"           # doubles per failure, per IP and per user, capped

[limits]
max_connection_rate_per_ip = "20/10s"

[[acl.role]]
name = "sensor"
rules = [ { allow = "write", topic = "devices/%u/telemetry/#" } ]

[[acl.user]]
name = "sensor-7"
roles = ["sensor"]
```

Startup summary adds `max_concurrent_hashes × 19 MiB` to the memory total.

## 6. Release items (step 6, after the review)

From docs/04 §5 and docs/12: signed artifacts and checksums, CycloneDX SBOM,
`cargo auditable` binaries, SECURITY.md support period, CHANGELOG, user
guides. Fuzzing ≥ 24 h cumulative is a CI/nightly job (started, not
blocking 0.1.0).

## 7. Known items carried into Phase 6

| Item | Where |
| --- | --- |
| Paho Python 2.1 ignores the reason code of a 1-byte DISCONNECT (valid MQTT 5), so apps see "normal disconnection" for a takeover or shutdown (found by tests/e2e) | Writer B: add a short Reason String to server DISCONNECTs when it fits the client's Maximum Packet Size |
| MSRV 1.88 not verified in CI | Writer B: a `cargo +1.88 check --workspace` CI job |
| Step 0 review notes | Writer B: PUBLISH check after topic-alias resolution; optionally refuse a Will whose topic isn't authorised at CONNECT (`0x87`). Writer A: `+` never matches a `$` first level |
| Minor 8: per-IP limit per address; IPv6 /64 spreading | Writer B: count per /64 for IPv6 |
| Minor 6: `max_session_expiry` / `wills.max_delay` accept `u32::MAX` | Writer B: upper bounds in config |

The rest stays where docs/13 §7 put it.

## 7b. Known items after the Phase 6 review

The fix round (ADR-068, ADR-062 addendum) fixed the review's majors M1–M3,
F1–F5 and the minor pre-CONNACK deadline and hash-permit items. Open:

| Item | Note |
| --- | --- |
| Dummy hash uses default Argon2 parameters | users added with custom `--memory-kib`/`--iterations` are distinguishable by timing; `admin passwd` doesn't check its parameters against the broker's bounds |
| SIGHUP doesn't reload `[auth]` settings | `allow_insecure_anonymous`, backoff, hash concurrency need a restart; the reload log should say so |
| One namespace for certificate and password users | a client certificate with CN `admin` gets the `admin` role when dev credentials and `client_auth` are both on; document or key users by method |
| Anonymous clients share one owner | with `allow_insecure_anonymous` they can take over each other's sessions; document |
| Existing state directory not re-checked for 0700 | reused dev files aren't mode-checked (the server key is, by the TLS loader) |
| Memory after the first login ~24 MB | one retained 19 MiB Argon2 buffer, bounded by `max_concurrent_hashes` and counted in the memory summary; `max_concurrent_hashes` stays 1 (2 exceeds `memory_target`) |
| ACL checks scan rules linearly | fine for tens of rules per user; an index for thousands later |

## 8. Rust concepts this phase teaches

External crypto crates used safely (`rustls`, `argon2`), `secrecy` and
`zeroize` for secrets, constant-time comparison (`subtle`), `spawn_blocking`
plus a `Semaphore` for CPU-heavy work, `arc-swap` for lock-free hot reload,
trait objects (`Arc<dyn Authorizer>`) as the seam between crates, and
generic streams (`TcpStream` vs `TlsStream<TcpStream>`) through one
`handle_connection<S: AsyncRead + AsyncWrite>`.
