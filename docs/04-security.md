# 04 — Security

Security is designed in from Phase 3 (limits) and fully implemented in Phase 6.
Kestrel targets gateways that often sit on industrial or building networks, so
we assume a **hostile local network**.

## 1. Security principles

- **Secure by default:** TLS listener, no anonymous access, deny-all ACL. Every
  insecure setting needs an explicit `allow_insecure_*` key and logs a WARN at
  startup.
- **Memory safety:** `#![forbid(unsafe_code)]` in all our crates. Dependencies
  with `unsafe` are reviewed via `cargo geiger` and kept minimal.
- **No panics on input:** any panic reachable from the network is a DoS bug.
  Enforced via clippy lints and fuzzing.
- **Least privilege:** unprivileged user, systemd sandboxing, no shell-outs.
- **Defence in depth:** authenticate → authorise on publish, subscribe, *and*
  delivery → limit everything.

## 2. Threat model (STRIDE, abbreviated)

| Asset / entry point | Threat | STRIDE | Mitigation |
|---------------------|--------|--------|------------|
| Listener | Eavesdropping on telemetry/commands | I | TLS 1.2/1.3 only, strong cipher suites |
| CONNECT | Device impersonation | S | mTLS client certs; Argon2id passwords; optional cert-ID == client-ID binding |
| CONNECT | Password brute force | S | Per-IP and per-user backoff, failure counters, alert in `$SYS` |
| PUBLISH | Injecting commands to actuators | T, E | Per-topic write ACLs, deny by default |
| SUBSCRIBE | Wildcard exfiltration (`#`, `+/secret`) | I | ACL check on the *filter* + per-message check at delivery |
| `$SYS` / admin | Reconnaissance, takeover | I, E | Admin role required, separate ACL, admin only on TLS |
| Parser | Malformed packets → crash / RCE | D, E | Safe Rust, fuzzed codec, size checks before allocation |
| Resources | Connection floods, slowloris, huge packets, subscription bombs | D | Limits listed in architecture §6, CONNECT timeout, rate limits |
| Client ID | Session hijack via takeover | S | Takeover allowed only for same authenticated identity |
| Logs | Credential/PII leakage | I | Redacted `Debug` for secrets, no payload logging by default |
| Config/keys on disk | Key theft | I | File permission checks at startup (refuse world-readable keys) |
| Supply chain | Malicious/vulnerable crate | T | `cargo deny`, `cargo audit`, lockfile, SBOM, minimal deps |
| Updates | Malicious binary | T | Signed releases, checksums |
| Repudiation | "I never sent that command" | R | Optional audit log of auth events and admin actions |
| TLS handshake | Slow or half-open handshakes tie up slots; huge certificate chains | D | Handshake counted in `connect_timeout` and `max_handshaking`; per-IP limit applies before TLS; rustls caps message sizes |
| Login | Argon2id storm exhausts RAM/CPU (19 MiB per check) | D | Verification in `spawn_blocking` behind a semaphore (`max_concurrent_hashes`); failed logins back off per IP and per user |
| Certificate → user mapping | A certificate whose CN/SAN maps to another user (e.g. `admin`) | S, E | Only the configured field is used; certificates must chain to the configured client CA; optional cert-id == client-id binding |
| Dev credentials (ADR-058) | Generated admin password or dev CA key read by other local users; dev certs used in production | I, S | Files 0600 in the state directory, never logged; WARN at every startup; loopback-only unless `allow_insecure_dev_credentials` |
| Reload (SIGHUP) | A broken new cert/CRL/ACL file disables security, or a half-applied reload | T, D | Parse and validate everything first, then swap atomically (`arc-swap`); on any error keep the old config and log ERROR |
| `$`-topics | Clients publish fake `$SYS` data or read broker internals | S, I | `$`-topics only by explicit ACL rule; `#` never matches `$`-topics (spec 4.7.2) |

## 3. Transport security (TLS)

- Library: `rustls` via `tokio-rustls`, crypto provider `ring` (ADR-056). No OpenSSL.
- Protocols: TLS 1.3 preferred, TLS 1.2 allowed (configurable to 1.3-only).
- TLS 1.2 suites: ECDHE + AES-GCM / ChaCha20-Poly1305 only (rustls defaults
  already exclude weak suites).
- Cert formats: PEM. Parse with `rustls-pki-types` (`PemObject`).
- Hot reload: certificate and key reload on SIGHUP using a `ResolvesServerCert`
  implementation backed by `ArcSwap`.
- ALPN: advertise `mqtt` (IANA-registered for MQTT over TLS).
- Ports: 8883 (TLS) default; 1883 (plain) disabled unless `allow_insecure_plain`.

### mTLS (client certificates)
- `WebPkiClientVerifier` with a configured CA bundle (per listener).
- Identity mapping (configurable): Subject CN, SAN DNS, SAN URI (e.g. SPIFFE-
  style `urn:device:1234`). Parsed with `x509-parser`.
- Modes: `required` / `optional` (fall back to password) / `off`.
- Optional: require cert identity == MQTT Client Identifier.
- Revocation: CRL files (rustls supports CRLs in its verifier), reloaded on SIGHUP.
  OCSP stapling is not practical for most embedded clients (ADR-057: CRL files).

## 4. Authentication & authorisation

### Password authentication
- Password file format: `username:$argon2id$v=19$m=...,t=...,p=...$salt$hash`
  (PHC string), managed via `kestrel admin passwd`.
- Argon2id via the RustCrypto `argon2` crate. Default parameters follow OWASP's
  minimum (m = 19 MiB, t = 2, p = 1), tuned down for very small devices only
  with a logged warning. Verification runs in `spawn_blocking` with a
  concurrency limit (semaphore) so a login storm can't exhaust RAM.
- Secrets held in `secrecy::SecretString` and zeroised on drop.
- Unknown-user path also runs a dummy hash to prevent user enumeration by timing.

### MQTT 5 enhanced authentication (AUTH packet)
- Post-v1.0. Candidate: SCRAM-SHA-256. The codec supports AUTH from Phase 1.

### ACLs
```toml
[[acl.role]]
name = "sensor"
rules = [
  { allow = "write", topic = "devices/%u/telemetry/#" },
  { allow = "read",  topic = "devices/%u/cmd/#" },
]

[[acl.role]]
name = "dashboard"
rules = [ { allow = "read", topic = "devices/+/telemetry/#" } ]

[[acl.user]]
name = "gw-admin"
roles = ["admin"]
```
- Deny by default; explicit `deny` rules win over `allow`.
- Checked on PUBLISH (write), SUBSCRIBE (read; filter must be a subset of an
  allowed pattern), and at delivery (covers rule changes and shared subs).
- `$SYS/#` and `$CONTROL/#` only for roles that explicitly allow them.
- Unit-tested like a firewall: a table of (identity, action, topic) → expected decision.
- **One check on every path** ([ADR-044](00-decisions.md)): the principal
  travels with messages, sessions and subscriptions, and a single
  `authorize(principal, action, topic)` runs at publish (Wills included),
  subscribe and *delivery* (retained replay, shared groups, session-queue
  flush), so no path skips the ACL.
- **Sessions belong to a principal** ([ADR-039](00-decisions.md)): until
  Phase 6 anyone who knows a client id can resume its session (assigned ids
  are random, so they can't be guessed); with authentication, a resume or
  takeover by another principal is refused.

## 5. v1.0 security checklist

- [ ] Plain TCP listener disabled by default
- [ ] Anonymous access disabled by default
- [ ] TLS 1.2+ only; `testssl.sh` clean
- [ ] mTLS with CRL support
- [ ] Argon2id password hashes, dummy-hash for unknown users
- [ ] Deny-by-default ACL, enforced on publish/subscribe/delivery
- [ ] All limits from architecture §6 enforced and tested
- [ ] CONNECT timeout, keep-alive enforcement, slow-client eviction
- [ ] Per-IP connection rate and auth-failure backoff
- [ ] Codec fuzzed ≥ 24 h cumulative in CI/nightly, corpus checked in
- [ ] `#![forbid(unsafe_code)]` in all first-party crates
- [ ] No `unwrap`/`expect`/`panic` in non-test code (clippy-enforced)
- [ ] Secrets redacted in logs; key file permission check
- [ ] systemd hardening profile shipped
- [ ] `cargo deny` + `cargo audit` in CI, failing on advisories
- [ ] SBOM (CycloneDX) per release; `cargo auditable` binaries
- [ ] Signed release artifacts + checksums
- [ ] `SECURITY.md`: disclosure contact, supported versions, response timeline
- [ ] Security update policy and support period documented

## 6. Compliance <a name="cra"></a>

### EU Cyber Resilience Act (CRA, Regulation (EU) 2024/2847)
Key dates: entered into force 10 Dec 2024; **vulnerability/incident reporting
obligations (Art. 14) apply since 11 Sep 2026**; the main requirements apply
from **11 Dec 2027**.

**Applicability to Kestrel:** non-monetised free/open-source software is
generally outside the CRA. Open-source *stewards* get only light obligations
(from Dec 2027). But a **manufacturer** who ships Kestrel inside a product sold
in the EU takes on full obligations for that product. So we make Kestrel
"CRA-ready" so it is easy to adopt:

| CRA expectation (Annex I, simplified) | How Kestrel supports it |
|---------------------------------------|-------------------------|
| Secure by default configuration | §1 defaults, insecure options explicit |
| Protection from unauthorised access | TLS, mTLS, Argon2id, ACLs |
| Confidentiality & integrity of data | TLS; integrity of config/keys via permissions |
| Minimise attack surface | Single binary, feature flags to remove bench/WS/Prometheus |
| Availability / DoS resilience | Limits, rate limiting, bounded queues |
| Security logging | `tracing` audit events for auth and admin |
| Vulnerability handling, SBOM | `SECURITY.md`, CycloneDX SBOM, advisories via GitHub Security Advisories |
| Security updates | Semver, documented support period, signed releases |

### IEC 62443-4-1 / 4-2 (industrial)
- **4-1 (secure development lifecycle):** threat model, secure coding rules
  (lints), code review checklist (even solo: self-review PR template), static
  analysis (clippy), fuzzing, dependency management, documented release process.
- **4-2 (component requirements):** we target the requirements relevant to a
  "software application / embedded device component" at roughly SL 2, e.g.
  CR 1.1 human/software identification & authentication (passwords, mTLS),
  CR 1.2 device identification (mTLS), CR 1.7 password strength, CR 2.1
  authorisation enforcement (ACLs), CR 3.1 communication integrity (TLS),
  CR 4.1 confidentiality (TLS), CR 7.1 DoS protection (limits), CR 2.8 auditable
  events (audit log). Keep a `docs/iec62443-mapping.md` table updated in Phase 8.

> I'm not a lawyer or a certification body: treat this mapping as engineering
> preparation, not a compliance claim. Formal certification needs an assessor.
