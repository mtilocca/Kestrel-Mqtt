# Changelog

All notable changes to Kestrel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). While the version is `0.x`,
releases are previews: configuration keys and behaviour may still change, and
every such change is listed here.

## [Unreleased]

## [0.1.0] - 2026-12-XX

The first public release: an MQTT 5 broker for embedded Linux gateways,
secure by default, plus the `kestrel` command-line tools.

### Added

- **MQTT 5 broker:** connect, keep-alive, publish and subscribe with `+` and
  `#` wildcards, QoS 0, 1 and 2 end to end, retained messages, Will messages
  (with Will Delay), persistent sessions with Session Expiry, client
  takeover, shared subscriptions (`$share/group/filter`), topic aliases from clients,
  Subscription Identifiers, user properties, message expiry, Receive Maximum
  and Maximum Packet Size in both directions. MQTT 3.1.1 clients are refused
  with a clear CONNACK.
- **Secure by default:**
  - TLS 1.2 and 1.3 only (rustls with the `ring` provider), forward-secret
    AEAD cipher suites only, ALPN `mqtt`. Listens on `127.0.0.1:8883` by
    default.
  - On a first run without certificates, Kestrel creates **development
    credentials**: a local CA (name-constrained to localhost), a server
    certificate and an `admin` user with a random password, in its state
    directory. The `kestrel` tools find them by themselves on the same
    machine.
  - Username and password authentication against a password file of
    Argon2id hashes, managed with `kestrel admin passwd`. Unknown users cost
    the same time as known ones.
  - Client certificates (mTLS): `off`, `optional` or `required`, identity
    from the CN, a DNS SAN or a URI SAN, revocation through CRL files.
  - Access control lists: deny by default, roles with `read`, `write`,
    `readwrite` and `deny` rules, `%u` / `%c` substitution, checked on
    publish, on subscribe and on every delivery (retained messages, shared
    groups, queued messages), so a changed rule also applies to stored
    messages. `$`-topics only by explicit rule. A session belongs to the
    user who created it.
  - Plain TCP and anonymous access only with explicit
    `allow_insecure_plain` / `allow_insecure_anonymous`, logged as warnings
    at every start.
- **Bounded memory:** every connection, queue, buffer, session store,
  subscription table and retained store has a limit in bytes; the defaults
  add up to about 200 MiB, sized for a 256 MB device. Settings that would make
  memory unbounded are refused.
- **Denial-of-service protection:** limits on connections (total and per
  address, IPv6 counted per /64), connection rate per address, concurrent
  handshakes, CONNECT timeout (TLS handshake included), keep-alive, packet
  sizes, topic length and depth, subscriptions per client, slow consumers;
  failed logins are throttled per address and user without locking out
  other users; password checks run off the network threads with a
  concurrency cap.
- **Operations:** one TOML configuration file with line and column in every
  error (`kestrel broker check-config`), `KESTREL_*` environment overrides,
  logs on stderr as text or JSON (no payloads or passwords, attacker-supplied
  text escaped), graceful shutdown on SIGTERM / SIGINT (clients get
  DISCONNECT "server shutting down"), reload of certificates, CRLs, the
  password file and ACLs on SIGHUP (a broken file keeps the previous
  configuration), a hardened systemd unit.
- **`kestrel` tools:** `kestrel pub`, `kestrel sub` (QoS 0/1/2, retained,
  persistent sessions, user properties, JSON output), `kestrel health` (for
  Docker and systemd health checks), `kestrel admin passwd`, shell
  completions.
- **Packages:** static binaries for x86_64, aarch64 and armv7 Linux, a
  multi-arch Docker image on GitHub Container Registry, `.deb` packages for
  amd64, arm64 and armhf, and the crates on crates.io
  (`cargo install kestrel-mqtt`). Every artifact is signed with cosign
  (keyless) and has a build-provenance attestation; an SBOM and `SHA256SUMS`
  are attached to the release.
- **Libraries:** `kestrel-codec` and `kestrel-topic` (MQTT 5 encoding and
  topic matching, `no_std`), and `kestrel-client`, a `no_std` MQTT 5 client
  core with a tokio adapter: a preview of the embedded client SDK.

### Security

- The MQTT decoder is fuzzed and tested byte for byte against Eclipse
  Mosquitto; `unsafe` code is forbidden in every Kestrel crate.
- Reviewed before release: an independent security review of the
  authentication, authorisation, TLS and denial-of-service code; all critical
  and major findings were fixed (see docs/00-decisions.md, ADR-068).

### Known limitations

- No `$SYS` status topics, metrics or admin API yet (planned for 0.2).
- Messages and sessions live in memory: a restart loses them (persistence is
  planned).
- No MQTT over WebSockets, no bridging to other brokers, no clustering.
- MQTT 3.1 / 3.1.1 clients are not supported.
- The embedded client SDK is a Rust core only; board adapters, examples and
  a C API are planned for 0.2.

[Unreleased]: https://github.com/mtilocca/kestrel-mqtt/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/mtilocca/kestrel-mqtt/releases/tag/v0.1.0
