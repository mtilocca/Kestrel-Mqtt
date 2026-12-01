# 12 — Release Plan: binaries, Docker, Debian package, SDKs, user docs

How Kestrel gets from "build it from source" to something a new user can
download and run in minutes, and use from other languages. Complements the
roadmap's Phase 8 (v1.0 release) and the user-facing [README](../README.md).

**Status:** plan only. Nothing here is built yet.

**Decided (2026-11-30):** the first public release waits for **Phase 6**
(TLS, authentication, ACLs), and the **SDK is a client SDK for embedded
systems only** (ESP32 / STM32 firmware). Both go into docs/00-decisions.md
as ADRs after the Phase 4 merge. Remaining open questions in §8.

## 1. What a user should be able to do

| User | Wants | Delivered by |
| --- | --- | --- |
| Tries it out on a laptop | `docker run` and connect within a minute | Docker image (§3) |
| Runs it on a Debian/Ubuntu/Raspberry Pi OS gateway | `apt install`, systemd service, config in `/etc` | `.deb` package (§4) |
| Builds a Yocto/Buildroot image, or runs a minimal device | one static binary per architecture | release tarballs (§2) |
| Writes an application (Python, Node, C/C++, Go…) | publish/subscribe from their language | any MQTT 5 client (Paho, MQTT.js…): no Kestrel SDK planned for these |
| Writes firmware for ESP32 / STM32 | a small, tested MQTT 5 client in C or Rust | **the Kestrel embedded client SDK** (§5, ADR-015) |
| Operates it | install, configure, secure, monitor, upgrade | user guide (§6) |

## 2. Release artifacts and versioning

* **Versioning:** SemVer. `0.x` releases are previews (breaking changes
  allowed, listed in the changelog); `1.0.0` = end of Phase 8.
* **Changelog:** `CHANGELOG.md` in "Keep a Changelog" format, generated
  from the Conventional Commits the project already uses.
* **Per release, attached to a GitHub Release** (built by CI on a tag
  `vX.Y.Z`, never on a laptop):

| Artifact | Targets |
| --- | --- |
| `kestrel-X.Y.Z-<target>.tar.gz` (binary, licenses, example config) | `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `armv7-unknown-linux-musleabihf` |
| `kestrel_X.Y.Z-1_<arch>.deb` (`-1` = Debian package revision) | `amd64`, `arm64`, `armhf` |
| Docker image `ghcr.io/mtilocca/kestrel-mqtt:X.Y.Z` | `linux/amd64`, `linux/arm64`, `linux/arm/v7` |
| `SHA256SUMS`, signatures (cosign or minisign), SBOM (CycloneDX) | all of the above |

* **Static musl binaries** for the tarballs and Docker (open question Q1:
  musl vs glibc; musl recommended for "one file, runs anywhere"). The `.deb`
  can use the same static binary.
* Supply chain (Phase 8 / docs/04): `cargo deny`, `cargo audit`,
  `cargo auditable` (dependency list embedded in the binary), SBOM, signed
  artifacts, reproducible-ish builds.

## 3. Docker image

* **Multi-stage build:** build the static musl binary, copy it into a
  minimal base (`scratch` or `distroless/static`), so the image is a few MB
  and has no shell or package manager to attack.
* **Runs as non-root** (fixed UID), read-only root filesystem friendly,
  data (persistence, Phase 9) in a volume `/var/lib/kestrel`.
* **Configuration:** mounted file `/etc/kestrel/kestrel.toml` plus
  `KESTREL_*` environment variables (needs the Phase 5 config system).
* **Listens on `0.0.0.0` inside the container**, but the default config
  must not be open to the world: until Phase 6 (auth) the image documents
  `-p 127.0.0.1:1884:1884` and prints a loud warning at startup.
* **Health check:** a `kestrel health` subcommand (Phase 5 CLI) that
  connects locally, since `scratch` has no shell or curl.
* **Multi-arch** via `docker buildx`, published to GitHub Container
  Registry (Docker Hub optional), signed with cosign.
* `docker-compose.yml` example in the docs: broker + a subscriber.

## 4. Debian package (`.deb`)

* Built with `cargo-deb` from `crates/kestrel-mqtt` (Phase 5 binary).
* **Installs:** `/usr/bin/kestrel`, `/etc/kestrel/kestrel.toml`
  (a *conffile*: user changes survive upgrades), the systemd unit,
  `/usr/share/doc/kestrel/` (licenses, changelog).
* **Maintainer scripts:** create the system user `kestrel`, the state
  directory `/var/lib/kestrel`; enable but don't auto-expose the service.
* **systemd hardening** (docs/01 §8): `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, empty `CapabilityBoundingSet` (or only
  `CAP_NET_BIND_SERVICE` for port < 1024), `Restart=on-failure`,
  `Type=notify` with `sd-notify` (Phase 8).
* **Distribution:** attached to GitHub Releases first; an APT repository
  (signed) later. Tested by installing in Debian and Ubuntu containers in CI
  for each architecture (`apt install ./kestrel_*.deb`, start, connect).
* Later, same pattern: Yocto/Buildroot recipes (roadmap Phase 8 stretch).

## 5. Embedded client SDK

**Scope (decided):** a **client** SDK for **embedded systems** only.
Applications on PCs and servers use existing MQTT 5 clients (Paho, MQTT.js,
rumqttc…), which already work with Kestrel; an embeddable broker is out of
scope.

**Why it's worth building:** microcontroller firmware needs an MQTT 5 client
that is small, bounded, needs no OS, and is tested hard. Kestrel already has
the hard part: the `no_std`, fuzzed, Mosquitto-tested codec (ADR-014), and
the client core is planned as `no_std` too (ADR-015).

```mermaid
flowchart TD
    CODEC["kestrel-codec + kestrel-topic<br/>no_std, fuzzed (done)"]
    CORE["kestrel-client core<br/>no_std, sans-I/O state machine<br/>(Phase 5)"]
    RUST["Rust firmware<br/>embassy-net / esp-idf adapters"]
    CABI["C API: kestrel-client-c<br/>static lib + header (cbindgen)"]
    C["C firmware<br/>ESP-IDF, STM32Cube, Zephyr"]
    TOKIO["tokio adapter<br/>(Linux: kestrel pub/sub, tests)"]
    CODEC --> CORE
    CORE --> RUST
    CORE --> CABI
    CABI --> C
    CORE --> TOKIO
```

| Piece | What | Notes |
| --- | --- | --- |
| Client core (Rust, `no_std + alloc`) | connect, keep-alive, publish QoS 0/1/2, subscribe, reconnect with session resume; bytes and time in, bytes and events out | shared with the `kestrel` CLI's tokio adapter, so it's tested on Linux too |
| Rust adapters | `embassy-net` (STM32 and others), `esp-idf-svc` sockets (ESP32) | examples per board |
| C API | stable C ABI over the core, header generated with `cbindgen`, static library per target (`thumbv7em-none-eabihf`, Xtensa/RISC-V for ESP32) | the caller supplies send/recv/time callbacks: no OS assumptions |
| Memory | allocator-light: fixed buffers configurable at init; documented RAM/flash cost per feature | target: fits a 256 KB-RAM MCU alongside TLS |
| TLS | not in the SDK: the platform's TLS (mbedTLS on ESP-IDF, `embedded-tls`) wraps the transport | documented per platform |
| Tests | the same property/fuzz tests as the codec; CI runs the core against a real Kestrel broker; hardware-in-the-loop on one ESP32 + one STM32 board before 1.0 | |

**Order:** Rust core (Phase 5) → ESP32 example (Rust, then C API) → STM32
example → C API reference docs. Released as `0.x` alongside the broker from
the first public release, `1.0` together with the broker.

## 6. Documentation for users

Today `docs/` is a *design handbook* for contributors. Users need a
different set, task-oriented and versioned with releases:

```text
docs/guide/
  getting-started.md      install (each channel), first pub/sub, next steps
  configuration.md        every config key, defaults, limits (generated from code where possible)
  security.md             TLS/mTLS, users and passwords, ACLs, hardening checklist
  deployment/
    docker.md             docker run / compose, volumes, health check, upgrades
    debian.md             apt install, systemd, logs (journalctl), upgrades
    embedded.md           static binary on Yocto/Buildroot, memory sizing for 256 MB devices
  operations.md           $SYS topics, metrics, admin commands, troubleshooting
  sdk/                    embedded client SDK: Rust, C API reference, ESP32 and STM32 guides
  faq.md                  MQTT 3.1.1?, differences from Mosquitto, limits explained
```

* Written **when each feature exists**, not before (no documentation of
  vaporware): `getting-started.md` and `configuration.md` come with the
  Phase 5 config file; `security.md` with Phase 6; deployment pages with the
  packages.
* Rendered as a small static site (`mdBook`, Rust-native) published to
  GitHub Pages from CI; the design handbook stays in `docs/` as is.
* README stays short and points to the guide (already done).

## 7. When (aligned with the roadmap)

**Decided:** no public release before Phase 6. Until then everything is
built and tested in CI, but not published.

| Release | After | Contents | Who can use it |
| --- | --- | --- | --- |
| *(internal builds)* | Phase 5 | CI builds tarballs and the Docker image on every merge; not published | us |
| **0.1.0** (first public) | Phase 6 (TLS, auth, ACLs) | tarballs, Docker image, `.deb` with systemd, crates.io; signed (cosign); getting-started, configuration, security and deployment guides; the `no_std` client core (`kestrel-client`) as an SDK preview | first release safe to expose on a network |
| 0.2.0 | Phase 7 (admin, `$SYS`, bench) + SDK | + operations guide, metrics; **embedded SDK**: embassy-net / ESP-IDF adapters, ESP32 example, then C API + STM32 example (needs Q17: the boards) | |
| **1.0.0** | Phase 8 (cross-compiled, sized, soak-tested, signed, SBOM) | all channels signed, APT repository, SDK C API + STM32 example | production |
| DDS bridge | Phase 10 (spike earlier) | `dds` feature in the packages | |

Work items to add to the roadmap: Phase 5 gains a `kestrel health`
subcommand, `KESTREL_*` env config and CI-built (unpublished) artifacts;
Phase 6 gains the release workflow, `cargo-deb`, Docker publishing and the
first guide pages; Phase 8 gains signing, the APT repository and the mdBook
site.

## 8. Open questions (to add to docs/00-decisions.md)

| ID | Question | Needed by | Recommendation |
| --- | --- | --- | --- |
| Q12 | ~~Repository URL~~ **decided:** `github.com/mtilocca/kestrel-mqtt` (2026-11-30). Still open: is the name "Kestrel" free on crates.io, Docker Hub, trademarks? | before Phase 6 | check before the first release |
| ~~Q13~~ | ~~SDK scope~~ | — | **Decided:** client SDK for embedded systems only (§5) |
| ~~Q14~~ | ~~First public release~~ | — | **Decided:** after Phase 6 (§7) |
| Q15 | **Registries:** GitHub Container Registry only, or also Docker Hub? APT repo self-hosted or a service (e.g. Cloudsmith, packagecloud)? | Phase 6 / 1.0 | GHCR first; APT repo at 1.0 |
| Q17 | **First SDK boards:** which ESP32 variant (ESP32-S3? C3, RISC-V?) and which STM32 family (with Ethernet or Wi-Fi module)? | Phase 5 | the boards you actually ship |
| Q16 | **Minimum supported Rust version** policy for users building from source and for the SDK crates | 0.1.0 | latest stable − 2 |
| Q1 | musl or glibc (existing) | Phase 8 | musl for tarballs and Docker |
