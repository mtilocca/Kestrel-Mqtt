# 15 — Release 0.1.0 Plan

0.1.0 is Kestrel's first public release (ADR-045): the Phase 6 security
baseline, packaged so a new user can install it in a minute and verify where
it came from. Background: [12-release-plan.md](12-release-plan.md) (what each
package contains), [14-phase-6-plan.md](14-phase-6-plan.md) (what's in it).

## 1. Decisions (2026-12-01)

| Topic | Decision |
| --- | --- |
| Packages | static **tarballs** (x86_64, aarch64, armv7 musl), **Docker image** on GHCR (amd64, arm64, arm/v7), **`.deb`** (amd64, arm64, armhf), **crates.io** |
| Signing | **cosign keyless** in GitHub Actions (Sigstore, GitHub OIDC identity), plus build-provenance attestations; `SHA256SUMS`; CycloneDX SBOM; `cargo auditable` binaries |
| crates.io names (Q12) | `kestrel-cli` is taken (a file-encryption tool, also with a `kestrel` binary). The binary crate is published as **`kestrel-mqtt`** (binary still `kestrel`); today's library `kestrel-mqtt` becomes **`kestrel-session`**. All other `kestrel-*` names are free (checked 2026-12-01) |
| crates.io auth | **Trusted Publishing** (GitHub OIDC, no long-lived token); the first publish of each crate is done by you once by hand, because Trusted Publishing is configured per existing crate |
| History | the Claude co-author trailers are removed from the history **before** the tag (to-do list), so the tag and every signature point at the final history |
| Polish from the manual test | (1) the default listener also binds `[::1]:8883`, and a port already served by another process is reported clearly; (2) a client TLS error names the resolved address and hints `lsof -i :PORT` when the certificate isn't from the expected CA; (3) "no development credentials yet: start `kestrel broker` first, or pass `--cafile`"; (4) README note on comments in zsh |

## 2. Exit criteria

| # | Criterion | Proof |
| --- | --- | --- |
| R1 | A tag `v0.1.0` builds and publishes everything in §1 from CI only, never from a laptop | the release workflow; a dry run (`workflow_dispatch`, `dry_run: true`) green before tagging |
| R2 | Every artifact is signed and verifiable with one documented command | `cosign verify-blob` / `cosign verify` / `gh attestation verify` in the release notes |
| R3 | `.deb` installs, starts and answers on Debian 12 and Ubuntu 24.04 (amd64 in CI; arm64/armhf via QEMU) | CI install test |
| R4 | Docker image runs as non-root, healthy, multi-arch, < 5 MB | CI smoke test + `docker manifest inspect` |
| R5 | `cargo install kestrel-mqtt` works from crates.io | after publishing, in a clean container |
| R6 | A new user can go from the README to a working secure pub/sub in < 5 minutes, on Linux and macOS | getting-started guide followed by hand |
| R7 | docs/04 §5 checklist: every item ticked or explicitly deferred with a reason | the checklist in the release notes |

## 3. Work split

| Step | Who | What |
| --- | --- | --- |
| 0 | you | commit the Phase 6 fix round |
| 1 | me | **contract:** crate renames (`kestrel-cli` → `kestrel-mqtt`, `kestrel-mqtt` → `kestrel-session`), crates.io metadata (description, readme, keywords, categories, `rust-version`), version **0.1.0**, `publish = false` where needed, this plan's ADRs. You commit it |
| 2a | Writer A | polish (2) and (3) in the client and CLI |
| 2b | Writer B | polish (1) in the broker; **`release.yml`**: musl cross builds with `cargo auditable`, tarballs, `.deb` via `cargo-deb` + install tests, multi-arch Docker to GHCR, `SHA256SUMS`, SBOM, cosign keyless + attestations, GitHub Release with the changelog section, crates.io Trusted Publishing in dependency order; a `dry_run` input that builds everything and publishes nothing |
| 2c | me (meanwhile) | `CHANGELOG.md`, user guides (`docs/guide/`: getting started, configuration, security, deployment: systemd, Docker, `.deb`), README for 0.1.0 (TLS quick start, install channels, verification), `SECURITY.md` support period, polish (4) |
| 3 | me | merge, full test run, then you push the branch and run the release workflow as a **dry run** on GitHub |
| 4 | 1 reviewer | release review: workflow permissions and supply chain, docs accuracy (every command in the guides run for real) |
| 5 | writer(s) | one fix round, critical/major only |
| 6 | me + you | history rewrite (backup, show, force-push on your go), then **you** tag `v0.1.0` and push the tag |
| 7 | me | post-release checks: R2–R5 against the published artifacts |

**Your one-time setup before step 6** (ADR-070). Do these once, before
pushing the tag `v0.1.0`:

1. **Dry run first.** On GitHub: Actions › Release › Run workflow, on the
   release branch, with `dry_run` ticked (the default). It must be green. It
   publishes nothing; the would-be release files are in the run's
   `release-dry-run` artifact.
2. **crates.io: claim the names.** Trusted Publishing can only be configured
   on a crate that already exists, and the real 0.1.0 must come from CI
   (R1). So publish a **placeholder** `0.0.0` of each name from your laptop,
   once:
   - log in at crates.io with GitHub, verify your e-mail, and create an API
     token with the "publish-new" scope;
   - for each of `kestrel-topic`, `kestrel-codec`, `kestrel-core`,
     `kestrel-session`, `kestrel-broker`, `kestrel-client`, `kestrel-mqtt`:
     `cargo new --lib <name>`, then set `version = "0.0.0"`, `description =
     "Placeholder: the real crate is published from CI"`, `license =
     "Apache-2.0"` and `repository = "https://github.com/mtilocca/kestrel-mqtt"`
     in its Cargo.toml, and run `cargo publish` in that directory;
   - then `cargo yank --version 0.0.0 <name>` for each, and **revoke the
     token**.
3. **crates.io: Trusted Publishing.** For each of the seven crates: crate
   page › Settings › Trusted Publishing › Add › GitHub, with owner
   `mtilocca`, repository `kestrel-mqtt`, workflow `release.yml`, and the
   environment left empty.
4. **Protect the tags** (recommended). Repository › Settings › Rules ›
   Rulesets: a tag ruleset for `v*` that only you may create, and that
   can't be deleted or moved.
5. **Push the tag.** `git tag -s v0.1.0` (or `-a`), then `git push origin
   v0.1.0`. The workflow publishes everything.
6. **GHCR: make the image public** (after the first run). The first push
   creates `ghcr.io/mtilocca/kestrel-mqtt` as a **private** package. Go to
   github.com › your profile › Packages › kestrel-mqtt › Package settings
   and set Visibility to Public. The image's
   `org.opencontainers.image.source` label links it to the repository.

## 4. Not in 0.1.0

APT repository (attach `.deb` to the release only), Docker Hub, Windows or
macOS packages (macOS users build from source or use Docker), `$SYS` topics,
metrics, persistence, the embedded SDK release, the DDS bridge.
