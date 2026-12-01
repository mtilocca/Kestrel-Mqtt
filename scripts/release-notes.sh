#!/usr/bin/env bash
# Prints the GitHub Release notes for VERSION (ADR-070): the CHANGELOG.md
# section `## [VERSION]` (up to the next `## [`), then how to verify the
# downloads. Fails if the section is missing or empty.
#
#   scripts/release-notes.sh 0.1.0 > notes.md
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:?usage: release-notes.sh VERSION}"
REPO="mtilocca/kestrel-mqtt"
TAG="v$VERSION"
IDENTITY="https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG"
ISSUER="https://token.actions.githubusercontent.com"

[ -f CHANGELOG.md ] || { echo "release-notes: CHANGELOG.md not found" >&2; exit 1; }
# `index($0, h) == 1`: the line starts with the heading, matched as plain
# text ("[" and "." are not regex metacharacters here).
section="$(awk -v h="## [$VERSION]" '
  index($0, h) == 1 { found = 1; next }
  found && index($0, "## [") == 1 { exit }
  found { print }
' CHANGELOG.md)"
if [ -z "$(printf '%s' "$section" | tr -d '[:space:]')" ]; then
  echo "release-notes: no \"## [$VERSION]\" section in CHANGELOG.md" >&2
  exit 1
fi

case "$VERSION" in
  0.*) printf '> **0.x: preview.** Kestrel is usable and secure by default, but configuration and APIs may still change before 1.0.\n\n' ;;
esac
printf '%s\n' "$section"
cat <<EOF

## Downloads

| File | What |
| --- | --- |
| \`kestrel-$VERSION-<target>.tar.gz\` | static binary (x86_64, aarch64, armv7 musl), example config, systemd unit |
| \`kestrel_$VERSION-1_<arch>.deb\` | Debian/Ubuntu package (amd64, arm64, armhf) |
| \`kestrel-$VERSION.cdx.json\` | CycloneDX SBOM |
| \`SHA256SUMS\`, \`SHA256SUMS.sigstore.json\` | checksums and their keyless signature |
| \`ghcr.io/$REPO:$VERSION\` | Docker image (linux/amd64, arm64, arm/v7) |

## Verify

Every file was built by GitHub Actions from tag \`$TAG\`, never on a laptop,
and signed with Sigstore (no long-lived key exists).

\`\`\`sh
# 1. The checksums file is signed by this repository's release workflow:
cosign verify-blob SHA256SUMS \\
  --bundle SHA256SUMS.sigstore.json \\
  --certificate-identity '$IDENTITY' \\
  --certificate-oidc-issuer '$ISSUER'

# 2. Your download matches it:
sha256sum --check --ignore-missing SHA256SUMS

# 3. Build provenance (which workflow, commit and runner built it):
gh attestation verify kestrel-$VERSION-x86_64-unknown-linux-musl.tar.gz --repo $REPO

# The Docker image:
cosign verify ghcr.io/$REPO:$VERSION \\
  --certificate-identity '$IDENTITY' \\
  --certificate-oidc-issuer '$ISSUER'
gh attestation verify oci://ghcr.io/$REPO:$VERSION --repo $REPO
\`\`\`

The binaries are built with \`cargo auditable\`: \`cargo audit bin kestrel\`
checks the exact dependency versions inside them against RustSec.
EOF
