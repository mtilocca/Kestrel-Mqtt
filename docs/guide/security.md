# Security

Kestrel is secure by default: TLS only, login required, access denied unless a
rule allows it. This page takes you from the development credentials to a
production setup, and shows how to verify what you downloaded. The design
and threat model are in [docs/04-security.md](../04-security.md).

## Production checklist

- [ ] Your own server certificate and key (`[tls] cert_file`, `key_file`), key file mode `0600` (or `0640` owned by `root:kestrel`).
- [ ] A password file with one user per device or application (`kestrel admin passwd`), or client certificates (mTLS).
- [ ] ACL roles that give each user only its own topics (`%u`).
- [ ] No `allow_insecure_plain`, `allow_insecure_anonymous` or `allow_insecure_dev_credentials`.
- [ ] `listener.bind` on the interface your devices use, and a firewall for everything else.
- [ ] Limits sized for your device (`kestrel broker check-config` shows the memory total).
- [ ] Run as the unprivileged `kestrel` user with the shipped systemd unit (the `.deb` does this).
- [ ] Logs collected (journald, or `docker logs`); failed logins and refused publishes appear there.

## 1. Your own certificate

Use a certificate from your organisation's CA, or make a small private CA
for your devices. With OpenSSL:

```sh
mkdir -p ca && cd ca
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj "/CN=My Devices CA" -keyout ca-key.pem -out ca.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=gateway.local" -keyout server-key.pem -out server.csr
printf 'subjectAltName=DNS:gateway.local,IP:192.168.1.10\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -days 825 -extfile ext.cnf -out server.pem
chmod 600 server-key.pem
```

Put the names and addresses your clients use in `subjectAltName`. Keep
`ca-key.pem` offline; devices only need `ca.pem`. Then:

```toml
[tls]
cert_file = "/etc/kestrel/server.pem"
key_file  = "/etc/kestrel/server-key.pem"
min_version = "1.2"          # or "1.3" if every client supports it
```

Kestrel refuses to start if the key file is readable by others, and if the
certificate has expired.

## 2. Users and passwords

```sh
sudo kestrel admin passwd add sensor-7 -f /etc/kestrel/passwd
printf '%s\n' "$PASSWORD" | sudo kestrel admin passwd add grafana --password-stdin -f /etc/kestrel/passwd
sudo kestrel admin passwd list -f /etc/kestrel/passwd
sudo kestrel admin passwd delete sensor-7 -f /etc/kestrel/passwd
sudo systemctl reload kestrel
```

```toml
[auth]
password_file = "/etc/kestrel/passwd"
```

`add` asks for the password twice (or reads one line with
`--password-stdin`); `reload` is the same as `kill -HUP <pid>`. The file holds Argon2id hashes (OWASP parameters: 19 MiB, 2 passes), never
passwords. `kestrel admin passwd` keeps the file's owner and permissions.
Password checks run off the network threads, at most
`auth.max_concurrent_hashes` at a time (default 1, about 19 MiB each).
Repeated failures for the same user or from the same address are throttled
(CONNACK `0x86`, like a wrong password); one mistake never locks out other
users.

## 3. Access control

Give every user a role that only covers its own topics. See
[configuration.md](configuration.md#access-control) for the syntax. Test a
rule from the command line:

```sh
kestrel pub -H gateway.local --cafile ca.pem -u sensor-7 -P '…' -t devices/sensor-8/telemetry -m x -q 1
```

A refused QoS 1 publish exits non-zero with `0x87 Not authorized`, and the
broker logs the user and the topic.

## 4. Client certificates (mTLS)

```toml
[tls]
client_auth = "required"            # or "optional": certificate or password
client_ca_file = "/etc/kestrel/clients-ca.pem"
crl_files = ["/etc/kestrel/clients.crl"]
identity = "cn"                     # or "san_dns", "san_uri": becomes the user name for the ACL
require_identity_matches_client_id = true
```

The certificate's identity becomes the user name the ACL rules see.
Revoked certificates are refused once the CRL lists them (reload with
SIGHUP after updating the file). With `require_identity_matches_client_id`,
a device can only connect with the client id written in its certificate.

## 5. Things that are insecure on purpose

| Setting | When it's acceptable |
| --- | --- |
| `[listener.plain]` with `allow_insecure_plain = true` | a test lab, or a loopback-only port for a local legacy component |
| `auth.allow_insecure_anonymous = true` | tests; give anonymous clients a narrow role in `acl.anonymous_roles` |
| `tls.allow_insecure_dev_credentials = true` | the development certificate on a non-loopback address (the Docker image does this so `docker run` works; use your own certificate in production) |

Each one logs a warning at every start.

## Verifying a download

Every release file is listed in `SHA256SUMS`, which is signed with
[cosign](https://docs.sigstore.dev/) (version 3 or newer: older
versions can't read the signature bundle format) by the release workflow itself (no
private key exists anywhere). Each file also has a GitHub build-provenance
attestation.

First, check that `SHA256SUMS` was signed by this repository's release
workflow:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/mtilocca/kestrel-mqtt/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then that your downloads match it (on macOS: `shasum -a 256 --ignore-missing -c SHA256SUMS`):

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

Or, with the GitHub CLI, check one file's build provenance:

```sh
gh attestation verify kestrel_0.1.0-1_arm64.deb --repo mtilocca/kestrel-mqtt
```

And the Docker image:

```sh
cosign verify ghcr.io/mtilocca/kestrel-mqtt:0.1.0 \
  --certificate-identity-regexp '^https://github\.com/mtilocca/kestrel-mqtt/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Each release also ships a CycloneDX SBOM, and the binaries embed their
dependency list (`cargo auditable`), so `cargo audit bin kestrel` can check
an installed binary against the RustSec advisory database.

## Reporting a vulnerability

Please don't open a public issue: see [SECURITY.md](../../SECURITY.md).
