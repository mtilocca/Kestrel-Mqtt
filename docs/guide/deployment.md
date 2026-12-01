# Deployment

Running Kestrel as a service on a gateway: the `.deb` package with systemd,
a static binary with systemd, or Docker. Set up certificates, users and ACLs
first ([security.md](security.md)).

## Debian, Ubuntu, Raspberry Pi OS (`.deb`)

```sh
sudo apt install ./kestrel_0.1.0-1_arm64.deb
```

The package installs:

| Path | What |
| --- | --- |
| `/usr/bin/kestrel` | the broker and tools (static binary) |
| `/etc/kestrel/kestrel.toml` | the configuration, every setting documented; your changes survive upgrades |
| `kestrel.service` | the hardened systemd unit (enabled, **not started**: configure first) |
| `/var/lib/kestrel` | state: development credentials until you configure your own |
| user `kestrel` | the unprivileged user the service runs as |

Then edit `/etc/kestrel/kestrel.toml` and:

```sh
sudo kestrel broker check-config
sudo systemctl start kestrel
systemctl status kestrel
journalctl -u kestrel -f
sudo systemctl reload kestrel
```

`check-config` reads `/etc/kestrel/kestrel.toml`, `journalctl` follows the
logs, and `reload` applies changed certificates, users or ACLs without a
restart. The service is enabled at install but not started, so nothing listens until
you've configured it (and even then, the default is loopback only).

## Static binary with systemd

On any Linux with systemd (Yocto, Buildroot, Alpine with OpenRC differs):

```sh
tar xzf kestrel-0.1.0-aarch64-unknown-linux-musl.tar.gz
cd kestrel-0.1.0-aarch64-unknown-linux-musl
sudo install -m 0755 kestrel /usr/bin/kestrel
sudo install -d -m 0755 /etc/kestrel
sudo install -m 0644 kestrel.toml /etc/kestrel/kestrel.toml
sudo install -m 0644 kestrel.service /etc/systemd/system/kestrel.service
sudo install -m 0644 kestrel-sysusers.conf /usr/lib/sysusers.d/kestrel.conf
sudo systemd-sysusers
sudo systemctl daemon-reload
sudo systemctl enable --now kestrel
```

`systemd-sysusers` creates the `kestrel` user from the sysusers file. The
unit runs Kestrel as `kestrel` with a read-only system, no privileges,
no access to home directories, a private `/tmp`, a memory cap, and
`StateDirectory=kestrel` (`/var/lib/kestrel`). A key or password file must
be `0600` owned by `kestrel`, or `0640` owned by `root:kestrel`.

## Docker

```sh
docker run -d --name kestrel \
  -p 127.0.0.1:8883:8883 \
  -v kestrel-state:/var/lib/kestrel \
  ghcr.io/mtilocca/kestrel-mqtt:0.1.0
```

- The image is a few MB (`scratch` base, static binary, non-root user 10001)
  for `linux/amd64`, `linux/arm64` and `linux/arm/v7`.
- Without your own certificate it uses development credentials in the
  volume; read the admin password with
  `docker run --rm -v kestrel-state:/s busybox cat /s/admin-password`.
- For production, mount your configuration, certificate, key and password
  file read-only:

```sh
docker run -d --name kestrel -p 8883:8883 \
  -v kestrel-state:/var/lib/kestrel \
  -v /etc/kestrel:/etc/kestrel:ro \
  ghcr.io/mtilocca/kestrel-mqtt:0.1.0 broker --config /etc/kestrel/kestrel.toml
```

- Behind Docker's port publishing all clients may appear to come from one
  address. Raise the per-address limits:
  `-e KESTREL_MAX_CONNECTIONS_PER_IP=1000 -e KESTREL_MAX_CONNECTION_RATE_PER_IP=500/10s`.
- `docker stop` sends SIGTERM: clients are told "server shutting down" and
  the container exits 0. The image has a health check (`kestrel health`).

## Sizing for a small device

Kestrel's defaults allow 1,000 connections and up to about 200 MiB of
buffers. An idle broker uses a few MB, and about 13 KB per idle connection.
On a 256 MB device with fewer clients, lower the limits:

```toml
[limits]
max_connections = 200

[memory]
memory_target = "96MiB"
outbox_budget = "8MiB"
session_queue_budget = "8MiB"
subscription_budget = "16MiB"
```

`kestrel broker check-config` shows the new total.

## Upgrading

Install the new package or binary and restart. Release notes list any
configuration change; while the version is `0.x`, read them before
upgrading. Sessions and retained messages are kept in memory, so a restart
drops them (persistence is planned).
