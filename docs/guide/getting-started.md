# Getting started

From nothing to a secure broker with a publisher and a subscriber, in about
five minutes. Everything here runs on one machine; [deployment.md](deployment.md)
covers gateways and servers.

## 1. Install

Pick one:

| How | Command |
| --- | --- |
| Debian / Ubuntu / Raspberry Pi OS (`.deb`) | download `kestrel_0.1.0-1_<arch>.deb` from the [releases page](https://github.com/mtilocca/kestrel-mqtt/releases), then `sudo apt install ./kestrel_0.1.0-1_<arch>.deb` |
| Any Linux (static binary) | download `kestrel-0.1.0-<target>.tar.gz`, then `tar xzf kestrel-0.1.0-*.tar.gz` and put `kestrel` on your `PATH` |
| Docker | `docker pull ghcr.io/mtilocca/kestrel-mqtt:0.1.0` (see [deployment.md](deployment.md#docker)) |
| Rust toolchain (Linux, macOS) | `cargo install kestrel-mqtt` |
| From source | `git clone https://github.com/mtilocca/kestrel-mqtt.git`, then `cd kestrel-mqtt` and `cargo build --release -p kestrel-mqtt` (binary in `target/release/kestrel`) |

`<arch>` is `amd64`, `arm64` or `armhf`; `<target>` is
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` or
`armv7-unknown-linux-musleabihf`. To check that a download really comes from
this project, see [security.md](security.md#verifying-a-download).

Check it works:

```sh
kestrel --version
```

## 2. Start the broker

Open a terminal:

```sh
kestrel broker
```

With no configuration, Kestrel starts **securely anyway**: TLS on
`127.0.0.1:8883` (this machine only), login required, access denied by
default. On this first run it creates *development credentials* in its state
directory (`~/.local/state/kestrel`, or `/var/lib/kestrel` for a system
service) and logs where they are:

- `dev-ca.pem`: a small certificate authority that only vouches for
  `localhost`;
- a server certificate for `localhost`, signed by it;
- `passwd` with one user, `admin`, and its random password in
  `admin-password` (readable only by you).

They're fine for trying Kestrel on your machine; [security.md](security.md)
shows how to use your own certificates and users.

## 3. Subscribe and publish

In a **second** terminal:

```sh
kestrel sub -t 'demo/#' -v
```

In a **third** terminal:

```sh
kestrel pub -t demo/hello -m 'Hello, Kestrel'
```

The subscriber prints `demo/hello Hello, Kestrel`. On the same machine, the
`kestrel` tools find the development CA and the `admin` password by
themselves; they only send that password to a broker whose certificate the
development CA signed.

> [!TIP]
> If you paste commands with a `# comment` at the end into zsh (the default
> shell on macOS), zsh passes the comment to the command as extra words.
> Paste commands without comments, or run `setopt interactivecomments` first.

## 4. Use any MQTT 5 client

Kestrel speaks standard MQTT 5 over TLS. With Mosquitto's clients:

```sh
mosquitto_sub -V mqttv5 -h localhost -p 8883 \
  --cafile ~/.local/state/kestrel/dev-ca.pem \
  -u admin -P "$(cat ~/.local/state/kestrel/admin-password)" \
  -t 'demo/#' -v
```

Note `-V mqttv5`: Kestrel accepts MQTT 5 only. Python (Paho), Node
(MQTT.js), Go, C and Rust clients work the same way: give them the CA file,
the username and the password.

## 5. Stop it

Press Ctrl-C in the broker's terminal. Connected clients are told "server
shutting down" and the broker exits cleanly.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `no development credentials found …: start kestrel broker first` | the broker hasn't run yet on this machine (it creates them), or it runs as another user (a system service keeps them in `/var/lib/kestrel`; pass `--cafile`, `-u`, `-P`) |
| `the server at localhost:8883 (…) is not using a certificate from …` | another program answers on port 8883, often another MQTT broker. Check with `lsof -i :8883`, stop it or run Kestrel on another port (`kestrel broker --bind 127.0.0.1:18883`, then `-p 18883` for the tools) |
| CONNACK `0x86` Bad user name or password | wrong password, or too many failed attempts in a row: wait a few seconds |
| CONNACK `0x87` Not authorized / SUBACK or PUBACK `0x87` | the user may not use that topic: see the `[acl]` section in [configuration.md](configuration.md#access-control) |
| `unsupported protocol version` | the client speaks MQTT 3.1.1: switch it to MQTT 5 (`-V mqttv5` for Mosquitto) |

Next: [configuration.md](configuration.md), [security.md](security.md),
[deployment.md](deployment.md).
