# 06 — CLI Design

One multi-call binary, `kestrel`, keeps flash usage low (shared code, one
TLS stack) and gives a consistent UX. Cargo features let production images drop
subcommands they don't need.

```toml
[features]
default = ["broker", "client", "admin"]
broker  = []
client  = []         # pub / sub
admin   = []
bench   = ["client", "dep:hdrhistogram"]
prometheus = ["broker"]
websocket  = ["broker", "dep:tokio-tungstenite"]
```

## Command tree

```
kestrel
├── broker            Run the broker daemon
│   ├── run           (default) --config <path>
│   ├── check-config  Validate config and exit (CI-friendly)
│   └── version       Build info: version, git hash, features, TLS provider
├── pub               Publish messages
├── sub               Subscribe and print messages
├── admin             Manage a running broker (over MQTT $CONTROL — see Q2)
│   ├── clients list | kick <id>
│   ├── users   list | add | remove | passwd | roles
│   ├── acl     show | test <user> <read|write> <topic>
│   ├── reload
│   └── stats
├── passwd            Offline password-file editing (no broker needed)
│   ├── add <user> | remove <user> | verify <user>
├── bench             Load generation & latency measurement
└── completions       Generate shell completions (bash/zsh/fish)
```

## Shared connection flags (`pub`, `sub`, `admin`, `bench`)

| Flag | Default | Notes |
|------|---------|-------|
| `-H, --host` | `localhost` | |
| `-p, --port` | `8883` | |
| `--tls / --no-tls` | `--tls` | `--no-tls` prints a warning |
| `--cafile <pem>` | | CA to verify the broker |
| `--cert <pem> --key <pem>` | | mTLS client identity |
| `--insecure` | off | Skip server verification (loud warning, dev only) |
| `-u, --username` | | |
| `-P, --password` | | Discouraged; prefer `--password-file` or `KESTREL_PASSWORD` env, or prompt |
| `-i, --client-id` | random | |
| `-k, --keepalive` | 60 | seconds |
| `--session-expiry` | 0 | seconds |
| `-v / -q` | | Verbosity |
| `--profile <name>` | | Load defaults from `~/.config/kestrel/cli.toml` |

## `kestrel pub`

```
kestrel pub -t sensors/temp -m '21.5' -q 1
kestrel pub -t sensors/temp -f reading.json --content-type application/json
echo '{"t":21}' | kestrel pub -t sensors/temp --stdin-line   # one message per line
kestrel pub -t cmd/reboot -m '' -r                           # retained / clear retained
kestrel pub -t req/x -m ping --response-topic resp/me --correlation-data abc --wait-response 5s
```
Flags: `-t`, `-m`, `-f`, `--stdin`, `--stdin-line`, `-q 0|1|2`, `-r`,
`--expiry <s>`, `--user-prop k=v` (repeatable), `--content-type`,
`--response-topic`, `--correlation-data`, `--topic-alias`, `--count N`,
`--interval 100ms`.

## `kestrel sub`

```
kestrel sub -t 'sensors/#' -q 1
kestrel sub -t 'sensors/#' --format json          # one JSON object per line (jq-friendly)
kestrel sub -t '$share/workers/jobs/#' -C 10       # exit after 10 messages
kestrel sub -t a/b --no-local --retain-handling 2
```
Output formats: `text` (default: `topic payload`), `json` (topic, qos, retain,
properties, payload as UTF-8 or base64), `raw` (payload only, for piping),
`verbose` (all properties). Exit codes: 0 OK, 1 connect error, 2 auth error,
3 subscription rejected.

## `kestrel admin`

```
kestrel admin --profile gw1 clients list
kestrel admin users add alice --role dashboard        # prompts for password
kestrel admin acl test sensor-01 write devices/sensor-01/telemetry/temp
kestrel admin reload
kestrel admin stats --watch 2s
```
Requires an identity with the `admin` role; refuses to run over a non-TLS
connection unless `--no-tls --i-know` (dev only).

## `kestrel bench`

```
kestrel bench --publishers 50 --subscribers 50 --topic 'bench/{id}' \
              --qos 1 --payload 256 --rate 2000 --duration 60s --out results.json
```
Reports: connect time, msgs/s in/out, p50/p90/p99/p999/max latency (timestamp
embedded in payload), errors, broker RSS (from `$SYS` if permitted).

## Broker config <a name="broker-config"></a>

`/etc/kestrel/kestrel.toml`:

```toml
[server]
max_connections = 1000
connect_timeout = "10s"
runtime = "multi_thread"     # or "current_thread"
worker_threads = 2

[[listener]]
name = "tls"
bind = "0.0.0.0:8883"
tls = { cert = "/etc/kestrel/server.crt", key = "/etc/kestrel/server.key",
        client_ca = "/etc/kestrel/ca.crt", client_auth = "optional",
        identity_from = "san_uri", crl = "/etc/kestrel/ca.crl", min_version = "1.2" }

# [[listener]]
# name = "plain-local"
# bind = "127.0.0.1:1883"
# allow_insecure_plain = true

[limits]
max_packet_size = "256KiB"
receive_maximum = 32
max_queued_messages = 1000
max_subscriptions_per_client = 100
max_topic_levels = 16
max_session_expiry = "1d"
retained_max_messages = 10000
retained_max_bytes = "32MiB"
conn_rate_per_ip = "10/s"

[auth]
allow_anonymous = false
password_file = "/etc/kestrel/passwd"
argon2 = { m_kib = 19456, t = 2, p = 1 }

[acl]
file = "/etc/kestrel/acl.toml"

[log]
format = "compact"   # or "json"
level = "info"
target = "stdout"    # Q11: journald | syslog | file
```
