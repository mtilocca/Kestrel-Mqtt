# Configuration

Kestrel runs with safe defaults and no configuration file. To change
anything, write a TOML file. [`dist/kestrel.toml`](../../dist/kestrel.toml)
lists **every** setting with its default and an explanation; this page covers
how configuration works and the settings most people change.

## Where settings come from

Highest wins:

1. command-line flags (`kestrel broker --bind …`, `--log-level`, `--log-format`, `-v`);
2. environment variables (`KESTREL_*`, below);
3. the configuration file;
4. built-in defaults.

The file is `--config <path>` (or `-c`), else `$KESTREL_CONFIG`, else
`/etc/kestrel/kestrel.toml` if it exists, else none.

## Check before you start

```sh
kestrel broker check-config -c kestrel.toml
```

It prints the **effective** configuration (your file plus defaults), the
users and ACL counts, and the total of the memory budgets. A mistake is
reported with its line and column, and the exit code is 2:

```text
kestrel: configuration error: kestrel.toml:7:1: unknown field `max_conections`, expected one of …
```

Values that would make memory unbounded (a budget or a limit of 0, an
"unlimited" setting) are refused too.

## Values

| Kind | Examples |
| --- | --- |
| Sizes | `"256KiB"`, `"32MiB"`, `"1GiB"`, or a number of bytes |
| Durations | `"500ms"`, `"10s"`, `"5m"`, `"1h"`, `"1d"` |
| Rates | `"50/10s"` (50 per 10 seconds) |
| Addresses | `"127.0.0.1:8883"`, `"0.0.0.0:8883"`, `"[::1]:8883"` |

## Environment variables

| Variable | Setting |
| --- | --- |
| `KESTREL_CONFIG` | path of the configuration file |
| `KESTREL_BIND` | `listener.bind` (the TLS listener), e.g. `0.0.0.0:8883` |
| `KESTREL_STATE_DIR` | `state_dir`: where development credentials live |
| `KESTREL_LOG` | `log.level`: `error`, `warn`, `info`, `debug`, `trace` |
| `KESTREL_LOG_FORMAT` | `log.format`: `text` or `json` |
| `KESTREL_WORKER_THREADS` | `runtime.worker_threads` (0 = one per CPU core, 1 = single-threaded) |
| `KESTREL_MAX_CONNECTIONS` | `limits.max_connections` |
| `KESTREL_MAX_CONNECTIONS_PER_IP` | `limits.max_connections_per_ip` |
| `KESTREL_MAX_CONNECTION_RATE_PER_IP` | `limits.max_connection_rate_per_ip`, e.g. `200/10s` |

The last two matter behind Docker port publishing or NAT, where many clients
share one address.

## The sections

| Section | What it controls |
| --- | --- |
| top level `state_dir` | development credentials (default `/var/lib/kestrel`, `$STATE_DIRECTORY` under systemd, else `~/.local/state/kestrel`) |
| `[listener]` | `bind`: the TLS listener (default `127.0.0.1:8883`) |
| `[listener.plain]` | an optional plain-TCP listener; needs `allow_insecure_plain = true` |
| `[tls]` | certificate and key, minimum TLS version, client certificates (mTLS), CRLs, certificate identity |
| `[auth]` | password file, anonymous access, password-check concurrency, failed-login backoff |
| `[acl]` | roles, users, rules: [access control](#access-control) |
| `[limits]` | connections, rates, packet and topic sizes, keep-alive, timeouts |
| `[memory]` | broker-wide byte budgets and the `memory_target` warning |
| `[outbox]`, `[sessions]`, `[retained]`, `[wills]` | per-client queues, persistent sessions, retained store, pending Wills |
| `[log]` | level and format (text or JSON on stderr) |
| `[runtime]` | worker threads, shutdown grace period |

## Access control

Deny by default: a user may do only what one of its roles allows.

```toml
[[acl.role]]
name = "sensor"
rules = [
  { allow = "write", topic = "devices/%u/telemetry/#" },   # %u = the user name
  { allow = "read",  topic = "devices/%u/cmd/#" },
]

[[acl.role]]
name = "dashboard"
rules = [
  { allow = "read", topic = "devices/+/telemetry/#" },
  { deny = true,   topic = "devices/+/telemetry/private/#" },
]

[[acl.user]]
name = "sensor-7"
roles = ["sensor"]

[[acl.user]]
name = "grafana"
roles = ["dashboard"]

[[acl.user]]
name = "ops"
roles = ["admin"]          # built in: everything, $SYS included
```

- `allow` is `read` (subscribe and receive), `write` (publish, Wills
  included) or `readwrite`; `deny = true` wins over any allow.
- Patterns use `+` and `#`; `%u` is the user name and `%c` the client id. A
  value containing `/`, `+`, `#` or starting with `$` never matches, so a
  user can't escape its own level. Prefer `%u`: with passwords the client
  chooses its client id.
- `+` and `#` never match topics starting with `$`; `$SYS/…` needs an
  explicit rule (or the `admin` role).
- A subscription must fit inside an allowed `read` pattern. A deny that only
  overlaps it doesn't refuse the subscription; the denied messages are just
  never delivered.
- Rules are checked again at every delivery, so after a change (and a
  reload) stored and queued messages follow the new rules.
- No user name is special: a user called `admin` gets nothing unless a rule
  gives it the role.

## Reloading

`kill -HUP <pid>` (or `systemctl reload kestrel`) re-reads the file and
reloads **certificates, CRLs, the password file and the ACL** without
dropping connections. Everything is checked first; if anything is wrong, the
old configuration stays in use and the error is logged. Listener addresses,
limits, budgets and `[auth]` settings need a restart.

## Memory

At startup (and in `check-config`) Kestrel prints the sum of its memory
budgets: the most it can use, not what it uses (an idle broker needs a few
MB). The defaults add up to about 200 MiB for 1,000 connections. On a smaller
device, lower `limits.max_connections` and the `[memory]` budgets until the
total fits; `memory.memory_target` makes Kestrel warn when it doesn't.
