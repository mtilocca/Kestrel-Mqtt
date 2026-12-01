//! The broker's configuration file (`kestrel.toml`) and `KESTREL_*`
//! environment overrides (ADR-050).
//!
//! ```text
//!   built-in defaults ──► config file ──► KESTREL_* env ──► command-line flags
//!                         (lowest)                           (highest)
//! ```
//!
//! Three steps:
//!
//! 1. **Parse.** `serde` + `toml` turn the text into [`File`]: plain structs
//!    with `#[derive(Deserialize)]`. Every value is an `Option<Spanned<T>>`:
//!    `None` = not in the file (use the default), `Spanned` remembers *where*
//!    in the file the value was, so a validation error can point at it.
//!    `#[serde(deny_unknown_fields)]` turns a typo (`max_conections`) into an
//!    error instead of a silently ignored setting.
//! 2. **Validate.** Each value is checked against a range. Values that would
//!    make memory unbounded (0 / "unlimited" budgets, no keep-alive cap) are
//!    refused: on a 256 MB device "unlimited" is an outage waiting to happen
//!    (ADR-019/020).
//! 3. **Build** the library types: `kestrel_broker::BrokerConfig` (which
//!    holds the connection and router settings) plus logging and runtime
//!    settings that only the binary uses.
//!
//! The security sections (`state_dir`, `[listener.plain]`, `[tls]`,
//! `[auth]`, `[acl]`) are in the child module [`security`].

mod security;

pub use security::{SecuritySettings, parse_rate, render_rate};

use std::fmt;
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

use kestrel_broker::BrokerConfig;
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use toml::Spanned;

/// Rough memory one connection costs outside the shared budgets (task,
/// buffers, session bookkeeping), for the startup memory summary. Measured
/// at ~13–35 KB per idle connection in Phases 2–4; rounded up.
const PER_CONNECTION_ESTIMATE: u64 = 40 * 1024;

/// Default `memory.memory_target`: a 256 MB device less room for the OS
/// (ADR-054). The defaults stay under it; raising budgets past it warns.
/// 208 MiB since Phase 6: the ~183 MiB of ADR-054 plus one 19 MiB Argon2
/// password check (ADR-065).
const DEFAULT_MEMORY_TARGET: u64 = 208 * 1024 * 1024;

/// Longest `sessions.max_session_expiry`: one year. The MQTT value
/// 0xFFFFFFFF means "never expires", which would make stored sessions an
/// unbounded commitment (Phase 5 review, minor 6).
const MAX_SESSION_EXPIRY: Duration = Duration::from_secs(365 * 86_400);
/// Longest `wills.max_delay`: 30 days.
const MAX_WILL_DELAY: Duration = Duration::from_secs(30 * 86_400);

const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Human-friendly value types
// ---------------------------------------------------------------------------

/// A size in bytes: an integer, or a string with a binary unit, e.g.
/// `"256KiB"`, `"32MiB"`, `"1GiB"`, `"512"` / `"512B"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Size(pub u64);

/// A duration: an integer number of seconds, or a string such as `"500ms"`,
/// `"10s"`, `"5m"`, `"2h"`, `"1d"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dur(pub Duration);

impl Size {
    /// Parses `"256KiB"`-style text (also used for env variables).
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let split = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(split);
        let number: u64 = number
            .parse()
            .map_err(|_| format!("{text:?} is not a size (e.g. \"256KiB\", \"32MiB\")"))?;
        let factor = match unit.trim() {
            "" | "B" => 1,
            "KiB" => KIB,
            "MiB" => MIB,
            "GiB" => GIB,
            other => {
                return Err(format!(
                    "unknown size unit {other:?} (use B, KiB, MiB or GiB)"
                ));
            }
        };
        number
            .checked_mul(factor)
            .map(Size)
            .ok_or_else(|| format!("{text:?} is too large"))
    }
}

impl Dur {
    /// Parses `"10s"`-style text (also used for env variables).
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let split = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(split);
        let number: u64 = number
            .parse()
            .map_err(|_| format!("{text:?} is not a duration (e.g. \"10s\", \"5m\", \"1d\")"))?;
        let seconds = |factor: u64| {
            number
                .checked_mul(factor)
                .map(|s| Dur(Duration::from_secs(s)))
                .ok_or_else(|| format!("{text:?} is too long"))
        };
        match unit.trim() {
            "ms" => Ok(Dur(Duration::from_millis(number))),
            "" | "s" => seconds(1),
            "m" => seconds(60),
            "h" => seconds(3600),
            "d" => seconds(86_400),
            other => Err(format!(
                "unknown duration unit {other:?} (use ms, s, m, h or d)"
            )),
        }
    }
}

impl fmt::Display for Size {
    /// The largest unit that divides the value exactly: `262144` → `256KiB`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0;
        match n {
            0 => write!(f, "0"),
            _ if n.is_multiple_of(GIB) => write!(f, "{}GiB", n / GIB),
            _ if n.is_multiple_of(MIB) => write!(f, "{}MiB", n / MIB),
            _ if n.is_multiple_of(KIB) => write!(f, "{}KiB", n / KIB),
            _ => write!(f, "{n}B"),
        }
    }
}

/// Rounded down, for summaries: `301,006,848` -> `"287.0 MiB"`.
#[must_use]
pub fn human(bytes: u64) -> String {
    let (unit, name) = match bytes {
        b if b >= GIB => (GIB, "GiB"),
        b if b >= MIB => (MIB, "MiB"),
        b if b >= KIB => (KIB, "KiB"),
        _ => return format!("{bytes} B"),
    };
    let tenths = bytes.saturating_mul(10) / unit;
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

impl fmt::Display for Dur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        if d.subsec_millis() != 0 || (d.as_secs() == 0 && !d.is_zero()) {
            return write!(f, "{}ms", d.as_millis());
        }
        let s = d.as_secs();
        match s {
            0 => write!(f, "0s"),
            _ if s.is_multiple_of(86_400) => write!(f, "{}d", s / 86_400),
            _ if s.is_multiple_of(3600) => write!(f, "{}h", s / 3600),
            _ if s.is_multiple_of(60) => write!(f, "{}m", s / 60),
            _ => write!(f, "{s}s"),
        }
    }
}

/// A custom `Deserialize`: `#[derive]` can't know that `"256KiB"` means
/// 262,144. serde calls back into a [`Visitor`] with whatever type it found
/// in the file (integer or string), and the visitor turns it into ours.
impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SizeVisitor;
        impl Visitor<'_> for SizeVisitor {
            type Value = Size;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a size in bytes, or a string like \"256KiB\"")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Size, E> {
                Ok(Size(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Size, E> {
                u64::try_from(v)
                    .map(Size)
                    .map_err(|_| E::custom("a size can't be negative"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Size, E> {
                Size::parse(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(SizeVisitor)
    }
}

impl<'de> Deserialize<'de> for Dur {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DurVisitor;
        impl Visitor<'_> for DurVisitor {
            type Value = Dur;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("seconds, or a string like \"10s\", \"5m\", \"1d\"")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Dur, E> {
                Ok(Dur(Duration::from_secs(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Dur, E> {
                u64::try_from(v)
                    .map(|s| Dur(Duration::from_secs(s)))
                    .map_err(|_| E::custom("a duration can't be negative"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Dur, E> {
                Dur::parse(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(DurVisitor)
    }
}

/// Log verbosity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Only errors.
    Error,
    /// Errors and warnings.
    Warn,
    /// Normal operation (default).
    Info,
    /// Per-connection detail.
    Debug,
    /// Everything.
    Trace,
}

/// Log output format (Q11: always stderr).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// One human-readable line per event (default).
    Text,
    /// One JSON object per line, for log shippers.
    Json,
}

impl Level {
    /// Parses `info` etc. (env variables and flags).
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => Err(format!(
                "unknown log level {other:?} (error, warn, info, debug, trace)"
            )),
        }
    }

    /// One step more verbose (for each `-v`).
    #[must_use]
    pub fn more_verbose(self) -> Self {
        match self {
            Self::Error => Self::Warn,
            Self::Warn => Self::Info,
            Self::Info => Self::Debug,
            Self::Debug | Self::Trace => Self::Trace,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl Format {
    /// Parses `text` / `json`.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!("unknown log format {other:?} (text or json)")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

// ---------------------------------------------------------------------------
// The file layout (step 1: parse)
// ---------------------------------------------------------------------------

/// `Option<Spanned<T>>`: absent, or present with its position in the file.
type V<T> = Option<Spanned<T>>;

/// The whole file. Every table is optional (`#[serde(default)]`), so an
/// empty file is valid and means "all defaults".
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct File {
    /// Top-level key: where development credentials live (ADR-058).
    state_dir: V<String>,
    listener: ListenerSection,
    limits: LimitsSection,
    memory: MemorySection,
    outbox: OutboxSection,
    sessions: SessionsSection,
    retained: RetainedSection,
    wills: WillsSection,
    log: LogSection,
    runtime: RuntimeSection,
    tls: security::TlsSection,
    auth: security::AuthSection,
    acl: security::AclSection,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ListenerSection {
    bind: V<String>,
    /// `[listener.plain]`: a sub-table, so a nested `Option`.
    plain: Option<Spanned<security::PlainSection>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct LimitsSection {
    max_connections: V<u64>,
    max_connections_per_ip: V<u64>,
    max_handshaking: V<u64>,
    connect_timeout: V<Dur>,
    max_packet_size: V<Size>,
    small_packet_limit: V<Size>,
    receive_maximum: V<u64>,
    max_outbound_inflight: V<u64>,
    max_inflight_bytes: V<Size>,
    max_keep_alive: V<Dur>,
    min_keep_alive: V<Dur>,
    max_client_id_len: V<u64>,
    max_user_properties: V<u64>,
    max_topic_filters: V<u64>,
    max_topic_len: V<u64>,
    max_topic_levels: V<u64>,
    max_subscriptions_per_client: V<u64>,
    topic_alias_maximum: V<u64>,
    large_packet_timeout: V<Dur>,
    write_timeout: V<Dur>,
    slow_client_timeout: V<Dur>,
    inflight_stall_timeout: V<Dur>,
    max_connection_rate_per_ip: V<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct MemorySection {
    large_packet_budget: V<Size>,
    large_write_budget: V<Size>,
    inflight_budget: V<Size>,
    outbox_budget: V<Size>,
    session_queue_budget: V<Size>,
    subscription_budget: V<Size>,
    in_flight_publish_budget: V<Size>,
    memory_target: V<Size>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct OutboxSection {
    max_messages: V<u64>,
    max_bytes: V<Size>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct SessionsSection {
    max_persistent: V<u64>,
    max_session_expiry: V<Dur>,
    queue_max_messages: V<u64>,
    queue_max_bytes: V<Size>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[allow(
    clippy::struct_field_names,
    reason = "the field names are the keys in the file"
)]
struct RetainedSection {
    max_messages: V<u64>,
    max_bytes: V<Size>,
    max_scan: V<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct WillsSection {
    max_pending: V<u64>,
    max_delay: V<Dur>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct LogSection {
    level: V<Level>,
    format: V<Format>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RuntimeSection {
    worker_threads: V<u64>,
    shutdown_grace: V<Dur>,
    command_capacity: V<u64>,
}

// ---------------------------------------------------------------------------
// Errors with a position
// ---------------------------------------------------------------------------

/// A configuration problem: what's wrong, and where if we know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Where the bad value came from: a file path, `env KESTREL_BIND`, …
    pub source: String,
    /// `line:column` in the file (1-based), when known.
    pub position: Option<(usize, usize)>,
    /// What's wrong.
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.position {
            Some((line, column)) => write!(f, "{}:{line}:{column}: {}", self.source, self.message),
            None => write!(f, "{}: {}", self.source, self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// 1-based line and column of byte offset `offset` in `text`.
fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.rfind('\n').map_or(before.chars().count(), |nl| {
        before.get(nl + 1..).map_or(0, |s| s.chars().count())
    }) + 1;
    (line, column)
}

/// Everything validation needs to report an error.
struct Ctx<'a> {
    source: &'a str,
    text: &'a str,
}

impl Ctx<'_> {
    fn error(&self, span: Option<Range<usize>>, message: String) -> ConfigError {
        ConfigError {
            source: self.source.to_owned(),
            position: span.map(|s| line_col(self.text, s.start)),
            message,
        }
    }

    /// The value (or `default`), checked to be within `min..=max`.
    #[allow(
        clippy::ref_option,
        reason = "callers pass `&section.key` straight from the parsed file"
    )]
    fn range<T>(
        &self,
        key: &str,
        value: &V<T>,
        default: T,
        min: T,
        max: T,
    ) -> Result<T, ConfigError>
    where
        T: Copy + PartialOrd + fmt::Display,
    {
        let Some(spanned) = value else {
            return Ok(default);
        };
        let v = *spanned.get_ref();
        if v < min || v > max {
            return Err(self.error(
                Some(spanned.span()),
                format!("{key} = {v} is out of range: must be between {min} and {max}"),
            ));
        }
        Ok(v)
    }
}

// ---------------------------------------------------------------------------
// The validated result (step 3)
// ---------------------------------------------------------------------------

/// Logging settings (only the binary uses them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogSettings {
    /// Verbosity.
    pub level: Level,
    /// Output format.
    pub format: Format,
}

/// Runtime settings (only the binary uses them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeSettings {
    /// Worker threads; 0 = one per CPU core, 1 = single-threaded runtime.
    pub worker_threads: usize,
}

/// The validated configuration.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Everything the broker library needs.
    pub broker: BrokerConfig,
    /// Logging.
    pub log: LogSettings,
    /// Runtime.
    pub runtime: RuntimeSettings,
    /// Warn at startup if the memory budgets add up to more than this.
    pub memory_target: Option<u64>,
    /// Where the settings came from, for the startup log.
    pub source: String,
    /// TLS, authentication, ACL, development credentials (Phase 6).
    pub security: SecuritySettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            broker: BrokerConfig::default(),
            log: LogSettings {
                level: Level::Info,
                format: Format::Text,
            },
            runtime: RuntimeSettings { worker_threads: 0 },
            memory_target: Some(DEFAULT_MEMORY_TARGET),
            source: "built-in defaults".to_owned(),
            security: SecuritySettings::default(),
        }
    }
}

/// Converts a validated `u64` (always ≤ its max, which fits) to `usize`.
fn us(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// The same for `u32` / `u16` targets.
fn u32_of(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}
fn u16_of(v: u64) -> u16 {
    u16::try_from(v).unwrap_or(u16::MAX)
}
fn size_u64(v: usize) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

/// Parses and validates a config file's text. `source` names it in errors.
pub fn from_toml(source: &str, text: &str) -> Result<Settings, ConfigError> {
    // `toml::from_str` does step 1. Its errors already carry a span
    // (syntax errors, unknown keys, wrong types); we turn it into line:col.
    let file: File = toml::from_str(text).map_err(|err| ConfigError {
        source: source.to_owned(),
        position: err.span().map(|s| line_col(text, s.start)),
        message: err.message().trim().to_owned(),
    })?;
    validate(&Ctx { source, text }, &file)
}

/// Step 2 + 3: ranges, cross-checks, then the library types.
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "one flat list of keys reads better than splitting it up; \
              `c`/`r`/`l`/`m` are the connection, router, [limits], [memory]"
)]
fn validate(ctx: &Ctx<'_>, file: &File) -> Result<Settings, ConfigError> {
    let defaults = Settings::default();
    let mut broker = defaults.broker.clone();
    let c = &mut broker.connection;
    let r = &mut broker.router;
    let l = &file.limits;

    // [listener]
    if let Some(bind) = &file.listener.bind {
        broker.bind = bind.get_ref().parse().map_err(|_| {
            ctx.error(
                Some(bind.span()),
                format!(
                    "listener.bind = {:?} is not an address like \"127.0.0.1:1884\"",
                    bind.get_ref()
                ),
            )
        })?;
    }

    // [limits]
    let max_connections = ctx.range(
        "limits.max_connections",
        &l.max_connections,
        size_u64(broker.max_connections),
        1,
        100_000,
    )?;
    broker.max_connections = us(max_connections);
    broker.max_connections_per_ip = us(ctx.range(
        "limits.max_connections_per_ip",
        &l.max_connections_per_ip,
        size_u64(broker.max_connections_per_ip).min(max_connections),
        1,
        max_connections,
    )?);
    broker.max_handshaking = us(ctx.range(
        "limits.max_handshaking",
        &l.max_handshaking,
        size_u64(broker.max_handshaking),
        1,
        10_000,
    )?);
    c.connect_timeout = ctx
        .range(
            "limits.connect_timeout",
            &l.connect_timeout,
            Dur(c.connect_timeout),
            Dur(Duration::from_secs(1)),
            Dur(Duration::from_secs(300)),
        )?
        .0;
    // MQTT's largest possible packet is 268,435,455 bytes (256 MiB - 1).
    let max_packet = ctx.range(
        "limits.max_packet_size",
        &l.max_packet_size,
        Size(u64::from(c.max_packet_size.get())),
        Size(KIB),
        Size(268_435_455),
    )?;
    c.max_packet_size =
        core::num::NonZeroU32::new(u32_of(max_packet.0)).unwrap_or(c.max_packet_size);
    let small = ctx.range(
        "limits.small_packet_limit",
        &l.small_packet_limit,
        Size(u64::from(c.small_packet_limit.get()).min(max_packet.0)),
        Size(KIB),
        max_packet,
    )?;
    c.small_packet_limit =
        core::num::NonZeroU32::new(u32_of(small.0)).unwrap_or(c.small_packet_limit);
    let receive_maximum = ctx.range(
        "limits.receive_maximum",
        &l.receive_maximum,
        u64::from(c.receive_maximum.get()),
        1,
        65_535,
    )?;
    c.receive_maximum =
        core::num::NonZeroU16::new(u16_of(receive_maximum)).unwrap_or(c.receive_maximum);
    let outbound = ctx.range(
        "limits.max_outbound_inflight",
        &l.max_outbound_inflight,
        u64::from(c.max_outbound_inflight.get()),
        1,
        65_535,
    )?;
    c.max_outbound_inflight =
        core::num::NonZeroU16::new(u16_of(outbound)).unwrap_or(c.max_outbound_inflight);
    c.max_inflight_bytes = us(ctx
        .range(
            "limits.max_inflight_bytes",
            &l.max_inflight_bytes,
            Size(size_u64(c.max_inflight_bytes)),
            Size(KIB),
            Size(256 * MIB),
        )?
        .0);
    // No "unlimited" keep-alive: a vanished client must free its slot (ADR-019).
    let max_keep_alive = ctx.range(
        "limits.max_keep_alive",
        &l.max_keep_alive,
        Dur(Duration::from_secs(
            c.max_keep_alive.map_or(600, |k| u64::from(k.get())),
        )),
        Dur(Duration::from_secs(1)),
        Dur(Duration::from_secs(65_535)),
    )?;
    c.max_keep_alive = core::num::NonZeroU16::new(u16_of(max_keep_alive.0.as_secs()));
    let min_keep_alive = ctx.range(
        "limits.min_keep_alive",
        &l.min_keep_alive,
        Dur(Duration::from_secs(u64::from(c.min_keep_alive))),
        Dur(Duration::ZERO),
        max_keep_alive,
    )?;
    c.min_keep_alive = u16_of(min_keep_alive.0.as_secs());
    c.max_client_id_len = us(ctx.range(
        "limits.max_client_id_len",
        &l.max_client_id_len,
        size_u64(c.max_client_id_len),
        23,
        65_535,
    )?);
    c.max_user_properties = us(ctx.range(
        "limits.max_user_properties",
        &l.max_user_properties,
        size_u64(c.max_user_properties),
        0,
        1024,
    )?);
    c.max_topic_filters = us(ctx.range(
        "limits.max_topic_filters",
        &l.max_topic_filters,
        size_u64(c.max_topic_filters),
        1,
        1024,
    )?);
    c.max_topic_len = us(ctx.range(
        "limits.max_topic_len",
        &l.max_topic_len,
        size_u64(c.max_topic_len),
        1,
        65_535,
    )?);
    c.max_topic_levels = us(ctx.range(
        "limits.max_topic_levels",
        &l.max_topic_levels,
        size_u64(c.max_topic_levels),
        1,
        128,
    )?);
    r.max_subscriptions_per_client = us(ctx.range(
        "limits.max_subscriptions_per_client",
        &l.max_subscriptions_per_client,
        size_u64(r.max_subscriptions_per_client),
        1,
        100_000,
    )?);
    c.topic_alias_maximum = u16_of(ctx.range(
        "limits.topic_alias_maximum",
        &l.topic_alias_maximum,
        u64::from(c.topic_alias_maximum),
        0,
        1024,
    )?);
    let timeout = |key: &str, value: &V<Dur>, default: Duration, max: u64| {
        ctx.range(
            key,
            value,
            Dur(default),
            Dur(Duration::from_secs(1)),
            Dur(Duration::from_secs(max)),
        )
        .map(|d| d.0)
    };
    c.large_packet_timeout = timeout(
        "limits.large_packet_timeout",
        &l.large_packet_timeout,
        c.large_packet_timeout,
        600,
    )?;
    c.write_timeout = timeout(
        "limits.write_timeout",
        &l.write_timeout,
        c.write_timeout,
        600,
    )?;
    c.slow_client_timeout = timeout(
        "limits.slow_client_timeout",
        &l.slow_client_timeout,
        c.slow_client_timeout,
        600,
    )?;
    c.inflight_stall_timeout = timeout(
        "limits.inflight_stall_timeout",
        &l.inflight_stall_timeout,
        c.inflight_stall_timeout,
        3600,
    )?;

    // [memory]: budgets may not be 0 (= nothing allowed) nor absurdly large.
    let m = &file.memory;
    let budget = |key: &str, value: &V<Size>, default: usize| {
        ctx.range(
            key,
            value,
            Size(size_u64(default)),
            Size(64 * KIB),
            Size(4 * GIB),
        )
        .map(|s| us(s.0))
    };
    broker.large_packet_budget = budget(
        "memory.large_packet_budget",
        &m.large_packet_budget,
        broker.large_packet_budget,
    )?;
    broker.large_write_budget = budget(
        "memory.large_write_budget",
        &m.large_write_budget,
        broker.large_write_budget,
    )?;
    broker.inflight_budget = budget(
        "memory.inflight_budget",
        &m.inflight_budget,
        broker.inflight_budget,
    )?;
    let r = &mut broker.router;
    r.outbox_budget_bytes = budget(
        "memory.outbox_budget",
        &m.outbox_budget,
        r.outbox_budget_bytes,
    )?;
    r.session_queue_budget_bytes = budget(
        "memory.session_queue_budget",
        &m.session_queue_budget,
        r.session_queue_budget_bytes,
    )?;
    r.max_subscription_bytes = budget(
        "memory.subscription_budget",
        &m.subscription_budget,
        r.max_subscription_bytes,
    )?;
    r.max_in_flight_publish_bytes = budget(
        "memory.in_flight_publish_budget",
        &m.in_flight_publish_budget,
        r.max_in_flight_publish_bytes,
    )?;
    let memory_target = match &m.memory_target {
        None => Some(DEFAULT_MEMORY_TARGET),
        Some(_) => Some(
            ctx.range(
                "memory.memory_target",
                &m.memory_target,
                Size(0),
                Size(16 * MIB),
                Size(64 * GIB),
            )?
            .0,
        ),
    };

    // [outbox]
    r.outbox.max_messages = us(ctx.range(
        "outbox.max_messages",
        &file.outbox.max_messages,
        size_u64(r.outbox.max_messages),
        1,
        100_000,
    )?);
    r.outbox.max_bytes = us(ctx
        .range(
            "outbox.max_bytes",
            &file.outbox.max_bytes,
            Size(size_u64(r.outbox.max_bytes)),
            Size(4 * KIB),
            Size(GIB),
        )?
        .0);

    // [sessions]: 0 persistent sessions / 0 expiry are meaningful ("none").
    let s = &file.sessions;
    r.max_persistent_sessions = us(ctx.range(
        "sessions.max_persistent",
        &s.max_persistent,
        size_u64(r.max_persistent_sessions),
        0,
        1_000_000,
    )?);
    let expiry = ctx.range(
        "sessions.max_session_expiry",
        &s.max_session_expiry,
        Dur(Duration::from_secs(u64::from(r.max_session_expiry_secs))),
        Dur(Duration::ZERO),
        Dur(MAX_SESSION_EXPIRY),
    )?;
    let expiry_secs = u32_of(expiry.0.as_secs());
    r.max_session_expiry_secs = expiry_secs;
    broker.connection.max_session_expiry_secs = expiry_secs;
    let r = &mut broker.router;
    r.session_queue.max_messages = us(ctx.range(
        "sessions.queue_max_messages",
        &s.queue_max_messages,
        size_u64(r.session_queue.max_messages),
        1,
        100_000,
    )?);
    r.session_queue.max_bytes = us(ctx
        .range(
            "sessions.queue_max_bytes",
            &s.queue_max_bytes,
            Size(size_u64(r.session_queue.max_bytes)),
            Size(4 * KIB),
            Size(GIB),
        )?
        .0);

    // [retained]: 0 messages = retained messages refused (bounded, allowed).
    let rt = &file.retained;
    r.max_retained_messages = us(ctx.range(
        "retained.max_messages",
        &rt.max_messages,
        size_u64(r.max_retained_messages),
        0,
        1_000_000,
    )?);
    r.max_retained_bytes = us(ctx
        .range(
            "retained.max_bytes",
            &rt.max_bytes,
            Size(size_u64(r.max_retained_bytes)),
            Size(0),
            Size(4 * GIB),
        )?
        .0);
    r.max_retained_scan = us(ctx.range(
        "retained.max_scan",
        &rt.max_scan,
        size_u64(r.max_retained_scan),
        1,
        1_000_000,
    )?);

    // [wills]
    r.max_pending_wills = us(ctx.range(
        "wills.max_pending",
        &file.wills.max_pending,
        size_u64(r.max_pending_wills),
        1,
        1_000_000,
    )?);
    r.max_will_delay_secs = u32_of(
        ctx.range(
            "wills.max_delay",
            &file.wills.max_delay,
            Dur(Duration::from_secs(u64::from(r.max_will_delay_secs))),
            Dur(Duration::ZERO),
            Dur(MAX_WILL_DELAY),
        )?
        .0
        .as_secs(),
    );

    // [runtime]
    let rtm = &file.runtime;
    let worker_threads =
        us(ctx.range("runtime.worker_threads", &rtm.worker_threads, 0, 0, 1024)?);
    broker.shutdown_grace = ctx
        .range(
            "runtime.shutdown_grace",
            &rtm.shutdown_grace,
            Dur(broker.shutdown_grace),
            Dur(Duration::ZERO),
            Dur(Duration::from_secs(300)),
        )?
        .0;
    broker.router.command_capacity = us(ctx.range(
        "runtime.command_capacity",
        &rtm.command_capacity,
        size_u64(broker.router.command_capacity),
        1,
        1_000_000,
    )?);

    // [log]
    let log = LogSettings {
        level: file
            .log
            .level
            .as_ref()
            .map_or(defaults.log.level, |l| *l.get_ref()),
        format: file
            .log
            .format
            .as_ref()
            .map_or(defaults.log.format, |f| *f.get_ref()),
    };

    // state_dir, [listener.plain], [tls], [auth], [acl], connection rate.
    let (security, rate) = security::validate(
        ctx,
        &security::Sections {
            state_dir: &file.state_dir,
            plain: &file.listener.plain,
            tls: &file.tls,
            auth: &file.auth,
            acl: &file.acl,
            rate: &file.limits.max_connection_rate_per_ip,
        },
    )?;
    broker.max_connection_rate_per_ip = Some(rate);

    Ok(Settings {
        broker,
        log,
        runtime: RuntimeSettings { worker_threads },
        memory_target,
        source: ctx.source.to_owned(),
        security,
    })
}

/// Where `kestrel broker` looks for its config when none is given.
pub const DEFAULT_PATH: &str = "/etc/kestrel/kestrel.toml";

/// Finds, reads and validates the config, then applies `KESTREL_*`
/// overrides (read through `env`):
///
/// * `path` (`--config`) or `KESTREL_CONFIG`: that file, which must exist;
/// * otherwise [`DEFAULT_PATH`] if it exists;
/// * otherwise built-in defaults.
pub fn load(
    path: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Settings, ConfigError> {
    let from_env = env("KESTREL_CONFIG").filter(|p| !p.trim().is_empty());
    let explicit = path
        .map(Path::to_path_buf)
        .or_else(|| from_env.map(std::path::PathBuf::from));
    let chosen = match explicit {
        Some(p) => Some(p),
        None => Some(std::path::PathBuf::from(DEFAULT_PATH)).filter(|p| p.exists()),
    };
    let mut settings = match chosen {
        None => Settings::default(),
        Some(p) => {
            let name = p.display().to_string();
            let text = std::fs::read_to_string(&p).map_err(|err| ConfigError {
                source: name.clone(),
                position: None,
                message: format!("can't read the config file: {err}"),
            })?;
            from_toml(&name, &text)?
        }
    };
    apply_env(&mut settings, env)?;
    Ok(settings)
}

// ---------------------------------------------------------------------------
// Environment overrides
// ---------------------------------------------------------------------------

/// Environment variables that override the file (ADR-050). Kept short on
/// purpose: the file is the place for tuning; env is for containers and
/// quick changes.
pub const ENV_VARS: &[(&str, &str)] = &[
    ("KESTREL_CONFIG", "path of the config file"),
    ("KESTREL_BIND", "listener.bind (TLS), e.g. 0.0.0.0:8883"),
    (
        "KESTREL_STATE_DIR",
        "state_dir: development credentials (if state_dir isn't set)",
    ),
    ("KESTREL_LOG", "log.level: error|warn|info|debug|trace"),
    ("KESTREL_LOG_FORMAT", "log.format: text|json"),
    (
        "KESTREL_WORKER_THREADS",
        "runtime.worker_threads (0 = one per core)",
    ),
    ("KESTREL_MAX_CONNECTIONS", "limits.max_connections"),
    (
        "KESTREL_MAX_CONNECTION_RATE_PER_IP",
        "limits.max_connection_rate_per_ip, e.g. 50/10s",
    ),
    (
        "KESTREL_MAX_CONNECTIONS_PER_IP",
        "limits.max_connections_per_ip (e.g. behind Docker port publishing)",
    ),
];

/// Applies `KESTREL_*` overrides, reading variables through `get` (so tests
/// don't touch the real environment).
pub fn apply_env(
    settings: &mut Settings,
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<(), ConfigError> {
    let err = |name: &str, message: String| ConfigError {
        source: format!("env {name}"),
        position: None,
        message,
    };
    if let Some(v) = get("KESTREL_BIND") {
        settings.broker.bind = v.trim().parse().map_err(|_| {
            err(
                "KESTREL_BIND",
                format!("{v:?} is not an address like \"0.0.0.0:8883\""),
            )
        })?;
    }
    if let Some(v) = get("KESTREL_LOG") {
        settings.log.level = Level::parse(&v).map_err(|m| err("KESTREL_LOG", m))?;
    }
    if let Some(v) = get("KESTREL_LOG_FORMAT") {
        settings.log.format = Format::parse(&v).map_err(|m| err("KESTREL_LOG_FORMAT", m))?;
    }
    if let Some(v) = get("KESTREL_WORKER_THREADS") {
        let n: usize = v
            .trim()
            .parse()
            .ok()
            .filter(|n| *n <= 1024)
            .ok_or_else(|| err("KESTREL_WORKER_THREADS", format!("{v:?} must be 0..=1024")))?;
        settings.runtime.worker_threads = n;
    }
    if let Some(v) = get("KESTREL_MAX_CONNECTIONS") {
        let n: usize = v
            .trim()
            .parse()
            .ok()
            .filter(|n| (1..=100_000).contains(n))
            .ok_or_else(|| {
                err(
                    "KESTREL_MAX_CONNECTIONS",
                    format!("{v:?} must be 1..=100000"),
                )
            })?;
        settings.broker.max_connections = n;
        settings.broker.max_connections_per_ip = settings.broker.max_connections_per_ip.min(n);
    }
    if let Some(v) = get("KESTREL_MAX_CONNECTION_RATE_PER_IP") {
        let rate =
            parse_rate(v.trim()).map_err(|m| err("KESTREL_MAX_CONNECTION_RATE_PER_IP", m))?;
        settings.broker.max_connection_rate_per_ip = Some(rate);
    }
    if let Some(v) = get("KESTREL_MAX_CONNECTIONS_PER_IP") {
        let max = settings.broker.max_connections;
        let n: usize = v
            .trim()
            .parse()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| {
                err(
                    "KESTREL_MAX_CONNECTIONS_PER_IP",
                    format!("{v:?} must be 1..={max} (limits.max_connections)"),
                )
            })?;
        settings.broker.max_connections_per_ip = n;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Memory summary and the effective config
// ---------------------------------------------------------------------------

/// The memory the configuration allows, by budget (for the startup log and
/// `check-config`). An upper estimate, not a measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySummary {
    /// `(name, bytes)` for each budget.
    pub parts: Vec<(&'static str, u64)>,
    /// Their sum.
    pub total: u64,
}

impl Settings {
    /// Adds up the broker-wide budgets plus a per-connection estimate.
    #[must_use]
    pub fn memory_summary(&self) -> MemorySummary {
        let b = &self.broker;
        let r = &b.router;
        let parts = vec![
            ("large_packet_budget", size_u64(b.large_packet_budget)),
            ("large_write_budget", size_u64(b.large_write_budget)),
            ("inflight_budget", size_u64(b.inflight_budget)),
            ("outbox_budget", size_u64(r.outbox_budget_bytes)),
            (
                "session_queue_budget",
                size_u64(r.session_queue_budget_bytes),
            ),
            ("subscription_budget", size_u64(r.max_subscription_bytes)),
            (
                "in_flight_publish_budget",
                size_u64(r.max_in_flight_publish_bytes),
            ),
            ("retained.max_bytes", size_u64(r.max_retained_bytes)),
            (
                // A pending Will is at most a pre-CONNACK packet (ADR-054).
                "pending Wills (max)",
                size_u64(r.max_pending_wills)
                    .saturating_mul(u64::from(b.connection.small_packet_limit.get())),
            ),
            (
                "connections (estimate)",
                size_u64(b.max_connections).saturating_mul(PER_CONNECTION_ESTIMATE),
            ),
            (
                // Argon2id needs its memory while a check runs (ADR-065).
                "password checks (max)",
                size_u64(self.security.max_concurrent_hashes)
                    .saturating_mul(kestrel_broker::password::HASH_MEMORY_BYTES),
            ),
        ];
        let total = parts.iter().fold(0u64, |t, (_, v)| t.saturating_add(*v));
        MemorySummary { parts, total }
    }

    /// The effective configuration as TOML, every key included (for
    /// `kestrel broker check-config`; also a valid config file itself).
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "one line per key, in file order, is the clearest form"
    )]
    pub fn render(&self) -> String {
        let b = &self.broker;
        let c = &b.connection;
        let r = &b.router;
        let sz = |v: usize| Size(size_u64(v)).to_string();
        let secs = |s: u64| Dur(Duration::from_secs(s)).to_string();
        let mut out = String::new();
        let mut line = |text: String| {
            out.push_str(&text);
            out.push('\n');
        };
        if let Some(top) = self.security.render_top() {
            line(top);
            line(String::new());
        }
        line("[listener]".into());
        line(format!("bind = \"{}\"", b.bind));
        line(String::new());
        if let Some(plain) = self.security.render_plain() {
            line(plain);
        }
        line("[limits]".into());
        line(format!("max_connections = {}", b.max_connections));
        line(format!(
            "max_connections_per_ip = {}",
            b.max_connections_per_ip
        ));
        line(format!("max_handshaking = {}", b.max_handshaking));
        line(format!("connect_timeout = \"{}\"", Dur(c.connect_timeout)));
        line(format!(
            "max_packet_size = \"{}\"",
            Size(u64::from(c.max_packet_size.get()))
        ));
        line(format!(
            "small_packet_limit = \"{}\"",
            Size(u64::from(c.small_packet_limit.get()))
        ));
        line(format!("receive_maximum = {}", c.receive_maximum));
        line(format!(
            "max_outbound_inflight = {}",
            c.max_outbound_inflight
        ));
        line(format!(
            "max_inflight_bytes = \"{}\"",
            sz(c.max_inflight_bytes)
        ));
        line(format!(
            "max_keep_alive = \"{}\"",
            secs(c.max_keep_alive.map_or(0, |k| u64::from(k.get())))
        ));
        line(format!(
            "min_keep_alive = \"{}\"",
            secs(u64::from(c.min_keep_alive))
        ));
        line(format!("max_client_id_len = {}", c.max_client_id_len));
        line(format!("max_user_properties = {}", c.max_user_properties));
        line(format!("max_topic_filters = {}", c.max_topic_filters));
        line(format!("max_topic_len = {}", c.max_topic_len));
        line(format!("max_topic_levels = {}", c.max_topic_levels));
        line(format!(
            "max_subscriptions_per_client = {}",
            r.max_subscriptions_per_client
        ));
        line(format!("topic_alias_maximum = {}", c.topic_alias_maximum));
        line(format!(
            "large_packet_timeout = \"{}\"",
            Dur(c.large_packet_timeout)
        ));
        line(format!("write_timeout = \"{}\"", Dur(c.write_timeout)));
        line(format!(
            "slow_client_timeout = \"{}\"",
            Dur(c.slow_client_timeout)
        ));
        line(format!(
            "inflight_stall_timeout = \"{}\"",
            Dur(c.inflight_stall_timeout)
        ));
        line(format!(
            "max_connection_rate_per_ip = \"{}\"",
            render_rate(
                b.max_connection_rate_per_ip
                    .unwrap_or(security::DEFAULT_CONNECTION_RATE)
            )
        ));
        line(String::new());
        line("[memory]".into());
        line(format!(
            "large_packet_budget = \"{}\"",
            sz(b.large_packet_budget)
        ));
        line(format!(
            "large_write_budget = \"{}\"",
            sz(b.large_write_budget)
        ));
        line(format!("inflight_budget = \"{}\"", sz(b.inflight_budget)));
        line(format!("outbox_budget = \"{}\"", sz(r.outbox_budget_bytes)));
        line(format!(
            "session_queue_budget = \"{}\"",
            sz(r.session_queue_budget_bytes)
        ));
        line(format!(
            "subscription_budget = \"{}\"",
            sz(r.max_subscription_bytes)
        ));
        line(format!(
            "in_flight_publish_budget = \"{}\"",
            sz(r.max_in_flight_publish_bytes)
        ));
        if let Some(target) = self.memory_target {
            line(format!("memory_target = \"{}\"", Size(target)));
        }
        line(String::new());
        line("[outbox]".into());
        line(format!("max_messages = {}", r.outbox.max_messages));
        line(format!("max_bytes = \"{}\"", sz(r.outbox.max_bytes)));
        line(String::new());
        line("[sessions]".into());
        line(format!("max_persistent = {}", r.max_persistent_sessions));
        line(format!(
            "max_session_expiry = \"{}\"",
            secs(u64::from(r.max_session_expiry_secs))
        ));
        line(format!(
            "queue_max_messages = {}",
            r.session_queue.max_messages
        ));
        line(format!(
            "queue_max_bytes = \"{}\"",
            sz(r.session_queue.max_bytes)
        ));
        line(String::new());
        line("[retained]".into());
        line(format!("max_messages = {}", r.max_retained_messages));
        line(format!("max_bytes = \"{}\"", sz(r.max_retained_bytes)));
        line(format!("max_scan = {}", r.max_retained_scan));
        line(String::new());
        line("[wills]".into());
        line(format!("max_pending = {}", r.max_pending_wills));
        line(format!(
            "max_delay = \"{}\"",
            secs(u64::from(r.max_will_delay_secs))
        ));
        line(String::new());
        line("[log]".into());
        line(format!("level = \"{}\"", self.log.level.name()));
        line(format!("format = \"{}\"", self.log.format.name()));
        line(String::new());
        line("[runtime]".into());
        line(format!("worker_threads = {}", self.runtime.worker_threads));
        line(format!("shutdown_grace = \"{}\"", Dur(b.shutdown_grace)));
        line(format!("command_capacity = {}", r.command_capacity));
        line(String::new());
        line(self.security.render_sections());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Settings, ConfigError> {
        from_toml("test.toml", text)
    }

    #[test]
    fn empty_file_means_defaults() {
        let s = parse("").unwrap();
        let d = BrokerConfig::default();
        assert_eq!(s.broker.bind, d.bind);
        assert_eq!(s.broker.max_connections, d.max_connections);
        assert_eq!(
            s.broker.connection.max_packet_size,
            d.connection.max_packet_size
        );
        assert_eq!(s.broker.router, d.router);
        assert_eq!(s.log.level, Level::Info);
        assert_eq!(s.memory_target, Some(DEFAULT_MEMORY_TARGET));
    }

    #[test]
    fn sizes_and_durations() {
        assert_eq!(Size::parse("256KiB"), Ok(Size(262_144)));
        assert_eq!(Size::parse("32MiB"), Ok(Size(32 * MIB)));
        assert_eq!(Size::parse("1GiB"), Ok(Size(GIB)));
        assert_eq!(Size::parse("512"), Ok(Size(512)));
        assert!(
            Size::parse("12KB").is_err(),
            "decimal units are ambiguous: refused"
        );
        assert_eq!(Dur::parse("10s"), Ok(Dur(Duration::from_secs(10))));
        assert_eq!(Dur::parse("5m"), Ok(Dur(Duration::from_secs(300))));
        assert_eq!(Dur::parse("1d"), Ok(Dur(Duration::from_secs(86_400))));
        assert_eq!(Dur::parse("250ms"), Ok(Dur(Duration::from_millis(250))));
        assert_eq!(Size(262_144).to_string(), "256KiB");
        assert_eq!(Dur(Duration::from_secs(86_400)).to_string(), "1d");
        assert_eq!(human(301_006_848), "287.0 MiB");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(12), "12 B");
    }

    #[test]
    fn values_are_applied() {
        let s = parse(
            r#"
            [listener]
            bind = "0.0.0.0:1999"
            [limits]
            max_connections = 50
            max_packet_size = "64KiB"
            max_keep_alive = "60s"
            [memory]
            outbox_budget = 8388608
            [log]
            level = "debug"
            format = "json"
            [runtime]
            worker_threads = 1
            shutdown_grace = "2s"
            "#,
        )
        .unwrap();
        assert_eq!(s.broker.bind.port(), 1999);
        assert_eq!(s.broker.max_connections, 50);
        assert_eq!(s.broker.max_connections_per_ip, 32);
        assert_eq!(s.broker.connection.max_packet_size.get(), 65_536);
        assert_eq!(
            s.broker
                .connection
                .max_keep_alive
                .map(core::num::NonZeroU16::get),
            Some(60)
        );
        assert_eq!(s.broker.router.outbox_budget_bytes, 8 * 1024 * 1024);
        assert_eq!(
            s.log,
            LogSettings {
                level: Level::Debug,
                format: Format::Json
            }
        );
        assert_eq!(s.runtime.worker_threads, 1);
        assert_eq!(s.broker.shutdown_grace, Duration::from_secs(2));
    }

    #[test]
    fn unknown_key_is_an_error_with_position() {
        let err = parse("[limits]\nmax_conections = 5\n").unwrap_err();
        assert_eq!(err.position.map(|p| p.0), Some(2), "{err}");
        assert!(err.message.contains("max_conections"), "{err}");
    }

    #[test]
    fn unbounded_values_are_refused() {
        // A zero budget, an "unlimited" keep-alive, a packet size over MQTT's
        // maximum: all refused, pointing at the line.
        for (text, line) in [
            ("[memory]\noutbox_budget = 0\n", 2),
            ("[limits]\nmax_keep_alive = 0\n", 2),
            ("\n\n[limits]\nmax_packet_size = \"1GiB\"\n", 4),
            ("[limits]\nmax_connections = 0\n", 2),
        ] {
            let err = parse(text).unwrap_err();
            assert_eq!(err.position.map(|p| p.0), Some(line), "{text:?}: {err}");
            assert!(err.message.contains("out of range"), "{err}");
        }
    }

    #[test]
    fn cross_checks() {
        let err = parse("[limits]\nmax_packet_size = \"8KiB\"\nsmall_packet_limit = \"16KiB\"\n")
            .unwrap_err();
        assert!(err.message.contains("small_packet_limit"), "{err}");
        let err =
            parse("[limits]\nmax_connections = 10\nmax_connections_per_ip = 11\n").unwrap_err();
        assert!(err.message.contains("max_connections_per_ip"), "{err}");
    }

    #[test]
    fn bad_types_and_addresses() {
        let err = parse("[limits]\nmax_connections = \"many\"\n").unwrap_err();
        assert_eq!(err.position.map(|p| p.0), Some(2), "{err}");
        let err = parse("[listener]\nbind = \"localhost\"\n").unwrap_err();
        assert!(err.message.contains("not an address"), "{err}");
        let err = parse("[log]\nlevel = \"loud\"\n").unwrap_err();
        assert_eq!(err.position.map(|p| p.0), Some(2), "{err}");
    }

    #[test]
    fn env_overrides() {
        let mut s = Settings::default();
        let env = |name: &str| match name {
            "KESTREL_BIND" => Some("0.0.0.0:1885".to_owned()),
            "KESTREL_LOG" => Some("warn".to_owned()),
            "KESTREL_MAX_CONNECTIONS" => Some("10".to_owned()),
            _ => None,
        };
        apply_env(&mut s, &env).unwrap();
        assert_eq!(s.broker.bind.port(), 1885);
        assert_eq!(s.log.level, Level::Warn);
        assert_eq!(s.broker.max_connections, 10);
        assert_eq!(
            s.broker.max_connections_per_ip, 10,
            "per-IP clamped to the total"
        );

        let err = apply_env(&mut s, &|n| {
            (n == "KESTREL_WORKER_THREADS").then(|| "0x".to_owned())
        })
        .unwrap_err();
        assert_eq!(err.source, "env KESTREL_WORKER_THREADS");

        // Per-IP: set on its own, and never above max_connections.
        let mut s = Settings::default();
        apply_env(&mut s, &|n| {
            (n == "KESTREL_MAX_CONNECTIONS_PER_IP").then(|| "1000".to_owned())
        })
        .unwrap();
        assert_eq!(s.broker.max_connections_per_ip, 1000);
        let err = apply_env(&mut s, &|n| match n {
            "KESTREL_MAX_CONNECTIONS" => Some("10".to_owned()),
            "KESTREL_MAX_CONNECTIONS_PER_IP" => Some("11".to_owned()),
            _ => None,
        })
        .unwrap_err();
        assert_eq!(err.source, "env KESTREL_MAX_CONNECTIONS_PER_IP");
    }

    #[test]
    fn render_is_a_valid_config_with_the_same_values() {
        let mut original =
            parse("[limits]\nmax_connections = 77\n[memory]\nmemory_target = \"192MiB\"\n")
                .unwrap();
        original.log.format = Format::Json;
        let again = parse(&original.render()).unwrap();
        assert_eq!(again.render(), original.render());
        assert_eq!(again.broker.max_connections, 77);
        assert_eq!(again.memory_target, Some(192 * MIB));
    }

    #[test]
    fn memory_summary_adds_up() {
        let s = Settings::default();
        let m = s.memory_summary();
        assert_eq!(m.total, m.parts.iter().map(|(_, v)| v).sum::<u64>());
        // Defaults (ADR-054): large packets 32 MiB, four 12 MiB budgets,
        // subscriptions 44, in-flight publishes 8, retained 8, 256 pending
        // Wills × 16 KiB, 1000 connections × 40 KiB.
        // Plus one 19 MiB Argon2 check (ADR-065).
        assert_eq!(
            m.total,
            (32 + 4 * 12 + 44 + 8 + 8 + 19) * MIB + 256 * 16 * KIB + 1000 * 40 * KIB
        );
        assert!(m.total <= 203 * MIB, "{}", human(m.total));
        assert!(m.total < DEFAULT_MEMORY_TARGET, "the defaults don't warn");
    }

    /// `dist/kestrel.toml` documents every key with its default: it must
    /// parse as is (all commented out), and with every key uncommented it
    /// must give exactly the defaults.
    #[test]
    fn example_config_matches_the_defaults() {
        let example = include_str!("../../../dist/kestrel.toml");
        assert!(from_toml("dist/kestrel.toml", example).is_ok());
        let uncommented: String = example
            .lines()
            .map(|line| match line.strip_prefix('#') {
                Some(rest) if rest.starts_with(|c: char| c.is_ascii_lowercase()) => rest,
                _ => line,
            })
            .collect::<Vec<_>>()
            .join("\n");
        let parsed = from_toml("uncommented", &uncommented).unwrap();
        assert_eq!(parsed.render(), Settings::default().render());
        // And every key in the file is in the example.
        for line in Settings::default().render().lines() {
            if let Some((key, _)) = line.split_once(" = ") {
                assert!(
                    example.contains(&format!("#{key} = ")),
                    "{key} missing from the example"
                );
            }
        }
    }

    #[test]
    fn line_col_counts_from_one() {
        assert_eq!(line_col("ab\ncd", 0), (1, 1));
        assert_eq!(line_col("ab\ncd", 4), (2, 2));
    }
}
