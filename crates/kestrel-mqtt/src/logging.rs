//! Logging setup (ADR-051, Q11): always stderr, text or JSON.
//!
//! * **stderr**, never a file: stdout stays free for program output
//!   (`check-config` prints there), and systemd/journald, Docker and
//!   Kubernetes all collect stderr already. Rotation is their job.
//! * **text** (default): one line per event, colours only when stderr is a
//!   terminal (escape codes in journald or a log file are noise).
//! * **json**: one JSON object per line, for log shippers.
//!
//! What never gets logged: message payloads and passwords. The connection
//! code logs topics, client ids, packet ids and sizes, never `Publish`
//! payloads or `Connect` credentials (both would leak data into log storage
//! that usually has weaker protection than the broker).

use std::io::IsTerminal;

use tracing::level_filters::LevelFilter;

use crate::config::{Format, Level, LogSettings};

/// Installs the global logger. Call once, before anything logs.
pub fn init(settings: LogSettings) {
    let level = match settings.level {
        Level::Error => LevelFilter::ERROR,
        Level::Warn => LevelFilter::WARN,
        Level::Info => LevelFilter::INFO,
        Level::Debug => LevelFilter::DEBUG,
        Level::Trace => LevelFilter::TRACE,
    };
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_writer(std::io::stderr);
    // `try_init` instead of `init`: an error rather than a panic if a logger
    // was already installed. Nothing useful to do about it, so ignored.
    let _ = match settings.format {
        Format::Text => builder
            .with_ansi(std::io::stderr().is_terminal())
            .try_init(),
        Format::Json => builder.json().with_ansi(false).try_init(),
    };
}
