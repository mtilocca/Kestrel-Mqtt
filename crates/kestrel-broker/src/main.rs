//! `kestrel-broker [ADDRESS]`: runs the broker until Ctrl-C.
//!
//! Kept deliberately thin: parse arguments, set up logging and the runtime,
//! call the library. Phase 5 replaces this with the `kestrel broker` command
//! (clap, config file, graceful shutdown).
//!
//! Environment variables:
//! * `KESTREL_LOG`: `error`, `warn`, `info` (default), `debug` or `trace`.
//! * `KESTREL_WORKER_THREADS`: number of worker threads (at least 1). `1` runs
//!   everything on one thread (small single-core devices); unset = one worker
//!   per CPU core (ADR-009).

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::process::ExitCode;

use kestrel_broker::{BrokerConfig, serve};
use tracing::{error, info, warn};

const USAGE: &str = "usage: kestrel-broker [ADDRESS]

  ADDRESS                  listen address (default 127.0.0.1:1884)

environment:
  KESTREL_LOG              error | warn | info (default) | debug | trace
  KESTREL_WORKER_THREADS   worker threads, at least 1 (default: one per CPU core)";

fn main() -> ExitCode {
    let Some(bind) = parse_args() else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let log_warning = init_logging();
    if let Some(warning) = log_warning {
        warn!("{warning}");
    }

    let threads = match worker_threads() {
        Ok(threads) => threads,
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    // `#[tokio::main]` would hide this; written out, you can see what an
    // async program needs: a runtime (scheduler + I/O driver + timers) that
    // `block_on` drives until the top-level future finishes.
    let runtime = match build_runtime(threads) {
        Ok(runtime) => runtime,
        Err(err) => {
            error!(%err, "could not start the async runtime");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async {
        let config = BrokerConfig {
            bind,
            ..BrokerConfig::default()
        };
        let listener = match tokio::net::TcpListener::bind(config.bind).await {
            Ok(listener) => listener,
            Err(err) => {
                error!(%err, address = %config.bind, "could not listen");
                return ExitCode::FAILURE;
            }
        };
        info!(
            address = %config.bind,
            max_connections = config.max_connections,
            "Kestrel broker listening"
        );
        serve(listener, config).await;
        ExitCode::SUCCESS
    })
}

/// The optional first argument is the listen address.
fn parse_args() -> Option<SocketAddr> {
    let mut args = std::env::args().skip(1);
    let bind = match args.next() {
        Some(address) => address.parse().ok()?, // `?` on Option: None → return None
        None => BrokerConfig::default().bind,
    };
    if args.next().is_some() {
        return None; // too many arguments
    }
    Some(bind)
}

/// Installs the logger. Returns a warning to log if `KESTREL_LOG` was set to
/// something unusable (we can only log it once the logger exists).
fn init_logging() -> Option<String> {
    let (level, warning) = match std::env::var("KESTREL_LOG") {
        Err(_) => (tracing::Level::INFO, None),
        Ok(value) => match value.parse::<tracing::Level>() {
            Ok(level) => (level, None),
            Err(_) => (
                tracing::Level::INFO,
                Some(format!(
                    "ignoring KESTREL_LOG={value:?}: expected error|warn|info|debug|trace"
                )),
            ),
        },
    };
    // Logs go to stderr (stdout stays free for program output). Colours only
    // when stderr is a terminal: escape codes in a log file or journald are noise.
    // `try_init` instead of `init`: an error rather than a panic if a logger
    // was somehow already installed.
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(false)
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .try_init();
    warning
}

/// Reads `KESTREL_WORKER_THREADS`. `Err` for 0 (tokio would panic); a value
/// that isn't a number is ignored with a warning.
fn worker_threads() -> Result<Option<NonZeroUsize>, String> {
    let Ok(value) = std::env::var("KESTREL_WORKER_THREADS") else {
        return Ok(None);
    };
    if let Ok(n) = value.trim().parse::<usize>() {
        NonZeroUsize::new(n)
            .map(Some)
            .ok_or_else(|| "KESTREL_WORKER_THREADS must be at least 1".to_owned())
    } else {
        warn!(value, "ignoring KESTREL_WORKER_THREADS: not a number");
        Ok(None)
    }
}

fn build_runtime(threads: Option<NonZeroUsize>) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = match threads.map(NonZeroUsize::get) {
        // One thread: all tasks share it, no cross-thread synchronisation.
        Some(1) => tokio::runtime::Builder::new_current_thread(),
        Some(n) => {
            let mut b = tokio::runtime::Builder::new_multi_thread();
            b.worker_threads(n);
            b
        }
        None => tokio::runtime::Builder::new_multi_thread(),
    };
    builder.enable_all().build()
}
