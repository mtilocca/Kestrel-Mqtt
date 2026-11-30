//! `kestrel broker`: runs the broker (`run`, the default), validates a config
//! (`check-config`) or shows build information (`version`).
//!
//! Exit codes: 0 = ok (including a graceful shutdown), 1 = runtime failure
//! (e.g. the port is taken), 2 = configuration error.
//!
//! ```text
//!   load config ──► logging ──► runtime ──► bind ──► serve_until(token)
//!                                                         ▲
//!   SIGTERM / SIGINT ──► token.cancel() ──────────────────┘ graceful (ADR-052)
//!   second signal    ──► exit at once
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{self, Format, Level, Settings, Size, human};

/// Exit code for configuration errors (sysexits-style "usage" code 2, so
/// scripts can tell "fix your config" from "the broker crashed").
const EXIT_CONFIG: u8 = 2;

/// Arguments of `kestrel broker`.
#[derive(Debug, clap::Args)]
pub struct BrokerArgs {
    #[command(subcommand)]
    action: Option<Action>,
    #[command(flatten)]
    common: CommonArgs,
}

#[derive(Debug, clap::Subcommand)]
enum Action {
    /// Run the broker (the default).
    Run,
    /// Validate the configuration and print the effective settings.
    CheckConfig,
    /// Print the version, git commit and build details.
    Version,
}

/// Flags shared by every `kestrel broker` action. `global = true` lets them
/// appear before or after the action: `kestrel broker -c x.toml run` and
/// `kestrel broker run -c x.toml` both work.
#[derive(Debug, clap::Args)]
struct CommonArgs {
    /// Config file (default: `$KESTREL_CONFIG`, then
    /// `/etc/kestrel/kestrel.toml` if it exists, else built-in defaults).
    #[arg(long, short = 'c', global = true)]
    config: Option<PathBuf>,
    /// Listen address, e.g. 0.0.0.0:1884 (overrides listener.bind).
    #[arg(long, global = true)]
    bind: Option<SocketAddr>,
    /// Log level: error, warn, info, debug, trace (overrides log.level).
    #[arg(long, global = true, value_parser = Level::parse)]
    log_level: Option<Level>,
    /// Log format: text or json (overrides log.format).
    #[arg(long, global = true, value_parser = Format::parse)]
    log_format: Option<Format>,
    /// More verbose logging; repeat for more (-v = debug, -vv = trace).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
}

/// Runs `kestrel broker`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature is fixed by the CLI contract"
)]
pub fn run(args: BrokerArgs) -> ExitCode {
    if matches!(args.action, Some(Action::Version)) {
        print_version();
        return ExitCode::SUCCESS;
    }
    let settings = match settings(&args.common) {
        Ok(settings) => settings,
        Err(err) => {
            eprintln!("kestrel: configuration error: {err}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    match args.action {
        Some(Action::CheckConfig) => check_config(&settings),
        Some(Action::Run) | None => run_broker(settings),
        Some(Action::Version) => ExitCode::SUCCESS, // handled above
    }
}

/// File + env, then command-line flags on top (highest precedence).
fn settings(common: &CommonArgs) -> Result<Settings, config::ConfigError> {
    let mut settings = config::load(common.config.as_deref(), &|name| std::env::var(name).ok())?;
    if let Some(bind) = common.bind {
        settings.broker.bind = bind;
    }
    if let Some(level) = common.log_level {
        settings.log.level = level;
    }
    if let Some(format) = common.log_format {
        settings.log.format = format;
    }
    for _ in 0..common.verbose {
        settings.log.level = settings.log.level.more_verbose();
    }
    Ok(settings)
}

fn print_version() {
    println!("kestrel {}", env!("CARGO_PKG_VERSION"));
    println!("commit:   {}", env!("KESTREL_GIT_HASH"));
    println!("target:   {}", env!("KESTREL_TARGET"));
    println!("profile:  {}", env!("KESTREL_PROFILE"));
    // No optional cargo features yet; this line lists what the build can do.
    println!("features: mqtt5, tcp, qos0-2, sessions (in memory); no tls (Phase 6)");
}

/// Prints the effective config (valid TOML) on stdout, the memory summary
/// as comments. Exit 0: if we got here, the config is valid.
fn check_config(settings: &Settings) -> ExitCode {
    let memory = settings.memory_summary();
    println!("# configuration OK (from {})", settings.source);
    println!(
        "# memory budgets add up to at most {}:",
        human(memory.total)
    );
    for (name, bytes) in &memory.parts {
        println!("#   {name:<26} {}", human(*bytes));
    }
    if let Some(target) = settings.memory_target {
        if memory.total > target {
            println!(
                "# WARNING: more than memory.memory_target ({})",
                Size(target)
            );
        }
    }
    println!("# environment overrides (CLI flags > env > file > defaults):");
    for (name, meaning) in config::ENV_VARS {
        println!("#   {name:<30} {meaning}");
    }
    println!();
    print!("{}", settings.render());
    ExitCode::SUCCESS
}

fn run_broker(settings: Settings) -> ExitCode {
    crate::logging::init(settings.log);

    // `#[tokio::main]` would hide this; written out, you can see what an
    // async program needs: a runtime (scheduler + I/O driver + timers) that
    // `block_on` drives until the top-level future finishes.
    let runtime = match build_runtime(settings.runtime.worker_threads) {
        Ok(runtime) => runtime,
        Err(err) => {
            error!(%err, "could not start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(serve(settings));
    // Tasks still running after the grace period are dropped here, not
    // waited for (the grace period already was the wait).
    runtime.shutdown_timeout(std::time::Duration::from_millis(100));
    code
}

fn build_runtime(threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = match threads {
        // One thread: all tasks share it, no cross-thread synchronisation
        // (small single-core devices, ADR-009).
        1 => tokio::runtime::Builder::new_current_thread(),
        // 0 = tokio's default: one worker per CPU core.
        0 => tokio::runtime::Builder::new_multi_thread(),
        n => {
            let mut b = tokio::runtime::Builder::new_multi_thread();
            b.worker_threads(n);
            b
        }
    };
    builder.enable_all().build()
}

async fn serve(settings: Settings) -> ExitCode {
    let memory = settings.memory_summary();
    let config = settings.broker;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        commit = env!("KESTREL_GIT_HASH"),
        config = %settings.source,
        "Kestrel starting"
    );
    info!(
        total = %human(memory.total),
        connections = config.max_connections,
        "memory budgets (upper bound; `kestrel broker check-config` lists them)"
    );
    if let Some(target) = settings.memory_target {
        if memory.total > target {
            warn!(
                total = %human(memory.total),
                memory_target = %Size(target),
                "memory budgets add up to more than memory.memory_target; lower some [memory] budgets or limits.max_connections"
            );
        }
    }

    // Signal handlers are installed *before* we start serving, so a SIGTERM
    // that arrives during startup isn't lost (it would kill the process).
    let shutdown = CancellationToken::new();
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(err) => {
            error!(%err, "could not install signal handlers");
            return ExitCode::FAILURE;
        }
    };
    tokio::spawn(signals.watch(shutdown.clone()));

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
        max_connections_per_ip = config.max_connections_per_ip,
        "Kestrel broker listening"
    );
    kestrel_broker::serve_until(listener, config, shutdown).await;
    info!("Kestrel stopped");
    ExitCode::SUCCESS
}

/// SIGTERM (systemd, Docker, `kill`) and SIGINT (Ctrl-C).
struct Signals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    #[cfg(unix)]
    fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    #[cfg(not(unix))]
    fn install() -> std::io::Result<Self> {
        Ok(Self {})
    }

    /// Waits for the next signal; returns its name.
    #[cfg(unix)]
    async fn next(&mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }

    #[cfg(not(unix))]
    async fn next(&mut self) -> &'static str {
        match tokio::signal::ctrl_c().await {
            Ok(()) => "Ctrl-C",
            Err(_) => core::future::pending().await,
        }
    }

    /// First signal: graceful shutdown. Second: the operator means it, exit
    /// now (130 = "killed by SIGINT" by shell convention).
    async fn watch(mut self, shutdown: CancellationToken) {
        let first = self.next().await;
        info!(
            signal = first,
            "shutting down gracefully (send it again to exit at once)"
        );
        shutdown.cancel();
        let second = self.next().await;
        warn!(signal = second, "second signal: exiting immediately");
        std::process::exit(130);
    }
}
