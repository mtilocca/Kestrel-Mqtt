//! `kestrel broker`: runs the broker (`run`, the default), validates a config
//! (`check-config`) or shows build information (`version`).
//!
//! Exit codes: 0 = ok (including a graceful shutdown), 1 = runtime failure
//! (e.g. the port is taken), 2 = configuration error.
//!
//! ```text
//!   load config ──► logging ──► runtime ──► security (certificates, passwords,
//!   ACL; dev credentials on the first run) ──► bind TLS (+ plain) ──► serve_listeners(token)
//!                                                                          ▲
//!   SIGTERM / SIGINT ──► token.cancel() ───────────────────────────────────┘ graceful (ADR-052)
//!   second signal    ──► exit at once
//!   SIGHUP           ──► reload certificates, CRLs, password file, ACL (ADR-067)
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use kestrel_broker::Listener;
use kestrel_broker::tls::TlsServer;

use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{self, Format, Level, Settings, Size, human};
use crate::security::{self, Mode, Security, SetupError};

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
#[derive(Debug, Clone, clap::Args)]
struct CommonArgs {
    /// Config file (default: `$KESTREL_CONFIG`, then
    /// `/etc/kestrel/kestrel.toml` if it exists, else built-in defaults).
    #[arg(long, short = 'c', global = true)]
    config: Option<PathBuf>,
    /// TLS listen address, e.g. 0.0.0.0:8883 (overrides listener.bind).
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
        Some(Action::Run) | None => run_broker(settings, args.common),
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
    println!(
        "features: mqtt5, qos0-2, sessions (in memory), tls 1.2/1.3 (rustls + ring), \
         mtls + crl, argon2id passwords, acl"
    );
}

fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Prints the effective config (valid TOML) on stdout, the memory summary
/// as comments. Also checks the security setup without changing anything
/// on disk (certificates, password file, ACL). Exit 0 = valid.
fn check_config(settings: &Settings) -> ExitCode {
    let prepared = match security::prepare(settings, &env_var, Mode::CheckOnly) {
        Ok(prepared) => prepared,
        Err(err) => {
            eprintln!("kestrel: configuration error: {err}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let tls_note = if prepared.tls.cert_file.exists() {
        if let Err(err) = TlsServer::new(&prepared.tls) {
            eprintln!("kestrel: configuration error: {err}");
            return ExitCode::from(EXIT_CONFIG);
        }
        format!("TLS certificate {}", prepared.tls.cert_file.display())
    } else {
        format!(
            "development credentials will be generated at the first start in {}",
            prepared
                .tls
                .cert_file
                .parent()
                .map_or_else(String::new, |d| d.display().to_string())
        )
    };
    let memory = settings.memory_summary();
    println!("# configuration OK (from {})", settings.source);
    println!("# {tls_note}");
    println!(
        "# password users: {}, acl roles: {}, acl users: {}",
        prepared.passwords.len(),
        prepared.rules.roles.len(),
        prepared.rules.users.len()
    );
    println!(
        "# memory budgets add up to at most {}:",
        human(memory.total)
    );
    for (name, bytes) in &memory.parts {
        println!("#   {name:<26} {}", human(*bytes));
    }
    if let Some(target) = settings.memory_target
        && memory.total > target
    {
        println!(
            "# WARNING: more than memory.memory_target ({})",
            Size(target)
        );
    }
    println!("# environment overrides (CLI flags > env > file > defaults):");
    for (name, meaning) in config::ENV_VARS {
        println!("#   {name:<30} {meaning}");
    }
    println!();
    print!("{}", settings.render());
    ExitCode::SUCCESS
}

fn run_broker(settings: Settings, common: CommonArgs) -> ExitCode {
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
    let code = runtime.block_on(serve(settings, common));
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

/// Exit code for a failed security setup.
fn setup_failed(err: &SetupError) -> ExitCode {
    error!("{err}");
    match err {
        SetupError::Config(_) => ExitCode::from(EXIT_CONFIG),
        SetupError::Runtime(_) => ExitCode::FAILURE,
    }
}

/// The WARN lines every startup repeats while something insecure is on.
fn warn_insecure(settings: &Settings, prepared: &security::Prepared) {
    let s = &settings.security;
    if let Some(dev) = &prepared.dev {
        // Paths only: the password itself is never logged.
        warn!(
            state_dir = %dev.paths.dir.display(),
            ca = %dev.paths.ca_cert.display(),
            admin_password_file = %dev.paths.admin_password.display(),
            created = ?dev.created,
            "using DEVELOPMENT credentials (no tls.cert_file / tls.key_file configured): \
             a local CA, a localhost certificate and user `admin`. Fine on your machine, \
             not for production"
        );
    }
    if s.allow_insecure_dev_credentials && prepared.dev.is_some() {
        warn!(
            "tls.allow_insecure_dev_credentials: development credentials on a non-loopback address"
        );
    }
    if s.allow_insecure_anonymous {
        warn!(
            "auth.allow_insecure_anonymous: clients without credentials are let in (with the [acl] anonymous_roles)"
        );
    }
    if let Some(plain) = s.plain_bind {
        warn!(address = %plain, "listener.plain: MQTT without TLS; passwords and messages travel unencrypted");
    }
}

async fn serve(settings: Settings, common: CommonArgs) -> ExitCode {
    // Signal handlers are installed *first*, before the security setup (dev
    // credentials and the dummy hash take a moment), so a SIGTERM arriving
    // during startup isn't lost (it would kill the process).
    let shutdown = CancellationToken::new();
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(err) => {
            error!(%err, "could not install signal handlers");
            return ExitCode::FAILURE;
        }
    };
    tokio::spawn(signals.watch(shutdown.clone()));

    let memory = settings.memory_summary();
    info!(
        version = env!("CARGO_PKG_VERSION"),
        commit = env!("KESTREL_GIT_HASH"),
        config = %settings.source,
        "Kestrel starting"
    );
    info!(
        total = %human(memory.total),
        connections = settings.broker.max_connections,
        "memory budgets (upper bound; `kestrel broker check-config` lists them)"
    );
    if let Some(target) = settings.memory_target
        && memory.total > target
    {
        warn!(
            total = %human(memory.total),
            memory_target = %Size(target),
            "memory budgets add up to more than memory.memory_target; lower some [memory] budgets or limits.max_connections"
        );
    }

    // Security (ADR-063..067): certificates, passwords, ACL. Any problem
    // here stops the broker before it listens.
    let prepared = match security::prepare(&settings, &env_var, Mode::Create) {
        Ok(prepared) => prepared,
        Err(err) => return setup_failed(&err),
    };
    warn_insecure(&settings, &prepared);
    info!(
        authenticator = "password file + client certificates",
        password_file = ?prepared.password_file,
        password_users = prepared.passwords.len(),
        client_auth = ?settings.security.client_auth,
        authorizer = "acl (deny by default)",
        acl_roles = prepared.rules.roles.len(),
        acl_users = prepared.rules.users.len(),
        "security"
    );
    let security = match Security::start(&settings, prepared) {
        Ok(security) => security,
        Err(err) => return setup_failed(&err),
    };
    let mut config = settings.broker;
    // The same ACL `Arc` for connections and router (`serve_listeners`
    // hands `connection.authorizer` to the router): one check, every path.
    config.connection.authorizer = security.acl.clone();
    config.connection.authenticator = security.authenticator.clone();

    if let Err(err) = watch_reload(common, security.clone()) {
        error!(%err, "could not install the SIGHUP handler");
        return ExitCode::FAILURE;
    }

    let mut listeners = Vec::new();
    let Some(tls) = listen(config.bind, "listener").await else {
        return ExitCode::FAILURE;
    };
    listeners.extend(
        tls.into_iter()
            .map(|tcp| Listener::tls(tcp, Arc::clone(&security.tls))),
    );
    if let Some(plain) = settings.security.plain_bind {
        let Some(plain) = listen(plain, "listener.plain").await else {
            return ExitCode::FAILURE;
        };
        listeners.extend(plain.into_iter().map(Listener::plain));
    }
    info!(
        address = %config.bind,
        tls = true,
        plain = ?settings.security.plain_bind,
        max_connections = config.max_connections,
        max_connections_per_ip = config.max_connections_per_ip,
        "Kestrel broker listening"
    );
    kestrel_broker::serve_listeners(listeners, config, shutdown).await;
    info!("Kestrel stopped");
    ExitCode::SUCCESS
}

/// Binds one configured listener address (ADR-070): `127.0.0.1:PORT` also
/// gets `[::1]:PORT`, because `localhost` resolves to `::1` first on many
/// systems. Before binding, probes the loopback addresses: whoever answers
/// is another program, and clients using `localhost` may reach it instead
/// of Kestrel (WARN, never fatal). `None` = the address itself can't be
/// bound (logged).
async fn listen(addr: SocketAddr, what: &'static str) -> Option<Vec<tokio::net::TcpListener>> {
    let others = kestrel_broker::bind::probe_loopback(addr.port()).await;
    if !others.is_empty() {
        let found: Vec<String> = others.iter().map(ToString::to_string).collect();
        warn!(
            port = addr.port(),
            answering = %found.join(", "),
            "another process is also listening on port {}: clients using `localhost` may \
             reach it instead of Kestrel (find it with `lsof -i :{}`)",
            addr.port(),
            addr.port()
        );
    }
    match kestrel_broker::bind::bind(addr).await {
        Ok(bound) => {
            if let Some(err) = bound.ipv6_loopback_failed {
                warn!(%err, port = addr.port(), "{what}: could not also listen on [::1] \
                    (IPv6 disabled or address taken); serving IPv4 loopback only");
            }
            Some(bound.listeners)
        }
        Err(err) => {
            error!(%err, address = %addr, "could not listen ({what})");
            None
        }
    }
}

/// SIGHUP → reload certificates, CRLs, password file and ACL (ADR-067).
/// The config file is read again with the same flags; only those parts
/// change (listeners, limits and budgets need a restart).
#[cfg(unix)]
fn watch_reload(common: CommonArgs, security: Security) -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hangup = signal(SignalKind::hangup())?;
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            info!("SIGHUP: reloading certificates, CRLs, password file and ACL");
            let common = common.clone();
            let security = security.clone();
            // Reading files and building the TLS config is blocking work:
            // keep it off the async threads.
            let result = tokio::task::spawn_blocking(move || {
                let settings = settings(&common).map_err(|e| SetupError::Config(e.to_string()))?;
                let prepared = security::prepare(&settings, &env_var, Mode::Create)?;
                let summary = (prepared.passwords.len(), prepared.rules.roles.len());
                security.reload(prepared)?;
                Ok::<_, SetupError>(summary)
            })
            .await;
            match result {
                Ok(Ok((users, roles))) => info!(
                    password_users = users,
                    acl_roles = roles,
                    "reload done (listener, limits and budget changes need a restart)"
                ),
                Ok(Err(err)) => {
                    error!(%err, "reload failed; the previous configuration stays in use");
                }
                Err(err) => {
                    error!(%err, "reload task failed; the previous configuration stays in use");
                }
            }
        }
    });
    Ok(())
}

#[cfg(not(unix))]
fn watch_reload(_common: CommonArgs, _security: Security) -> std::io::Result<()> {
    Ok(())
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
