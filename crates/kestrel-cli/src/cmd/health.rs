//! `kestrel health`: does the local broker answer? Exit 0 yes, 1 no.
//!
//! For Docker `HEALTHCHECK` and systemd/monitoring scripts. It does what a
//! client does, minimally: connect (TLS by default, Phase 6), CONNECT, wait
//! for CONNACK, DISCONNECT. A plain TCP connect would also succeed on a
//! broker whose router is stuck; a CONNACK proves the accept loop, the
//! connection task and the router all work.
//!
//! **Any authentication answer counts as alive** (ADR-062): CONNACK Success,
//! but also "bad user name or password" (`0x86`) and "not authorized"
//! (`0x87`): the broker parsed our CONNECT and decided. So a health check
//! needs no credentials; it uses them if given or discovered (development
//! credentials for localhost, ADR-058). Other refusals (`0x88` server
//! unavailable, `0x89` busy…) and TLS failures are unhealthy.
//!
//! `--insecure` skips verifying the broker's certificate: a liveness probe
//! on the same host shouldn't fail just because certificates aren't set up
//! for it. Only `health` has it: it sends no data worth protecting.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use kestrel_client::{AsyncClient, ClientError, ClientOptions, ReasonCode};

use super::conn::{self, SecurityArgs};
use crate::config::{self, Dur};

/// Arguments of `kestrel health`.
#[derive(Debug, clap::Args)]
pub struct HealthArgs {
    /// Broker address, `host`, `host:port` or `[v6]:port`. Default: the
    /// broker's listener from the config file (a wildcard address like
    /// 0.0.0.0 becomes 127.0.0.1).
    #[arg(long, short = 'a')]
    address: Option<String>,
    /// Config file to take the address from (default: as `kestrel broker`).
    #[arg(long, short = 'c')]
    config: Option<PathBuf>,
    /// Give up after this long (e.g. "3s", "500ms").
    #[arg(long, default_value = "3s", value_parser = Dur::parse)]
    timeout: Dur,
    /// Print nothing; only the exit code tells.
    #[arg(long, short = 'q')]
    quiet: bool,
    /// Don't verify the broker's TLS certificate (local liveness checks
    /// only; the connection is still encrypted).
    #[arg(long)]
    insecure: bool,
    #[command(flatten)]
    security: SecurityArgs,
}

/// Runs `kestrel health`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature is fixed by the CLI contract"
)]
pub fn run(args: HealthArgs) -> ExitCode {
    let quiet = args.quiet;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            if !quiet {
                eprintln!("unhealthy: cannot start the async runtime: {err}");
            }
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(check(&args)) {
        Ok(verdict) => {
            if !quiet {
                println!("ok: {verdict}");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            if !quiet {
                eprintln!("unhealthy: {message}");
            }
            ExitCode::FAILURE
        }
    }
}

/// `host` and `port` of the broker to check.
fn target(args: &HealthArgs) -> Result<(String, u16), String> {
    let default_port = args.security.default_port();
    if let Some(address) = &args.address {
        return split_address(address, default_port);
    }
    let settings = config::load(args.config.as_deref(), &|name| std::env::var(name).ok())
        .map_err(|err| err.to_string())?;
    let mut bind: SocketAddr = settings.broker.bind;
    // Listening on "every interface" means localhost reaches it too.
    if bind.ip().is_unspecified() {
        bind.set_ip(if bind.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    Ok((bind.ip().to_string(), bind.port()))
}

/// `host`, `host:port`, `[v6]:port`, a bare IPv6 address → (host, port).
fn split_address(address: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return Ok((socket.ip().to_string(), socket.port()));
    }
    if address.parse::<std::net::IpAddr>().is_ok() {
        return Ok((address.to_owned(), default_port));
    }
    match address.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port
                .parse()
                .map_err(|_| format!("{address}: invalid port {port:?}"))?;
            Ok((host.to_owned(), port))
        }
        _ => Ok((address.to_owned(), default_port)),
    }
}

async fn check(args: &HealthArgs) -> Result<String, String> {
    let (host, port) = target(args)?;
    let resolved = args
        .security
        .resolve(&host, args.insecure, &|name| std::env::var(name).ok())
        .map_err(|err| format!("{err:#}"))?;
    let mut options = ClientOptions::new(format!("kestrel-health-{}", std::process::id()));
    options.keep_alive_secs = 10;
    options.username = resolved.username;
    options.password = resolved.password;
    options.connect_timeout_ms = u64::try_from(args.timeout.0.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);

    let at = format!("{host}:{port}");
    // The CONNACK wait is bounded by `connect_timeout_ms` inside the
    // client; this outer timeout also covers DNS and anything else.
    let attempt = AsyncClient::connect_with((host.as_str(), port), &resolved.transport, options);
    let outcome = tokio::time::timeout(args.timeout.0, attempt)
        .await
        .map_err(|_| format!("{at}: no answer within {}", args.timeout))?;
    match outcome {
        Ok((client, _messages)) => {
            // Polite goodbye; failure here doesn't change the verdict.
            let _ = client.disconnect().await;
            Ok(format!("broker at {at} answered CONNACK Success"))
        }
        Err(ClientError::ConnectRefused(
            code @ (ReasonCode::BadUserNameOrPassword | ReasonCode::NotAuthorized),
        )) => Ok(format!(
            "broker at {at} answered (CONNACK {code:?}: it is up, but refused our credentials)"
        )),
        Err(err) => Err(format!("{at}: {:#}", conn::explain(err))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let split = |a: &str| split_address(a, 8883).unwrap();
        assert_eq!(split("localhost"), ("localhost".into(), 8883));
        assert_eq!(split("localhost:1884"), ("localhost".into(), 1884));
        assert_eq!(split("127.0.0.1:9"), ("127.0.0.1".into(), 9));
        assert_eq!(split("[::1]:9"), ("::1".into(), 9));
        assert_eq!(split("::1"), ("::1".into(), 8883));
        assert!(split_address("host:port", 8883).is_err());
    }
}
