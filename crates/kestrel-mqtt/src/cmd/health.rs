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
//! needs no credentials, and **never sends any** (review finding F2): not
//! even the development ones. A probe that runs every few seconds, often
//! with `--insecure`, must not hand the admin password to whatever listens
//! on the port, nor cost the broker a password hash and a failed-login
//! record. Other refusals (`0x88` server unavailable, `0x89` busy…) and TLS
//! failures are unhealthy.
//!
//! `--insecure` skips verifying the broker's certificate: a liveness probe
//! on the same host shouldn't fail just because certificates aren't set up
//! for it. Only `health` has it: it sends no data worth protecting.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use kestrel_client::{AsyncClient, ClientError, ClientOptions, ReasonCode};

use super::conn::{self, TlsArgs};
use crate::config::{self, Dur};

/// Arguments of `kestrel health`. No credential flags: it connects
/// anonymously, and a refusal of that (`0x86`/`0x87`) still means "alive".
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
    tls: TlsArgs,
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
    let default_port = args.tls.default_port();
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

/// The CONNECT a probe sends: anonymous, short keep-alive, the probe's
/// timeout for CONNACK.
fn probe_options(timeout: std::time::Duration) -> ClientOptions {
    let mut options = ClientOptions::new(format!("kestrel-health-{}", std::process::id()));
    options.keep_alive_secs = 10;
    options.connect_timeout_ms = u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    options
}

async fn check(args: &HealthArgs) -> Result<String, String> {
    let (host, port) = target(args)?;
    let (transport, expected_ca) = args
        .tls
        .resolve(&host, args.insecure, &|name| std::env::var(name).ok())
        .map_err(|err| format!("{err:#}"))?;
    let options = probe_options(args.timeout.0);

    let at = conn::host_port(&host, port);
    // The CONNACK wait is bounded by `connect_timeout_ms` inside the
    // client; this outer timeout also covers DNS and anything else.
    let attempt = AsyncClient::connect_with((host.as_str(), port), &transport, options);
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
        Err(err) => {
            let other = format!("-a 127.0.0.1:{port}");
            let target = conn::Target {
                host: &host,
                port,
                expected_ca: expected_ca.as_deref(),
                other_address: &other,
            };
            Err(format!("{:#}", conn::explain(err, &target)))
        }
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

    /// A fake broker that records the CONNECT and refuses it with 0x87:
    /// the probe still calls that "alive", and sent no credentials (F2).
    #[tokio::test]
    async fn sends_no_credentials_and_counts_a_refusal_as_alive() {
        use bytes::BytesMut;
        use kestrel_codec::{ConnAck, Packet, decode, encode};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = BytesMut::new();
            let connect = loop {
                if let Some(packet) = decode(&mut buf, 1 << 20).unwrap() {
                    break packet;
                }
                socket.read_buf(&mut buf).await.unwrap();
            };
            let mut out = BytesMut::new();
            let refusal = ConnAck::new(ReasonCode::NotAuthorized);
            encode(&Packet::ConnAck(Box::new(refusal)), &mut out).unwrap();
            socket.write_all(&out).await.unwrap();
            connect
        });

        let args = HealthArgs {
            address: Some(addr.to_string()),
            config: None,
            timeout: Dur(std::time::Duration::from_secs(3)),
            quiet: true,
            insecure: false,
            tls: TlsArgs {
                no_tls: true,
                ..TlsArgs::default()
            },
        };
        let verdict = check(&args).await.unwrap();
        assert!(verdict.contains("NotAuthorized"), "{verdict}");
        let Packet::Connect(connect) = server.await.unwrap() else {
            panic!("expected CONNECT");
        };
        assert_eq!(connect.username, None);
        assert!(connect.password.is_none());
        assert!(
            probe_options(std::time::Duration::from_secs(1))
                .username
                .is_none()
        );
    }
}
