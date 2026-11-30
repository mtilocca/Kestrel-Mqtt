//! `kestrel health`: does the local broker answer? Exit 0 yes, 1 no.
//!
//! For Docker `HEALTHCHECK` and systemd/monitoring scripts. It does what a
//! client does, minimally: TCP connect, CONNECT, wait for CONNACK "Success",
//! DISCONNECT. A plain TCP connect would also succeed on a broker whose
//! router is stuck; a CONNACK proves the accept loop, the connection task
//! and the router all work.
//!
//! Blocking `std::net`, no async runtime: one request/response with
//! timeouts doesn't need one, and the check stays cheap.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use kestrel_codec::{Connect, Disconnect, Packet, ReasonCode, decode, encode};

use crate::config::{self, Dur};

/// Arguments of `kestrel health`.
#[derive(Debug, clap::Args)]
pub struct HealthArgs {
    /// Broker address. Default: `listener.bind` from the config file (a
    /// wildcard address like 0.0.0.0 becomes 127.0.0.1).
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
}

/// Runs `kestrel health`; the exit code is the process's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature is fixed by the CLI contract"
)]
pub fn run(args: HealthArgs) -> ExitCode {
    match check(&args) {
        Ok(address) => {
            if !args.quiet {
                println!("ok: broker at {address} answered CONNACK Success");
            }
            ExitCode::SUCCESS
        }
        Err(message) => {
            if !args.quiet {
                eprintln!("unhealthy: {message}");
            }
            ExitCode::FAILURE
        }
    }
}

fn target(args: &HealthArgs) -> Result<SocketAddr, String> {
    if let Some(address) = &args.address {
        return address
            .to_socket_addrs()
            .map_err(|err| format!("{address}: {err}"))?
            .next()
            .ok_or_else(|| format!("{address}: no address"));
    }
    let settings = config::load(args.config.as_deref(), &|name| std::env::var(name).ok())
        .map_err(|err| err.to_string())?;
    let mut bind = settings.broker.bind;
    // Listening on "every interface" means localhost reaches it too.
    if bind.ip().is_unspecified() {
        bind.set_ip(if bind.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    Ok(bind)
}

fn check(args: &HealthArgs) -> Result<SocketAddr, String> {
    let address = target(args)?;
    let timeout = args.timeout.0.max(Duration::from_millis(1));
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| format!("timeout {} is too large", args.timeout))?;
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("no answer within {}", args.timeout))
    };

    let mut stream =
        TcpStream::connect_timeout(&address, timeout).map_err(|err| format!("{address}: {err}"))?;
    let _ = stream.set_nodelay(true);

    let mut out = BytesMut::new();
    let id = format!("kestrel-health-{}", std::process::id());
    encode(&Packet::Connect(Box::new(Connect::new(id, 10))), &mut out)
        .map_err(|err| format!("encode CONNECT: {err:?}"))?;
    stream
        .set_write_timeout(Some(remaining()?))
        .and_then(|()| stream.write_all(&out))
        .map_err(|err| format!("{address}: send CONNECT: {err}"))?;

    // Read until one whole packet decodes (TCP may split it).
    let mut buf = BytesMut::new();
    let mut chunk = [0u8; 512];
    let packet = loop {
        if let Some(packet) =
            decode(&mut buf, 64 * 1024).map_err(|err| format!("bad reply: {err:?}"))?
        {
            break packet;
        }
        stream
            .set_read_timeout(Some(remaining()?))
            .map_err(|err| err.to_string())?;
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("{address}: waiting for CONNACK: {err}"))?;
        if n == 0 {
            return Err(format!("{address}: connection closed before CONNACK"));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };

    let Packet::ConnAck(connack) = packet else {
        return Err(format!("expected CONNACK, got {packet:?}"));
    };
    if connack.reason_code != ReasonCode::Success {
        return Err(format!("broker refused: {:?}", connack.reason_code));
    }
    // Polite goodbye; failure here doesn't change the verdict.
    out.clear();
    if encode(
        &Packet::Disconnect(Disconnect::new(ReasonCode::Success)),
        &mut out,
    )
    .is_ok()
    {
        let _ = stream.write_all(&out);
    }
    Ok(address)
}
