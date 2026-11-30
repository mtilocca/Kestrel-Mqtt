//! What `kestrel pub` and `kestrel sub` share: connection flags, argument
//! parsers, the tokio runtime, and how errors become exit codes.
//!
//! Exit codes: 0 success, 1 connection or protocol failure (refused,
//! unreachable, dropped, a message or subscription refused), 2 usage error
//! (bad flags; clap itself also exits with 2).

use std::fmt;
use std::future::Future;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use clap::Args;
use kestrel_client::{AsyncClient, ClientOptions, Messages, QoS, TopicFilter, TopicName};

/// Connection flags (docs/06-cli.md "Shared connection flags"). Phase 5:
/// plain TCP to port 1884, the broker's default; TLS flags arrive in Phase 6.
/// `Debug` hides the password.
#[derive(Args)]
pub struct ConnArgs {
    /// Broker host name or IP address.
    #[arg(short = 'H', long, default_value = "localhost")]
    pub host: String,
    /// Broker port.
    #[arg(short = 'p', long, default_value_t = 1884)]
    pub port: u16,
    /// Client identifier. Empty (the default) lets the broker assign one.
    #[arg(short = 'i', long, default_value = "")]
    pub client_id: String,
    /// Keep-alive in seconds (0 disables it).
    #[arg(short = 'k', long, default_value_t = 60)]
    pub keepalive: u16,
    /// User name.
    #[arg(short = 'u', long)]
    pub username: Option<String>,
    /// Password. Visible in `ps` and shell history: prefer the
    /// `KESTREL_PASSWORD` environment variable.
    #[arg(short = 'P', long)]
    pub password: Option<String>,
    /// Keep the session when disconnected (Clean Start = 0). Needs `-i`.
    /// Without `--session-expiry`, asks for a session that never expires
    /// (the broker may cap it).
    #[arg(short = 'c', long = "no-clean")]
    pub no_clean: bool,
    /// Session Expiry Interval in seconds: how long the broker keeps the
    /// session (subscriptions, queued messages) after we disconnect.
    #[arg(long, value_name = "SECONDS")]
    pub session_expiry: Option<u32>,
}

impl std::fmt::Debug for ConnArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnArgs")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("client_id", &self.client_id)
            .field("keepalive", &self.keepalive)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("no_clean", &self.no_clean)
            .field("session_expiry", &self.session_expiry)
            .finish()
    }
}

impl ConnArgs {
    /// The client options these flags describe.
    pub fn options(&self) -> anyhow::Result<ClientOptions> {
        if self.no_clean && self.client_id.is_empty() {
            return Err(usage("-c/--no-clean needs a fixed client id (-i)"));
        }
        let mut options = ClientOptions::new(self.client_id.clone());
        options.keep_alive_secs = self.keepalive;
        options.clean_start = !self.no_clean;
        options.session_expiry_secs = match (self.session_expiry, self.no_clean) {
            (Some(secs), _) => secs,
            // 0xFFFF_FFFF means "never expires" (spec 3.1.2.11.2).
            (None, true) => u32::MAX,
            (None, false) => 0,
        };
        options.username.clone_from(&self.username);
        options.password = self
            .password
            .clone()
            .or_else(|| std::env::var("KESTREL_PASSWORD").ok())
            .map(Bytes::from);
        Ok(options)
    }

    /// Opens the connection and waits for CONNACK.
    pub async fn connect(&self) -> anyhow::Result<(AsyncClient, Messages)> {
        let options = self.options()?;
        AsyncClient::connect((self.host.as_str(), self.port), options)
            .await
            .with_context(|| format!("cannot connect to {}:{}", self.host, self.port))
    }
}

/// A usage error: wrong flags, exit code 2.
#[derive(Debug)]
pub struct Usage(pub String);

impl fmt::Display for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

/// Wraps a message as a usage error.
pub fn usage(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Usage(message.into()))
}

/// Runs `task` on a single-threaded tokio runtime and turns the result into
/// an exit code. One thread is plenty for one connection.
pub fn run_async(name: &str, task: impl Future<Output = anyhow::Result<()>>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("kestrel {name}: cannot start the async runtime: {err}");
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(task) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // `{:#}` prints the whole context chain on one line:
            // "cannot connect to localhost:1884: I/O error: Connection refused".
            eprintln!("kestrel {name}: {err:#}");
            if err.is::<Usage>() {
                ExitCode::from(2)
            } else {
                ExitCode::from(1)
            }
        }
    }
}

// --- argument parsers (clap calls these; an error is a usage error) --------

/// `0`, `1` or `2`.
pub fn parse_qos(s: &str) -> Result<QoS, String> {
    match s {
        "0" => Ok(QoS::AtMostOnce),
        "1" => Ok(QoS::AtLeastOnce),
        "2" => Ok(QoS::ExactlyOnce),
        _ => Err("QoS must be 0, 1 or 2".into()),
    }
}

/// A topic name to publish to (no wildcards).
pub fn parse_topic(s: &str) -> Result<TopicName, String> {
    TopicName::parse(s).map_err(|err| err.to_string())
}

/// A topic filter to subscribe to (wildcards allowed).
pub fn parse_filter(s: &str) -> Result<TopicFilter, String> {
    TopicFilter::parse(s).map_err(|err| err.to_string())
}

/// `key=value`, for user properties.
pub fn parse_key_value(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .ok_or_else(|| "expected key=value".into())
}

/// A duration: `250ms`, `2s`, `1m`, or a bare number of milliseconds.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let (number, unit) = s
        .find(|c: char| !c.is_ascii_digit())
        .map_or((s, ""), |at| s.split_at(at));
    let n: u64 = number
        .parse()
        .map_err(|_| format!("invalid duration {s:?} (try 500ms, 2s, 1m)"))?;
    match unit {
        "" | "ms" => Ok(Duration::from_millis(n)),
        "s" => Ok(Duration::from_secs(n)),
        "m" => Ok(Duration::from_secs(n.saturating_mul(60))),
        _ => Err(format!("unknown unit in {s:?} (use ms, s or m)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("250"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(parse_duration("1m"), Ok(Duration::from_secs(60)));
        assert!(parse_duration("1h").is_err());
        assert!(parse_duration("ms").is_err());
    }

    #[test]
    fn key_values_split_at_the_first_equals() {
        assert_eq!(
            parse_key_value("a=b=c"),
            Ok(("a".to_owned(), "b=c".to_owned()))
        );
        assert!(parse_key_value("novalue").is_err());
    }

    #[test]
    fn persistent_sessions_need_a_client_id() {
        let mut args = ConnArgs {
            host: "localhost".into(),
            port: 1884,
            client_id: String::new(),
            keepalive: 60,
            username: None,
            password: None,
            no_clean: true,
            session_expiry: None,
        };
        assert!(args.options().unwrap_err().is::<Usage>());
        args.client_id = "me".into();
        let options = args.options().unwrap();
        assert!(!options.clean_start);
        assert_eq!(options.session_expiry_secs, u32::MAX);
    }

    #[test]
    fn debug_hides_the_password() {
        let args = ConnArgs {
            host: "localhost".into(),
            port: 1884,
            client_id: "me".into(),
            keepalive: 60,
            username: Some("user".into()),
            password: Some("hunter2".into()),
            no_clean: false,
            session_expiry: None,
        };
        let shown = format!("{args:?} {:?}", args.options().unwrap());
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
}
