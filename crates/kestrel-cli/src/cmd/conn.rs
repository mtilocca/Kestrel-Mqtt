//! What `kestrel pub`, `sub` and `health` share: connection and security
//! flags, development-credential discovery (ADR-058, ADR-062), argument
//! parsers, the tokio runtime, and how errors become exit codes.
//!
//! Exit codes: 0 success, 1 connection or protocol failure (refused,
//! unreachable, dropped, a message or subscription refused), 2 usage error
//! (bad flags or unreadable files; clap itself also exits with 2).
//!
//! ```text
//!   flags ──► SecurityArgs::resolve ──► Transport (TLS or TCP) + username/password
//!               │  host is loopback and nothing given?
//!               └► <state_dir>/dev-ca.pem, admin-password (ADR-058)
//! ```

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use clap::Args;
use kestrel_client::{
    AsyncClient, ClientError, ClientOptions, Messages, QoS, TopicFilter, TopicName, Transport,
    insecure_tls_config, tls_config,
};

use crate::dev_credentials;

/// Default TLS port (docs/06-cli.md, ADR-058).
pub const TLS_PORT: u16 = 8883;
/// Default port with `--no-tls` (a broker's `[listener.plain]`).
pub const PLAIN_PORT: u16 = 1883;

/// TLS and credential flags, shared by `pub`, `sub` and `health`.
/// `Debug` (below) hides the password.
#[derive(Args, Default)]
pub struct SecurityArgs {
    /// Plain TCP instead of TLS (default port then 1883). Only for a
    /// broker's explicitly insecure `[listener.plain]`: everything,
    /// password included, crosses the network unencrypted.
    #[arg(long)]
    pub no_tls: bool,
    /// CA certificate(s) (PEM) to verify the broker with. Default for
    /// localhost: the broker's development CA, if readable.
    #[arg(long, value_name = "PEM")]
    pub cafile: Option<PathBuf>,
    /// Client certificate (PEM) for mutual TLS; needs `--key`.
    #[arg(long, value_name = "PEM", requires = "key")]
    pub cert: Option<PathBuf>,
    /// Private key (PEM) of `--cert`.
    #[arg(long, value_name = "PEM", requires = "cert")]
    pub key: Option<PathBuf>,
    /// User name. Default for localhost: the development `admin` user, if
    /// its password file is readable.
    #[arg(short = 'u', long)]
    pub username: Option<String>,
    /// Password. Visible in `ps` and shell history: prefer
    /// `--password-file` or the `KESTREL_PASSWORD` environment variable.
    #[arg(short = 'P', long, conflicts_with = "password_file")]
    pub password: Option<String>,
    /// Read the password from this file (first line).
    #[arg(long, value_name = "PATH")]
    pub password_file: Option<PathBuf>,
    /// Print which CA and credentials were used (to stderr).
    #[arg(long)]
    pub debug: bool,
}

impl fmt::Debug for SecurityArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityArgs")
            .field("no_tls", &self.no_tls)
            .field("cafile", &self.cafile)
            .field("cert", &self.cert)
            .field("key", &self.key)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_file", &self.password_file)
            .finish_non_exhaustive()
    }
}

/// What [`SecurityArgs::resolve`] decided.
pub struct Resolved {
    /// TLS (with its CA, identity and server name) or plain TCP.
    pub transport: Transport,
    /// CONNECT user name.
    pub username: Option<String>,
    /// CONNECT password.
    pub password: Option<Bytes>,
}

impl fmt::Debug for Resolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolved")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

/// Reads environment variables; a parameter so tests can fake it.
pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

impl SecurityArgs {
    /// The port to use when none was given.
    #[must_use]
    pub fn default_port(&self) -> u16 {
        if self.no_tls { PLAIN_PORT } else { TLS_PORT }
    }

    /// Turns the flags into a transport and credentials for `host`.
    ///
    /// Explicit flags win. For a loopback `host` (`localhost`, `127.0.0.1`,
    /// `::1`), what wasn't given comes from the broker's development
    /// credentials (ADR-058): the dev CA when there's no `--cafile`, the
    /// `admin` user when there's no `-u` / `-P` / `--password-file` /
    /// `KESTREL_PASSWORD`. `insecure` (health only) skips server
    /// certificate verification.
    ///
    /// # Errors
    /// A usage error for unreadable or unusable files, TLS without any CA,
    /// TLS-only flags with `--no-tls`, or an `admin-password` file that
    /// others can read or another user owns.
    pub fn resolve(&self, host: &str, insecure: bool, env: Env<'_>) -> anyhow::Result<Resolved> {
        let note = |message: String| {
            if self.debug {
                eprintln!("kestrel: {message}");
            }
        };
        let state_dir = is_loopback(host)
            .then(|| dev_credentials::default_state_dir(env))
            .flatten();

        // Credentials: -P, else --password-file, else $KESTREL_PASSWORD.
        let mut password = match (&self.password, &self.password_file) {
            (Some(password), _) => Some(password.clone()),
            (None, Some(path)) => Some(read_password(path)?),
            (None, None) => env("KESTREL_PASSWORD"),
        };
        let mut username = self.username.clone();
        if username.is_none()
            && password.is_none()
            && let Some(dir) = &state_dir
        {
            let path = dir.join(dev_credentials::ADMIN_PASSWORD);
            match read_private_secret(&path)? {
                Some(secret) => {
                    note(format!(
                        "using development credentials from {}",
                        path.display()
                    ));
                    username = Some(dev_credentials::ADMIN_USER.to_owned());
                    password = Some(secret);
                }
                None => note(format!("no readable {}", path.display())),
            }
        }

        let transport = if self.no_tls {
            if self.cafile.is_some() || self.cert.is_some() || insecure {
                return Err(usage(
                    "--cafile, --cert, --key and --insecure need TLS (drop --no-tls)",
                ));
            }
            note("plain TCP (--no-tls): nothing is encrypted".to_owned());
            Transport::Tcp
        } else {
            let config = if insecure {
                note("TLS without verifying the server certificate (--insecure)".to_owned());
                insecure_tls_config()?
            } else {
                let ca = self.ca_pem(state_dir.as_deref(), &note)?;
                let identity = match (&self.cert, &self.key) {
                    (Some(cert), Some(key)) => Some((read_file(cert)?, read_file(key)?)),
                    _ => None,
                };
                let identity = identity
                    .as_ref()
                    .map(|(cert, key)| (cert.as_slice(), key.as_slice()));
                tls_config(&ca, identity).map_err(|err| usage(err.to_string()))?
            };
            Transport::Tls {
                config,
                // `[::1]` is how a user may write an IPv6 literal; the
                // certificate check wants the bare address.
                server_name: host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned(),
            }
        };
        Ok(Resolved {
            transport,
            username,
            password: password.map(Bytes::from),
        })
    }

    /// The CA certificates to trust: `--cafile`, else the dev CA for
    /// loopback hosts.
    fn ca_pem(&self, state_dir: Option<&Path>, note: &dyn Fn(String)) -> anyhow::Result<Vec<u8>> {
        if let Some(path) = &self.cafile {
            return read_file(path);
        }
        if let Some(dir) = state_dir {
            let path = dir.join(dev_credentials::CA_CERT);
            if let Ok(pem) = std::fs::read(&path) {
                note(format!("trusting the development CA {}", path.display()));
                return Ok(pem);
            }
            note(format!("no readable {}", path.display()));
        }
        Err(usage(
            "TLS needs a CA to verify the broker: pass --cafile (or --no-tls for a plain listener)",
        ))
    }
}

/// `localhost`, `127.0.0.1`, `::1` and the rest of 127.0.0.0/8.
fn is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// A file named on the command line; unreadable = usage error.
fn read_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).map_err(|err| usage(format!("cannot read {}: {err}", path.display())))
}

/// The first line of a password file, without its line ending.
fn read_password(path: &Path) -> anyhow::Result<String> {
    let text = String::from_utf8(read_file(path)?)
        .map_err(|_| usage(format!("{} is not UTF-8 text", path.display())))?;
    Ok(text.lines().next().unwrap_or_default().to_owned())
}

/// Reads the development `admin-password` file, refusing one that isn't
/// private to us (ADR-058): readable by group/others, or owned by another
/// user. `Ok(None)`: absent or not readable by us (then we just don't use
/// development credentials).
fn read_private_secret(path: &Path) -> anyhow::Result<Option<String>> {
    let Ok(file) = std::fs::File::open(path) else {
        return Ok(None);
    };
    #[cfg(unix)]
    {
        // `MetadataExt` adds Unix-only fields (`mode`, `uid`) to
        // `std::fs::Metadata`. Checked on the open file, so the file can't
        // be swapped between the check and the read.
        use std::os::unix::fs::MetadataExt as _;
        let meta = file
            .metadata()
            .with_context(|| format!("cannot inspect {}", path.display()))?;
        if meta.mode() & 0o077 != 0 {
            return Err(usage(format!(
                "{} is readable by other users (mode {:o}); run `chmod 600` on it, \
                 or pass -u/-P explicitly",
                path.display(),
                meta.mode() & 0o777
            )));
        }
        let me = effective_uid().with_context(|| "cannot determine the current user")?;
        if meta.uid() != me {
            return Err(usage(format!(
                "{} belongs to another user (uid {}); pass -u/-P explicitly",
                path.display(),
                meta.uid()
            )));
        }
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut &file, &mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Some(text.lines().next().unwrap_or_default().to_owned()))
}

/// The process's effective user id, without `unsafe` or a new dependency:
/// the owner of a file we just created is us.
#[cfg(unix)]
fn effective_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt as _;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let path = std::env::temp_dir().join(format!(".kestrel-uid-{}-{nanos}", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    let uid = file.metadata().map(|meta| meta.uid());
    drop(file);
    let _ = std::fs::remove_file(&path);
    uid
}

/// Connection flags for `pub` and `sub` (docs/06-cli.md "Shared connection
/// flags"). Phase 6: TLS to port 8883 by default.
#[derive(Args, Debug)]
pub struct ConnArgs {
    /// Broker host name or IP address.
    #[arg(short = 'H', long, default_value = "localhost")]
    pub host: String,
    /// Broker port (default 8883, or 1883 with `--no-tls`).
    #[arg(short = 'p', long)]
    pub port: Option<u16>,
    /// Client identifier. Empty (the default) lets the broker assign one.
    #[arg(short = 'i', long, default_value = "")]
    pub client_id: String,
    /// Keep-alive in seconds (0 disables it).
    #[arg(short = 'k', long, default_value_t = 60)]
    pub keepalive: u16,
    /// Keep the session when disconnected (Clean Start = 0). Needs `-i`.
    /// Without `--session-expiry`, asks for a session that never expires
    /// (the broker may cap it).
    #[arg(short = 'c', long = "no-clean")]
    pub no_clean: bool,
    /// Session Expiry Interval in seconds: how long the broker keeps the
    /// session (subscriptions, queued messages) after we disconnect.
    #[arg(long, value_name = "SECONDS")]
    pub session_expiry: Option<u32>,
    #[command(flatten)]
    pub security: SecurityArgs,
}

impl ConnArgs {
    /// The port: `-p`, else the default for TLS or plain TCP.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.security.default_port())
    }

    /// The client options these flags describe (without credentials).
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
        Ok(options)
    }

    /// Opens the connection and waits for CONNACK.
    pub async fn connect(&self) -> anyhow::Result<(AsyncClient, Messages)> {
        let mut options = self.options()?;
        let resolved = self
            .security
            .resolve(&self.host, false, &|name| std::env::var(name).ok())?;
        options.username = resolved.username;
        options.password = resolved.password;
        let port = self.port();
        AsyncClient::connect_with((self.host.as_str(), port), &resolved.transport, options)
            .await
            .map_err(explain)
            .with_context(|| format!("cannot connect to {}:{port}", self.host))
    }
}

/// Adds a hint to the errors users hit most.
#[allow(clippy::needless_pass_by_value, reason = "used as `map_err(explain)`")]
pub fn explain(err: ClientError) -> anyhow::Error {
    let hint = match &err {
        ClientError::Tls(text) if text.contains("UnknownIssuer") => {
            " (the broker's certificate isn't signed by a trusted CA: pass --cafile)"
        }
        ClientError::Tls(text) if text.contains("NotValidForName") => {
            " (the certificate isn't valid for this host name: connect by the name it was issued for)"
        }
        ClientError::ConnectRefused(kestrel_client::ReasonCode::BadUserNameOrPassword) => {
            " (check -u/-P, --password-file or KESTREL_PASSWORD)"
        }
        ClientError::ConnectRefused(kestrel_client::ReasonCode::NotAuthorized) => {
            " (this user may not connect, or the client id belongs to another user)"
        }
        _ => "",
    };
    anyhow::anyhow!("{err}{hint}")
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
            // "cannot connect to localhost:8883: I/O error: Connection refused".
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

    fn conn(security: SecurityArgs) -> ConnArgs {
        ConnArgs {
            host: "localhost".into(),
            port: None,
            client_id: String::new(),
            keepalive: 60,
            no_clean: false,
            session_expiry: None,
            security,
        }
    }

    /// A fresh state directory under the system temp dir.
    fn state_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kestrel-conn-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes `contents` to `dir/name` with `mode` (Unix).
    fn write(dir: &Path, name: &str, contents: &str, mode: u32) {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    }

    /// A real PEM CA certificate (the TLS config parses it).
    fn ca_pem() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    fn env_for(dir: &Path) -> impl Fn(&str) -> Option<String> {
        let dir = dir.display().to_string();
        move |name: &str| (name == "KESTREL_STATE_DIR").then(|| dir.clone())
    }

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
        let mut args = conn(SecurityArgs::default());
        args.no_clean = true;
        assert!(args.options().unwrap_err().is::<Usage>());
        args.client_id = "me".into();
        let options = args.options().unwrap();
        assert!(!options.clean_start);
        assert_eq!(options.session_expiry_secs, u32::MAX);
    }

    #[test]
    fn debug_hides_the_password() {
        let args = conn(SecurityArgs {
            username: Some("user".into()),
            password: Some("hunter2".into()),
            ..SecurityArgs::default()
        });
        let resolved = SecurityArgs {
            password: Some("hunter2".into()),
            no_tls: true,
            ..SecurityArgs::default()
        }
        .resolve("example.com", false, &|_| None)
        .unwrap();
        let shown = format!("{args:?} {resolved:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn defaults_are_tls_on_8883_and_plain_on_1883() {
        assert_eq!(conn(SecurityArgs::default()).port(), 8883);
        let plain = conn(SecurityArgs {
            no_tls: true,
            ..SecurityArgs::default()
        });
        assert_eq!(plain.port(), 1883);
    }

    #[test]
    fn loopback_hosts() {
        for host in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "[::1]",
        ] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["example.com", "10.0.0.1", "localhost.example.com"] {
            assert!(!is_loopback(host), "{host}");
        }
    }

    #[test]
    fn development_credentials_are_found_for_localhost_only() {
        let dir = state_dir("found");
        write(&dir, dev_credentials::CA_CERT, &ca_pem(), 0o644);
        write(&dir, dev_credentials::ADMIN_PASSWORD, "s3cret", 0o600);
        let env = env_for(&dir);

        let local = SecurityArgs::default()
            .resolve("localhost", false, &env)
            .unwrap();
        assert_eq!(local.username.as_deref(), Some("admin"));
        assert_eq!(local.password.as_deref(), Some(&b"s3cret"[..]));
        assert!(
            matches!(local.transport, Transport::Tls { ref server_name, .. } if server_name == "localhost")
        );

        // Not for other hosts: no CA → a usage error, no credentials.
        let remote = SecurityArgs::default().resolve("broker.example", false, &env);
        assert!(remote.unwrap_err().is::<Usage>());
        let remote = SecurityArgs {
            no_tls: true,
            ..SecurityArgs::default()
        }
        .resolve("broker.example", false, &env)
        .unwrap();
        assert_eq!(remote.username, None);

        // Explicit credentials win over the development ones.
        let explicit = SecurityArgs {
            username: Some("alice".into()),
            password: Some("pw".into()),
            ..SecurityArgs::default()
        }
        .resolve("localhost", false, &env)
        .unwrap();
        assert_eq!(explicit.username.as_deref(), Some("alice"));
        assert_eq!(explicit.password.as_deref(), Some(&b"pw"[..]));

        // So does KESTREL_PASSWORD (with the default username: none).
        let with_env = |name: &str| {
            if name == "KESTREL_PASSWORD" {
                Some("from-env".to_owned())
            } else {
                env(name)
            }
        };
        let from_env = SecurityArgs::default()
            .resolve("localhost", false, &with_env)
            .unwrap();
        assert_eq!(from_env.username, None);
        assert_eq!(from_env.password.as_deref(), Some(&b"from-env"[..]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_shared_admin_password_file_is_refused() {
        let dir = state_dir("shared");
        write(&dir, dev_credentials::CA_CERT, &ca_pem(), 0o644);
        write(&dir, dev_credentials::ADMIN_PASSWORD, "s3cret", 0o640);
        let err = SecurityArgs::default()
            .resolve("localhost", false, &env_for(&dir))
            .unwrap_err();
        assert!(err.is::<Usage>());
        assert!(err.to_string().contains("readable by other users"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_file_first_line_and_conflicting_flags() {
        let dir = state_dir("pwfile");
        write(&dir, "pw", "line-one\nline-two\n", 0o600);
        let resolved = SecurityArgs {
            username: Some("u".into()),
            password_file: Some(dir.join("pw")),
            no_tls: true,
            ..SecurityArgs::default()
        }
        .resolve("example.com", false, &|_| None)
        .unwrap();
        assert_eq!(resolved.password.as_deref(), Some(&b"line-one"[..]));

        let tls_flag_without_tls = SecurityArgs {
            no_tls: true,
            cafile: Some(dir.join("pw")),
            ..SecurityArgs::default()
        }
        .resolve("example.com", false, &|_| None);
        assert!(tls_flag_without_tls.unwrap_err().is::<Usage>());
        let missing = SecurityArgs {
            cafile: Some(dir.join("absent.pem")),
            ..SecurityArgs::default()
        }
        .resolve("example.com", false, &|_| None);
        assert!(missing.unwrap_err().is::<Usage>());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn effective_uid_matches_our_files() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = state_dir("uid");
        let meta = std::fs::metadata(&dir).unwrap();
        assert_eq!(effective_uid().unwrap(), meta.uid());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
