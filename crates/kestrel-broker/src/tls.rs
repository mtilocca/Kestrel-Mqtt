//! The TLS listener's configuration: certificates, client authentication,
//! CRLs, and mapping a client certificate to a user (ADR-063).
//!
//! ```text
//!   TlsSettings (paths, from the config file)
//!        │ build_server_config: read PEM files, check key permissions,
//!        │ check expiry, build the client-certificate verifier (CA + CRLs)
//!        ▼
//!   rustls::ServerConfig ──► TlsServer (ArcSwap) ──► each accept: TlsAcceptor
//!                                 ▲
//!   SIGHUP: build a new one ──────┘ swap only if *everything* loaded
//! ```
//!
//! **Reload.** Every accepted connection asks [`TlsServer::current`] for the
//! configuration *now* and keeps that `Arc` for its handshake. A reload
//! builds a complete new `ServerConfig` (certificate, key, client CA, CRLs)
//! and swaps it in one atomic store (`arc-swap`): no handshake ever sees half
//! of a reload. We swap the whole `ServerConfig` rather than only the
//! certificate (a `ResolvesServerCert`) because the client CA and the CRLs
//! live in the verifier, which is part of the config too. Existing
//! connections keep the TLS session they have.
//!
//! **Crypto provider:** `ring` (ADR-056), TLS 1.3 and 1.2 only, rustls'
//! default cipher suites (all AEAD, forward secret), ALPN `mqtt`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use x509_parser::extensions::GeneralName;

/// ALPN protocol id for MQTT (registered with IANA).
pub const ALPN_MQTT: &[u8] = b"mqtt";

/// Oldest TLS version accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.2 and 1.3.
    V1_2,
    /// TLS 1.3 only.
    V1_3,
}

/// Whether clients present a certificate (mTLS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// No client certificates asked for.
    Off,
    /// Asked for; a client without one authenticates with a password.
    Optional,
    /// Required: no certificate, no connection.
    Required,
}

/// Which certificate field becomes the username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySource {
    /// The subject's Common Name.
    CommonName,
    /// The first DNS name in the Subject Alternative Names.
    SanDns,
    /// The first URI in the Subject Alternative Names.
    SanUri,
}

/// Paths and choices from the `[tls]` config section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    /// Server certificate chain (PEM).
    pub cert_file: PathBuf,
    /// Server private key (PEM); must not be group/world accessible.
    pub key_file: PathBuf,
    /// Oldest TLS version.
    pub min_version: TlsVersion,
    /// Client certificates.
    pub client_auth: ClientAuth,
    /// CA(s) that sign client certificates (PEM). Required unless
    /// `client_auth` is off.
    pub client_ca_file: Option<PathBuf>,
    /// Certificate revocation lists (PEM or DER), checked for every client
    /// certificate (ADR-057).
    pub crl_files: Vec<PathBuf>,
    /// Certificate field → username.
    pub identity: IdentitySource,
}

/// A TLS configuration problem (startup: exit 2; reload: keep the old one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsError(pub String);

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsError {}

fn err(path: &Path, what: impl fmt::Display) -> TlsError {
    TlsError(format!("{}: {what}", path.display()))
}

/// Refuses a private key file that others could read (docs/04 §2): group
/// or world may have no access at all (mode 0600 or stricter). On non-Unix
/// systems there are no such mode bits; nothing to check.
///
/// One exception (ADR-068, for the systemd unit's static `kestrel` user):
/// **0640 owned by root**, i.e. `root:kestrel`. Only root can change such a
/// file, and only members of its group can read it; give that group to the
/// broker's user alone (never `users`, `staff` or the like). Anything else
/// readable by the group, or anything for others, is refused.
pub fn check_key_permissions(path: &Path) -> Result<(), TlsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(path).map_err(|e| err(path, e))?;
        let mode = meta.permissions().mode() & 0o777;
        let group_other_bits = mode & 0o077;
        let private = group_other_bits == 0;
        let root_group_read = group_other_bits == 0o040 && meta.uid() == 0;
        if !private && !root_group_read {
            return Err(err(
                path,
                format!(
                    "private key is accessible by group or others (mode {mode:o}); use                      `chmod 600` (file owned by the broker's user), or 0640 owned by root                      with a group only the broker's user is in"
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| err(path, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| err(path, e))?;
    if certs.is_empty() {
        return Err(err(path, "no certificate found (expected PEM)"));
    }
    Ok(certs)
}

/// Refuses a certificate that is expired or not yet valid.
fn check_validity(path: &Path, der: &CertificateDer<'_>) -> Result<(), TlsError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| err(path, format!("can't parse the certificate: {e}")))?;
    let now = now_unix();
    let validity = cert.validity();
    if validity.not_after.timestamp() < now {
        return Err(err(
            path,
            format!("certificate expired on {}", validity.not_after),
        ));
    }
    if validity.not_before.timestamp() > now {
        return Err(err(
            path,
            format!("certificate not valid before {}", validity.not_before),
        ));
    }
    Ok(())
}

/// Loads CRLs (PEM, or a single DER file); refuses an expired one (ADR-057).
fn load_crls(paths: &[PathBuf]) -> Result<Vec<CertificateRevocationListDer<'static>>, TlsError> {
    let mut crls = Vec::new();
    for path in paths {
        let bytes = std::fs::read(path).map_err(|e| err(path, e))?;
        let mut found: Vec<CertificateRevocationListDer<'static>> =
            CertificateRevocationListDer::pem_slice_iter(&bytes)
                .collect::<Result<_, _>>()
                .map_err(|e| err(path, e))?;
        if found.is_empty() {
            found.push(CertificateRevocationListDer::from(bytes)); // DER
        }
        for crl in &found {
            let (_, parsed) = x509_parser::parse_x509_crl(crl)
                .map_err(|e| err(path, format!("not a valid CRL: {e}")))?;
            if let Some(next) = parsed.next_update()
                && next.timestamp() < now_unix()
            {
                return Err(err(
                    path,
                    format!("CRL expired (next update was due {next}); publish a fresh one"),
                ));
            }
        }
        crls.extend(found);
    }
    Ok(crls)
}

fn client_verifier(
    settings: &TlsSettings,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
    if settings.client_auth == ClientAuth::Off {
        return Ok(WebPkiClientVerifier::no_client_auth());
    }
    let Some(ca_file) = &settings.client_ca_file else {
        return Err(TlsError(
            "tls.client_auth needs tls.client_ca_file (the CA that signs client certificates)"
                .into(),
        ));
    };
    let mut roots = RootCertStore::empty();
    for cert in load_certs(ca_file)? {
        roots.add(cert).map_err(|e| err(ca_file, e))?;
    }
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
    let crls = load_crls(&settings.crl_files)?;
    if !crls.is_empty() {
        // An expired CRL later on refuses clients rather than silently
        // trusting revoked certificates (fail closed).
        builder = builder.with_crls(crls).enforce_revocation_expiration();
    }
    if settings.client_auth == ClientAuth::Optional {
        builder = builder.allow_unauthenticated();
    }
    builder
        .build()
        .map_err(|e| TlsError(format!("client certificate verifier: {e}")))
}

/// Builds the rustls server configuration from files. Everything is read
/// and checked here, so a reload either fully succeeds or changes nothing.
pub fn build_server_config(settings: &TlsSettings) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&SupportedProtocolVersion] = match settings.min_version {
        TlsVersion::V1_2 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersion::V1_3 => &[&rustls::version::TLS13],
    };
    let certs = load_certs(&settings.cert_file)?;
    if let Some(leaf) = certs.first() {
        check_validity(&settings.cert_file, leaf)?;
    }
    check_key_permissions(&settings.key_file)?;
    let key =
        PrivateKeyDer::from_pem_file(&settings.key_file).map_err(|e| err(&settings.key_file, e))?;
    let verifier = client_verifier(settings, &provider)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| TlsError(format!("TLS versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| TlsError(format!("certificate and key don't fit together: {e}")))?;
    config.alpn_protocols = vec![ALPN_MQTT.to_vec()];
    Ok(config)
}

/// One loaded TLS configuration and how to name its clients.
#[derive(Debug)]
pub struct TlsState {
    /// For `TlsAcceptor::from`.
    pub config: Arc<ServerConfig>,
    /// Certificate field → username.
    pub identity: IdentitySource,
}

/// The TLS configuration the listener uses, swappable at runtime.
#[derive(Debug)]
pub struct TlsServer {
    current: ArcSwap<TlsState>,
}

impl TlsServer {
    /// Loads everything from `settings`.
    pub fn new(settings: &TlsSettings) -> Result<Self, TlsError> {
        Ok(Self {
            current: ArcSwap::from_pointee(Self::load(settings)?),
        })
    }

    fn load(settings: &TlsSettings) -> Result<TlsState, TlsError> {
        Ok(TlsState {
            config: Arc::new(build_server_config(settings)?),
            identity: settings.identity,
        })
    }

    /// Reloads (SIGHUP): on any error the current configuration stays.
    pub fn reload(&self, settings: &TlsSettings) -> Result<(), TlsError> {
        let state = Self::load(settings)?;
        self.current.store(Arc::new(state));
        Ok(())
    }

    /// The configuration to use for a handshake starting now.
    #[must_use]
    pub fn current(&self) -> Arc<TlsState> {
        self.current.load_full()
    }
}

/// The username a client certificate maps to, or `None` if the field is
/// missing or unusable (empty, over 256 characters, control characters).
/// A SAN URI contains `/` and `:`; that's fine as a username: the ACL's
/// `%u` substitution refuses values with `/`, `+`, `#` or a leading `$`
/// (ADR-059), so such a name simply never matches a `%u` rule.
#[must_use]
pub fn certificate_identity(der: &[u8], source: IdentitySource) -> Option<Arc<str>> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let value = match source {
        IdentitySource::CommonName => cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_owned),
        IdentitySource::SanDns | IdentitySource::SanUri => {
            let san = cert.subject_alternative_name().ok()??;
            san.value
                .general_names
                .iter()
                .find_map(|name| match (source, name) {
                    (IdentitySource::SanDns, GeneralName::DNSName(s))
                    | (IdentitySource::SanUri, GeneralName::URI(s)) => Some((*s).to_owned()),
                    _ => None,
                })
        }
    }?;
    let usable =
        !value.is_empty() && value.chars().count() <= 256 && !value.chars().any(char::is_control);
    usable.then(|| Arc::from(value))
}
