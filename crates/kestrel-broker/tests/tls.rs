//! TLS, mTLS, CRLs, passwords and reload through the real accept loop, with
//! certificates made by `rcgen` for each test (ADR-063..067, exit criteria
//! S2, S3, S4, S6, S7).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use kestrel_broker::authn::{AuthSettings, BrokerAuthenticator};
use kestrel_broker::password::{self, HashParams, PasswordFile};
use kestrel_broker::tls::{ClientAuth, IdentitySource, TlsServer, TlsSettings, TlsVersion};
use kestrel_broker::{BrokerConfig, Listener, serve_listeners};
use kestrel_codec::{Connect, Packet, Password, ReasonCode};
use kestrel_session::MqttCodec;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;

const FAST: HashParams = HashParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

// ---------------------------------------------------------------------------
// A tiny PKI
// ---------------------------------------------------------------------------

struct Ca {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

fn ca(name: &str) -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Ca {
        cert_pem: cert.pem(),
        cert_der: cert.der().clone(),
        issuer: Issuer::new(params, key),
    }
}

struct Leaf {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    key_pem: String,
    key_der: Vec<u8>,
}

/// A certificate for `cn` (and `sans`) signed by `ca`, or self-signed.
fn leaf(
    ca: Option<&Ca>,
    cn: &str,
    sans: &[&str],
    serial: u64,
    valid_days: (i64, i64),
    server: bool,
) -> Leaf {
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    // `new` takes every name as DNS (or IP); "scheme://…" becomes a URI SAN.
    for san in &mut params.subject_alt_names {
        if let rcgen::SanType::DnsName(name) = san
            && name.as_str().contains("://")
        {
            *san = rcgen::SanType::URI(name.as_str().try_into().unwrap());
        }
    }
    params.serial_number = Some(SerialNumber::from(serial));
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now + time::Duration::days(valid_days.0);
    params.not_after = now + time::Duration::days(valid_days.1);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![if server {
        ExtendedKeyUsagePurpose::ServerAuth
    } else {
        ExtendedKeyUsagePurpose::ClientAuth
    }];
    let key = KeyPair::generate().unwrap();
    let cert = match ca {
        Some(ca) => params.signed_by(&key, &ca.issuer).unwrap(),
        None => params.self_signed(&key).unwrap(),
    };
    Leaf {
        cert_pem: cert.pem(),
        cert_der: cert.der().clone(),
        key_pem: key.serialize_pem(),
        key_der: key.serialize_der(),
    }
}

fn crl(ca: &Ca, revoked: &[u64], next_update_days: i64) -> String {
    let now = time::OffsetDateTime::now_utc();
    CertificateRevocationListParams {
        this_update: now - time::Duration::days(2),
        next_update: now + time::Duration::days(next_update_days),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|&serial| RevokedCertParams {
                serial_number: SerialNumber::from(serial),
                revocation_time: now - time::Duration::days(1),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca.issuer)
    .unwrap()
    .pem()
    .unwrap()
}

/// A fresh directory for one test's files.
fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kestrel-tls-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
}

/// Server files for `localhost` signed by a server CA; returns the CA (the
/// clients trust it) and settings for the given client authentication.
struct Setup {
    dir: PathBuf,
    server_ca: Ca,
    client_ca: Ca,
    settings: TlsSettings,
}

fn setup(name: &str, client_auth: ClientAuth) -> Setup {
    let dir = dir(name);
    let server_ca = ca("server CA");
    let client_ca = ca("client CA");
    let server = leaf(
        Some(&server_ca),
        "localhost",
        &["localhost"],
        1,
        (-1, 30),
        true,
    );
    write(&dir.join("server.pem"), &server.cert_pem, 0o644);
    write(&dir.join("server-key.pem"), &server.key_pem, 0o600);
    write(&dir.join("clients-ca.pem"), &client_ca.cert_pem, 0o644);
    let settings = TlsSettings {
        cert_file: dir.join("server.pem"),
        key_file: dir.join("server-key.pem"),
        min_version: TlsVersion::V1_2,
        client_auth,
        client_ca_file: (client_auth != ClientAuth::Off).then(|| dir.join("clients-ca.pem")),
        crl_files: Vec::new(),
        identity: IdentitySource::CommonName,
    };
    Setup {
        dir,
        server_ca,
        client_ca,
        settings,
    }
}

// ---------------------------------------------------------------------------
// A broker and a TLS client
// ---------------------------------------------------------------------------

struct Broker {
    addr: SocketAddr,
    tls: Arc<TlsServer>,
    shutdown: CancellationToken,
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn broker(settings: &TlsSettings, auth: AuthSettings, passwords: PasswordFile) -> Broker {
    broker_with(settings, auth, passwords, BrokerConfig::default()).await
}

async fn broker_with(
    settings: &TlsSettings,
    auth: AuthSettings,
    passwords: PasswordFile,
    mut config: BrokerConfig,
) -> Broker {
    let tls = Arc::new(TlsServer::new(settings).unwrap());
    config.connection.authenticator =
        Arc::new(BrokerAuthenticator::with_dummy_params(auth, passwords, FAST).unwrap());
    config.max_connection_rate_per_ip = None;
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(serve_listeners(
        vec![Listener::tls(tcp, Arc::clone(&tls))],
        config,
        shutdown.clone(),
    ));
    Broker {
        addr,
        tls,
        shutdown,
    }
}

struct ClientOptions<'a> {
    trust: &'a Ca,
    cert: Option<&'a Leaf>,
    alpn: Vec<Vec<u8>>,
    tls12_only: bool,
}

impl<'a> ClientOptions<'a> {
    fn trusting(trust: &'a Ca) -> Self {
        Self {
            trust,
            cert: None,
            alpn: vec![b"mqtt".to_vec()],
            tls12_only: false,
        }
    }
}

/// TLS handshake; `None` if it fails.
async fn tls_connect(
    addr: SocketAddr,
    options: &ClientOptions<'_>,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(options.trust.cert_der.clone()).unwrap();
    let versions: &[&rustls::SupportedProtocolVersion] = if options.tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match options.cert {
        Some(leaf) => builder
            .with_client_auth_cert(
                vec![leaf.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols.clone_from(&options.alpn);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    connector.connect(name, tcp).await.ok()
}

/// CONNECT over `stream`; the CONNACK reason, or `None` if the connection
/// was closed first (e.g. a client certificate refused after a TLS 1.3
/// handshake: the server's alert arrives on the first read).
async fn mqtt_connect<S>(stream: S, connect: Connect) -> Option<ReasonCode>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut framed = Framed::new(stream, MqttCodec::new(u32::MAX));
    framed.send(Packet::Connect(Box::new(connect))).await.ok()?;
    match tokio::time::timeout(Duration::from_secs(5), framed.next())
        .await
        .ok()??
    {
        Ok(Packet::ConnAck(c)) => Some(c.reason_code),
        _ => None,
    }
}

async fn try_login(
    addr: SocketAddr,
    options: &ClientOptions<'_>,
    connect: Connect,
) -> Option<ReasonCode> {
    let stream = tls_connect(addr, options).await?;
    mqtt_connect(stream, connect).await
}

fn with_password(id: &str, user: &str, password: &[u8]) -> Connect {
    let mut c = Connect::new(id, 30);
    c.username = Some(user.to_owned());
    c.password = Some(Password::new(password.to_vec()));
    c
}

fn passwords(users: &[(&str, &[u8])]) -> PasswordFile {
    let mut file = PasswordFile::default();
    for (user, pw) in users {
        file.insert(
            (*user).to_owned(),
            password::hash_password(pw, FAST).unwrap(),
        );
    }
    file
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn password_login_over_tls() {
    let s = setup("pw", ClientAuth::Off);
    let b = broker(
        &s.settings,
        AuthSettings::default(),
        passwords(&[("alice", b"wonderland")]),
    )
    .await;
    let opts = ClientOptions::trusting(&s.server_ca);
    assert_eq!(
        try_login(b.addr, &opts, with_password("a1", "alice", b"wonderland")).await,
        Some(ReasonCode::Success)
    );
    assert_eq!(
        try_login(b.addr, &opts, with_password("a2", "alice", b"nope")).await,
        Some(ReasonCode::BadUserNameOrPassword)
    );
    // One failure blocks nothing (ADR-068): the corrected password works.
    assert_eq!(
        try_login(b.addr, &opts, with_password("a3", "alice", b"wonderland")).await,
        Some(ReasonCode::Success)
    );
    // Three failures for alice from this address: then even the right
    // password gets 0x86 (the backoff isn't revealed on the wire).
    for id in ["a4", "a5", "a6"] {
        assert_eq!(
            try_login(b.addr, &opts, with_password(id, "alice", b"nope")).await,
            Some(ReasonCode::BadUserNameOrPassword)
        );
    }
    assert_eq!(
        try_login(b.addr, &opts, with_password("a7", "alice", b"wonderland")).await,
        Some(ReasonCode::BadUserNameOrPassword)
    );
    // Anonymous: refused (no allow_insecure_anonymous).
    assert_eq!(
        try_login(b.addr, &opts, Connect::new("anon", 30)).await,
        Some(ReasonCode::NotAuthorized)
    );
}

#[tokio::test]
async fn alpn_and_minimum_version() {
    let mut s = setup("alpn", ClientAuth::Off);
    s.settings.min_version = TlsVersion::V1_3;
    let b = broker(
        &s.settings,
        AuthSettings::default(),
        passwords(&[("u", b"p")]),
    )
    .await;
    let ok = ClientOptions::trusting(&s.server_ca);
    assert!(
        tls_connect(b.addr, &ok).await.is_some(),
        "ALPN mqtt, TLS 1.3"
    );
    let no_alpn = ClientOptions {
        alpn: Vec::new(),
        ..ClientOptions::trusting(&s.server_ca)
    };
    assert!(
        tls_connect(b.addr, &no_alpn).await.is_some(),
        "no ALPN offered is fine"
    );
    let h2 = ClientOptions {
        alpn: vec![b"h2".to_vec()],
        ..ClientOptions::trusting(&s.server_ca)
    };
    assert!(
        tls_connect(b.addr, &h2).await.is_none(),
        "another protocol: refused"
    );
    let old = ClientOptions {
        tls12_only: true,
        ..ClientOptions::trusting(&s.server_ca)
    };
    assert!(
        tls_connect(b.addr, &old).await.is_none(),
        "TLS 1.2 below min_version 1.3"
    );
}

#[tokio::test]
async fn client_certificates_required() {
    let mut s = setup("mtls", ClientAuth::Required);
    let good = leaf(Some(&s.client_ca), "dev-1", &[], 10, (-1, 30), false);
    let revoked = leaf(Some(&s.client_ca), "dev-2", &[], 11, (-1, 30), false);
    let expired = leaf(Some(&s.client_ca), "dev-3", &[], 12, (-30, -1), false);
    let wrong_ca = leaf(Some(&ca("other CA")), "dev-4", &[], 13, (-1, 30), false);
    let self_signed = leaf(None, "dev-5", &[], 14, (-1, 30), false);
    write(
        &s.dir.join("clients.crl"),
        &crl(&s.client_ca, &[11], 7),
        0o644,
    );
    s.settings.crl_files = vec![s.dir.join("clients.crl")];
    let b = broker(
        &s.settings,
        AuthSettings {
            require_identity_matches_client_id: true,
            ..AuthSettings::default()
        },
        PasswordFile::default(),
    )
    .await;

    let with = |cert| ClientOptions {
        cert: Some(cert),
        ..ClientOptions::trusting(&s.server_ca)
    };
    // The CN is the identity and must equal the client id here.
    assert_eq!(
        try_login(b.addr, &with(&good), Connect::new("dev-1", 30)).await,
        Some(ReasonCode::Success)
    );
    assert_eq!(
        try_login(b.addr, &with(&good), Connect::new("someone-else", 30)).await,
        Some(ReasonCode::ClientIdentifierNotValid)
    );
    for (what, cert) in [
        ("revoked (CRL)", &revoked),
        ("expired", &expired),
        ("wrong CA", &wrong_ca),
        ("self-signed", &self_signed),
    ] {
        assert_eq!(
            try_login(b.addr, &with(cert), Connect::new("x", 30)).await,
            None,
            "{what} client certificate must be refused"
        );
    }
    // No certificate at all: refused when required.
    assert_eq!(
        try_login(
            b.addr,
            &ClientOptions::trusting(&s.server_ca),
            with_password("p", "u", b"p")
        )
        .await,
        None
    );
}

#[tokio::test]
async fn client_certificates_optional_fall_back_to_passwords() {
    let s = setup("optional", ClientAuth::Optional);
    let good = leaf(Some(&s.client_ca), "dev-1", &[], 10, (-1, 30), false);
    let b = broker(
        &s.settings,
        AuthSettings::default(),
        passwords(&[("u", b"p")]),
    )
    .await;
    let plain = ClientOptions::trusting(&s.server_ca);
    assert_eq!(
        try_login(b.addr, &plain, with_password("c1", "u", b"p")).await,
        Some(ReasonCode::Success)
    );
    let with_cert = ClientOptions {
        cert: Some(&good),
        ..ClientOptions::trusting(&s.server_ca)
    };
    assert_eq!(
        try_login(b.addr, &with_cert, Connect::new("c2", 30)).await,
        Some(ReasonCode::Success),
        "certificate instead of a password"
    );
}

#[test]
fn identity_mapping_cn_san_dns_san_uri() {
    let client_ca = ca("client CA");
    let cert = leaf(
        Some(&client_ca),
        "the-cn",
        &["dev.example", "spiffe://fleet/dev-9"],
        20,
        (-1, 30),
        false,
    );
    let id = |source| kestrel_broker::tls::certificate_identity(&cert.cert_der, source);
    assert_eq!(id(IdentitySource::CommonName).as_deref(), Some("the-cn"));
    assert_eq!(id(IdentitySource::SanDns).as_deref(), Some("dev.example"));
    assert_eq!(
        id(IdentitySource::SanUri).as_deref(),
        Some("spiffe://fleet/dev-9")
    );
    let no_san = leaf(Some(&client_ca), "only-cn", &[], 21, (-1, 30), false);
    assert_eq!(
        kestrel_broker::tls::certificate_identity(&no_san.cert_der, IdentitySource::SanDns),
        None
    );
}

#[test]
fn bad_files_are_refused_at_load() {
    let s = setup("bad", ClientAuth::Required);
    // A key readable by others.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut loose = s.settings.clone();
        let key = s.dir.join("loose-key.pem");
        std::fs::copy(&s.settings.key_file, &key).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        loose.key_file = key;
        let err = TlsServer::new(&loose).unwrap_err();
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }
    // An expired CRL.
    let mut stale = s.settings.clone();
    write(&s.dir.join("old.crl"), &crl(&s.client_ca, &[], -1), 0o644);
    stale.crl_files = vec![s.dir.join("old.crl")];
    assert!(
        TlsServer::new(&stale)
            .unwrap_err()
            .to_string()
            .contains("expired")
    );
    // An unreadable CRL.
    let mut missing = s.settings.clone();
    missing.crl_files = vec![s.dir.join("nope.crl")];
    assert!(TlsServer::new(&missing).is_err());
    // An expired server certificate.
    let mut expired = s.settings.clone();
    let old = leaf(
        Some(&s.server_ca),
        "localhost",
        &["localhost"],
        3,
        (-30, -1),
        true,
    );
    write(&s.dir.join("old.pem"), &old.cert_pem, 0o644);
    write(&s.dir.join("old-key.pem"), &old.key_pem, 0o600);
    expired.cert_file = s.dir.join("old.pem");
    expired.key_file = s.dir.join("old-key.pem");
    assert!(
        TlsServer::new(&expired)
            .unwrap_err()
            .to_string()
            .contains("expired")
    );
}

/// S7: a reload swaps the certificate for new handshakes; a broken reload
/// changes nothing.
#[tokio::test]
async fn reload_swaps_certificates_atomically() {
    let s = setup("reload", ClientAuth::Off);
    let b = broker(
        &s.settings,
        AuthSettings::default(),
        passwords(&[("u", b"p")]),
    )
    .await;
    let old_ca = &s.server_ca;
    assert!(
        tls_connect(b.addr, &ClientOptions::trusting(old_ca))
            .await
            .is_some()
    );

    // A broken reload (missing key) keeps the old certificate.
    let mut broken = s.settings.clone();
    broken.key_file = s.dir.join("missing.pem");
    assert!(b.tls.reload(&broken).is_err());
    assert!(
        tls_connect(b.addr, &ClientOptions::trusting(old_ca))
            .await
            .is_some()
    );

    // A new server certificate from a new CA.
    let new_ca = ca("new server CA");
    let server = leaf(
        Some(&new_ca),
        "localhost",
        &["localhost"],
        2,
        (-1, 30),
        true,
    );
    write(&s.dir.join("server2.pem"), &server.cert_pem, 0o644);
    write(&s.dir.join("server2-key.pem"), &server.key_pem, 0o600);
    let mut next = s.settings.clone();
    next.cert_file = s.dir.join("server2.pem");
    next.key_file = s.dir.join("server2-key.pem");
    b.tls.reload(&next).unwrap();
    assert!(
        tls_connect(b.addr, &ClientOptions::trusting(&new_ca))
            .await
            .is_some()
    );
    assert!(
        tls_connect(b.addr, &ClientOptions::trusting(old_ca))
            .await
            .is_none(),
        "the old certificate is gone for new handshakes"
    );
}

/// S6: a TCP connection that never starts TLS is closed at the connect
/// timeout (the handshake counts inside it).
#[tokio::test]
async fn silent_socket_closed_at_the_connect_timeout() {
    use tokio::io::AsyncReadExt;
    let s = setup("slow", ClientAuth::Off);
    let mut config = BrokerConfig::default();
    config.connection.connect_timeout = Duration::from_millis(300);
    let b = broker_with(
        &s.settings,
        AuthSettings::default(),
        passwords(&[("u", b"p")]),
        config,
    )
    .await;
    let mut tcp = TcpStream::connect(b.addr).await.unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut buf))
        .await
        .expect("closed within the timeout");
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(started.elapsed() >= Duration::from_millis(250));
}

/// S6: the connection rate per address is checked before TLS.
#[tokio::test]
async fn connection_rate_per_address() {
    let s = setup("rate", ClientAuth::Off);
    let tls = Arc::new(TlsServer::new(&s.settings).unwrap());
    let mut config = BrokerConfig {
        max_connection_rate_per_ip: Some(kestrel_broker::ConnectionRate {
            max: 2,
            per: Duration::from_secs(60),
        }),
        ..BrokerConfig::default()
    };
    config.connection.authenticator = Arc::new(
        BrokerAuthenticator::with_dummy_params(
            AuthSettings::default(),
            passwords(&[("u", b"p")]),
            FAST,
        )
        .unwrap(),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(serve_listeners(
        vec![Listener::tls(tcp, tls)],
        config,
        shutdown.clone(),
    ));
    let opts = ClientOptions::trusting(&s.server_ca);
    assert!(tls_connect(addr, &opts).await.is_some());
    assert!(tls_connect(addr, &opts).await.is_some());
    assert!(
        tls_connect(addr, &opts).await.is_none(),
        "third within the period"
    );
    shutdown.cancel();
}
