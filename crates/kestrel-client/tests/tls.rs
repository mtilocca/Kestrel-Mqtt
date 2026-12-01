//! The tokio adapter over TLS. Until the broker's TLS listener exists in
//! this crate's dev-dependencies, a small TLS-terminating proxy (tokio-rustls,
//! certificates from `rcgen`) sits in front of an in-process plain Kestrel
//! broker:
//!
//! ```text
//!   AsyncClient ══TLS══► proxy (TlsAcceptor) ──TCP──► kestrel_broker::serve
//! ```
#![cfg(feature = "tokio")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use kestrel_broker::{BrokerConfig, serve};
use kestrel_client::{
    AsyncClient, ClientError, ClientOptions, OutgoingMessage, QoS, Subscription,
    SubscriptionOptions, TopicFilter, TopicName, Transport, insecure_tls_config, tls_config,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

/// A test PKI: one CA, a server certificate for `localhost`, a client
/// certificate. All PEM.
struct Pki {
    ca: String,
    server_cert: String,
    server_key: String,
    client_cert: String,
    client_key: String,
}

fn ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn pki() -> Pki {
    let ca = ca();
    let leaf = |names: Vec<String>, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(names).unwrap();
        params.extended_key_usages = vec![usage];
        // `&ca` is a `&CertifiedIssuer`, which derefs to the `&Issuer`
        // that `signed_by` wants.
        let cert = params.signed_by(&key, &ca).unwrap();
        (cert.pem(), key.serialize_pem())
    };
    let (server_cert, server_key) = leaf(
        vec!["localhost".into(), "127.0.0.1".into()],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client_cert, client_key) =
        leaf(vec!["sensor-1".into()], ExtendedKeyUsagePurpose::ClientAuth);
    Pki {
        ca: ca.pem(),
        server_cert,
        server_key,
        client_cert,
        client_key,
    }
}

/// Starts a plain broker and a TLS proxy in front of it. Returns the
/// proxy's address and a channel reporting each accepted connection's ALPN.
async fn start(pki: &Pki, require_client_cert: bool) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker_addr = broker.local_addr().unwrap();
    tokio::spawn(serve(broker, BrokerConfig::default()));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if require_client_cert {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(pki.ca.as_bytes()).unwrap())
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(pki.server_cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(pki.server_key.as_bytes()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"mqtt".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let (alpn_tx, alpn_rx) = mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok((socket, _)) = proxy.accept().await {
            let acceptor = acceptor.clone();
            let alpn_tx = alpn_tx.clone();
            tokio::spawn(async move {
                // A failed handshake just drops the connection.
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let alpn = tls.get_ref().1.alpn_protocol().unwrap_or_default().to_vec();
                let _ = alpn_tx.send(alpn).await;
                let mut upstream = TcpStream::connect(broker_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
            });
        }
    });
    (proxy_addr, alpn_rx)
}

fn tls(config: Arc<rustls::ClientConfig>, host: &str) -> Transport {
    Transport::Tls {
        config,
        server_name: host.into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_and_subscribe_over_tls_with_alpn_mqtt() {
    let pki = pki();
    let (addr, mut alpn) = start(&pki, false).await;
    let transport = tls(tls_config(pki.ca.as_bytes(), None).unwrap(), "localhost");

    let (sub, mut messages) = AsyncClient::connect_with(addr, &transport, ClientOptions::new("s"))
        .await
        .unwrap();
    assert_eq!(alpn.recv().await.unwrap(), b"mqtt");
    let mut options = SubscriptionOptions::default();
    options.max_qos = QoS::AtLeastOnce;
    sub.subscribe(vec![Subscription {
        filter: TopicFilter::parse("t").unwrap(),
        options,
    }])
    .await
    .unwrap();

    let (publisher, _) = AsyncClient::connect_with(addr, &transport, ClientOptions::new("p"))
        .await
        .unwrap();
    let mut message = OutgoingMessage::new(
        TopicName::parse("t").unwrap(),
        Bytes::from_static(b"encrypted"),
    );
    message.qos = QoS::AtLeastOnce;
    publisher.publish(message).await.unwrap();
    let got = messages.recv().await.unwrap();
    assert_eq!(&got.payload[..], b"encrypted");
    publisher.disconnect().await.unwrap();
    sub.disconnect().await.unwrap();
}

#[tokio::test]
async fn untrusted_ca_and_wrong_host_name_are_refused() {
    let pki = pki();
    let (addr, _) = start(&pki, false).await;

    // A different CA *with a different name*: with the same (default) name,
    // webpki would take it for the issuer and report a bad signature.
    let other_ca = {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "some other CA");
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap())
            .unwrap()
            .pem()
    };
    let wrong_ca = tls(tls_config(other_ca.as_bytes(), None).unwrap(), "localhost");
    let err = AsyncClient::connect_with(addr, &wrong_ca, ClientOptions::new("x"))
        .await
        .unwrap_err();
    // The error names the address that answered and says why, in words.
    match &err {
        ClientError::TlsHandshake {
            peer,
            reason,
            certificate,
        } => {
            assert_eq!(peer, &addr.to_string());
            assert!(certificate);
            assert!(
                reason.contains("isn't signed by the CA we trust"),
                "{reason}"
            );
            assert!(reason.contains("[invalid peer certificate"), "{reason}");
        }
        other => panic!("unexpected {other:?}"),
    }

    let wrong_name = tls(
        tls_config(pki.ca.as_bytes(), None).unwrap(),
        "broker.example",
    );
    let err = AsyncClient::connect_with(addr, &wrong_name, ClientOptions::new("x"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ClientError::TlsHandshake { reason, certificate: true, .. }
            if reason.contains("isn't valid for this host name")),
        "{err}"
    );

    // An IP address works when the certificate has it as a SAN.
    let by_ip = tls(tls_config(pki.ca.as_bytes(), None).unwrap(), "127.0.0.1");
    let (client, _) = AsyncClient::connect_with(addr, &by_ip, ClientOptions::new("ip"))
        .await
        .unwrap();
    client.disconnect().await.unwrap();
}

#[tokio::test]
async fn mutual_tls_needs_the_client_certificate() {
    let pki = pki();
    let (addr, _) = start(&pki, true).await;

    let anonymous = tls(tls_config(pki.ca.as_bytes(), None).unwrap(), "localhost");
    assert!(
        AsyncClient::connect_with(addr, &anonymous, ClientOptions::new("x"))
            .await
            .is_err()
    );

    let identity = Some((pki.client_cert.as_bytes(), pki.client_key.as_bytes()));
    let with_cert = tls(
        tls_config(pki.ca.as_bytes(), identity).unwrap(),
        "localhost",
    );
    let (client, _) = AsyncClient::connect_with(addr, &with_cert, ClientOptions::new("m"))
        .await
        .unwrap();
    client.disconnect().await.unwrap();
}

#[tokio::test]
async fn insecure_config_skips_verification() {
    let pki = pki();
    let (addr, _) = start(&pki, false).await;
    let transport = tls(insecure_tls_config().unwrap(), "anything.invalid");
    let (client, _) = AsyncClient::connect_with(addr, &transport, ClientOptions::new("h"))
        .await
        .unwrap();
    client.disconnect().await.unwrap();
}

/// Several addresses (like `localhost` → `::1`, `127.0.0.1`): one refusing
/// TCP is skipped, the next one used.
#[tokio::test]
async fn a_refused_address_falls_through_to_the_next() {
    let pki = pki();
    let (addr, _) = start(&pki, false).await;
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }; // dropped: nothing listens there now
    let transport = tls(tls_config(pki.ca.as_bytes(), None).unwrap(), "localhost");
    let (client, _) =
        AsyncClient::connect_with(&[closed, addr][..], &transport, ClientOptions::new("he"))
            .await
            .unwrap();
    client.disconnect().await.unwrap();
}

#[test]
fn bad_pem_is_a_clear_error() {
    let err = tls_config(b"not a certificate", None).unwrap_err();
    assert!(matches!(err, ClientError::Tls(text) if text.contains("no certificate")));
    let pki = pki();
    let mismatched = Some((pki.client_cert.as_bytes(), pki.server_key.as_bytes()));
    assert!(tls_config(pki.ca.as_bytes(), mismatched).is_err());
}
