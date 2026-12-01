//! TLS for the tokio adapter (feature `tokio`, ADR-062): rustls with the
//! `ring` provider (ADR-056), TLS 1.2 and 1.3 only, ALPN `mqtt`.
//!
//! ```text
//!   tls_config(ca_pem, identity) ─► Arc<ClientConfig> ─┐
//!                                                      ├─► Transport::Tls { config, server_name }
//!   host name (SNI + certificate check) ───────────────┘
//! ```
//!
//! The `no_std` core never sees any of this: it only ever handles the
//! decrypted bytes.

use std::sync::Arc;
use std::vec::Vec;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::ClientError;

/// How [`AsyncClient::connect_with`](crate::AsyncClient::connect_with)
/// reaches the broker.
#[derive(Debug, Clone)]
pub enum Transport {
    /// Plain TCP: only for a broker's explicitly insecure plain listener
    /// (`[listener.plain]`), e.g. tests and interop with other tools.
    Tcp,
    /// TLS over TCP.
    Tls {
        /// Trust anchors, client identity, ALPN: see [`tls_config`].
        config: Arc<ClientConfig>,
        /// The name the server certificate must be valid for, also sent as
        /// SNI. Usually the host you connect to; an IP address works too
        /// (checked against the certificate's IP SANs, no SNI sent).
        server_name: String,
    },
}

/// The ring provider with TLS 1.3 and 1.2 only (rustls never offers older
/// versions anyway; listing them makes the choice explicit).
fn builder() -> Result<rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier>, ClientError> {
    ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(tls_error)
}

/// A client TLS configuration that trusts the CA certificates in `ca_pem`
/// (one or more PEM certificates) and, for mTLS, presents `identity`:
/// `(certificate chain PEM, private key PEM)`.
///
/// # Errors
/// [`ClientError::Tls`] if the PEM holds no usable certificate, the key
/// can't be parsed, or the key doesn't match the certificate.
pub fn tls_config(
    ca_pem: &[u8],
    identity: Option<(&[u8], &[u8])>,
) -> Result<Arc<ClientConfig>, ClientError> {
    let mut roots = RootCertStore::empty();
    // `pem_slice_iter` yields every `CERTIFICATE` block in the file;
    // `collect` into `Result<Vec<_>, _>` stops at the first bad one.
    let cas = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ClientError::Tls(format!("CA file: {err}")))?;
    if cas.is_empty() {
        return Err(ClientError::Tls("CA file: no certificate found".into()));
    }
    for ca in cas {
        roots
            .add(ca)
            .map_err(|err| ClientError::Tls(format!("CA file: {err}")))?;
    }
    let builder = builder()?.with_root_certificates(roots);
    let mut config = match identity {
        None => builder.with_no_client_auth(),
        Some((cert_pem, key_pem)) => {
            let chain = CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| ClientError::Tls(format!("certificate file: {err}")))?;
            if chain.is_empty() {
                return Err(ClientError::Tls(
                    "certificate file: no certificate found".into(),
                ));
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem)
                .map_err(|err| ClientError::Tls(format!("key file: {err}")))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(tls_error)?
        }
    };
    config.alpn_protocols = vec![b"mqtt".to_vec()];
    Ok(Arc::new(config))
}

/// A client TLS configuration that **does not verify** the server's
/// certificate (signatures in the handshake are still checked, so the
/// connection is encrypted, but anyone can pretend to be the server).
///
/// Only for `kestrel health --insecure`: a local liveness probe that must
/// work before certificates are set up. Never for sending credentials or
/// data you care about.
///
/// # Errors
/// [`ClientError::Tls`] if the crypto provider can't do TLS 1.2/1.3
/// (doesn't happen with `ring`).
pub fn insecure_tls_config() -> Result<Arc<ClientConfig>, ClientError> {
    let verifier = Arc::new(NoServerVerification(Arc::new(ring::default_provider())));
    let mut config = builder()?
        // `dangerous()` is rustls' way of making this opt-in visible in
        // the code: the method only exists behind that call.
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"mqtt".to_vec()];
    Ok(Arc::new(config))
}

/// Accepts any server certificate (see [`insecure_tls_config`]). The
/// handshake signatures are still verified with the provider's algorithms,
/// so the session keys belong to whoever holds the certificate's key.
#[derive(Debug)]
struct NoServerVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for NoServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as `map_err(tls_error)`"
)]
pub(crate) fn tls_error(err: rustls::Error) -> ClientError {
    ClientError::Tls(err.to_string())
}

/// Turns a failed handshake with `peer` into [`ClientError::TlsHandshake`]:
/// a short plain-English reason, the raw error kept in brackets.
///
/// tokio-rustls reports handshake failures as an `io::Error` that wraps
/// the `rustls::Error`; `get_ref` + `downcast_ref` get the typed error
/// back (`downcast_ref` returns `None` if it is some other error type).
pub(crate) fn handshake_error(peer: String, err: &std::io::Error) -> ClientError {
    let tls = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    let (sentence, certificate) = match tls {
        Some(rustls::Error::InvalidCertificate(cert)) => (certificate_problem(cert), true),
        Some(rustls::Error::NoApplicationProtocol) => (
            "the server doesn't speak MQTT over TLS (no ALPN \"mqtt\")",
            false,
        ),
        _ => ("the TLS handshake failed", false),
    };
    ClientError::TlsHandshake {
        peer,
        reason: format!("{sentence} [{err}]"),
        certificate,
    }
}

/// One sentence per common certificate problem.
fn certificate_problem(err: &rustls::CertificateError) -> &'static str {
    use rustls::CertificateError as E;
    match err {
        E::UnknownIssuer => "the server's certificate isn't signed by the CA we trust",
        E::NotValidForName | E::NotValidForNameContext { .. } => {
            "the server's certificate isn't valid for this host name"
        }
        E::Expired | E::ExpiredContext { .. } => "the server's certificate has expired",
        E::NotValidYet | E::NotValidYetContext { .. } => {
            "the server's certificate isn't valid yet (check the clock)"
        }
        E::BadSignature => "the server's certificate has a bad signature",
        E::Revoked => "the server's certificate has been revoked",
        // webpki reports this one as `Other`; its name is in the text.
        E::Other(other) if other.to_string().contains("CaUsedAsEndEntity") => {
            "the server presented a CA certificate as its own (typical of a \
             self-signed test certificate), so it isn't the broker we expect"
        }
        _ => "the server's certificate was rejected",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::CertificateError as E;

    fn reason(cert: rustls::CertificateError) -> (String, bool) {
        let io = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(cert),
        );
        match handshake_error("[::1]:8883".into(), &io) {
            ClientError::TlsHandshake {
                peer,
                reason,
                certificate,
            } => {
                assert_eq!(peer, "[::1]:8883");
                (reason, certificate)
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn common_certificate_errors_get_plain_sentences() {
        let cases = [
            (
                E::UnknownIssuer,
                "isn't signed by the CA we trust",
                "UnknownIssuer",
            ),
            (
                E::NotValidForName,
                "isn't valid for this host name",
                "NotValidForName",
            ),
            (E::Expired, "has expired", "Expired"),
            (E::BadSignature, "bad signature", "BadSignature"),
        ];
        for (cert, sentence, raw) in cases {
            let (reason, certificate) = reason(cert);
            assert!(certificate);
            assert!(reason.contains(sentence), "{reason}");
            // The raw error stays, in brackets at the end.
            assert!(reason.ends_with(']') && reason.contains(raw), "{reason}");
        }
    }

    #[test]
    fn ca_used_as_end_entity_is_explained() {
        #[derive(Debug)]
        struct CaUsedAsEndEntity;
        impl std::fmt::Display for CaUsedAsEndEntity {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("CaUsedAsEndEntity")
            }
        }
        impl std::error::Error for CaUsedAsEndEntity {}
        let other = rustls::OtherError(Arc::new(CaUsedAsEndEntity));
        let (reason, certificate) = reason(E::Other(other));
        assert!(certificate);
        assert!(reason.contains("CA certificate as its own"), "{reason}");
        assert!(reason.contains("[invalid peer certificate"), "{reason}");
    }

    #[test]
    fn other_failures_are_not_certificate_problems() {
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        let err = handshake_error("127.0.0.1:8883".into(), &io);
        assert!(matches!(
            err,
            ClientError::TlsHandshake {
                certificate: false,
                ..
            }
        ));
    }
}
