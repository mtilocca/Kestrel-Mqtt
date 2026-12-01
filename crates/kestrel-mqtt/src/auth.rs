//! Authentication seam: who is this client? (Phase 6, ADR-064)
//!
//! The connection task knows *when* to authenticate (after a valid CONNECT,
//! before asking the router for a session) but not *how*: password files,
//! Argon2 and backoff live in `kestrel-broker`. This module is the seam: a
//! trait the broker implements, and the facts about the connection the
//! broker needs to decide.
//!
//! ```text
//!   TLS handshake (broker) ─► PeerInfo { addr, certificate_identity, deadline }
//!                                  │
//!   CONNECT ─► AuthRequest { username, password, client_id, peer } ─► Authenticator
//!                                                                        │
//!              CONNACK 0x86 / 0x87 / 0x9F ◄── Refuse(reason) ────────────┤
//!              router.connect_session(principal) ◄── Allow(principal) ───┘
//! ```
//!
//! Why a trait object with a boxed future instead of an `async fn` in a
//! trait? `async fn` in traits works for generics, but a `dyn Authenticator`
//! (one `Arc` chosen at runtime, like `dyn Authorizer`) needs a concrete
//! return type. `Pin<Box<dyn Future + Send>>` is that type: "some future,
//! on the heap, that may move between threads". One small allocation per
//! CONNECT is nothing next to an Argon2 hash.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use kestrel_codec::ReasonCode;
use kestrel_core::{AuthMethod, ClientId, Principal};
use secrecy::SecretSlice;
use tokio::time::Instant;

/// What the broker learned about a connection before MQTT starts.
#[derive(Debug, Clone, Default)]
pub struct PeerInfo {
    /// The client's address (`None` in tests with in-memory pipes).
    pub addr: Option<SocketAddr>,
    /// The identity taken from a verified client certificate (mTLS: CN or a
    /// SAN, as configured), `None` without one.
    pub certificate_identity: Option<Arc<str>>,
    /// The CONNECT must have arrived by then. The broker sets it at TCP
    /// accept, so the TLS handshake counts inside `connect_timeout`
    /// (ADR-063). `None` = `connect_timeout` from now.
    pub connect_deadline: Option<Instant>,
}

/// Everything an [`Authenticator`] gets for one CONNECT.
///
/// The password is a [`SecretSlice`]: its `Debug` prints `[REDACTED]` and
/// its memory is wiped (`zeroize`) when it is dropped, so it can't end up
/// in a log line by accident. (The copy still inside the connection's read
/// buffer is overwritten by the next packets.)
#[derive(Debug)]
pub struct AuthRequest {
    /// User Name from CONNECT.
    pub username: Option<String>,
    /// Password from CONNECT (a copy, wiped on drop).
    pub password: Option<SecretSlice<u8>>,
    /// The client id the session will use (possibly server-assigned).
    pub client_id: ClientId,
    /// What the TLS layer found out.
    pub peer: PeerInfo,
}

/// An [`Authenticator`]'s verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// Authenticated as this principal.
    Allow(Principal),
    /// Refused: CONNACK with this reason code (0x86 Bad User Name or
    /// Password, 0x87 Not authorized, 0x85 Client Identifier not valid,
    /// 0x9F Connection rate exceeded).
    Refuse(ReasonCode),
}

/// A boxed, sendable future: what a `dyn` trait method can return.
pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = AuthDecision> + Send + 'a>>;

/// Decides who a connecting client is. Implemented by `kestrel-broker`
/// (password file, certificate identity, anonymous policy, backoff).
pub trait Authenticator: fmt::Debug + Send + Sync + 'static {
    /// Authenticates one CONNECT. May take a while (Argon2 runs on a
    /// blocking thread); the connection holds a handshake slot meanwhile.
    fn authenticate(&self, request: AuthRequest) -> AuthFuture<'_>;
}

/// Everyone is anonymous (or their certificate identity, if they have
/// one). The library default, like `AllowAll` for authorisation: for tests
/// and embedders that don't authenticate. `kestrel broker` never uses it.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAuthentication;

impl Authenticator for NoAuthentication {
    fn authenticate(&self, request: AuthRequest) -> AuthFuture<'_> {
        let principal = match request.peer.certificate_identity {
            Some(identity) => Principal {
                username: Some(identity),
                method: AuthMethod::Certificate,
                client_id: request.client_id,
            },
            None => Principal::anonymous(request.client_id),
        };
        // `Box::pin(async { .. })` turns an async block into an `AuthFuture`.
        Box::pin(async move { AuthDecision::Allow(principal) })
    }
}
