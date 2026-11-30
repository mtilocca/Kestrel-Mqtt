//! `kestrel broker`'s [`Authenticator`]: client certificates, the password
//! file, anonymous access only when allowed, and backoff (ADR-064, ADR-065).
//!
//! ```text
//!   verified client certificate? ──yes──► identity == client id? (if required) ──► Certificate principal
//!            │ no
//!   username? ──no──► allow_insecure_anonymous? ──yes──► anonymous
//!            │ yes                       └──no──► CONNACK 0x87
//!   address or user in backoff? ──yes──► CONNACK 0x9F (password not checked)
//!            │ no
//!   Argon2id check (blocking thread, ≤ max_concurrent_hashes at once;
//!   unknown user = same work on a dummy hash)
//!      ok ──► Password principal        wrong ──► backoff++, CONNACK 0x86
//! ```

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use kestrel_codec::ReasonCode;
use kestrel_core::{AuthMethod, Principal};
use kestrel_mqtt::{AuthDecision, AuthFuture, AuthRequest, Authenticator};
use secrecy::{ExposeSecret, SecretSlice};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::{debug, info};

use crate::limits::{FailureBackoff, ip_key};
use crate::password::{self, HashParams, PasswordFile};

/// Authentication policy (the `[auth]` config section, plus one `[tls]` key).
#[derive(Debug, Clone)]
pub struct AuthSettings {
    /// Let clients without credentials in as anonymous (WARN at startup).
    pub allow_anonymous: bool,
    /// With a client certificate, the client id must equal the identity
    /// taken from it (otherwise CONNACK 0x85).
    pub require_identity_matches_client_id: bool,
    /// Argon2 checks running at once (each needs ~19 MiB).
    pub max_concurrent_hashes: usize,
    /// First block after a failed login; doubles per failure.
    pub failure_backoff: Duration,
    /// Longest block.
    pub failure_backoff_max: Duration,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            allow_anonymous: false,
            require_identity_matches_client_id: false,
            max_concurrent_hashes: 2,
            failure_backoff: Duration::from_secs(1),
            failure_backoff_max: Duration::from_secs(60),
        }
    }
}

/// Checks CONNECT credentials. One per broker, shared by all connections;
/// the password file can be swapped at runtime ([`reload_passwords`]).
///
/// [`reload_passwords`]: Self::reload_passwords
#[derive(Debug)]
pub struct BrokerAuthenticator {
    settings: AuthSettings,
    /// `ArcSwap`: readers take a cheap snapshot (`load`) without locking;
    /// a reload stores a new `Arc` atomically. A login that started with
    /// the old file finishes with it.
    passwords: ArcSwap<PasswordFile>,
    /// "At most N Argon2 checks at once": bounds CPU and memory (19 MiB each).
    hashing: Arc<Semaphore>,
    /// A real hash of a random password, with the default parameters.
    /// Unknown users are checked against it, so they take as long as known
    /// ones and a timing difference can't reveal which usernames exist.
    dummy_hash: String,
    by_address: FailureBackoff<IpAddr>,
    by_user: FailureBackoff<String>,
}

impl BrokerAuthenticator {
    /// Builds it; computes the dummy hash (one Argon2 run, ~50 ms).
    pub fn new(settings: AuthSettings, passwords: PasswordFile) -> Result<Self, String> {
        Self::with_dummy_params(settings, passwords, HashParams::default())
    }

    /// [`new`](Self::new) with chosen dummy-hash parameters (tests use cheap
    /// ones; they must match the parameters of the file's hashes for the
    /// timing guarantee to hold).
    pub fn with_dummy_params(
        settings: AuthSettings,
        passwords: PasswordFile,
        params: HashParams,
    ) -> Result<Self, String> {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|err| format!("no OS randomness: {err}"))?;
        let dummy_hash = password::hash_password(&random, params)?;
        Ok(Self {
            hashing: Arc::new(Semaphore::new(settings.max_concurrent_hashes.max(1))),
            by_address: FailureBackoff::new(settings.failure_backoff, settings.failure_backoff_max),
            by_user: FailureBackoff::new(settings.failure_backoff, settings.failure_backoff_max),
            passwords: ArcSwap::from_pointee(passwords),
            dummy_hash,
            settings,
        })
    }

    /// Swaps in a new password file (SIGHUP). Logins already being checked
    /// finish against the old one.
    pub fn reload_passwords(&self, passwords: PasswordFile) {
        self.passwords.store(Arc::new(passwords));
    }

    /// Users in the current password file.
    #[must_use]
    pub fn user_count(&self) -> usize {
        self.passwords.load().len()
    }

    /// The Argon2 check, on a blocking thread, behind the semaphore.
    /// `true` only for a known user with the right password.
    async fn check_password(&self, user: &str, password: SecretSlice<u8>) -> bool {
        let stored = self.passwords.load().get(user).map(str::to_owned);
        let known = stored.is_some();
        let phc = stored.unwrap_or_else(|| self.dummy_hash.clone());
        // Waits while N checks run. The connection's auth timeout bounds
        // the wait; if the semaphore were closed we'd simply refuse.
        let Ok(_permit) = Arc::clone(&self.hashing).acquire_owned().await else {
            return false;
        };
        // `spawn_blocking` runs the closure on tokio's pool of blocking
        // threads: a 50 ms CPU-bound hash on an async worker thread would
        // stall every connection scheduled on it. `move` hands the closure
        // its own copies; the secret is wiped when the closure drops it.
        let matched =
            tokio::task::spawn_blocking(move || password::verify(&phc, password.expose_secret()))
                .await
                .unwrap_or(false);
        // `&` (not `&&`): both sides are always evaluated, no early exit.
        matched & known
    }

    async fn authenticate_inner(&self, request: AuthRequest) -> AuthDecision {
        let client_id = request.client_id;
        // 1. A verified client certificate (mTLS) is the identity.
        if let Some(identity) = request.peer.certificate_identity {
            if self.settings.require_identity_matches_client_id && *identity != *client_id {
                debug!(%identity, "client id differs from the certificate identity");
                return AuthDecision::Refuse(ReasonCode::ClientIdentifierNotValid);
            }
            return AuthDecision::Allow(Principal {
                username: Some(identity),
                method: AuthMethod::Certificate,
                client_id,
            });
        }
        // 2. No username: anonymous, if the operator allowed it.
        let Some(user) = request.username else {
            if request.password.is_some() {
                // MQTT 5 allows a password without a user name; we don't.
                return AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword);
            }
            return if self.settings.allow_anonymous {
                AuthDecision::Allow(Principal::anonymous(client_id))
            } else {
                AuthDecision::Refuse(ReasonCode::NotAuthorized)
            };
        };
        // 3. Username + password, unless this address or user is cooling down.
        let now = Instant::now();
        let address = request.peer.addr.map(|a| ip_key(a.ip()));
        let blocked = address
            .and_then(|a| self.by_address.blocked(&a, now))
            .or_else(|| self.by_user.blocked(&user, now));
        if let Some(remaining) = blocked {
            debug!(?remaining, "login refused: backoff after failed attempts");
            return AuthDecision::Refuse(ReasonCode::ConnectionRateExceeded);
        }
        let ok = match request.password {
            Some(password) => self.check_password(&user, password).await,
            None => false,
        };
        if ok {
            self.by_user.success(&user);
            if let Some(a) = address {
                self.by_address.success(&a);
            }
            return AuthDecision::Allow(Principal {
                username: Some(Arc::from(user)),
                method: AuthMethod::Password,
                client_id,
            });
        }
        let now = Instant::now();
        let user_block = self.by_user.failure(&user, now);
        if let Some(a) = address {
            self.by_address.failure(&a, now);
        }
        // Usernames are not secret; passwords never appear in logs.
        info!(user = %user, blocked_for = ?user_block, "failed login");
        AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword)
    }
}

impl Authenticator for BrokerAuthenticator {
    fn authenticate(&self, request: AuthRequest) -> AuthFuture<'_> {
        Box::pin(self.authenticate_inner(request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_mqtt::PeerInfo;

    const FAST: HashParams = HashParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn authenticator(settings: AuthSettings) -> BrokerAuthenticator {
        let mut file = PasswordFile::default();
        file.insert(
            "alice".into(),
            password::hash_password(b"wonderland", FAST).unwrap(),
        );
        BrokerAuthenticator::with_dummy_params(settings, file, FAST).unwrap()
    }

    fn request(user: Option<&str>, password: Option<&[u8]>) -> AuthRequest {
        AuthRequest {
            username: user.map(str::to_owned),
            password: password.map(|p| SecretSlice::from(p.to_vec())),
            client_id: Arc::from("c1"),
            peer: PeerInfo {
                addr: Some(([192, 0, 2, 1], 50000).into()),
                ..PeerInfo::default()
            },
        }
    }

    #[tokio::test]
    async fn good_bad_and_unknown() {
        let auth = authenticator(AuthSettings::default());
        match auth
            .authenticate(request(Some("alice"), Some(b"wonderland")))
            .await
        {
            AuthDecision::Allow(p) => {
                assert_eq!(p.username.as_deref(), Some("alice"));
                assert_eq!(p.method, AuthMethod::Password);
            }
            other @ AuthDecision::Refuse(_) => panic!("{other:?}"),
        }
        let bad = authenticator(AuthSettings::default());
        assert_eq!(
            bad.authenticate(request(Some("alice"), Some(b"nope")))
                .await,
            AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword)
        );
        let unknown = authenticator(AuthSettings::default());
        assert_eq!(
            unknown
                .authenticate(request(Some("mallory"), Some(b"x")))
                .await,
            AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword),
            "unknown users get the same answer as a wrong password"
        );
        let no_password = authenticator(AuthSettings::default());
        assert_eq!(
            no_password.authenticate(request(Some("alice"), None)).await,
            AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword)
        );
    }

    #[tokio::test]
    async fn anonymous_only_when_allowed() {
        let strict = authenticator(AuthSettings::default());
        assert_eq!(
            strict.authenticate(request(None, None)).await,
            AuthDecision::Refuse(ReasonCode::NotAuthorized)
        );
        let open = authenticator(AuthSettings {
            allow_anonymous: true,
            ..AuthSettings::default()
        });
        assert!(matches!(
            open.authenticate(request(None, None)).await,
            AuthDecision::Allow(p) if p.method == AuthMethod::Anonymous
        ));
        assert_eq!(
            open.authenticate(request(None, Some(b"pw"))).await,
            AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword),
            "a password without a user name is refused"
        );
    }

    #[tokio::test]
    async fn failures_back_off_per_user_and_address() {
        let auth = authenticator(AuthSettings::default());
        assert_eq!(
            auth.authenticate(request(Some("alice"), Some(b"wrong")))
                .await,
            AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword)
        );
        // Now even the right password is refused, without being checked.
        assert_eq!(
            auth.authenticate(request(Some("alice"), Some(b"wonderland")))
                .await,
            AuthDecision::Refuse(ReasonCode::ConnectionRateExceeded)
        );
        // Another user from the same address: blocked too (per address).
        let mut other = request(Some("bob"), Some(b"x"));
        other.username = Some("bob".into());
        assert_eq!(
            auth.authenticate(other).await,
            AuthDecision::Refuse(ReasonCode::ConnectionRateExceeded)
        );
        // The same user from another address: blocked (per user).
        let mut elsewhere = request(Some("alice"), Some(b"wonderland"));
        elsewhere.peer.addr = Some(([198, 51, 100, 7], 1).into());
        assert_eq!(
            auth.authenticate(elsewhere).await,
            AuthDecision::Refuse(ReasonCode::ConnectionRateExceeded)
        );
    }

    #[tokio::test]
    async fn certificate_identity_and_client_id_match() {
        let auth = authenticator(AuthSettings {
            require_identity_matches_client_id: true,
            ..AuthSettings::default()
        });
        let mut with_cert = request(None, None);
        with_cert.peer.certificate_identity = Some(Arc::from("c1"));
        assert!(matches!(
            auth.authenticate(with_cert).await,
            AuthDecision::Allow(p) if p.method == AuthMethod::Certificate
                && p.username.as_deref() == Some("c1")
        ));
        let mut mismatch = request(None, None);
        mismatch.peer.certificate_identity = Some(Arc::from("sensor-9"));
        assert_eq!(
            auth.authenticate(mismatch).await,
            AuthDecision::Refuse(ReasonCode::ClientIdentifierNotValid)
        );
    }

    /// Timing sanity check (S4): an unknown user costs an Argon2 run like a
    /// known one, so it can't be told apart by being much faster.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unknown_users_take_as_long_as_known_ones() {
        // Real (default) parameters, so the hash dominates the timing.
        let mut file = PasswordFile::default();
        file.insert(
            "alice".into(),
            password::hash_password(b"pw", HashParams::default()).unwrap(),
        );
        let settings = AuthSettings {
            failure_backoff: Duration::from_millis(1),
            failure_backoff_max: Duration::from_millis(1),
            ..AuthSettings::default()
        };
        let auth = BrokerAuthenticator::new(settings, file).unwrap();
        let time = |user: &'static str, n: u8| {
            let auth = &auth;
            async move {
                let mut r = request(Some(user), Some(b"wrong"));
                r.peer.addr = Some(([10, 0, 0, n], 1).into()); // fresh address each time
                let start = std::time::Instant::now();
                let _ = auth.authenticate(r).await;
                start.elapsed()
            }
        };
        tokio::time::sleep(Duration::from_millis(5)).await;
        let known = time("alice", 1).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        let unknown = time("mallory", 2).await;
        let (fast, slow) = if known < unknown {
            (known, unknown)
        } else {
            (unknown, known)
        };
        assert!(
            fast * 3 > slow,
            "known {known:?} vs unknown {unknown:?}: should be the same order"
        );
    }
}
