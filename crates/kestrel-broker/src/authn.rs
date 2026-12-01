//! `kestrel broker`'s [`Authenticator`]: client certificates, the password
//! file, anonymous access only when allowed, and backoff (ADR-064, ADR-065).
//!
//! ```text
//!   verified client certificate? ──yes──► identity == client id? (if required) ──► Certificate principal
//!            │ no
//!   username? ──no──► allow_insecure_anonymous? ──yes──► anonymous
//!            │ yes                       └──no──► CONNACK 0x87
//!   (address, user), user or address blocked by earlier failed logins?
//!            ──yes──► CONNACK 0x86 (password not checked)
//!            │ no: counted as a *pending* attempt; if failures + pending
//!            │ would pass a threshold, wait for earlier attempts (ADR-068)
//!   Argon2id check (blocking thread, ≤ max_concurrent_hashes at once;
//!   unknown user = same work on a dummy hash)
//!      ok ──► Password principal (user's failures forgotten)
//!      wrong ──► failure counted, CONNACK 0x86
//! ```

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use kestrel_codec::ReasonCode;
use kestrel_core::{AuthMethod, Principal};
use kestrel_session::{AuthDecision, AuthFuture, AuthRequest, Authenticator, for_log};
use secrecy::{ExposeSecret, SecretSlice};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::{debug, info};

use crate::limits::{LogEvery, LoginLimiter};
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
    /// Failed-login throttling per (address, user), user and address.
    logins: LoginLimiter,
    /// At most one INFO line per username per 10 s for refusals.
    log: LogEvery<String>,
    /// Argon2 checks run so far (tests check how many guesses got hashed).
    #[cfg(test)]
    hashes: std::sync::atomic::AtomicUsize,
}

/// How often one username may produce an INFO line about refused logins.
const LOG_EVERY: Duration = Duration::from_secs(10);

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
            logins: LoginLimiter::new(settings.failure_backoff, settings.failure_backoff_max),
            log: LogEvery::new(LOG_EVERY),
            #[cfg(test)]
            hashes: std::sync::atomic::AtomicUsize::new(0),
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
        let Ok(permit) = Arc::clone(&self.hashing).acquire_owned().await else {
            return false;
        };
        #[cfg(test)]
        self.hashes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // `spawn_blocking` runs the closure on tokio's pool of blocking
        // threads: a 50 ms CPU-bound hash on an async worker thread would
        // stall every connection scheduled on it. `move` hands the closure
        // its own copies; the secret is wiped when the closure drops it.
        // The permit moves *into* the closure: if the connection gives up
        // (auth timeout) while the hash still runs, the slot stays taken
        // until the hash is really done, so at most N run at once.
        let matched = tokio::task::spawn_blocking(move || {
            let matched = password::verify(&phc, password.expose_secret());
            drop(permit);
            matched
        })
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
                debug!(identity = ?for_log(&identity), "client id differs from the certificate identity");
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
        // 3. Username + password, unless throttled (ADR-068). Attempts being
        // checked count as pending failures, so parallel guesses can't slip
        // past a threshold; honest parallel logins wait their turn instead.
        let address = request.peer.addr.map(|a| a.ip());
        let attempt = match self.logins.admit(address, &user).await {
            Ok(attempt) => attempt,
            Err(refusal) => {
                // On the wire the same 0x86 as a wrong password: a guesser
                // learns nothing about the throttle. In the log, the truth.
                let failures = refusal.failures;
                if self.log.due(&user, Instant::now()) {
                    info!(user = ?for_log(&user), throttled = refusal.what, failures, remaining = ?refusal.remaining,
                        "login refused: throttled after {failures} failed logins for {} (password not checked; more for this user in the next 10 s at debug)",
                        refusal.what);
                } else {
                    debug!(user = ?for_log(&user), throttled = refusal.what, failures, remaining = ?refusal.remaining,
                        "login refused: throttled after {failures} failed logins for {}", refusal.what);
                }
                return AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword);
            }
        };
        let ok = match request.password {
            Some(password) => self.check_password(&user, password).await,
            None => false,
        };
        attempt.finish(ok);
        if ok {
            return AuthDecision::Allow(Principal {
                username: Some(Arc::from(user)),
                method: AuthMethod::Password,
                client_id,
            });
        }
        // Usernames are not secret (but are attacker-controlled: escaped and
        // truncated); passwords never appear in logs.
        if self.log.due(&user, Instant::now()) {
            info!(user = ?for_log(&user), "failed login (more for this user in the next 10 s at debug)");
        } else {
            debug!(user = ?for_log(&user), "failed login");
        }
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
    use kestrel_session::PeerInfo;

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

    /// F1 (ADR-068): one wrong password blocks nobody; a few more block
    /// that user from that address, still with 0x86 on the wire.
    #[tokio::test]
    async fn failures_throttle_only_what_they_should() {
        let auth = authenticator(AuthSettings::default());
        let bad = AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword);
        assert_eq!(
            auth.authenticate(request(Some("alice"), Some(b"wrong")))
                .await,
            bad
        );
        // The typo corrected at once works; other users from the address too.
        assert!(matches!(
            auth.authenticate(request(Some("alice"), Some(b"wonderland")))
                .await,
            AuthDecision::Allow(_)
        ));
        assert_eq!(
            auth.authenticate(request(Some("bob"), Some(b"x"))).await,
            bad
        );
        // Three failures for alice from this address: her right password is
        // now refused without a check, with the same 0x86.
        for _ in 0..3 {
            assert_eq!(
                auth.authenticate(request(Some("alice"), Some(b"no"))).await,
                bad
            );
        }
        assert_eq!(
            auth.authenticate(request(Some("alice"), Some(b"wonderland")))
                .await,
            bad
        );
        // From another address alice still gets in.
        let mut elsewhere = request(Some("alice"), Some(b"wonderland"));
        elsewhere.peer.addr = Some(([198, 51, 100, 7], 1).into());
        assert!(matches!(
            auth.authenticate(elsewhere).await,
            AuthDecision::Allow(_)
        ));
    }

    /// M1: 15 wrong guesses at once for one user from one address cost one
    /// Argon2 check; the rest are refused without hashing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_guesses_are_bounded() {
        let auth = Arc::new(authenticator(AuthSettings {
            max_concurrent_hashes: 4,
            ..AuthSettings::default()
        }));
        let guesses: Vec<_> = (0..15)
            .map(|n| {
                let auth = Arc::clone(&auth);
                tokio::spawn(async move {
                    let pw = format!("guess-{n}");
                    auth.authenticate(request(Some("alice"), Some(pw.as_bytes())))
                        .await
                })
            })
            .collect();
        for guess in guesses {
            assert_eq!(
                guess.await.unwrap(),
                AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword)
            );
        }
        // Only PAIR_THRESHOLD (3) of the 15 were hashed: the rest waited and
        // were refused once those 3 failed.
        let hashes = auth.hashes.load(std::sync::atomic::Ordering::Relaxed);
        assert!((1..=3).contains(&hashes), "{hashes} guesses hashed");
        // Alice isn't throttled everywhere (that needs 5): another address
        // still gets in.
        let mut elsewhere = request(Some("alice"), Some(b"wonderland"));
        elsewhere.peer.addr = Some(([198, 51, 100, 9], 1).into());
        assert!(matches!(
            auth.authenticate(elsewhere).await,
            AuthDecision::Allow(_)
        ));
    }

    /// The e2e bug (ADR-068): simultaneous CORRECT logins of one user from
    /// one address (a service opening several connections, devices behind
    /// one NAT after a restart) must all succeed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_correct_logins_all_succeed() {
        let auth = Arc::new(authenticator(AuthSettings::default()));
        let logins: Vec<_> = (0..10)
            .map(|_| {
                let auth = Arc::clone(&auth);
                tokio::spawn(async move {
                    auth.authenticate(request(Some("alice"), Some(b"wonderland")))
                        .await
                })
            })
            .collect();
        for login in logins {
            assert!(matches!(login.await.unwrap(), AuthDecision::Allow(_)));
        }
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
