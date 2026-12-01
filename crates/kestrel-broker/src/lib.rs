//! The Kestrel broker: listens for TLS (and optionally plain TCP)
//! connections and runs one task per client.
//!
//! ```text
//!   spawn_router_with_authorizer ──► one router task (kestrel-core), shared by all connections
//!
//!   one accept loop per listener (TLS, optional plain):
//!   accept ──► connection rate, max_connections, per-IP limit ──over──► drop the socket
//!     ▲             │ ok
//!     │             ▼
//!     │   tokio::spawn( TLS handshake (inside connect_timeout and a handshake slot)
//!     │                 ──► handle_connection_with_peer(stream, peer, …) )   one task per client
//!     └──── loop ◄──┘
//!
//!   shutdown token cancelled ──► stop accepting ──► every client: DISCONNECT 0x8B
//!                           ──► wait up to shutdown_grace for the tasks ──► return
//! ```
//!
//! The configuration file and the `kestrel` command live in `kestrel-mqtt`;
//! this crate takes a ready [`BrokerConfig`] and listeners.

pub mod authn;
pub mod bind;
pub mod limits;
pub mod password;
pub mod tls;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use kestrel_core::{RouterConfig, RouterHandle, spawn_router_with_authorizer};
use kestrel_session::{
    ConnectionConfig, HandshakeLimit, PeerInfo, ReadBudget, handle_connection_with_peer,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span, warn};

pub use limits::ConnectionRate;
use limits::{IpSlots, RateLimiter};
use tls::TlsServer;

/// Default port: MQTT over TLS (IANA), on 127.0.0.1 (ADR-058).
pub const DEFAULT_PORT: u16 = 8883;

/// Broker-wide settings.
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// Address of the main (TLS) listener.
    pub bind: SocketAddr,
    /// Most simultaneous client connections (docs/01 §6). Beyond that, new
    /// TCP connections are closed right after accept.
    pub max_connections: usize,
    /// Most simultaneous connections from one address (IPv6: one /64).
    /// Without it, one host can take every slot (Phase 4 audit).
    pub max_connections_per_ip: usize,
    /// Most new connections per address per period (`None` = no limit).
    /// Checked at accept, before the TLS handshake (ADR-066).
    pub max_connection_rate_per_ip: Option<ConnectionRate>,
    /// On shutdown, how long to wait for connections to say goodbye
    /// (DISCONNECT 0x8B, hand state back to the router) before returning
    /// anyway (ADR-052).
    pub shutdown_grace: Duration,
    /// Bytes all connections together may hold in partially received *large*
    /// packets (ADR-020).
    pub large_packet_budget: usize,
    /// Bytes all connections together may hold in large deliveries being
    /// written to slow clients (ADR-029).
    pub large_write_budget: usize,
    /// Bytes of messages all connections together may hold in their outbound
    /// QoS 1/2 windows (ADR-041).
    pub inflight_budget: usize,
    /// Most connections in a handshake at once: the TLS handshake, then
    /// "complete CONNECT received" until "CONNACK sent", which includes the
    /// Argon2id password check (ADR-038, ADR-063). A client that can't get a
    /// slot within the connect timeout is closed (TLS) or gets CONNACK 0x89.
    pub max_handshaking: usize,
    /// Per-connection limits and timeouts, plus the authenticator and the
    /// authorizer (the router gets the same authorizer `Arc`).
    pub connection: ConnectionConfig,
    /// Router limits: outbox sizes, subscriptions per client, retained
    /// messages (docs/10-phase-3-plan.md §5).
    pub router: RouterConfig,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            // Localhost only: a fresh build never exposes the broker to the
            // network (secure by default, docs/04-security.md).
            bind: SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)),
            max_connections: 1000,
            max_connections_per_ip: 32,
            max_connection_rate_per_ip: None,
            shutdown_grace: Duration::from_secs(5),
            large_packet_budget: 32 * 1024 * 1024,
            // ADR-054: sized so the defaults add up to ~183 MiB.
            large_write_budget: 12 * 1024 * 1024,
            inflight_budget: 12 * 1024 * 1024,
            max_handshaking: 100,
            connection: ConnectionConfig::default(),
            router: RouterConfig::default(),
        }
    }
}

/// A bound listener and whether it speaks TLS.
#[derive(Debug)]
pub struct Listener {
    /// The bound socket.
    pub tcp: TcpListener,
    /// `Some` = TLS with this (reloadable) configuration; `None` = plain TCP.
    pub tls: Option<Arc<TlsServer>>,
}

impl Listener {
    /// A plain-TCP listener (tests; `[listener.plain]`).
    #[must_use]
    pub fn plain(tcp: TcpListener) -> Self {
        Self { tcp, tls: None }
    }

    /// A TLS listener.
    #[must_use]
    pub fn tls(tcp: TcpListener, tls: Arc<TlsServer>) -> Self {
        Self {
            tcp,
            tls: Some(tls),
        }
    }
}

/// Accepts plain-TCP connections on `listener` forever (no shutdown).
///
/// Takes an already-bound listener (rather than an address) so callers and
/// tests can bind port 0, ask the OS which port it picked, then serve.
pub async fn serve(listener: TcpListener, config: BrokerConfig) {
    // A token nobody cancels: `serve_until` then never returns.
    serve_until(listener, config, CancellationToken::new()).await;
}

/// Plain TCP on one listener until `shutdown`; see [`serve_listeners`].
pub async fn serve_until(
    listener: TcpListener,
    config: BrokerConfig,
    shutdown: CancellationToken,
) -> bool {
    serve_listeners(vec![Listener::plain(listener)], config, shutdown).await
}

/// What every accept loop and connection task shares.
#[derive(Debug)]
struct Shared {
    connection: Arc<ConnectionConfig>,
    slots: Arc<Semaphore>,
    per_ip: Arc<IpSlots>,
    rate: Option<RateLimiter>,
    budget: ReadBudget,
    router: RouterHandle,
    max_connections: usize,
}

/// Accepts connections on every listener until `shutdown` is cancelled, then
/// shuts down gracefully (ADR-052) and returns:
///
/// 1. stop accepting (the listeners are dropped, the ports are free again);
/// 2. every connected client gets DISCONNECT `0x8B` Server shutting down,
///    and clients still connecting are closed (the same token reaches every
///    connection through `ConnectionConfig::shutdown`);
/// 3. wait up to `config.shutdown_grace` for the connection tasks to finish.
///
/// Returns `true` if every connection finished within the grace period.
pub async fn serve_listeners(
    listeners: Vec<Listener>,
    config: BrokerConfig,
    shutdown: CancellationToken,
) -> bool {
    let mut connection = config.connection;
    // One pool for all connections' large outgoing deliveries (ADR-029),
    // unless the caller already set one.
    connection
        .write_budget
        .get_or_insert_with(|| ReadBudget::new(config.large_write_budget));
    // One pool for messages held in outbound QoS 1/2 windows (ADR-041).
    connection
        .inflight_budget
        .get_or_insert_with(|| ReadBudget::new(config.inflight_budget));
    // And one cap on concurrent handshakes (ADR-038), unless already set.
    connection
        .handshakes
        .get_or_insert_with(|| HandshakeLimit::new(config.max_handshaking));
    // Every connection watches a child of our token: cancelling ours cancels
    // theirs. (A child token, so a caller who set its own token keeps it.)
    connection
        .shutdown
        .get_or_insert_with(|| shutdown.child_token());
    // The router task owns all routing state. It gets the *same* authorizer
    // `Arc` as the connections (ADR-059): one ACL, checked on publish by the
    // connection and on subscribe / Wills / every delivery by the router.
    let (router, _router_task) =
        spawn_router_with_authorizer(config.router, Arc::clone(&connection.authorizer));
    // `Arc`: every task gets its own cheap handle to the same state.
    let shared = Arc::new(Shared {
        connection: Arc::new(connection),
        slots: Arc::new(Semaphore::new(config.max_connections)),
        per_ip: Arc::new(IpSlots::new(config.max_connections_per_ip)),
        rate: config.max_connection_rate_per_ip.map(RateLimiter::new),
        budget: ReadBudget::new(config.large_packet_budget),
        router,
        max_connections: config.max_connections,
    });

    // Deliveries and Wills the router dropped because of the ACL, once a
    // minute when there were any (F4; the router counts, we report).
    tokio::spawn(log_acl_drops(shared.router.clone(), shutdown.clone()));

    // One accept loop per listener, as its own task; all share `shared`.
    let loops: Vec<_> = listeners
        .into_iter()
        .map(|listener| tokio::spawn(accept_loop(listener, Arc::clone(&shared), shutdown.clone())))
        .collect();
    for task in loops {
        // A panicked accept loop is a bug; the others still stop normally.
        if let Err(err) = task.await {
            warn!(%err, "accept loop ended abnormally");
        }
    }

    let slots = &shared.slots;
    let open = config.max_connections - slots.available_permits();
    info!(open, grace = ?config.shutdown_grace, "shutting down: closing client connections");
    // Every task holds one connection permit until it ends, so getting *all*
    // permits back means every connection has finished.
    let all = u32::try_from(config.max_connections).unwrap_or(u32::MAX);
    let done = tokio::time::timeout(config.shutdown_grace, slots.acquire_many(all))
        .await
        .is_ok();
    if done {
        info!("all connections closed");
    } else {
        let left = config.max_connections - slots.available_permits();
        warn!(
            left,
            "shutdown grace period over; closing remaining connections"
        );
    }
    done
}

/// How often the ACL-drop counters are reported.
const ACL_DROPS_EVERY: Duration = Duration::from_secs(60);

/// Logs, at INFO and at most once per [`ACL_DROPS_EVERY`], how many
/// deliveries and Wills the router dropped because the ACL denied them
/// (`RouterStats`). Nothing is logged in a quiet minute. Stops at shutdown,
/// so it doesn't keep the router alive.
async fn log_acl_drops(router: RouterHandle, shutdown: CancellationToken) {
    let mut ticks = tokio::time::interval(ACL_DROPS_EVERY);
    ticks.tick().await; // the first tick is immediate
    let mut last = (0, 0);
    loop {
        tokio::select! {
            _ = ticks.tick() => {}
            () = shutdown.cancelled() => return,
        }
        let stats = router.stats();
        let now = (stats.denied_deliveries(), stats.denied_wills());
        if now != last {
            info!(
                denied_deliveries = now.0.saturating_sub(last.0),
                denied_wills = now.1.saturating_sub(last.1),
                total_deliveries = now.0,
                total_wills = now.1,
                "messages dropped by the ACL in the last minute"
            );
            last = now;
        }
    }
}

/// Accepts on one listener until shutdown; spawns a task per connection.
async fn accept_loop(listener: Listener, shared: Arc<Shared>, shutdown: CancellationToken) {
    let mut accept_errors = AcceptBackoff::default();
    let mut refusals = RefusalLog::default();
    loop {
        // `select!` between the next connection and the shutdown signal.
        // `accept()` is cancel-safe: dropping it loses no connection.
        let accepted = tokio::select! {
            accepted = listener.tcp.accept() => accepted,
            () = shutdown.cancelled() => break,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => {
                accept_errors.reset();
                accepted
            }
            Err(err) => {
                // E.g. "too many open files" (EMFILE). Returning would kill the
                // whole broker; instead back off and keep serving.
                accept_errors.wait(&err).await;
                continue;
            }
        };
        let now = Instant::now();
        // The CONNECT (and the TLS handshake before it) must be done by then.
        let deadline = now + shared.connection.connect_timeout;

        // Cheapest checks first, all before any TLS work (ADR-066).
        if let Some(rate) = &shared.rate
            && !rate.allow(peer.ip(), now)
        {
            refusals.log(peer, now, "connection rate limit reached");
            continue;
        }
        // `try_acquire_owned`: take a permit now or fail; never wait.
        let Ok(permit) = Arc::clone(&shared.slots).try_acquire_owned() else {
            warn!(%peer, limit = shared.max_connections, "connection limit reached, closing");
            continue;
        };
        let Some(ip_slot) = shared.per_ip.try_acquire(peer.ip()) else {
            refusals.log(peer, now, "per-IP connection limit reached");
            continue;
        };
        // MQTT packets are small; don't let Nagle's algorithm delay them.
        if let Err(err) = stream.set_nodelay(true) {
            debug!(%peer, %err, "could not set TCP_NODELAY");
        }

        // A tracing "span" is context attached to every log line emitted
        // inside it. `client_id` is filled in once CONNECT arrives.
        let span = info_span!("conn", %peer, client_id = tracing::field::Empty);
        let shared = Arc::clone(&shared);
        let tls = listener.tls.clone();
        // `tokio::spawn` ≈ `go func() {...}()`: the task runs concurrently
        // and this loop goes straight back to accepting. `async move` moves
        // `stream`, the permits and the handles into the task.
        tokio::spawn(
            async move {
                serve_connection(stream, peer, deadline, tls, &shared).await;
                drop(ip_slot);
                drop(permit); // free the slot (would happen anyway; explicit for clarity)
            }
            .instrument(span),
        );
    }
    // Dropping the listener (with `listener`, here) frees the port at once.
}

/// One connection: TLS handshake if this is a TLS listener, then MQTT.
async fn serve_connection(
    stream: TcpStream,
    addr: SocketAddr,
    deadline: Instant,
    tls: Option<Arc<TlsServer>>,
    shared: &Shared,
) {
    let config = Arc::clone(&shared.connection);
    let budget = shared.budget.clone();
    let router = shared.router.clone();
    let mut peer = PeerInfo {
        addr: Some(addr),
        certificate_identity: None,
        connect_deadline: Some(deadline),
    };
    let closed = match tls {
        None => handle_connection_with_peer(stream, peer, config, budget, router).await,
        Some(tls) => {
            let Some((stream, identity)) = tls_handshake(stream, &tls, deadline, shared).await
            else {
                return;
            };
            peer.certificate_identity = identity;
            // The same `handle_connection_with_peer`, now with
            // `S = TlsStream<TcpStream>`: generic code, one implementation.
            handle_connection_with_peer(stream, peer, config, budget, router).await
        }
    };
    info!(?closed, "connection closed");
}

/// The TLS handshake, inside the connection's CONNECT deadline and holding
/// a handshake slot (ADR-063): a flood of slow handshakes can't exhaust CPU
/// or hold sockets past `connect_timeout`. Returns the stream and the
/// identity from a verified client certificate, if any.
async fn tls_handshake(
    stream: TcpStream,
    tls: &TlsServer,
    deadline: Instant,
    shared: &Shared,
) -> Option<(tokio_rustls::server::TlsStream<TcpStream>, Option<Arc<str>>)> {
    let wait = deadline.saturating_duration_since(Instant::now());
    let _slot = match &shared.connection.handshakes {
        Some(limit) => {
            let Some(slot) = limit.acquire_within(wait).await else {
                debug!("no handshake slot in time; closing before TLS");
                return None;
            };
            Some(slot)
        }
        None => None,
    };
    // Each handshake uses the configuration current *now* (reload, ADR-063).
    let state = tls.current();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&state.config));
    let stream = match tokio::time::timeout_at(deadline, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            // Wrong CA, revoked or expired client certificate, a scanner…:
            // debug, not warn (anyone can cause these).
            debug!(%err, "TLS handshake failed");
            return None;
        }
        Err(_elapsed) => {
            debug!("TLS handshake not finished within connect_timeout");
            return None;
        }
    };
    // `get_ref()` = (the TCP stream, the rustls connection state).
    let identity = match stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
    {
        None => None,
        Some(cert) => {
            let Some(identity) = tls::certificate_identity(cert, state.identity) else {
                // Verified, but no usable name in the configured field.
                warn!(field = ?state.identity, "client certificate has no usable identity; closing");
                return None;
            };
            Some(identity)
        }
    };
    Some((stream, identity))
}

/// When each address last got a refusal WARN, so it gets at most one a
/// minute (the rest go to debug). Bounded: at most `MAX` addresses
/// remembered; old entries are pruned first, and when it's still full,
/// refusals just go to debug.
#[derive(Debug, Default)]
struct RefusalLog {
    last: HashMap<IpAddr, Instant>,
}

impl RefusalLog {
    const EVERY: Duration = Duration::from_secs(60);
    const MAX: usize = 1024;

    fn should_warn(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(at) = self.last.get(&ip)
            && now.duration_since(*at) < Self::EVERY
        {
            return false;
        }
        if self.last.len() >= Self::MAX && !self.last.contains_key(&ip) {
            self.last
                .retain(|_, at| now.duration_since(*at) < Self::EVERY);
            if self.last.len() >= Self::MAX {
                return false;
            }
        }
        self.last.insert(ip, now);
        true
    }

    fn log(&mut self, peer: SocketAddr, now: Instant, what: &'static str) {
        if self.should_warn(limits::ip_key(peer.ip()), now) {
            warn!(%peer, "{what}, closing (repeats for this address in the next minute are logged at debug)");
        } else {
            debug!(%peer, "{what}, closing");
        }
    }
}

/// Backoff for a failing `accept()`. EMFILE ("too many open files") makes
/// every accept fail at once; without care that's a busy loop writing a warning
/// per iteration. Waits double from 10 ms to 1 s, and the warning is logged at
/// most once per [`AcceptBackoff::WARN_EVERY`], with a count of the ones skipped.
#[derive(Debug)]
struct AcceptBackoff {
    delay: Duration,
    suppressed: u64,
    last_warning: Option<Instant>,
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self {
            delay: Self::MIN,
            suppressed: 0,
            last_warning: None,
        }
    }
}

impl AcceptBackoff {
    const MIN: Duration = Duration::from_millis(10);
    const MAX: Duration = Duration::from_secs(1);
    const WARN_EVERY: Duration = Duration::from_secs(10);

    async fn wait(&mut self, err: &std::io::Error) {
        let due = self
            .last_warning
            .is_none_or(|at| at.elapsed() >= Self::WARN_EVERY);
        if due {
            warn!(%err, suppressed = self.suppressed, retry_in = ?self.delay, "accept failed");
            self.last_warning = Some(Instant::now());
            self.suppressed = 0;
        } else {
            self.suppressed += 1;
        }
        tokio::time::sleep(self.delay).await;
        self.delay = (self.delay * 2).min(Self::MAX);
    }

    fn reset(&mut self) {
        self.delay = Self::MIN;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_ip_refusals_warn_once_a_minute_per_ip() {
        let mut log = RefusalLog::default();
        let t0 = Instant::now();
        let a: IpAddr = [10, 0, 0, 1].into();
        let b: IpAddr = [10, 0, 0, 2].into();
        assert!(log.should_warn(a, t0));
        assert!(!log.should_warn(a, t0 + Duration::from_secs(59)));
        assert!(log.should_warn(b, t0 + Duration::from_secs(1)), "per IP");
        assert!(log.should_warn(a, t0 + Duration::from_secs(60)));
        // Bounded: a flood of distinct IPs fills it, then goes to debug.
        let mut log = RefusalLog::default();
        for n in 0..RefusalLog::MAX {
            let ip: IpAddr = std::net::Ipv6Addr::from(u128::try_from(n).unwrap()).into();
            assert!(log.should_warn(ip, t0));
        }
        assert!(!log.should_warn(a, t0 + Duration::from_secs(1)));
        assert_eq!(log.last.len(), RefusalLog::MAX);
        // Once old entries expire, they make room.
        assert!(log.should_warn(a, t0 + Duration::from_secs(61)));
        assert_eq!(log.last.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn accept_backoff_doubles_up_to_a_second() {
        let mut backoff = AcceptBackoff::default();
        let err = std::io::Error::other("EMFILE");
        let mut delays = Vec::new();
        for _ in 0..10 {
            delays.push(backoff.delay);
            backoff.wait(&err).await;
        }
        assert_eq!(delays[0], Duration::from_millis(10));
        assert_eq!(delays[1], Duration::from_millis(20));
        assert_eq!(*delays.last().unwrap(), Duration::from_secs(1));
        assert_eq!(backoff.suppressed, 9, "one warning, nine suppressed");
        backoff.reset();
        assert_eq!(backoff.delay, Duration::from_millis(10));
    }
}
