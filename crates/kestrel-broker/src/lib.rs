//! The Kestrel broker: listens for TCP connections and runs one task per client.
//!
//! ```text
//!   spawn_router ──► one router task (kestrel-core), shared by all connections
//!
//!   TcpListener::accept ──► at max_connections, or the peer's IP at
//!          ▲                max_connections_per_ip? ──yes──► drop the socket
//!          │                       │ no
//!          │                       ▼
//!          │        tokio::spawn(handle_connection(stream, router))   one task per client
//!          └──────────── loop ◄────┘                                  (≈ `go handleConn(c)`)
//!
//!   shutdown token cancelled ──► stop accepting ──► every client: DISCONNECT 0x8B
//!                           ──► wait up to shutdown_grace for the tasks ──► return
//! ```
//!
//! The configuration file and the `kestrel` command live in `kestrel-cli`;
//! this crate takes a ready [`BrokerConfig`]. Not yet: TLS (Phase 6).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use kestrel_core::{RouterConfig, spawn_router};
use kestrel_mqtt::{ConnectionConfig, HandshakeLimit, ReadBudget, handle_connection};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span, warn};

/// Default port. Not the standard 1883 during development, so the broker
/// doesn't clash with a Mosquitto already running there (ADR-016).
pub const DEFAULT_PORT: u16 = 1884;

/// Broker-wide settings.
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
    /// Most simultaneous client connections (docs/01 §6). Beyond that, new
    /// TCP connections are closed right after accept.
    pub max_connections: usize,
    /// Most simultaneous connections from one IP address. Without it, one
    /// host can take every slot (Phase 4 audit). 32 leaves room for a
    /// gateway's local services and NAT'd device groups; set it to
    /// `max_connections` to effectively turn it off.
    pub max_connections_per_ip: usize,
    /// On shutdown, how long to wait for connections to say goodbye
    /// (DISCONNECT 0x8B, hand state back to the router) before returning
    /// anyway (ADR-052).
    pub shutdown_grace: Duration,
    /// Bytes all connections together may hold in partially received *large*
    /// packets (bigger than `connection.small_packet_limit`). With the
    /// defaults the paper worst case is ~65 MB for 1,000 clients (47 MB
    /// measured with every attack combined), close to the 64 MB target of
    /// docs/01 §6; see ADR-020 for the breakdown and how to lower it.
    pub large_packet_budget: usize,
    /// Bytes all connections together may hold in large deliveries being
    /// written to slow clients (ADR-029). Separate from `large_packet_budget`
    /// so slow subscribers never get publishers refused.
    pub large_write_budget: usize,
    /// Bytes of messages all connections together may hold in their outbound
    /// QoS 1/2 windows, waiting for acknowledgement (ADR-041). A delivery
    /// that doesn't fit waits in its outbox / session queue.
    pub inflight_budget: usize,
    /// Most connections between "complete CONNECT received" and "CONNACK
    /// sent" at once (ADR-038). Cheap today; in Phase 6 that step includes
    /// the Argon2id password check (~19 MB each), so this bounds a login
    /// burst. A client that can't get a slot within the connect timeout gets
    /// CONNACK 0x89 Server busy.
    pub max_handshaking: usize,
    /// Per-connection limits and timeouts.
    pub connection: ConnectionConfig,
    /// Router limits: outbox sizes, subscriptions per client, retained
    /// messages (docs/10-phase-3-plan.md §5).
    pub router: RouterConfig,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            // Localhost only: a fresh build never exposes an unauthenticated
            // broker to the network (secure by default, docs/04-security.md).
            bind: SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)),
            max_connections: 1000,
            max_connections_per_ip: 32,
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

/// Accepts connections on `listener` forever (no shutdown).
///
/// Takes an already-bound listener (rather than an address) so callers and
/// tests can bind port 0, ask the OS which port it picked, then serve.
pub async fn serve(listener: TcpListener, config: BrokerConfig) {
    // A token nobody cancels: `serve_until` then never returns.
    serve_until(listener, config, CancellationToken::new()).await;
}

/// Accepts connections on `listener` until `shutdown` is cancelled, then
/// shuts down gracefully (ADR-052) and returns:
///
/// 1. stop accepting (the listener is dropped, the port is free again);
/// 2. every connected client gets DISCONNECT `0x8B` Server shutting down,
///    and clients still connecting are closed (the same token reaches every
///    connection through `ConnectionConfig::shutdown`);
/// 3. wait up to `config.shutdown_grace` for the connection tasks to finish.
///
/// Returns `true` if every connection finished within the grace period.
pub async fn serve_until(
    listener: TcpListener,
    config: BrokerConfig,
    shutdown: CancellationToken,
) -> bool {
    // `Arc`: every connection task gets its own cheap handle to the same
    // config. A plain `&config` couldn't be moved into a spawned task,
    // because the task may outlive this function (`'static` requirement).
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
    let connection_config = Arc::new(connection);
    // A semaphore with N permits = "at most N at once". Each connection task
    // holds one permit; dropping it (when the task ends) frees the slot.
    let slots = Arc::new(Semaphore::new(config.max_connections));
    let per_ip = Arc::new(IpSlots::new(config.max_connections_per_ip));
    // One pool for all connections (ADR-020).
    let budget = ReadBudget::new(config.large_packet_budget);
    // The router task owns all routing state; every connection gets a cheap
    // clone of the handle. It runs as long as any handle exists, i.e. as long
    // as this loop does. (If it ever stops, connections get DISCONNECT 0x8B.)
    let (router, _router_task) = spawn_router(config.router);
    let mut accept_errors = AcceptBackoff::default();
    let mut ip_refusals = RefusalLog::default();

    loop {
        // `select!` between the next connection and the shutdown signal.
        // `accept()` is cancel-safe: dropping it loses no connection.
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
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

        // `try_acquire_owned`: take a permit now or fail; never wait.
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            warn!(%peer, limit = config.max_connections, "connection limit reached, closing");
            drop(stream);
            continue;
        };

        let Some(ip_slot) = per_ip.try_acquire(peer.ip()) else {
            // One host retrying in a loop must not flood the log: one WARN
            // per IP per minute, the rest at debug.
            if ip_refusals.should_warn(peer.ip(), tokio::time::Instant::now()) {
                warn!(%peer, limit = config.max_connections_per_ip, "per-IP connection limit reached, closing (repeats for this IP in the next minute are logged at debug)");
            } else {
                debug!(%peer, limit = config.max_connections_per_ip, "per-IP connection limit reached, closing");
            }
            drop(stream);
            continue;
        };

        // MQTT packets are small; don't let Nagle's algorithm delay them.
        if let Err(err) = stream.set_nodelay(true) {
            debug!(%peer, %err, "could not set TCP_NODELAY");
        }

        // A tracing "span" is context attached to every log line emitted
        // inside it. `client_id` is filled in once CONNECT arrives.
        let span = info_span!("conn", %peer, client_id = tracing::field::Empty);
        let connection_config = Arc::clone(&connection_config);
        let budget = budget.clone();
        let router = router.clone();

        // `tokio::spawn` ≈ `go func() {...}()`: the task runs concurrently
        // and this loop goes straight back to accepting. `async move` moves
        // `stream`, `permit`, the config and the router handle into the task,
        // which then owns them (that's what `'static` asks for).
        tokio::spawn(
            async move {
                let closed = handle_connection(stream, connection_config, budget, router).await;
                info!(?closed, "connection closed");
                drop(ip_slot);
                drop(permit); // free the slot (would happen anyway; explicit for clarity)
            }
            .instrument(span),
        );
    }

    // Shutting down. Dropping the listener frees the port at once.
    drop(listener);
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

/// When each IP last got a "per-IP limit" WARN, so it gets at most one a
/// minute. Bounded: at most `MAX` addresses remembered; old entries are
/// pruned first, and when it's still full, refusals just go to debug.
#[derive(Debug, Default)]
struct RefusalLog {
    last: HashMap<IpAddr, tokio::time::Instant>,
}

impl RefusalLog {
    const EVERY: Duration = Duration::from_secs(60);
    const MAX: usize = 1024;

    fn should_warn(&mut self, ip: IpAddr, now: tokio::time::Instant) -> bool {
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
}

/// Connection counts per IP address, for `max_connections_per_ip`.
///
/// A plain `Mutex<HashMap>`: it's touched twice per connection (accept and
/// close), never on the message path, so contention doesn't matter. The map
/// only holds addresses with at least one open connection, so its size is
/// bounded by `max_connections`.
#[derive(Debug)]
struct IpSlots {
    max: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

/// One connection's claim on its IP's count; gives it back when dropped.
#[derive(Debug)]
struct IpSlot {
    slots: Arc<IpSlots>,
    ip: IpAddr,
}

impl IpSlots {
    fn new(max: usize) -> Self {
        Self {
            max,
            counts: Mutex::new(HashMap::new()),
        }
    }

    /// `lock()` fails only if another thread panicked while holding the
    /// lock ("poisoned"). The counts stay consistent either way, so we take
    /// the data back instead of propagating the panic.
    fn counts(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        let mut counts = self.counts();
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(IpSlot {
            slots: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = self.slots.counts();
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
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
    last_warning: Option<tokio::time::Instant>,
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
            self.last_warning = Some(tokio::time::Instant::now());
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
        let t0 = tokio::time::Instant::now();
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

    #[test]
    fn ip_slots_count_and_release() {
        let slots = Arc::new(IpSlots::new(2));
        let a: IpAddr = [10, 0, 0, 1].into();
        let b: IpAddr = [10, 0, 0, 2].into();
        let first = slots.try_acquire(a).unwrap();
        let _second = slots.try_acquire(a).unwrap();
        assert!(
            slots.try_acquire(a).is_none(),
            "third from the same IP refused"
        );
        assert!(slots.try_acquire(b).is_some(), "other IPs unaffected");
        drop(first);
        assert!(
            slots.try_acquire(a).is_some(),
            "a closed connection frees its slot"
        );
    }

    #[test]
    fn ip_slots_map_shrinks_back() {
        let slots = Arc::new(IpSlots::new(1));
        let ip: IpAddr = [192, 168, 1, 9].into();
        drop(slots.try_acquire(ip).unwrap());
        assert!(
            slots.counts().is_empty(),
            "no entry left for an IP with no connections"
        );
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
