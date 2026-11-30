//! The Kestrel broker: listens for TCP connections and runs one task per client.
//!
//! ```text
//!   spawn_router ──► one router task (kestrel-core), shared by all connections
//!
//!   TcpListener::accept ──► at max_connections? ──yes──► drop the socket
//!          ▲                       │ no
//!          │                       ▼
//!          │        tokio::spawn(handle_connection(stream, router))   one task per client
//!          └──────────── loop ◄────┘                                  (≈ `go handleConn(c)`)
//! ```
//!
//! Phase 4: sessions and QoS 1/2 delivery (the router keeps sessions; each
//! connection runs the QoS handshakes). Not yet: TLS (Phase 6), config file
//! or graceful shutdown (Phase 5).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kestrel_core::{RouterConfig, spawn_router};
use kestrel_mqtt::{ConnectionConfig, HandshakeLimit, ReadBudget, handle_connection};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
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
            large_packet_budget: 32 * 1024 * 1024,
            large_write_budget: 32 * 1024 * 1024,
            inflight_budget: 32 * 1024 * 1024,
            max_handshaking: 100,
            connection: ConnectionConfig::default(),
            router: RouterConfig::default(),
        }
    }
}

/// Accepts connections on `listener` forever.
///
/// Takes an already-bound listener (rather than an address) so callers and
/// tests can bind port 0, ask the OS which port it picked, then serve.
pub async fn serve(listener: TcpListener, config: BrokerConfig) {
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
    let connection_config = Arc::new(connection);
    // A semaphore with N permits = "at most N at once". Each connection task
    // holds one permit; dropping it (when the task ends) frees the slot.
    let slots = Arc::new(Semaphore::new(config.max_connections));
    // One pool for all connections (ADR-020).
    let budget = ReadBudget::new(config.large_packet_budget);
    // The router task owns all routing state; every connection gets a cheap
    // clone of the handle. It runs as long as any handle exists, i.e. as long
    // as this loop does. (If it ever stops, connections get DISCONNECT 0x8B.)
    let (router, _router_task) = spawn_router(config.router);
    let mut accept_errors = AcceptBackoff::default();

    loop {
        let (stream, peer) = match listener.accept().await {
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
                drop(permit); // free the slot (would happen anyway; explicit for clarity)
            }
            .instrument(span),
        );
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
