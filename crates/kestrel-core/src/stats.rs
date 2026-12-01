//! Router counters, readable from any task (for tests now, `$SYS` in Phase 7).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::outbox::Budget;

/// What the router has done so far. Get it with [`crate::RouterHandle::stats`].
///
/// Atomics: the router task writes, any other task may read, without a lock.
/// `Relaxed` ordering is enough for independent counters.
#[derive(Debug)]
pub struct RouterStats {
    delivered: AtomicU64,
    dropped_deliveries: AtomicU64,
    retained_refused: AtomicU64,
    wills_published: AtomicU64,
    wills_published_early: AtomicU64,
    queued_for_session: AtomicU64,
    dropped_session_queue: AtomicU64,
    expired: AtomicU64,
    sessions: AtomicU64,
    sessions_expired: AtomicU64,
    persistent_refused: AtomicU64,
    slow_clients_disconnected: AtomicU64,
    discarded_writes: AtomicU64,
    denied_deliveries: AtomicU64,
    denied_wills: AtomicU64,
    pub(crate) budget: Arc<Budget>,
    /// Broker-wide budget for session queues (ADR-031).
    pub(crate) session_budget: Arc<Budget>,
}

impl RouterStats {
    #[cfg(test)]
    pub(crate) fn new(outbox_budget_bytes: usize) -> Self {
        Self::with_session_budget(outbox_budget_bytes, usize::MAX)
    }

    pub(crate) fn with_session_budget(outbox_budget_bytes: usize, session_budget: usize) -> Self {
        Self {
            delivered: AtomicU64::new(0),
            dropped_deliveries: AtomicU64::new(0),
            retained_refused: AtomicU64::new(0),
            wills_published: AtomicU64::new(0),
            wills_published_early: AtomicU64::new(0),
            queued_for_session: AtomicU64::new(0),
            dropped_session_queue: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            sessions: AtomicU64::new(0),
            sessions_expired: AtomicU64::new(0),
            persistent_refused: AtomicU64::new(0),
            slow_clients_disconnected: AtomicU64::new(0),
            discarded_writes: AtomicU64::new(0),
            denied_deliveries: AtomicU64::new(0),
            denied_wills: AtomicU64::new(0),
            budget: Budget::new(outbox_budget_bytes),
            session_budget: Budget::new(session_budget),
        }
    }

    /// Deliveries queued into an outbox.
    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }

    /// Deliveries dropped because an outbox or the broker budget was full
    /// (QoS 0 may be dropped; a slow subscriber only loses its own messages).
    #[must_use]
    pub fn dropped_deliveries(&self) -> u64 {
        self.dropped_deliveries.load(Ordering::Relaxed)
    }

    /// Retained messages not stored because of the retained-store limits.
    #[must_use]
    pub fn retained_refused(&self) -> u64 {
        self.retained_refused.load(Ordering::Relaxed)
    }

    /// Wills published (now or after their delay).
    #[must_use]
    pub fn wills_published(&self) -> u64 {
        self.wills_published.load(Ordering::Relaxed)
    }

    /// Wills published before their delay because too many were pending.
    #[must_use]
    pub fn wills_published_early(&self) -> u64 {
        self.wills_published_early.load(Ordering::Relaxed)
    }

    /// Bytes of messages currently queued in all outboxes (each message
    /// counted once, however many outboxes hold it).
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.budget.used()
    }

    /// QoS 1/2 deliveries put in a session queue (client offline, or its
    /// outbox full).
    #[must_use]
    pub fn queued_for_session(&self) -> u64 {
        self.queued_for_session.load(Ordering::Relaxed)
    }

    /// Deliveries dropped because a session queue (or its broker-wide
    /// budget) was full. Also counted in [`dropped_deliveries`](Self::dropped_deliveries).
    #[must_use]
    pub fn dropped_session_queue(&self) -> u64 {
        self.dropped_session_queue.load(Ordering::Relaxed)
    }

    /// Messages dropped because their Message Expiry Interval ran out while
    /// queued or retained.
    #[must_use]
    pub fn expired(&self) -> u64 {
        self.expired.load(Ordering::Relaxed)
    }

    /// Sessions currently held (online and offline).
    #[must_use]
    pub fn sessions(&self) -> u64 {
        self.sessions.load(Ordering::Relaxed)
    }

    /// Offline sessions removed because their Session Expiry Interval ran out.
    #[must_use]
    pub fn sessions_expired(&self) -> u64 {
        self.sessions_expired.load(Ordering::Relaxed)
    }

    /// Connects that asked for a persistent session but got Session Expiry 0
    /// because `max_persistent_sessions` was reached.
    #[must_use]
    pub fn persistent_refused(&self) -> u64 {
        self.persistent_refused.load(Ordering::Relaxed)
    }

    /// Clients told to disconnect with `0x97` because their QoS 1/2 messages
    /// overflowed outbox and session queue.
    #[must_use]
    pub fn slow_clients_disconnected(&self) -> u64 {
        self.slow_clients_disconnected.load(Ordering::Relaxed)
    }

    /// Deliveries a *connection* discarded after taking them from its outbox
    /// (e.g. its write budget was full, or the message was larger than the
    /// client accepts). Counted by the connection via
    /// [`count_discarded_write`](Self::count_discarded_write) (plan §5 N5).
    #[must_use]
    pub fn discarded_writes(&self) -> u64 {
        self.discarded_writes.load(Ordering::Relaxed)
    }

    /// For connections: count one delivery discarded after leaving the
    /// outbox (see [`discarded_writes`](Self::discarded_writes)).
    pub fn count_discarded_write(&self) {
        self.discarded_writes.fetch_add(1, Ordering::Relaxed);
    }

    /// Deliveries the ACL refused (ADR-044): live fan-out, retained replay,
    /// shared-group picks, session-queue flushes and resumed in-flight
    /// messages. Dropped silently, so a subscriber can't tell a refused
    /// message from one never published. Not in
    /// [`dropped_deliveries`](Self::dropped_deliveries).
    #[must_use]
    pub fn denied_deliveries(&self) -> u64 {
        self.denied_deliveries.load(Ordering::Relaxed)
    }

    /// Wills not published because their session's owner may not publish
    /// to the Will topic (checked when the Will is due, ADR-044).
    #[must_use]
    pub fn denied_wills(&self) -> u64 {
        self.denied_wills.load(Ordering::Relaxed)
    }

    pub(crate) fn count_denied_delivery(&self) {
        self.denied_deliveries.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_denied_will(&self) {
        self.denied_wills.fetch_add(1, Ordering::Relaxed);
    }

    /// Bytes currently held in session queues (each message counted once).
    #[must_use]
    pub fn session_queue_bytes(&self) -> usize {
        self.session_budget.used()
    }

    pub(crate) fn count_queued_for_session(&self) {
        self.queued_for_session.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_dropped_session_queue(&self) {
        self.dropped_session_queue.fetch_add(1, Ordering::Relaxed);
        self.count_dropped(1);
    }

    pub(crate) fn count_expired(&self) {
        self.expired.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn set_sessions(&self, n: usize) {
        self.sessions
            .store(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    pub(crate) fn count_session_expired(&self) {
        self.sessions_expired.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_persistent_refused(&self) {
        self.persistent_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_slow_client(&self) {
        self.slow_clients_disconnected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_delivered(&self) {
        self.delivered.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_dropped(&self, n: usize) {
        self.dropped_deliveries
            .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    pub(crate) fn count_retained_refused(&self) {
        self.retained_refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_will_published(&self) {
        self.wills_published.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_will_published_early(&self) {
        self.wills_published_early.fetch_add(1, Ordering::Relaxed);
    }
}
