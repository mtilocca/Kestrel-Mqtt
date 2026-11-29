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
    pub(crate) budget: Arc<Budget>,
}

impl RouterStats {
    pub(crate) fn new(outbox_budget_bytes: usize) -> Self {
        Self {
            delivered: AtomicU64::new(0),
            dropped_deliveries: AtomicU64::new(0),
            retained_refused: AtomicU64::new(0),
            wills_published: AtomicU64::new(0),
            wills_published_early: AtomicU64::new(0),
            budget: Budget::new(outbox_budget_bytes),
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
