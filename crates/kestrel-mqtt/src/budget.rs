//! A broker-wide budget for bytes held in partially received *large* packets.
//!
//! Small packets (up to `ConnectionConfig::small_packet_limit`, 16 KiB by
//! default) are always allowed: at worst each connection buffers one of them.
//! A packet announcing more than that must first reserve its full size from
//! this shared budget, and gives it back as soon as the packet is complete
//! (or the connection ends). So no matter how many clients send almost-complete
//! 256 KiB packets and then stall, together they hold at most the budget.
//!
//! ```text
//!   worst case ≈ connections × (small_packet_limit pending read
//!                               + copied Will (≤ small_packet_limit)
//!                               + write buffer + task)
//!              + large_packet_budget
//!   defaults: 1,000 × (16 + 16 + 1 + ~2) KiB + 32 MiB ≈ 65 MB on paper,
//!   47 MB measured with all of it at once (ADR-020)
//! ```
//!
//! It is a [`Semaphore`] with one permit per byte: reserving N bytes takes N
//! permits; dropping the returned [`OwnedSemaphorePermit`] returns them, even
//! if the task panics or is cancelled. Rust's `Drop` makes "always give it
//! back" automatic, like a C++ RAII guard or Go's `defer`.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Shared byte budget. Cheap to clone: every clone is a handle to the same pool.
#[derive(Debug, Clone)]
pub struct ReadBudget {
    semaphore: Arc<Semaphore>,
}

impl ReadBudget {
    /// A budget of `bytes` (capped at tokio's maximum permit count).
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(bytes.min(Semaphore::MAX_PERMITS))),
        }
    }

    /// Bytes not currently reserved.
    #[must_use]
    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Reserves `bytes` now, or returns `None` if the budget can't cover it.
    /// Never waits: a client that can't be served right away is refused.
    pub(crate) fn try_reserve(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let bytes = u32::try_from(bytes).ok()?;
        Arc::clone(&self.semaphore)
            .try_acquire_many_owned(bytes)
            .ok()
    }

    /// Reserves `bytes`, waiting at most `wait` for room. Used for QoS 1/2
    /// deliveries, which can't simply be discarded when the budget is full:
    /// waiting a little lets other connections' writes finish first.
    /// `None` = no room in time (or more than the whole budget).
    pub(crate) async fn reserve_within(
        &self,
        bytes: usize,
        wait: std::time::Duration,
    ) -> Option<OwnedSemaphorePermit> {
        let bytes = u32::try_from(bytes).ok()?;
        let acquire = Arc::clone(&self.semaphore).acquire_many_owned(bytes);
        tokio::time::timeout(wait, acquire).await.ok()?.ok()
    }
}

/// A cap on how many connections may be between "complete CONNECT received"
/// and "CONNACK sent" at once (rmqtt's `max_handshaking`, docs/11 §2).
///
/// Today that step is cheap. In Phase 6 it includes the Argon2id password
/// check (~19 MB of memory and real CPU each), so a burst of logins could
/// otherwise exhaust a 256 MB device. A slot is taken only once a *complete*
/// CONNECT has arrived, so slow or silent sockets can't occupy slots (that
/// would let 100 idle sockets lock everyone out); they are bounded by
/// `connect_timeout` and the connection limit instead. A client that can't
/// get a slot within `connect_timeout` gets CONNACK `0x89` Server busy.
#[derive(Debug, Clone)]
pub struct HandshakeLimit {
    semaphore: Arc<Semaphore>,
}

impl HandshakeLimit {
    /// At most `slots` handshakes at once (at least 1).
    #[must_use]
    pub fn new(slots: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(slots.clamp(1, Semaphore::MAX_PERMITS))),
        }
    }

    /// Free slots right now.
    #[must_use]
    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Takes a slot, waiting at most `wait`.
    pub(crate) async fn acquire_within(
        &self,
        wait: std::time::Duration,
    ) -> Option<OwnedSemaphorePermit> {
        let acquire = Arc::clone(&self.semaphore).acquire_owned();
        tokio::time::timeout(wait, acquire).await.ok()?.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_are_returned_on_drop() {
        let budget = ReadBudget::new(1000);
        let a = budget.try_reserve(600).unwrap();
        assert_eq!(budget.available(), 400);
        assert!(budget.try_reserve(500).is_none(), "over budget");
        drop(a);
        assert_eq!(budget.available(), 1000);
        assert!(budget.try_reserve(1000).is_some());
    }
}
