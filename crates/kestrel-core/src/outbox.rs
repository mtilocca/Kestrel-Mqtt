//! The per-connection queue from the router to one connection.
//!
//! **Contract (docs/10-phase-3-plan.md §3):** `OutboxLimits`, `Full`,
//! `OutboxReceiver::recv` are shared by both writers. The router side
//! (`Outbox`) is internal to this crate.
//!
//! Three limits keep memory bounded (ADR-021):
//!
//! 1. **messages per outbox** (`max_messages`),
//! 2. **bytes per outbox** (`max_bytes`): each queued delivery counts its
//!    message's `Message::size()` plus its own overhead ([`delivery_overhead`]);
//!    a count alone isn't enough, 1,000 queued 256 KB payloads would be 256 MB;
//! 3. **one byte budget for the whole broker** ([`Budget`]). A message fanned
//!    out to 1,000 subscribers exists once in memory (`Arc`), so its payload is
//!    charged to the budget **once** ([`Charge`]) and released when the last
//!    queued copy is taken. But every queued *delivery* also costs memory of
//!    its own (its queue slot and its list of subscription identifiers, up to
//!    100 × 4 bytes): that overhead is charged per delivery (ADR-029). Without
//!    it, 1,000 outboxes × 1,000 deliveries of one tiny message measured
//!    572 MB while the budget reported 320 KB.
//!
//! When a limit is hit the delivery is not queued: the router drops it and
//! counts it. QoS 0 allows that; a slow subscriber only loses its own messages.
//!
//! Disconnect orders travel on a separate **control lane** (capacity 1), so
//! a takeover (`0x8E`) reaches a connection even when its delivery queue is
//! full. The lane itself can be full, but only with an earlier disconnect
//! order, and one is enough.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::mpsc;

use crate::types::{Delivery, DisconnectReason, Outbound};

/// Limits for one outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxLimits {
    /// Queued deliveries, at most.
    pub max_messages: usize,
    /// Bytes of queued messages (`Message::size`), at most. A single message
    /// bigger than this is still accepted into an *empty* outbox, so every
    /// message can make progress.
    pub max_bytes: usize,
}

impl Default for OutboxLimits {
    /// 1,000 messages (docs/01 §6) and 1 MiB per client.
    fn default() -> Self {
        Self {
            max_messages: 1000,
            max_bytes: 1024 * 1024,
        }
    }
}

/// The outbox is full (or the connection is gone); the delivery was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

/// The broker-wide byte budget for queued deliveries, shared by all outboxes.
#[derive(Debug)]
pub(crate) struct Budget {
    used: AtomicUsize,
    max: usize,
}

impl Budget {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicUsize::new(0),
            max,
        })
    }

    /// Bytes currently charged.
    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// `size` bytes taken from a [`Budget`], given back when the last clone of
/// this `Arc<Charge>` is dropped. One charge per message, shared by every
/// queued delivery of that message.
#[derive(Debug)]
pub(crate) struct Charge {
    budget: Arc<Budget>,
    size: usize,
}

impl Charge {
    /// Takes `size` bytes from the budget, shared (`Arc`) by every delivery
    /// of one message. `None` if they don't fit.
    pub(crate) fn try_new(budget: &Arc<Budget>, size: usize) -> Option<Arc<Self>> {
        Self::try_take(budget, size).map(Arc::new)
    }

    /// Takes `size` bytes from the budget for one owner (no `Arc`).
    pub(crate) fn try_take(budget: &Arc<Budget>, size: usize) -> Option<Self> {
        // Add first, check after, undo if over. Only the router task charges,
        // so two charges never race each other; receivers only subtract.
        let before = budget.used.fetch_add(size, Ordering::AcqRel);
        if before.saturating_add(size) > budget.max {
            budget.used.fetch_sub(size, Ordering::AcqRel);
            return None;
        }
        Some(Self {
            budget: Arc::clone(budget),
            size,
        })
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.size, Ordering::AcqRel);
    }
}

/// One queued delivery and what it costs.
#[derive(Debug)]
struct Queued {
    delivery: Delivery,
    /// Bytes counted against this outbox's `max_bytes`.
    size: usize,
    /// Keeps the broker-wide charge for the *message* alive while queued
    /// (shared with its other deliveries). Never read: dropping it is what
    /// matters.
    _charge: Arc<Charge>,
    /// The broker-wide charge for this delivery's own overhead.
    _overhead: Charge,
}

/// Overhead of a delivery without subscription identifiers (for tests).
#[cfg(test)]
pub(crate) fn base_overhead() -> usize {
    size_of::<Queued>()
}

/// Memory one queued delivery costs on top of its (shared) message: its
/// slot in the queue and its subscription-identifier list. An estimate
/// on the generous side: the `Vec`'s allocation is counted with some slack
/// for the allocator's own bookkeeping.
pub(crate) fn delivery_overhead(delivery: &Delivery) -> usize {
    let ids = &delivery.subscription_identifiers;
    let ids_heap = if ids.capacity() == 0 {
        0
    } else {
        ids.capacity()
            .saturating_mul(size_of::<u32>())
            .saturating_add(16)
    };
    size_of::<Queued>().saturating_add(ids_heap)
}

/// Bytes queued in one outbox, shared by its two ends.
#[derive(Debug, Default)]
struct Shared {
    bytes: AtomicUsize,
}

/// Router side of an outbox. Never blocks.
#[derive(Debug)]
pub(crate) struct Outbox {
    data: mpsc::Sender<Queued>,
    control: mpsc::Sender<DisconnectReason>,
    shared: Arc<Shared>,
    max_bytes: usize,
}

impl Outbox {
    /// Queues a delivery without waiting. `Err(Full)` if a limit is reached
    /// or the connection is gone. `size` is the message's `Message::size()`;
    /// the delivery's own overhead is added here.
    pub(crate) fn try_deliver(
        &self,
        delivery: Delivery,
        size: usize,
        charge: &Arc<Charge>,
    ) -> Result<(), Full> {
        let overhead = delivery_overhead(&delivery);
        let size = size.saturating_add(overhead);
        let before = self.shared.bytes.fetch_add(size, Ordering::AcqRel);
        if before > 0 && before.saturating_add(size) > self.max_bytes {
            self.shared.bytes.fetch_sub(size, Ordering::AcqRel);
            return Err(Full);
        }
        let Some(own) = Charge::try_take(&charge.budget, overhead) else {
            // Broker-wide budget can't cover even the overhead: drop.
            self.shared.bytes.fetch_sub(size, Ordering::AcqRel);
            return Err(Full);
        };
        let queued = Queued {
            delivery,
            size,
            _charge: Arc::clone(charge),
            _overhead: own,
        };
        // `try_send` fails when the channel is full (max_messages) or the
        // receiver is gone. Either way: undo the byte count.
        self.data.try_send(queued).map_err(|_| {
            self.shared.bytes.fetch_sub(size, Ordering::AcqRel);
            Full
        })
    }

    /// Tells the connection to close. Never blocked by queued deliveries.
    pub(crate) fn disconnect(&self, reason: DisconnectReason) {
        // Capacity 1: if an order is already pending, one is enough.
        let _ = self.control.try_send(reason);
    }

    /// Bytes currently queued (for tests).
    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.shared.bytes.load(Ordering::Acquire)
    }
}

/// Connection side of an outbox.
#[derive(Debug)]
pub struct OutboxReceiver {
    data: mpsc::Receiver<Queued>,
    control: mpsc::Receiver<DisconnectReason>,
    shared: Arc<Shared>,
}

impl OutboxReceiver {
    /// The next delivery, or `None` when the router dropped this outbox and
    /// everything queued has been received.
    ///
    /// A pending disconnect order is returned before any queued delivery.
    ///
    /// **Cancel-safe**: it may be used inside `tokio::select!`. Both channel
    /// `recv` futures are cancel-safe, so if another branch wins, nothing is
    /// lost.
    pub async fn recv(&mut self) -> Option<Outbound> {
        tokio::select! {
            // `biased`: poll the branches in this order instead of randomly,
            // so a disconnect order always wins over queued deliveries.
            biased;
            // `Some(reason) = ...`: if the control lane is closed (`None`),
            // this branch is disabled for this call and the other one runs.
            Some(reason) = self.control.recv() => Some(Outbound::Disconnect(reason)),
            queued = self.data.recv() => queued.map(|q| Outbound::Deliver(self.take(q))),
        }
    }

    /// Only the control lane: the next disconnect order, waiting without
    /// taking any delivery. A connection uses this while it can't take
    /// deliveries (its QoS 1/2 window is full), so a takeover order (`0x8E`)
    /// still arrives at once instead of after the stall timeout (audit
    /// finding C5). `None` when the router dropped this outbox.
    ///
    /// **Cancel-safe**, like `recv`.
    pub async fn recv_control(&mut self) -> Option<DisconnectReason> {
        self.control.recv().await
    }

    /// Takes every delivery still queued, oldest first, without waiting, and
    /// closes the outbox to new ones. A connection that is ending calls this
    /// so its QoS 1/2 deliveries go back to the session instead of being
    /// discarded with the outbox (audit finding C3).
    pub fn drain(&mut self) -> Vec<Delivery> {
        self.data.close();
        let mut drained = Vec::new();
        while let Ok(queued) = self.data.try_recv() {
            drained.push(self.take(queued));
        }
        drained
    }

    /// Like `recv`, without waiting (for tests and the router's own checks).
    #[cfg(test)]
    pub(crate) fn try_recv(&mut self) -> Option<Outbound> {
        if let Ok(reason) = self.control.try_recv() {
            return Some(Outbound::Disconnect(reason));
        }
        let queued = self.data.try_recv().ok()?;
        Some(Outbound::Deliver(self.take(queued)))
    }

    /// Releases the bytes of a received item and returns its delivery.
    /// The broker-wide charge is released when `queued` is dropped here.
    fn take(&self, queued: Queued) -> Delivery {
        self.shared.bytes.fetch_sub(queued.size, Ordering::AcqRel);
        queued.delivery
    }
}

impl Drop for OutboxReceiver {
    /// The connection is gone: refuse new items, then free what's queued
    /// (dropping each item also releases its broker-wide charge).
    fn drop(&mut self) {
        self.data.close();
        while let Ok(queued) = self.data.try_recv() {
            self.shared.bytes.fetch_sub(queued.size, Ordering::AcqRel);
        }
    }
}

/// A new outbox pair.
pub(crate) fn outbox(limits: OutboxLimits) -> (Outbox, OutboxReceiver) {
    let (data_tx, data_rx) = mpsc::channel(limits.max_messages.max(1));
    let (control_tx, control_rx) = mpsc::channel(1);
    let shared = Arc::new(Shared::default());
    (
        Outbox {
            data: data_tx,
            control: control_tx,
            shared: Arc::clone(&shared),
            max_bytes: limits.max_bytes,
        },
        OutboxReceiver {
            data: data_rx,
            control: control_rx,
            shared,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Message, MessageProperties};
    use bytes::Bytes;
    use kestrel_codec::QoS;
    use kestrel_topic::TopicName;

    fn delivery(payload: usize) -> (Delivery, usize) {
        let message = Message {
            topic: TopicName::parse("t").unwrap(),
            payload: Bytes::from(vec![0u8; payload]),
            qos: QoS::AtMostOnce,
            retain: false,
            properties: MessageProperties::default(),
            origin: None,
            published_at: tokio::time::Instant::now(),
        };
        let size = message.size();
        (
            Delivery {
                message: Arc::new(message),
                qos: QoS::AtMostOnce,
                retain: false,
                subscription_identifiers: vec![],
            },
            size,
        )
    }

    fn limits(max_messages: usize, max_bytes: usize) -> OutboxLimits {
        OutboxLimits {
            max_messages,
            max_bytes,
        }
    }

    #[test]
    fn message_limit_and_order() {
        let budget = Budget::new(usize::MAX);
        let (tx, mut rx) = outbox(limits(2, usize::MAX));
        for payload in [1, 2] {
            let (d, size) = delivery(payload);
            let charge = Charge::try_new(&budget, size).unwrap();
            assert_eq!(tx.try_deliver(d, size, &charge), Ok(()));
        }
        let (d, size) = delivery(3);
        let charge = Charge::try_new(&budget, size).unwrap();
        assert_eq!(tx.try_deliver(d, size, &charge), Err(Full));

        let payload_len = |o: Option<Outbound>| match o {
            Some(Outbound::Deliver(d)) => d.message.payload.len(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(payload_len(rx.try_recv()), 1);
        assert_eq!(payload_len(rx.try_recv()), 2);
        assert_eq!(rx.try_recv(), None);
    }

    #[test]
    fn byte_limit_but_one_big_message_always_fits_an_empty_outbox() {
        let budget = Budget::new(usize::MAX);
        let (tx, mut rx) = outbox(limits(100, 1000));
        let (big, size) = delivery(5000);
        let charge = Charge::try_new(&budget, size).unwrap();
        assert_eq!(
            tx.try_deliver(big, size, &charge),
            Ok(()),
            "empty: accepted"
        );
        let (small, size) = delivery(10);
        let charge = Charge::try_new(&budget, size).unwrap();
        assert_eq!(tx.try_deliver(small.clone(), size, &charge), Err(Full));
        assert!(rx.try_recv().is_some());
        assert_eq!(tx.queued_bytes(), 0);
        assert_eq!(tx.try_deliver(small, size, &charge), Ok(()));
    }

    #[test]
    fn budget_is_charged_once_per_message_and_released_by_the_last_copy() {
        let budget = Budget::new(1_000_000);
        let (a_tx, mut a_rx) = outbox(OutboxLimits::default());
        let (b_tx, b_rx) = outbox(OutboxLimits::default());
        let (d, size) = delivery(1000);
        let charge = Charge::try_new(&budget, size).unwrap();
        a_tx.try_deliver(d.clone(), size, &charge).unwrap();
        b_tx.try_deliver(d, size, &charge).unwrap();
        drop(charge);
        let overhead = base_overhead();
        assert_eq!(
            budget.used(),
            size + 2 * overhead,
            "two queued copies: the message charged once, plus each delivery's overhead"
        );

        assert!(a_rx.try_recv().is_some());
        assert_eq!(budget.used(), size + overhead, "b still holds a copy");
        drop(b_rx); // connection gone: its queue is freed
        assert_eq!(budget.used(), 0);
        assert_eq!(b_tx.queued_bytes(), 0);
    }

    #[test]
    fn budget_refuses_what_does_not_fit() {
        let budget = Budget::new(100);
        let first = Charge::try_new(&budget, 80);
        assert!(first.is_some());
        assert!(Charge::try_new(&budget, 30).is_none());
        assert_eq!(budget.used(), 80, "the refused charge was undone");
        drop(first);
        assert!(Charge::try_new(&budget, 100).is_some());
    }

    #[tokio::test]
    async fn disconnect_overtakes_a_full_queue() {
        let budget = Budget::new(usize::MAX);
        let (tx, mut rx) = outbox(limits(1, usize::MAX));
        let (d, size) = delivery(1);
        let charge = Charge::try_new(&budget, size).unwrap();
        tx.try_deliver(d, size, &charge).unwrap();
        tx.disconnect(DisconnectReason::SessionTakenOver);
        assert_eq!(
            rx.recv().await,
            Some(Outbound::Disconnect(DisconnectReason::SessionTakenOver))
        );
        assert!(matches!(rx.recv().await, Some(Outbound::Deliver(_))));
        drop(tx);
        assert_eq!(rx.recv().await, None);
    }

    #[test]
    fn delivery_to_a_closed_connection_is_refused_and_undone() {
        let budget = Budget::new(usize::MAX);
        let (tx, rx) = outbox(OutboxLimits::default());
        drop(rx);
        let (d, size) = delivery(10);
        let charge = Charge::try_new(&budget, size).unwrap();
        assert_eq!(tx.try_deliver(d, size, &charge), Err(Full));
        assert_eq!(tx.queued_bytes(), 0);
    }
}
