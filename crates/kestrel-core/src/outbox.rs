//! The per-connection queue from the router to one connection.
//!
//! **Contract (docs/10-phase-3-plan.md §3):** `OutboxLimits`, `Full`,
//! `OutboxReceiver::recv` are shared by both writers. The router side
//! (`Outbox`) is internal to this crate.
//!
//! Bounded by **messages and bytes**: a count limit alone isn't enough
//! (1,000 queued 256 KB payloads = 256 MB).
//!
//! SKELETON: only the message limit is enforced here. Writer A adds the byte
//! limit (and a broker-wide byte budget, plan §5).

use tokio::sync::mpsc;

use crate::types::Outbound;

/// Limits for one outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxLimits {
    /// Queued deliveries, at most.
    pub max_messages: usize,
    /// Bytes of queued messages (`Message::size`), at most.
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

/// The outbox is full; the delivery was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

/// Router side of an outbox. Never blocks.
#[derive(Debug, Clone)]
pub(crate) struct Outbox {
    tx: mpsc::Sender<Outbound>,
}

impl Outbox {
    /// Queues without waiting. `Err(Full)` if over a limit, or if the
    /// connection is gone (then nobody would read it anyway).
    pub(crate) fn try_send(&self, outbound: Outbound) -> Result<(), Full> {
        self.tx.try_send(outbound).map_err(|_| Full)
    }
}

/// Connection side of an outbox.
#[derive(Debug)]
pub struct OutboxReceiver {
    rx: mpsc::Receiver<Outbound>,
}

impl OutboxReceiver {
    /// The next delivery, or `None` when the router dropped this outbox.
    ///
    /// **Cancel-safe**: it may be used inside `tokio::select!`; if another
    /// branch wins, no delivery is lost.
    pub async fn recv(&mut self) -> Option<Outbound> {
        self.rx.recv().await
    }
}

/// A new outbox pair.
pub(crate) fn outbox(limits: OutboxLimits) -> (Outbox, OutboxReceiver) {
    let (tx, rx) = mpsc::channel(limits.max_messages.max(1));
    (Outbox { tx }, OutboxReceiver { rx })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::DisconnectReason;

    #[tokio::test]
    async fn message_limit_and_order() {
        let (tx, mut rx) = outbox(OutboxLimits {
            max_messages: 2,
            max_bytes: usize::MAX,
        });
        let msg = || Outbound::Disconnect(DisconnectReason::SessionTakenOver);
        assert_eq!(tx.try_send(msg()), Ok(()));
        assert_eq!(tx.try_send(msg()), Ok(()));
        assert_eq!(tx.try_send(msg()), Err(Full));
        assert_eq!(rx.recv().await, Some(msg()));
        drop(tx);
        assert_eq!(rx.recv().await, Some(msg()));
        assert_eq!(rx.recv().await, None);
    }
}
