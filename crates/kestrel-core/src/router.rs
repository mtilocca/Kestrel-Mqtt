//! The router task and the handle connections use to talk to it.
//!
//! **Contract (docs/10-phase-3-plan.md §3):** `RouterConfig`, `RouterHandle`
//! (its methods and their signatures), `RouterClosed` and `spawn_router` are
//! shared by both writers. `RouterCmd` and the task body are internal.
//!
//! SKELETON: the task below is a "null router": it registers connections and
//! hands out outboxes, grants every subscription QoS 0 (refusing `$share/`),
//! and drops every published message and will. Writer A replaces the body
//! with the real router; the handle's behaviour stays as documented.

use std::collections::HashMap;

use kestrel_codec::QoS;
use kestrel_topic::TopicFilter;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::outbox::{Outbox, OutboxLimits, OutboxReceiver, outbox};
use crate::types::{
    ClientId, ConnectionId, DisconnectReason, Message, Outbound, SubscribeOutcome,
    SubscriptionRequest, Will,
};

/// Router limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterConfig {
    /// Capacity of the command channel. When full, connections wait
    /// (back-pressure on publishers); the router itself never waits.
    pub command_capacity: usize,
    /// Limits of each connection's outbox.
    pub outbox: OutboxLimits,
    /// Subscriptions one client may hold (docs/01 §6: 100).
    pub max_subscriptions_per_client: usize,
    /// Retained messages, at most (docs/01 §6: 10,000).
    pub max_retained_messages: usize,
    /// Total bytes of retained messages (docs/01 §6: 32 MiB).
    pub max_retained_bytes: usize,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            command_capacity: 1024,
            outbox: OutboxLimits::default(),
            max_subscriptions_per_client: 100,
            max_retained_messages: 10_000,
            max_retained_bytes: 32 * 1024 * 1024,
        }
    }
}

/// The router task has stopped (broker shutting down).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterClosed;

/// Commands from connections to the router. Internal: connections use
/// [`RouterHandle`].
#[derive(Debug)]
#[expect(
    dead_code,
    reason = "the skeleton's null router ignores some fields; the real router (Writer A) uses them, and then the compiler asks to remove this line"
)]
pub(crate) enum RouterCmd {
    Connect {
        client_id: ClientId,
        connection: ConnectionId,
        reply: oneshot::Sender<OutboxReceiver>,
    },
    Subscribe {
        connection: ConnectionId,
        requests: Vec<SubscriptionRequest>,
        reply: oneshot::Sender<Vec<SubscribeOutcome>>,
    },
    Unsubscribe {
        connection: ConnectionId,
        filters: Vec<TopicFilter>,
        reply: oneshot::Sender<Vec<bool>>,
    },
    Publish(Message),
    Disconnect {
        connection: ConnectionId,
        will: Option<Will>,
    },
}

/// How a connection talks to the router. Cheap to clone (one per connection).
#[derive(Debug, Clone)]
pub struct RouterHandle {
    tx: mpsc::Sender<RouterCmd>,
}

impl RouterHandle {
    /// Registers a connection after CONNACK and returns its outbox.
    ///
    /// If another connection already has `client_id`, the router sends that
    /// connection `Outbound::Disconnect(SessionTakenOver)` (takeover, `0x8E`).
    pub async fn connect(
        &self,
        client_id: ClientId,
        connection: ConnectionId,
    ) -> Result<OutboxReceiver, RouterClosed> {
        let (reply, rx) = oneshot::channel();
        self.send(RouterCmd::Connect {
            client_id,
            connection,
            reply,
        })
        .await?;
        rx.await.map_err(|_| RouterClosed)
    }

    /// Adds subscriptions; one outcome per request, in order.
    ///
    /// Retained messages matching the new subscriptions (per Retain Handling)
    /// are pushed into the connection's outbox *before* this returns. The
    /// connection sends SUBACK first and drains the outbox afterwards, so the
    /// client sees SUBACK before the retained messages.
    pub async fn subscribe(
        &self,
        connection: ConnectionId,
        requests: Vec<SubscriptionRequest>,
    ) -> Result<Vec<SubscribeOutcome>, RouterClosed> {
        let (reply, rx) = oneshot::channel();
        self.send(RouterCmd::Subscribe {
            connection,
            requests,
            reply,
        })
        .await?;
        rx.await.map_err(|_| RouterClosed)
    }

    /// Removes subscriptions; one entry per filter: `true` if it existed.
    pub async fn unsubscribe(
        &self,
        connection: ConnectionId,
        filters: Vec<TopicFilter>,
    ) -> Result<Vec<bool>, RouterClosed> {
        let (reply, rx) = oneshot::channel();
        self.send(RouterCmd::Unsubscribe {
            connection,
            filters,
            reply,
        })
        .await?;
        rx.await.map_err(|_| RouterClosed)
    }

    /// Publishes a message (fire-and-forget: returns once queued for the
    /// router, not when delivered). Waits only if the command channel is full.
    pub async fn publish(&self, message: Message) -> Result<(), RouterClosed> {
        self.send(RouterCmd::Publish(message)).await
    }

    /// The connection is gone. `will` is `Some` if the Will must be published
    /// (abnormal close or DISCONNECT `0x04`), `None` on a normal DISCONNECT.
    /// Ignored for a connection that was already taken over.
    pub async fn disconnect(
        &self,
        connection: ConnectionId,
        will: Option<Will>,
    ) -> Result<(), RouterClosed> {
        self.send(RouterCmd::Disconnect { connection, will }).await
    }

    async fn send(&self, cmd: RouterCmd) -> Result<(), RouterClosed> {
        self.tx.send(cmd).await.map_err(|_| RouterClosed)
    }
}

/// Starts the router task. Must be called inside a tokio runtime.
///
/// The task ends when every [`RouterHandle`] has been dropped.
#[must_use]
pub fn spawn_router(config: RouterConfig) -> (RouterHandle, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(config.command_capacity.max(1));
    let task = tokio::spawn(null_router(config, rx));
    (RouterHandle { tx }, task)
}

/// SKELETON body. Writer A replaces it.
async fn null_router(config: RouterConfig, mut rx: mpsc::Receiver<RouterCmd>) {
    // client id → (connection, outbox)
    let mut clients: HashMap<ClientId, (ConnectionId, Outbox)> = HashMap::new();

    while let Some(cmd) = rx.recv().await {
        match cmd {
            RouterCmd::Connect {
                client_id,
                connection,
                reply,
            } => {
                let (tx, rx_box) = outbox(config.outbox);
                if let Some((_, old)) = clients.insert(client_id, (connection, tx)) {
                    let _ = old.try_send(Outbound::Disconnect(DisconnectReason::SessionTakenOver));
                }
                let _ = reply.send(rx_box);
            }
            RouterCmd::Subscribe {
                requests, reply, ..
            } => {
                let outcomes = requests
                    .iter()
                    .map(|r| {
                        if r.filter.is_shared() {
                            SubscribeOutcome::SharedNotSupported
                        } else {
                            SubscribeOutcome::Granted(QoS::AtMostOnce)
                        }
                    })
                    .collect();
                let _ = reply.send(outcomes);
            }
            RouterCmd::Unsubscribe { filters, reply, .. } => {
                let _ = reply.send(vec![false; filters.len()]);
            }
            RouterCmd::Publish(_) => {}
            RouterCmd::Disconnect { connection, .. } => {
                clients.retain(|_, (c, _)| *c != connection);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_codec::SubscriptionOptions;

    fn request(filter: &str) -> SubscriptionRequest {
        SubscriptionRequest {
            filter: TopicFilter::parse(filter).unwrap(),
            options: SubscriptionOptions::default(),
            identifier: None,
        }
    }

    #[tokio::test]
    async fn null_router_contract() {
        let (router, task) = spawn_router(RouterConfig::default());
        let id: ClientId = "c".into();
        let first = ConnectionId::new();
        let mut old_box = router.connect(id.clone(), first).await.unwrap();

        let outcomes = router
            .subscribe(first, vec![request("a/#"), request("$share/g/a")])
            .await
            .unwrap();
        assert_eq!(
            outcomes,
            [
                SubscribeOutcome::Granted(QoS::AtMostOnce),
                SubscribeOutcome::SharedNotSupported
            ]
        );
        assert_eq!(
            router
                .unsubscribe(first, vec![TopicFilter::parse("a/#").unwrap()])
                .await,
            Ok(vec![false])
        );

        // Takeover: the old connection is told to close.
        let second = ConnectionId::new();
        let _new_box = router.connect(id, second).await.unwrap();
        assert_eq!(
            old_box.recv().await,
            Some(Outbound::Disconnect(DisconnectReason::SessionTakenOver))
        );

        router.disconnect(second, None).await.unwrap();
        drop(router);
        task.await.unwrap();
    }
}
