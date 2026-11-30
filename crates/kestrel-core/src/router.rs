//! The router task and the handle connections use to talk to it.
//!
//! **Contract (docs/10-phase-3-plan.md §3):** `RouterConfig`, `RouterHandle`
//! (its methods and their signatures), `RouterClosed` and `spawn_router` are
//! shared by both writers. `RouterCmd` and the task body are internal.
//!
//! # The actor pattern
//!
//! The router task owns a `RouterState` and nobody else can reach it.
//! Connections hold a [`RouterHandle`] (the sending half of a channel) and
//! ask for things by sending a `RouterCmd`; when they need an answer they
//! include a `oneshot` channel for the reply. It's Go's "share memory by
//! communicating": no `Mutex`, because there is exactly one owner.
//!
//! The task waits on two things with `select!`: the next command, and the
//! deadline of the next delayed Will. The timer lives *inside* the actor, so
//! firing a Will is just another event the single owner handles in order.
//!
//! The router itself never `.await`s a connection: deliveries use
//! `try_send` into outboxes (ADR-021). If it awaited a slow subscriber, every
//! publisher in the broker would wait with it.

use std::sync::Arc;

use kestrel_topic::TopicFilter;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

use crate::outbox::{OutboxLimits, OutboxReceiver};
use crate::state::RouterState;
use crate::stats::RouterStats;
use crate::types::{
    ClientId, Connected, ConnectionId, ConnectionState, Message, SessionRequest, SubscribeOutcome,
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
    /// Bytes of queued deliveries across *all* outboxes (ADR-021). Each
    /// message counts once however many outboxes hold it.
    pub outbox_budget_bytes: usize,
    /// Wills waiting for their delay, at most. Beyond it, a will is
    /// published immediately instead of being lost (ADR-022).
    pub max_pending_wills: usize,
    /// Upper bound for Will Delay Interval, in seconds (docs/01 §6:
    /// session expiry max 1 day).
    pub max_will_delay_secs: u32,
    /// Bytes of stored subscriptions across all clients (estimated: per
    /// subscription bookkeeping and filter bytes, plus the tree's nodes;
    /// ADR-028). Past it, SUBACK `0x97` Quota exceeded. A typical
    /// subscription unique to its client (e.g. a ~50-byte, 6-level filter)
    /// is charged ~400 bytes, tree nodes included, so docs/01 §6's 1,000
    /// clients × 100 filters (100 k subscriptions) need ~40 MB: 48 MiB covers
    /// that with ~25% headroom. 1,000 clients × 100 maximum-size (1 KiB,
    /// 16-level) filters are refused past it. (32 MiB, the first default,
    /// refused 15% of that normal load: Phase 3 re-review N2.)
    pub max_subscription_bytes: usize,
    /// Bytes of PUBLISH messages handed to the router but not processed yet
    /// (in the command channel, ADR-029). A publisher waits for room, so a
    /// busy router slows publishers down instead of queueing their payloads.
    pub max_in_flight_publish_bytes: usize,
    /// Retained-store tree nodes one subscription may walk (ADR-030). Bounds
    /// the router's work per SUBSCRIBE whatever the filter.
    pub max_retained_scan: usize,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            command_capacity: 1024,
            outbox: OutboxLimits::default(),
            max_subscriptions_per_client: 100,
            max_retained_messages: 10_000,
            max_retained_bytes: 32 * 1024 * 1024,
            outbox_budget_bytes: 32 * 1024 * 1024,
            max_pending_wills: 1000,
            max_will_delay_secs: 86_400,
            max_subscription_bytes: 48 * 1024 * 1024,
            max_in_flight_publish_bytes: 8 * 1024 * 1024,
            max_retained_scan: 20_000,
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
    reason = "Phase 4 contract skeleton: `session` / `state` are stored by Writer A; the compiler asks to remove this once they are"
)]
pub(crate) enum RouterCmd {
    Connect {
        client_id: ClientId,
        connection: ConnectionId,
        session: SessionRequest,
        reply: oneshot::Sender<Connected>,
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
    /// The permit holds the message's bytes of the in-flight budget until
    /// the router has processed it (ADR-029).
    Publish(Message, OwnedSemaphorePermit),
    Disconnect {
        connection: ConnectionId,
        will: Option<Will>,
        state: ConnectionState,
    },
}

/// How a connection talks to the router. Cheap to clone (one per connection).
#[derive(Debug, Clone)]
pub struct RouterHandle {
    tx: mpsc::Sender<RouterCmd>,
    stats: Arc<RouterStats>,
    /// Bytes of PUBLISH messages queued for the router (one permit per byte).
    in_flight: Arc<Semaphore>,
    /// Total permits of `in_flight`: a single message never asks for more.
    in_flight_max: u32,
}

impl RouterHandle {
    /// Registers a connection with a clean, non-persistent session and
    /// returns its outbox. Shorthand for [`connect_session`](Self::connect_session)
    /// with `SessionRequest::default()` (the Phase 3 behaviour; used by tests).
    pub async fn connect(
        &self,
        client_id: ClientId,
        connection: ConnectionId,
    ) -> Result<OutboxReceiver, RouterClosed> {
        let connected = self
            .connect_session(client_id, connection, SessionRequest::default())
            .await?;
        Ok(connected.outbox)
    }

    /// Registers a connection after CONNACK has been decided. Resumes the
    /// client's stored session unless `session.clean_start` (then
    /// `session_present` is false and any stored session is discarded).
    /// Messages queued while the client was offline are pushed into the new
    /// outbox before this returns.
    ///
    /// If another connection already has `client_id`, the router sends that
    /// connection `Outbound::Disconnect(SessionTakenOver)` (takeover, `0x8E`).
    pub async fn connect_session(
        &self,
        client_id: ClientId,
        connection: ConnectionId,
        session: SessionRequest,
    ) -> Result<Connected, RouterClosed> {
        let (reply, rx) = oneshot::channel();
        self.send(RouterCmd::Connect {
            client_id,
            connection,
            session,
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
    /// router, not when delivered).
    ///
    /// Waits while the router is behind: first for room in the in-flight
    /// byte budget (`RouterConfig::max_in_flight_publish_bytes`), then for a
    /// slot in the command channel. That's back-pressure on the publisher,
    /// by design: a channel bounded only by *count* would let 1,024 queued
    /// 256 KiB payloads hold 256 MiB (ADR-029). The router releases the
    /// bytes after processing the message. The router itself never waits.
    pub async fn publish(&self, message: Message) -> Result<(), RouterClosed> {
        // A message bigger than the whole budget asks for all of it, so it
        // still goes through (alone) instead of waiting forever.
        let bytes = u32::try_from(message.size())
            .unwrap_or(u32::MAX)
            .min(self.in_flight_max);
        let permit = Arc::clone(&self.in_flight)
            .acquire_many_owned(bytes)
            .await
            .map_err(|_| RouterClosed)?;
        self.send(RouterCmd::Publish(message, permit)).await
    }

    /// The connection is gone. `will` is `Some` if the Will must be published
    /// (abnormal close or DISCONNECT `0x04`), `None` on a normal DISCONNECT.
    /// Ignored for a connection that was already taken over.
    pub async fn disconnect(
        &self,
        connection: ConnectionId,
        will: Option<Will>,
    ) -> Result<(), RouterClosed> {
        self.disconnect_session(connection, will, ConnectionState::default())
            .await
    }

    /// Like [`disconnect`](Self::disconnect), handing back the connection's
    /// QoS 1/2 state. If the session outlives the connection (granted
    /// Session Expiry > 0), the router stores `state` and returns it in
    /// [`Connected::resumed`] on the next connect.
    pub async fn disconnect_session(
        &self,
        connection: ConnectionId,
        will: Option<Will>,
        state: ConnectionState,
    ) -> Result<(), RouterClosed> {
        self.send(RouterCmd::Disconnect {
            connection,
            will,
            state,
        })
        .await
    }

    /// The router's counters (deliveries, drops, wills, queued bytes).
    #[must_use]
    pub fn stats(&self) -> &RouterStats {
        &self.stats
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
    let counters = Arc::new(RouterStats::new(config.outbox_budget_bytes));
    let router_state = RouterState::new(config, Arc::clone(&counters));
    let task = tokio::spawn(run(router_state, rx));
    let in_flight_max = u32::try_from(
        config
            .max_in_flight_publish_bytes
            .clamp(1, Semaphore::MAX_PERMITS),
    )
    .unwrap_or(u32::MAX);
    (
        RouterHandle {
            tx,
            stats: counters,
            in_flight: Arc::new(Semaphore::new(in_flight_max as usize)),
            in_flight_max,
        },
        task,
    )
}

/// The router task: a loop around [`RouterState`].
async fn run(mut state: RouterState, mut rx: mpsc::Receiver<RouterCmd>) {
    loop {
        let deadline = state.next_will_deadline();
        // A future that completes at the next Will deadline, or never.
        let next_will = async {
            match deadline {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            // Both branches are cancel-safe: `recv` loses nothing, and the
            // timer is simply recreated (from the state) on the next loop.
            cmd = rx.recv() => match cmd {
                Some(cmd) => handle(&mut state, cmd),
                None => break, // every RouterHandle dropped: shut down
            },
            () = next_will => state.publish_due_wills(Instant::now()),
        }
    }
}

/// Applies one command. Replies use `oneshot::Sender::send`, which never
/// waits; if the connection already gave up, the reply is just dropped.
fn handle(state: &mut RouterState, cmd: RouterCmd) {
    match cmd {
        RouterCmd::Connect {
            client_id,
            connection,
            session: _, // CONTRACT SKELETON: sessions are Writer A's (Phase 4)
            reply,
        } => {
            let outbox = state.connect(client_id, connection);
            let _ = reply.send(Connected {
                outbox,
                session_present: false,
                resumed: ConnectionState::default(),
            });
        }
        RouterCmd::Subscribe {
            connection,
            requests,
            reply,
        } => {
            let _ = reply.send(state.subscribe(connection, requests));
        }
        RouterCmd::Unsubscribe {
            connection,
            filters,
            reply,
        } => {
            let _ = reply.send(state.unsubscribe(connection, filters));
        }
        RouterCmd::Publish(message, permit) => {
            state.publish(message);
            drop(permit); // processed: give its bytes back to publishers
        }
        RouterCmd::Disconnect {
            connection,
            will,
            state: _, // CONTRACT SKELETON: stored by Writer A (Phase 4)
        } => {
            state.disconnect(connection, will, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DisconnectReason, MessageProperties, Outbound};
    use bytes::Bytes;
    use kestrel_codec::{QoS, SubscriptionOptions};
    use kestrel_topic::TopicName;
    use std::time::Duration;
    use tokio::time::timeout;

    fn request(filter: &str) -> SubscriptionRequest {
        SubscriptionRequest {
            filter: TopicFilter::parse(filter).unwrap(),
            options: SubscriptionOptions::default(),
            identifier: None,
        }
    }

    fn message(topic: &str, payload: &str, retain: bool) -> Message {
        Message {
            topic: TopicName::parse(topic).unwrap(),
            payload: Bytes::copy_from_slice(payload.as_bytes()),
            qos: QoS::AtMostOnce,
            retain,
            properties: MessageProperties::default(),
            origin: None,
            published_at: tokio::time::Instant::now(),
        }
    }

    fn payload(outbound: Option<Outbound>) -> String {
        match outbound {
            Some(Outbound::Deliver(d)) => String::from_utf8(d.message.payload.to_vec()).unwrap(),
            other => panic!("expected a delivery, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn handle_contract() {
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
        let a = || TopicFilter::parse("a/#").unwrap();
        assert_eq!(router.unsubscribe(first, vec![a()]).await, Ok(vec![true]));
        assert_eq!(router.unsubscribe(first, vec![a()]).await, Ok(vec![false]));

        // Takeover: the old connection is told to close.
        let second = ConnectionId::new();
        let _new_box = router.connect(id, second).await.unwrap();
        assert_eq!(
            old_box.recv().await,
            Some(Outbound::Disconnect(DisconnectReason::SessionTakenOver))
        );

        router.disconnect(second, None).await.unwrap();
        drop(router);
        task.await.unwrap(); // the task ends once every handle is gone
    }

    #[tokio::test]
    async fn retained_messages_are_queued_before_the_subscribe_reply() {
        let (router, _task) = spawn_router(RouterConfig::default());
        router.publish(message("t", "kept", true)).await.unwrap();
        let conn = ConnectionId::new();
        let mut rx = router.connect("s".into(), conn).await.unwrap();
        router.subscribe(conn, vec![request("t")]).await.unwrap();
        // Already queued when `subscribe` returned: no waiting needed.
        let first = rx.try_recv();
        assert_eq!(payload(first), "kept");
    }

    /// A subscriber that never reads doesn't slow the router down: every
    /// message still reaches a fast subscriber promptly, and the slow one's
    /// extra messages are dropped and counted.
    #[tokio::test]
    async fn slow_subscriber_does_not_block_others() {
        let config = RouterConfig {
            outbox: OutboxLimits {
                max_messages: 10,
                max_bytes: usize::MAX,
            },
            ..RouterConfig::default()
        };
        let (router, _task) = spawn_router(config);
        let slow = ConnectionId::new();
        let _slow_rx = router.connect("slow".into(), slow).await.unwrap(); // never read
        let fast = ConnectionId::new();
        let mut fast_rx = router.connect("fast".into(), fast).await.unwrap();
        router.subscribe(slow, vec![request("t")]).await.unwrap();
        router.subscribe(fast, vec![request("t")]).await.unwrap();

        for i in 0..50 {
            router
                .publish(message("t", &i.to_string(), false))
                .await
                .unwrap();
            let got = timeout(Duration::from_secs(1), fast_rx.recv())
                .await
                .unwrap();
            assert_eq!(payload(got), i.to_string());
        }
        assert_eq!(
            router.stats().dropped_deliveries(),
            40,
            "slow kept 10 of 50"
        );
        assert_eq!(router.stats().delivered(), 60);
    }

    /// The Will timer runs inside the router task. With tokio's clock paused,
    /// time only moves when we say so, so the test is exact and instant.
    #[tokio::test(start_paused = true)]
    async fn delayed_will_through_the_task() {
        let (router, _task) = spawn_router(RouterConfig::default());
        let watcher = ConnectionId::new();
        let mut w_rx = router.connect("watcher".into(), watcher).await.unwrap();
        router
            .subscribe(watcher, vec![request("status/#")])
            .await
            .unwrap();

        let dev = ConnectionId::new();
        let _dev_rx = router.connect("dev".into(), dev).await.unwrap();
        let will = Will {
            message: message("status/dev", "offline", false),
            delay_secs: 30,
        };
        router.disconnect(dev, Some(will)).await.unwrap();

        // 29 s: nothing yet.
        assert!(timeout(Duration::from_secs(29), w_rx.recv()).await.is_err());
        // Around 30 s: the will arrives.
        let got = timeout(Duration::from_secs(2), w_rx.recv()).await.unwrap();
        assert_eq!(payload(got), "offline");
        assert_eq!(router.stats().wills_published(), 1);
    }

    #[tokio::test]
    async fn queued_bytes_are_released_when_deliveries_are_taken() {
        let (router, _task) = spawn_router(RouterConfig::default());
        let conn = ConnectionId::new();
        let mut rx = router.connect("s".into(), conn).await.unwrap();
        router.subscribe(conn, vec![request("#")]).await.unwrap();
        router
            .publish(message("t", &"x".repeat(1000), false))
            .await
            .unwrap();
        let _ = rx.recv().await;
        assert_eq!(router.stats().queued_bytes(), 0);
        router
            .publish(message("t", &"x".repeat(1000), false))
            .await
            .unwrap();
        // Wait until the router has processed it, then drop the receiver.
        router.unsubscribe(conn, vec![]).await.unwrap();
        assert!(router.stats().queued_bytes() > 1000);
        drop(rx);
        assert_eq!(router.stats().queued_bytes(), 0);
    }
}
