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
    /// Total bytes of retained messages (default 8 MiB, ADR-054).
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
    /// clients × 100 filters (100 k subscriptions) need ~38 MiB: the default
    /// 44 MiB covers that with ~15% headroom (ADR-054; it was 48 MiB).
    /// 1,000 clients × 100 maximum-size (1 KiB, 16-level) filters are
    /// refused past it. (32 MiB, the first default, refused 15% of that
    /// normal load: Phase 3 re-review N2.)
    pub max_subscription_bytes: usize,
    /// Bytes of PUBLISH messages handed to the router but not processed yet
    /// (in the command channel, ADR-029). A publisher waits for room, so a
    /// busy router slows publishers down instead of queueing their payloads.
    pub max_in_flight_publish_bytes: usize,
    /// Retained-store tree nodes one subscription may walk (ADR-030). Bounds
    /// the router's work per SUBSCRIBE whatever the filter.
    pub max_retained_scan: usize,
    /// Upper bound for a granted Session Expiry Interval, in seconds
    /// (docs/01 §6: 1 day). A client asking for more (or for "never",
    /// `u32::MAX`) gets this, announced in CONNACK (ADR-031).
    pub max_session_expiry_secs: u32,
    /// Sessions with Session Expiry > 0 the broker keeps, online or offline.
    /// A new client asking for a persistent session beyond it is granted
    /// Session Expiry 0 (ADR-031); without the cap, clients inventing new ids
    /// could make the broker keep sessions forever.
    pub max_persistent_sessions: usize,
    /// Limits of each session queue: QoS 1/2 deliveries waiting while the
    /// client is offline or its outbox is full (plan §3: 1,000 / 1 MiB).
    pub session_queue: OutboxLimits,
    /// Bytes of all session queues together, each message counted once
    /// (ADR-031, the same scheme as `outbox_budget_bytes`).
    pub session_queue_budget_bytes: usize,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            command_capacity: 1024,
            outbox: OutboxLimits::default(),
            max_subscriptions_per_client: 100,
            max_retained_messages: 10_000,
            // ADR-054: budgets sized so the defaults add up to ~183 MiB.
            max_retained_bytes: 8 * 1024 * 1024,
            outbox_budget_bytes: 12 * 1024 * 1024,
            max_pending_wills: 256,
            max_will_delay_secs: 86_400,
            max_subscription_bytes: 44 * 1024 * 1024,
            max_in_flight_publish_bytes: 8 * 1024 * 1024,
            max_retained_scan: 20_000,
            max_session_expiry_secs: 86_400,
            max_persistent_sessions: 2_000,
            session_queue: OutboxLimits::default(),
            session_queue_budget_bytes: 12 * 1024 * 1024,
        }
    }
}

/// The router task has stopped (broker shutting down).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterClosed;

/// Why [`RouterHandle::connect_session`] refused a connection.
///
/// Phase 6 contract (ADR-059): `NotAuthorized` is returned by the router
/// (Writer A) when the client id's stored session or live connection
/// belongs to a different principal (`!same_user`), **whatever Clean Start
/// says**: another user can't resume, take over or wipe it (ADR-039). The
/// connection (Writer B) answers CONNACK `0x87`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    /// The router has stopped (broker shutting down): CONNACK `0x88`.
    RouterClosed,
    /// The session belongs to another principal: CONNACK `0x87`.
    NotAuthorized,
}

impl From<RouterClosed> for ConnectError {
    fn from(RouterClosed: RouterClosed) -> Self {
        Self::RouterClosed
    }
}

/// Commands from connections to the router. Internal: connections use
/// [`RouterHandle`].
#[derive(Debug)]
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
    ///
    /// The connection id, if the message comes from a client connection: the
    /// router drops it if that connection is no longer the client's current
    /// one (taken over, audit finding C5).
    Publish(Message, OwnedSemaphorePermit, Option<ConnectionId>),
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
    ) -> Result<OutboxReceiver, ConnectError> {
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
    ) -> Result<Connected, ConnectError> {
        let (reply, rx) = oneshot::channel();
        self.send(RouterCmd::Connect {
            client_id,
            connection,
            session,
            reply,
        })
        .await?;
        // Phase 6 (Writer A): the reply becomes `Result<Connected,
        // ConnectError>` once the router checks session ownership.
        rx.await.map_err(|_| ConnectError::RouterClosed)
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
        self.publish_inner(message, None).await
    }

    /// Like [`publish`](Self::publish), from a client connection: the router
    /// drops the message if `connection` is no longer the client's current
    /// connection (it was taken over). Without this check a replaced
    /// connection could keep publishing in the client's name until it
    /// noticed the takeover (audit finding C5).
    pub async fn publish_from(
        &self,
        connection: ConnectionId,
        message: Message,
    ) -> Result<(), RouterClosed> {
        self.publish_inner(message, Some(connection)).await
    }

    async fn publish_inner(
        &self,
        message: Message,
        connection: Option<ConnectionId>,
    ) -> Result<(), RouterClosed> {
        // A message bigger than the whole budget asks for all of it, so it
        // still goes through (alone) instead of waiting forever.
        let bytes = u32::try_from(message.size())
            .unwrap_or(u32::MAX)
            .min(self.in_flight_max);
        let permit = Arc::clone(&self.in_flight)
            .acquire_many_owned(bytes)
            .await
            .map_err(|_| RouterClosed)?;
        self.send(RouterCmd::Publish(message, permit, connection))
            .await
    }

    /// The connection is gone. `will` is `Some` if the Will must be published
    /// (abnormal close or DISCONNECT `0x04`), `None` on a normal DISCONNECT.
    /// The router publishes it after min(Will Delay, granted Session Expiry);
    /// a reconnect of the same client id before then cancels it. For a
    /// connection that was taken over, only a delay-0 Will is published
    /// (the client is back, [MQTT-3.1.3-9]; ADR-022).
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
///
/// Uses [`AllowAll`](crate::AllowAll) for authorisation; the broker uses
/// [`spawn_router_with_authorizer`].
#[must_use]
pub fn spawn_router(config: RouterConfig) -> (RouterHandle, JoinHandle<()>) {
    spawn_router_with_authorizer(config, Arc::new(crate::AllowAll))
}

/// Like [`spawn_router`], with the ACL every path checks (ADR-044). Pass the
/// *same* `Arc` as [`ConnectionConfig::authorizer`] in kestrel-mqtt, so a
/// reload (SIGHUP) changes both at once.
///
/// Phase 6 contract (ADR-059): Writer A stores and uses `authorizer`.
#[must_use]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Phase 6 contract: Writer A moves `authorizer` into the router state"
)]
pub fn spawn_router_with_authorizer(
    config: RouterConfig,
    authorizer: Arc<dyn crate::Authorizer>,
) -> (RouterHandle, JoinHandle<()>) {
    let _unused = &authorizer; // Writer A: keep it in RouterState

    let (tx, rx) = mpsc::channel(config.command_capacity.max(1));
    let counters = Arc::new(RouterStats::with_session_budget(
        config.outbox_budget_bytes,
        config.session_queue_budget_bytes,
    ));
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
        // The next timed event: a delayed Will, a session expiring, or a
        // retry of session queues waiting for room in their outbox.
        let deadline = state.next_deadline();
        // A future that completes at that deadline, or never.
        let next_event = async {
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
            () = next_event => state.tick(Instant::now()),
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
            session,
            reply,
        } => {
            // May answer later: a takeover that resumes the session waits for
            // the old connection's state first (audit finding C4).
            state.connect_or_defer(client_id, connection, session, reply, Instant::now());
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
        RouterCmd::Publish(message, permit, from) => {
            if from.is_none_or(|connection| state.is_current(connection)) {
                state.publish(message);
            } else {
                state.count_stale_publish();
            }
            drop(permit); // processed: give its bytes back to publishers
        }
        RouterCmd::Disconnect {
            connection,
            will,
            state: saved,
        } => {
            state.disconnect_session(connection, will, saved, Instant::now());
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
                SubscribeOutcome::Granted(QoS::AtMostOnce), // shared: supported since Phase 4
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
        // A delayed Will needs a session that outlives the connection: the
        // Will goes out at min(Will Delay, Session Expiry) (spec 3.1.3.2.2).
        let persistent = SessionRequest {
            clean_start: true,
            expiry_secs: 3600,
            principal: crate::Principal::default(),
        };
        let _dev = router
            .connect_session("dev".into(), dev, persistent)
            .await
            .unwrap();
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

    /// Session expiry runs on the router task's timer too: an offline
    /// persistent session keeps its QoS 1 messages, then expires on time.
    #[tokio::test(start_paused = true)]
    async fn persistent_session_queue_and_expiry_through_the_task() {
        let (router, _task) = spawn_router(RouterConfig::default());
        let persistent = |expiry_secs| SessionRequest {
            clean_start: false,
            expiry_secs,
            principal: crate::Principal::default(),
        };
        let dev = ConnectionId::new();
        let _first = router
            .connect_session("dev".into(), dev, persistent(30))
            .await
            .unwrap();
        let mut sub = request("cmd");
        sub.options.max_qos = QoS::AtLeastOnce;
        router.subscribe(dev, vec![sub]).await.unwrap();
        router.disconnect(dev, None).await.unwrap();

        let mut command = message("cmd", "reboot", false);
        command.qos = QoS::AtLeastOnce;
        router.publish(command).await.unwrap();

        // Back after 10 s: the session and its queued message are there.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let again = ConnectionId::new();
        let mut back = router
            .connect_session("dev".into(), again, persistent(30))
            .await
            .unwrap();
        assert!(back.session_present);
        assert_eq!(payload(back.outbox.try_recv()), "reboot");

        // Gone for 31 s: the session expired.
        router.disconnect(again, None).await.unwrap();
        tokio::time::sleep(Duration::from_secs(31)).await;
        let last = router
            .connect_session("dev".into(), ConnectionId::new(), persistent(30))
            .await
            .unwrap();
        assert!(!last.session_present);
        assert_eq!(router.stats().sessions_expired(), 1);
    }
}
