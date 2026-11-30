//! All routing state and rules, as plain synchronous code.
//!
//! [`RouterState`] is what the router task owns. A command goes in, outboxes
//! get deliveries, a reply comes out. No `async`, no sockets: like Phase 2's
//! `Session` and the codec, the rules can be tested directly (ADR-017's
//! approach, applied to the router). Time comes in as `now`, or from
//! `tokio::time::Instant::now()`, which tests can pause and fast-forward.
//!
//! ```text
//!  connect ──► sessions: ClientId → StoredSession (filters, state, queue)
//!              online:   ClientId → (ConnectionId, Outbox)
//!  subscribe ─► tree: filter → [Entry { client, options, identifier, share }]
//!  publish ───► tree.for_each_match(topic) → one delivery per client,
//!               one per shared group; QoS 1/2 that can't go out now wait
//!               in the session queue
//!  disconnect ► session kept (expiry > 0) or removed; Will now or later
//!  tick ──────► delayed Wills, expired sessions, queue retries
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use kestrel_codec::{QoS, RetainHandling, SubscriptionOptions};
use kestrel_topic::{SubscriptionTree, TopicFilter};
use tokio::time::Instant;

use tokio::sync::oneshot;

use crate::auth::{Action, Authorizer, Principal};
use crate::outbox::{Budget, Charge, Outbox, delivery_overhead, outbox};
use crate::retained::{MemoryRetainedStore, RetainOutcome, RetainedStore};
use crate::router::{ConnectError, RouterConfig};
use crate::session::{MemorySessionStore, Pending, SessionStore, StoredSession};
use crate::stats::RouterStats;
use crate::types::{
    ClientId, Connected, ConnectionId, ConnectionState, Delivery, DisconnectReason, InflightStage,
    Message, SessionRequest, SubscribeOutcome, SubscriptionRequest, Will,
};

/// How often session queues waiting for room in their outbox are retried.
/// The router never waits for a connection, so it can't be told "there's
/// room now"; it looks again a little later instead (ADR-032).
const QUEUE_RETRY: Duration = Duration::from_millis(50);

/// How long a takeover that resumes a session waits for the old connection
/// to hand back its QoS 1/2 state before answering the new connection
/// anyway (audit finding C4). The old connection is told to close at once
/// and normally reports within its graceful-close time (≤ 1 s).
const TAKEOVER_WAIT: Duration = Duration::from_secs(5);

/// One subscription, as stored in the tree.
#[derive(Debug)]
struct Entry {
    client: ClientId,
    options: SubscriptionOptions,
    identifier: Option<u32>,
    /// For `$share/{group}/{filter}`: the full filter string, which names
    /// the shared subscription (group + filter). `None` for a normal one.
    share: Option<Arc<str>>,
    /// The subscriber (its session's owner, ADR-059): every delivery
    /// through this subscription is checked against its permissions.
    owner: Principal,
}

/// The key of a subscription in the tree: the client, plus the full
/// `$share/{group}/{filter}` string for a shared one. A client can hold both
/// `t` and `$share/g/t`, and the tree stores both under `t`; the key tells
/// them apart, and finds either in O(log n) when it's removed (C7).
type EntryKey = (ClientId, Option<Arc<str>>);

/// The tree key `client` uses for `filter`.
fn entry_key(client: &ClientId, filter: &TopicFilter) -> EntryKey {
    (
        Arc::clone(client),
        filter.is_shared().then(|| Arc::from(filter.as_str())),
    )
}

/// A client with a connection right now.
#[derive(Debug)]
struct Online {
    connection: ConnectionId,
    outbox: Outbox,
}

/// Memory accounting for stored subscriptions (ADR-028), in two parts:
///
/// * per subscription ([`subscription_cost`]): the `Entry` in the tree, the
///   `TopicFilter` copy in the session's `filters` and its hash-set slot,
///   and the filter's bytes (stored twice: whole in the set, split into
///   levels as tree keys, bounded by the same length);
/// * per tree node ([`NODE_COST`] × `SubscriptionTree::node_count()`):
///   nodes are shared between filters with a common prefix, so 1,000 clients
///   subscribing to the same filter cost its nodes once.
///
/// Both estimates are on the generous side, so the broker-wide limit is a
/// real bound. An offline session's subscriptions stay charged: they stay in
/// the tree.
pub(crate) fn subscription_cost(filter: &TopicFilter) -> usize {
    /// `Entry` (client `Arc` + options + id + share `Arc`), `TopicFilter`
    /// header, set slot.
    const FIXED_COST: usize = 144;
    filter
        .as_str()
        .len()
        .saturating_mul(2)
        .saturating_add(FIXED_COST)
}

/// One subscription-tree node: its `(Box<str>, Node)` slot in the parent's
/// sorted `Vec` (16 + 80 bytes) plus allocator slack.
pub(crate) const NODE_COST: usize = 160;

/// Things due at a deadline, one per client: delayed Wills, session expiry.
///
/// Two indexes over the same data: by deadline (to find what's due, in
/// order) and by client (to cancel one when the client reconnects). The
/// `u64` sequence number makes deadlines unique keys even when two are due
/// at the same instant.
#[derive(Debug)]
struct Deadlines<V> {
    by_deadline: BTreeMap<(Instant, u64), (ClientId, V)>,
    by_client: HashMap<ClientId, (Instant, u64)>,
    next_seq: u64,
}

impl<V> Default for Deadlines<V> {
    fn default() -> Self {
        Self {
            by_deadline: BTreeMap::new(),
            by_client: HashMap::new(),
            next_seq: 0,
        }
    }
}

impl<V> Deadlines<V> {
    fn len(&self) -> usize {
        self.by_client.len()
    }

    fn contains(&self, client: &ClientId) -> bool {
        self.by_client.contains_key(client)
    }

    /// Schedules `value`; one already pending for `client` is replaced.
    fn insert(&mut self, client: ClientId, deadline: Instant, value: V) {
        self.cancel(&client);
        let key = (deadline, self.next_seq);
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_client.insert(Arc::clone(&client), key);
        self.by_deadline.insert(key, (client, value));
    }

    /// Drops what's pending for `client`, if anything.
    fn cancel(&mut self, client: &ClientId) -> bool {
        match self.by_client.remove(client) {
            Some(key) => self.by_deadline.remove(&key).is_some(),
            None => false,
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.by_deadline
            .keys()
            .next()
            .map(|(deadline, _)| *deadline)
    }

    /// Removes and returns everything due at `now`, oldest first.
    fn take_due(&mut self, now: Instant) -> Vec<(ClientId, V)> {
        let mut due = Vec::new();
        // `first_entry` gives the smallest key; stop at the first one not due.
        while let Some(entry) = self.by_deadline.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let (client, value) = entry.remove();
            self.by_client.remove(&client);
            due.push((client, value));
        }
        due
    }
}

/// Has `message` outlived its Message Expiry Interval at `now`?
/// (Spec 3.3.2.3.3: counted from when the server received it.)
fn expired(message: &Message, now: Instant) -> bool {
    message
        .properties
        .message_expiry_interval
        .is_some_and(|secs| now >= message.published_at + Duration::from_secs(u64::from(secs)))
}

/// The higher of two QoS levels (`QoS` deliberately has no `Ord`).
fn max_qos(a: QoS, b: QoS) -> QoS {
    if (a as u8) >= (b as u8) { a } else { b }
}

/// Budget charges for one message, made once and shared by every delivery
/// of it (outboxes and session queues have separate budgets).
#[derive(Debug)]
struct Charges {
    size: usize,
    outbox: Option<Arc<Charge>>,
    queue: Option<Arc<Charge>>,
}

impl Charges {
    fn new(size: usize, outbox_budget: &Arc<Budget>, queue_budget: &Arc<Budget>) -> Self {
        Self {
            size,
            outbox: Charge::try_new(outbox_budget, size),
            queue: Charge::try_new(queue_budget, size),
        }
    }
}

/// A connect that waits for a taken-over connection's state (audit finding
/// C4): the new connection must resume *exactly* what the old one had in
/// flight (same packet ids, PUBLISH with DUP = 1 or PUBREL, the inbound QoS 2
/// ids awaiting PUBREL), or a QoS 2 message is delivered twice. The reply is
/// held here, inside the actor, so the router itself never waits.
#[derive(Debug)]
struct DeferredConnect {
    client: ClientId,
    connection: ConnectionId,
    request: SessionRequest,
    reply: oneshot::Sender<Result<Connected, ConnectError>>,
    deadline: Instant,
}

/// A connection that was taken over but hasn't reported its disconnect yet.
#[derive(Debug)]
struct TakenOver {
    client: ClientId,
    /// The new connection resumed the session (Clean Start 0): the old
    /// connection's unacknowledged QoS 1/2 deliveries are handed to it.
    session_continues: bool,
    /// The session's owner, for the old connection's Will (checked when
    /// it is published).
    owner: Principal,
}

/// The router's state. Owned by exactly one task (the actor).
pub(crate) struct RouterState {
    config: RouterConfig,
    stats: Arc<RouterStats>,
    /// The ACL (ADR-044, ADR-061): Wills, SUBSCRIBE and every delivery are
    /// checked here. `dyn`: the router doesn't care which implementation
    /// (`SharedAcl` in the broker, `AllowAll` in tests).
    authorizer: Arc<dyn Authorizer>,
    budget: Arc<Budget>,
    session_budget: Arc<Budget>,
    sessions: Box<dyn SessionStore>,
    /// Clients with Session Expiry > 0 (online or offline), for
    /// `max_persistent_sessions`.
    persistent: HashSet<ClientId>,
    online: HashMap<ClientId, Online>,
    /// Reverse index: which client a connection belongs to. A connection
    /// that was taken over is no longer in here.
    connections: HashMap<ConnectionId, ClientId>,
    tree: SubscriptionTree<EntryKey, Entry>,
    /// Sum of `subscription_cost` over every stored subscription. Together
    /// with the tree's nodes, capped by `RouterConfig::max_subscription_bytes`.
    subscription_bytes: usize,
    retained: Box<dyn RetainedStore>,
    /// Delayed Wills, with the owner of the session they came from: a Will
    /// is checked against it when it is *published* (ADR-044).
    wills: Deadlines<(Message, Principal)>,
    expiries: Deadlines<()>,
    /// Online clients whose session queue isn't empty: retried every
    /// [`QUEUE_RETRY`].
    backlog: HashSet<ClientId>,
    /// When the backlog is retried next. Absolute: set when the backlog
    /// becomes non-empty and moved only after a retry has run. (Recomputing
    /// "now + 50 ms" on every loop turn meant a router receiving commands
    /// more often than every 50 ms never retried at all, and reading QoS 1
    /// subscribers were disconnected with 0x97: audit finding C6.)
    next_retry: Option<Instant>,
    /// Round-robin position per shared subscription (keyed by its full
    /// `$share/{group}/{filter}` string).
    share_cursors: HashMap<Arc<str>, usize>,
    /// Connections that were taken over but haven't reported their
    /// disconnect yet. Their Will is still published (spec 3.1.4, ADR-022).
    taken_over: HashMap<ConnectionId, TakenOver>,
    /// Connects waiting for a taken-over connection's state, keyed by the
    /// *old* connection (see [`DeferredConnect`]).
    deferred: HashMap<ConnectionId, DeferredConnect>,
}

// Hand-written: `Box<dyn ...>` has no `Debug`.
impl core::fmt::Debug for RouterState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RouterState")
            .field("sessions", &self.sessions.len())
            .field("online", &self.online.len())
            .field("subscriptions", &self.tree.len())
            .field("retained", &self.retained.len())
            .field("pending_wills", &self.wills.len())
            .finish_non_exhaustive()
    }
}

impl RouterState {
    pub(crate) fn new(
        config: RouterConfig,
        stats: Arc<RouterStats>,
        authorizer: Arc<dyn Authorizer>,
    ) -> Self {
        let budget = Arc::clone(&stats.budget);
        let session_budget = Arc::clone(&stats.session_budget);
        Self {
            config,
            stats,
            authorizer,
            budget,
            session_budget,
            sessions: Box::new(MemorySessionStore::new()),
            persistent: HashSet::new(),
            online: HashMap::new(),
            connections: HashMap::new(),
            tree: SubscriptionTree::new(),
            subscription_bytes: 0,
            retained: Box::new(MemoryRetainedStore::new(
                config.max_retained_messages,
                config.max_retained_bytes,
            )),
            wills: Deadlines::default(),
            expiries: Deadlines::default(),
            backlog: HashSet::new(),
            next_retry: None,
            share_cursors: HashMap::new(),
            taken_over: HashMap::new(),
            deferred: HashMap::new(),
        }
    }

    // ----- connect / disconnect ---------------------------------------------

    /// A connection finished CONNECT and the broker accepts it.
    ///
    /// * Another connection with the same client id is told to close
    ///   (takeover, spec 3.1.4).
    /// * A pending Will and session expiry of the client are cancelled: it
    ///   came back in time ([MQTT-3.1.3-9]).
    /// * Clean Start 1 discards a stored session; Clean Start 0 resumes it:
    ///   subscriptions are kept, the saved QoS 1/2 state is returned, and
    ///   queued messages go into the new outbox before this returns.
    ///
    /// Session ownership is checked before this, in
    /// [`connect_or_defer`](Self::connect_or_defer).
    pub(crate) fn connect_session(
        &mut self,
        client_id: ClientId,
        connection: ConnectionId,
        request: SessionRequest,
        now: Instant,
    ) -> Connected {
        // Destructuring moves the fields out of `request`: `principal` is
        // stored below without another clone of the request.
        let SessionRequest {
            clean_start,
            expiry_secs,
            principal,
        } = request;
        self.wills.cancel(&client_id);
        self.expiries.cancel(&client_id);
        self.backlog.remove(&client_id);
        if let Some(old) = self.online.remove(&client_id) {
            old.outbox.disconnect(DisconnectReason::SessionTakenOver);
            self.connections.remove(&old.connection);
            self.taken_over.insert(
                old.connection,
                TakenOver {
                    client: Arc::clone(&client_id),
                    session_continues: !clean_start,
                    owner: principal.clone(),
                },
            );
        }
        if clean_start {
            self.discard_session(&client_id);
        }

        let mut granted = expiry_secs.min(self.config.max_session_expiry_secs);
        if granted > 0
            && !self.persistent.contains(&client_id)
            && self.persistent.len() >= self.config.max_persistent_sessions
        {
            granted = 0; // ADR-031: too many persistent sessions already
            self.stats.count_persistent_refused();
        }

        let (session_present, mut resumed) =
            if let Some(session) = self.sessions.get_mut(&client_id) {
                session.expiry_secs = granted;
                // The state goes back to a connection: its budget charges end.
                session.state_charges.clear();
                (true, core::mem::take(&mut session.state))
            } else {
                self.sessions.insert(
                    Arc::clone(&client_id),
                    StoredSession::new(granted, principal.clone()),
                );
                (false, ConnectionState::default())
            };
        // In-flight messages the connection will resend are deliveries too:
        // re-check them, so rules changed while the client was away apply
        // (ADR-044). A dropped one just frees its packet id; a PUBREL-stage
        // one carries no message and stays.
        resumed.outbound.retain(|inflight| match &inflight.stage {
            InflightStage::AwaitPubAck(d) | InflightStage::AwaitPubRec(d) => may_receive(
                self.authorizer.as_ref(),
                &self.stats,
                &principal,
                &d.message,
            ),
            InflightStage::AwaitPubComp => true,
        });
        if granted > 0 {
            self.persistent.insert(Arc::clone(&client_id));
        } else {
            self.persistent.remove(&client_id);
        }

        let (tx, rx) = outbox(self.config.outbox);
        self.online.insert(
            Arc::clone(&client_id),
            Online {
                connection,
                outbox: tx,
            },
        );
        self.flush(&client_id, now);
        self.stats.set_sessions(self.sessions.len());
        self.connections.insert(connection, client_id);
        Connected {
            outbox: rx,
            session_present,
            resumed,
            granted_expiry_secs: granted,
        }
    }

    /// Handles a connect from the router task. Usually answers at once. A
    /// takeover that *resumes* the session (Clean Start 0 while another
    /// connection has the client id) is answered once the old connection has
    /// reported its QoS 1/2 state, or after [`TAKEOVER_WAIT`] (C4).
    pub(crate) fn connect_or_defer(
        &mut self,
        client_id: ClientId,
        connection: ConnectionId,
        request: SessionRequest,
        reply: oneshot::Sender<Result<Connected, ConnectError>>,
        now: Instant,
    ) {
        // Session ownership (ADR-059): the client id's session, stored or
        // live (an online client always has one), belongs to whoever created
        // it. Another user can't resume, take over or wipe it, whatever
        // Clean Start says. Checked first, before anything changes.
        if self
            .sessions
            .get(&client_id)
            .is_some_and(|session| !session.owner.same_user(&request.principal))
        {
            let _ = reply.send(Err(ConnectError::NotAuthorized));
            return;
        }
        // A connect still waiting for this client id: answer it now (without
        // the old state), then this one takes over from it like any other.
        let waiting: Vec<ConnectionId> = self
            .deferred
            .iter()
            .filter(|(_, d)| d.client == client_id)
            .map(|(old, _)| *old)
            .collect();
        for old in waiting {
            self.complete_deferred(old, None, now);
        }

        if !request.clean_start
            && let Some(old) = self.online.remove(&client_id)
        {
            // Close the old connection now, and remember the reply: the new
            // connection gets its answer (and the old state) when the old
            // connection reports in `disconnect_session`.
            old.outbox.disconnect(DisconnectReason::SessionTakenOver);
            self.connections.remove(&old.connection);
            self.backlog.remove(&client_id);
            self.taken_over.insert(
                old.connection,
                TakenOver {
                    client: Arc::clone(&client_id),
                    session_continues: true,
                    owner: request.principal.clone(),
                },
            );
            self.deferred.insert(
                old.connection,
                DeferredConnect {
                    client: client_id,
                    connection,
                    request,
                    reply,
                    deadline: now + TAKEOVER_WAIT,
                },
            );
            return;
        }
        let connected = self.connect_session(client_id, connection, request, now);
        self.answer(connection, reply, connected, now);
    }

    /// Finishes a deferred connect: the old connection's `state` (if it
    /// arrived) becomes the session's state, then the new connection is
    /// registered and answered.
    fn complete_deferred(
        &mut self,
        old: ConnectionId,
        state: Option<ConnectionState>,
        now: Instant,
    ) {
        let Some(deferred) = self.deferred.remove(&old) else {
            return;
        };
        if let Some(state) = state {
            // Exactly what the old connection had: it is resumed as is.
            self.store_state(&deferred.client, state);
        }
        let connected =
            self.connect_session(deferred.client, deferred.connection, deferred.request, now);
        self.answer(deferred.connection, deferred.reply, connected, now);
    }

    /// Sends the connect answer. If the new connection already gave up
    /// waiting, its outbox and state come back here and are kept in the
    /// session as if it had disconnected.
    fn answer(
        &mut self,
        connection: ConnectionId,
        reply: oneshot::Sender<Result<Connected, ConnectError>>,
        connected: Connected,
        now: Instant,
    ) {
        // `send` hands the value back if the receiver is gone; we only ever
        // send `Ok` here, so that's the case to handle.
        if let Err(Ok(connected)) = reply.send(Ok(connected)) {
            let Connected {
                mut outbox,
                resumed: mut state,
                ..
            } = connected;
            state.unsent.extend(
                outbox
                    .drain()
                    .into_iter()
                    .filter(|d| d.qos != QoS::AtMostOnce),
            );
            self.disconnect_session(connection, None, state, now);
        }
    }

    /// Is `connection` its client's current connection? (Not taken over,
    /// not gone.) Messages from a replaced connection are dropped (C5).
    pub(crate) fn is_current(&self, connection: ConnectionId) -> bool {
        self.connections.contains_key(&connection)
    }

    /// A PUBLISH from a connection that is no longer current was dropped.
    pub(crate) fn count_stale_publish(&self) {
        self.stats.count_dropped(1);
    }

    /// Keeps a connection's QoS 1/2 `state` in `client`'s session:
    ///
    /// * in-flight deliveries stay as they are (same packet ids), charged to
    ///   the session-queue budget and capped per session by the queue's byte
    ///   limit: without that, unacknowledged in-flight messages were held for
    ///   a day outside every budget (audit finding C2); what doesn't fit is
    ///   dropped and counted;
    /// * deliveries the connection never sent go back to the *front* of the
    ///   session queue, in order (C3, C8).
    fn store_state(&mut self, client: &ClientId, state: ConnectionState) {
        let limits = self.config.session_queue;
        let budget = Arc::clone(&self.session_budget);
        let Some(session) = self.sessions.get_mut(client) else {
            return;
        };
        let ConnectionState {
            outbound,
            inbound_awaiting_pubrel,
            unsent,
            session_expiry: _,
        } = state;

        let mut kept = Vec::with_capacity(outbound.len());
        let mut charges = Vec::new();
        let mut bytes = 0usize;
        let mut dropped = 0usize;
        for inflight in outbound {
            let size = match &inflight.stage {
                InflightStage::AwaitPubAck(d) | InflightStage::AwaitPubRec(d) => {
                    d.message.size().saturating_add(delivery_overhead(d))
                }
                // Only a packet id is left: nothing to charge.
                InflightStage::AwaitPubComp => 0,
            };
            if size > 0 {
                let over_session = bytes > 0 && bytes.saturating_add(size) > limits.max_bytes;
                let charge = (!over_session)
                    .then(|| Charge::try_take(&budget, size))
                    .flatten();
                let Some(charge) = charge else {
                    dropped = dropped.saturating_add(1);
                    continue;
                };
                charges.push(charge);
                bytes = bytes.saturating_add(size);
            }
            kept.push(inflight);
        }
        session.state = ConnectionState {
            outbound: kept,
            inbound_awaiting_pubrel,
            unsent: Vec::new(),
            session_expiry: None,
        };
        session.state_charges = charges;

        // Oldest first at the front: push the newest first.
        for delivery in unsent.into_iter().rev() {
            if delivery.qos == QoS::AtMostOnce {
                continue;
            }
            let size = delivery.message.size();
            let item = Charge::try_new(&budget, size)
                .and_then(|charge| Pending::new(delivery, size, &charge, &budget));
            if item.is_none_or(|item| session.push_front(item, limits).is_err()) {
                dropped = dropped.saturating_add(1);
            }
        }
        for _ in 0..dropped {
            self.stats.count_dropped_session_queue();
        }
    }

    /// A clean, non-persistent connect (tests; the Phase 3 behaviour).
    #[cfg(test)]
    pub(crate) fn connect(
        &mut self,
        client_id: ClientId,
        connection: ConnectionId,
    ) -> crate::outbox::OutboxReceiver {
        self.connect_session(
            client_id,
            connection,
            SessionRequest::default(),
            Instant::now(),
        )
        .outbox
    }

    /// A connection is gone. Keeps the session (Session Expiry > 0) with
    /// the connection's QoS 1/2 `state`, or removes it. Publishes or
    /// schedules the Will: after min(Will Delay, Session Expiry), since a
    /// Will is due at the latest when the session ends (spec 3.1.3.2.2).
    pub(crate) fn disconnect_session(
        &mut self,
        connection: ConnectionId,
        will: Option<Will>,
        state: ConnectionState,
        now: Instant,
    ) {
        let Some(client_id) = self.connections.remove(&connection) else {
            // Not a current connection. If it was taken over, the new
            // connection owns the client id now. The old connection's Will
            // is still published if it had no delay; a delayed one is
            // cancelled because the client is back ([MQTT-3.1.3-9], ADR-022).
            if let Some(taken) = self.taken_over.remove(&connection) {
                if let Some(will) = will
                    && will.delay_secs == 0
                {
                    self.publish_will(will.message, Some(&taken.owner));
                }
                if self.deferred.contains_key(&connection) {
                    // The new connection is waiting for exactly this state.
                    self.complete_deferred(connection, Some(state), now);
                } else if taken.session_continues {
                    // Too late: the new connection was already answered
                    // after TAKEOVER_WAIT. Best effort: re-deliver.
                    self.requeue_late(&taken.client, state, now);
                }
            }
            return;
        };
        self.online.remove(&client_id);
        self.backlog.remove(&client_id);
        // Taken now: the session may be discarded below, the Will later.
        let owner = self.sessions.get(&client_id).map(|s| s.owner.clone());

        // DISCONNECT may change the Session Expiry Interval (spec
        // 3.14.2.2.2); 0 ends the session now (audit finding C9). Raising it
        // from 0 was already refused by the connection [MQTT-3.14.2-2].
        if let Some(requested) = state.session_expiry
            && let Some(session) = self.sessions.get_mut(&client_id)
        {
            session.expiry_secs = requested.min(self.config.max_session_expiry_secs);
            if session.expiry_secs == 0 {
                self.persistent.remove(&client_id);
            }
        }
        let expiry = self.sessions.get(&client_id).map_or(0, |s| s.expiry_secs);
        if expiry == 0 {
            self.discard_session(&client_id);
        } else {
            self.store_state(&client_id, state);
            let deadline = now + Duration::from_secs(u64::from(expiry));
            self.expiries.insert(Arc::clone(&client_id), deadline, ());
        }
        self.stats.set_sessions(self.sessions.len());

        let Some(will) = will else { return };
        let delay = will
            .delay_secs
            .min(self.config.max_will_delay_secs)
            .min(expiry);
        let room =
            self.wills.len() < self.config.max_pending_wills || self.wills.contains(&client_id);
        if delay == 0 || !room {
            if delay > 0 {
                // Too many pending wills: publish early rather than lose it.
                self.stats.count_will_published_early();
            }
            self.publish_will(will.message, owner.as_ref());
            return;
        }
        let deadline = now + Duration::from_secs(u64::from(delay));
        match owner {
            Some(owner) => self
                .wills
                .insert(client_id, deadline, (will.message, owner)),
            // No session, so no owner to check against: deny (fail closed).
            None => self.stats.count_denied_will(),
        }
    }

    /// `disconnect_session` without QoS state (tests).
    #[cfg(test)]
    pub(crate) fn disconnect(
        &mut self,
        connection: ConnectionId,
        will: Option<Will>,
        now: Instant,
    ) {
        self.disconnect_session(connection, will, ConnectionState::default(), now);
    }

    /// Removes `client`'s session: its subscriptions, its queue, its expiry.
    fn discard_session(&mut self, client: &ClientId) {
        self.expiries.cancel(client);
        self.backlog.remove(client);
        self.persistent.remove(client);
        if let Some(session) = self.sessions.remove(client) {
            let freed = self.remove_filters(client, session.filters);
            self.subscription_bytes = self.subscription_bytes.saturating_sub(freed);
        }
    }

    /// Fallback only: a taken-over connection reported its state after
    /// [`TAKEOVER_WAIT`], when the new connection had already been answered.
    /// Its unacknowledged QoS 1/2 deliveries go to the session as *new*
    /// deliveries (a QoS 2 one may then arrive twice; the normal path in
    /// `complete_deferred` avoids that). A delivery at PUBCOMP stage is done.
    fn requeue_late(&mut self, client: &ClientId, state: ConnectionState, now: Instant) {
        let Some(owner) = self.sessions.get(client).map(|s| s.owner.clone()) else {
            return;
        };
        // Re-delivered, so re-checked like any delivery.
        let allowed = |delivery: &Delivery| {
            may_receive(
                self.authorizer.as_ref(),
                &self.stats,
                &owner,
                &delivery.message,
            )
        };
        let unsent: Vec<Delivery> = state.unsent.into_iter().filter(|d| allowed(d)).collect();
        let outbound: Vec<Delivery> = state
            .outbound
            .into_iter()
            .filter_map(|inflight| match inflight.stage {
                InflightStage::AwaitPubAck(delivery) | InflightStage::AwaitPubRec(delivery) => {
                    Some(delivery)
                }
                InflightStage::AwaitPubComp => None,
            })
            .filter(|d| allowed(d))
            .collect();
        for delivery in unsent {
            let charges = Charges::new(delivery.message.size(), &self.budget, &self.session_budget);
            self.deliver_to(client, delivery, &charges);
        }
        for delivery in outbound {
            let charges = Charges::new(delivery.message.size(), &self.budget, &self.session_budget);
            self.deliver_to(client, delivery, &charges);
        }
        self.flush(client, now);
    }

    // ----- subscribe / unsubscribe -------------------------------------------

    /// Adds subscriptions. Matching retained messages are queued in the
    /// client's outbox before this returns (not for shared subscriptions,
    /// spec 4.8.2).
    pub(crate) fn subscribe(
        &mut self,
        connection: ConnectionId,
        requests: Vec<SubscriptionRequest>,
    ) -> Vec<SubscribeOutcome> {
        let now = Instant::now();
        let Some(client_id) = self.connections.get(&connection).cloned() else {
            // Unknown connection: it was just taken over and is being closed.
            return vec![SubscribeOutcome::QuotaExceeded; requests.len()];
        };
        let Some(session) = self.sessions.get_mut(&client_id) else {
            return vec![SubscribeOutcome::QuotaExceeded; requests.len()];
        };
        let owner = session.owner.clone();

        let mut outcomes = Vec::with_capacity(requests.len());
        for request in requests {
            // The ACL first (ADR-044): rules are written for the filter
            // without `$share/<group>/`, so check `filter()`, not `as_str()`.
            if !self
                .authorizer
                .authorize(&owner, Action::Subscribe, request.filter.filter())
            {
                outcomes.push(SubscribeOutcome::NotAuthorized);
                continue;
            }
            let existed = session.filters.contains(&request.filter);
            let cost = subscription_cost(&request.filter);
            // Worst case for this subscription: every level is a new node.
            let projected = self
                .subscription_bytes
                .saturating_add(self.tree.node_count().saturating_mul(NODE_COST))
                .saturating_add(cost)
                .saturating_add(request.filter.levels().count().saturating_mul(NODE_COST));
            // Two caps: per client (docs/01 §6: 100), and broker-wide bytes
            // (ADR-028), so 1,000 clients × 100 long, deep filters can't
            // exhaust memory either.
            if !existed
                && (session.filters.len() >= self.config.max_subscriptions_per_client
                    || projected > self.config.max_subscription_bytes)
            {
                outcomes.push(SubscribeOutcome::QuotaExceeded);
                continue;
            }
            let share: Option<Arc<str>> = request
                .filter
                .is_shared()
                .then(|| Arc::from(request.filter.as_str()));
            // Same filter again: `insert` replaces the old entry, so the new
            // options take over (spec 3.8.4).
            if !existed {
                session.filters.insert(request.filter.clone());
                self.subscription_bytes = self.subscription_bytes.saturating_add(cost);
            }
            self.tree.insert(
                &request.filter,
                entry_key(&client_id, &request.filter),
                Entry {
                    client: Arc::clone(&client_id),
                    options: request.options,
                    identifier: request.identifier,
                    share: share.clone(),
                    owner: owner.clone(),
                },
            );
            // Phase 4: the requested QoS is granted as asked (spec 3.9.3).
            outcomes.push(SubscribeOutcome::Granted(request.options.max_qos));

            let send_retained = share.is_none()
                && match request.options.retain_handling {
                    RetainHandling::SendOnSubscribe => true,
                    RetainHandling::SendIfNew => !existed,
                    RetainHandling::DoNotSend => false,
                };
            if send_retained && let Some(online) = self.online.get(&client_id) {
                send_retained_messages(
                    self.retained.as_ref(),
                    &request,
                    (self.authorizer.as_ref(), &owner),
                    &online.outbox,
                    &self.budget,
                    &self.stats,
                    self.config.max_retained_scan,
                    now,
                );
            }
        }
        outcomes
    }

    /// Removes subscriptions. `true` per filter that existed.
    pub(crate) fn unsubscribe(
        &mut self,
        connection: ConnectionId,
        filters: Vec<TopicFilter>,
    ) -> Vec<bool> {
        let Some(client_id) = self.connections.get(&connection).cloned() else {
            return vec![false; filters.len()];
        };
        let Some(session) = self.sessions.get_mut(&client_id) else {
            return vec![false; filters.len()];
        };
        filters
            .into_iter()
            .map(|filter| {
                let existed = session.filters.remove(&filter);
                if existed {
                    self.tree.remove(&filter, &entry_key(&client_id, &filter));
                    if filter.is_shared() {
                        self.share_cursors.remove(filter.as_str());
                    }
                    self.subscription_bytes = self
                        .subscription_bytes
                        .saturating_sub(subscription_cost(&filter));
                }
                existed
            })
            .collect()
    }

    /// Removes all of `client`'s subscriptions from the tree. Returns the
    /// bytes they were charged (`subscription_cost`).
    fn remove_filters(&mut self, client: &ClientId, filters: HashSet<TopicFilter>) -> usize {
        let mut freed = 0usize;
        for filter in filters {
            self.tree.remove(&filter, &entry_key(client, &filter));
            if filter.is_shared() {
                self.share_cursors.remove(filter.as_str());
            }
            freed = freed.saturating_add(subscription_cost(&filter));
        }
        freed
    }

    // ----- publish ------------------------------------------------------------

    /// Stores a retained message if RETAIN is set, and fans the message out:
    /// one delivery per matching client, one per matching shared
    /// subscription (to one of its members, round-robin).
    pub(crate) fn publish(&mut self, message: Message) {
        // One allocation for all subscribers: each delivery clones the `Arc`
        // (a pointer and a counter increment), never the payload.
        let message = Arc::new(message);
        if message.retain && self.retained.set(Arc::clone(&message)) == RetainOutcome::Refused {
            self.stats.count_retained_refused();
        }

        // Group matches: a client with several matching filters gets the
        // message once, with all their Subscription Identifiers and the
        // highest granted QoS (spec 3.3.4); a shared subscription gets it
        // once for the whole group.
        let mut targets: HashMap<ClientId, Target> = HashMap::new();
        let mut groups: BTreeMap<Arc<str>, Vec<Member>> = BTreeMap::new();
        self.tree.for_each_match(&message.topic, |entry| {
            if let Some(share) = &entry.share {
                groups.entry(Arc::clone(share)).or_default().push(Member {
                    client: Arc::clone(&entry.client),
                    owner: entry.owner.clone(),
                    qos: entry.options.max_qos,
                    retain_as_published: entry.options.retain_as_published,
                    identifier: entry.identifier,
                });
                return;
            }
            if entry.options.no_local && message.origin.as_ref() == Some(&entry.client) {
                return; // No Local: don't echo a client's own messages
            }
            let target = targets
                .entry(Arc::clone(&entry.client))
                .or_insert_with(|| Target::new(entry.options.max_qos, entry.owner.clone()));
            target.qos = max_qos(target.qos, entry.options.max_qos);
            target.retain_as_published |= entry.options.retain_as_published;
            if let Some(id) = entry.identifier {
                target.identifiers.push(id);
            }
        });
        if targets.is_empty() && groups.is_empty() {
            return;
        }

        let charges = Charges::new(message.size(), &self.budget, &self.session_budget);
        for (client_id, mut target) in targets {
            // Every delivery is checked against the subscriber (ADR-044).
            if !may_receive(
                self.authorizer.as_ref(),
                &self.stats,
                &target.owner,
                &message,
            ) {
                continue;
            }
            target.identifiers.sort_unstable();
            let delivery = Delivery {
                message: Arc::clone(&message),
                qos: message.qos.min(target.qos),
                // Spec 3.3.1.3: RETAIN is cleared on normal delivery unless
                // the subscription asked for Retain As Published.
                retain: message.retain && target.retain_as_published,
                subscription_identifiers: target.identifiers,
            };
            self.deliver_to(&client_id, delivery, &charges);
        }
        for (share, members) in groups {
            self.deliver_shared(&share, members, &message, &charges);
        }
    }

    /// One message for a shared subscription: to one member, round-robin,
    /// preferring a member that can take it right now (online, room in its
    /// outbox). If none can, the round-robin member's session queues it
    /// (QoS 1/2) or it is dropped (QoS 0).
    fn deliver_shared(
        &mut self,
        share: &Arc<str>,
        mut members: Vec<Member>,
        message: &Arc<Message>,
        charges: &Charges,
    ) {
        // Pick only among members allowed to receive it (ADR-044): a denied
        // member must not "use up" the message for the group.
        let before = members.len();
        members.retain(|m| {
            self.authorizer
                .authorize(&m.owner, Action::Receive, message.topic.as_str())
        });
        if members.is_empty() {
            if before > 0 {
                // Matched, but nobody in the group may have it.
                self.stats.count_denied_delivery();
            }
            return;
        }
        // Deterministic order (the tree's order depends on insertions).
        members.sort_by(|a, b| a.client.cmp(&b.client));
        let count = members.len();
        let cursor = self.share_cursors.entry(Arc::clone(share)).or_insert(0);
        let start = *cursor % count;
        *cursor = cursor.wrapping_add(1);

        let delivery_for = |m: &Member| Delivery {
            message: Arc::clone(message),
            qos: message.qos.min(m.qos),
            retain: message.retain && m.retain_as_published,
            subscription_identifiers: m.identifier.into_iter().collect(),
        };
        for k in 0..count {
            let Some(member) = members.get(start.wrapping_add(k) % count) else {
                continue;
            };
            let queue_empty = self
                .sessions
                .get(&member.client)
                .is_some_and(|s| s.queue.is_empty());
            if queue_empty
                && let (Some(online), Some(charge)) =
                    (self.online.get(&member.client), &charges.outbox)
                && online
                    .outbox
                    .try_deliver(delivery_for(member), charges.size, charge)
                    .is_ok()
            {
                self.stats.count_delivered();
                return;
            }
        }
        // Nobody could take it now.
        let Some(member) = members.get(start) else {
            return;
        };
        let delivery = delivery_for(member);
        if delivery.qos == QoS::AtMostOnce {
            self.stats.count_dropped(1);
        } else {
            let client = Arc::clone(&member.client);
            self.queue_for(&client, delivery, charges);
        }
    }

    /// Delivers to one client:
    ///
    /// | client | QoS 0 | QoS 1/2 |
    /// |--------|-------|---------|
    /// | online, outbox has room (and nothing queued before it) | outbox | outbox |
    /// | online, outbox full | dropped | session queue; queue full → client told to close `0x97` (ADR-032) |
    /// | offline, persistent session | dropped | session queue; full → dropped (newest) |
    ///
    /// Returns true if delivered or queued.
    fn deliver_to(&mut self, client: &ClientId, delivery: Delivery, charges: &Charges) -> bool {
        let Some(session) = self.sessions.get(client) else {
            return false;
        };
        let queue_empty = session.queue.is_empty();
        let persistent = session.expiry_secs > 0;
        let online = self.online.get(client);
        if let Some(online) = online
            && queue_empty
            && let Some(charge) = &charges.outbox
        {
            // QoS 1/2 might have to be queued if the outbox refuses: keep a
            // copy (an `Arc` and a small `Vec`), the outbox takes the original.
            let copy = (delivery.qos != QoS::AtMostOnce).then(|| delivery.clone());
            if online
                .outbox
                .try_deliver(delivery, charges.size, charge)
                .is_ok()
            {
                self.stats.count_delivered();
                return true;
            }
            let Some(copy) = copy else {
                self.stats.count_dropped(1);
                return false;
            };
            return self.queue_for(client, copy, charges);
        }
        if delivery.qos == QoS::AtMostOnce {
            // QoS 0 isn't queued (ADR-031): it's "at most once", and queuing
            // it would let idle sessions hoard memory.
            self.stats.count_dropped(1);
            return false;
        }
        if online.is_none() && !persistent {
            self.stats.count_dropped(1);
            return false;
        }
        self.queue_for(client, delivery, charges)
    }

    /// Puts a QoS 1/2 delivery in `client`'s session queue.
    fn queue_for(&mut self, client: &ClientId, delivery: Delivery, charges: &Charges) -> bool {
        let limits = self.config.session_queue;
        let Some(session) = self.sessions.get_mut(client) else {
            return false;
        };
        let pending = charges
            .queue
            .as_ref()
            .and_then(|charge| Pending::new(delivery, charges.size, charge, &self.session_budget));
        let queued = match pending {
            Some(item) => session.push(item, limits).is_ok(),
            None => false,
        };
        if queued {
            self.stats.count_queued_for_session();
            if self.online.contains_key(client) {
                self.backlog.insert(Arc::clone(client));
                self.next_retry
                    .get_or_insert_with(|| Instant::now() + QUEUE_RETRY);
            }
            return true;
        }
        self.stats.count_dropped_session_queue();
        if let Some(online) = self.online.get(client) {
            // Slow-client policy (ADR-032): it can't keep up with its QoS 1/2
            // messages. Close it rather than queue without bound.
            online.outbox.disconnect(DisconnectReason::QuotaExceeded);
            self.stats.count_slow_client();
        }
        false
    }

    /// Moves queued deliveries of an online `client` into its outbox, oldest
    /// first, until the outbox is full. Expired messages are dropped.
    fn flush(&mut self, client: &ClientId, now: Instant) {
        let (Some(online), Some(session)) =
            (self.online.get(client), self.sessions.get_mut(client))
        else {
            self.backlog.remove(client);
            return;
        };
        while let Some(front) = session.queue.front() {
            if expired(&front.delivery.message, now) {
                drop(session.pop());
                self.stats.count_expired();
                continue;
            }
            // Queued under the old rules, checked under the current ones:
            // a reload applies to stored messages too (ADR-044).
            if !may_receive(
                self.authorizer.as_ref(),
                &self.stats,
                &session.owner,
                &front.delivery.message,
            ) {
                drop(session.pop());
                continue;
            }
            let size = front.message_size;
            let Some(charge) = Charge::try_new(&self.budget, size) else {
                break;
            };
            if online
                .outbox
                .try_deliver(front.delivery.clone(), size, &charge)
                .is_err()
            {
                break;
            }
            drop(session.pop()); // its queue charges are released here
            self.stats.count_delivered();
        }
        if session.queue.is_empty() {
            self.backlog.remove(client);
        } else {
            self.backlog.insert(Arc::clone(client));
            self.next_retry.get_or_insert(now + QUEUE_RETRY);
        }
    }

    // ----- time ---------------------------------------------------------------

    /// When the router next has something to do on its own: a delayed Will,
    /// a session expiring, or a queue retry (only while some online client
    /// has queued messages).
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let retry = self.next_retry.filter(|_| !self.backlog.is_empty());
        let takeover = self.deferred.values().map(|d| d.deadline).min();
        [
            self.wills.next_deadline(),
            self.expiries.next_deadline(),
            retry,
            takeover,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Handles everything due at `now`: Wills first (a Will is due at the
    /// latest when its session ends), then expired sessions, then queue
    /// retries.
    pub(crate) fn tick(&mut self, now: Instant) {
        // Takeovers whose old connection didn't report in time: answer the
        // new connection without the old state (its late report is handled
        // by `requeue_late`).
        let late: Vec<ConnectionId> = self
            .deferred
            .iter()
            .filter(|(_, d)| d.deadline <= now)
            .map(|(old, _)| *old)
            .collect();
        for old in late {
            self.complete_deferred(old, None, now);
        }
        self.publish_due_wills(now);
        for (client, ()) in self.expiries.take_due(now) {
            if !self.online.contains_key(&client) {
                self.discard_session(&client);
                self.stats.count_session_expired();
            }
        }
        self.stats.set_sessions(self.sessions.len());
        if self.next_retry.is_some_and(|at| at <= now) {
            self.next_retry = None;
            let waiting: Vec<ClientId> = self.backlog.iter().cloned().collect();
            for client in waiting {
                self.flush(&client, now); // re-arms `next_retry` if still waiting
            }
        }
        if self.backlog.is_empty() {
            self.next_retry = None;
        }
    }

    /// When the next delayed will is due, if any.
    #[cfg(test)]
    pub(crate) fn next_will_deadline(&self) -> Option<Instant> {
        self.wills.next_deadline()
    }

    /// Publishes every will due at `now`.
    pub(crate) fn publish_due_wills(&mut self, now: Instant) {
        for (_client, (message, owner)) in self.wills.take_due(now) {
            self.publish_will(message, Some(&owner));
        }
    }

    /// Publishes a Will if its session's owner may publish to its topic,
    /// checked now, with the current rules (ADR-044). `None` (owner
    /// unknown) is denied.
    fn publish_will(&mut self, message: Message, owner: Option<&Principal>) {
        let allowed = owner.is_some_and(|owner| {
            self.authorizer
                .authorize(owner, Action::Publish, message.topic.as_str())
        });
        if !allowed {
            self.stats.count_denied_will();
            return;
        }
        self.stats.count_will_published();
        self.publish(message);
    }

    #[cfg(test)]
    pub(crate) fn subscription_count(&self) -> usize {
        self.tree.len()
    }
}

/// Per-client fan-out bookkeeping for one publish.
#[derive(Debug)]
struct Target {
    qos: QoS,
    retain_as_published: bool,
    identifiers: Vec<u32>,
    /// The subscriber, for the delivery check.
    owner: Principal,
}

impl Target {
    fn new(qos: QoS, owner: Principal) -> Self {
        Self {
            owner,
            qos,
            retain_as_published: false,
            identifiers: Vec::new(),
        }
    }
}

/// One member of a shared subscription matching a publish.
#[derive(Debug)]
struct Member {
    client: ClientId,
    owner: Principal,
    qos: QoS,
    retain_as_published: bool,
    identifier: Option<u32>,
}

/// May `owner` receive `message`? Counts a refusal. A free function (not a
/// method) so callers can use it while other fields of `RouterState` are
/// borrowed.
fn may_receive(
    authorizer: &dyn Authorizer,
    stats: &RouterStats,
    owner: &Principal,
    message: &Message,
) -> bool {
    let allowed = authorizer.authorize(owner, Action::Receive, message.topic.as_str());
    if !allowed {
        stats.count_denied_delivery();
    }
    allowed
}

/// Queues the retained messages matching a new subscription, with RETAIN set
/// (spec 3.3.1.3: retained messages sent because of a subscription keep it).
/// No Local doesn't apply here: these are the broker's stored state, not
/// messages being forwarded from a publisher. Expired ones are skipped.
///
/// The walk stops at the first message that doesn't fit (outbox or budget
/// full): there's no point looking for more, and that bounds the work a
/// SUBSCRIBE can cause in the router (ADR-030). `max_visits` caps it for
/// filters that match nothing but still walk a lot of the tree.
#[allow(
    clippy::too_many_arguments,
    reason = "one call site; the arguments are disjoint borrows of RouterState fields"
)]
fn send_retained_messages(
    retained: &dyn RetainedStore,
    request: &SubscriptionRequest,
    (authorizer, owner): (&dyn Authorizer, &Principal),
    outbox: &Outbox,
    budget: &Arc<Budget>,
    stats: &RouterStats,
    max_visits: usize,
    now: Instant,
) {
    retained.for_each_matching(&request.filter, max_visits, &mut |message| {
        if expired(message, now) {
            stats.count_expired();
            return true; // skip it, keep looking
        }
        // Retained replay is a delivery too (ADR-044): a subscriber allowed
        // `a/#` still doesn't get a retained `a/secret` it may not read.
        if !may_receive(authorizer, stats, owner, message) {
            return true;
        }
        let size = message.size();
        let Some(charge) = Charge::try_new(budget, size) else {
            stats.count_dropped(1);
            return false;
        };
        let delivery = Delivery {
            message: Arc::clone(message),
            qos: message.qos.min(request.options.max_qos),
            retain: true,
            subscription_identifiers: request.identifier.into_iter().collect(),
        };
        if outbox.try_deliver(delivery, size, &charge).is_ok() {
            stats.count_delivered();
            true
        } else {
            stats.count_dropped(1);
            false
        }
    });
}

// Authorisation tests (ADR-044 paths), in src/state/authz_tests.rs.
#[cfg(test)]
mod authz_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::{OutboxLimits, OutboxReceiver};
    use crate::types::{MessageProperties, Outbound};
    use bytes::Bytes;
    use kestrel_topic::TopicName;

    fn state() -> RouterState {
        state_with(RouterConfig::default())
    }

    fn state_with(config: RouterConfig) -> RouterState {
        RouterState::new(
            config,
            Arc::new(RouterStats::new(config.outbox_budget_bytes)),
            Arc::new(crate::AllowAll),
        )
    }

    fn msg(topic: &str, payload: &str, origin: Option<&str>) -> Message {
        Message {
            topic: TopicName::parse(topic).unwrap(),
            payload: Bytes::copy_from_slice(payload.as_bytes()),
            qos: QoS::AtLeastOnce,
            retain: false,
            properties: MessageProperties::default(),
            origin: origin.map(ClientId::from),
            published_at: tokio::time::Instant::now(),
        }
    }

    fn sub(filter: &str) -> SubscriptionRequest {
        SubscriptionRequest {
            filter: TopicFilter::parse(filter).unwrap(),
            options: SubscriptionOptions::default(),
            identifier: None,
        }
    }

    fn sub_with(filter: &str, f: impl FnOnce(&mut SubscriptionRequest)) -> SubscriptionRequest {
        let mut request = sub(filter);
        f(&mut request);
        request
    }

    /// Connects a client and returns (connection id, outbox receiver).
    fn join(state: &mut RouterState, id: &str) -> (ConnectionId, OutboxReceiver) {
        let connection = ConnectionId::new();
        let rx = state.connect(id.into(), connection);
        (connection, rx)
    }

    /// Connects a client with a persistent session (Session Expiry 1 h).
    fn join_persistent(state: &mut RouterState, id: &str) -> (ConnectionId, OutboxReceiver) {
        let connection = ConnectionId::new();
        let connected =
            state.connect_session(id.into(), connection, persistent(3600), Instant::now());
        (connection, connected.outbox)
    }

    fn persistent(expiry_secs: u32) -> SessionRequest {
        SessionRequest {
            clean_start: false,
            expiry_secs,
            principal: crate::Principal::default(),
        }
    }

    /// Everything queued for a receiver, as deliveries.
    fn drain(rx: &mut OutboxReceiver) -> Vec<Delivery> {
        let mut out = Vec::new();
        while let Some(item) = rx.try_recv() {
            match item {
                Outbound::Deliver(d) => out.push(d),
                Outbound::Disconnect(r) => panic!("unexpected disconnect {r:?}"),
            }
        }
        out
    }

    fn payloads(deliveries: &[Delivery]) -> Vec<String> {
        deliveries
            .iter()
            .map(|d| String::from_utf8(d.message.payload.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn fan_out_reaches_matching_subscribers_only() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        let (b, mut b_rx) = join(&mut s, "b");
        let (_c, mut c_rx) = join(&mut s, "c");
        s.subscribe(a, vec![sub("sensors/+/temp")]);
        s.subscribe(b, vec![sub("sensors/#")]);

        s.publish(msg("sensors/kitchen/temp", "21", Some("c")));
        s.publish(msg("sensors/kitchen/humidity", "40", Some("c")));

        assert_eq!(payloads(&drain(&mut a_rx)), ["21"]);
        assert_eq!(payloads(&drain(&mut b_rx)), ["21", "40"]);
        assert_eq!(drain(&mut c_rx).len(), 0);
        assert_eq!(s.stats.delivered(), 3);
    }

    #[test]
    fn deliveries_are_qos0_and_share_one_payload() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        let (b, mut b_rx) = join(&mut s, "b");
        s.subscribe(a, vec![sub("t")]);
        s.subscribe(b, vec![sub("t")]);
        s.publish(msg("t", "x", None));
        let (da, db) = (drain(&mut a_rx), drain(&mut b_rx));
        assert_eq!(
            da[0].qos,
            QoS::AtMostOnce,
            "published at QoS 1, granted QoS 0"
        );
        assert!(
            Arc::ptr_eq(&da[0].message, &db[0].message),
            "one Arc, two deliveries"
        );
    }

    #[test]
    fn several_matching_filters_give_one_delivery_with_all_identifiers() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(
            a,
            vec![
                sub_with("a/#", |r| r.identifier = Some(7)),
                sub_with("a/+", |r| r.identifier = Some(3)),
                sub("+/b"),
            ],
        );
        s.publish(msg("a/b", "x", None));
        let got = drain(&mut a_rx);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].subscription_identifiers, [3, 7]);
    }

    #[test]
    fn no_local_skips_the_publisher_only() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        let (b, mut b_rx) = join(&mut s, "b");
        let no_local = |r: &mut SubscriptionRequest| r.options.no_local = true;
        s.subscribe(a, vec![sub_with("t", no_local)]);
        s.subscribe(b, vec![sub_with("t", no_local)]);
        s.publish(msg("t", "from a", Some("a")));
        assert_eq!(drain(&mut a_rx).len(), 0);
        assert_eq!(payloads(&drain(&mut b_rx)), ["from a"]);
    }

    #[test]
    fn retain_flag_on_live_delivery_follows_retain_as_published() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        let (b, mut b_rx) = join(&mut s, "b");
        s.subscribe(a, vec![sub("t")]);
        s.subscribe(
            b,
            vec![sub_with("t", |r| r.options.retain_as_published = true)],
        );
        let mut m = msg("t", "x", None);
        m.retain = true;
        s.publish(m);
        assert!(!drain(&mut a_rx)[0].retain);
        assert!(drain(&mut b_rx)[0].retain);
    }

    #[test]
    fn unsubscribe_and_resubscribe() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(a, vec![sub("t")]);
        let t = || TopicFilter::parse("t").unwrap();
        let other = TopicFilter::parse("other").unwrap();
        assert_eq!(s.unsubscribe(a, vec![t(), other]), [true, false]);
        s.publish(msg("t", "x", None));
        assert_eq!(drain(&mut a_rx).len(), 0);
        assert_eq!(s.unsubscribe(a, vec![t()]), [false]);
        assert_eq!(s.subscription_count(), 0);
    }

    #[test]
    fn subscribing_twice_replaces_the_options() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(a, vec![sub_with("t", |r| r.identifier = Some(1))]);
        s.subscribe(a, vec![sub_with("t", |r| r.identifier = Some(2))]);
        assert_eq!(s.subscription_count(), 1);
        s.publish(msg("t", "x", None));
        assert_eq!(drain(&mut a_rx)[0].subscription_identifiers, [2]);
    }

    #[test]
    fn subscription_quota_and_shared_filters() {
        let mut s = state_with(RouterConfig {
            max_subscriptions_per_client: 2,
            ..RouterConfig::default()
        });
        let (a, _rx) = join(&mut s, "a");
        let outcomes = s.subscribe(
            a,
            vec![sub("a"), sub("b"), sub("c"), sub("a"), sub("$share/g/x")],
        );
        assert_eq!(
            outcomes,
            [
                SubscribeOutcome::Granted(QoS::AtMostOnce),
                SubscribeOutcome::Granted(QoS::AtMostOnce),
                SubscribeOutcome::QuotaExceeded,
                SubscribeOutcome::Granted(QoS::AtMostOnce), // existing: replacing is fine
                SubscribeOutcome::QuotaExceeded,            // shared counts too (cap 2)
            ]
        );
    }

    #[test]
    fn takeover_closes_the_old_connection_and_drops_its_subscriptions() {
        let mut s = state();
        let (old, mut old_rx) = join(&mut s, "same");
        s.subscribe(old, vec![sub("t")]);
        let (new, mut new_rx) = join(&mut s, "same");
        assert_eq!(
            old_rx.try_recv(),
            Some(Outbound::Disconnect(DisconnectReason::SessionTakenOver))
        );
        assert_eq!(s.subscription_count(), 0, "no sessions in Phase 3");

        // The old connection's late disconnect must not affect the new one,
        // but its delay-0 Will is published (spec 3.1.4 / 3.1.2.5, ADR-022).
        s.subscribe(new, vec![sub("same/status"), sub("t")]);
        s.disconnect(old, Some(will("same/status", 0)), Instant::now());
        s.publish(msg("t", "x", None));
        assert_eq!(payloads(&drain(&mut new_rx)), ["offline", "x"]);
        assert_eq!(s.stats.wills_published(), 1, "old Will published (ADR-022)");
        // A subscribe from the old connection is refused.
        assert_eq!(
            s.subscribe(old, vec![sub("u")]),
            [SubscribeOutcome::QuotaExceeded]
        );
    }

    #[test]
    fn subscription_byte_budget_refuses_and_frees() {
        // Room for one 3-level filter (worst case: 3 new nodes) but not two.
        let one = subscription_cost(&TopicFilter::parse("a/b/c").unwrap()) + 3 * NODE_COST;
        let mut s = state_with(RouterConfig {
            max_subscription_bytes: one + NODE_COST,
            ..RouterConfig::default()
        });
        let (c, _rx) = join(&mut s, "c");
        assert_eq!(
            s.subscribe(c, vec![sub("a/b/c"), sub("x/y/z")]),
            [
                SubscribeOutcome::Granted(QoS::AtMostOnce),
                SubscribeOutcome::QuotaExceeded
            ]
        );
        // Unsubscribing gives the bytes back.
        assert_eq!(
            s.unsubscribe(c, vec![TopicFilter::parse("a/b/c").unwrap()]),
            [true]
        );
        assert_eq!(s.subscription_bytes, 0);
        assert_eq!(s.tree.node_count(), 0);
        assert_eq!(
            s.subscribe(c, vec![sub("x/y/z")]),
            [SubscribeOutcome::Granted(QoS::AtMostOnce)]
        );
        // So does a disconnect.
        s.disconnect(c, None, Instant::now());
        assert_eq!(s.subscription_bytes, 0);
        assert_eq!(s.tree.node_count(), 0);
    }

    #[test]
    fn takeover_discards_a_delayed_will_but_forgets_the_connection() {
        let mut s = state();
        let (old, _old_rx) = join(&mut s, "same");
        let (_new, _new_rx) = join(&mut s, "same");
        // The client is back: a delayed Will is cancelled (spec 3.1.3.2.2).
        s.disconnect(old, Some(will("same/status", 30)), Instant::now());
        assert_eq!(s.stats.wills_published(), 0);
        assert_eq!(s.next_will_deadline(), None);
        assert!(s.taken_over.is_empty(), "entry removed on disconnect");
    }

    #[test]
    fn full_outbox_drops_and_counts_without_affecting_others() {
        let mut s = state_with(RouterConfig {
            outbox: OutboxLimits {
                max_messages: 2,
                max_bytes: usize::MAX,
            },
            ..RouterConfig::default()
        });
        let (slow, _slow_rx) = join(&mut s, "slow");
        let (fast, mut fast_rx) = join(&mut s, "fast");
        s.subscribe(slow, vec![sub("t")]);
        s.subscribe(fast, vec![sub("t")]);
        for i in 0..5 {
            s.publish(msg("t", &i.to_string(), None));
            assert_eq!(drain(&mut fast_rx).len(), 1);
        }
        assert_eq!(s.stats.dropped_deliveries(), 3, "slow got 2, lost 3");
    }

    #[test]
    fn broker_budget_exhausted_drops_for_everyone() {
        let size = msg("t", "x", None).size();
        let overhead = crate::outbox::base_overhead();
        let mut s = state_with(RouterConfig {
            // Room for exactly one message delivered to two subscribers.
            outbox_budget_bytes: size + 2 * overhead,
            ..RouterConfig::default()
        });
        let (a, mut a_rx) = join(&mut s, "a");
        let (b, _b_rx) = join(&mut s, "b");
        s.subscribe(a, vec![sub("t")]);
        s.subscribe(b, vec![sub("t")]);
        s.publish(msg("t", "x", None)); // both get it: charged once
        s.publish(msg("t", "y", None)); // budget full: dropped for both
        assert_eq!(s.stats.dropped_deliveries(), 2);
        drain(&mut a_rx);
        assert_eq!(
            s.stats.queued_bytes(),
            size + overhead,
            "b still holds the first message"
        );
    }

    // ----- retained messages ------------------------------------------------

    fn retained(topic: &str, payload: &str) -> Message {
        let mut m = msg(topic, payload, None);
        m.retain = true;
        m
    }

    #[test]
    fn retained_messages_are_sent_on_subscribe_with_retain_set() {
        let mut s = state();
        s.publish(retained("a/1", "one"));
        s.publish(retained("a/2", "two"));
        s.publish(retained("b/1", "other"));
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(a, vec![sub_with("a/+", |r| r.identifier = Some(5))]);
        let got = drain(&mut a_rx);
        let mut names = payloads(&got);
        names.sort();
        assert_eq!(names, ["one", "two"]);
        assert!(
            got.iter()
                .all(|d| d.retain && d.subscription_identifiers == [5])
        );
    }

    #[test]
    fn empty_retained_payload_deletes() {
        let mut s = state();
        s.publish(retained("t", "x"));
        s.publish(retained("t", ""));
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(a, vec![sub("t")]);
        assert_eq!(drain(&mut a_rx).len(), 0);
    }

    #[test]
    fn retain_handling() {
        let mut s = state();
        s.publish(retained("t", "x"));
        let (a, mut a_rx) = join(&mut s, "a");
        let rh = |h| move |r: &mut SubscriptionRequest| r.options.retain_handling = h;

        // 2: never.
        s.subscribe(a, vec![sub_with("t", rh(RetainHandling::DoNotSend))]);
        assert_eq!(drain(&mut a_rx).len(), 0);
        // 1: only if new; "t" already exists now.
        s.subscribe(a, vec![sub_with("t", rh(RetainHandling::SendIfNew))]);
        assert_eq!(drain(&mut a_rx).len(), 0);
        s.subscribe(a, vec![sub_with("+", rh(RetainHandling::SendIfNew))]);
        assert_eq!(drain(&mut a_rx).len(), 1);
        // 0: always, even when re-subscribing.
        s.subscribe(a, vec![sub_with("t", rh(RetainHandling::SendOnSubscribe))]);
        assert_eq!(drain(&mut a_rx).len(), 1);
    }

    #[test]
    fn retained_limit_refusal_is_counted() {
        let mut s = state_with(RouterConfig {
            max_retained_messages: 1,
            ..RouterConfig::default()
        });
        s.publish(retained("a", "1"));
        s.publish(retained("b", "1"));
        assert_eq!(s.stats.retained_refused(), 1);
    }

    // ----- wills ------------------------------------------------------------

    fn will(topic: &str, delay_secs: u32) -> Will {
        Will {
            message: msg(topic, "offline", None),
            delay_secs,
        }
    }

    #[test]
    fn will_without_delay_is_published_at_once() {
        let mut s = state();
        let (watcher, mut w_rx) = join(&mut s, "watcher");
        s.subscribe(watcher, vec![sub("status/#")]);
        let (dev, _rx) = join(&mut s, "dev");
        s.disconnect(dev, Some(will("status/dev", 0)), Instant::now());
        assert_eq!(payloads(&drain(&mut w_rx)), ["offline"]);
    }

    #[test]
    fn no_will_on_normal_disconnect() {
        let mut s = state();
        let (watcher, mut w_rx) = join(&mut s, "watcher");
        s.subscribe(watcher, vec![sub("#")]);
        let (dev, _rx) = join(&mut s, "dev");
        s.disconnect(dev, None, Instant::now());
        assert_eq!(drain(&mut w_rx).len(), 0);
    }

    #[test]
    fn delayed_will_fires_at_its_deadline() {
        let mut s = state();
        let (watcher, mut w_rx) = join(&mut s, "watcher");
        s.subscribe(watcher, vec![sub("#")]);
        let (dev, _rx) = join_persistent(&mut s, "dev");
        let t0 = Instant::now();
        s.disconnect(dev, Some(will("status/dev", 5)), t0);
        assert_eq!(s.next_will_deadline(), Some(t0 + Duration::from_secs(5)));

        s.publish_due_wills(t0 + Duration::from_secs(4));
        assert_eq!(drain(&mut w_rx).len(), 0);
        s.publish_due_wills(t0 + Duration::from_secs(5));
        assert_eq!(payloads(&drain(&mut w_rx)), ["offline"]);
        assert_eq!(s.next_will_deadline(), None);
    }

    #[test]
    fn reconnecting_in_time_cancels_the_will() {
        let mut s = state();
        let (watcher, mut w_rx) = join(&mut s, "watcher");
        s.subscribe(watcher, vec![sub("#")]);
        let (dev, _rx) = join_persistent(&mut s, "dev");
        let t0 = Instant::now();
        s.disconnect(dev, Some(will("status/dev", 5)), t0);
        let _back = join(&mut s, "dev");
        s.publish_due_wills(t0 + Duration::from_secs(60));
        assert_eq!(drain(&mut w_rx).len(), 0);
    }

    #[test]
    fn will_delay_is_capped() {
        let mut s = state_with(RouterConfig {
            max_will_delay_secs: 10,
            ..RouterConfig::default()
        });
        let (dev, _rx) = join_persistent(&mut s, "dev");
        let t0 = Instant::now();
        s.disconnect(dev, Some(will("w", u32::MAX)), t0);
        assert_eq!(s.next_will_deadline(), Some(t0 + Duration::from_secs(10)));
    }

    #[test]
    fn too_many_pending_wills_are_published_early_not_lost() {
        let mut s = state_with(RouterConfig {
            max_pending_wills: 1,
            ..RouterConfig::default()
        });
        let (watcher, mut w_rx) = join(&mut s, "watcher");
        s.subscribe(watcher, vec![sub("#")]);
        let now = Instant::now();
        let (d1, _r1) = join_persistent(&mut s, "d1");
        let (d2, _r2) = join_persistent(&mut s, "d2");
        s.disconnect(d1, Some(will("w/1", 60)), now);
        s.disconnect(d2, Some(will("w/2", 60)), now);
        let got = drain(&mut w_rx);
        assert_eq!(got.len(), 1, "d2's will went out at once");
        assert_eq!(got[0].message.topic.as_str(), "w/2");
        assert_eq!(s.stats.wills_published_early(), 1);
    }

    #[test]
    fn disconnect_removes_subscriptions() {
        let mut s = state();
        let (a, _rx) = join(&mut s, "a");
        s.subscribe(a, vec![sub("x"), sub("y/#")]);
        assert_eq!(s.subscription_count(), 2);
        s.disconnect(a, None, Instant::now());
        assert_eq!(s.subscription_count(), 0);
        s.disconnect(a, None, Instant::now()); // twice: harmless
    }

    // ----- Phase 4: sessions, QoS, shared subscriptions, expiry -------------

    fn qos_msg(topic: &str, payload: &str, qos: QoS) -> Message {
        let mut m = msg(topic, payload, None);
        m.qos = qos;
        m
    }

    fn sub_qos(filter: &str, qos: QoS) -> SubscriptionRequest {
        sub_with(filter, |r| r.options.max_qos = qos)
    }

    /// Next item of a receiver, which must be a disconnect order.
    fn disconnect_order(rx: &mut OutboxReceiver) -> Option<DisconnectReason> {
        match rx.try_recv() {
            Some(Outbound::Disconnect(reason)) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn granted_qos_and_downgrade() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        assert_eq!(
            s.subscribe(a, vec![sub_qos("t", QoS::AtLeastOnce)]),
            [SubscribeOutcome::Granted(QoS::AtLeastOnce)]
        );
        s.publish(qos_msg("t", "2", QoS::ExactlyOnce));
        s.publish(qos_msg("t", "0", QoS::AtMostOnce));
        let got = drain(&mut a_rx);
        assert_eq!(got[0].qos, QoS::AtLeastOnce, "min(published 2, granted 1)");
        assert_eq!(got[1].qos, QoS::AtMostOnce, "min(published 0, granted 1)");
    }

    #[test]
    fn overlapping_subscriptions_deliver_at_the_highest_granted_qos() {
        let mut s = state();
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(
            a,
            vec![
                sub_qos("t/+", QoS::AtMostOnce),
                sub_qos("t/#", QoS::ExactlyOnce),
            ],
        );
        s.publish(qos_msg("t/x", "x", QoS::ExactlyOnce));
        let got = drain(&mut a_rx);
        assert_eq!(got.len(), 1, "one delivery");
        assert_eq!(got[0].qos, QoS::ExactlyOnce, "spec 3.3.4: maximum");
    }

    #[test]
    fn persistent_session_survives_and_queues_qos1_but_not_qos0() {
        let mut s = state();
        let (dev, _rx) = join_persistent(&mut s, "dev");
        s.subscribe(dev, vec![sub_qos("cmd/#", QoS::AtLeastOnce)]);
        s.disconnect(dev, None, Instant::now());
        assert_eq!(
            s.subscription_count(),
            1,
            "subscriptions kept while offline"
        );

        s.publish(qos_msg("cmd/a", "q1", QoS::AtLeastOnce));
        s.publish(qos_msg("cmd/b", "q0", QoS::AtMostOnce));
        assert_eq!(s.stats.queued_for_session(), 1);

        let back = ConnectionId::new();
        let mut connected = s.connect_session("dev".into(), back, persistent(3600), Instant::now());
        assert!(connected.session_present);
        assert_eq!(connected.granted_expiry_secs, 3600);
        assert_eq!(payloads(&drain(&mut connected.outbox)), ["q1"]);
        assert_eq!(s.stats.session_queue_bytes(), 0, "queue budget released");
    }

    #[test]
    fn clean_start_discards_the_session() {
        let mut s = state();
        let (dev, _rx) = join_persistent(&mut s, "dev");
        s.subscribe(dev, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.disconnect(dev, None, Instant::now());
        s.publish(qos_msg("t", "old", QoS::AtLeastOnce));

        let request = SessionRequest {
            clean_start: true,
            expiry_secs: 3600,
            principal: crate::Principal::default(),
        };
        let mut connected =
            s.connect_session("dev".into(), ConnectionId::new(), request, Instant::now());
        assert!(!connected.session_present);
        assert_eq!(drain(&mut connected.outbox).len(), 0, "queue discarded");
        assert_eq!(s.subscription_count(), 0, "subscriptions discarded");
        assert_eq!(s.stats.session_queue_bytes(), 0);
    }

    #[test]
    fn connection_state_is_returned_on_resume() {
        let mut s = state();
        let (dev, _rx) = join_persistent(&mut s, "dev");
        let id = kestrel_codec::PacketId::new(7).unwrap();
        let saved = ConnectionState {
            outbound: vec![crate::types::Inflight {
                packet_id: id,
                stage: InflightStage::AwaitPubComp,
            }],
            inbound_awaiting_pubrel: vec![id],
            ..ConnectionState::default()
        };
        s.disconnect_session(dev, None, saved.clone(), Instant::now());
        let connected = s.connect_session(
            "dev".into(),
            ConnectionId::new(),
            persistent(60),
            Instant::now(),
        );
        assert_eq!(connected.resumed, saved);
    }

    #[test]
    fn non_persistent_session_ends_with_its_connection() {
        let mut s = state();
        let (dev, _rx) = join(&mut s, "dev");
        s.subscribe(dev, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.disconnect(dev, None, Instant::now());
        assert_eq!(s.subscription_count(), 0);
        let connected = s.connect_session(
            "dev".into(),
            ConnectionId::new(),
            persistent(60),
            Instant::now(),
        );
        assert!(!connected.session_present);
    }

    #[test]
    fn session_expiry_removes_the_session_and_publishes_the_will_first() {
        let mut s = state();
        let (watcher, mut w_rx) = join(&mut s, "watcher");
        s.subscribe(watcher, vec![sub("status/#")]);
        let t0 = Instant::now();
        let dev = ConnectionId::new();
        let _dev = s.connect_session("dev".into(), dev, persistent(10), t0);
        s.subscribe(dev, vec![sub_qos("cmd", QoS::AtLeastOnce)]);
        // Will Delay 60 > Session Expiry 10: the Will goes out at 10 s.
        s.disconnect(dev, Some(will("status/dev", 60)), t0);
        assert_eq!(s.next_deadline(), Some(t0 + Duration::from_secs(10)));

        s.tick(t0 + Duration::from_secs(9));
        assert_eq!(drain(&mut w_rx).len(), 0);
        assert_eq!(s.subscription_count(), 2);
        s.tick(t0 + Duration::from_secs(10));
        assert_eq!(payloads(&drain(&mut w_rx)), ["offline"]);
        assert_eq!(s.subscription_count(), 1, "dev's subscription is gone");
        assert_eq!(s.stats.sessions_expired(), 1);
    }

    #[test]
    fn session_expiry_is_capped_and_persistent_sessions_are_limited() {
        let mut s = state_with(RouterConfig {
            max_session_expiry_secs: 100,
            max_persistent_sessions: 1,
            ..RouterConfig::default()
        });
        let now = Instant::now();
        let a = s.connect_session("a".into(), ConnectionId::new(), persistent(u32::MAX), now);
        assert_eq!(a.granted_expiry_secs, 100);
        let b = s.connect_session("b".into(), ConnectionId::new(), persistent(50), now);
        assert_eq!(b.granted_expiry_secs, 0, "over max_persistent_sessions");
        assert_eq!(s.stats.persistent_refused(), 1);
        // "a" already holds one of the slots: reconnecting keeps it.
        let a2 = s.connect_session("a".into(), ConnectionId::new(), persistent(50), now);
        assert_eq!(a2.granted_expiry_secs, 50);
    }

    #[test]
    fn offline_queue_is_bounded_and_drops_the_newest() {
        let mut s = state_with(RouterConfig {
            session_queue: OutboxLimits {
                max_messages: 2,
                max_bytes: usize::MAX,
            },
            ..RouterConfig::default()
        });
        let (dev, _rx) = join_persistent(&mut s, "dev");
        s.subscribe(dev, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.disconnect(dev, None, Instant::now());
        for i in 1..=4 {
            s.publish(qos_msg("t", &i.to_string(), QoS::AtLeastOnce));
        }
        assert_eq!(s.stats.dropped_session_queue(), 2);
        let mut connected = s.connect_session(
            "dev".into(),
            ConnectionId::new(),
            persistent(60),
            Instant::now(),
        );
        assert_eq!(payloads(&drain(&mut connected.outbox)), ["1", "2"]);
    }

    #[test]
    fn slow_qos1_subscriber_is_queued_then_told_to_close() {
        let mut s = state_with(RouterConfig {
            outbox: OutboxLimits {
                max_messages: 2,
                max_bytes: usize::MAX,
            },
            session_queue: OutboxLimits {
                max_messages: 2,
                max_bytes: usize::MAX,
            },
            ..RouterConfig::default()
        });
        let (slow, mut slow_rx) = join(&mut s, "slow");
        s.subscribe(slow, vec![sub_qos("t", QoS::AtLeastOnce)]);
        for i in 0..5 {
            s.publish(qos_msg("t", &i.to_string(), QoS::AtLeastOnce));
        }
        // 2 in the outbox, 2 in the session queue, the 5th overflows.
        assert_eq!(s.stats.queued_for_session(), 2);
        assert_eq!(s.stats.slow_clients_disconnected(), 1);
        assert_eq!(
            disconnect_order(&mut slow_rx),
            Some(DisconnectReason::QuotaExceeded)
        );
    }

    #[test]
    fn queued_messages_are_retried_when_the_outbox_drains() {
        let mut s = state_with(RouterConfig {
            outbox: OutboxLimits {
                max_messages: 1,
                max_bytes: usize::MAX,
            },
            ..RouterConfig::default()
        });
        let (a, mut a_rx) = join(&mut s, "a");
        s.subscribe(a, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.publish(qos_msg("t", "1", QoS::AtLeastOnce));
        s.publish(qos_msg("t", "2", QoS::AtLeastOnce)); // outbox full: queued
        let now = Instant::now();
        // Absolute deadline, set when the message was queued (C6).
        assert!(
            s.next_deadline().is_some_and(|d| d <= now + QUEUE_RETRY),
            "a retry is due"
        );
        assert_eq!(payloads(&drain(&mut a_rx)), ["1"]);
        s.tick(now + QUEUE_RETRY);
        assert_eq!(payloads(&drain(&mut a_rx)), ["2"], "order kept");
        assert_eq!(s.next_deadline(), None, "nothing left to retry");
    }

    #[test]
    fn message_expiry_drops_queued_and_retained_messages() {
        let mut s = state();
        let t0 = Instant::now();
        let (dev, _rx) = join_persistent(&mut s, "dev");
        s.subscribe(dev, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.disconnect(dev, None, t0);
        let mut short = qos_msg("t", "short", QoS::AtLeastOnce);
        short.properties.message_expiry_interval = Some(10);
        s.publish(short);
        s.publish(qos_msg("t", "forever", QoS::AtLeastOnce));

        let later = t0 + Duration::from_secs(11);
        let mut connected =
            s.connect_session("dev".into(), ConnectionId::new(), persistent(60), later);
        assert_eq!(payloads(&drain(&mut connected.outbox)), ["forever"]);
        assert_eq!(s.stats.expired(), 1);

        // Retained: an expired one is skipped on subscribe (checked at
        // `Instant::now()`, so use an interval of 0: expired at once).
        let mut gone = retained("r", "gone");
        gone.properties.message_expiry_interval = Some(0);
        s.publish(gone);
        let (b, mut b_rx) = join(&mut s, "b");
        s.subscribe(b, vec![sub("r")]);
        assert_eq!(drain(&mut b_rx).len(), 0);
        assert_eq!(s.stats.expired(), 2);
    }

    #[test]
    fn shared_subscription_round_robin_and_no_retained() {
        let mut s = state();
        s.publish(retained("jobs/old", "retained"));
        let mut receivers = Vec::new();
        for name in ["w1", "w2", "w3"] {
            let (c, receiver) = join(&mut s, name);
            assert_eq!(
                s.subscribe(c, vec![sub("$share/workers/jobs/#")]),
                [SubscribeOutcome::Granted(QoS::AtMostOnce)]
            );
            receivers.push(receiver);
        }
        for receiver in &mut receivers {
            assert_eq!(
                drain(receiver).len(),
                0,
                "no retained for shared (spec 4.8.2)"
            );
        }
        for i in 0..6 {
            s.publish(msg("jobs/x", &i.to_string(), None));
        }
        let counts: Vec<usize> = receivers.iter_mut().map(|r| drain(r).len()).collect();
        assert_eq!(counts, [2, 2, 2], "one delivery per message, spread evenly");
    }

    #[test]
    fn shared_subscription_skips_offline_members_and_coexists_with_a_normal_one() {
        let mut s = state();
        let (w1, _w1_rx) = join_persistent(&mut s, "w1");
        let (w2, mut w2_rx) = join(&mut s, "w2");
        s.subscribe(w1, vec![sub_qos("$share/g/t", QoS::AtLeastOnce)]);
        // w2 has the shared subscription *and* a normal one on the same topic.
        s.subscribe(w2, vec![sub_qos("$share/g/t", QoS::AtLeastOnce), sub("t")]);
        s.disconnect(w1, None, Instant::now()); // offline, session kept
        for i in 0..3 {
            s.publish(qos_msg("t", &i.to_string(), QoS::AtLeastOnce));
        }
        // w2 gets every message twice: once as the only online group member,
        // once through its normal subscription.
        assert_eq!(drain(&mut w2_rx).len(), 6);
        assert_eq!(s.stats.queued_for_session(), 0, "nothing parked at w1");
        // Unsubscribing the shared filter leaves the normal one in place.
        assert_eq!(
            s.unsubscribe(w2, vec![TopicFilter::parse("$share/g/t").unwrap()]),
            [true]
        );
        s.publish(qos_msg("t", "x", QoS::AtLeastOnce));
        assert_eq!(payloads(&drain(&mut w2_rx)), ["x"]);
    }

    #[test]
    fn takeover_with_a_resumed_session_keeps_subscriptions_and_requeues_inflight() {
        let mut s = state();
        let (old, mut old_rx) = join_persistent(&mut s, "dev");
        s.subscribe(old, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.publish(qos_msg("t", "unacked", QoS::AtLeastOnce));
        let delivery = drain(&mut old_rx).remove(0);

        let new = ConnectionId::new();
        let mut connected = s.connect_session("dev".into(), new, persistent(3600), Instant::now());
        assert!(connected.session_present);
        assert_eq!(
            s.subscription_count(),
            1,
            "the subscription survived the takeover"
        );
        assert_eq!(
            disconnect_order(&mut old_rx),
            Some(DisconnectReason::SessionTakenOver)
        );

        // The old connection reports its unacknowledged delivery on the way out.
        let saved = ConnectionState {
            outbound: vec![crate::types::Inflight {
                packet_id: kestrel_codec::PacketId::new(1).unwrap(),
                stage: InflightStage::AwaitPubAck(delivery),
            }],
            inbound_awaiting_pubrel: vec![],
            ..ConnectionState::default()
        };
        s.disconnect_session(old, None, saved, Instant::now());
        assert_eq!(payloads(&drain(&mut connected.outbox)), ["unacked"]);
    }

    #[test]
    fn deferred_takeover_hands_over_the_exact_state() {
        let mut s = state();
        let (old, mut old_rx) = join_persistent(&mut s, "dev");
        s.subscribe(old, vec![sub_qos("t", QoS::ExactlyOnce)]);
        s.publish(qos_msg("t", "inflight", QoS::ExactlyOnce));
        s.publish(qos_msg("t", "unsent", QoS::ExactlyOnce));
        let mut got = drain(&mut old_rx);
        let unsent = got.pop().unwrap();
        let inflight = got.pop().unwrap();

        let new = ConnectionId::new();
        let (tx, mut rx) = oneshot::channel();
        let t0 = Instant::now();
        s.connect_or_defer("dev".into(), new, persistent(3600), tx, t0);
        assert!(
            rx.try_recv().is_err(),
            "answer waits for the old connection"
        );
        assert!(!s.is_current(old), "old connection is no longer current");
        assert_eq!(s.next_deadline(), Some(t0 + TAKEOVER_WAIT));
        assert_eq!(
            disconnect_order(&mut old_rx),
            Some(DisconnectReason::SessionTakenOver)
        );

        let id = kestrel_codec::PacketId::new(9).unwrap();
        let saved = ConnectionState {
            outbound: vec![crate::types::Inflight {
                packet_id: id,
                stage: InflightStage::AwaitPubRec(inflight),
            }],
            inbound_awaiting_pubrel: vec![id],
            unsent: vec![unsent],
            session_expiry: None,
        };
        s.disconnect_session(old, None, saved, t0);
        let mut connected = rx.try_recv().expect("answered").expect("allowed");
        assert!(connected.session_present);
        assert!(s.is_current(new));
        assert_eq!(connected.resumed.outbound.len(), 1);
        assert_eq!(
            connected.resumed.outbound[0].packet_id, id,
            "same packet id"
        );
        assert_eq!(connected.resumed.inbound_awaiting_pubrel, [id]);
        assert_eq!(
            payloads(&drain(&mut connected.outbox)),
            ["unsent"],
            "only the unsent one is sent as new: no duplicate"
        );
        assert_eq!(s.session_budget.used(), 0, "state charges end on resume");
    }

    #[test]
    fn deferred_takeover_times_out() {
        let mut s = state();
        let (_old, _old_rx) = join_persistent(&mut s, "dev");
        let (tx, mut rx) = oneshot::channel();
        let t0 = Instant::now();
        s.connect_or_defer("dev".into(), ConnectionId::new(), persistent(3600), tx, t0);
        s.tick(t0 + Duration::from_secs(1));
        assert!(rx.try_recv().is_err());
        s.tick(t0 + TAKEOVER_WAIT);
        assert!(
            rx.try_recv()
                .expect("answered after the wait")
                .expect("allowed")
                .session_present
        );
        assert_eq!(s.next_deadline(), None);
    }

    #[test]
    fn saved_inflight_is_charged_and_capped() {
        let mut s = state();
        let (dev, mut rx) = join_persistent(&mut s, "dev");
        s.subscribe(dev, vec![sub_qos("t", QoS::AtLeastOnce)]);
        s.publish(qos_msg("t", "a", QoS::AtLeastOnce));
        let delivery = drain(&mut rx).remove(0);
        let saved = ConnectionState {
            outbound: vec![crate::types::Inflight {
                packet_id: kestrel_codec::PacketId::new(1).unwrap(),
                stage: InflightStage::AwaitPubAck(delivery),
            }],
            ..ConnectionState::default()
        };
        s.disconnect_session(dev, None, saved, Instant::now());
        assert!(s.session_budget.used() > 0, "offline in-flight is charged");
        let connected = s.connect_session(
            "dev".into(),
            ConnectionId::new(),
            persistent(3600),
            Instant::now(),
        );
        assert_eq!(connected.resumed.outbound.len(), 1);
        assert_eq!(s.session_budget.used(), 0);
    }

    #[test]
    fn disconnect_session_expiry_zero_ends_the_session() {
        let mut s = state();
        let (dev, _rx) = join_persistent(&mut s, "dev");
        let state = ConnectionState {
            session_expiry: Some(0),
            ..ConnectionState::default()
        };
        s.disconnect_session(dev, None, state, Instant::now());
        let connected = s.connect_session(
            "dev".into(),
            ConnectionId::new(),
            persistent(3600),
            Instant::now(),
        );
        assert!(!connected.session_present);
    }
}
