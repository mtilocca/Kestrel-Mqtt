//! All routing state and rules, as plain synchronous code.
//!
//! [`RouterState`] is what the router task owns. A command goes in, outboxes
//! get deliveries, a reply comes out. No `async`, no clock of its own (time
//! is passed in as `now`), no sockets: like Phase 2's `Session` and the
//! codec, the rules can be tested directly (ADR-017's approach, applied to
//! the router).
//!
//! ```text
//!  connect ──► clients: ClientId → (ConnectionId, Outbox, filters)
//!  subscribe ─► tree: filter → [Entry { client, options, identifier }]
//!  publish ───► tree.for_each_match(topic) → one Delivery per client
//!  disconnect ► remove the client's filters; Will now or later
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use kestrel_codec::{QoS, RetainHandling, SubscriptionOptions};
use kestrel_topic::{SubscriptionTree, TopicFilter};
use tokio::time::Instant;

use crate::outbox::{Budget, Charge, Outbox, OutboxReceiver, outbox};
use crate::retained::{MemoryRetainedStore, RetainOutcome, RetainedStore};
use crate::router::RouterConfig;
use crate::stats::RouterStats;
use crate::types::{
    ClientId, ConnectionId, Delivery, DisconnectReason, Message, SubscribeOutcome,
    SubscriptionRequest, Will,
};

/// QoS granted to every subscription in Phase 3 (QoS 1/2 delivery is Phase 4).
const GRANTED_QOS: QoS = QoS::AtMostOnce;

/// One subscription, as stored in the tree.
#[derive(Debug)]
struct Entry {
    client: ClientId,
    options: SubscriptionOptions,
    identifier: Option<u32>,
}

/// A connected client.
#[derive(Debug)]
struct Client {
    connection: ConnectionId,
    outbox: Outbox,
    /// Its filters, to enforce the per-client cap and to clean the tree up
    /// on disconnect without scanning it.
    filters: HashSet<TopicFilter>,
}

/// Memory accounting for stored subscriptions (ADR-028), in two parts:
///
/// * per subscription ([`subscription_cost`]): the `Entry` in the tree, the
///   `TopicFilter` copy in `Client::filters` and its hash-set slot, and the
///   filter's bytes (stored twice: whole in the set, split into levels as
///   tree keys, bounded by the same length);
/// * per tree node ([`NODE_COST`] × `SubscriptionTree::node_count()`):
///   nodes are shared between filters with a common prefix, so 1,000 clients
///   subscribing to the same filter cost its nodes once.
///
/// Both estimates are on the generous side, so the broker-wide limit is a
/// real bound. (The coordinator accepted this counted approach instead of
/// de-duplicating the filter's bytes.)
pub(crate) fn subscription_cost(filter: &TopicFilter) -> usize {
    /// `Entry` (client `Arc` + options + id), `TopicFilter` header, set slot.
    const FIXED_COST: usize = 128;
    filter
        .as_str()
        .len()
        .saturating_mul(2)
        .saturating_add(FIXED_COST)
}

/// One subscription-tree node: its `(Box<str>, Node)` slot in the parent's
/// sorted `Vec` (16 + 80 bytes) plus allocator slack.
pub(crate) const NODE_COST: usize = 160;

/// Wills waiting for their Will Delay Interval.
///
/// Two indexes over the same data: by deadline (to find what's due, in
/// order) and by client (to cancel one when the client reconnects). The
/// `u64` sequence number makes deadlines unique keys even when two wills are
/// due at the same instant.
#[derive(Debug, Default)]
struct PendingWills {
    by_deadline: BTreeMap<(Instant, u64), (ClientId, Message)>,
    by_client: HashMap<ClientId, (Instant, u64)>,
    next_seq: u64,
}

impl PendingWills {
    fn len(&self) -> usize {
        self.by_client.len()
    }

    fn contains(&self, client: &ClientId) -> bool {
        self.by_client.contains_key(client)
    }

    /// Schedules `message`; a will already pending for `client` is replaced.
    fn insert(&mut self, client: ClientId, deadline: Instant, message: Message) {
        self.cancel(&client);
        let key = (deadline, self.next_seq);
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_client.insert(Arc::clone(&client), key);
        self.by_deadline.insert(key, (client, message));
    }

    /// Drops the pending will of `client`, if any.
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

    /// Removes and returns every will due at `now`, oldest first.
    fn take_due(&mut self, now: Instant) -> Vec<Message> {
        let mut due = Vec::new();
        // `first_entry` gives the smallest key; stop at the first one not due.
        while let Some(entry) = self.by_deadline.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let (client, message) = entry.remove();
            self.by_client.remove(&client);
            due.push(message);
        }
        due
    }
}

/// The router's state. Owned by exactly one task (the actor).
pub(crate) struct RouterState {
    config: RouterConfig,
    stats: Arc<RouterStats>,
    budget: Arc<Budget>,
    clients: HashMap<ClientId, Client>,
    /// Reverse index: which client a connection belongs to. A connection
    /// that was taken over is no longer in here.
    connections: HashMap<ConnectionId, ClientId>,
    tree: SubscriptionTree<Entry>,
    /// Sum of `subscription_cost` over every stored subscription. Together
    /// with the tree's nodes, capped by `RouterConfig::max_subscription_bytes`.
    subscription_bytes: usize,
    retained: Box<dyn RetainedStore>,
    wills: PendingWills,
    /// Connections that were taken over but haven't reported their
    /// disconnect yet, and whose client they were. Their Will is still
    /// published (spec 3.1.4, ADR-022). An entry lives from the takeover
    /// until that connection's `disconnect`, which every connection sends.
    taken_over: HashMap<ConnectionId, ClientId>,
}

// Hand-written: `Box<dyn RetainedStore>` has no `Debug`.
impl core::fmt::Debug for RouterState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RouterState")
            .field("clients", &self.clients.len())
            .field("subscriptions", &self.tree.len())
            .field("retained", &self.retained.len())
            .field("pending_wills", &self.wills.len())
            .finish_non_exhaustive()
    }
}

impl RouterState {
    pub(crate) fn new(config: RouterConfig, stats: Arc<RouterStats>) -> Self {
        let budget = Arc::clone(&stats.budget);
        Self {
            config,
            stats,
            budget,
            clients: HashMap::new(),
            connections: HashMap::new(),
            tree: SubscriptionTree::new(),
            subscription_bytes: 0,
            retained: Box::new(MemoryRetainedStore::new(
                config.max_retained_messages,
                config.max_retained_bytes,
            )),
            wills: PendingWills::default(),
            taken_over: HashMap::new(),
        }
    }

    /// A connection finished CONNECT/CONNACK. Takes over `client_id` if
    /// another connection had it, and cancels a pending will of `client_id`
    /// (it came back in time, spec 3.1.3.2.2).
    pub(crate) fn connect(
        &mut self,
        client_id: ClientId,
        connection: ConnectionId,
    ) -> OutboxReceiver {
        self.wills.cancel(&client_id);
        if let Some(old) = self.clients.remove(&client_id) {
            // Takeover (spec 3.1.4): close the old connection. No sessions
            // until Phase 4, so its subscriptions go away with it. Its Will is
            // published when it reports its disconnect (ADR-022).
            old.outbox.disconnect(DisconnectReason::SessionTakenOver);
            self.connections.remove(&old.connection);
            self.taken_over
                .insert(old.connection, Arc::clone(&client_id));
            self.subscription_bytes = self.subscription_bytes.saturating_sub(remove_filters(
                &mut self.tree,
                &client_id,
                old.filters,
            ));
        }
        let (tx, rx) = outbox(self.config.outbox);
        self.connections.insert(connection, Arc::clone(&client_id));
        self.clients.insert(
            client_id,
            Client {
                connection,
                outbox: tx,
                filters: HashSet::new(),
            },
        );
        rx
    }

    /// Adds subscriptions. Matching retained messages are queued in the
    /// client's outbox before this returns.
    pub(crate) fn subscribe(
        &mut self,
        connection: ConnectionId,
        requests: Vec<SubscriptionRequest>,
    ) -> Vec<SubscribeOutcome> {
        let Some(client_id) = self.connections.get(&connection).cloned() else {
            // Unknown connection: it was just taken over and is being closed.
            return vec![SubscribeOutcome::QuotaExceeded; requests.len()];
        };
        let Some(client) = self.clients.get_mut(&client_id) else {
            return vec![SubscribeOutcome::QuotaExceeded; requests.len()];
        };

        let mut outcomes = Vec::with_capacity(requests.len());
        for request in requests {
            if request.filter.is_shared() {
                outcomes.push(SubscribeOutcome::SharedNotSupported);
                continue;
            }
            let existed = client.filters.contains(&request.filter);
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
                && (client.filters.len() >= self.config.max_subscriptions_per_client
                    || projected > self.config.max_subscription_bytes)
            {
                outcomes.push(SubscribeOutcome::QuotaExceeded);
                continue;
            }
            if existed {
                // Same filter again: the new options replace the old (spec 3.8.4).
                self.tree
                    .remove_where(&request.filter, |e| e.client == client_id);
            } else {
                client.filters.insert(request.filter.clone());
                self.subscription_bytes = self.subscription_bytes.saturating_add(cost);
            }
            self.tree.insert(
                &request.filter,
                Entry {
                    client: Arc::clone(&client_id),
                    options: request.options,
                    identifier: request.identifier,
                },
            );
            outcomes.push(SubscribeOutcome::Granted(GRANTED_QOS));

            let send_retained = match request.options.retain_handling {
                RetainHandling::SendOnSubscribe => true,
                RetainHandling::SendIfNew => !existed,
                RetainHandling::DoNotSend => false,
            };
            if send_retained {
                send_retained_messages(
                    self.retained.as_ref(),
                    &request,
                    &client.outbox,
                    &self.budget,
                    &self.stats,
                    self.config.max_retained_scan,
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
        let client = self
            .connections
            .get(&connection)
            .and_then(|id| self.clients.get_mut(id).map(|c| (Arc::clone(id), c)));
        let Some((client_id, client)) = client else {
            return vec![false; filters.len()];
        };
        filters
            .into_iter()
            .map(|filter| {
                let existed = client.filters.remove(&filter);
                if existed {
                    self.tree.remove_where(&filter, |e| e.client == client_id);
                    self.subscription_bytes = self
                        .subscription_bytes
                        .saturating_sub(subscription_cost(&filter));
                }
                existed
            })
            .collect()
    }

    /// Stores a retained message if RETAIN is set, and fans the message out
    /// to every matching subscriber.
    pub(crate) fn publish(&mut self, message: Message) {
        // One allocation for all subscribers: each delivery clones the `Arc`
        // (a pointer and a counter increment), never the payload.
        let message = Arc::new(message);
        if message.retain && self.retained.set(Arc::clone(&message)) == RetainOutcome::Refused {
            self.stats.count_retained_refused();
        }

        // Group matches by client: a client with several matching filters
        // gets the message once, with all their Subscription Identifiers.
        let mut targets: HashMap<ClientId, Target> = HashMap::new();
        self.tree.for_each_match(&message.topic, |entry| {
            if entry.options.no_local && message.origin.as_ref() == Some(&entry.client) {
                return; // No Local: don't echo a client's own messages
            }
            let target = targets.entry(Arc::clone(&entry.client)).or_default();
            target.retain_as_published |= entry.options.retain_as_published;
            if let Some(id) = entry.identifier {
                target.identifiers.push(id);
            }
        });
        if targets.is_empty() {
            return;
        }

        let size = message.size();
        let Some(charge) = Charge::try_new(&self.budget, size) else {
            // Broker-wide outbox budget exhausted: nobody gets it.
            self.stats.count_dropped(targets.len());
            return;
        };
        for (client_id, mut target) in targets {
            let Some(client) = self.clients.get(&client_id) else {
                continue;
            };
            target.identifiers.sort_unstable();
            let delivery = Delivery {
                message: Arc::clone(&message),
                qos: message.qos.min(GRANTED_QOS),
                // Spec 3.3.1.3: RETAIN is cleared on normal delivery unless
                // the subscription asked for Retain As Published.
                retain: message.retain && target.retain_as_published,
                subscription_identifiers: target.identifiers,
            };
            match client.outbox.try_deliver(delivery, size, &charge) {
                Ok(()) => self.stats.count_delivered(),
                Err(_) => self.stats.count_dropped(1),
            }
        }
    }

    /// A connection is gone. Publishes or schedules its Will if given.
    pub(crate) fn disconnect(
        &mut self,
        connection: ConnectionId,
        will: Option<Will>,
        now: Instant,
    ) {
        let Some(client_id) = self.connections.remove(&connection) else {
            // Not a current connection. If it was taken over, the new
            // connection owns the client id now and must not be touched, but
            // the old connection's Will is still published (spec 3.1.4 refers
            // to 3.1.2.5; ADR-022). Its session ended with it (Session Expiry
            // is granted as 0), so only a Will Delay could hold it back, and
            // the client is back already, which cancels a delayed Will
            // (spec 3.1.3.2.2): publish delay-0 Wills only.
            if self.taken_over.remove(&connection).is_some()
                && let Some(will) = will
                && will.delay_secs == 0
            {
                self.stats.count_will_published();
                self.publish(will.message);
            }
            return;
        };
        if let Some(client) = self.clients.remove(&client_id) {
            self.subscription_bytes = self.subscription_bytes.saturating_sub(remove_filters(
                &mut self.tree,
                &client_id,
                client.filters,
            ));
        }
        let Some(will) = will else { return };

        let delay = will.delay_secs.min(self.config.max_will_delay_secs);
        let room =
            self.wills.len() < self.config.max_pending_wills || self.wills.contains(&client_id);
        if delay == 0 || !room {
            if delay > 0 {
                // Too many pending wills: publish early rather than lose it.
                self.stats.count_will_published_early();
            }
            self.stats.count_will_published();
            self.publish(will.message);
            return;
        }
        let deadline = now + Duration::from_secs(u64::from(delay));
        self.wills.insert(client_id, deadline, will.message);
    }

    /// When the next delayed will is due, if any.
    pub(crate) fn next_will_deadline(&self) -> Option<Instant> {
        self.wills.next_deadline()
    }

    /// Publishes every will due at `now`.
    pub(crate) fn publish_due_wills(&mut self, now: Instant) {
        for message in self.wills.take_due(now) {
            self.stats.count_will_published();
            self.publish(message);
        }
    }

    #[cfg(test)]
    pub(crate) fn subscription_count(&self) -> usize {
        self.tree.len()
    }
}

/// Per-client fan-out bookkeeping for one publish.
#[derive(Debug, Default)]
struct Target {
    retain_as_published: bool,
    identifiers: Vec<u32>,
}

/// Removes all of `client`'s subscriptions from the tree. Returns the
/// bytes they were charged (`subscription_cost`).
fn remove_filters(
    tree: &mut SubscriptionTree<Entry>,
    client: &ClientId,
    filters: HashSet<TopicFilter>,
) -> usize {
    let mut freed = 0usize;
    for filter in filters {
        tree.remove_where(&filter, |e| &e.client == client);
        freed = freed.saturating_add(subscription_cost(&filter));
    }
    freed
}

/// Queues the retained messages matching a new subscription, with RETAIN set
/// (spec 3.3.1.3: retained messages sent because of a subscription keep it).
/// No Local doesn't apply here: these are the broker's stored state, not
/// messages being forwarded from a publisher.
///
/// The walk stops at the first message that doesn't fit (outbox or budget
/// full): there's no point looking for more, and that bounds the work a
/// SUBSCRIBE can cause in the router (ADR-030). `max_visits` caps it for
/// filters that match nothing but still walk a lot of the tree.
fn send_retained_messages(
    retained: &dyn RetainedStore,
    request: &SubscriptionRequest,
    outbox: &Outbox,
    budget: &Arc<Budget>,
    stats: &RouterStats,
    max_visits: usize,
) {
    retained.for_each_matching(&request.filter, max_visits, &mut |message| {
        let size = message.size();
        let Some(charge) = Charge::try_new(budget, size) else {
            stats.count_dropped(1);
            return false;
        };
        let delivery = Delivery {
            message: Arc::clone(message),
            qos: message.qos.min(GRANTED_QOS),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbox::OutboxLimits;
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
                SubscribeOutcome::SharedNotSupported,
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
                SubscribeOutcome::Granted(GRANTED_QOS),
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
            [SubscribeOutcome::Granted(GRANTED_QOS)]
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
        let (dev, _rx) = join(&mut s, "dev");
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
        let (dev, _rx) = join(&mut s, "dev");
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
        let (dev, _rx) = join(&mut s, "dev");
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
        let (d1, _r1) = join(&mut s, "d1");
        let (d2, _r2) = join(&mut s, "d2");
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
}
