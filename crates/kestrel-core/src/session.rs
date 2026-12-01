//! Session storage (ADR-005, ADR-031).
//!
//! An MQTT *session* is what the broker remembers about a client id beyond
//! one network connection (spec 4.1): its subscriptions, the QoS 1/2
//! handshakes in progress, and the messages that arrived while it was
//! offline. With Session Expiry Interval > 0 it outlives the connection;
//! with 0 it ends when the connection does.
//!
//! [`SessionStore`] is the storage seam, like [`crate::RetainedStore`]:
//! [`MemorySessionStore`] keeps everything in RAM, and Phase 9 can add a
//! disk-backed store without touching the routing rules.
//!
//! What lives where:
//!
//! ```text
//!   RouterState.tree      filter → Entry { client, ... }   (routing index)
//!   SessionStore          client → StoredSession {
//!                              filters      (to clean the tree up)
//!                              expiry_secs  (granted Session Expiry)
//!                              state        (QoS 1/2 handshakes, ConnectionState)
//!                              queue        (bounded, QoS 1/2 waiting for delivery)
//!                         }
//! ```
//!
//! The tree keeps an offline session's subscriptions, so messages keep
//! matching it and land in its queue.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use kestrel_topic::TopicFilter;

use crate::auth::Principal;
use crate::outbox::{Budget, Charge, Full, OutboxLimits, delivery_overhead};
use crate::types::{ClientId, ConnectionState, Delivery};

/// One delivery waiting in a session queue, and what it costs.
#[derive(Debug)]
pub(crate) struct Pending {
    pub(crate) delivery: Delivery,
    /// The message's `Message::size()` (what an outbox will charge again).
    pub(crate) message_size: usize,
    /// Bytes counted against the queue's byte limit: the message plus this
    /// delivery's own overhead.
    cost: usize,
    /// Broker-wide queue budget: the message (shared by every queue that
    /// holds it, like an outbox `Charge`) and this item's overhead. Never
    /// read: dropping them gives the bytes back.
    _message: Arc<Charge>,
    _overhead: Charge,
}

impl Pending {
    /// A queue item charged to `budget`, or `None` if the budget can't even
    /// cover this delivery's overhead.
    pub(crate) fn new(
        delivery: Delivery,
        message_size: usize,
        message_charge: &Arc<Charge>,
        budget: &Arc<Budget>,
    ) -> Option<Self> {
        let overhead = delivery_overhead(&delivery);
        let own = Charge::try_take(budget, overhead)?;
        Some(Self {
            delivery,
            message_size,
            cost: message_size.saturating_add(overhead),
            _message: Arc::clone(message_charge),
            _overhead: own,
        })
    }
}

/// Everything the broker keeps about one client id.
#[derive(Debug)]
pub struct StoredSession {
    /// The client's subscription filters (full filter, `$share/...` included),
    /// to enforce the per-client cap and to remove its tree entries without
    /// scanning the tree.
    pub(crate) filters: HashSet<TopicFilter>,
    /// Session Expiry Interval granted at the last connect, in seconds.
    /// 0 = the session ends with its connection.
    pub(crate) expiry_secs: u32,
    /// QoS 1/2 handshakes saved at the last disconnect (spec 4.1).
    pub(crate) state: ConnectionState,
    /// Budget charges for the messages in `state` (in-flight deliveries
    /// saved while the client is offline). Before, these weren't counted
    /// anywhere: 50 offline sessions held 330 MB (audit finding C2). Dropped
    /// (bytes given back) when the state goes back to a connection.
    pub(crate) state_charges: Vec<Charge>,
    /// QoS 1/2 deliveries waiting: while offline, or while online with a
    /// full outbox. Oldest first, so the order of messages is kept.
    pub(crate) queue: VecDeque<Pending>,
    queue_bytes: usize,
    /// Who created the session (ADR-039, ADR-059). Only the same user may
    /// resume, take over or wipe it; deliveries from its queue are checked
    /// against this principal's permissions.
    pub(crate) owner: Principal,
}

impl StoredSession {
    pub(crate) fn new(expiry_secs: u32, owner: Principal) -> Self {
        Self {
            owner,
            filters: HashSet::new(),
            expiry_secs,
            state: ConnectionState::default(),
            state_charges: Vec::new(),
            queue: VecDeque::new(),
            queue_bytes: 0,
        }
    }

    /// Appends to the queue, within `limits` (count and bytes; one item
    /// always fits an empty queue, as in an outbox). Full: the *new* item is
    /// refused (ADR-031: drop newest, so the client gets an unbroken prefix
    /// of the stream).
    pub(crate) fn push(&mut self, item: Pending, limits: OutboxLimits) -> Result<(), Full> {
        let over_count = self.queue.len() >= limits.max_messages;
        let over_bytes =
            !self.queue.is_empty() && self.queue_bytes.saturating_add(item.cost) > limits.max_bytes;
        if over_count || over_bytes {
            return Err(Full);
        }
        self.queue_bytes = self.queue_bytes.saturating_add(item.cost);
        self.queue.push_back(item);
        Ok(())
    }

    /// Puts an item back at the *front* of the queue (deliveries a
    /// connection took but never sent go out first when it comes back).
    /// Same limits as [`push`](Self::push).
    pub(crate) fn push_front(&mut self, item: Pending, limits: OutboxLimits) -> Result<(), Full> {
        let over_count = self.queue.len() >= limits.max_messages;
        let over_bytes =
            !self.queue.is_empty() && self.queue_bytes.saturating_add(item.cost) > limits.max_bytes;
        if over_count || over_bytes {
            return Err(Full);
        }
        self.queue_bytes = self.queue_bytes.saturating_add(item.cost);
        self.queue.push_front(item);
        Ok(())
    }

    /// Removes and returns the oldest queued item.
    pub(crate) fn pop(&mut self) -> Option<Pending> {
        let item = self.queue.pop_front()?;
        self.queue_bytes = self.queue_bytes.saturating_sub(item.cost);
        Some(item)
    }

    /// Number of queued deliveries.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Bytes of queued deliveries (messages plus overhead).
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queue_bytes
    }
}

/// Storage for sessions, keyed by client id.
///
/// `Send`: it lives inside the router task, which tokio may move between
/// threads.
pub trait SessionStore: Send {
    /// The session of `client`, if any.
    fn get(&self, client: &ClientId) -> Option<&StoredSession>;
    /// The session of `client`, for changes.
    fn get_mut(&mut self, client: &ClientId) -> Option<&mut StoredSession>;
    /// Stores (or replaces) the session of `client`.
    fn insert(&mut self, client: ClientId, session: StoredSession);
    /// Removes and returns the session of `client`.
    fn remove(&mut self, client: &ClientId) -> Option<StoredSession>;
    /// Number of sessions (online and offline).
    fn len(&self) -> usize;
    /// True if there are no sessions.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Sessions in memory (a `HashMap`).
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: HashMap<ClientId, StoredSession>,
}

impl MemorySessionStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionStore for MemorySessionStore {
    fn get(&self, client: &ClientId) -> Option<&StoredSession> {
        self.sessions.get(client)
    }

    fn get_mut(&mut self, client: &ClientId) -> Option<&mut StoredSession> {
        self.sessions.get_mut(client)
    }

    fn insert(&mut self, client: ClientId, session: StoredSession) {
        self.sessions.insert(client, session);
    }

    fn remove(&mut self, client: &ClientId) -> Option<StoredSession> {
        self.sessions.remove(client)
    }

    fn len(&self) -> usize {
        self.sessions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Message, MessageProperties};
    use bytes::Bytes;
    use kestrel_codec::QoS;
    use kestrel_topic::TopicName;

    fn pending(budget: &Arc<Budget>, payload: usize) -> Pending {
        let message = Message {
            topic: TopicName::parse("t").unwrap(),
            payload: Bytes::from(vec![0u8; payload]),
            qos: QoS::AtLeastOnce,
            retain: false,
            properties: MessageProperties::default(),
            origin: None,
            published_at: tokio::time::Instant::now(),
        };
        let size = message.size();
        let charge = Charge::try_new(budget, size).unwrap();
        let delivery = Delivery {
            message: Arc::new(message),
            qos: QoS::AtLeastOnce,
            retain: false,
            subscription_identifiers: vec![],
        };
        Pending::new(delivery, size, &charge, budget).unwrap()
    }

    #[test]
    fn queue_limits_drop_the_newest() {
        let budget = Budget::new(usize::MAX);
        let mut s = StoredSession::new(60, Principal::default());
        let limits = OutboxLimits {
            max_messages: 2,
            max_bytes: usize::MAX,
        };
        assert!(s.push(pending(&budget, 1), limits).is_ok());
        assert!(s.push(pending(&budget, 2), limits).is_ok());
        assert_eq!(s.push(pending(&budget, 3), limits), Err(Full));
        assert_eq!(
            s.pop().unwrap().delivery.message.payload.len(),
            1,
            "oldest first"
        );
        assert_eq!(s.queued(), 1);
    }

    #[test]
    fn queue_bytes_and_budget_are_released_on_pop() {
        let budget = Budget::new(usize::MAX);
        let mut s = StoredSession::new(60, Principal::default());
        let limits = OutboxLimits {
            max_messages: 100,
            max_bytes: 5000,
        };
        assert!(
            s.push(pending(&budget, 4000), limits).is_ok(),
            "one always fits"
        );
        assert_eq!(s.push(pending(&budget, 4000), limits), Err(Full), "bytes");
        assert!(budget.used() > 4000);
        drop(s.pop());
        assert_eq!(s.queued_bytes(), 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn memory_store_basics() {
        let mut store = MemorySessionStore::new();
        let id: ClientId = "c".into();
        assert!(store.is_empty());
        store.insert(
            Arc::clone(&id),
            StoredSession::new(10, Principal::default()),
        );
        assert_eq!(store.get(&id).map(|s| s.expiry_secs), Some(10));
        store.get_mut(&id).unwrap().expiry_secs = 20;
        assert_eq!(store.remove(&id).map(|s| s.expiry_secs), Some(20));
        assert_eq!(store.len(), 0);
    }
}
