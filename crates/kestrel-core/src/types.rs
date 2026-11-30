//! Data that travels between connections and the router.
//!
//! **Contract (docs/10-phase-3-plan.md §3):** the fields and variants here are
//! shared by both Phase 3 writers. Change them only by agreement.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use kestrel_codec::{PacketId, QoS, SubscriptionOptions};
use kestrel_topic::{TopicFilter, TopicName};
use tokio::time::Instant;

use crate::auth::Principal;
use crate::outbox::OutboxReceiver;

/// A client identifier. `Arc<str>`: cloning copies a pointer, not the string,
/// so the router can store it in many places cheaply.
pub type ClientId = Arc<str>;

/// Identifies one TCP connection, unique for the life of the process.
///
/// Needed because a [`ClientId`] can move between connections: during a
/// takeover, the old and the new connection have the same client id, and the
/// router must tell them apart (e.g. ignore the old one's late `disconnect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionId(u64);

impl ConnectionId {
    /// A fresh id. Never repeats within the process.
    #[must_use]
    #[allow(
        clippy::new_without_default,
        reason = "a Default that returns a different value each call would surprise"
    )]
    pub fn new() -> Self {
        // `Relaxed`: we only need each number to be handed out once, not any
        // ordering with other memory operations.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The raw number, for logs.
    #[must_use]
    pub fn get(self) -> u64 {
        self.0
    }
}

/// An application message, as published.
///
/// Delivered to subscribers as `Arc<Message>`: fan-out to N subscribers
/// clones a pointer N times, never the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Where it was published.
    pub topic: TopicName,
    /// The body. Must be its *own* allocation (copied once at publish time),
    /// so a queued message doesn't keep the publisher's whole read buffer
    /// alive (ADR-020).
    pub payload: Bytes,
    /// QoS it was published with (deliveries use the minimum of this and the
    /// subscription's maximum; in Phase 3 subscriptions are granted QoS 0).
    pub qos: QoS,
    /// RETAIN flag as published.
    pub retain: bool,
    /// Properties that are forwarded to subscribers unchanged.
    pub properties: MessageProperties,
    /// Who published it (for No Local). `None` for messages the broker itself
    /// creates (e.g. `$SYS`, Phase 7).
    pub origin: Option<ClientId>,
    /// When the broker received it. Message Expiry Interval counts from here:
    /// queued messages past it are dropped, and deliveries carry the
    /// *remaining* interval (spec 3.3.2.3.3). `tokio::time::Instant`, so
    /// tests can fast-forward the clock.
    pub published_at: Instant,
}

/// PUBLISH properties the broker forwards to subscribers (spec 3.3.2.3).
///
/// Topic Alias and Subscription Identifiers are *not* here: they are
/// per-connection and per-subscriber, set on [`Delivery`] / by the connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageProperties {
    /// true = the payload is UTF-8.
    pub payload_format_utf8: Option<bool>,
    /// Seconds the message stays valid, counted from publication.
    pub message_expiry_interval: Option<u32>,
    /// MIME type of the payload.
    pub content_type: Option<String>,
    /// Request/response: where to reply.
    pub response_topic: Option<TopicName>,
    /// Request/response: data to match a reply.
    pub correlation_data: Option<Bytes>,
    /// Application-defined name/value pairs, in order.
    pub user_properties: Vec<(String, String)>,
}

impl Message {
    /// Approximate memory this message holds, for outbox and retained-store
    /// byte budgets. Counts the variable-size parts; a rough constant covers
    /// the struct itself.
    #[must_use]
    pub fn size(&self) -> usize {
        let props = &self.properties;
        let user: usize = props
            .user_properties
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .fold(0, usize::saturating_add);
        [
            size_of::<Self>(),
            self.topic.as_str().len(),
            self.payload.len(),
            props.content_type.as_ref().map_or(0, String::len),
            props
                .response_topic
                .as_ref()
                .map_or(0, |t| t.as_str().len()),
            props.correlation_data.as_ref().map_or(0, Bytes::len),
            user,
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }
}

/// A Will: published by the router when the client goes away abnormally
/// (or with DISCONNECT `0x04`), after `delay_secs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Will {
    /// The message to publish (topic, payload, QoS, retain, properties).
    pub message: Message,
    /// Will Delay Interval in seconds (0 = publish immediately).
    pub delay_secs: u32,
}

/// One filter of a SUBSCRIBE, with its options and the packet's
/// Subscription Identifier (if any).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionRequest {
    /// The filter, already validated (wildcards, `$share/` syntax).
    pub filter: TopicFilter,
    /// Max QoS, No Local, Retain As Published, Retain Handling.
    pub options: SubscriptionOptions,
    /// Subscription Identifier from the SUBSCRIBE, echoed on deliveries.
    pub identifier: Option<u32>,
}

/// The router's answer for one filter of a SUBSCRIBE (same order as the
/// request). The connection maps it to a SUBACK reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscribeOutcome {
    /// Subscribed; deliveries use at most this QoS.
    Granted(QoS),
    /// Per-client subscription limit reached (SUBACK `0x97` Quota exceeded).
    QuotaExceeded,
    /// The ACL doesn't allow this filter (SUBACK `0x87` Not authorized).
    /// Phase 6 contract (ADR-059): returned by the router (Writer A).
    NotAuthorized,
    /// `$share/...` filter not supported (SUBACK `0x9E`). Since Phase 4 the
    /// router supports shared subscriptions and no longer returns this; the
    /// variant stays for compatibility.
    SharedNotSupported,
}

/// A message on its way to one subscriber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The shared message.
    pub message: Arc<Message>,
    /// QoS to deliver with: the minimum of the published QoS and the
    /// subscription's granted QoS (the highest granted QoS when several of
    /// the client's subscriptions match, spec 3.3.4).
    pub qos: QoS,
    /// RETAIN flag as delivered: the published flag if Retain As Published,
    /// `true` for retained messages sent because of a new subscription,
    /// otherwise `false` (spec 3.3.1.3).
    pub retain: bool,
    /// Subscription Identifiers of every matching subscription of this client.
    pub subscription_identifiers: Vec<u32>,
}

/// What the router sends to a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    /// Send this message to the client.
    Deliver(Delivery),
    /// Close the connection with this reason.
    Disconnect(DisconnectReason),
}

// --- Phase 4 contract: sessions (docs/11-phase-4-plan.md §4) ---------------

/// What a connecting client asks for (from CONNECT), after the connection
/// has applied its limits.
///
/// Phase 6 (ADR-059): no longer `Copy`, because it carries the
/// authenticated [`Principal`] (two `Arc`s); use `.clone()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRequest {
    /// CONNECT Clean Start: discard any stored session first.
    pub clean_start: bool,
    /// Session Expiry Interval the broker **granted** (seconds; 0 = the
    /// session ends with the connection; `u32::MAX` = never, capped by the
    /// router's config).
    pub expiry_secs: u32,
    /// Who the client authenticated as (Phase 6, Writer B fills it in).
    /// The router records it as the session's owner and on everything the
    /// connection publishes and subscribes (ADR-044).
    pub principal: Principal,
}

impl Default for SessionRequest {
    /// Clean start, no session kept, anonymous: the Phase 3 behaviour.
    fn default() -> Self {
        Self {
            clean_start: true,
            expiry_secs: 0,
            principal: Principal::default(),
        }
    }
}

/// The router's answer to a connect.
#[derive(Debug)]
pub struct Connected {
    /// Deliveries for this connection.
    pub outbox: OutboxReceiver,
    /// A stored session was resumed (CONNACK Session Present = 1).
    pub session_present: bool,
    /// QoS 1/2 state saved when the session's previous connection ended
    /// (empty for a new session). The connection resends these first
    /// (spec 4.4): PUBLISH with DUP = 1, or PUBREL.
    pub resumed: ConnectionState,
    /// Session Expiry Interval the router actually granted (seconds). It can
    /// be lower than requested: capped by `RouterConfig::max_session_expiry_secs`,
    /// or 0 when the broker already holds `max_persistent_sessions` and this
    /// client had none (ADR-031). The connection must announce this value in
    /// CONNACK (Session Expiry Interval property) when it differs from the
    /// client's request.
    pub granted_expiry_secs: u32,
}

/// Per-session QoS 1/2 state that must survive a reconnect (spec 4.1). The
/// connection owns it while connected, hands it to the router on
/// disconnect, and gets it back on resume.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionState {
    /// Deliveries sent to the client and not fully acknowledged yet, in the
    /// order they were sent.
    pub outbound: Vec<Inflight>,
    /// Packet ids of QoS 2 `PUBLISH` packets received from the client and
    /// acknowledged with PUBREC, waiting for the client's PUBREL. A
    /// re-sent PUBLISH with one of these ids must not be routed again
    /// (exactly once).
    pub inbound_awaiting_pubrel: Vec<PacketId>,
    /// QoS 1/2 deliveries the connection took from its outbox but never
    /// sent (a delivery parked while the window was full, and whatever was
    /// still queued in the outbox when the connection ended), oldest first.
    /// They have no packet id yet: the router puts them back at the *front*
    /// of the session queue, so nothing is lost and the order is kept
    /// (audit findings C3, C8).
    pub unsent: Vec<Delivery>,
    /// Session Expiry Interval the client set in its DISCONNECT, if any
    /// (spec 3.14.2.2.2). It replaces the one from CONNECT; 0 ends the
    /// session now (audit finding C9).
    pub session_expiry: Option<u32>,
}

/// One outbound QoS 1/2 delivery in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inflight {
    /// The packet id it was sent with.
    pub packet_id: PacketId,
    /// How far the handshake got.
    pub stage: InflightStage,
}

/// Where an outbound QoS 1/2 handshake stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflightStage {
    /// QoS 1 PUBLISH sent, waiting for PUBACK.
    AwaitPubAck(Delivery),
    /// QoS 2 PUBLISH sent, waiting for PUBREC.
    AwaitPubRec(Delivery),
    /// QoS 2: PUBREC received, PUBREL sent, waiting for PUBCOMP. The
    /// message itself is no longer needed.
    AwaitPubComp,
}

/// Why the router closes a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    /// Another connection connected with the same client id (`0x8E`).
    SessionTakenOver,
    /// The client doesn't read fast enough: its QoS 1/2 messages filled its
    /// outbox and its session queue (`0x97` Quota exceeded, ADR-032).
    QuotaExceeded,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_ids_are_unique() {
        let a = ConnectionId::new();
        let b = ConnectionId::new();
        assert_ne!(a, b);
        assert!(b.get() > a.get());
    }

    #[test]
    fn size_counts_payload_and_properties() {
        let small = Message {
            topic: TopicName::parse("t").unwrap(),
            payload: Bytes::new(),
            qos: QoS::AtMostOnce,
            retain: false,
            properties: MessageProperties::default(),
            origin: None,
            published_at: tokio::time::Instant::now(),
        };
        let mut big = small.clone();
        big.payload = Bytes::from(vec![0u8; 1000]);
        big.properties.user_properties = vec![("k".into(), "v".repeat(100))];
        assert_eq!(big.size() - small.size(), 1000 + 1 + 100);
    }
}
