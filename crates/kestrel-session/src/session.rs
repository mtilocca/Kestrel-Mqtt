//! What to do with each packet after the client is connected.
//!
//! This is plain, synchronous code: a packet goes in, an [`Action`] comes out.
//! No sockets, no timers, no `async`. The connection task (`connection.rs`)
//! does the I/O and asks this module what to do. Same idea as the codec
//! (sans-I/O): the protocol rules can be tested without a network (ADR-017).
//!
//! **Routing (Phase 3, ADR-024).** The router is async (`RouterHandle`), and
//! this module isn't. So for SUBSCRIBE, UNSUBSCRIBE and PUBLISH the session
//! doesn't answer directly: it returns an action that says *"ask the router
//! this"*. The connection asks, then builds the reply from the router's answer
//! with [`suback`] / [`unsuback`]:
//!
//! | Client sends | Action | Reply |
//! |---|---|---|
//! | SUBSCRIBE | [`Action::Subscribe`] → `router.subscribe` | SUBACK from the outcomes |
//! | UNSUBSCRIBE | [`Action::Unsubscribe`] → `router.unsubscribe` | UNSUBACK `0x00` / `0x11` |
//! | PUBLISH QoS 0 | [`Action::Publish`] → `router.publish` | none |
//! | PUBLISH QoS 1 | [`Action::Publish`] | PUBACK Success |
//! | PUBLISH QoS 2 | [`Action::Publish`] (first copy only) | PUBREC Success, then PUBCOMP |
//!
//! **Per-packet limits** (ADR-020): more than `max_user_properties` User
//! Properties, or more than `max_topic_filters` filters in one SUBSCRIBE /
//! UNSUBSCRIBE, gets DISCONNECT `0x95` Packet too large.
//!
//! **Phase 4 (ADR-035, ADR-036).** The session also owns:
//! * the outbound QoS 1/2 window ([`Outflight`]): [`Session::deliver`] turns
//!   a router delivery into a PUBLISH (with a packet id for QoS 1/2), and the
//!   client's PUBACK / PUBREC / PUBCOMP advance it;
//! * the inbound QoS 2 ids waiting for PUBREL (exactly once);
//! * inbound topic aliases (client → server);
//!
//! and hands all of it back as a [`ConnectionState`] when the connection
//! ends, so a resumed session continues where it stopped.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use kestrel_codec::{
    Packet, PacketId, Publish, PublishAck, PublishProperties, QoS, ReasonCode, SubscribeAck,
};
use kestrel_core::{
    Action as AclAction, Authorizer, ClientId, ConnectionState, Delivery, Message,
    MessageProperties, Principal, SubscribeOutcome, SubscriptionRequest,
};
use kestrel_topic::{TopicFilter, TopicName};
use tokio::time::Instant;

use crate::config::ConnectionConfig;
use crate::inflight::{AckOutcome, NoRoom, Outflight, Resend};

/// What the connection task should do after a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived return value; boxing would allocate on every packet"
)]
pub(crate) enum Action {
    /// Nothing to send.
    None,
    /// Send this packet back.
    Reply(Packet),
    /// Send DISCONNECT with this reason, then close.
    Disconnect(ReasonCode),
    /// The client said goodbye (DISCONNECT with this reason); close.
    ClientDisconnected(ReasonCode),
    /// Ask the router for these subscriptions, then reply with
    /// [`suback`]`(packet_id, &refused, outcomes)`. `requests` holds only the
    /// filters within the topic limits; `refused` has one entry per filter of
    /// the packet, `true` for those refused here (SUBACK 0x8F).
    Subscribe {
        packet_id: PacketId,
        requests: Vec<SubscriptionRequest>,
        refused: Vec<bool>,
    },
    /// Ask the router to remove these, then reply with
    /// [`unsuback`]`(packet_id, &refused, existed)`. Same split as `Subscribe`.
    Unsubscribe {
        packet_id: PacketId,
        filters: Vec<TopicFilter>,
        refused: Vec<bool>,
    },
    /// Hand this message to the router, then send `ack` (PUBACK / PUBREC) if
    /// there is one.
    Publish {
        message: Message,
        ack: Option<Packet>,
    },
}

/// State of one connected client.
#[derive(Debug)]
pub(crate) struct Session {
    /// This client's id: the `origin` of everything it publishes (No Local).
    client_id: ClientId,
    /// Receive Maximum we announced in CONNACK.
    receive_maximum: usize,
    /// Per-packet limits (ADR-020).
    max_user_properties: usize,
    max_topic_filters: usize,
    /// Topic length / depth limits (ADR-028).
    limits: TopicLimits,
    /// QoS 2 messages we answered with PUBREC, waiting for the client's
    /// PUBREL. Bounded by `receive_maximum`: a client can't make it grow.
    awaiting_pubrel: HashSet<PacketId>,
    /// Outbound QoS 1/2 messages waiting for the client's acknowledgement.
    outflight: Outflight,
    /// Inbound topic aliases: alias → topic. At most `alias_max` entries.
    aliases: BTreeMap<u16, TopicName>,
    /// Topic Alias Maximum we announced in CONNACK (0 = none allowed).
    alias_max: u16,
    /// Session Expiry Interval granted in CONNACK. If 0, a DISCONNECT may not
    /// raise it [MQTT-3.14.2-2].
    granted_expiry: u32,
    /// Session Expiry Interval from the client's DISCONNECT, if it set one
    /// (spec 3.14.2.2.2): handed to the router, which applies it (C9).
    disconnect_expiry: Option<u32>,
    /// Re-sends of a resumed session that don't fit the client's current
    /// Receive Maximum (it may have lowered it since). Sent one by one as
    /// acknowledgements make room ([`Session::next_deferred_resend`]).
    deferred_resend: VecDeque<(PacketId, Packet)>,
    /// Who this client is (ADR-059): PUBLISH is checked against it.
    principal: Principal,
    /// The ACL shared with the router (`ConnectionConfig::authorizer`).
    authorizer: Arc<dyn Authorizer>,
    /// The topic of the last PUBLISH refused by the ACL, for the
    /// connection's denial log ([`Session::take_denied_publish`]).
    denied_publish: Option<TopicName>,
}

/// An outbound window of `window` messages with the configured byte limits.
fn outflight(config: &ConnectionConfig, window: usize) -> Outflight {
    Outflight::new(window)
        .with_byte_limits(config.max_inflight_bytes, config.inflight_budget.clone())
}

/// What [`Session::deliver`] decided.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived return value; boxing would allocate on every delivery"
)]
pub(crate) enum Delivered {
    /// Send this PUBLISH (with its packet id for QoS 1/2).
    Send(Packet, Option<PacketId>),
    /// The message expired while queued: don't send it.
    Expired,
    /// No room in the in-flight byte limits now: keep it and try later.
    NoRoom,
}

impl Session {
    pub(crate) fn new(config: &ConnectionConfig, client_id: ClientId) -> Self {
        Self {
            client_id: client_id.clone(),
            receive_maximum: usize::from(config.receive_maximum.get()),
            max_user_properties: config.max_user_properties,
            max_topic_filters: config.max_topic_filters,
            limits: TopicLimits::from(config),
            awaiting_pubrel: HashSet::new(),
            outflight: outflight(config, usize::from(config.max_outbound_inflight.get())),
            aliases: BTreeMap::new(),
            alias_max: config.topic_alias_maximum,
            granted_expiry: 0,
            disconnect_expiry: None,
            deferred_resend: VecDeque::new(),
            principal: Principal::anonymous(client_id),
            authorizer: Arc::clone(&config.authorizer),
            denied_publish: None,
        }
    }

    /// The authenticated principal.
    pub(crate) fn principal(&self) -> &Principal {
        &self.principal
    }

    /// The topic of a PUBLISH just refused by the ACL, if any (taken once).
    pub(crate) fn take_denied_publish(&mut self) -> Option<TopicName> {
        self.denied_publish.take()
    }

    /// Records the authenticated principal (ADR-064).
    pub(crate) fn with_principal(mut self, principal: Principal) -> Self {
        self.principal = principal;
        self
    }

    /// Caps the outbound window by the client's Receive Maximum (CONNECT;
    /// absent = 65,535): the smaller of ours and theirs applies.
    pub(crate) fn with_client_receive_maximum(
        mut self,
        config: &ConnectionConfig,
        client: Option<u16>,
    ) -> Self {
        let ours = config.max_outbound_inflight.get();
        let window = client.map_or(ours, |theirs| theirs.min(ours));
        self.outflight = outflight(config, usize::from(window));
        self
    }

    /// Records the Session Expiry Interval granted in CONNACK.
    pub(crate) fn with_session_expiry(mut self, granted: u32) -> Self {
        self.granted_expiry = granted;
        self
    }

    /// Restores a resumed session's QoS 1/2 state and returns the packets to
    /// re-send first, in order (spec 4.4): PUBLISH with DUP = 1 and the same
    /// packet id, or PUBREL. An expired message is still re-sent (its
    /// delivery had started; spec 3.3.2.3.3), with the smallest expiry, 1 s.
    pub(crate) fn resume(&mut self, state: ConnectionState, now: Instant) -> Vec<Packet> {
        self.awaiting_pubrel
            .extend(state.inbound_awaiting_pubrel.iter().copied());
        let mut packets: Vec<(PacketId, Packet)> = self
            .outflight
            .resume(state.outbound)
            .into_iter()
            .map(|resend| match resend {
                Resend::Publish {
                    delivery,
                    packet_id,
                } => (
                    packet_id,
                    publish_packet(&delivery, Some(packet_id), true, now, true),
                ),
                Resend::PubRel(id) => (id, Packet::PubRel(PublishAck::new(id))),
            })
            .collect();
        // Spec 4.9: never more than the client's Receive Maximum unacknowledged
        // at once, re-sends included. The client may have lowered it since the
        // state was saved: the excess waits (in order) until acks make room.
        let window = self.outflight.window();
        if packets.len() > window {
            self.deferred_resend.extend(packets.drain(window..));
        }
        packets.into_iter().map(|(_, packet)| packet).collect()
    }

    /// The next deferred re-send, if the window has room for it now. Entries
    /// the client acknowledged in the meantime (it knew their ids from its
    /// previous connection) are skipped.
    pub(crate) fn next_deferred_resend(&mut self) -> Option<Packet> {
        while let Some((id, _)) = self.deferred_resend.front() {
            if self.outflight.contains(*id) {
                break;
            }
            self.deferred_resend.pop_front();
        }
        let waiting = self.deferred_resend.len();
        let sent = self.outflight.len().saturating_sub(waiting);
        if waiting > 0 && sent < self.outflight.window() {
            self.deferred_resend.pop_front().map(|(_, packet)| packet)
        } else {
            None
        }
    }

    /// Room in the outbound QoS 1/2 window?
    pub(crate) fn outbound_has_room(&self) -> bool {
        self.outflight.has_room()
    }

    /// Outbound QoS 1/2 messages in flight.
    pub(crate) fn outbound_in_flight(&self) -> usize {
        self.outflight.len()
    }

    /// Turns a router delivery into the PUBLISH to send. For QoS 1/2 it
    /// starts tracking it (call only when [`outbound_has_room`]) and returns
    /// its packet id too. Expired while queued (Message Expiry Interval,
    /// spec 3.3.2.3.3): don't send it. Over the in-flight byte limits
    /// (ADR-041): nothing started, try again later.
    ///
    /// [`outbound_has_room`]: Self::outbound_has_room
    pub(crate) fn deliver(&mut self, delivery: &Delivery, now: Instant) -> Delivered {
        if expired(&delivery.message, now) {
            return Delivered::Expired;
        }
        match self.outflight.start(delivery) {
            Ok(packet_id) => Delivered::Send(
                publish_packet(delivery, packet_id, false, now, false),
                packet_id,
            ),
            Err(NoRoom) => Delivered::NoRoom,
        }
    }

    /// Stops tracking a QoS 1/2 delivery that was never sent: it was over the
    /// client's Maximum Packet Size, which the spec says to treat as
    /// delivered [MQTT-3.1.2-25].
    pub(crate) fn forget(&mut self, packet_id: PacketId) {
        self.outflight.forget(packet_id);
    }

    /// The QoS 1/2 state to hand the router when the connection ends:
    /// exactly what is in flight (never more than the window), and the
    /// DISCONNECT's Session Expiry if any. Deliveries not sent yet go back
    /// separately, as `ConnectionState::unsent` (they get no packet id: the
    /// old way grew the in-flight state on every reconnect, audit C8).
    pub(crate) fn into_state(self) -> ConnectionState {
        let mut inbound: Vec<PacketId> = self.awaiting_pubrel.into_iter().collect();
        inbound.sort_unstable();
        ConnectionState {
            outbound: self.outflight.into_state(),
            inbound_awaiting_pubrel: inbound,
            unsent: Vec::new(),
            session_expiry: self.disconnect_expiry,
        }
    }

    /// Decides what to do with one packet from the client.
    #[allow(
        clippy::match_same_arms,
        reason = "the explicit list documents which packets break the protocol; \
                  `_` separately covers packet types added to the codec later"
    )]
    pub(crate) fn handle(&mut self, packet: Packet) -> Action {
        if user_property_count(&packet) > self.max_user_properties
            || topic_filter_count(&packet) > self.max_topic_filters
        {
            return Action::Disconnect(ReasonCode::PacketTooLarge);
        }
        match packet {
            Packet::PingReq => Action::Reply(Packet::PingResp),
            Packet::Publish(publish) => self.publish(publish),
            Packet::PubRel(ack) => {
                // `HashSet::remove` returns true if the id was there.
                let reason = if self.awaiting_pubrel.remove(&ack.packet_id) {
                    ReasonCode::Success
                } else {
                    ReasonCode::PacketIdentifierNotFound
                };
                Action::Reply(Packet::PubComp(ack_with(ack.packet_id, reason)))
            }
            // Acknowledgements of our QoS 1/2 deliveries (see `inflight`).
            Packet::PubAck(ack) => {
                self.outflight.on_puback(ack.packet_id);
                Action::None
            }
            Packet::PubRec(ack) => match self.outflight.on_pubrec(ack.packet_id, ack.reason_code) {
                AckOutcome::Done => Action::None,
                AckOutcome::PubRel(pubrel) => Action::Reply(Packet::PubRel(pubrel)),
            },
            Packet::PubComp(ack) => {
                self.outflight.on_pubcomp(ack.packet_id);
                Action::None
            }
            Packet::Subscribe(subscribe) => {
                // One Subscription Identifier per SUBSCRIBE, shared by all its
                // filters (spec 3.8.2.1.2); the router echoes it on deliveries.
                let identifier = subscribe.properties.subscription_identifier;
                let mut refused = Vec::with_capacity(subscribe.subscriptions.len());
                let mut requests = Vec::with_capacity(subscribe.subscriptions.len());
                for s in subscribe.subscriptions {
                    let ok = self.limits.allow_filter(&s.filter);
                    refused.push(!ok);
                    if ok {
                        requests.push(SubscriptionRequest {
                            filter: s.filter,
                            options: s.options,
                            identifier,
                        });
                    }
                }
                Action::Subscribe {
                    packet_id: subscribe.packet_id,
                    requests,
                    refused,
                }
            }
            Packet::Unsubscribe(unsubscribe) => {
                let refused: Vec<bool> = unsubscribe
                    .filters
                    .iter()
                    .map(|f| !self.limits.allow_filter(f))
                    .collect();
                let filters = unsubscribe
                    .filters
                    .into_iter()
                    .filter(|f| self.limits.allow_filter(f))
                    .collect();
                Action::Unsubscribe {
                    packet_id: unsubscribe.packet_id,
                    filters,
                    refused,
                }
            }
            Packet::Disconnect(disconnect) => {
                // [MQTT-3.14.2-2]: if CONNECT's Session Expiry was 0, the
                // client may not set a non-zero one on DISCONNECT.
                if self.granted_expiry == 0
                    && disconnect
                        .properties
                        .session_expiry_interval
                        .is_some_and(|e| e > 0)
                {
                    return Action::Disconnect(ReasonCode::ProtocolError);
                }
                self.disconnect_expiry = disconnect.properties.session_expiry_interval;
                Action::ClientDisconnected(disconnect.reason_code)
            }
            // Packets only a server may send, a second CONNECT
            // [MQTT-3.1.0-2], or AUTH (only valid during an extended
            // authentication exchange, which we never start before v1.0):
            // the client broke the protocol.
            Packet::Connect(_)
            | Packet::Auth(_)
            | Packet::ConnAck(_)
            | Packet::SubAck(_)
            | Packet::UnsubAck(_)
            | Packet::PingResp => Action::Disconnect(ReasonCode::ProtocolError),
            // `Packet` is `#[non_exhaustive]`: the compiler makes code outside
            // kestrel-codec handle "a packet type added later". Refusing it is
            // the safe default.
            _ => Action::Disconnect(ReasonCode::ProtocolError),
        }
    }

    /// Takes the `Publish` by value: its topic, properties and payload move
    /// into the [`Message`] without cloning the strings.
    fn publish(&mut self, mut publish: Publish) -> Action {
        // [MQTT-3.3.4-6]: a PUBLISH from a client MUST NOT carry Subscription
        // Identifiers; only the server adds them, on delivery.
        if !publish.properties.subscription_identifiers.is_empty() {
            return Action::Disconnect(ReasonCode::ProtocolError);
        }
        // Topic aliases (spec 3.3.2.3.4): a number standing for a topic, per
        // connection, to save bytes. A PUBLISH with topic + alias defines (or
        // redefines) the alias; one with an empty topic + alias uses it.
        let alias = publish.properties.topic_alias.take();
        let topic = match (publish.topic.take(), alias) {
            // 0 is never valid, and nothing above the Topic Alias Maximum we
            // announced (0 = aliases not allowed) [MQTT-3.3.2-8, -9].
            (_, Some(a)) if a == 0 || a > self.alias_max => {
                return Action::Disconnect(ReasonCode::TopicAliasInvalid);
            }
            (Some(topic), _) => topic,
            (None, Some(a)) => match self.aliases.get(&a) {
                Some(topic) => topic.clone(),
                // Using an alias that was never defined: Protocol Error
                // (spec 3.3.2.3.4).
                None => return Action::Disconnect(ReasonCode::ProtocolError),
            },
            // No topic and no alias: the codec already refuses this.
            (None, None) => return Action::Disconnect(ReasonCode::ProtocolError),
        };
        // Topic limits (ADR-028): the router may store this topic (retained)
        // and walks it level by level. DISCONNECT rather than a 0x90 PUBACK:
        // QoS 0 has no ack to carry the refusal, and a client sending
        // kilobyte-long topics is misbehaving, not making a mistake.
        let response_ok = publish
            .properties
            .response_topic
            .as_ref()
            .is_none_or(|t| self.limits.allow_name(t));
        if !self.limits.allow_name(&topic) || !response_ok {
            return Action::Disconnect(ReasonCode::TopicNameInvalid);
        }
        // Define the alias only now that the topic passed the limits. Aliases
        // are 1..=alias_max, so the map holds at most `alias_max` topics.
        if let Some(a) = alias {
            self.aliases.insert(a, topic.clone());
        }

        // Authorisation (ADR-044, ADR-059), on the real topic: after alias
        // resolution, so an alias can't hide a forbidden topic. QoS 1/2 get
        // a PUBACK / PUBREC 0x87 (for QoS 2 the exchange ends there: the id
        // isn't kept waiting for a PUBREL). QoS 0 has no ack: dropped
        // silently, like the spec allows; the client isn't told which topics
        // exist or are guarded.
        if !self
            .authorizer
            .authorize(&self.principal, AclAction::Publish, topic.as_str())
        {
            self.denied_publish = Some(topic);
            return match (publish.qos, publish.packet_id) {
                (QoS::AtLeastOnce, Some(id)) => {
                    Action::Reply(Packet::PubAck(ack_with(id, ReasonCode::NotAuthorized)))
                }
                (QoS::ExactlyOnce, Some(id)) => {
                    Action::Reply(Packet::PubRec(ack_with(id, ReasonCode::NotAuthorized)))
                }
                _ => Action::None,
            };
        }

        // Payload Format Indicator = 1 promises UTF-8 text. We check it
        // (spec 3.3.2.3.2 allows refusing): QoS 1/2 get a PUBACK / PUBREC with
        // 0x99 Payload format invalid (the message is not routed); QoS 0 has
        // no ack to carry the refusal, so DISCONNECT 0x99.
        if publish.properties.payload_format_indicator == Some(true)
            && core::str::from_utf8(&publish.payload).is_err()
        {
            return match (publish.qos, publish.packet_id) {
                (QoS::AtLeastOnce, Some(id)) => Action::Reply(Packet::PubAck(ack_with(
                    id,
                    ReasonCode::PayloadFormatInvalid,
                ))),
                (QoS::ExactlyOnce, Some(id)) => Action::Reply(Packet::PubRec(ack_with(
                    id,
                    ReasonCode::PayloadFormatInvalid,
                ))),
                _ => Action::Disconnect(ReasonCode::PayloadFormatInvalid),
            };
        }

        let ack = match (publish.qos, publish.packet_id) {
            (QoS::AtMostOnce, _) => None,
            (QoS::AtLeastOnce, Some(id)) => Some(Packet::PubAck(ack_with(id, ReasonCode::Success))),
            (QoS::ExactlyOnce, Some(id)) => {
                let pubrec = Packet::PubRec(ack_with(id, ReasonCode::Success));
                // Exactly once: a retransmission (DUP) of an id we already
                // hold was forwarded the first time. Answer it again, but
                // don't publish it a second time.
                if self.awaiting_pubrel.contains(&id) {
                    return Action::Reply(pubrec);
                }
                if self.awaiting_pubrel.len() >= self.receive_maximum {
                    return Action::Disconnect(ReasonCode::ReceiveMaximumExceeded);
                }
                self.awaiting_pubrel.insert(id);
                Some(pubrec)
            }
            // QoS 1/2 without a packet id: the codec never produces this.
            (QoS::AtLeastOnce | QoS::ExactlyOnce, None) => {
                return Action::Disconnect(ReasonCode::ProtocolError);
            }
        };
        Action::Publish {
            message: message_from_publish(topic, publish, &self.client_id),
            ack,
        }
    }
}

/// Builds the router's [`Message`] from a client's PUBLISH.
///
/// **The payload is copied** (`Bytes::copy_from_slice`). The decoded payload
/// is a zero-copy slice of the connection's read buffer, and a `Bytes` keeps
/// its *whole* underlying allocation alive. A message sitting in other
/// clients' outboxes, or retained for hours, would pin up to 256 KiB of this
/// connection's buffer, and with it whatever other packets shared that read
/// (ADR-020). One copy here costs exactly the payload size, once, no matter
/// how many subscribers it reaches. Correlation Data is copied for the same
/// reason.
pub(crate) fn message_from_publish(
    topic: TopicName,
    publish: Publish,
    origin: &ClientId,
) -> Message {
    let props = publish.properties;
    Message {
        topic,
        payload: Bytes::copy_from_slice(&publish.payload),
        qos: publish.qos,
        retain: publish.retain,
        properties: MessageProperties {
            payload_format_utf8: props.payload_format_indicator,
            message_expiry_interval: props.message_expiry_interval,
            content_type: props.content_type,
            response_topic: props.response_topic,
            correlation_data: props
                .correlation_data
                .map(|data| Bytes::copy_from_slice(&data)),
            user_properties: props.user_properties,
        },
        origin: Some(origin.clone()),
        published_at: tokio::time::Instant::now(),
    }
}

/// Builds the router's [`kestrel_core::Will`] from the CONNECT's Will.
///
/// Same copying as [`message_from_publish`]: the Will's `Bytes` are slices of
/// the CONNECT's receive buffer, and the Will may live as long as the
/// connection.
pub(crate) fn will_from_connect(
    will: kestrel_codec::Will,
    origin: &ClientId,
) -> kestrel_core::Will {
    let props = will.properties;
    kestrel_core::Will {
        delay_secs: props.will_delay_interval.unwrap_or(0),
        message: Message {
            topic: will.topic,
            payload: Bytes::copy_from_slice(&will.payload),
            qos: will.qos,
            retain: will.retain,
            properties: MessageProperties {
                payload_format_utf8: props.payload_format_indicator,
                message_expiry_interval: props.message_expiry_interval,
                content_type: props.content_type,
                response_topic: props.response_topic,
                correlation_data: props
                    .correlation_data
                    .map(|data| Bytes::copy_from_slice(&data)),
                user_properties: props.user_properties,
            },
            origin: Some(origin.clone()),
            published_at: tokio::time::Instant::now(),
        },
    }
}

/// Whether a message's Message Expiry Interval has passed (spec 3.3.2.3.3).
fn expired(message: &Message, now: Instant) -> bool {
    message
        .properties
        .message_expiry_interval
        .is_some_and(|secs| {
            now.saturating_duration_since(message.published_at)
                .as_secs()
                >= u64::from(secs)
        })
}

/// The PUBLISH to send a subscriber for one delivery.
///
/// * QoS: the delivery's (the router already took the minimum of the
///   published QoS and the subscription's). QoS 1/2 need `packet_id`; a
///   missing one falls back to QoS 0 rather than a malformed packet.
/// * `dup`: set when re-sending after a reconnect (spec 4.4).
/// * Message Expiry Interval: the *remaining* lifetime, i.e. the received
///   value minus the time spent in the broker [MQTT-3.3.2-6]. `resend`: the
///   delivery had already started, so it goes out even if expired, with 1 s.
///
/// The payload `Bytes` is cloned: that's a reference-count increment, not a
/// copy. The property strings are cloned, because the encoder needs a `Packet`
/// that owns its fields.
pub(crate) fn publish_packet(
    delivery: &Delivery,
    packet_id: Option<PacketId>,
    dup: bool,
    now: Instant,
    resend: bool,
) -> Packet {
    let message = &delivery.message;
    let props = &message.properties;
    let mut publish = Publish::new(message.topic.clone(), message.payload.clone());
    publish.retain = delivery.retain;
    if delivery.qos != QoS::AtMostOnce
        && let Some(id) = packet_id
    {
        publish.qos = delivery.qos;
        publish.packet_id = Some(id);
        publish.dup = dup;
    }
    let waited = now
        .saturating_duration_since(message.published_at)
        .as_secs();
    let remaining = props.message_expiry_interval.map(|secs| {
        // ≤ `secs`, so it always fits back into a u32.
        let left = u32::try_from(u64::from(secs).saturating_sub(waited)).unwrap_or(secs);
        if resend { left.max(1) } else { left }
    });
    publish.properties = PublishProperties {
        payload_format_indicator: props.payload_format_utf8,
        message_expiry_interval: remaining,
        topic_alias: None,
        response_topic: props.response_topic.clone(),
        correlation_data: props.correlation_data.clone(),
        user_properties: props.user_properties.clone(),
        subscription_identifiers: delivery.subscription_identifiers.clone(),
        content_type: props.content_type.clone(),
    };
    Packet::Publish(publish)
}

/// Topic length and depth limits (docs/01 §6, ADR-028).
#[derive(Debug, Clone, Copy)]
pub(crate) struct TopicLimits {
    max_len: usize,
    max_levels: usize,
}

impl From<&ConnectionConfig> for TopicLimits {
    fn from(config: &ConnectionConfig) -> Self {
        Self {
            max_len: config.max_topic_len,
            max_levels: config.max_topic_levels,
        }
    }
}

impl TopicLimits {
    /// A filter within the limits? Levels are counted after `$share/{group}/`.
    pub(crate) fn allow_filter(self, filter: &TopicFilter) -> bool {
        filter.as_str().len() <= self.max_len && filter.levels().count() <= self.max_levels
    }

    /// A topic name within the limits?
    pub(crate) fn allow_name(self, topic: &TopicName) -> bool {
        topic.as_str().len() <= self.max_len && topic.levels().count() <= self.max_levels
    }
}

/// SUBACK: one reason code per filter of the SUBSCRIBE, in order. Filters
/// refused by the session (`refused[i]`) get 0x8F; the others take the
/// router's outcomes, in order.
pub(crate) fn suback(
    packet_id: PacketId,
    refused: &[bool],
    outcomes: &[SubscribeOutcome],
) -> Packet {
    let mut outcomes = outcomes.iter();
    let codes = refused
        .iter()
        .map(|&refused| {
            if refused {
                return ReasonCode::TopicFilterInvalid;
            }
            match outcomes.next() {
                Some(SubscribeOutcome::Granted(QoS::AtMostOnce)) => ReasonCode::Success, // = Granted QoS 0
                Some(SubscribeOutcome::Granted(QoS::AtLeastOnce)) => ReasonCode::GrantedQos1,
                Some(SubscribeOutcome::Granted(QoS::ExactlyOnce)) => ReasonCode::GrantedQos2,
                Some(SubscribeOutcome::QuotaExceeded) => ReasonCode::QuotaExceeded,
                Some(SubscribeOutcome::NotAuthorized) => ReasonCode::NotAuthorized,
                Some(SubscribeOutcome::SharedNotSupported) => {
                    ReasonCode::SharedSubscriptionsNotSupported
                }
                // The router answers once per request; a missing answer is a
                // bug, and "unspecified error" is the honest code for it.
                None => ReasonCode::UnspecifiedError,
            }
        })
        .collect();
    Packet::SubAck(SubscribeAck::new(packet_id, codes))
}

/// UNSUBACK: 0x8F for filters refused by the session, then `0x00` for
/// filters that were subscribed and `0x11` "No subscription existed" for the
/// others.
pub(crate) fn unsuback(packet_id: PacketId, refused: &[bool], existed: &[bool]) -> Packet {
    let mut existed = existed.iter();
    let codes = refused
        .iter()
        .map(|&refused| {
            if refused {
                return ReasonCode::TopicFilterInvalid;
            }
            if existed.next().copied().unwrap_or(false) {
                ReasonCode::Success
            } else {
                ReasonCode::NoSubscriptionExisted
            }
        })
        .collect();
    Packet::UnsubAck(SubscribeAck::new(packet_id, codes))
}

/// How many User Properties a packet carries. For CONNECT this includes the
/// Will's properties: they travel in the same packet.
pub(crate) fn user_property_count(packet: &Packet) -> usize {
    match packet {
        Packet::Connect(c) => {
            c.properties.user_properties.len()
                + c.will
                    .as_ref()
                    .map_or(0, |w| w.properties.user_properties.len())
        }
        Packet::ConnAck(c) => c.properties.user_properties.len(),
        Packet::Publish(p) => p.properties.user_properties.len(),
        Packet::PubAck(a) | Packet::PubRec(a) | Packet::PubRel(a) | Packet::PubComp(a) => {
            a.properties.user_properties.len()
        }
        Packet::Subscribe(s) => s.properties.user_properties.len(),
        Packet::SubAck(a) | Packet::UnsubAck(a) => a.properties.user_properties.len(),
        Packet::Unsubscribe(u) => u.user_properties.len(),
        Packet::Disconnect(d) => d.properties.user_properties.len(),
        Packet::Auth(a) => a.properties.user_properties.len(),
        // PINGREQ / PINGRESP carry none; packet types added later count as 0
        // until someone adds them here.
        _ => 0,
    }
}

/// How many topic filters a SUBSCRIBE / UNSUBSCRIBE carries (0 otherwise).
fn topic_filter_count(packet: &Packet) -> usize {
    match packet {
        Packet::Subscribe(s) => s.subscriptions.len(),
        Packet::Unsubscribe(u) => u.filters.len(),
        _ => 0,
    }
}

fn ack_with(packet_id: PacketId, reason_code: ReasonCode) -> PublishAck {
    let mut ack = PublishAck::new(packet_id);
    ack.reason_code = reason_code;
    ack
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use kestrel_codec::{
        Auth, AuthProperties, ConnAck, Connect, Disconnect, Subscribe, SubscribeProperties,
        Subscription, SubscriptionOptions, Unsubscribe, WillProperties,
    };

    fn pid(n: u16) -> PacketId {
        PacketId::new(n).unwrap()
    }

    fn client() -> ClientId {
        ClientId::from("me")
    }

    fn session() -> Session {
        Session::new(&ConnectionConfig::default(), client())
    }

    fn publish(qos: QoS, id: Option<u16>) -> Packet {
        let mut p = Publish::new(TopicName::parse("t").unwrap(), Bytes::from_static(b"x"));
        p.qos = qos;
        p.packet_id = id.map(pid);
        Packet::Publish(p)
    }

    fn subscribe(filters: &[&str], sub_id: Option<u32>) -> Packet {
        Packet::Subscribe(Subscribe {
            packet_id: pid(5),
            properties: SubscribeProperties {
                subscription_identifier: sub_id,
                user_properties: vec![],
            },
            subscriptions: filters
                .iter()
                .map(|f| Subscription {
                    filter: TopicFilter::parse(f).unwrap(),
                    options: SubscriptionOptions::default(),
                })
                .collect(),
        })
    }

    /// The message and ack of an `Action::Publish`, or a panic.
    fn published(action: Action) -> (Message, Option<Packet>) {
        match action {
            Action::Publish { message, ack } => (message, ack),
            other => panic!("expected Action::Publish, got {other:?}"),
        }
    }

    #[test]
    fn ping() {
        assert_eq!(
            session().handle(Packet::PingReq),
            Action::Reply(Packet::PingResp)
        );
    }

    #[test]
    fn publishes_go_to_the_router_with_success_acks() {
        let mut s = session();
        let (message, ack) = published(s.handle(publish(QoS::AtMostOnce, None)));
        assert_eq!(message.topic.as_str(), "t");
        assert_eq!(message.origin.as_deref(), Some("me"));
        assert_eq!(ack, None, "QoS 0: no answer");

        let (_, ack) = published(s.handle(publish(QoS::AtLeastOnce, Some(1))));
        assert_eq!(
            ack,
            Some(Packet::PubAck(ack_with(pid(1), ReasonCode::Success)))
        );
    }

    #[test]
    fn qos2_is_forwarded_exactly_once() {
        let mut s = session();
        let pubrec = Packet::PubRec(ack_with(pid(7), ReasonCode::Success));
        let (_, ack) = published(s.handle(publish(QoS::ExactlyOnce, Some(7))));
        assert_eq!(ack, Some(pubrec.clone()));
        // Retransmission of the same id: answered again, NOT published again.
        assert_eq!(
            s.handle(publish(QoS::ExactlyOnce, Some(7))),
            Action::Reply(pubrec)
        );
        assert_eq!(s.awaiting_pubrel.len(), 1);
        // PUBREL completes it; after that the id is free (a new message).
        assert_eq!(
            s.handle(Packet::PubRel(PublishAck::new(pid(7)))),
            Action::Reply(Packet::PubComp(PublishAck::new(pid(7))))
        );
        assert_eq!(
            s.handle(Packet::PubRel(PublishAck::new(pid(7)))),
            Action::Reply(Packet::PubComp(ack_with(
                pid(7),
                ReasonCode::PacketIdentifierNotFound
            )))
        );
        assert!(matches!(
            s.handle(publish(QoS::ExactlyOnce, Some(7))),
            Action::Publish { .. }
        ));
    }

    #[test]
    fn receive_maximum_is_enforced() {
        let mut s = Session::new(
            &ConnectionConfig {
                receive_maximum: core::num::NonZeroU16::new(2).unwrap(),
                ..ConnectionConfig::default()
            },
            client(),
        );
        published(s.handle(publish(QoS::ExactlyOnce, Some(1))));
        published(s.handle(publish(QoS::ExactlyOnce, Some(2))));
        assert_eq!(
            s.handle(publish(QoS::ExactlyOnce, Some(3))),
            Action::Disconnect(ReasonCode::ReceiveMaximumExceeded)
        );
    }

    #[test]
    fn retain_and_subscription_identifiers_are_supported_now() {
        let mut s = session();
        let mut retained = Publish::new(TopicName::parse("t").unwrap(), Bytes::new());
        retained.retain = true;
        let (message, _) = published(s.handle(Packet::Publish(retained)));
        assert!(message.retain);

        assert_eq!(
            s.handle(subscribe(&["a", "b/+"], Some(9))),
            Action::Subscribe {
                packet_id: pid(5),
                requests: vec![
                    SubscriptionRequest {
                        filter: TopicFilter::parse("a").unwrap(),
                        options: SubscriptionOptions::default(),
                        identifier: Some(9),
                    },
                    SubscriptionRequest {
                        filter: TopicFilter::parse("b/+").unwrap(),
                        options: SubscriptionOptions::default(),
                        identifier: Some(9),
                    },
                ],
                refused: vec![false, false],
            }
        );
    }

    /// Inbound topic aliases (spec 3.3.2.3.4).
    #[test]
    fn topic_aliases() {
        let mut s = session(); // Topic Alias Maximum 16 (default)
        let aliased = |topic: Option<&str>, alias: u16| {
            let mut p = Publish::new(TopicName::parse("x").unwrap(), Bytes::new());
            p.topic = topic.map(|t| TopicName::parse(t).unwrap());
            p.properties.topic_alias = Some(alias);
            Packet::Publish(p)
        };
        // Using an alias before defining it: Protocol Error.
        assert_eq!(
            s.handle(aliased(None, 3)),
            Action::Disconnect(ReasonCode::ProtocolError)
        );
        // Define 3 = sensors/a, then use it with an empty topic.
        let (m, _) = published(s.handle(aliased(Some("sensors/a"), 3)));
        assert_eq!(m.topic.as_str(), "sensors/a");
        let (m, _) = published(s.handle(aliased(None, 3)));
        assert_eq!(m.topic.as_str(), "sensors/a");
        // Redefine it.
        published(s.handle(aliased(Some("sensors/b"), 3)));
        let (m, _) = published(s.handle(aliased(None, 3)));
        assert_eq!(m.topic.as_str(), "sensors/b");
        // 0 and above the maximum: Topic Alias invalid.
        for bad in [0, 17] {
            assert_eq!(
                session().handle(aliased(Some("t"), bad)),
                Action::Disconnect(ReasonCode::TopicAliasInvalid)
            );
        }
        // With Topic Alias Maximum 0, any alias is invalid.
        let mut none = Session::new(
            &ConnectionConfig {
                topic_alias_maximum: 0,
                ..ConnectionConfig::default()
            },
            client(),
        );
        assert_eq!(
            none.handle(aliased(Some("t"), 1)),
            Action::Disconnect(ReasonCode::TopicAliasInvalid)
        );
    }

    /// Payload Format Indicator = 1 with invalid UTF-8.
    #[test]
    fn invalid_utf8_payload_is_refused() {
        let bad = |qos: QoS, id: Option<u16>| {
            let mut p = Publish::new(
                TopicName::parse("t").unwrap(),
                Bytes::from_static(&[0xff, 0xfe]),
            );
            p.qos = qos;
            p.packet_id = id.map(pid);
            p.properties.payload_format_indicator = Some(true);
            Packet::Publish(p)
        };
        assert_eq!(
            session().handle(bad(QoS::AtMostOnce, None)),
            Action::Disconnect(ReasonCode::PayloadFormatInvalid)
        );
        assert_eq!(
            session().handle(bad(QoS::AtLeastOnce, Some(1))),
            Action::Reply(Packet::PubAck(ack_with(
                pid(1),
                ReasonCode::PayloadFormatInvalid
            )))
        );
        let mut s = session();
        assert_eq!(
            s.handle(bad(QoS::ExactlyOnce, Some(2))),
            Action::Reply(Packet::PubRec(ack_with(
                pid(2),
                ReasonCode::PayloadFormatInvalid
            )))
        );
        assert!(s.awaiting_pubrel.is_empty(), "the flow ends at PUBREC");
        // Valid UTF-8 with the indicator is fine.
        let mut good = Publish::new(TopicName::parse("t").unwrap(), Bytes::from("héllo"));
        good.properties.payload_format_indicator = Some(true);
        assert!(matches!(
            session().handle(Packet::Publish(good)),
            Action::Publish { .. }
        ));
    }

    /// [MQTT-3.14.2-2]: Session Expiry 0 at CONNECT can't become non-zero at
    /// DISCONNECT.
    #[test]
    fn disconnect_cannot_raise_a_zero_session_expiry() {
        let mut d = Disconnect::new(ReasonCode::Success);
        d.properties.session_expiry_interval = Some(60);
        assert_eq!(
            session().handle(Packet::Disconnect(d.clone())),
            Action::Disconnect(ReasonCode::ProtocolError)
        );
        assert_eq!(
            session()
                .with_session_expiry(30)
                .handle(Packet::Disconnect(d)),
            Action::ClientDisconnected(ReasonCode::Success)
        );
    }

    #[test]
    fn still_refused() {
        let mut s = session();
        // [MQTT-3.3.4-6]: Subscription Identifiers are server-to-client only.
        let mut with_sub_id = Publish::new(TopicName::parse("t").unwrap(), Bytes::new());
        with_sub_id.properties.subscription_identifiers = vec![1];
        assert_eq!(
            s.handle(Packet::Publish(with_sub_id)),
            Action::Disconnect(ReasonCode::ProtocolError)
        );
    }

    #[test]
    fn unsubscribe_asks_the_router() {
        let filters = vec![
            TopicFilter::parse("a/#").unwrap(),
            TopicFilter::parse("$share/g/b").unwrap(),
        ];
        let unsubscribe = Packet::Unsubscribe(Unsubscribe {
            packet_id: pid(6),
            user_properties: vec![],
            filters: filters.clone(),
        });
        assert_eq!(
            session().handle(unsubscribe),
            Action::Unsubscribe {
                packet_id: pid(6),
                filters,
                refused: vec![false, false],
            }
        );
    }

    /// P1 (ADR-028): filters and topics over the length / depth limits.
    #[test]
    fn topic_limits_are_enforced() {
        let deep = vec!["a"; 17].join("/"); // 17 levels: one too many
        let long = "a".repeat(1025); // one byte too many
        let ok = vec!["a"; 16].join("/");

        // SUBSCRIBE: the offending filters are refused, the others go on.
        match session().handle(subscribe(&[&deep, &ok, &long], None)) {
            Action::Subscribe {
                requests, refused, ..
            } => {
                assert_eq!(refused, [true, false, true]);
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].filter.as_str(), ok);
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
        // `$share/{group}/` doesn't count as levels.
        let shared = format!("$share/g/{ok}");
        match session().handle(subscribe(&[&shared], None)) {
            Action::Subscribe { refused, .. } => assert_eq!(refused, [false]),
            other => panic!("expected Subscribe, got {other:?}"),
        }
        // UNSUBSCRIBE: same split.
        let unsubscribe = Packet::Unsubscribe(Unsubscribe {
            packet_id: pid(7),
            user_properties: vec![],
            filters: vec![
                TopicFilter::parse(&deep).unwrap(),
                TopicFilter::parse(&ok).unwrap(),
            ],
        });
        match session().handle(unsubscribe) {
            Action::Unsubscribe {
                filters, refused, ..
            } => {
                assert_eq!(refused, [true, false]);
                assert_eq!(filters.len(), 1);
            }
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
        // PUBLISH: topic or Response Topic over a limit → DISCONNECT 0x90.
        let too_deep = Publish::new(TopicName::parse(&deep).unwrap(), Bytes::new());
        assert_eq!(
            session().handle(Packet::Publish(too_deep)),
            Action::Disconnect(ReasonCode::TopicNameInvalid)
        );
        let mut bad_response = Publish::new(TopicName::parse("t").unwrap(), Bytes::new());
        bad_response.properties.response_topic = Some(TopicName::parse(&long).unwrap());
        assert_eq!(
            session().handle(Packet::Publish(bad_response)),
            Action::Disconnect(ReasonCode::TopicNameInvalid)
        );
        let fine = Publish::new(TopicName::parse(&ok).unwrap(), Bytes::new());
        assert!(matches!(
            session().handle(Packet::Publish(fine)),
            Action::Publish { .. }
        ));
    }

    #[test]
    fn suback_and_unsuback_codes() {
        let outcomes = [
            SubscribeOutcome::Granted(QoS::AtMostOnce),
            SubscribeOutcome::Granted(QoS::AtLeastOnce),
            SubscribeOutcome::Granted(QoS::ExactlyOnce),
            SubscribeOutcome::QuotaExceeded,
            SubscribeOutcome::SharedNotSupported,
        ];
        assert_eq!(
            suback(
                pid(3),
                &[false, false, true, false, false, false],
                &outcomes
            ),
            Packet::SubAck(SubscribeAck::new(
                pid(3),
                vec![
                    ReasonCode::Success,
                    ReasonCode::GrantedQos1,
                    ReasonCode::TopicFilterInvalid,
                    ReasonCode::GrantedQos2,
                    ReasonCode::QuotaExceeded,
                    ReasonCode::SharedSubscriptionsNotSupported,
                ]
            ))
        );
        assert_eq!(
            unsuback(pid(4), &[false, true, false], &[true, false]),
            Packet::UnsubAck(SubscribeAck::new(
                pid(4),
                vec![
                    ReasonCode::Success,
                    ReasonCode::TopicFilterInvalid,
                    ReasonCode::NoSubscriptionExisted
                ]
            ))
        );
    }

    #[test]
    fn message_payload_is_copied_out_of_the_read_buffer() {
        // A "read buffer" with the payload as a slice in the middle of it.
        let buffer = Bytes::from(vec![7u8; 4096]);
        let mut p = Publish::new(TopicName::parse("t").unwrap(), buffer.slice(100..200));
        p.properties.correlation_data = Some(buffer.slice(300..310));
        p.properties.user_properties = vec![("k".into(), "v".into())];
        p.properties.content_type = Some("text/plain".into());
        let message = message_from_publish(TopicName::parse("t").unwrap(), p, &client());

        let inside = |b: &Bytes| {
            let start = buffer.as_ptr() as usize;
            (start..start + buffer.len()).contains(&(b.as_ptr() as usize))
        };
        assert_eq!(message.payload.len(), 100);
        assert!(!inside(&message.payload), "payload must not pin the buffer");
        let corr = message.properties.correlation_data.as_ref().unwrap();
        assert!(!inside(corr), "correlation data must not pin the buffer");
        assert_eq!(
            message.properties.content_type.as_deref(),
            Some("text/plain")
        );
        assert_eq!(message.properties.user_properties.len(), 1);
    }

    #[test]
    fn will_conversion_keeps_everything_and_copies_bytes() {
        let buffer = Bytes::from(vec![1u8; 1024]);
        let will = kestrel_codec::Will {
            topic: TopicName::parse("status/me").unwrap(),
            payload: buffer.slice(10..20),
            qos: QoS::AtLeastOnce,
            retain: true,
            properties: WillProperties {
                will_delay_interval: Some(30),
                user_properties: vec![("reason".into(), "lost".into())],
                ..WillProperties::default()
            },
        };
        let core = will_from_connect(will, &client());
        assert_eq!(core.delay_secs, 30);
        assert_eq!(core.message.topic.as_str(), "status/me");
        assert_eq!(core.message.qos, QoS::AtLeastOnce);
        assert!(core.message.retain);
        assert_eq!(core.message.origin.as_deref(), Some("me"));
        assert_eq!(core.message.payload.len(), 10);
        assert_ne!(core.message.payload.as_ptr(), buffer.slice(10..20).as_ptr());
    }

    #[test]
    fn delivery_becomes_a_qos0_publish() {
        let mut message = message_from_publish(
            TopicName::parse("a/b").unwrap(),
            Publish::new(TopicName::parse("a/b").unwrap(), Bytes::from_static(b"hi")),
            &client(),
        );
        message.properties.content_type = Some("text/plain".into());
        message.properties.user_properties = vec![("k".into(), "v".into())];
        let delivery = Delivery {
            message: Arc::new(message),
            qos: QoS::AtMostOnce,
            retain: true,
            subscription_identifiers: vec![3, 9],
        };
        let Packet::Publish(p) = publish_packet(&delivery, None, false, Instant::now(), false)
        else {
            panic!("not a PUBLISH")
        };
        assert_eq!(p.qos, QoS::AtMostOnce);
        assert_eq!(p.packet_id, None);
        assert!(p.retain);
        assert_eq!(p.topic.unwrap().as_str(), "a/b");
        assert_eq!(&p.payload[..], b"hi");
        assert_eq!(p.properties.subscription_identifiers, [3, 9]);
        assert_eq!(p.properties.content_type.as_deref(), Some("text/plain"));
        assert_eq!(p.properties.user_properties.len(), 1);
        assert_eq!(p.properties.topic_alias, None);
    }

    #[test]
    fn packet_direction_is_enforced() {
        let server_only = [
            Packet::Connect(Box::new(Connect::new("again", 0))),
            Packet::ConnAck(Box::new(ConnAck::new(ReasonCode::Success))),
            Packet::SubAck(SubscribeAck::new(pid(1), vec![ReasonCode::Success])),
            Packet::UnsubAck(SubscribeAck::new(pid(1), vec![ReasonCode::Success])),
            Packet::PingResp,
            Packet::Auth(Auth {
                reason_code: ReasonCode::Success,
                properties: AuthProperties::default(),
            }),
        ];
        for packet in server_only {
            assert_eq!(
                session().handle(packet.clone()),
                Action::Disconnect(ReasonCode::ProtocolError),
                "{packet:?}"
            );
        }
    }

    #[test]
    fn client_acks_and_disconnect() {
        let mut s = session();
        assert_eq!(
            s.handle(Packet::PubAck(PublishAck::new(pid(1)))),
            Action::None
        );
        assert_eq!(
            s.handle(Packet::PubComp(PublishAck::new(pid(1)))),
            Action::None
        );
        assert_eq!(
            s.handle(Packet::PubRec(PublishAck::new(pid(1)))),
            Action::Reply(Packet::PubRel(ack_with(
                pid(1),
                ReasonCode::PacketIdentifierNotFound
            )))
        );
        assert_eq!(
            s.handle(Packet::Disconnect(Disconnect::new(ReasonCode::Success))),
            Action::ClientDisconnected(ReasonCode::Success)
        );
    }

    /// A session resumed with a lower client Receive Maximum re-sends only
    /// what fits; the rest follows as acknowledgements make room (spec 4.9).
    #[test]
    fn resume_respects_a_lowered_receive_maximum() {
        let config = ConnectionConfig::default();
        let now = Instant::now();
        let delivery = |n: u8| Delivery {
            message: Arc::new(message_from_publish(
                TopicName::parse("t").unwrap(),
                Publish::new(TopicName::parse("t").unwrap(), Bytes::from(vec![n])),
                &client(),
            )),
            qos: QoS::AtLeastOnce,
            retain: false,
            subscription_identifiers: vec![],
        };
        // First connection: window 4, three QoS 1 messages sent, none acked.
        let mut first = session().with_client_receive_maximum(&config, Some(4));
        let mut ids = Vec::new();
        for n in 0..3 {
            let Delivered::Send(_, Some(id)) = first.deliver(&delivery(n), now) else {
                panic!("not sent")
            };
            ids.push(id);
        }
        let state = first.into_state();

        // Reconnect with Receive Maximum 1: one re-send now, two deferred.
        let mut second = session().with_client_receive_maximum(&config, Some(1));
        let resent = second.resume(state, now);
        assert_eq!(resent.len(), 1);
        assert!(matches!(&resent[0], Packet::Publish(p) if p.packet_id == Some(ids[0]) && p.dup));
        assert!(second.next_deferred_resend().is_none(), "window full");

        // Each PUBACK frees the window for the next one, in order.
        for pair in ids.windows(2) {
            second.handle(Packet::PubAck(PublishAck::new(pair[0])));
            let next = second.next_deferred_resend().expect("room after the ack");
            assert!(matches!(&next, Packet::Publish(p) if p.packet_id == Some(pair[1]) && p.dup));
            assert!(second.next_deferred_resend().is_none(), "window full again");
        }
        second.handle(Packet::PubAck(PublishAck::new(ids[2])));
        assert!(second.next_deferred_resend().is_none(), "nothing left");
        assert_eq!(second.outbound_in_flight(), 0);
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    use kestrel_codec::{
        Subscribe, SubscribeProperties, Subscription, SubscriptionOptions, Unsubscribe,
    };

    fn publish_with_user_properties(n: usize) -> Packet {
        let mut p = Publish::new(TopicName::parse("t").unwrap(), Bytes::new());
        p.properties.user_properties = vec![("k".into(), "v".into()); n];
        Packet::Publish(p)
    }

    fn filters(n: usize) -> Vec<TopicFilter> {
        (0..n)
            .map(|i| TopicFilter::parse(&format!("f/{i}")).unwrap())
            .collect()
    }

    fn session(config: &ConnectionConfig) -> Session {
        Session::new(config, ClientId::from("me"))
    }

    #[test]
    fn user_properties_are_capped() {
        let config = ConnectionConfig::default();
        let mut s = session(&config);
        let at_limit = publish_with_user_properties(config.max_user_properties);
        assert!(matches!(s.handle(at_limit), Action::Publish { .. }));
        let over = publish_with_user_properties(config.max_user_properties + 1);
        assert_eq!(
            s.handle(over),
            Action::Disconnect(ReasonCode::PacketTooLarge)
        );
    }

    #[test]
    fn topic_filters_per_packet_are_capped() {
        let config = ConnectionConfig::default();
        let mut s = session(&config);
        let pid = PacketId::new(1).unwrap();
        let subscribe = |n| {
            Packet::Subscribe(Subscribe {
                packet_id: pid,
                properties: SubscribeProperties::default(),
                subscriptions: filters(n)
                    .into_iter()
                    .map(|filter| Subscription {
                        filter,
                        options: SubscriptionOptions::default(),
                    })
                    .collect(),
            })
        };
        assert!(matches!(
            s.handle(subscribe(config.max_topic_filters)),
            Action::Subscribe { .. }
        ));
        assert_eq!(
            s.handle(subscribe(config.max_topic_filters + 1)),
            Action::Disconnect(ReasonCode::PacketTooLarge)
        );
        let unsubscribe = Packet::Unsubscribe(Unsubscribe {
            packet_id: pid,
            user_properties: vec![],
            filters: filters(config.max_topic_filters + 1),
        });
        assert_eq!(
            s.handle(unsubscribe),
            Action::Disconnect(ReasonCode::PacketTooLarge)
        );
    }
}
