//! What to do with each packet after the client is connected.
//!
//! This is plain, synchronous code: a packet goes in, an [`Action`] comes out.
//! No sockets, no timers, no `async`. The connection task (`connection.rs`)
//! does the I/O and asks this module what to answer. Same idea as the codec
//! (sans-I/O): the protocol rules can be tested without a network.
//!
//! **Phase 2 stubs.** There is no router yet (Phase 3), so messages go
//! nowhere. To keep real clients working, the answers are honest stubs:
//!
//! | Client sends            | Phase 2 answer                                   |
//! |-------------------------|--------------------------------------------------|
//! | SUBSCRIBE               | SUBACK: QoS 0 granted (shared subs refused)       |
//! | UNSUBSCRIBE             | UNSUBACK: Success (`0x11` for refused `$share/`)  |
//! | PUBLISH QoS 0           | dropped                                           |
//! | PUBLISH QoS 1           | PUBACK: No matching subscribers                   |
//! | PUBLISH QoS 2           | PUBREC: No matching subscribers, then PUBCOMP     |
//!
//! **Per-packet limits** (ADR-020): more than `max_user_properties` User
//! Properties, or more than `max_topic_filters` filters in one SUBSCRIBE /
//! UNSUBSCRIBE, gets DISCONNECT `0x95` Packet too large. They bound what one
//! packet can cost us to decode, store and answer.

use std::collections::HashSet;

use kestrel_codec::{
    Packet, PacketId, Publish, PublishAck, QoS, ReasonCode, Subscribe, SubscribeAck, Will,
};

use crate::config::ConnectionConfig;

/// What the connection task should do after a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived return value; boxing would allocate on every reply"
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
}

/// State of one connected client.
#[derive(Debug)]
pub(crate) struct Session {
    /// Receive Maximum we announced in CONNACK.
    receive_maximum: usize,
    /// Per-packet limits (ADR-020).
    max_user_properties: usize,
    max_topic_filters: usize,
    /// QoS 2 messages we answered with PUBREC, waiting for the client's
    /// PUBREL. Bounded by `receive_maximum`: a client can't make it grow.
    awaiting_pubrel: HashSet<PacketId>,
    /// The client's Will, detached from the CONNECT buffer. Kept for Phase 3,
    /// which publishes it when the client vanishes.
    #[allow(dead_code, reason = "published from Phase 3 on")]
    will: Option<Will>,
}

impl Session {
    pub(crate) fn new(config: &ConnectionConfig, will: Option<Will>) -> Self {
        Self {
            will,
            receive_maximum: usize::from(config.receive_maximum.get()),
            max_user_properties: config.max_user_properties,
            max_topic_filters: config.max_topic_filters,
            awaiting_pubrel: HashSet::new(),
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
            Packet::Publish(publish) => self.publish(&publish),
            Packet::PubRel(ack) => {
                // `HashSet::remove` returns true if the id was there.
                let reason = if self.awaiting_pubrel.remove(&ack.packet_id) {
                    ReasonCode::Success
                } else {
                    ReasonCode::PacketIdentifierNotFound
                };
                Action::Reply(Packet::PubComp(ack_with(ack.packet_id, reason)))
            }
            // We never send PUBLISH yet, so a PUBREC from the client refers
            // to nothing: answer "unknown id". PUBACK / PUBCOMP need no answer.
            Packet::PubRec(ack) => Action::Reply(Packet::PubRel(ack_with(
                ack.packet_id,
                ReasonCode::PacketIdentifierNotFound,
            ))),
            Packet::PubAck(_) | Packet::PubComp(_) => Action::None,
            Packet::Subscribe(subscribe) => subscribe_stub(&subscribe),
            // We "granted" every SUBACK, so unsubscribing succeeds too; there's
            // no subscription table to check yet (Phase 3).
            // `$share/` filters were refused in SUBACK, so they can't exist.
            Packet::Unsubscribe(unsubscribe) => {
                let codes = unsubscribe
                    .filters
                    .iter()
                    .map(|f| {
                        if f.is_shared() {
                            ReasonCode::NoSubscriptionExisted
                        } else {
                            ReasonCode::Success
                        }
                    })
                    .collect();
                Action::Reply(Packet::UnsubAck(SubscribeAck::new(
                    unsubscribe.packet_id,
                    codes,
                )))
            }
            Packet::Disconnect(disconnect) => Action::ClientDisconnected(disconnect.reason_code),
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

    fn publish(&mut self, publish: &Publish) -> Action {
        // CONNACK said Retain Available = 0: retained messages are Phase 3.
        // A client that sends RETAIN anyway gets 0x9A (spec 3.2.2.3.5).
        if publish.retain {
            return Action::Disconnect(ReasonCode::RetainNotSupported);
        }
        // CONNACK said Topic Alias Maximum = 0 (absent): aliases not allowed
        // (spec 3.2.2.3.8), so any alias is invalid.
        if publish.properties.topic_alias.is_some() {
            return Action::Disconnect(ReasonCode::TopicAliasInvalid);
        }
        // The codec guarantees a packet id for QoS 1 and 2; `let ... else`
        // handles the impossible case without `unwrap()`.
        let (qos, Some(id)) = (publish.qos, publish.packet_id) else {
            return Action::None; // QoS 0: no id, no answer. Dropped (no router yet).
        };
        match qos {
            QoS::AtLeastOnce => Action::Reply(Packet::PubAck(ack_with(
                id,
                ReasonCode::NoMatchingSubscribers,
            ))),
            QoS::ExactlyOnce => {
                // A retransmission (DUP) of an id we already hold is answered
                // again; a new id must fit within Receive Maximum.
                if !self.awaiting_pubrel.contains(&id) {
                    if self.awaiting_pubrel.len() >= self.receive_maximum {
                        return Action::Disconnect(ReasonCode::ReceiveMaximumExceeded);
                    }
                    self.awaiting_pubrel.insert(id);
                }
                Action::Reply(Packet::PubRec(ack_with(
                    id,
                    ReasonCode::NoMatchingSubscribers,
                )))
            }
            QoS::AtMostOnce => Action::None,
        }
    }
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

/// Phase 2 stub: grant QoS 0 for every filter, refuse what we said in CONNACK
/// we don't support (shared subscriptions, subscription identifiers).
fn subscribe_stub(subscribe: &Subscribe) -> Action {
    if subscribe.properties.subscription_identifier.is_some() {
        // CONNACK said Subscription Identifiers Available = 0 (spec 3.2.2.3.12).
        return Action::Disconnect(ReasonCode::SubscriptionIdentifiersNotSupported);
    }
    let codes = subscribe
        .subscriptions
        .iter()
        .map(|s| {
            if s.filter.is_shared() {
                ReasonCode::SharedSubscriptionsNotSupported
            } else {
                ReasonCode::Success // = "Granted QoS 0"
            }
        })
        .collect();
    Action::Reply(Packet::SubAck(SubscribeAck::new(
        subscribe.packet_id,
        codes,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use kestrel_codec::{
        Auth, AuthProperties, ConnAck, Connect, Disconnect, SubscribeProperties, Subscription,
        SubscriptionOptions, Unsubscribe,
    };
    use kestrel_topic::{TopicFilter, TopicName};

    fn pid(n: u16) -> PacketId {
        PacketId::new(n).unwrap()
    }

    fn session() -> Session {
        Session::new(&ConnectionConfig::default(), None)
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

    #[test]
    fn ping() {
        assert_eq!(
            session().handle(Packet::PingReq),
            Action::Reply(Packet::PingResp)
        );
    }

    #[test]
    fn qos0_is_dropped_qos1_acked() {
        let mut s = session();
        assert_eq!(s.handle(publish(QoS::AtMostOnce, None)), Action::None);
        assert_eq!(
            s.handle(publish(QoS::AtLeastOnce, Some(1))),
            Action::Reply(Packet::PubAck(ack_with(
                pid(1),
                ReasonCode::NoMatchingSubscribers
            )))
        );
    }

    #[test]
    fn qos2_handshake() {
        let mut s = session();
        let pubrec = Action::Reply(Packet::PubRec(ack_with(
            pid(7),
            ReasonCode::NoMatchingSubscribers,
        )));
        assert_eq!(s.handle(publish(QoS::ExactlyOnce, Some(7))), pubrec);
        // Retransmission of the same id: same answer, still one slot used.
        assert_eq!(s.handle(publish(QoS::ExactlyOnce, Some(7))), pubrec);
        assert_eq!(s.awaiting_pubrel.len(), 1);
        // PUBREL completes it.
        assert_eq!(
            s.handle(Packet::PubRel(PublishAck::new(pid(7)))),
            Action::Reply(Packet::PubComp(PublishAck::new(pid(7))))
        );
        // A second PUBREL for the same id: unknown now.
        assert_eq!(
            s.handle(Packet::PubRel(PublishAck::new(pid(7)))),
            Action::Reply(Packet::PubComp(ack_with(
                pid(7),
                ReasonCode::PacketIdentifierNotFound
            )))
        );
    }

    #[test]
    fn receive_maximum_is_enforced() {
        let mut s = Session::new(
            &ConnectionConfig {
                receive_maximum: core::num::NonZeroU16::new(2).unwrap(),
                ..ConnectionConfig::default()
            },
            None,
        );
        assert!(matches!(
            s.handle(publish(QoS::ExactlyOnce, Some(1))),
            Action::Reply(_)
        ));
        assert!(matches!(
            s.handle(publish(QoS::ExactlyOnce, Some(2))),
            Action::Reply(_)
        ));
        assert_eq!(
            s.handle(publish(QoS::ExactlyOnce, Some(3))),
            Action::Disconnect(ReasonCode::ReceiveMaximumExceeded)
        );
    }

    #[test]
    fn unsupported_features_are_refused() {
        let mut s = session();
        let mut retained = Publish::new(TopicName::parse("t").unwrap(), Bytes::new());
        retained.retain = true;
        assert_eq!(
            s.handle(Packet::Publish(retained)),
            Action::Disconnect(ReasonCode::RetainNotSupported)
        );

        let mut aliased = Publish::new(TopicName::parse("t").unwrap(), Bytes::new());
        aliased.properties.topic_alias = Some(1);
        assert_eq!(
            s.handle(Packet::Publish(aliased)),
            Action::Disconnect(ReasonCode::TopicAliasInvalid)
        );

        assert_eq!(
            s.handle(subscribe(&["a"], Some(9))),
            Action::Disconnect(ReasonCode::SubscriptionIdentifiersNotSupported)
        );
    }

    #[test]
    fn subscribe_and_unsubscribe_stubs() {
        let mut s = session();
        assert_eq!(
            s.handle(subscribe(&["a/#", "$share/g/b"], None)),
            Action::Reply(Packet::SubAck(SubscribeAck::new(
                pid(5),
                vec![
                    ReasonCode::Success,
                    ReasonCode::SharedSubscriptionsNotSupported
                ]
            )))
        );
        let unsubscribe = Packet::Unsubscribe(Unsubscribe {
            packet_id: pid(6),
            user_properties: vec![],
            filters: vec![
                TopicFilter::parse("a/#").unwrap(),
                TopicFilter::parse("$share/g/b").unwrap(),
            ],
        });
        assert_eq!(
            s.handle(unsubscribe),
            Action::Reply(Packet::UnsubAck(SubscribeAck::new(
                pid(6),
                // The shared one was refused in SUBACK, so it never existed.
                vec![ReasonCode::Success, ReasonCode::NoSubscriptionExisted]
            )))
        );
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
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    use bytes::Bytes;
    use kestrel_codec::{SubscribeProperties, Subscription, SubscriptionOptions, Unsubscribe};
    use kestrel_topic::{TopicFilter, TopicName};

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

    #[test]
    fn user_properties_are_capped() {
        let config = ConnectionConfig::default();
        let mut s = Session::new(&config, None);
        let at_limit = publish_with_user_properties(config.max_user_properties);
        assert_eq!(s.handle(at_limit), Action::None);
        let over = publish_with_user_properties(config.max_user_properties + 1);
        assert_eq!(
            s.handle(over),
            Action::Disconnect(ReasonCode::PacketTooLarge)
        );
    }

    #[test]
    fn topic_filters_per_packet_are_capped() {
        let config = ConnectionConfig::default();
        let mut s = Session::new(&config, None);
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
            Action::Reply(_)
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
