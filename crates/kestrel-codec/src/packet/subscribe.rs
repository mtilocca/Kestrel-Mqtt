//! SUBSCRIBE (spec 3.8) and UNSUBSCRIBE (spec 3.10): the client asks for,
//! or stops, message delivery on topic filters.
//!
//! ```text
//! SUBSCRIBE    0x82, Remaining Length
//!              Packet Identifier   u16
//!              Properties          block
//!              payload: one or more of
//!                  Topic Filter          string
//!                  Subscription Options  byte (see below)
//!
//! UNSUBSCRIBE  0xA2, Remaining Length
//!              Packet Identifier   u16
//!              Properties          block
//!              payload: one or more Topic Filter strings
//! ```
//!
//! Subscription Options byte:
//!
//! ```text
//!   bits 7-6   5-4               3                     2          1-0
//!   reserved   Retain Handling   Retain As Published   No Local   Maximum QoS
//! ```
//!
//! Topic filters are parsed into `kestrel_topic::TopicFilter`, so wildcard
//! rules and `$share/` syntax are checked here. An invalid filter rejects the
//! whole packet (`DecodeError::InvalidTopicFilter`, reason code 0x8F): simpler
//! and safer than half-accepting a SUBSCRIBE.

use alloc::{string::String, vec::Vec};
use bytes::{BufMut, Bytes, BytesMut};
use kestrel_topic::TopicFilter;

use crate::encode::write_header;
use crate::macros::byte_enum;
use crate::primitives::{field_len, read_packet_id, read_string, read_u8, sum_lens, write_string};
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketId, PacketType, QoS};

const QOS_MASK: u8 = 0b0000_0011;
const NO_LOCAL: u8 = 0b0000_0100;
const RETAIN_AS_PUBLISHED: u8 = 0b0000_1000;
const RETAIN_HANDLING_SHIFT: u8 = 4;
const RETAIN_HANDLING_MASK: u8 = 0b11;
const RESERVED: u8 = 0b1100_0000;

byte_enum! {
    /// Whether retained messages are sent when the subscription is made.
    pub enum RetainHandling, error = crate::DecodeError::InvalidRetainHandling;

    /// Always send matching retained messages (the default).
    SendOnSubscribe = 0,
    /// Send them only if this subscription didn't exist before.
    SendIfNew = 1,
    /// Never send retained messages on subscribe.
    DoNotSend = 2,
}

/// Per-filter options in SUBSCRIBE (spec 3.8.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriptionOptions {
    /// Highest QoS the client wants to receive on this subscription.
    pub max_qos: QoS,
    /// Don't send the client its own publications back.
    pub no_local: bool,
    /// Keep the RETAIN flag as the publisher set it when forwarding.
    pub retain_as_published: bool,
    /// When to send retained messages.
    pub retain_handling: RetainHandling,
}

impl Default for SubscriptionOptions {
    /// QoS 0, everything else off: what a bare `mosquitto_sub -t x` asks for.
    fn default() -> Self {
        Self {
            max_qos: QoS::AtMostOnce,
            no_local: false,
            retain_as_published: false,
            retain_handling: RetainHandling::SendOnSubscribe,
        }
    }
}

impl SubscriptionOptions {
    fn decode(byte: u8) -> Result<Self, DecodeError> {
        if byte & RESERVED != 0 {
            return Err(DecodeError::Malformed(
                "subscription options reserved bits must be 0",
            ));
        }
        Ok(Self {
            max_qos: QoS::try_from(byte & QOS_MASK)?,
            no_local: byte & NO_LOCAL != 0,
            retain_as_published: byte & RETAIN_AS_PUBLISHED != 0,
            retain_handling: RetainHandling::try_from(
                (byte >> RETAIN_HANDLING_SHIFT) & RETAIN_HANDLING_MASK,
            )?,
        })
    }

    fn to_byte(self) -> u8 {
        let mut byte = self.max_qos as u8 | ((self.retain_handling as u8) << RETAIN_HANDLING_SHIFT);
        if self.no_local {
            byte |= NO_LOCAL;
        }
        if self.retain_as_published {
            byte |= RETAIN_AS_PUBLISHED;
        }
        byte
    }
}

/// One topic filter and its options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// What to subscribe to (validated: wildcards, `$share/`).
    pub filter: TopicFilter,
    /// How to deliver matching messages.
    pub options: SubscriptionOptions,
}

/// A SUBSCRIBE packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscribe {
    /// Echoed back in SUBACK.
    pub packet_id: PacketId,
    /// SUBSCRIBE properties.
    pub properties: SubscribeProperties,
    /// At least one.
    pub subscriptions: Vec<Subscription>,
}

/// Properties allowed in SUBSCRIBE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribeProperties {
    /// Number the server attaches to every PUBLISH delivered because of
    /// these subscriptions, so the client knows which one matched.
    pub subscription_identifier: Option<u32>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
}

/// An UNSUBSCRIBE packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsubscribe {
    /// Echoed back in UNSUBACK.
    pub packet_id: PacketId,
    /// Application-defined name/value pairs (the only property allowed).
    pub user_properties: Vec<(String, String)>,
    /// At least one. Must match the filter used to subscribe, character for character.
    pub filters: Vec<TopicFilter>,
}

impl Subscribe {
    pub(crate) fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let packet_id = read_packet_id(body)?;
        let properties = SubscribeProperties::decode(body)?;

        // The payload is "the rest of the packet": loop until it's used up.
        let mut subscriptions = Vec::new();
        while !body.is_empty() {
            let filter = read_filter(body)?;
            let options = SubscriptionOptions::decode(read_u8(body)?)?;
            // [MQTT-3.8.3-4]: No Local makes no sense on a shared subscription
            // (the message could just go to another group member).
            if options.no_local && filter.is_shared() {
                return Err(DecodeError::ProtocolViolation(
                    "No Local must not be set on a shared subscription",
                ));
            }
            subscriptions.push(Subscription { filter, options });
        }
        if subscriptions.is_empty() {
            return Err(DecodeError::ProtocolViolation(
                "SUBSCRIBE needs at least one topic filter",
            ));
        }

        Ok(Self {
            packet_id,
            properties,
            subscriptions,
        })
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if self.subscriptions.is_empty() {
            return Err(EncodeError::Invalid(
                "SUBSCRIBE needs at least one topic filter",
            ));
        }
        // `iter().any(closure)`: true if the closure is true for any element.
        if self
            .subscriptions
            .iter()
            .any(|s| s.options.no_local && s.filter.is_shared())
        {
            return Err(EncodeError::Invalid(
                "No Local must not be set on a shared subscription",
            ));
        }

        let props = self.properties.to_list();
        // Each subscription = filter string + 1 options byte.
        let payload_len = sum_lens(
            &self
                .subscriptions
                .iter()
                .map(|s| field_len(s.filter.as_str().as_bytes()).saturating_add(1))
                .collect::<Vec<_>>(),
        );
        let remaining = sum_lens(&[2, properties::block_len(&props), payload_len]);

        // SUBSCRIBE's fixed header flags must be 0b0010 (spec table 2-2).
        write_header(PacketType::Subscribe, 0b0010, remaining, buf)?;
        buf.put_u16(self.packet_id.get());
        properties::write_block(&props, buf)?;
        for subscription in &self.subscriptions {
            write_string(subscription.filter.as_str(), buf)?;
            buf.put_u8(subscription.options.to_byte());
        }
        Ok(())
    }
}

impl Unsubscribe {
    pub(crate) fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let packet_id = read_packet_id(body)?;

        let mut user_properties = Vec::new();
        for property in properties::read_block(body)? {
            match property? {
                Property::UserProperty(k, v) => user_properties.push((k, v)),
                other => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: other.id(),
                        packet: PacketType::Unsubscribe,
                    });
                }
            }
        }

        let mut filters = Vec::new();
        while !body.is_empty() {
            filters.push(read_filter(body)?);
        }
        if filters.is_empty() {
            return Err(DecodeError::ProtocolViolation(
                "UNSUBSCRIBE needs at least one topic filter",
            ));
        }

        Ok(Self {
            packet_id,
            user_properties,
            filters,
        })
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if self.filters.is_empty() {
            return Err(EncodeError::Invalid(
                "UNSUBSCRIBE needs at least one topic filter",
            ));
        }
        let props: Vec<Property> = self
            .user_properties
            .iter()
            .map(|(k, v)| Property::UserProperty(k.clone(), v.clone()))
            .collect();
        let payload_len = sum_lens(
            &self
                .filters
                .iter()
                .map(|f| field_len(f.as_str().as_bytes()))
                .collect::<Vec<_>>(),
        );
        let remaining = sum_lens(&[2, properties::block_len(&props), payload_len]);

        write_header(PacketType::Unsubscribe, 0b0010, remaining, buf)?;
        buf.put_u16(self.packet_id.get());
        properties::write_block(&props, buf)?;
        for filter in &self.filters {
            write_string(filter.as_str(), buf)?;
        }
        Ok(())
    }
}

impl SubscribeProperties {
    fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut p = Self::default();
        for property in properties::read_block(body)? {
            let property = property?;
            let id = property.id();
            match property {
                // In SUBSCRIBE it may appear only once (unlike in PUBLISH).
                Property::SubscriptionIdentifier(v) => {
                    set_once(&mut p.subscription_identifier, v, id)?;
                }
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet: PacketType::Subscribe,
                    });
                }
            }
        }
        Ok(p)
    }

    fn to_list(&self) -> Vec<Property> {
        let mut list = Vec::new();
        if let Some(v) = self.subscription_identifier {
            list.push(Property::SubscriptionIdentifier(v));
        }
        for (k, v) in &self.user_properties {
            list.push(Property::UserProperty(k.clone(), v.clone()));
        }
        list
    }
}

/// Reads a string and validates it as a topic filter.
fn read_filter(body: &mut Bytes) -> Result<TopicFilter, DecodeError> {
    let raw = read_string(body)?;
    TopicFilter::parse(&raw).map_err(DecodeError::InvalidTopicFilter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, PropertyId, decode, encode};

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn encode_one(packet: &Packet) -> Result<Vec<u8>, EncodeError> {
        let mut buf = BytesMut::new();
        encode(packet, &mut buf)?;
        Ok(buf.to_vec())
    }

    fn filter(s: &str) -> TopicFilter {
        TopicFilter::parse(s).unwrap()
    }

    fn pid(n: u16) -> PacketId {
        PacketId::new(n).unwrap()
    }

    #[test]
    fn options_byte_every_valid_value() {
        // 3 QoS x 2 x 2 x 3 retain handling = 36 valid bytes; the rest invalid.
        let mut valid = 0;
        for byte in u8::MIN..=u8::MAX {
            if let Ok(options) = SubscriptionOptions::decode(byte) {
                assert_eq!(options.to_byte(), byte, "round trip {byte:#010b}");
                valid += 1;
            }
        }
        assert_eq!(valid, 36);
    }

    #[test]
    fn options_byte_errors() {
        assert_eq!(
            SubscriptionOptions::decode(0b0000_0011),
            Err(DecodeError::InvalidQos(3))
        );
        assert_eq!(
            SubscriptionOptions::decode(0b0011_0000),
            Err(DecodeError::InvalidRetainHandling(3))
        );
        assert_eq!(
            SubscriptionOptions::decode(0b0100_0000),
            Err(DecodeError::Malformed(
                "subscription options reserved bits must be 0"
            ))
        );
    }

    #[test]
    fn subscribe_exact_bytes() {
        #[rustfmt::skip]
        let bytes = [
            0x82, 13,                               // SUBSCRIBE (flags 0010)
            0, 10,                                  // packet id 10
            0,                                      // no properties
            0, 3, b'a', b'/', b'+',  0b0000_0001,   // "a/+", QoS 1
            0, 1, b'#',              0b0010_1110,   // "#", QoS 2, NL, RAP, RH=2
        ];
        let subscribe = Subscribe {
            packet_id: pid(10),
            properties: SubscribeProperties::default(),
            subscriptions: vec![
                Subscription {
                    filter: filter("a/+"),
                    options: SubscriptionOptions {
                        max_qos: QoS::AtLeastOnce,
                        ..SubscriptionOptions::default()
                    },
                },
                Subscription {
                    filter: filter("#"),
                    options: SubscriptionOptions {
                        max_qos: QoS::ExactlyOnce,
                        no_local: true,
                        retain_as_published: true,
                        retain_handling: RetainHandling::DoNotSend,
                    },
                },
            ],
        };
        let packet = Packet::Subscribe(subscribe);
        assert_eq!(decode_one(&bytes), Ok(Some(packet.clone())));
        assert_eq!(encode_one(&packet).unwrap(), bytes);
    }

    #[test]
    fn subscribe_with_identifier_and_shared_filter() {
        let packet = Packet::Subscribe(Subscribe {
            packet_id: pid(1),
            properties: SubscribeProperties {
                subscription_identifier: Some(42),
                user_properties: vec![("app".into(), "dashboard".into())],
            },
            subscriptions: vec![Subscription {
                filter: filter("$share/workers/jobs/#"),
                options: SubscriptionOptions::default(),
            }],
        });
        let bytes = encode_one(&packet).unwrap();
        assert_eq!(decode_one(&bytes), Ok(Some(packet)));
    }

    #[test]
    fn unsubscribe_exact_bytes() {
        #[rustfmt::skip]
        let bytes = [
            0xA2, 11,                          // UNSUBSCRIBE (flags 0010)
            0, 2,                              // packet id 2
            0,                                 // no properties
            0, 1, b'x',                        // "x"
            0, 3, b'a', b'/', b'#',            // "a/#"
        ];
        let packet = Packet::Unsubscribe(Unsubscribe {
            packet_id: pid(2),
            user_properties: vec![],
            filters: vec![filter("x"), filter("a/#")],
        });
        assert_eq!(decode_one(&bytes), Ok(Some(packet.clone())));
        assert_eq!(encode_one(&packet).unwrap(), bytes);
    }

    #[test]
    fn rejected_packets() {
        use kestrel_topic::TopicError;
        let cases: [(&[u8], DecodeError); 8] = [
            // No filters at all.
            (
                &[0x82, 3, 0, 1, 0],
                DecodeError::ProtocolViolation("SUBSCRIBE needs at least one topic filter"),
            ),
            (
                &[0xA2, 3, 0, 1, 0],
                DecodeError::ProtocolViolation("UNSUBSCRIBE needs at least one topic filter"),
            ),
            // Bad filter: '#' not last.
            (
                &[0x82, 9, 0, 1, 0, 0, 3, b'#', b'/', b'a', 0],
                DecodeError::InvalidTopicFilter(TopicError::InvalidMultiLevelWildcard),
            ),
            // Filter without its options byte.
            (&[0x82, 6, 0, 1, 0, 0, 1, b'a'], DecodeError::UnexpectedEof),
            // No Local (0b100) on the shared subscription "$share/g/t".
            (
                b"\x82\x10\x00\x01\x00\x00\x0a$share/g/t\x04",
                DecodeError::ProtocolViolation("No Local must not be set on a shared subscription"),
            ),
            // Subscription Identifier twice.
            (
                &[0x82, 11, 0, 1, 4, 0x0B, 1, 0x0B, 2, 0, 1, b'a', 0],
                DecodeError::DuplicateProperty(PropertyId::SubscriptionIdentifier),
            ),
            // UNSUBSCRIBE allows only User Property.
            (
                &[0xA2, 8, 0, 1, 2, 0x0B, 1, 0, 1, b'a'],
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::SubscriptionIdentifier,
                    packet: PacketType::Unsubscribe,
                },
            ),
            // Packet id 0.
            (
                &[0x82, 7, 0, 0, 0, 0, 1, b'a', 0],
                DecodeError::Malformed("packet identifier must not be 0"),
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn encode_rejects_invalid() {
        let empty = Packet::Subscribe(Subscribe {
            packet_id: pid(1),
            properties: SubscribeProperties::default(),
            subscriptions: vec![],
        });
        assert!(encode_one(&empty).is_err());

        let no_local_shared = Packet::Subscribe(Subscribe {
            packet_id: pid(1),
            properties: SubscribeProperties::default(),
            subscriptions: vec![Subscription {
                filter: filter("$share/g/t"),
                options: SubscriptionOptions {
                    no_local: true,
                    ..SubscriptionOptions::default()
                },
            }],
        });
        assert!(encode_one(&no_local_shared).is_err());
    }
}
