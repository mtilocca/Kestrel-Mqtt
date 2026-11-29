//! PUBLISH (spec 3.3): carries an application message, in either direction.
//!
//! ```text
//! fixed header      0x3?: the low 4 bits are flags   DUP | QoS QoS | RETAIN
//!                                                     bit 3  bits 2-1  bit 0
//! variable header   Topic Name         string (may be empty if a Topic Alias is set)
//!                   Packet Identifier  u16, only when QoS is 1 or 2
//!                   Properties         block
//! payload           the rest of the packet, no length prefix
//! ```
//!
//! PUBLISH is the hot path of the broker, so the payload is never copied:
//! it is a `Bytes` slice of the buffer the packet arrived in.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use bytes::{BufMut, Bytes, BytesMut};
use kestrel_topic::TopicName;

use crate::encode::write_header;
use crate::primitives::{field_len, read_packet_id, read_string, sum_lens, write_string};
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketId, PacketType, QoS};

const FLAG_RETAIN: u8 = 0b0001;
const FLAG_DUP: u8 = 0b1000;
const QOS_SHIFT: u8 = 1;
const QOS_MASK: u8 = 0b11;

/// A PUBLISH packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publish {
    /// Re-delivery of an earlier attempt (QoS 1/2 only).
    pub dup: bool,
    /// Delivery guarantee.
    pub qos: QoS,
    /// The broker should store this as the topic's retained message.
    pub retain: bool,
    /// Where the message goes. `None` = empty topic on the wire, which is
    /// only valid together with a Topic Alias (the receiver looks it up).
    pub topic: Option<TopicName>,
    /// Required for QoS 1 and 2, absent for QoS 0.
    pub packet_id: Option<PacketId>,
    /// PUBLISH properties.
    pub properties: PublishProperties,
    /// The message body. Any bytes; MQTT doesn't look inside.
    pub payload: Bytes,
}

/// Properties allowed in PUBLISH (spec 3.3.2.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishProperties {
    /// true = the payload is UTF-8 text.
    pub payload_format_indicator: Option<bool>,
    /// Seconds until the message expires (the broker counts it down).
    pub message_expiry_interval: Option<u32>,
    /// Short number standing in for the topic, to save bytes (per connection).
    pub topic_alias: Option<u16>,
    /// Topic the receiver should reply to.
    pub response_topic: Option<TopicName>,
    /// Opaque data to match a reply to its request.
    pub correlation_data: Option<Bytes>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
    /// Server to client only: which subscriptions matched. May repeat.
    pub subscription_identifiers: Vec<u32>,
    /// MIME type of the payload.
    pub content_type: Option<String>,
}

impl Publish {
    /// A QoS 0 message: no packet id, no flags, no properties.
    #[must_use]
    pub fn new(topic: TopicName, payload: impl Into<Bytes>) -> Self {
        Self {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: Some(topic),
            packet_id: None,
            properties: PublishProperties::default(),
            payload: payload.into(),
        }
    }

    /// Decodes a PUBLISH. Unlike other packets it needs the fixed-header
    /// `flags`, because DUP / QoS / RETAIN live there.
    pub(crate) fn decode(flags: u8, body: &mut Bytes) -> Result<Self, DecodeError> {
        let qos = QoS::try_from((flags >> QOS_SHIFT) & QOS_MASK)?;
        let dup = flags & FLAG_DUP != 0;
        let retain = flags & FLAG_RETAIN != 0;
        if dup && qos == QoS::AtMostOnce {
            return Err(DecodeError::Malformed("PUBLISH QoS 0 must not set DUP"));
        }

        let topic = read_optional_topic(body)?;
        let packet_id = match qos {
            QoS::AtMostOnce => None,
            QoS::AtLeastOnce | QoS::ExactlyOnce => Some(read_packet_id(body)?),
        };
        let properties = PublishProperties::decode(body)?;

        if topic.is_none() && properties.topic_alias.is_none() {
            return Err(DecodeError::ProtocolViolation(
                "PUBLISH with an empty topic needs a Topic Alias",
            ));
        }

        // Everything left is payload. `mem::take` hands us the old `body` and
        // leaves an empty `Bytes` in its place: no bytes are copied, only the
        // (pointer, length) handle moves.
        let payload = core::mem::take(body);

        Ok(Self {
            dup,
            qos,
            retain,
            topic,
            packet_id,
            properties,
            payload,
        })
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        // The packet id must be present exactly when QoS > 0.
        // Matching on a tuple checks both fields at once.
        match (self.qos, self.packet_id) {
            (QoS::AtMostOnce, Some(_)) => {
                return Err(EncodeError::Invalid(
                    "PUBLISH QoS 0 must not have a packet id",
                ));
            }
            (QoS::AtLeastOnce | QoS::ExactlyOnce, None) => {
                return Err(EncodeError::Invalid("PUBLISH QoS 1/2 needs a packet id"));
            }
            _ => {}
        }
        if self.dup && self.qos == QoS::AtMostOnce {
            return Err(EncodeError::Invalid("PUBLISH QoS 0 must not set DUP"));
        }
        if self.topic.is_none() && self.properties.topic_alias.is_none() {
            return Err(EncodeError::Invalid(
                "PUBLISH with an empty topic needs a Topic Alias",
            ));
        }

        let mut flags = (self.qos as u8) << QOS_SHIFT;
        if self.dup {
            flags |= FLAG_DUP;
        }
        if self.retain {
            flags |= FLAG_RETAIN;
        }

        // `Option::map_or(default, f)`: "" if there's no topic.
        let topic = self.topic.as_ref().map_or("", TopicName::as_str);
        let props = self.properties.to_list();
        let remaining = sum_lens(&[
            field_len(topic.as_bytes()),
            if self.packet_id.is_some() { 2 } else { 0 },
            properties::block_len(&props),
            self.payload.len(), // no length prefix: it's "the rest"
        ]);

        write_header(PacketType::Publish, flags, remaining, buf)?;
        write_string(topic, buf)?;
        if let Some(id) = self.packet_id {
            buf.put_u16(id.get()); // NonZeroU16 → u16
        }
        properties::write_block(&props, buf)?;
        buf.put_slice(&self.payload);
        Ok(())
    }
}

/// Reads the topic: empty → `None`, otherwise a validated `TopicName`.
fn read_optional_topic(body: &mut Bytes) -> Result<Option<TopicName>, DecodeError> {
    let raw = read_string(body)?;
    if raw.is_empty() {
        return Ok(None);
    }
    TopicName::parse(&raw)
        .map(Some)
        .map_err(DecodeError::InvalidTopicName)
}

impl PublishProperties {
    fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut p = Self::default();
        for property in properties::read_block(body)? {
            let property = property?;
            let id = property.id();
            match property {
                Property::PayloadFormatIndicator(v) => {
                    set_once(&mut p.payload_format_indicator, v, id)?;
                }
                Property::MessageExpiryInterval(v) => {
                    set_once(&mut p.message_expiry_interval, v, id)?;
                }
                Property::TopicAlias(v) => set_once(&mut p.topic_alias, v, id)?,
                Property::ResponseTopic(v) => {
                    let topic = TopicName::parse(&v).map_err(DecodeError::InvalidTopicName)?;
                    set_once(&mut p.response_topic, topic, id)?;
                }
                Property::CorrelationData(v) => set_once(&mut p.correlation_data, v, id)?,
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                // The one property besides User Property that may repeat.
                Property::SubscriptionIdentifier(v) => p.subscription_identifiers.push(v),
                Property::ContentType(v) => set_once(&mut p.content_type, v, id)?,
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet: PacketType::Publish,
                    });
                }
            }
        }
        Ok(p)
    }

    fn to_list(&self) -> Vec<Property> {
        let mut list = Vec::new();
        if let Some(v) = self.payload_format_indicator {
            list.push(Property::PayloadFormatIndicator(v));
        }
        if let Some(v) = self.message_expiry_interval {
            list.push(Property::MessageExpiryInterval(v));
        }
        if let Some(v) = self.topic_alias {
            list.push(Property::TopicAlias(v));
        }
        if let Some(v) = &self.response_topic {
            list.push(Property::ResponseTopic(v.as_str().to_owned()));
        }
        if let Some(v) = &self.correlation_data {
            list.push(Property::CorrelationData(v.clone()));
        }
        for (k, v) in &self.user_properties {
            list.push(Property::UserProperty(k.clone(), v.clone()));
        }
        for v in &self.subscription_identifiers {
            list.push(Property::SubscriptionIdentifier(*v));
        }
        if let Some(v) = &self.content_type {
            list.push(Property::ContentType(v.clone()));
        }
        list
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::{Packet, PropertyId, decode, encode};

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn topic(s: &str) -> TopicName {
        TopicName::parse(s).unwrap()
    }

    fn id(n: u16) -> Option<PacketId> {
        PacketId::new(n)
    }

    #[test]
    fn qos0_exact_bytes() {
        #[rustfmt::skip]
        let bytes = [
            0x30, 8,                    // PUBLISH, QoS 0, remaining length
            0, 3, b'a', b'/', b'b',     // topic "a/b"
            0,                          // no properties
            b'h', b'i',                 // payload "hi"
        ];
        let publish = Publish::new(topic("a/b"), &b"hi"[..]);
        assert_eq!(
            decode_one(&bytes),
            Ok(Some(Packet::Publish(publish.clone())))
        );

        let mut buf = BytesMut::new();
        encode(&Packet::Publish(publish), &mut buf).unwrap();
        assert_eq!(&buf[..], bytes);
    }

    #[test]
    fn qos1_with_flags_exact_bytes() {
        #[rustfmt::skip]
        let bytes = [
            0x3B, 7,              // PUBLISH, DUP + QoS 1 + RETAIN
            0, 1, b't',           // topic "t"
            0x12, 0x34,           // packet id 0x1234
            0,                    // no properties
            0xFF,                 // payload
        ];
        let expected = Publish {
            dup: true,
            qos: QoS::AtLeastOnce,
            retain: true,
            topic: Some(topic("t")),
            packet_id: id(0x1234),
            properties: PublishProperties::default(),
            payload: Bytes::from_static(&[0xFF]),
        };
        assert_eq!(decode_one(&bytes), Ok(Some(Packet::Publish(expected))));
    }

    #[test]
    fn payload_is_zero_copy() {
        let mut buf = BytesMut::from(&[0x30, 8, 0, 3, b'a', b'/', b'b', 0, b'h', b'i'][..]);
        // Remember where the input buffer lives in memory...
        let start = buf.as_ptr() as usize;
        let end = start + buf.len();

        let Ok(Some(Packet::Publish(publish))) = decode(&mut buf, 1024) else {
            panic!("expected a PUBLISH");
        };
        // ...and check the payload points *inside* it: nothing was copied.
        let payload_at = publish.payload.as_ptr() as usize;
        assert!((start..end).contains(&payload_at));
        assert_eq!(&publish.payload[..], b"hi");
    }

    #[test]
    fn empty_payload_and_properties_round_trip() {
        let mut publish = Publish::new(topic("sensors/1/temp"), Bytes::new());
        publish.qos = QoS::ExactlyOnce;
        publish.packet_id = id(65_535);
        publish.properties = PublishProperties {
            payload_format_indicator: Some(true),
            message_expiry_interval: Some(60),
            topic_alias: Some(3),
            response_topic: Some(topic("replies/1")),
            correlation_data: Some(Bytes::from_static(b"req-7")),
            user_properties: vec![("unit".into(), "C".into())],
            subscription_identifiers: vec![1, 268_435_455],
            content_type: Some("text/plain".into()),
        };
        let packet = Packet::Publish(publish);
        let mut buf = BytesMut::new();
        encode(&packet, &mut buf).unwrap();
        assert_eq!(decode(&mut buf, 1024), Ok(Some(packet)));
    }

    #[test]
    fn empty_topic_with_alias_is_valid() {
        let publish = Publish {
            topic: None,
            properties: PublishProperties {
                topic_alias: Some(1),
                ..PublishProperties::default() // "all other fields from default()"
            },
            ..Publish::new(topic("unused"), &b"x"[..])
        };
        let packet = Packet::Publish(publish);
        let mut buf = BytesMut::new();
        encode(&packet, &mut buf).unwrap();
        assert_eq!(decode(&mut buf, 1024), Ok(Some(packet)));
    }

    #[test]
    fn rejected_publishes() {
        let cases: [(&[u8], DecodeError); 7] = [
            (&[0x36, 3, 0, 1, b't'], DecodeError::InvalidQos(3)),
            (
                &[0x38, 4, 0, 1, b't', 0],
                DecodeError::Malformed("PUBLISH QoS 0 must not set DUP"),
            ),
            (
                &[0x32, 6, 0, 1, b't', 0, 0, 0],
                DecodeError::Malformed("packet identifier must not be 0"),
            ),
            (
                &[0x30, 6, 0, 3, b'a', b'/', b'#', 0],
                DecodeError::InvalidTopicName(kestrel_topic::TopicError::WildcardInName),
            ),
            (
                &[0x30, 3, 0, 0, 0],
                DecodeError::ProtocolViolation("PUBLISH with an empty topic needs a Topic Alias"),
            ),
            (
                &[0x30, 9, 0, 1, b't', 5, 0x11, 0, 0, 0, 1],
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::SessionExpiryInterval,
                    packet: PacketType::Publish,
                },
            ),
            (
                &[0x30, 10, 0, 1, b't', 6, 0x23, 0, 1, 0x23, 0, 2],
                DecodeError::DuplicateProperty(PropertyId::TopicAlias),
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    /// Regression for the `cargo fuzz` finding (ADR-013): publishing to a
    /// `$share/...` topic is rejected with reason code 0x90.
    #[test]
    fn publish_to_share_prefix_is_rejected() {
        let bytes = b"\x30\x0b\x00\x08$share/x\x00";
        let err = decode_one(bytes).unwrap_err();
        assert_eq!(
            err,
            DecodeError::InvalidTopicName(kestrel_topic::TopicError::SharePrefixInName)
        );
        assert_eq!(err.reason_code(), crate::ReasonCode::TopicNameInvalid);
    }

    #[test]
    fn encode_checks_qos_and_packet_id_agree() {
        let mut buf = BytesMut::new();
        let mut publish = Publish::new(topic("t"), Bytes::new());
        publish.qos = QoS::AtLeastOnce; // but no packet id
        assert!(encode(&Packet::Publish(publish.clone()), &mut buf).is_err());

        publish.qos = QoS::AtMostOnce;
        publish.packet_id = id(1); // QoS 0 with a packet id
        assert!(encode(&Packet::Publish(publish), &mut buf).is_err());
    }
}
