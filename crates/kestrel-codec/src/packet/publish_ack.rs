//! PUBACK, PUBREC, PUBREL, PUBCOMP (spec 3.4 – 3.7): the QoS 1/2 handshakes.
//!
//! ```text
//! QoS 1:  sender ──PUBLISH──► receiver ──PUBACK──► sender
//! QoS 2:  sender ──PUBLISH──► receiver ──PUBREC──► sender
//!         sender ──PUBREL───► receiver ──PUBCOMP─► sender
//! ```
//!
//! All four share one layout, so they share one struct, [`PublishAck`]:
//!
//! ```text
//! fixed header   0x40 / 0x50 / 0x62 / 0x70, Remaining Length
//! body           Packet Identifier  u16             always
//!                Reason Code        byte            if Remaining Length >= 3
//!                Properties         block           if Remaining Length >= 4
//! ```
//!
//! Rust has no inheritance; sharing a struct between enum variants
//! (`Packet::PubAck(PublishAck)`, `Packet::PubRec(PublishAck)`, ...) is the
//! usual way to say "same data, different meaning".

use alloc::{string::String, vec::Vec};
use bytes::{BufMut, Bytes, BytesMut};

use crate::encode::write_header;
use crate::primitives::{read_packet_id, read_u8, sum_lens};
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketId, PacketType, ReasonCode};

/// The body of a PUBACK, PUBREC, PUBREL or PUBCOMP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishAck {
    /// The packet id of the PUBLISH (or PUBREL) being acknowledged.
    pub packet_id: PacketId,
    /// Outcome. `Success` unless something went wrong.
    pub reason_code: ReasonCode,
    /// Optional diagnostics.
    pub properties: AckProperties,
}

/// Properties of every acknowledgement packet: PUBACK, PUBREC, PUBREL,
/// PUBCOMP, SUBACK and UNSUBACK all allow exactly these two.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AckProperties {
    /// Human-readable diagnostic text.
    pub reason_string: Option<String>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
}

impl PublishAck {
    /// A successful acknowledgement without properties.
    #[must_use]
    pub fn new(packet_id: PacketId) -> Self {
        Self {
            packet_id,
            reason_code: ReasonCode::Success,
            properties: AckProperties::default(),
        }
    }

    /// Decodes the body. `packet` says which of the four this is, because
    /// each one allows different reason codes.
    pub(crate) fn decode(packet: PacketType, body: &mut Bytes) -> Result<Self, DecodeError> {
        let packet_id = read_packet_id(body)?;

        // Remaining Length 2: no reason code, means Success.
        if body.is_empty() {
            return Ok(Self::new(packet_id));
        }

        let reason_code = ReasonCode::try_from(read_u8(body)?)?;
        if !is_allowed(packet, reason_code) {
            return Err(DecodeError::ReasonCodeNotAllowed {
                code: reason_code,
                packet,
            });
        }

        // Remaining Length 3: no properties.
        let properties = if body.is_empty() {
            AckProperties::default()
        } else {
            AckProperties::decode(packet, body)?
        };

        Ok(Self {
            packet_id,
            reason_code,
            properties,
        })
    }

    /// Encodes as `packet` (one of the four types), using the shortest form.
    pub(crate) fn encode(&self, packet: PacketType, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if !is_allowed(packet, self.reason_code) {
            return Err(EncodeError::ReasonCodeNotAllowed {
                code: self.reason_code,
                packet,
            });
        }
        // PUBREL is the one with fixed header flags 0b0010 (spec table 2-2).
        let flags = if packet == PacketType::PubRel {
            0b0010
        } else {
            0
        };
        let props = self.properties.to_list();

        let remaining = match (self.reason_code, props.is_empty()) {
            (ReasonCode::Success, true) => 2,
            (_, true) => 3,
            (_, false) => sum_lens(&[3, properties::block_len(&props)]),
        };

        write_header(packet, flags, remaining, buf)?;
        buf.put_u16(self.packet_id.get());
        if remaining >= 3 {
            buf.put_u8(self.reason_code as u8);
        }
        if !props.is_empty() {
            properties::write_block(&props, buf)?;
        }
        Ok(())
    }
}

impl AckProperties {
    /// `pub(crate)`: also used by SUBACK / UNSUBACK in `subscribe_ack.rs`.
    pub(crate) fn decode(packet: PacketType, body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut p = Self::default();
        for property in properties::read_block(body)? {
            let property = property?;
            let id = property.id();
            match property {
                Property::ReasonString(v) => set_once(&mut p.reason_string, v, id)?,
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet,
                    });
                }
            }
        }
        Ok(p)
    }

    pub(crate) fn to_list(&self) -> Vec<Property> {
        let mut list = Vec::new();
        if let Some(v) = &self.reason_string {
            list.push(Property::ReasonString(v.clone()));
        }
        for (k, v) in &self.user_properties {
            list.push(Property::UserProperty(k.clone(), v.clone()));
        }
        list
    }
}

/// Reason codes allowed per packet (spec tables 3-4, 3-5, 3-6, 3-7).
fn is_allowed(packet: PacketType, code: ReasonCode) -> bool {
    use ReasonCode as R;
    match packet {
        // PUBACK and PUBREC: the receiver's verdict on the PUBLISH.
        PacketType::PubAck | PacketType::PubRec => matches!(
            code,
            R::Success
                | R::NoMatchingSubscribers
                | R::UnspecifiedError
                | R::ImplementationSpecificError
                | R::NotAuthorized
                | R::TopicNameInvalid
                | R::PacketIdentifierInUse
                | R::QuotaExceeded
                | R::PayloadFormatInvalid
        ),
        // PUBREL and PUBCOMP: only "ok" or "I don't know that packet id".
        PacketType::PubRel | PacketType::PubComp => {
            matches!(code, R::Success | R::PacketIdentifierNotFound)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, PropertyId, decode, encode};

    fn pid(n: u16) -> PacketId {
        PacketId::new(n).unwrap()
    }

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn encode_one(packet: &Packet) -> Vec<u8> {
        let mut buf = BytesMut::new();
        encode(packet, &mut buf).unwrap();
        buf.to_vec()
    }

    #[test]
    fn shortest_form_for_each_type() {
        let ack = PublishAck::new(pid(1));
        let cases = [
            (Packet::PubAck(ack.clone()), [0x40, 2, 0, 1]),
            (Packet::PubRec(ack.clone()), [0x50, 2, 0, 1]),
            (Packet::PubRel(ack.clone()), [0x62, 2, 0, 1]),
            (Packet::PubComp(ack), [0x70, 2, 0, 1]),
        ];
        for (packet, bytes) in cases {
            assert_eq!(encode_one(&packet), bytes, "{packet:?}");
            assert_eq!(decode_one(&bytes), Ok(Some(packet)));
        }
    }

    #[test]
    fn reason_code_only() {
        let mut ack = PublishAck::new(pid(0x0102));
        ack.reason_code = ReasonCode::NoMatchingSubscribers;
        let packet = Packet::PubRec(ack);
        assert_eq!(encode_one(&packet), [0x50, 3, 0x01, 0x02, 0x10]);
        assert_eq!(decode_one(&[0x50, 3, 0x01, 0x02, 0x10]), Ok(Some(packet)));
    }

    #[test]
    fn with_properties_round_trip() {
        let ack = PublishAck {
            packet_id: pid(9),
            reason_code: ReasonCode::QuotaExceeded,
            properties: AckProperties {
                reason_string: Some("queue full".into()),
                user_properties: vec![("retry-after".into(), "5".into())],
            },
        };
        let packet = Packet::PubAck(ack);
        let bytes = encode_one(&packet);
        assert_eq!(decode_one(&bytes), Ok(Some(packet)));
    }

    #[test]
    fn success_with_properties_keeps_reason_byte() {
        // Properties force the long form, even for Success.
        let mut ack = PublishAck::new(pid(1));
        ack.properties.reason_string = Some("ok".into());
        let bytes = encode_one(&Packet::PubComp(ack));
        assert_eq!(bytes, [0x70, 9, 0, 1, 0x00, 5, 0x1F, 0, 2, b'o', b'k']);
    }

    #[test]
    fn rejected_acks() {
        let cases: [(&[u8], DecodeError); 5] = [
            (
                &[0x40, 2, 0, 0],
                DecodeError::Malformed("packet identifier must not be 0"),
            ),
            (&[0x40, 1, 0], DecodeError::UnexpectedEof),
            // PUBCOMP can't say "no matching subscribers".
            (
                &[0x70, 3, 0, 1, 0x10],
                DecodeError::ReasonCodeNotAllowed {
                    code: ReasonCode::NoMatchingSubscribers,
                    packet: PacketType::PubComp,
                },
            ),
            // PUBREL with flags 0000 instead of 0010.
            (
                &[0x60, 2, 0, 1],
                DecodeError::InvalidFlags {
                    packet_type: PacketType::PubRel,
                    flags: 0,
                },
            ),
            // Content Type isn't allowed in acks.
            (
                &[0x40, 7, 0, 1, 0, 3, 0x03, 0, 0],
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::ContentType,
                    packet: PacketType::PubAck,
                },
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn encode_rejects_wrong_reason_code() {
        let mut ack = PublishAck::new(pid(1));
        ack.reason_code = ReasonCode::NotAuthorized; // fine for PUBACK...
        let mut buf = BytesMut::new();
        assert!(encode(&Packet::PubAck(ack.clone()), &mut buf).is_ok());
        // ...but not for PUBREL.
        assert!(encode(&Packet::PubRel(ack), &mut buf).is_err());
    }
}
