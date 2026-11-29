//! SUBACK (spec 3.9) and UNSUBACK (spec 3.11): one reason code per filter.
//!
//! ```text
//! fixed header   0x90 (SUBACK) / 0xB0 (UNSUBACK), Remaining Length
//! body           Packet Identifier   u16
//!                Properties          block (always present)
//!                payload: one Reason Code byte per filter, in request order
//! ```
//!
//! Like the PUBLISH acks, both packets share one struct ([`SubscribeAck`]);
//! only the allowed reason codes differ.

use alloc::vec::Vec;
use bytes::{BufMut, Bytes, BytesMut};

use crate::encode::write_header;
use crate::primitives::{read_packet_id, read_u8, sum_lens};
use crate::properties;
use crate::{AckProperties, DecodeError, EncodeError, PacketId, PacketType, ReasonCode};

/// The body of a SUBACK or UNSUBACK packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeAck {
    /// Packet id of the SUBSCRIBE / UNSUBSCRIBE being answered.
    pub packet_id: PacketId,
    /// Optional diagnostics.
    pub properties: AckProperties,
    /// One per filter, same order as the request. For SUBACK, success codes
    /// say which QoS was granted (`Success` = QoS 0, `GrantedQos1`, `GrantedQos2`).
    pub reason_codes: Vec<ReasonCode>,
}

impl SubscribeAck {
    /// An ack without properties.
    #[must_use]
    pub fn new(packet_id: PacketId, reason_codes: Vec<ReasonCode>) -> Self {
        Self {
            packet_id,
            properties: AckProperties::default(),
            reason_codes,
        }
    }

    pub(crate) fn decode(packet: PacketType, body: &mut Bytes) -> Result<Self, DecodeError> {
        let packet_id = read_packet_id(body)?;
        let properties = AckProperties::decode(packet, body)?;

        let mut reason_codes = Vec::with_capacity(body.len()); // one byte each
        while !body.is_empty() {
            let code = ReasonCode::try_from(read_u8(body)?)?;
            if !is_allowed(packet, code) {
                return Err(DecodeError::ReasonCodeNotAllowed { code, packet });
            }
            reason_codes.push(code);
        }
        if reason_codes.is_empty() {
            return Err(DecodeError::ProtocolViolation(
                "acknowledgement without reason codes",
            ));
        }

        Ok(Self {
            packet_id,
            properties,
            reason_codes,
        })
    }

    pub(crate) fn encode(&self, packet: PacketType, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if self.reason_codes.is_empty() {
            return Err(EncodeError::Invalid("acknowledgement without reason codes"));
        }
        // `find` returns the first element that matches, as an Option.
        if let Some(&code) = self.reason_codes.iter().find(|c| !is_allowed(packet, **c)) {
            return Err(EncodeError::ReasonCodeNotAllowed { code, packet });
        }

        let props = self.properties.to_list();
        let remaining = sum_lens(&[2, properties::block_len(&props), self.reason_codes.len()]);

        write_header(packet, 0, remaining, buf)?;
        buf.put_u16(self.packet_id.get());
        properties::write_block(&props, buf)?;
        for code in &self.reason_codes {
            buf.put_u8(*code as u8);
        }
        Ok(())
    }
}

/// Reason codes allowed per packet (spec tables 3-8 and 3-9).
fn is_allowed(packet: PacketType, code: ReasonCode) -> bool {
    use ReasonCode as R;
    match packet {
        PacketType::SubAck => matches!(
            code,
            R::Success
                | R::GrantedQos1
                | R::GrantedQos2
                | R::UnspecifiedError
                | R::ImplementationSpecificError
                | R::NotAuthorized
                | R::TopicFilterInvalid
                | R::PacketIdentifierInUse
                | R::QuotaExceeded
                | R::SharedSubscriptionsNotSupported
                | R::SubscriptionIdentifiersNotSupported
                | R::WildcardSubscriptionsNotSupported
        ),
        PacketType::UnsubAck => matches!(
            code,
            R::Success
                | R::NoSubscriptionExisted
                | R::UnspecifiedError
                | R::ImplementationSpecificError
                | R::NotAuthorized
                | R::TopicFilterInvalid
                | R::PacketIdentifierInUse
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, decode, encode};

    fn pid(n: u16) -> PacketId {
        PacketId::new(n).unwrap()
    }

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn encode_one(packet: &Packet) -> Result<Vec<u8>, EncodeError> {
        let mut buf = BytesMut::new();
        encode(packet, &mut buf)?;
        Ok(buf.to_vec())
    }

    #[test]
    fn suback_exact_bytes() {
        let ack = SubscribeAck::new(
            pid(10),
            vec![ReasonCode::GrantedQos1, ReasonCode::NotAuthorized],
        );
        let packet = Packet::SubAck(ack);
        let bytes = [0x90, 5, 0, 10, 0, 0x01, 0x87];
        assert_eq!(encode_one(&packet).unwrap(), bytes);
        assert_eq!(decode_one(&bytes), Ok(Some(packet)));
    }

    #[test]
    fn unsuback_exact_bytes() {
        let ack = SubscribeAck::new(
            pid(2),
            vec![ReasonCode::Success, ReasonCode::NoSubscriptionExisted],
        );
        let packet = Packet::UnsubAck(ack);
        let bytes = [0xB0, 5, 0, 2, 0, 0x00, 0x11];
        assert_eq!(encode_one(&packet).unwrap(), bytes);
        assert_eq!(decode_one(&bytes), Ok(Some(packet)));
    }

    #[test]
    fn with_properties_round_trip() {
        let mut ack = SubscribeAck::new(pid(7), vec![ReasonCode::QuotaExceeded]);
        ack.properties.reason_string = Some("100 subscriptions max".into());
        let packet = Packet::SubAck(ack);
        let bytes = encode_one(&packet).unwrap();
        assert_eq!(decode_one(&bytes), Ok(Some(packet)));
    }

    #[test]
    fn rejected() {
        let cases: [(&[u8], DecodeError); 4] = [
            // No reason codes.
            (
                &[0x90, 3, 0, 1, 0],
                DecodeError::ProtocolViolation("acknowledgement without reason codes"),
            ),
            // "Granted QoS 1" makes no sense in UNSUBACK.
            (
                &[0xB0, 4, 0, 1, 0, 0x01],
                DecodeError::ReasonCodeNotAllowed {
                    code: ReasonCode::GrantedQos1,
                    packet: PacketType::UnsubAck,
                },
            ),
            // "No subscription existed" makes no sense in SUBACK.
            (
                &[0x90, 4, 0, 1, 0, 0x11],
                DecodeError::ReasonCodeNotAllowed {
                    code: ReasonCode::NoSubscriptionExisted,
                    packet: PacketType::SubAck,
                },
            ),
            // Property block is mandatory (no short form like PUBACK has).
            (&[0x90, 2, 0, 1], DecodeError::UnexpectedEof),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn encode_rejects_wrong_codes() {
        let bad = Packet::UnsubAck(SubscribeAck::new(pid(1), vec![ReasonCode::GrantedQos2]));
        assert!(encode_one(&bad).is_err());
        let empty = Packet::SubAck(SubscribeAck::new(pid(1), vec![]));
        assert!(encode_one(&empty).is_err());
    }
}
