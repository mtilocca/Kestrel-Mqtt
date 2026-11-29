//! CONNACK (spec 3.2): the server's answer to CONNECT.
//!
//! ```text
//! fixed header      0x20, Remaining Length
//! variable header   Acknowledge Flags  byte: bit 0 = Session Present, bits 7-1 = 0
//!                   Reason Code        byte
//!                   Properties         block (always present, may be empty)
//! ```
//!
//! The properties are how the server tells the client its limits: Receive
//! Maximum, Maximum QoS, Maximum Packet Size, Topic Alias Maximum, and which
//! optional features (retain, wildcards, shared subscriptions...) it supports.

use alloc::{string::String, vec::Vec};
use bytes::{BufMut, Bytes, BytesMut};

use crate::encode::write_header;
use crate::primitives::{read_u8, sum_lens};
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketType, QoS, ReasonCode};

const FLAG_SESSION_PRESENT: u8 = 0b0000_0001;

/// A CONNACK packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnAck {
    /// The server resumed an existing session for this client.
    /// Must be false when `reason_code` is an error.
    pub session_present: bool,
    /// `Success`, or why the connection is refused.
    pub reason_code: ReasonCode,
    /// CONNACK properties.
    pub properties: ConnAckProperties,
}

/// Properties allowed in CONNACK (spec 3.2.2.3). Absent = the spec default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnAckProperties {
    /// Session expiry the server actually uses, if it overrides the client's.
    pub session_expiry_interval: Option<u32>,
    /// Max QoS 1/2 messages the server processes at once. Absent = 65,535.
    pub receive_maximum: Option<u16>,
    /// Highest QoS the server supports. Absent = QoS 2.
    /// `Some(QoS::ExactlyOnce)` is never sent (it means the same as absent).
    pub maximum_qos: Option<QoS>,
    /// Whether retained messages are supported. Absent = yes.
    pub retain_available: Option<bool>,
    /// Largest packet the server accepts. Absent = no limit.
    pub maximum_packet_size: Option<u32>,
    /// Client ID the server picked, when the client sent an empty one.
    pub assigned_client_identifier: Option<String>,
    /// Highest topic alias the server accepts. Absent / 0 = none.
    pub topic_alias_maximum: Option<u16>,
    /// Human-readable diagnostic text.
    pub reason_string: Option<String>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
    /// Whether wildcard subscriptions are supported. Absent = yes.
    pub wildcard_subscription_available: Option<bool>,
    /// Whether subscription identifiers are supported. Absent = yes.
    pub subscription_identifiers_available: Option<bool>,
    /// Whether shared subscriptions are supported. Absent = yes.
    pub shared_subscription_available: Option<bool>,
    /// Keep-alive the client must use instead of its own.
    pub server_keep_alive: Option<u16>,
    /// Base for response topics (request/response pattern).
    pub response_information: Option<String>,
    /// Another server the client should use.
    pub server_reference: Option<String>,
    /// Enhanced authentication method.
    pub authentication_method: Option<String>,
    /// Enhanced authentication data.
    pub authentication_data: Option<Bytes>,
}

impl ConnAck {
    /// A CONNACK with the given result, no session, no properties.
    #[must_use]
    pub fn new(reason_code: ReasonCode) -> Self {
        Self {
            session_present: false,
            reason_code,
            properties: ConnAckProperties::default(),
        }
    }

    pub(crate) fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let flags = read_u8(body)?;
        if flags & !FLAG_SESSION_PRESENT != 0 {
            // `!x` on an integer is bitwise NOT: "any bit except bit 0".
            return Err(DecodeError::Malformed("CONNACK reserved flags must be 0"));
        }
        let session_present = flags & FLAG_SESSION_PRESENT != 0;

        let reason_code = ReasonCode::try_from(read_u8(body)?)?;
        if !is_allowed(reason_code) {
            return Err(DecodeError::ReasonCodeNotAllowed {
                code: reason_code,
                packet: PacketType::ConnAck,
            });
        }
        if session_present && reason_code.is_error() {
            return Err(DecodeError::ProtocolViolation(
                "CONNACK with an error reason code must not set Session Present",
            ));
        }

        let properties = ConnAckProperties::decode(body)?;
        Ok(Self {
            session_present,
            reason_code,
            properties,
        })
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if !is_allowed(self.reason_code) {
            return Err(EncodeError::ReasonCodeNotAllowed {
                code: self.reason_code,
                packet: PacketType::ConnAck,
            });
        }
        if self.session_present && self.reason_code.is_error() {
            return Err(EncodeError::Invalid(
                "CONNACK with an error reason code must not set Session Present",
            ));
        }

        let props = self.properties.to_list();
        let remaining = sum_lens(&[1, 1, properties::block_len(&props)]);

        write_header(PacketType::ConnAck, 0, remaining, buf)?;
        buf.put_u8(if self.session_present {
            FLAG_SESSION_PRESENT
        } else {
            0
        });
        buf.put_u8(self.reason_code as u8);
        properties::write_block(&props, buf)
    }
}

impl ConnAckProperties {
    fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut p = Self::default();
        for property in properties::read_block(body)? {
            let property = property?;
            let id = property.id();
            match property {
                Property::SessionExpiryInterval(v) => {
                    set_once(&mut p.session_expiry_interval, v, id)?;
                }
                Property::ReceiveMaximum(v) => set_once(&mut p.receive_maximum, v, id)?,
                // Already checked to be 0 or 1 by the property layer.
                Property::MaximumQos(v) => set_once(&mut p.maximum_qos, QoS::try_from(v)?, id)?,
                Property::RetainAvailable(v) => set_once(&mut p.retain_available, v, id)?,
                Property::MaximumPacketSize(v) => set_once(&mut p.maximum_packet_size, v, id)?,
                Property::AssignedClientIdentifier(v) => {
                    set_once(&mut p.assigned_client_identifier, v, id)?;
                }
                Property::TopicAliasMaximum(v) => set_once(&mut p.topic_alias_maximum, v, id)?,
                Property::ReasonString(v) => set_once(&mut p.reason_string, v, id)?,
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                Property::WildcardSubscriptionAvailable(v) => {
                    set_once(&mut p.wildcard_subscription_available, v, id)?;
                }
                Property::SubscriptionIdentifierAvailable(v) => {
                    set_once(&mut p.subscription_identifiers_available, v, id)?;
                }
                Property::SharedSubscriptionAvailable(v) => {
                    set_once(&mut p.shared_subscription_available, v, id)?;
                }
                Property::ServerKeepAlive(v) => set_once(&mut p.server_keep_alive, v, id)?,
                Property::ResponseInformation(v) => {
                    set_once(&mut p.response_information, v, id)?;
                }
                Property::ServerReference(v) => set_once(&mut p.server_reference, v, id)?,
                Property::AuthenticationMethod(v) => {
                    set_once(&mut p.authentication_method, v, id)?;
                }
                Property::AuthenticationData(v) => set_once(&mut p.authentication_data, v, id)?,
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet: PacketType::ConnAck,
                    });
                }
            }
        }
        if p.authentication_data.is_some() && p.authentication_method.is_none() {
            return Err(DecodeError::ProtocolViolation(
                "Authentication Data without Authentication Method",
            ));
        }
        Ok(p)
    }

    fn to_list(&self) -> Vec<Property> {
        let mut list = Vec::new();
        if let Some(v) = self.session_expiry_interval {
            list.push(Property::SessionExpiryInterval(v));
        }
        if let Some(v) = self.receive_maximum {
            list.push(Property::ReceiveMaximum(v));
        }
        // Only 0 and 1 may be sent; "2" is expressed by leaving it out.
        match self.maximum_qos {
            Some(qos @ (QoS::AtMostOnce | QoS::AtLeastOnce)) => {
                list.push(Property::MaximumQos(qos as u8));
            }
            Some(QoS::ExactlyOnce) | None => {}
        }
        if let Some(v) = self.retain_available {
            list.push(Property::RetainAvailable(v));
        }
        if let Some(v) = self.maximum_packet_size {
            list.push(Property::MaximumPacketSize(v));
        }
        if let Some(v) = &self.assigned_client_identifier {
            list.push(Property::AssignedClientIdentifier(v.clone()));
        }
        if let Some(v) = self.topic_alias_maximum {
            list.push(Property::TopicAliasMaximum(v));
        }
        if let Some(v) = &self.reason_string {
            list.push(Property::ReasonString(v.clone()));
        }
        for (k, v) in &self.user_properties {
            list.push(Property::UserProperty(k.clone(), v.clone()));
        }
        if let Some(v) = self.wildcard_subscription_available {
            list.push(Property::WildcardSubscriptionAvailable(v));
        }
        if let Some(v) = self.subscription_identifiers_available {
            list.push(Property::SubscriptionIdentifierAvailable(v));
        }
        if let Some(v) = self.shared_subscription_available {
            list.push(Property::SharedSubscriptionAvailable(v));
        }
        if let Some(v) = self.server_keep_alive {
            list.push(Property::ServerKeepAlive(v));
        }
        if let Some(v) = &self.response_information {
            list.push(Property::ResponseInformation(v.clone()));
        }
        if let Some(v) = &self.server_reference {
            list.push(Property::ServerReference(v.clone()));
        }
        if let Some(v) = &self.authentication_method {
            list.push(Property::AuthenticationMethod(v.clone()));
        }
        if let Some(v) = &self.authentication_data {
            list.push(Property::AuthenticationData(v.clone()));
        }
        list
    }
}

/// Reason codes a CONNACK may carry (spec table 3-1).
fn is_allowed(code: ReasonCode) -> bool {
    use ReasonCode as R;
    matches!(
        code,
        R::Success
            | R::UnspecifiedError
            | R::MalformedPacket
            | R::ProtocolError
            | R::ImplementationSpecificError
            | R::UnsupportedProtocolVersion
            | R::ClientIdentifierNotValid
            | R::BadUserNameOrPassword
            | R::NotAuthorized
            | R::ServerUnavailable
            | R::ServerBusy
            | R::Banned
            | R::BadAuthenticationMethod
            | R::TopicNameInvalid
            | R::PacketTooLarge
            | R::QuotaExceeded
            | R::PayloadFormatInvalid
            | R::RetainNotSupported
            | R::QosNotSupported
            | R::UseAnotherServer
            | R::ServerMoved
            | R::ConnectionRateExceeded
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, PropertyId, decode, encode};

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn encode_one(connack: ConnAck) -> Result<Vec<u8>, EncodeError> {
        let mut buf = BytesMut::new();
        encode(&Packet::ConnAck(Box::new(connack)), &mut buf)?;
        Ok(buf.to_vec())
    }

    #[test]
    fn minimal_exact_bytes() {
        let ok = ConnAck::new(ReasonCode::Success);
        assert_eq!(encode_one(ok.clone()), Ok(vec![0x20, 3, 0x00, 0x00, 0x00]));
        assert_eq!(
            decode_one(&[0x20, 3, 0x00, 0x00, 0x00]),
            Ok(Some(Packet::ConnAck(Box::new(ok))))
        );

        let mut resumed = ConnAck::new(ReasonCode::Success);
        resumed.session_present = true;
        assert_eq!(encode_one(resumed), Ok(vec![0x20, 3, 0x01, 0x00, 0x00]));
    }

    #[test]
    fn server_limits_round_trip() {
        let connack = ConnAck {
            session_present: false,
            reason_code: ReasonCode::Success,
            properties: ConnAckProperties {
                session_expiry_interval: Some(600),
                receive_maximum: Some(32),
                maximum_qos: Some(QoS::AtLeastOnce),
                retain_available: Some(true),
                maximum_packet_size: Some(262_144),
                assigned_client_identifier: Some("kestrel-7f3a".into()),
                topic_alias_maximum: Some(16),
                reason_string: None,
                user_properties: vec![("broker".into(), "kestrel".into())],
                wildcard_subscription_available: Some(true),
                subscription_identifiers_available: Some(true),
                shared_subscription_available: Some(false),
                server_keep_alive: Some(120),
                response_information: Some("resp/".into()),
                server_reference: None,
                authentication_method: None,
                authentication_data: None,
            },
        };
        let bytes = encode_one(connack.clone()).unwrap();
        assert_eq!(
            decode_one(&bytes),
            Ok(Some(Packet::ConnAck(Box::new(connack))))
        );
    }

    #[test]
    fn maximum_qos_2_is_sent_as_absent() {
        let mut connack = ConnAck::new(ReasonCode::Success);
        connack.properties.maximum_qos = Some(QoS::ExactlyOnce);
        assert_eq!(encode_one(connack), Ok(vec![0x20, 3, 0x00, 0x00, 0x00]));
    }

    #[test]
    fn refusal() {
        let bytes = encode_one(ConnAck::new(ReasonCode::BadUserNameOrPassword)).unwrap();
        assert_eq!(bytes, [0x20, 3, 0x00, 0x86, 0x00]);
    }

    #[test]
    fn rejected_connacks() {
        let cases: [(&[u8], DecodeError); 5] = [
            (
                &[0x20, 3, 0x02, 0x00, 0x00],
                DecodeError::Malformed("CONNACK reserved flags must be 0"),
            ),
            (
                &[0x20, 3, 0x01, 0x87, 0x00],
                DecodeError::ProtocolViolation(
                    "CONNACK with an error reason code must not set Session Present",
                ),
            ),
            (
                &[0x20, 3, 0x00, 0x8E, 0x00], // Session taken over: DISCONNECT only
                DecodeError::ReasonCodeNotAllowed {
                    code: ReasonCode::SessionTakenOver,
                    packet: PacketType::ConnAck,
                },
            ),
            (
                &[0x20, 6, 0x00, 0x00, 3, 0x23, 0, 1], // Topic Alias: PUBLISH only
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::TopicAlias,
                    packet: PacketType::ConnAck,
                },
            ),
            (&[0x20, 2, 0x00, 0x00], DecodeError::UnexpectedEof), // no property length
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn encode_refuses_session_present_on_error() {
        let mut connack = ConnAck::new(ReasonCode::NotAuthorized);
        connack.session_present = true;
        assert!(matches!(encode_one(connack), Err(EncodeError::Invalid(_))));
    }
}
