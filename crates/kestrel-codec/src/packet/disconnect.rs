//! DISCONNECT (spec 3.14): the last packet either side sends before closing.
//!
//! ```text
//! fixed header   0xE0, Remaining Length
//! body           Reason Code (1 byte)    } both optional, see below
//!                Properties (block)      }
//! ```
//!
//! The body has three valid shapes, to save bytes in the common case:
//!
//! | Remaining Length | Meaning                                   |
//! |------------------|-------------------------------------------|
//! | 0                | Reason Code 0x00 (normal), no properties  |
//! | 1                | Reason Code only, no properties           |
//! | 2 or more        | Reason Code, then a property block        |

use alloc::{string::String, vec::Vec};
use bytes::{BufMut, Bytes, BytesMut};

use crate::encode::write_header;
use crate::primitives::read_u8;
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketType, ReasonCode};

/// A DISCONNECT packet.
///
/// Fields are `pub`: this is plain data, like a Go struct with exported
/// fields. There is nothing to protect, every combination is valid
/// (except a reason code DISCONNECT can't carry, which encode rejects).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disconnect {
    /// Why the connection is being closed.
    pub reason_code: ReasonCode,
    /// Optional extra information.
    pub properties: DisconnectProperties,
}

/// The properties allowed in DISCONNECT.
///
/// Each single-valued property is an `Option`: `None` means "not sent".
/// `#[derive(Default)]` gives `None` / empty `Vec` for every field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisconnectProperties {
    /// Client to server only: new session expiry, in seconds.
    pub session_expiry_interval: Option<u32>,
    /// Human-readable diagnostic text. Must not be parsed by the receiver.
    pub reason_string: Option<String>,
    /// Server to client: "use this other server instead".
    pub server_reference: Option<String>,
    /// Application-defined name/value pairs. May repeat, order is kept.
    pub user_properties: Vec<(String, String)>,
}

impl Disconnect {
    /// A DISCONNECT with the given reason and no properties.
    #[must_use]
    pub fn new(reason_code: ReasonCode) -> Self {
        Self {
            reason_code,
            properties: DisconnectProperties::default(),
        }
    }

    /// Decodes the body (everything after the fixed header).
    pub(crate) fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        // Shape 1: empty body means "normal disconnection".
        if body.is_empty() {
            return Ok(Self::new(ReasonCode::Success));
        }

        // `?` after `try_from` works because both return `DecodeError`.
        let reason_code = ReasonCode::try_from(read_u8(body)?)?;
        if !is_allowed(reason_code) {
            return Err(DecodeError::ReasonCodeNotAllowed {
                code: reason_code,
                packet: PacketType::Disconnect,
            });
        }

        // Shape 2: reason code only. Shape 3: a property block follows.
        let properties = if body.is_empty() {
            DisconnectProperties::default()
        } else {
            DisconnectProperties::decode(body)?
        };

        Ok(Self {
            reason_code,
            properties,
        })
    }

    /// Encodes the whole packet, header included, using the shortest shape.
    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if !is_allowed(self.reason_code) {
            return Err(EncodeError::ReasonCodeNotAllowed {
                code: self.reason_code,
                packet: PacketType::Disconnect,
            });
        }

        let props = self.properties.to_list();
        let code = self.reason_code as u8;

        if props.is_empty() {
            if self.reason_code == ReasonCode::Success {
                return write_header(PacketType::Disconnect, 0, 0, buf); // shape 1
            }
            write_header(PacketType::Disconnect, 0, 1, buf)?; // shape 2
            buf.put_u8(code);
            return Ok(());
        }

        // Shape 3: Remaining Length = 1 (reason code) + property block.
        let remaining = properties::block_len(&props).saturating_add(1);
        write_header(PacketType::Disconnect, 0, remaining, buf)?;
        buf.put_u8(code);
        properties::write_block(&props, buf)
    }
}

impl DisconnectProperties {
    /// Reads a property block and keeps only what DISCONNECT allows.
    fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut props = Self::default();

        for property in properties::read_block(body)? {
            let property = property?; // stop at the first malformed property
            let id = property.id();

            // Move each value into its field. A property that DISCONNECT
            // doesn't allow lands in the `other` arm and is rejected.
            match property {
                Property::SessionExpiryInterval(v) => {
                    set_once(&mut props.session_expiry_interval, v, id)?;
                }
                Property::ReasonString(v) => set_once(&mut props.reason_string, v, id)?,
                Property::ServerReference(v) => set_once(&mut props.server_reference, v, id)?,
                Property::UserProperty(name, value) => props.user_properties.push((name, value)),
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet: PacketType::Disconnect,
                    });
                }
            }
        }
        Ok(props)
    }

    /// Turns the named fields back into a list of properties for encoding.
    ///
    /// This clones the strings. DISCONNECT is rare, so simple beats fast here;
    /// the PUBLISH hot path will get a borrow-based version when we measure it.
    fn to_list(&self) -> Vec<Property> {
        let mut list = Vec::new();
        // `if let Some(x) = opt` runs the block only when the option has a value.
        if let Some(v) = self.session_expiry_interval {
            list.push(Property::SessionExpiryInterval(v));
        }
        if let Some(v) = &self.reason_string {
            list.push(Property::ReasonString(v.clone()));
        }
        if let Some(v) = &self.server_reference {
            list.push(Property::ServerReference(v.clone()));
        }
        for (name, value) in &self.user_properties {
            list.push(Property::UserProperty(name.clone(), value.clone()));
        }
        list
    }
}

/// Reason codes a DISCONNECT may carry (spec table 3-10).
fn is_allowed(code: ReasonCode) -> bool {
    use ReasonCode as R;
    // `matches!` is a macro: true if `code` fits any of the `|` patterns.
    matches!(
        code,
        R::Success
            | R::DisconnectWithWillMessage
            | R::UnspecifiedError
            | R::MalformedPacket
            | R::ProtocolError
            | R::ImplementationSpecificError
            | R::NotAuthorized
            | R::ServerBusy
            | R::ServerShuttingDown
            | R::KeepAliveTimeout
            | R::SessionTakenOver
            | R::TopicFilterInvalid
            | R::TopicNameInvalid
            | R::ReceiveMaximumExceeded
            | R::TopicAliasInvalid
            | R::PacketTooLarge
            | R::MessageRateTooHigh
            | R::QuotaExceeded
            | R::AdministrativeAction
            | R::PayloadFormatInvalid
            | R::RetainNotSupported
            | R::QosNotSupported
            | R::UseAnotherServer
            | R::ServerMoved
            | R::SharedSubscriptionsNotSupported
            | R::ConnectionRateExceeded
            | R::MaximumConnectTime
            | R::SubscriptionIdentifiersNotSupported
            | R::WildcardSubscriptionsNotSupported
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, PropertyId, decode, encode};

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn encode_one(disconnect: Disconnect) -> Vec<u8> {
        let mut buf = BytesMut::new();
        encode(&Packet::Disconnect(disconnect), &mut buf).unwrap();
        buf.to_vec()
    }

    #[test]
    fn three_wire_shapes() {
        let normal = Disconnect::new(ReasonCode::Success);
        let taken_over = Disconnect::new(ReasonCode::SessionTakenOver);

        // Shape 1: empty body.
        assert_eq!(
            decode_one(&[0xE0, 0x00]),
            Ok(Some(Packet::Disconnect(normal.clone())))
        );
        assert_eq!(encode_one(normal), [0xE0, 0x00]);

        // Shape 2: reason code only.
        assert_eq!(
            decode_one(&[0xE0, 0x01, 0x8E]),
            Ok(Some(Packet::Disconnect(taken_over.clone())))
        );
        assert_eq!(encode_one(taken_over), [0xE0, 0x01, 0x8E]);

        // Shape 3 with an empty property block is valid too (just not minimal).
        assert_eq!(
            decode_one(&[0xE0, 0x02, 0x00, 0x00]),
            Ok(Some(Packet::Disconnect(Disconnect::new(
                ReasonCode::Success
            ))))
        );
    }

    #[test]
    fn with_properties() {
        #[rustfmt::skip]
        let bytes = [
            0xE0, 18,                    // DISCONNECT, remaining length
            0x8B,                        // reason: Server shutting down
            16,                          // property length
            0x11, 0, 0, 0, 30,           // Session Expiry Interval = 30
            0x1F, 0, 3, b'b', b'y', b'e',// Reason String "bye"
            0x26, 0, 0, 0, 0,            // User Property ("", "")
        ];
        let expected = Disconnect {
            reason_code: ReasonCode::ServerShuttingDown,
            properties: DisconnectProperties {
                session_expiry_interval: Some(30),
                reason_string: Some("bye".into()),
                server_reference: None,
                user_properties: vec![(String::new(), String::new())],
            },
        };
        assert_eq!(
            decode_one(&bytes),
            Ok(Some(Packet::Disconnect(expected.clone())))
        );
        assert_eq!(encode_one(expected), bytes);
    }

    #[test]
    fn user_properties_keep_order_and_may_repeat() {
        let mut d = Disconnect::new(ReasonCode::Success);
        d.properties.user_properties = vec![
            ("b".into(), "1".into()),
            ("a".into(), "2".into()),
            ("b".into(), "3".into()),
        ];
        let bytes = encode_one(d.clone());
        assert_eq!(decode_one(&bytes), Ok(Some(Packet::Disconnect(d))));
    }

    #[test]
    fn rule_violations() {
        let cases: [(&[u8], DecodeError); 4] = [
            // Granted QoS 1 is a SUBACK code, not a DISCONNECT one.
            (
                &[0xE0, 0x01, 0x01],
                DecodeError::ReasonCodeNotAllowed {
                    code: ReasonCode::GrantedQos1,
                    packet: PacketType::Disconnect,
                },
            ),
            // 0x03 isn't a reason code at all.
            (&[0xE0, 0x01, 0x03], DecodeError::InvalidReasonCode(0x03)),
            // Session Expiry Interval twice.
            (
                &[0xE0, 0x0C, 0x00, 0x0A, 0x11, 0, 0, 0, 1, 0x11, 0, 0, 0, 2],
                DecodeError::DuplicateProperty(PropertyId::SessionExpiryInterval),
            ),
            // Topic Alias belongs in PUBLISH.
            (
                &[0xE0, 0x05, 0x00, 0x03, 0x23, 0, 1],
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::TopicAlias,
                    packet: PacketType::Disconnect,
                },
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn length_mismatches_are_malformed() {
        // Property block says 5 bytes, only 1 follows.
        assert_eq!(
            decode_one(&[0xE0, 0x03, 0x00, 0x05, 0x01]),
            Err(DecodeError::UnexpectedEof)
        );
        // Property block is complete but a byte is left over.
        assert_eq!(
            decode_one(&[0xE0, 0x03, 0x00, 0x00, 0xFF]),
            Err(DecodeError::TrailingBytes(1))
        );
    }

    #[test]
    fn encode_rejects_wrong_reason_code() {
        let mut buf = BytesMut::new();
        let packet = Packet::Disconnect(Disconnect::new(ReasonCode::GrantedQos2));
        assert_eq!(
            encode(&packet, &mut buf),
            Err(EncodeError::ReasonCodeNotAllowed {
                code: ReasonCode::GrantedQos2,
                packet: PacketType::Disconnect,
            })
        );
    }
}
