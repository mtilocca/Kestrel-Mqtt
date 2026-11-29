//! AUTH (spec 3.15): extended authentication exchange, e.g. SCRAM or Kerberos,
//! between CONNECT and CONNACK, or later to re-authenticate.
//!
//! ```text
//! fixed header   0xF0, Remaining Length
//! body           Reason Code   byte     } omitted together when the reason is
//!                Properties    block    } Success and there are no properties
//! ```
//!
//! ```text
//! client ──CONNECT (Authentication Method = "SCRAM-SHA-256", Data = ...)──► server
//! client ◄──AUTH (0x18 Continue authentication, Data = challenge)───────── server
//! client ──AUTH (0x18 Continue authentication, Data = response)──────────► server
//! client ◄──CONNACK (Success)──────────────────────────────────────────── server
//! ```
//!
//! Kestrel's broker won't use extended authentication before v1.0
//! (docs/04-security.md), but the codec supports the packet so a peer that
//! sends one gets a proper answer instead of a decode error.

use alloc::{string::String, vec::Vec};
use bytes::{BufMut, Bytes, BytesMut};

use crate::encode::write_header;
use crate::primitives::read_u8;
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketType, ReasonCode};

/// An AUTH packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    /// `Success`, `ContinueAuthentication` or `ReAuthenticate`.
    pub reason_code: ReasonCode,
    /// AUTH properties.
    pub properties: AuthProperties,
}

/// Properties allowed in AUTH.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthProperties {
    /// Name of the method, e.g. "SCRAM-SHA-256". Required when continuing.
    pub authentication_method: Option<String>,
    /// Method-specific data (challenge, response, ...).
    pub authentication_data: Option<Bytes>,
    /// Human-readable diagnostic text.
    pub reason_string: Option<String>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
}

impl Auth {
    pub(crate) fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self {
                reason_code: ReasonCode::Success,
                properties: AuthProperties::default(),
            });
        }

        let reason_code = ReasonCode::try_from(read_u8(body)?)?;
        if !is_allowed(reason_code) {
            return Err(DecodeError::ReasonCodeNotAllowed {
                code: reason_code,
                packet: PacketType::Auth,
            });
        }
        // Be lenient: accept a reason code without a property block, like
        // DISCONNECT allows. We never *send* that form (see `encode`).
        let properties = if body.is_empty() {
            AuthProperties::default()
        } else {
            AuthProperties::decode(body)?
        };

        // Continuing or restarting an exchange without naming the method
        // can't work: the receiver wouldn't know which method to run.
        if reason_code != ReasonCode::Success && properties.authentication_method.is_none() {
            return Err(DecodeError::ProtocolViolation(
                "AUTH must include an Authentication Method",
            ));
        }

        Ok(Self {
            reason_code,
            properties,
        })
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        if !is_allowed(self.reason_code) {
            return Err(EncodeError::ReasonCodeNotAllowed {
                code: self.reason_code,
                packet: PacketType::Auth,
            });
        }
        let props = self.properties.to_list();

        // Short form: Success with no properties is an empty body.
        if self.reason_code == ReasonCode::Success && props.is_empty() {
            return write_header(PacketType::Auth, 0, 0, buf);
        }

        let remaining = properties::block_len(&props).saturating_add(1);
        write_header(PacketType::Auth, 0, remaining, buf)?;
        buf.put_u8(self.reason_code as u8);
        properties::write_block(&props, buf)
    }
}

impl AuthProperties {
    fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut p = Self::default();
        for property in properties::read_block(body)? {
            let property = property?;
            let id = property.id();
            match property {
                Property::AuthenticationMethod(v) => {
                    set_once(&mut p.authentication_method, v, id)?;
                }
                Property::AuthenticationData(v) => set_once(&mut p.authentication_data, v, id)?,
                Property::ReasonString(v) => set_once(&mut p.reason_string, v, id)?,
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet: PacketType::Auth,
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
        if let Some(v) = &self.authentication_method {
            list.push(Property::AuthenticationMethod(v.clone()));
        }
        if let Some(v) = &self.authentication_data {
            list.push(Property::AuthenticationData(v.clone()));
        }
        if let Some(v) = &self.reason_string {
            list.push(Property::ReasonString(v.clone()));
        }
        for (k, v) in &self.user_properties {
            list.push(Property::UserProperty(k.clone(), v.clone()));
        }
        list
    }
}

/// Reason codes allowed in AUTH (spec table 3-12).
fn is_allowed(code: ReasonCode) -> bool {
    matches!(
        code,
        ReasonCode::Success | ReasonCode::ContinueAuthentication | ReasonCode::ReAuthenticate
    )
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    reason = "tests may index; a panic is a test failure"
)]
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

    fn scram_continue() -> Auth {
        Auth {
            reason_code: ReasonCode::ContinueAuthentication,
            properties: AuthProperties {
                authentication_method: Some("SCRAM-SHA-256".into()),
                authentication_data: Some(Bytes::from_static(b"r=nonce,s=salt,i=4096")),
                reason_string: None,
                user_properties: vec![],
            },
        }
    }

    #[test]
    fn success_short_form() {
        let ok = Packet::Auth(Auth {
            reason_code: ReasonCode::Success,
            properties: AuthProperties::default(),
        });
        assert_eq!(encode_one(&ok).unwrap(), [0xF0, 0x00]);
        assert_eq!(decode_one(&[0xF0, 0x00]), Ok(Some(ok)));
    }

    #[test]
    fn continue_exchange_round_trip() {
        let packet = Packet::Auth(scram_continue());
        let bytes = encode_one(&packet).unwrap();
        assert_eq!(
            &bytes[..3],
            [0xF0, bytes[1], 0x18],
            "reason byte right after header"
        );
        assert_eq!(decode_one(&bytes), Ok(Some(packet)));
    }

    #[test]
    fn rejected() {
        let cases: [(&[u8], DecodeError); 4] = [
            // Continue without a method.
            (
                &[0xF0, 2, 0x18, 0],
                DecodeError::ProtocolViolation("AUTH must include an Authentication Method"),
            ),
            // Reason code from another packet.
            (
                &[0xF0, 2, 0x87, 0],
                DecodeError::ReasonCodeNotAllowed {
                    code: ReasonCode::NotAuthorized,
                    packet: PacketType::Auth,
                },
            ),
            // Data without method, even with Success.
            (
                &[0xF0, 5, 0x00, 3, 0x16, 0, 0],
                DecodeError::ProtocolViolation("Authentication Data without Authentication Method"),
            ),
            // Session Expiry isn't an AUTH property.
            (
                &[0xF0, 7, 0x00, 5, 0x11, 0, 0, 0, 1],
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::SessionExpiryInterval,
                    packet: PacketType::Auth,
                },
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn encode_rejects_wrong_reason_code() {
        let mut auth = scram_continue();
        auth.reason_code = ReasonCode::BadAuthenticationMethod; // CONNACK/DISCONNECT only
        assert!(encode_one(&Packet::Auth(auth)).is_err());
    }
}
