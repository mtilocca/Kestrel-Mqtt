//! CONNECT (spec 3.1): the first packet a client sends.
//!
//! ```text
//! fixed header      0x10, Remaining Length
//! variable header   Protocol Name   string "MQTT"
//!                   Protocol Version  byte 5
//!                   Connect Flags     byte (see below)
//!                   Keep Alive        u16 seconds
//!                   Properties        block
//! payload           Client Identifier string            always
//!                   Will Properties   block             if Will Flag
//!                   Will Topic        string            if Will Flag
//!                   Will Payload      binary            if Will Flag
//!                   User Name         string            if User Name Flag
//!                   Password          binary            if Password Flag
//! ```
//!
//! Connect Flags, one bit each except Will QoS:
//!
//! ```text
//!   bit 7      6         5            4  3       2          1            0
//!   username   password  will retain  will QoS   will flag  clean start  reserved (0)
//! ```

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::fmt;

use bytes::{BufMut, Bytes, BytesMut};
use kestrel_topic::TopicName;

use crate::encode::write_header;
use crate::primitives::{
    field_len, read_binary, read_string, read_u8, read_u16, sum_lens, write_binary, write_string,
};
use crate::properties::{self, Property, set_once};
use crate::{DecodeError, EncodeError, PacketType, QoS};

/// The only protocol name/version pair we accept (ADR-002: MQTT 5 only).
const PROTOCOL_NAME: &str = "MQTT";
const PROTOCOL_VERSION: u8 = 5;

// Connect Flags bits. Named constants instead of magic numbers.
const FLAG_RESERVED: u8 = 0b0000_0001;
const FLAG_CLEAN_START: u8 = 0b0000_0010;
const FLAG_WILL: u8 = 0b0000_0100;
const FLAG_WILL_RETAIN: u8 = 0b0010_0000;
const FLAG_PASSWORD: u8 = 0b0100_0000;
const FLAG_USERNAME: u8 = 0b1000_0000;
const WILL_QOS_SHIFT: u8 = 3;
const WILL_QOS_MASK: u8 = 0b11;

/// A CONNECT packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connect {
    /// Client Identifier. May be empty: the server then assigns one.
    pub client_id: String,
    /// Max seconds between two packets from the client; 0 = no keep-alive.
    pub keep_alive: u16,
    /// Start a fresh session instead of resuming the stored one.
    pub clean_start: bool,
    /// Message the server publishes if this client vanishes without DISCONNECT.
    pub will: Option<Will>,
    /// User Name, if sent.
    pub username: Option<String>,
    /// Password, if sent. MQTT 5 allows a password without a user name.
    pub password: Option<Password>,
    /// CONNECT properties.
    pub properties: ConnectProperties,
}

/// The "last will" message inside CONNECT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Will {
    /// Topic to publish on. Validated: no wildcards, no U+0000.
    pub topic: TopicName,
    /// Message body. `Bytes`: zero-copy slice of the CONNECT packet.
    pub payload: Bytes,
    /// QoS to publish with.
    pub qos: QoS,
    /// Publish as a retained message.
    pub retain: bool,
    /// Will properties.
    pub properties: WillProperties,
}

/// A password from CONNECT.
///
/// A newtype so that `Debug` output never shows the secret: printing a
/// `Connect` with `{:?}` (in a log line, a test failure, a panic message)
/// shows `Password(<redacted>)`. See docs/04-security.md "Logs".
/// Phase 6 adds wiping the memory on drop (`zeroize`).
#[derive(Clone, PartialEq, Eq)]
pub struct Password(Bytes);

impl Password {
    /// Wraps raw password bytes.
    ///
    /// `impl Into<Bytes>` accepts anything convertible to `Bytes`:
    /// `&'static [u8]`, `Vec<u8>`, `String`, `Bytes` itself...
    pub fn new(bytes: impl Into<Bytes>) -> Self {
        Self(bytes.into())
    }

    /// The raw bytes. Named "expose" so every use of the secret stands out
    /// in code review.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

// A hand-written `Debug` instead of `#[derive(Debug)]`, to hide the value.
impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

/// Properties allowed in CONNECT (spec 3.1.2.11).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectProperties {
    /// Seconds to keep the session after disconnect (0 / absent = end with connection).
    pub session_expiry_interval: Option<u32>,
    /// Max QoS 1/2 messages the client will process at once. Absent = 65,535.
    pub receive_maximum: Option<u16>,
    /// Largest packet the client accepts. Absent = no limit.
    pub maximum_packet_size: Option<u32>,
    /// Highest topic alias the client accepts. Absent / 0 = none.
    pub topic_alias_maximum: Option<u16>,
    /// Client asks for Response Information in CONNACK.
    pub request_response_information: Option<bool>,
    /// false = the server must not send Reason Strings / User Properties on errors.
    pub request_problem_information: Option<bool>,
    /// Name of the enhanced authentication method (e.g. "SCRAM-SHA-256").
    pub authentication_method: Option<String>,
    /// Data for the enhanced authentication method.
    pub authentication_data: Option<Bytes>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
}

/// Properties allowed on the Will message (spec 3.1.3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WillProperties {
    /// Seconds to wait after the disconnect before publishing the will.
    pub will_delay_interval: Option<u32>,
    /// true = the payload is UTF-8 text.
    pub payload_format_indicator: Option<bool>,
    /// Seconds the will message stays valid once published.
    pub message_expiry_interval: Option<u32>,
    /// MIME type of the payload.
    pub content_type: Option<String>,
    /// Topic for a response (request/response pattern).
    pub response_topic: Option<TopicName>,
    /// Opaque data to match a response to its request.
    pub correlation_data: Option<Bytes>,
    /// Application-defined name/value pairs.
    pub user_properties: Vec<(String, String)>,
}

impl Connect {
    /// A CONNECT with just a client id and keep-alive; everything else off.
    #[must_use]
    pub fn new(client_id: impl Into<String>, keep_alive: u16) -> Self {
        Self {
            client_id: client_id.into(),
            keep_alive,
            clean_start: true,
            will: None,
            username: None,
            password: None,
            properties: ConnectProperties::default(),
        }
    }

    pub(crate) fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        // --- Variable header -------------------------------------------
        // Check name + version before anything else: an MQTT 3.1.1 client
        // gets a clean "unsupported version" error, not a confusing
        // "malformed packet" from fields that MQTT 3 lays out differently.
        let name = read_string(body)?;
        let version = read_u8(body)?;
        if name != PROTOCOL_NAME || version != PROTOCOL_VERSION {
            return Err(DecodeError::UnsupportedProtocol { name, version });
        }

        let flags = read_u8(body)?;
        if flags & FLAG_RESERVED != 0 {
            return Err(DecodeError::Malformed("CONNECT reserved flag must be 0"));
        }
        let has_will = flags & FLAG_WILL != 0;
        let will_qos = QoS::try_from((flags >> WILL_QOS_SHIFT) & WILL_QOS_MASK)?;
        let will_retain = flags & FLAG_WILL_RETAIN != 0;
        if !has_will && (will_qos != QoS::AtMostOnce || will_retain) {
            return Err(DecodeError::Malformed(
                "CONNECT will QoS / will retain set without will flag",
            ));
        }

        let keep_alive = read_u16(body)?;
        let properties = ConnectProperties::decode(body)?;

        // --- Payload: fields appear in this exact order -----------------
        let client_id = read_string(body)?;

        let will = if has_will {
            // Struct literal with fields computed in order. Order matters:
            // each read advances `body`.
            let properties = WillProperties::decode(body)?;
            let topic = read_topic_name(body)?;
            let payload = read_binary(body)?;
            Some(Will {
                topic,
                payload,
                qos: will_qos,
                retain: will_retain,
                properties,
            })
        } else {
            None
        };

        // `bool::then` would be shorter, but can't use `?` inside the closure.
        let username = if flags & FLAG_USERNAME != 0 {
            Some(read_string(body)?)
        } else {
            None
        };
        let password = if flags & FLAG_PASSWORD != 0 {
            Some(Password(read_binary(body)?))
        } else {
            None
        };

        Ok(Self {
            client_id,
            keep_alive,
            clean_start: flags & FLAG_CLEAN_START != 0,
            will,
            username,
            password,
            properties,
        })
    }

    pub(crate) fn encode(&self, buf: &mut BytesMut) -> Result<(), EncodeError> {
        // 1. Build the property lists once; we need them for the length and
        //    for writing.
        let props = self.properties.to_list();
        let will_props = self.will.as_ref().map(|w| w.properties.to_list());

        // 2. Flags byte.
        let mut flags = 0;
        if self.clean_start {
            flags |= FLAG_CLEAN_START;
        }
        if let Some(will) = &self.will {
            flags |= FLAG_WILL | ((will.qos as u8) << WILL_QOS_SHIFT);
            if will.retain {
                flags |= FLAG_WILL_RETAIN;
            }
        }
        if self.username.is_some() {
            flags |= FLAG_USERNAME;
        }
        if self.password.is_some() {
            flags |= FLAG_PASSWORD;
        }

        // 3. Remaining Length = every field's size, added up.
        //    `map_or(0, ...)`: size if present, 0 if not.
        let will_len = match (&self.will, &will_props) {
            (Some(will), Some(will_props)) => sum_lens(&[
                properties::block_len(will_props),
                field_len(will.topic.as_str().as_bytes()),
                field_len(&will.payload),
            ]),
            _ => 0,
        };
        let remaining = sum_lens(&[
            field_len(PROTOCOL_NAME.as_bytes()),
            1, // version
            1, // flags
            2, // keep alive
            properties::block_len(&props),
            field_len(self.client_id.as_bytes()),
            will_len,
            self.username
                .as_deref()
                .map_or(0, |u| field_len(u.as_bytes())),
            self.password.as_ref().map_or(0, |p| field_len(p.expose())),
        ]);

        // 4. Write everything in wire order.
        write_header(PacketType::Connect, 0, remaining, buf)?;
        write_string(PROTOCOL_NAME, buf)?;
        buf.put_u8(PROTOCOL_VERSION);
        buf.put_u8(flags);
        buf.put_u16(self.keep_alive);
        properties::write_block(&props, buf)?;
        write_string(&self.client_id, buf)?;
        if let (Some(will), Some(will_props)) = (&self.will, &will_props) {
            properties::write_block(will_props, buf)?;
            write_string(will.topic.as_str(), buf)?;
            write_binary(&will.payload, buf)?;
        }
        if let Some(username) = &self.username {
            write_string(username, buf)?;
        }
        if let Some(password) = &self.password {
            write_binary(password.expose(), buf)?;
        }
        Ok(())
    }
}

/// Reads a string and validates it as a topic name (no wildcards).
pub(crate) fn read_topic_name(body: &mut Bytes) -> Result<TopicName, DecodeError> {
    let raw = read_string(body)?;
    // Tuple variants are functions: `DecodeError::InvalidTopicName` has type
    // `fn(TopicError) -> DecodeError`, so it can be passed to `map_err`.
    TopicName::parse(&raw).map_err(DecodeError::InvalidTopicName)
}

impl ConnectProperties {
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
                Property::MaximumPacketSize(v) => set_once(&mut p.maximum_packet_size, v, id)?,
                Property::TopicAliasMaximum(v) => set_once(&mut p.topic_alias_maximum, v, id)?,
                Property::RequestResponseInformation(v) => {
                    set_once(&mut p.request_response_information, v, id)?;
                }
                Property::RequestProblemInformation(v) => {
                    set_once(&mut p.request_problem_information, v, id)?;
                }
                Property::AuthenticationMethod(v) => {
                    set_once(&mut p.authentication_method, v, id)?;
                }
                Property::AuthenticationData(v) => set_once(&mut p.authentication_data, v, id)?,
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        packet: PacketType::Connect,
                    });
                }
            }
        }
        // Spec 3.1.2.11.10: Authentication Data without a method is an error.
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
        if let Some(v) = self.maximum_packet_size {
            list.push(Property::MaximumPacketSize(v));
        }
        if let Some(v) = self.topic_alias_maximum {
            list.push(Property::TopicAliasMaximum(v));
        }
        if let Some(v) = self.request_response_information {
            list.push(Property::RequestResponseInformation(v));
        }
        if let Some(v) = self.request_problem_information {
            list.push(Property::RequestProblemInformation(v));
        }
        if let Some(v) = &self.authentication_method {
            list.push(Property::AuthenticationMethod(v.clone()));
        }
        if let Some(v) = &self.authentication_data {
            list.push(Property::AuthenticationData(v.clone())); // Bytes clone = refcount +1
        }
        for (k, v) in &self.user_properties {
            list.push(Property::UserProperty(k.clone(), v.clone()));
        }
        list
    }
}

impl WillProperties {
    fn decode(body: &mut Bytes) -> Result<Self, DecodeError> {
        let mut p = Self::default();
        for property in properties::read_block(body)? {
            let property = property?;
            let id = property.id();
            match property {
                Property::WillDelayInterval(v) => set_once(&mut p.will_delay_interval, v, id)?,
                Property::PayloadFormatIndicator(v) => {
                    set_once(&mut p.payload_format_indicator, v, id)?;
                }
                Property::MessageExpiryInterval(v) => {
                    set_once(&mut p.message_expiry_interval, v, id)?;
                }
                Property::ContentType(v) => set_once(&mut p.content_type, v, id)?,
                Property::ResponseTopic(v) => {
                    let topic = TopicName::parse(&v).map_err(DecodeError::InvalidTopicName)?;
                    set_once(&mut p.response_topic, topic, id)?;
                }
                Property::CorrelationData(v) => set_once(&mut p.correlation_data, v, id)?,
                Property::UserProperty(k, v) => p.user_properties.push((k, v)),
                _ => {
                    return Err(DecodeError::PropertyNotAllowed {
                        property: id,
                        // Will properties travel inside CONNECT.
                        packet: PacketType::Connect,
                    });
                }
            }
        }
        Ok(p)
    }

    fn to_list(&self) -> Vec<Property> {
        let mut list = Vec::new();
        if let Some(v) = self.will_delay_interval {
            list.push(Property::WillDelayInterval(v));
        }
        if let Some(v) = self.payload_format_indicator {
            list.push(Property::PayloadFormatIndicator(v));
        }
        if let Some(v) = self.message_expiry_interval {
            list.push(Property::MessageExpiryInterval(v));
        }
        if let Some(v) = &self.content_type {
            list.push(Property::ContentType(v.clone()));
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
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packet, PropertyId, decode, encode};

    fn decode_one(bytes: &[u8]) -> Result<Option<Packet>, DecodeError> {
        decode(&mut BytesMut::from(bytes), 1024)
    }

    fn round_trip(connect: Connect) {
        let packet = Packet::Connect(Box::new(connect));
        let mut buf = BytesMut::new();
        encode(&packet, &mut buf).unwrap();
        assert_eq!(decode(&mut buf, 1024), Ok(Some(packet)));
        assert!(buf.is_empty());
    }

    #[test]
    fn minimal_connect_exact_bytes() {
        #[rustfmt::skip]
        let bytes = [
            0x10, 16,                         // CONNECT, remaining length
            0, 4, b'M', b'Q', b'T', b'T',     // protocol name
            5,                                // protocol version
            0b0000_0010,                      // flags: clean start
            0, 60,                            // keep alive = 60 s
            0,                                // no properties
            0, 3, b'a', b'b', b'c',           // client id "abc"
        ];
        let expected = Connect::new("abc", 60);
        assert_eq!(
            decode_one(&bytes),
            Ok(Some(Packet::Connect(Box::new(expected.clone()))))
        );

        let mut buf = BytesMut::new();
        encode(&Packet::Connect(Box::new(expected)), &mut buf).unwrap();
        assert_eq!(&buf[..], bytes);
    }

    #[test]
    fn full_connect_round_trips() {
        round_trip(Connect {
            client_id: "sensor-42".into(),
            keep_alive: 30,
            clean_start: false,
            will: Some(Will {
                topic: TopicName::parse("sensors/42/status").unwrap(),
                payload: Bytes::from_static(b"offline"),
                qos: QoS::AtLeastOnce,
                retain: true,
                properties: WillProperties {
                    will_delay_interval: Some(5),
                    payload_format_indicator: Some(true),
                    message_expiry_interval: Some(3600),
                    content_type: Some("text/plain".into()),
                    response_topic: Some(TopicName::parse("replies/42").unwrap()),
                    correlation_data: Some(Bytes::from_static(&[9, 9])),
                    user_properties: vec![("site".into(), "lab".into())],
                },
            }),
            username: Some("alice".into()),
            password: Some(Password::new(&b"s3cret"[..])),
            properties: ConnectProperties {
                session_expiry_interval: Some(86_400),
                receive_maximum: Some(32),
                maximum_packet_size: Some(65_536),
                topic_alias_maximum: Some(10),
                request_response_information: Some(true),
                request_problem_information: Some(false),
                authentication_method: Some("SCRAM-SHA-256".into()),
                authentication_data: Some(Bytes::from_static(b"client-first")),
                user_properties: vec![("a".into(), "1".into()), ("a".into(), "2".into())],
            },
        });
    }

    #[test]
    fn password_without_username_is_allowed_in_mqtt5() {
        let mut c = Connect::new("", 0);
        c.password = Some(Password::new(&b"token"[..]));
        round_trip(c);
    }

    #[test]
    fn password_is_redacted_in_debug_output() {
        let mut c = Connect::new("id", 0);
        c.password = Some(Password::new(&b"hunter2"[..]));
        let printed = format!("{c:?}");
        assert!(printed.contains("Password(<redacted>)"));
        assert!(!printed.contains("hunter2"));
    }

    /// Builds a CONNECT body: name, version, flags, keep alive, then `rest`.
    fn connect_bytes(name: &[u8], version: u8, flags: u8, rest: &[u8]) -> Vec<u8> {
        let mut body = vec![0, u8::try_from(name.len()).unwrap()];
        body.extend_from_slice(name);
        body.extend_from_slice(&[version, flags, 0, 0]);
        body.extend_from_slice(rest);
        let mut packet = vec![0x10, u8::try_from(body.len()).unwrap()];
        packet.extend(body);
        packet
    }

    #[test]
    fn rejected_connects() {
        let no_props_id_x: &[u8] = &[0, 0, 1, b'x'];
        let cases = [
            // MQTT 3.1.1 and 3.1 clients.
            (
                connect_bytes(b"MQTT", 4, 0x02, no_props_id_x),
                DecodeError::UnsupportedProtocol {
                    name: "MQTT".into(),
                    version: 4,
                },
            ),
            (
                connect_bytes(b"MQIsdp", 3, 0x02, no_props_id_x),
                DecodeError::UnsupportedProtocol {
                    name: "MQIsdp".into(),
                    version: 3,
                },
            ),
            // Reserved bit set.
            (
                connect_bytes(b"MQTT", 5, 0x03, no_props_id_x),
                DecodeError::Malformed("CONNECT reserved flag must be 0"),
            ),
            // Will QoS 1 but no will flag.
            (
                connect_bytes(b"MQTT", 5, 0b0000_1000, no_props_id_x),
                DecodeError::Malformed("CONNECT will QoS / will retain set without will flag"),
            ),
            // Will QoS 3.
            (
                connect_bytes(b"MQTT", 5, 0b0001_1100, no_props_id_x),
                DecodeError::InvalidQos(3),
            ),
            // Assigned Client Identifier is a CONNACK property.
            (
                connect_bytes(b"MQTT", 5, 0, &[3, 0x12, 0, 0, 0, 0]),
                DecodeError::PropertyNotAllowed {
                    property: PropertyId::AssignedClientIdentifier,
                    packet: PacketType::Connect,
                },
            ),
            // Authentication Data without Authentication Method.
            (
                connect_bytes(b"MQTT", 5, 0, &[3, 0x16, 0, 0, 0, 0]),
                DecodeError::ProtocolViolation("Authentication Data without Authentication Method"),
            ),
            // Will topic with a wildcard: flags = will, props 0, topic "a/+", payload "".
            (
                connect_bytes(
                    b"MQTT",
                    5,
                    0b0000_0100,
                    &[0, 0, 0, 0, 0, 3, b'a', b'/', b'+', 0, 0],
                ),
                DecodeError::InvalidTopicName(kestrel_topic::TopicError::WildcardInName),
            ),
            // Username flag set, but the packet ends after the client id.
            (
                connect_bytes(b"MQTT", 5, 0b1000_0000, no_props_id_x),
                DecodeError::UnexpectedEof,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_one(&input), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn errors_map_to_connack_reason_codes() {
        use crate::ReasonCode;
        let unsupported = DecodeError::UnsupportedProtocol {
            name: "MQTT".into(),
            version: 4,
        };
        assert_eq!(
            unsupported.reason_code(),
            ReasonCode::UnsupportedProtocolVersion
        );
        assert_eq!(
            DecodeError::InvalidTopicName(kestrel_topic::TopicError::Empty).reason_code(),
            ReasonCode::TopicNameInvalid
        );
    }
}
