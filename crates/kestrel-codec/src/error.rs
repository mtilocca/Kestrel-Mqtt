use kestrel_topic::TopicError;

use crate::{PacketType, PropertyId, ReasonCode};

/// Why a sequence of bytes is not a valid MQTT 5 packet.
///
/// After any error the connection must be closed: the input buffer is left in
/// an unspecified state and the stream can't be resynchronised.
///
/// `thiserror` generates the `Display` and `Error` impls from the
/// `#[error("...")]` attributes. Compare with `kestrel-topic/src/error.rs`,
/// where we wrote them by hand.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// Packet type nibble 0 is reserved.
    #[error("invalid packet type {0}")]
    InvalidPacketType(u8),

    /// Fixed header flags don't match what the spec requires for this type.
    #[error("invalid fixed header flags {flags:#06b} for {packet_type:?}")]
    InvalidFlags {
        /// The packet type from the first byte.
        packet_type: PacketType,
        /// The low 4 bits of the first byte.
        flags: u8,
    },

    /// A variable byte integer is longer than 4 bytes or not minimally encoded.
    #[error("malformed variable byte integer")]
    MalformedVarInt,

    /// The packet is bigger than the negotiated Maximum Packet Size.
    #[error("packet of {size} bytes exceeds the maximum of {max}")]
    PacketTooLarge {
        /// Total packet size announced by the fixed header.
        size: usize,
        /// The limit passed to [`crate::decode`].
        max: u32,
    },

    /// A field claims more bytes than the packet has left.
    #[error("unexpected end of packet")]
    UnexpectedEof,

    /// The packet body has bytes left over after all fields were read.
    #[error("{0} trailing bytes after packet body")]
    TrailingBytes(usize),

    /// A UTF-8 string field is not valid UTF-8 (includes UTF-16 surrogates).
    #[error("string is not valid UTF-8")]
    InvalidUtf8,

    /// A UTF-8 string field contains U+0000.
    #[error("string contains U+0000")]
    NullCharacter,

    /// A byte that should be a reason code isn't one.
    #[error("invalid reason code {0:#04x}")]
    InvalidReasonCode(u8),

    /// A reason code that exists, but isn't allowed in this packet type.
    #[error("reason code {code:?} is not allowed in {packet:?}")]
    ReasonCodeNotAllowed {
        /// The reason code that was sent.
        code: ReasonCode,
        /// The packet it was sent in.
        packet: PacketType,
    },

    /// A property identifier that MQTT 5 doesn't define.
    #[error("invalid property identifier {0:#04x}")]
    InvalidPropertyId(u32),

    /// A property that exists, but isn't allowed in this packet type.
    #[error("property {property:?} is not allowed in {packet:?}")]
    PropertyNotAllowed {
        /// The property that was sent.
        property: PropertyId,
        /// The packet it was sent in.
        packet: PacketType,
    },

    /// A property that may appear only once was sent twice.
    #[error("property {0:?} appears more than once")]
    DuplicateProperty(PropertyId),

    /// A property value outside its allowed range (e.g. Receive Maximum = 0).
    #[error("invalid value for property {0:?}")]
    InvalidPropertyValue(PropertyId),

    /// A QoS value of 3 (only 0, 1 and 2 exist).
    #[error("invalid QoS {0}")]
    InvalidQos(u8),

    /// CONNECT from a client that doesn't speak MQTT 5 (e.g. MQTT 3.1.1 is
    /// name "MQTT", version 4; MQTT 3.1 is `"MQIsdp"`, version 3).
    #[error("unsupported protocol {name:?} version {version}")]
    UnsupportedProtocol {
        /// Protocol Name from CONNECT.
        name: String,
        /// Protocol Version from CONNECT.
        version: u8,
    },

    /// A topic name field (Will Topic, Response Topic) is not a valid topic.
    /// `#[source]` links the inner error, so error reporters can show both.
    #[error("invalid topic name")]
    InvalidTopicName(#[source] TopicError),

    /// A topic filter field (SUBSCRIBE, UNSUBSCRIBE) is not a valid filter.
    #[error("invalid topic filter")]
    InvalidTopicFilter(#[source] TopicError),

    /// Retain Handling value 3 in subscription options (only 0, 1, 2 exist).
    #[error("invalid retain handling {0}")]
    InvalidRetainHandling(u8),

    /// The bytes break a structural rule (e.g. a reserved bit is set).
    /// The text says which rule; it is for logs, not for matching on.
    #[error("malformed packet: {0}")]
    Malformed(&'static str),

    /// The packet parses, but breaks a protocol rule
    /// (e.g. Authentication Data without Authentication Method).
    #[error("protocol violation: {0}")]
    ProtocolViolation(&'static str),

    /// Temporary: this packet type is valid MQTT but not decoded yet.
    #[error("decoding {0:?} is not implemented yet")]
    NotImplemented(PacketType),
}

impl DecodeError {
    /// The reason code to send back for this error: in CONNACK if the bad
    /// packet was CONNECT, otherwise in DISCONNECT.
    #[must_use]
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Self::PacketTooLarge { .. } => ReasonCode::PacketTooLarge,
            Self::UnsupportedProtocol { .. } => ReasonCode::UnsupportedProtocolVersion,
            Self::InvalidTopicName(_) => ReasonCode::TopicNameInvalid,
            Self::InvalidTopicFilter(_) => ReasonCode::TopicFilterInvalid,
            Self::NotImplemented(_) => ReasonCode::ImplementationSpecificError,
            // The packet could be parsed, but breaks a rule of the protocol.
            Self::ReasonCodeNotAllowed { .. }
            | Self::PropertyNotAllowed { .. }
            | Self::DuplicateProperty(_)
            | Self::InvalidPropertyValue(_)
            | Self::InvalidRetainHandling(_)
            | Self::ProtocolViolation(_) => ReasonCode::ProtocolError,
            // Everything else: the bytes don't even form a valid packet.
            _ => ReasonCode::MalformedPacket,
        }
    }
}

/// Why a packet could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// A value doesn't fit in a variable byte integer (max 268,435,455).
    #[error("value {0} is too large for a variable byte integer")]
    VarIntTooLarge(usize),

    /// A string or binary field is longer than 65,535 bytes.
    #[error("field of {0} bytes is longer than 65,535")]
    FieldTooLong(usize),

    /// The packet's fields break a protocol rule; the text says which.
    #[error("invalid packet: {0}")]
    Invalid(&'static str),

    /// The packet holds a reason code that this packet type can't carry.
    #[error("reason code {code:?} is not allowed in {packet:?}")]
    ReasonCodeNotAllowed {
        /// The reason code in the packet.
        code: ReasonCode,
        /// The packet type being encoded.
        packet: PacketType,
    },
}
