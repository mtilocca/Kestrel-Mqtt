use crate::{PacketType, ReasonCode};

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

    /// Temporary: this packet type is valid MQTT but not decoded yet.
    #[error("decoding {0:?} is not implemented yet")]
    NotImplemented(PacketType),
}

impl DecodeError {
    /// The reason code a server should send in DISCONNECT for this error.
    #[must_use]
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Self::PacketTooLarge { .. } => ReasonCode::PacketTooLarge,
            Self::NotImplemented(_) => ReasonCode::ImplementationSpecificError,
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
}
