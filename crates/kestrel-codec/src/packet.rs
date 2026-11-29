use crate::DecodeError;

// One file per packet type lives in `src/packet/`. `packet.rs` + a `packet/`
// folder is how Rust spells "module with submodules" (like a Go package
// directory). `pub use` re-exports so users write `kestrel_codec::Disconnect`.
mod connack;
mod connect;
mod disconnect;

pub use connack::{ConnAck, ConnAckProperties};
pub use connect::{Connect, ConnectProperties, Password, Will, WillProperties};
pub use disconnect::{Disconnect, DisconnectProperties};

/// The 4-bit packet type in the first byte of every packet (spec 2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Client requests a connection.
    Connect = 1,
    /// Connect acknowledgement.
    ConnAck = 2,
    /// Publish message.
    Publish = 3,
    /// Publish acknowledgement (QoS 1).
    PubAck = 4,
    /// Publish received (QoS 2, part 1).
    PubRec = 5,
    /// Publish release (QoS 2, part 2).
    PubRel = 6,
    /// Publish complete (QoS 2, part 3).
    PubComp = 7,
    /// Subscribe request.
    Subscribe = 8,
    /// Subscribe acknowledgement.
    SubAck = 9,
    /// Unsubscribe request.
    Unsubscribe = 10,
    /// Unsubscribe acknowledgement.
    UnsubAck = 11,
    /// Ping request.
    PingReq = 12,
    /// Ping response.
    PingResp = 13,
    /// Disconnect notification.
    Disconnect = 14,
    /// Authentication exchange.
    Auth = 15,
}

impl TryFrom<u8> for PacketType {
    type Error = DecodeError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(match value {
            1 => Self::Connect,
            2 => Self::ConnAck,
            3 => Self::Publish,
            4 => Self::PubAck,
            5 => Self::PubRec,
            6 => Self::PubRel,
            7 => Self::PubComp,
            8 => Self::Subscribe,
            9 => Self::SubAck,
            10 => Self::Unsubscribe,
            11 => Self::UnsubAck,
            12 => Self::PingReq,
            13 => Self::PingResp,
            14 => Self::Disconnect,
            15 => Self::Auth,
            other => return Err(DecodeError::InvalidPacketType(other)),
        })
    }
}

/// A decoded MQTT 5 control packet.
///
/// Variants without data (like `PingReq`) are plain values; the other
/// packets will carry a struct, e.g. `Connect(Connect)`. A `match` on
/// `Packet` must handle every variant, so adding one later makes the
/// compiler point at every place that needs updating.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Packet {
    /// CONNECT: client opens a session (spec 3.1).
    ///
    /// `Box` puts the (large) struct on the heap, so every `Packet` stays
    /// small. Without it, *every* Packet, even a 2-byte PINGREQ, would take
    /// as much memory as the biggest variant.
    Connect(Box<Connect>),
    /// CONNACK: server accepts or refuses the connection (spec 3.2).
    ConnAck(Box<ConnAck>),
    /// PINGREQ: client asks "are you there?" (spec 3.12).
    PingReq,
    /// PINGRESP: server answers (spec 3.13).
    PingResp,
    /// DISCONNECT: either side closes the connection, with a reason (spec 3.14).
    Disconnect(Disconnect),
}

impl Packet {
    /// The packet type of this packet.
    #[must_use]
    pub fn packet_type(&self) -> PacketType {
        match self {
            Self::Connect(_) => PacketType::Connect,
            Self::ConnAck(_) => PacketType::ConnAck,
            Self::PingReq => PacketType::PingReq,
            Self::PingResp => PacketType::PingResp,
            // `_` ignores the data inside the variant; we only need which one it is.
            Self::Disconnect(_) => PacketType::Disconnect,
        }
    }
}
