use crate::DecodeError;
use alloc::boxed::Box;

// One file per packet type lives in `src/packet/`. `packet.rs` + a `packet/`
// folder is how Rust spells "module with submodules" (like a Go package
// directory). `pub use` re-exports so users write `kestrel_codec::Disconnect`.
mod auth;
mod connack;
mod connect;
mod disconnect;
mod publish;
mod publish_ack;
mod subscribe;
mod subscribe_ack;

pub use auth::{Auth, AuthProperties};
pub use connack::{ConnAck, ConnAckProperties};
pub use connect::{Connect, ConnectProperties, Password, Will, WillProperties};
pub use disconnect::{Disconnect, DisconnectProperties};
pub use publish::{Publish, PublishProperties};
pub use publish_ack::{AckProperties, PublishAck};
pub use subscribe::{
    RetainHandling, Subscribe, SubscribeProperties, Subscription, SubscriptionOptions, Unsubscribe,
};
pub use subscribe_ack::SubscribeAck;

/// Packet Identifier used by QoS 1/2 PUBLISH, its acks, SUBSCRIBE and
/// UNSUBSCRIBE. The spec forbids 0, so the type does too: a `NonZeroU16`
/// can't hold 0. Bonus: `Option<NonZeroU16>` is still 2 bytes, because Rust
/// uses the impossible 0 to mean `None`.
pub type PacketId = core::num::NonZeroU16;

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
    /// PUBLISH: an application message, either direction (spec 3.3).
    /// Not boxed: it's the most common packet, and one allocation less matters.
    Publish(Publish),
    /// PUBACK: QoS 1 acknowledgement (spec 3.4).
    PubAck(PublishAck),
    /// PUBREC: QoS 2, step 1 of 2 acknowledgements (spec 3.5).
    PubRec(PublishAck),
    /// PUBREL: QoS 2, release (spec 3.6).
    PubRel(PublishAck),
    /// PUBCOMP: QoS 2, complete (spec 3.7).
    PubComp(PublishAck),
    /// SUBSCRIBE: client asks for messages on topic filters (spec 3.8).
    Subscribe(Subscribe),
    /// SUBACK: server grants or refuses each filter (spec 3.9).
    SubAck(SubscribeAck),
    /// UNSUBSCRIBE: client stops subscriptions (spec 3.10).
    Unsubscribe(Unsubscribe),
    /// UNSUBACK: server confirms each filter (spec 3.11).
    UnsubAck(SubscribeAck),
    /// PINGREQ: client asks "are you there?" (spec 3.12).
    PingReq,
    /// PINGRESP: server answers (spec 3.13).
    PingResp,
    /// DISCONNECT: either side closes the connection, with a reason (spec 3.14).
    Disconnect(Disconnect),
    /// AUTH: extended authentication exchange (spec 3.15).
    Auth(Auth),
}

impl Packet {
    /// The packet type of this packet.
    #[must_use]
    pub fn packet_type(&self) -> PacketType {
        match self {
            Self::Connect(_) => PacketType::Connect,
            Self::ConnAck(_) => PacketType::ConnAck,
            Self::Publish(_) => PacketType::Publish,
            Self::PubAck(_) => PacketType::PubAck,
            Self::PubRec(_) => PacketType::PubRec,
            Self::PubRel(_) => PacketType::PubRel,
            Self::PubComp(_) => PacketType::PubComp,
            Self::Subscribe(_) => PacketType::Subscribe,
            Self::SubAck(_) => PacketType::SubAck,
            Self::Unsubscribe(_) => PacketType::Unsubscribe,
            Self::UnsubAck(_) => PacketType::UnsubAck,
            Self::PingReq => PacketType::PingReq,
            Self::PingResp => PacketType::PingResp,
            // `_` ignores the data inside the variant; we only need which one it is.
            Self::Disconnect(_) => PacketType::Disconnect,
            Self::Auth(_) => PacketType::Auth,
        }
    }
}
