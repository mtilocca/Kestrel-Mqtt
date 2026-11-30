//! What the client reports back to the application.

use alloc::string::String;
use alloc::vec::Vec;

use bytes::Bytes;
use kestrel_codec::{PacketId, PublishProperties, QoS, ReasonCode};
use kestrel_topic::TopicName;

/// Something that happened, taken with [`crate::Client::poll_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// CONNACK Success: the connection is ready.
    Connected(ConnectionInfo),
    /// A message arrived on a subscription. QoS 1/2 acks are sent
    /// automatically; a QoS 2 message is reported exactly once.
    Message(Message),
    /// The server acknowledged our QoS 1 (PUBACK) or QoS 2 (PUBCOMP)
    /// message. `reason_code` is `Success` or another code below 0x80
    /// (e.g. `NoMatchingSubscribers`).
    Published {
        /// Packet id returned by [`crate::Client::publish`].
        packet_id: PacketId,
        /// The server's reason code.
        reason_code: ReasonCode,
    },
    /// Our QoS 1/2 message failed: the server answered with a reason code
    /// ≥ 0x80 (`Some`), or the session was lost on reconnect (`None`).
    PublishFailed {
        /// Packet id returned by [`crate::Client::publish`].
        packet_id: PacketId,
        /// The server's reason code, if it gave one.
        reason_code: Option<ReasonCode>,
    },
    /// SUBACK: one reason code per filter (granted QoS, or a refusal ≥ 0x80).
    Subscribed {
        /// Packet id returned by [`crate::Client::subscribe`].
        packet_id: PacketId,
        /// One per requested filter, same order.
        reason_codes: Vec<ReasonCode>,
    },
    /// UNSUBACK: one reason code per filter.
    Unsubscribed {
        /// Packet id returned by [`crate::Client::unsubscribe`].
        packet_id: PacketId,
        /// One per filter, same order.
        reason_codes: Vec<ReasonCode>,
    },
    /// A SUBSCRIBE or UNSUBSCRIBE got no answer before its connection
    /// ended. Its packet id is free again; send it again on the new
    /// connection if it is still wanted (no SUBACK / UNSUBACK will come).
    RequestFailed {
        /// Packet id returned by [`crate::Client::subscribe`] or
        /// [`crate::Client::unsubscribe`].
        packet_id: PacketId,
    },
    /// The server closed the connection with DISCONNECT.
    Disconnected {
        /// The server's reason code.
        reason_code: ReasonCode,
    },
}

/// What the server granted in CONNACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// The server resumed a stored session.
    pub session_present: bool,
    /// The client id the server assigned (when we sent an empty one).
    pub assigned_client_id: Option<String>,
    /// Keep-alive in effect, in seconds (the server's Server Keep Alive if
    /// it sent one).
    pub keep_alive_secs: u16,
    /// Session expiry the server granted, if it differs from the request.
    pub session_expiry_secs: Option<u32>,
    /// How many of our QoS 1/2 messages the server accepts at once.
    pub receive_maximum: u16,
    /// Largest packet the server accepts.
    pub maximum_packet_size: Option<u32>,
    /// Highest QoS the server supports.
    pub maximum_qos: QoS,
    /// Whether the server supports retained messages.
    pub retain_available: bool,
}

/// An incoming application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Topic it was published on.
    pub topic: TopicName,
    /// The body.
    pub payload: Bytes,
    /// QoS it was delivered with.
    pub qos: QoS,
    /// RETAIN flag as delivered (true for a retained message sent because of
    /// a new subscription).
    pub retain: bool,
    /// Properties (content type, user properties, subscription ids...).
    pub properties: PublishProperties,
}
