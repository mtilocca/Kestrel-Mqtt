//! What a client asks for when it connects, and the limits that keep the
//! client's own memory bounded (it may run on a 256 KB microcontroller).

use alloc::string::String;

use bytes::Bytes;
use kestrel_codec::{QoS, WillProperties};
use kestrel_topic::TopicName;

/// Connection options. Build one with [`ClientOptions::new`] and adjust the
/// public fields; every field has a sensible default. `Debug` hides the
/// password.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientOptions {
    /// Client identifier. Empty = let the server assign one (the assigned id
    /// is reported in [`crate::ConnectionInfo::assigned_client_id`]).
    pub client_id: String,
    /// Keep-alive in seconds; 0 disables it. The server may override it
    /// (Server Keep Alive), and the client then follows the server.
    pub keep_alive_secs: u16,
    /// Start a fresh session (`true`) or resume the stored one (`false`).
    pub clean_start: bool,
    /// Seconds the server keeps the session after the connection ends
    /// (0 = the session ends with the connection).
    pub session_expiry_secs: u32,
    /// User Name, if any.
    pub username: Option<String>,
    /// Password, if any. Kept as bytes: MQTT passwords are binary data.
    pub password: Option<Bytes>,
    /// Message the server publishes if this client disappears.
    pub will: Option<LastWill>,
    /// How many QoS 1/2 messages *the server* may send us before we have
    /// acknowledged them (our Receive Maximum). Bounds our QoS 2 state.
    pub receive_maximum: u16,
    /// Largest packet we accept, in bytes (our Maximum Packet Size). Bounds
    /// the receive buffer.
    pub max_packet_size: u32,
    /// Most of *our* QoS 1/2 messages in flight at once. The server's
    /// Receive Maximum lowers it further.
    pub max_inflight: u16,
    /// Most SUBSCRIBE / UNSUBSCRIBE packets waiting for their ack.
    pub max_pending_acks: u16,
    /// Most events waiting for [`crate::Client::poll_event`]. When it's
    /// full, the client stops decoding incoming bytes until events are taken
    /// (back-pressure instead of an unbounded queue).
    pub max_events: usize,
    /// Most bytes waiting for [`crate::Client::poll_transmit`] before the
    /// client stops decoding (acks it would generate wait too).
    pub max_transmit_buffer: usize,
    /// Milliseconds to wait for CONNACK.
    pub connect_timeout_ms: u64,
}

impl core::fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientOptions")
            .field("client_id", &self.client_id)
            .field("keep_alive_secs", &self.keep_alive_secs)
            .field("clean_start", &self.clean_start)
            .field("session_expiry_secs", &self.session_expiry_secs)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("will", &self.will)
            .field("receive_maximum", &self.receive_maximum)
            .field("max_packet_size", &self.max_packet_size)
            .field("max_inflight", &self.max_inflight)
            .field("max_pending_acks", &self.max_pending_acks)
            .field("max_events", &self.max_events)
            .field("max_transmit_buffer", &self.max_transmit_buffer)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .finish()
    }
}

impl ClientOptions {
    /// Options with the given client id and defaults for everything else:
    /// keep-alive 60 s, clean start, no session expiry, Receive Maximum 32,
    /// Maximum Packet Size 256 KiB, 32 messages in flight.
    #[must_use]
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            keep_alive_secs: 60,
            clean_start: true,
            session_expiry_secs: 0,
            username: None,
            password: None,
            will: None,
            receive_maximum: 32,
            max_packet_size: 256 * 1024,
            max_inflight: 32,
            max_pending_acks: 16,
            max_events: 256,
            max_transmit_buffer: 512 * 1024,
            connect_timeout_ms: 10_000,
        }
    }
}

/// A Will message (published by the server if the client vanishes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastWill {
    /// Where to publish it.
    pub topic: TopicName,
    /// What to publish.
    pub payload: Bytes,
    /// QoS to publish with.
    pub qos: QoS,
    /// Publish as a retained message.
    pub retain: bool,
    /// Will properties (delay, expiry, content type...).
    pub properties: WillProperties,
}
