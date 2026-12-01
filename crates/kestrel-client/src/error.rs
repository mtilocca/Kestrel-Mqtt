use alloc::string::String;

use kestrel_codec::{DecodeError, EncodeError, QoS, ReasonCode};

/// Why a client operation failed, or why the connection ended.
///
/// `thiserror` works without `std`: it implements `core::error::Error`, so
/// the same error type serves firmware and the tokio adapter.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The operation needs an established connection (after CONNACK).
    #[error("not connected")]
    NotConnected,
    /// `connect` was called while a connection is already open or opening.
    #[error("already connected or connecting")]
    AlreadyConnected,
    /// The server refused the connection (CONNACK reason code).
    #[error("connection refused: {0:?}")]
    ConnectRefused(ReasonCode),
    /// No CONNACK within `connect_timeout_ms`.
    #[error("no CONNACK in time")]
    ConnectTimeout,
    /// No PINGRESP within one keep-alive period: the link is dead.
    #[error("no PINGRESP in time: connection presumed dead")]
    PingTimeout,
    /// The server sent DISCONNECT.
    #[error("disconnected by the server: {0:?}")]
    ServerDisconnected(ReasonCode),
    /// The server sent bytes that aren't a valid MQTT 5 packet.
    #[error("invalid packet from the server: {0}")]
    Decode(#[from] DecodeError),
    /// A packet could not be encoded (e.g. a string over 65,535 bytes).
    #[error("cannot encode packet: {0}")]
    Encode(#[from] EncodeError),
    /// The server broke a protocol rule; the text says which.
    #[error("protocol violation by the server: {0}")]
    Protocol(&'static str),
    /// As many QoS 1/2 messages are in flight as allowed (our `max_inflight`
    /// or the server's Receive Maximum). Wait for an ack and retry.
    #[error("too many messages in flight")]
    InflightFull,
    /// As many SUBSCRIBE / UNSUBSCRIBE packets are waiting for an ack as
    /// allowed (`max_pending_acks`).
    #[error("too many subscribe/unsubscribe requests pending")]
    TooManyPending,
    /// All 65,535 packet identifiers are in use.
    #[error("no free packet identifier")]
    NoPacketId,
    /// The packet is bigger than the server accepts (its Maximum Packet Size).
    #[error("packet of {size} bytes exceeds the server's maximum of {max}")]
    PacketTooLarge {
        /// Encoded size.
        size: usize,
        /// The server's limit.
        max: u32,
    },
    /// The server doesn't support this QoS (CONNACK Maximum QoS).
    #[error("server supports at most {0:?}")]
    QosNotSupported(QoS),
    /// The server doesn't support retained messages (CONNACK Retain Available).
    #[error("server does not support retained messages")]
    RetainNotSupported,
    /// The receive buffer is full: take events first (`poll_event`), then
    /// feed the bytes again.
    #[error("receive buffer full")]
    ReceiveBufferFull,
    /// The server refused our QoS 1/2 message (PUBACK / PUBREC reason ≥ 0x80).
    #[error("publish refused by the server: {0:?}")]
    PublishRefused(ReasonCode),
    /// The message was in flight when the session was lost (the server had
    /// no session for us on reconnect, or we started clean).
    #[error("session lost before the message was acknowledged")]
    SessionLost,
    /// The connection ended (socket closed or the client was dropped).
    #[error("connection closed")]
    ConnectionClosed,
    /// Transport error reported by an adapter (e.g. the tokio one).
    #[error("I/O error: {0}")]
    Io(String),
    /// TLS setup or handshake failed (bad certificate or key file, server
    /// certificate not trusted, wrong host name…). Reported by the tokio
    /// adapter; the `no_std` core never does TLS itself.
    #[error("TLS error: {0}")]
    Tls(String),
    /// The TLS handshake with `peer` failed. `reason` is a plain-English
    /// sentence ending with the raw TLS error in brackets;
    /// `certificate` is true when the server's certificate didn't verify
    /// (as opposed to, say, a protocol or ALPN failure).
    #[error("{peer}: {reason}")]
    TlsHandshake {
        /// The socket address actually connected to (`[::1]:8883`): with
        /// a name like `localhost`, it says *which* server answered.
        peer: String,
        /// What went wrong, for people.
        reason: String,
        /// The server's certificate was rejected.
        certificate: bool,
    },
}
