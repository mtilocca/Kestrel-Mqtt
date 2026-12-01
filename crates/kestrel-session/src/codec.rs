//! Bridge between our sans-I/O codec (`kestrel-codec`) and tokio.
//!
//! `kestrel_codec::decode` works on a byte buffer and says "packet",
//! "need more bytes" or "error". tokio-util's [`Framed`] does the other half:
//! it reads from the socket into a buffer, calls our [`Decoder`] until it gets
//! a packet, and hands packets out as a `Stream`. Writing works the same way
//! through [`Encoder`] and `Sink`.
//!
//! ```text
//!  TcpStream ──bytes──► Framed ──calls──► MqttCodec::decode ──► Stream<Item = Packet>
//!  TcpStream ◄─bytes─── Framed ◄─calls─── MqttCodec::encode ◄── Sink<Packet>
//! ```
//!
//! # Memory control (ADR-020)
//!
//! As soon as a packet's fixed header has arrived, `decode` knows its total
//! size and, before any of the body is buffered:
//! * rejects it if it's over the current limit (small before CONNACK);
//! * if it's *large* (over `small_packet_limit`), reserves its size from the
//!   shared [`ReadBudget`], or fails with [`ReadError::BudgetExhausted`];
//! * grows the read buffer to exactly that size, instead of letting it double.
//!
//! [`Framed`]: tokio_util::codec::Framed

use bytes::BytesMut;
use kestrel_codec::{DecodeError, EncodeError, Packet, PacketType, decode, encode, packet_size};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tokio_util::codec::{Decoder, Encoder};

use crate::budget::ReadBudget;

/// Packets above this size leave a big allocation behind in the read buffer
/// (reported through `take_large_packet_flag`), even without a budget.
const SMALL_FOR_BUFFER: usize = 16 * 1024;

/// tokio-util codec for MQTT 5 packets.
#[derive(Debug)]
pub struct MqttCodec {
    /// Largest inbound packet accepted right now (changes after CONNACK).
    max_packet_size: u32,
    /// Largest packet the peer accepts (its CONNECT's Maximum Packet Size).
    peer_max_packet_size: Option<u32>,
    /// Packets above this size must reserve from `budget` while arriving.
    small_packet_limit: usize,
    budget: Option<ReadBudget>,
    /// Held while a large packet is partially received, together with the
    /// moment it started; released (dropped) when the packet completes or
    /// the codec is dropped.
    reservation: Option<(OwnedSemaphorePermit, Instant)>,
    /// The reservation of the large packet just decoded, handed over to the
    /// connection ([`take_completed_reservation`](Self::take_completed_reservation)).
    /// A PUBLISH keeps it until the router has taken the message (ADR-029).
    completed: Option<OwnedSemaphorePermit>,
    /// A packet bigger than 16 KiB was decoded / encoded: the read / write
    /// buffer still points into its allocation (see
    /// [`MqttCodec::large_packet_decoded`]).
    large_packet_decoded: bool,
    large_packet_encoded: bool,
}

impl MqttCodec {
    /// A codec that rejects inbound packets larger than `max_packet_size`
    /// bytes (whole packet, header included), checked from the header alone.
    /// No budget: suitable for clients and tests.
    #[must_use]
    pub fn new(max_packet_size: u32) -> Self {
        Self {
            max_packet_size,
            peer_max_packet_size: None,
            small_packet_limit: usize::MAX,
            budget: None,
            reservation: None,
            completed: None,
            large_packet_decoded: false,
            large_packet_encoded: false,
        }
    }

    /// Like [`MqttCodec::new`], but packets larger than `small_packet_limit`
    /// must reserve their size from `budget` while they arrive.
    #[must_use]
    pub fn with_budget(
        max_packet_size: u32,
        small_packet_limit: usize,
        budget: ReadBudget,
    ) -> Self {
        Self {
            small_packet_limit,
            budget: Some(budget),
            ..Self::new(max_packet_size)
        }
    }

    /// Changes the inbound limit (the server raises it after CONNACK).
    pub fn set_max_packet_size(&mut self, max_packet_size: u32) {
        self.max_packet_size = max_packet_size;
    }

    /// True if a large packet was decoded and the read buffer hasn't been
    /// replaced since (the caller clears it with
    /// [`clear_large_packet_decoded`](Self::clear_large_packet_decoded)).
    ///
    /// Why it matters: `decode` cuts the packet off the read buffer with
    /// `split_to`, which *shares* the allocation instead of copying. The read
    /// buffer is left empty with almost no capacity, but still points into
    /// the big allocation, and as soon as the packet is dropped, the next
    /// `reserve` silently reclaims all of it. Capacity alone can't reveal
    /// this, so the codec reports it and the connection swaps the buffer.
    /// The write buffer has the same trap (after a write, `advance` moves its
    /// start forward inside the same allocation), hence
    /// [`large_packet_encoded`](Self::large_packet_encoded).
    #[must_use]
    pub fn large_packet_decoded(&self) -> bool {
        self.large_packet_decoded
    }

    /// Call after replacing the read buffer.
    pub fn clear_large_packet_decoded(&mut self) {
        self.large_packet_decoded = false;
    }

    /// True if a packet over 16 KiB was encoded and the write buffer hasn't
    /// been replaced since.
    #[must_use]
    pub fn large_packet_encoded(&self) -> bool {
        self.large_packet_encoded
    }

    /// Call after replacing the write buffer.
    pub fn clear_large_packet_encoded(&mut self) {
        self.large_packet_encoded = false;
    }

    /// When the large packet now arriving reserved its budget, if one is.
    /// The connection uses it to enforce `large_packet_timeout`.
    #[must_use]
    pub fn large_packet_started(&self) -> Option<Instant> {
        self.reservation.as_ref().map(|(_, started)| *started)
    }

    /// The budget reservation of the large packet just decoded, if any.
    ///
    /// The decoded packet (and the message copied from it) still occupies
    /// memory after decoding, until the connection is done with it. A
    /// connection handing a large PUBLISH to the router keeps this until the
    /// router has accepted the message; anything else drops it right away.
    pub fn take_completed_reservation(&mut self) -> Option<OwnedSemaphorePermit> {
        self.completed.take()
    }

    /// Packets above this size must reserve from the budget.
    #[must_use]
    pub fn small_packet_limit(&self) -> usize {
        self.small_packet_limit
    }

    /// Never encode a packet larger than this ([MQTT-3.1.2-24]).
    pub fn set_peer_max_packet_size(&mut self, max: Option<u32>) {
        self.peer_max_packet_size = max;
    }
}

/// Why reading the next packet failed.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The bytes are not a valid MQTT 5 packet. `packet_type` is what the
    /// first byte claimed to be, if it was readable: the connection uses it to
    /// answer a broken CONNECT with CONNACK rather than just closing.
    #[error("invalid {packet_type:?} packet: {error}")]
    Decode {
        /// Packet type from the fixed header, if valid.
        packet_type: Option<PacketType>,
        /// What was wrong.
        #[source]
        error: DecodeError,
    },
    /// A large packet is arriving but the broker-wide budget for buffering
    /// large packets is used up (answered with DISCONNECT 0x97 Quota exceeded).
    #[error("buffer budget exhausted for a {size}-byte packet")]
    BudgetExhausted {
        /// Size the packet announced.
        size: usize,
    },
    /// The socket failed, or closed in the middle of a packet.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Why writing a packet failed.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// Our own packet couldn't be encoded (a bug on our side).
    #[error("encoding failed: {0}")]
    Encode(#[from] EncodeError),
    /// The packet is larger than the peer's Maximum Packet Size; it was not sent.
    #[error("{size}-byte packet exceeds the peer's maximum of {max}")]
    TooLargeForPeer {
        /// Encoded size.
        size: usize,
        /// The peer's limit.
        max: u32,
    },
    /// The socket failed.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl Decoder for MqttCodec {
    type Item = Packet;
    type Error = ReadError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Packet>, ReadError> {
        // Remember what the packet claims to be *before* decoding: on error
        // the bytes are gone, but the caller still wants to know.
        let packet_type = src.first().and_then(|b| PacketType::try_from(b >> 4).ok());
        let decode_error = |error| ReadError::Decode { packet_type, error };

        // Parse the fixed header once; `None` = not even the header yet.
        let Some(size) = packet_size(src).map_err(decode_error)? else {
            return Ok(None);
        };

        // Header complete, body not yet: plan the memory now.
        if src.len() < size && u32::try_from(size).is_ok_and(|s| s <= self.max_packet_size) {
            if size > self.small_packet_limit
                && self.reservation.is_none()
                && let Some(budget) = &self.budget
            {
                let permit = budget
                    .try_reserve(size)
                    .ok_or(ReadError::BudgetExhausted { size })?;
                self.reservation = Some((permit, Instant::now()));
            }
            // Grow to exactly the packet's size: `Framed` would otherwise grow
            // the buffer by doubling, up to ~2 × the packet. (`reserve` is a
            // no-op if there is already room.)
            src.reserve(size - src.len());
            return Ok(None);
        }

        // Too large (decode reports it), or complete: let the codec decide.
        // (`decode` re-reads the 2–5 header bytes; sharing the parse would need
        // a new kestrel-codec API for a negligible gain.)
        let packet = decode(src, self.max_packet_size).map_err(decode_error)?;
        if packet.is_some() {
            // Complete. A large packet keeps its bytes reserved until the
            // connection is done with it (`take_completed_reservation`). One
            // that arrived in a single read never reserved while arriving:
            // reserve for it now, so it is counted all the same.
            let held = self.reservation.take().map(|(permit, _)| permit);
            self.completed = match (held, &self.budget) {
                (Some(permit), _) => Some(permit),
                (None, Some(budget)) if size > self.small_packet_limit => Some(
                    budget
                        .try_reserve(size)
                        .ok_or(ReadError::BudgetExhausted { size })?,
                ),
                (None, _) => None,
            };
            if size > self.small_packet_limit.min(SMALL_FOR_BUFFER) {
                self.large_packet_decoded = true;
            }
        }
        Ok(packet)
    }
}

impl Encoder<Packet> for MqttCodec {
    type Error = WriteError;

    fn encode(&mut self, packet: Packet, dst: &mut BytesMut) -> Result<(), WriteError> {
        let start = dst.len();
        encode(&packet, dst)?;
        let size = dst.len() - start;
        if size > SMALL_FOR_BUFFER {
            self.large_packet_encoded = true;
        }
        if let Some(max) = self.peer_max_packet_size
            && u32::try_from(size).is_ok_and(|s| s > max)
        {
            dst.truncate(start); // un-write it: the packet must not be sent
            return Err(WriteError::TooLargeForPeer { size, max });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_codec::{Disconnect, ReasonCode};

    #[test]
    fn partial_frame_waits_for_more_bytes() {
        let mut codec = MqttCodec::new(1024);
        let mut buf = BytesMut::from(&[0xC0][..]);
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        buf.extend_from_slice(&[0x00]);
        assert!(matches!(codec.decode(&mut buf), Ok(Some(Packet::PingReq))));
        assert!(buf.is_empty());
    }

    #[test]
    fn several_frames_in_one_read() {
        let mut codec = MqttCodec::new(1024);
        let mut buf = BytesMut::from(&[0xC0, 0x00, 0xD0, 0x00, 0xE0, 0x00][..]);
        assert!(matches!(codec.decode(&mut buf), Ok(Some(Packet::PingReq))));
        assert!(matches!(codec.decode(&mut buf), Ok(Some(Packet::PingResp))));
        assert!(matches!(
            codec.decode(&mut buf),
            Ok(Some(Packet::Disconnect(_)))
        ));
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
    }

    #[test]
    fn oversize_packet_reports_type_and_error() {
        let mut codec = MqttCodec::new(16);
        // PUBLISH announcing 100 bytes; the body never needs to arrive.
        let mut buf = BytesMut::from(&[0x30, 100][..]);
        let err = codec.decode(&mut buf).unwrap_err();
        let ReadError::Decode { packet_type, error } = err else {
            panic!("expected a decode error");
        };
        assert_eq!(packet_type, Some(PacketType::Publish));
        assert_eq!(error.reason_code(), ReasonCode::PacketTooLarge);
    }

    #[test]
    fn garbage_first_byte_has_no_packet_type() {
        let mut codec = MqttCodec::new(1024);
        let mut buf = BytesMut::from(&[0x00, 0x00][..]);
        let ReadError::Decode { packet_type, .. } = codec.decode(&mut buf).unwrap_err() else {
            panic!("expected a decode error");
        };
        assert_eq!(packet_type, None);
    }

    #[test]
    fn buffer_grows_to_exactly_the_announced_size() {
        let mut codec = MqttCodec::new(1 << 20);
        let mut buf = BytesMut::with_capacity(16);
        // PUBLISH announcing 100_000 bytes of body (3 length bytes).
        buf.extend_from_slice(&[0x30, 0xA0, 0x8D, 0x06]);
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        let total = 1 + 3 + 100_000;
        assert!(buf.capacity() >= total);
        assert!(
            buf.capacity() < total + 4096,
            "no doubling: {}",
            buf.capacity()
        );
    }

    #[test]
    fn large_packets_reserve_from_the_budget_and_give_it_back() {
        let budget = ReadBudget::new(1000);
        let mut codec = MqttCodec::with_budget(4096, 100, budget.clone());
        // QoS 0 PUBLISH, topic "t", no properties, 596-byte payload = 602 bytes total.
        let mut packet = vec![0x30, 0xD7, 0x04, 0x00, 0x01, b't', 0x00];
        packet.resize(602, b'x');

        let mut buf = BytesMut::from(&packet[..300]);
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        assert_eq!(budget.available(), 1000 - 602, "reserved while arriving");

        // A second large packet on another connection doesn't fit any more.
        let mut other = MqttCodec::with_budget(4096, 100, budget.clone());
        let mut other_buf = BytesMut::from(&packet[..10]);
        assert!(matches!(
            other.decode(&mut other_buf),
            Err(ReadError::BudgetExhausted { size: 602 })
        ));

        buf.extend_from_slice(&packet[300..]);
        assert!(matches!(
            codec.decode(&mut buf),
            Ok(Some(Packet::Publish(_)))
        ));
        // Complete: the reservation is handed to the connection, which keeps
        // it until the router has the message (ADR-029), then drops it.
        assert_eq!(budget.available(), 1000 - 602, "held until taken");
        let held = codec.take_completed_reservation();
        assert!(held.is_some());
        drop(held);
        assert_eq!(budget.available(), 1000, "returned when dropped");

        // A large packet that arrives in one read reserves too.
        let mut whole = BytesMut::from(&packet[..]);
        assert!(matches!(codec.decode(&mut whole), Ok(Some(_))));
        assert_eq!(budget.available(), 1000 - 602);
        drop(codec.take_completed_reservation());
        assert_eq!(budget.available(), 1000);

        // Small packets never touch the budget.
        let mut small = BytesMut::from(&[0xC0][..]);
        assert!(matches!(codec.decode(&mut small), Ok(None)));
        assert_eq!(budget.available(), 1000);
    }

    #[test]
    fn reservation_is_returned_when_the_connection_dies() {
        let budget = ReadBudget::new(1000);
        let mut codec = MqttCodec::with_budget(4096, 100, budget.clone());
        let mut buf = BytesMut::from(&[0x30, 0xD7, 0x04, 0x00][..]);
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        assert_eq!(budget.available(), 398);
        drop(codec); // connection task ends mid-packet
        assert_eq!(budget.available(), 1000);
    }

    #[test]
    fn encodes_packets() {
        let mut codec = MqttCodec::new(1024);
        let mut buf = BytesMut::new();
        codec
            .encode(
                Packet::Disconnect(Disconnect::new(ReasonCode::KeepAliveTimeout)),
                &mut buf,
            )
            .unwrap();
        assert_eq!(&buf[..], [0xE0, 0x01, 0x8D]);
    }

    #[test]
    fn refuses_to_encode_over_the_peer_limit() {
        let mut codec = MqttCodec::new(1024);
        codec.set_peer_max_packet_size(Some(2));
        let mut buf = BytesMut::from(&b"xy"[..]);
        let err = codec
            .encode(
                Packet::Disconnect(Disconnect::new(ReasonCode::KeepAliveTimeout)),
                &mut buf,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            WriteError::TooLargeForPeer { size: 3, max: 2 }
        ));
        assert_eq!(&buf[..], b"xy", "nothing of the packet was left behind");
        codec.encode(Packet::PingResp, &mut buf).unwrap(); // 2 bytes: fits
    }
}
