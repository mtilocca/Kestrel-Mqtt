use bytes::{BufMut, BytesMut};

use crate::header::FixedHeader;
use crate::primitives::{var_int_len, write_var_int};
use crate::{EncodeError, Packet, PacketType};

/// Appends the wire encoding of `packet` to `buf`.
///
/// Every packet is written in one pass: first compute the body length (the
/// "Remaining Length"), then write the fixed header, then the body. That way
/// we never build the body in a temporary buffer just to measure it.
pub fn encode(packet: &Packet, buf: &mut BytesMut) -> Result<(), EncodeError> {
    match packet {
        // `connect` is a `&Box<Connect>`; method calls see through the Box.
        Packet::Connect(connect) => connect.encode(buf),
        Packet::ConnAck(connack) => connack.encode(buf),
        Packet::Publish(publish) => publish.encode(buf),
        Packet::PubAck(ack) => ack.encode(PacketType::PubAck, buf),
        Packet::PubRec(ack) => ack.encode(PacketType::PubRec, buf),
        Packet::PubRel(ack) => ack.encode(PacketType::PubRel, buf),
        Packet::PubComp(ack) => ack.encode(PacketType::PubComp, buf),
        Packet::Subscribe(subscribe) => subscribe.encode(buf),
        Packet::SubAck(ack) => ack.encode(PacketType::SubAck, buf),
        Packet::Unsubscribe(unsubscribe) => unsubscribe.encode(buf),
        Packet::UnsubAck(ack) => ack.encode(PacketType::UnsubAck, buf),
        Packet::PingReq => write_header(PacketType::PingReq, 0, 0, buf),
        Packet::PingResp => write_header(PacketType::PingResp, 0, 0, buf),
        // Packets with a body know how to encode themselves.
        Packet::Disconnect(disconnect) => disconnect.encode(buf),
    }
}

/// Writes the first byte and the Remaining Length.
/// `pub(crate)`: visible to the packet modules, not outside this crate.
pub(crate) fn write_header(
    packet_type: PacketType,
    flags: u8,
    remaining_len: usize,
    buf: &mut BytesMut,
) -> Result<(), EncodeError> {
    // Reserve the whole packet up front: one allocation instead of several.
    // 1 byte type/flags + up to 4 bytes length + body; saturating so a huge
    // `remaining_len` can't overflow (write_var_int rejects it right after).
    let len_bytes = u32::try_from(remaining_len).map_or(4, var_int_len);
    buf.reserve(remaining_len.saturating_add(len_bytes).saturating_add(1));

    buf.put_u8(FixedHeader { packet_type, flags }.to_byte());
    write_var_int(remaining_len, buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode;

    #[test]
    fn ping_bytes() {
        let cases = [
            (Packet::PingReq, [0xC0, 0x00]),
            (Packet::PingResp, [0xD0, 0x00]),
        ];
        for (packet, bytes) in cases {
            let mut buf = BytesMut::new();
            encode(&packet, &mut buf).unwrap();
            assert_eq!(&buf[..], bytes, "{packet:?}");
        }
    }

    #[test]
    fn round_trip() {
        for packet in [Packet::PingReq, Packet::PingResp] {
            let mut buf = BytesMut::new();
            encode(&packet, &mut buf).unwrap();
            assert_eq!(decode(&mut buf, 1024), Ok(Some(packet)));
            assert!(buf.is_empty());
        }
    }
}
