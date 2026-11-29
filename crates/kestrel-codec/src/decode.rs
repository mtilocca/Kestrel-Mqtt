use alloc::boxed::Box;
use bytes::{Buf, Bytes, BytesMut};

use crate::header::FixedHeader;
use crate::primitives::parse_var_int;
use crate::{
    Auth, ConnAck, Connect, DecodeError, Disconnect, Packet, PacketType, Publish, PublishAck,
    Subscribe, SubscribeAck, Unsubscribe,
};

/// Tries to decode one packet from the front of `buf`.
///
/// * `Ok(Some(packet))`: one packet was decoded and its bytes removed from `buf`.
/// * `Ok(None)`: `buf` doesn't hold a whole packet yet. Nothing is consumed;
///   read more bytes from the socket and call again.
/// * `Err(_)`: the stream is invalid. Close the connection (after sending
///   DISCONNECT with [`DecodeError::reason_code`]).
///
/// `max_packet_size` is the total size limit (fixed header included). It is
/// checked as soon as the length is known, *before* waiting for the body, so
/// a peer can't make us buffer 256 MB by announcing a huge packet.
pub fn decode(buf: &mut BytesMut, max_packet_size: u32) -> Result<Option<Packet>, DecodeError> {
    let Some(frame) = frame(buf)? else {
        return Ok(None);
    };
    let FrameInfo {
        header,
        header_len,
        total_len,
    } = frame;

    if usize::try_from(max_packet_size).is_ok_and(|max| total_len > max) {
        return Err(DecodeError::PacketTooLarge {
            size: total_len,
            max: max_packet_size,
        });
    }

    if buf.len() < total_len {
        return Ok(None);
    }

    // Cut exactly one packet off the front. `split_to` + `freeze` doesn't copy:
    // the new `Bytes` points into the same allocation as `buf`.
    let mut body = buf.split_to(total_len).freeze();
    body.advance(header_len);

    decode_body(header, &mut body).map(Some)
}

/// Total size in bytes (fixed header included) of the packet at the front of
/// `buf`, as soon as its fixed header is complete.
///
/// * `Ok(Some(size))`: the header is complete; the whole packet is `size` bytes.
/// * `Ok(None)`: fewer than 2–5 header bytes have arrived yet.
/// * `Err(_)`: the first byte or the length field is invalid.
///
/// Lets a caller plan memory *before* the body arrives: refuse, or reserve
/// exactly `size` bytes of buffer instead of letting it grow by doubling.
pub fn packet_size(buf: &[u8]) -> Result<Option<usize>, DecodeError> {
    Ok(frame(buf)?.map(|f| f.total_len))
}

/// What the fixed header tells us before the body arrives.
struct FrameInfo {
    header: FixedHeader,
    header_len: usize,
    total_len: usize,
}

/// Parses the fixed header at the front of `buf` (shared by `decode` and
/// `packet_size`). `Ok(None)` = header not complete yet.
fn frame(buf: &[u8]) -> Result<Option<FrameInfo>, DecodeError> {
    // `let ... else` is "destructure or bail out". `split_first` returns
    // `None` on an empty slice instead of panicking like `buf[0]` would.
    let Some((&first_byte, rest)) = buf.split_first() else {
        return Ok(None);
    };
    // Check the first byte right away: no point waiting for a garbage packet.
    let header = FixedHeader::parse(first_byte)?;

    let Some((remaining_len, len_bytes)) = parse_var_int(rest)? else {
        return Ok(None);
    };

    // header_len <= 5 and remaining_len <= MAX_VAR_INT, so neither addition
    // can overflow even on 32-bit armv7. We still use checked arithmetic:
    // the lint makes us prove it, and it costs nothing.
    let header_len = len_bytes
        .checked_add(1)
        .ok_or(DecodeError::MalformedVarInt)?;
    let body_len = usize::try_from(remaining_len).map_err(|_| DecodeError::MalformedVarInt)?;
    let total_len = header_len
        .checked_add(body_len)
        .ok_or(DecodeError::MalformedVarInt)?;
    Ok(Some(FrameInfo {
        header,
        header_len,
        total_len,
    }))
}

fn decode_body(header: FixedHeader, body: &mut Bytes) -> Result<Packet, DecodeError> {
    let packet = match header.packet_type {
        // `Box::new` moves the decoded struct to the heap (see `Packet`).
        PacketType::Connect => Packet::Connect(Box::new(Connect::decode(body)?)),
        PacketType::ConnAck => Packet::ConnAck(Box::new(ConnAck::decode(body)?)),
        PacketType::Publish => Packet::Publish(Publish::decode(header.flags, body)?),
        // Same decoder, four packet types. `t @ (A | B)` binds the matched
        // value to `t` so we can pass it on.
        t
        @ (PacketType::PubAck | PacketType::PubRec | PacketType::PubRel | PacketType::PubComp) => {
            let ack = PublishAck::decode(t, body)?;
            match t {
                PacketType::PubAck => Packet::PubAck(ack),
                PacketType::PubRec => Packet::PubRec(ack),
                PacketType::PubRel => Packet::PubRel(ack),
                _ => Packet::PubComp(ack),
            }
        }
        PacketType::Subscribe => Packet::Subscribe(Subscribe::decode(body)?),
        PacketType::SubAck => Packet::SubAck(SubscribeAck::decode(PacketType::SubAck, body)?),
        PacketType::Unsubscribe => Packet::Unsubscribe(Unsubscribe::decode(body)?),
        PacketType::UnsubAck => Packet::UnsubAck(SubscribeAck::decode(PacketType::UnsubAck, body)?),
        PacketType::PingReq => Packet::PingReq,
        PacketType::PingResp => Packet::PingResp,
        PacketType::Disconnect => Packet::Disconnect(Disconnect::decode(body)?),
        PacketType::Auth => Packet::Auth(Auth::decode(body)?),
        // No `_ =>` arm: every PacketType is handled, and the compiler
        // checks it. Add a variant to PacketType and this stops compiling.
    };
    // Every packet decoder reads exactly its own fields. Anything left over
    // means the Remaining Length and the content disagree: malformed.
    expect_empty(body)?;
    Ok(packet)
}

/// Fails if any bytes are left in the body.
fn expect_empty(body: &Bytes) -> Result<(), DecodeError> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(DecodeError::TrailingBytes(body.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u32 = 1024;

    #[test]
    fn empty_buffer_needs_more() {
        let mut buf = BytesMut::new();
        assert_eq!(decode(&mut buf, MAX), Ok(None));
    }

    #[test]
    fn ping_packets() {
        let mut buf = BytesMut::from(&[0xC0, 0x00, 0xD0, 0x00][..]);
        assert_eq!(decode(&mut buf, MAX), Ok(Some(Packet::PingReq)));
        assert_eq!(decode(&mut buf, MAX), Ok(Some(Packet::PingResp)));
        assert_eq!(decode(&mut buf, MAX), Ok(None));
        assert!(buf.is_empty());
    }

    #[test]
    fn partial_packet_is_not_consumed() {
        let mut buf = BytesMut::from(&[0xC0][..]);
        assert_eq!(decode(&mut buf, MAX), Ok(None));
        assert_eq!(&buf[..], [0xC0], "nothing consumed while incomplete");

        buf.extend_from_slice(&[0x00]);
        assert_eq!(decode(&mut buf, MAX), Ok(Some(Packet::PingReq)));
    }

    #[test]
    fn too_large_is_rejected_before_body_arrives() {
        // PUBLISH announcing 268 MB, with no body sent at all.
        let mut buf = BytesMut::from(&[0x30, 0xFF, 0xFF, 0xFF, 0x7F][..]);
        assert_eq!(
            decode(&mut buf, MAX),
            Err(DecodeError::PacketTooLarge {
                size: 5 + 268_435_455,
                max: MAX
            })
        );
    }

    #[test]
    fn max_packet_size_counts_the_whole_packet() {
        // PINGREQ is 2 bytes in total.
        let mut buf = BytesMut::from(&[0xC0, 0x00][..]);
        assert!(decode(&mut buf.clone(), 1).is_err());
        assert_eq!(decode(&mut buf, 2), Ok(Some(Packet::PingReq)));
    }

    #[test]
    fn invalid_streams() {
        let cases: [(&[u8], DecodeError); 4] = [
            (&[0x00, 0x00], DecodeError::InvalidPacketType(0)),
            (
                &[0xC1, 0x00],
                DecodeError::InvalidFlags {
                    packet_type: PacketType::PingReq,
                    flags: 1,
                },
            ),
            (&[0xC0, 0x01, 0xAA], DecodeError::TrailingBytes(1)),
            (
                &[0xC0, 0x80, 0x80, 0x80, 0x80],
                DecodeError::MalformedVarInt,
            ),
        ];
        for (input, expected) in cases {
            let mut buf = BytesMut::from(input);
            assert_eq!(decode(&mut buf, MAX), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn packet_size_from_header_alone() {
        assert_eq!(packet_size(&[]), Ok(None));
        assert_eq!(packet_size(&[0x30]), Ok(None));
        assert_eq!(packet_size(&[0x30, 0x80]), Ok(None), "length not complete");
        assert_eq!(packet_size(&[0xC0, 0x00]), Ok(Some(2)));
        // PUBLISH announcing 200 bytes: 1 + 2 length bytes + 200 = 203.
        assert_eq!(packet_size(&[0x30, 0xC8, 0x01]), Ok(Some(203)));
        assert_eq!(
            packet_size(&[0x00, 0x00]),
            Err(DecodeError::InvalidPacketType(0))
        );
        assert_eq!(
            packet_size(&[0x30, 0x80, 0x80, 0x80, 0x80]),
            Err(DecodeError::MalformedVarInt)
        );
    }

    #[test]
    fn errors_map_to_reason_codes() {
        use crate::ReasonCode;
        assert_eq!(
            DecodeError::MalformedVarInt.reason_code(),
            ReasonCode::MalformedPacket
        );
        assert_eq!(
            DecodeError::PacketTooLarge { size: 9, max: 1 }.reason_code(),
            ReasonCode::PacketTooLarge
        );
    }
}
