//! Properties of the public `decode` API on arbitrary input.

use bytes::BytesMut;
use kestrel_codec::{DecodeError, Packet, decode};
use proptest::prelude::*;

/// Decodes everything in `buf`, stopping at the first error or "need more".
fn decode_all(buf: &mut BytesMut) -> (Vec<Packet>, Option<DecodeError>) {
    let mut packets = Vec::new();
    loop {
        match decode(buf, 1024) {
            Ok(Some(packet)) => packets.push(packet),
            Ok(None) => return (packets, None),
            Err(err) => return (packets, Some(err)),
        }
    }
}

proptest! {
    /// Untrusted input must never crash the decoder: any byte sequence
    /// gives packets, "need more" or an error, never a panic.
    #[test]
    fn decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut buf = BytesMut::from(&bytes[..]);
        let _ = decode_all(&mut buf);
    }

    /// TCP may split the stream anywhere. Feeding it in random chunks must
    /// give the same packets as feeding it all at once.
    #[test]
    fn chunking_does_not_matter(
        bytes in prop::collection::vec(prop::sample::select(vec![0xC0u8, 0xD0, 0x00]), 0..64),
        chunk in 1usize..8,
    ) {
        let (expected, expected_err) = decode_all(&mut BytesMut::from(&bytes[..]));

        let mut buf = BytesMut::new();
        let mut packets = Vec::new();
        let mut err = None;
        for piece in bytes.chunks(chunk) {
            buf.extend_from_slice(piece);
            let (mut got, e) = decode_all(&mut buf);
            packets.append(&mut got);
            if e.is_some() {
                err = e;
                break;
            }
        }
        prop_assert_eq!(packets, expected);
        prop_assert_eq!(err, expected_err);
    }
}
