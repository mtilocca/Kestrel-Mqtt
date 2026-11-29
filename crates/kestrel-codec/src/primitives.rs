//! MQTT 5 data representation (spec section 1.5).
//!
//! Readers take `&mut Bytes` (the body of one complete packet) and advance it.
//! Running out of bytes there is an error, not "wait for more", because the
//! fixed header already told us the body's full length.
//!
//! Writers append to a `BytesMut`.

use alloc::{borrow::ToOwned, string::String};
use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{DecodeError, EncodeError, PacketId};

/// Largest value a variable byte integer can hold (4 bytes x 7 bits).
pub const MAX_VAR_INT: u32 = 268_435_455;

/// Bit shift for each of the (at most) 4 bytes of a variable byte integer.
const VAR_INT_SHIFTS: [u32; 4] = [0, 7, 14, 21];

// ---------------------------------------------------------------------------
// Variable byte integer (section 1.5.5)
// ---------------------------------------------------------------------------

/// Parses a variable byte integer from the start of `bytes`.
///
/// Returns:
/// * `Ok(Some((value, bytes_used)))` on success,
/// * `Ok(None)` if `bytes` ends before the integer does (need more data),
/// * `Err` if it is longer than 4 bytes or not minimally encoded.
///
/// Each byte carries 7 bits of value; the top bit (0x80) means "more bytes
/// follow". So 321 = `0b10_1000001` is encoded as [0xC1, 0x02].
pub(crate) fn parse_var_int(bytes: &[u8]) -> Result<Option<(u32, usize)>, DecodeError> {
    let mut value: u32 = 0;
    // `zip` walks the bytes and the shift table side by side and stops at the
    // shorter one, so we look at 4 bytes at most without any index arithmetic.
    // `(1usize..)` counts how many bytes we have used.
    for (used, (&byte, shift)) in (1usize..).zip(bytes.iter().zip(VAR_INT_SHIFTS)) {
        value |= u32::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            // Spec [MQTT-1.5.5-1]: must use the minimum number of bytes.
            // A final 0x00 after a continuation byte means it didn't.
            if byte == 0 && used > 1 {
                return Err(DecodeError::MalformedVarInt);
            }
            return Ok(Some((value, used)));
        }
    }
    if bytes.len() >= VAR_INT_SHIFTS.len() {
        // 4 bytes, all with the continuation bit set.
        Err(DecodeError::MalformedVarInt)
    } else {
        Ok(None)
    }
}

/// Reads a variable byte integer from a packet body.
pub(crate) fn read_var_int(buf: &mut Bytes) -> Result<u32, DecodeError> {
    let (value, used) = parse_var_int(buf)?.ok_or(DecodeError::UnexpectedEof)?;
    buf.advance(used);
    Ok(value)
}

/// Number of bytes `value` takes as a variable byte integer (1 to 4).
/// Needed to compute the Remaining Length before writing anything.
#[must_use]
pub(crate) fn var_int_len(value: u32) -> usize {
    match value {
        0..=127 => 1,
        128..=16_383 => 2,
        16_384..=2_097_151 => 3,
        _ => 4,
    }
}

/// Appends `value` as a variable byte integer.
pub(crate) fn write_var_int(value: usize, buf: &mut BytesMut) -> Result<(), EncodeError> {
    // `try_from` + `filter` reject both "doesn't fit in u32" and "> MAX".
    let mut rest = u32::try_from(value)
        .ok()
        .filter(|v| *v <= MAX_VAR_INT)
        .ok_or(EncodeError::VarIntTooLarge(value))?;
    loop {
        // Destructuring the little-endian bytes gives us the low byte without
        // an `as u8` cast (which clippy::pedantic flags as possibly lossy).
        let [low, ..] = rest.to_le_bytes();
        let mut byte = low & 0x7F;
        rest >>= 7;
        if rest > 0 {
            byte |= 0x80;
        }
        buf.put_u8(byte);
        if rest == 0 {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------
// Fixed-size integers (section 1.5.2, 1.5.3) - big-endian ("network order")
// ---------------------------------------------------------------------------

pub(crate) fn read_u8(buf: &mut Bytes) -> Result<u8, DecodeError> {
    // `try_get_*` returns an error instead of panicking when the buffer is short.
    buf.try_get_u8().map_err(|_| DecodeError::UnexpectedEof)
}

pub(crate) fn read_u16(buf: &mut Bytes) -> Result<u16, DecodeError> {
    buf.try_get_u16().map_err(|_| DecodeError::UnexpectedEof)
}

pub(crate) fn read_u32(buf: &mut Bytes) -> Result<u32, DecodeError> {
    buf.try_get_u32().map_err(|_| DecodeError::UnexpectedEof)
}

/// Reads a Packet Identifier: a u16 that must not be 0 (spec 2.2.1).
pub(crate) fn read_packet_id(buf: &mut Bytes) -> Result<PacketId, DecodeError> {
    PacketId::new(read_u16(buf)?).ok_or(DecodeError::Malformed("packet identifier must not be 0"))
}

// ---------------------------------------------------------------------------
// Binary data, UTF-8 strings and string pairs (section 1.5.4, 1.5.6, 1.5.7)
// ---------------------------------------------------------------------------

/// Reads binary data: a u16 length followed by that many bytes.
///
/// Zero-copy: the returned `Bytes` shares memory with the packet buffer
/// (it's a reference-counted slice, not a copy).
pub(crate) fn read_binary(buf: &mut Bytes) -> Result<Bytes, DecodeError> {
    let len = usize::from(read_u16(buf)?);
    if buf.len() < len {
        return Err(DecodeError::UnexpectedEof);
    }
    Ok(buf.split_to(len))
}

/// Reads a UTF-8 encoded string.
///
/// `core::str::from_utf8` already rejects everything MQTT forbids except
/// U+0000: invalid sequences, overlong encodings and UTF-16 surrogates
/// (U+D800..U+DFFF are not valid in UTF-8 by definition).
pub(crate) fn read_string(buf: &mut Bytes) -> Result<String, DecodeError> {
    let raw = read_binary(buf)?;
    let s = core::str::from_utf8(&raw).map_err(|_| DecodeError::InvalidUtf8)?;
    if s.contains('\0') {
        return Err(DecodeError::NullCharacter);
    }
    Ok(s.to_owned())
}

/// Reads a UTF-8 string pair (name, value), used for User Properties.
pub(crate) fn read_string_pair(buf: &mut Bytes) -> Result<(String, String), DecodeError> {
    Ok((read_string(buf)?, read_string(buf)?))
}

/// Bytes a string or binary field takes on the wire (2-byte length + data).
pub(crate) fn field_len(data: &[u8]) -> usize {
    data.len().saturating_add(2)
}

/// Adds up field sizes without risking overflow (the lint forbids plain `+`).
/// Huge totals saturate at `usize::MAX`, which `write_var_int` then rejects.
pub(crate) fn sum_lens(lens: &[usize]) -> usize {
    lens.iter().fold(0, |total, len| total.saturating_add(*len))
}

pub(crate) fn write_binary(data: &[u8], buf: &mut BytesMut) -> Result<(), EncodeError> {
    let len = u16::try_from(data.len()).map_err(|_| EncodeError::FieldTooLong(data.len()))?;
    buf.put_u16(len);
    buf.put_slice(data);
    Ok(())
}

pub(crate) fn write_string(s: &str, buf: &mut BytesMut) -> Result<(), EncodeError> {
    write_binary(s.as_bytes(), buf)
}

pub(crate) fn write_string_pair(
    name: &str,
    value: &str,
    buf: &mut BytesMut,
) -> Result<(), EncodeError> {
    write_string(name, buf)?;
    write_string(value, buf)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    /// Encodings from the spec's table in section 1.5.5, at each size boundary.
    const VAR_INT_CASES: [(u32, &[u8]); 8] = [
        (0, &[0x00]),
        (127, &[0x7F]),
        (128, &[0x80, 0x01]),
        (16_383, &[0xFF, 0x7F]),
        (16_384, &[0x80, 0x80, 0x01]),
        (2_097_151, &[0xFF, 0xFF, 0x7F]),
        (2_097_152, &[0x80, 0x80, 0x80, 0x01]),
        (MAX_VAR_INT, &[0xFF, 0xFF, 0xFF, 0x7F]),
    ];

    #[test]
    fn var_int_spec_table() {
        for (value, encoded) in VAR_INT_CASES {
            assert_eq!(
                parse_var_int(encoded),
                Ok(Some((value, encoded.len()))),
                "decode {value}"
            );
            let mut buf = BytesMut::new();
            write_var_int(value as usize, &mut buf).unwrap();
            assert_eq!(&buf[..], encoded, "encode {value}");
            assert_eq!(var_int_len(value), encoded.len(), "len {value}");
        }
    }

    #[test]
    fn var_int_stops_at_end_and_ignores_trailing_bytes() {
        assert_eq!(parse_var_int(&[0x05, 0xFF, 0xFF]), Ok(Some((5, 1))));
    }

    #[test]
    fn var_int_incomplete() {
        for input in [&[][..], &[0x80], &[0xFF, 0xFF], &[0x80, 0x80, 0x80]] {
            assert_eq!(parse_var_int(input), Ok(None), "input {input:02X?}");
        }
    }

    #[test]
    fn var_int_malformed() {
        let cases: [&[u8]; 4] = [
            &[0x80, 0x80, 0x80, 0x80, 0x01], // 5 bytes
            &[0xFF, 0xFF, 0xFF, 0xFF],       // 4th byte still says "more"
            &[0x80, 0x00],                   // 0 in 2 bytes: not minimal
            &[0xFF, 0x80, 0x00],             // 127 in 3 bytes: not minimal
        ];
        for input in cases {
            assert_eq!(
                parse_var_int(input),
                Err(DecodeError::MalformedVarInt),
                "input {input:02X?}"
            );
        }
    }

    #[test]
    fn var_int_too_large_to_encode() {
        let mut buf = BytesMut::new();
        let too_big = MAX_VAR_INT as usize + 1;
        assert_eq!(
            write_var_int(too_big, &mut buf),
            Err(EncodeError::VarIntTooLarge(too_big))
        );
    }

    #[test]
    fn read_var_int_advances_buffer() {
        let mut buf = Bytes::from_static(&[0x80, 0x01, 0xAA]);
        assert_eq!(read_var_int(&mut buf), Ok(128));
        assert_eq!(&buf[..], [0xAA]);

        let mut short = Bytes::from_static(&[0x80]);
        assert_eq!(read_var_int(&mut short), Err(DecodeError::UnexpectedEof));
    }

    #[test]
    fn integers_are_big_endian() {
        let mut buf = Bytes::from_static(&[0x01, 0x02, 0x00, 0x00, 0x01, 0x00, 0x07]);
        assert_eq!(read_u16(&mut buf), Ok(0x0102));
        assert_eq!(read_u32(&mut buf), Ok(0x0000_0100));
        assert_eq!(read_u8(&mut buf), Ok(7));
        assert_eq!(read_u8(&mut buf), Err(DecodeError::UnexpectedEof));
        assert_eq!(
            read_u16(&mut Bytes::from_static(&[1])),
            Err(DecodeError::UnexpectedEof)
        );
    }

    #[test]
    fn strings() {
        // Spec example (section 1.5.4): "A𪛔" = 0x41 0xF0 0xAA 0x9B 0x94.
        let mut buf = Bytes::from_static(&[0x00, 0x05, 0x41, 0xF0, 0xAA, 0x9B, 0x94]);
        assert_eq!(read_string(&mut buf).as_deref(), Ok("A\u{2A6D4}"));
        assert!(buf.is_empty());

        let mut empty = Bytes::from_static(&[0x00, 0x00]);
        assert_eq!(read_string(&mut empty).as_deref(), Ok(""));
    }

    #[test]
    fn invalid_strings() {
        let cases: [(&[u8], DecodeError); 5] = [
            (&[0x00, 0x03, b'a', b'b'], DecodeError::UnexpectedEof), // length lies
            (&[0x00], DecodeError::UnexpectedEof),                   // no length
            (&[0x00, 0x01, 0x00], DecodeError::NullCharacter),
            (&[0x00, 0x01, 0xFF], DecodeError::InvalidUtf8),
            (&[0x00, 0x03, 0xED, 0xA0, 0x80], DecodeError::InvalidUtf8), // U+D800 surrogate
        ];
        for (input, expected) in cases {
            let mut buf = Bytes::copy_from_slice(input);
            assert_eq!(read_string(&mut buf), Err(expected), "input {input:02X?}");
        }
    }

    #[test]
    fn binary_and_string_pair_round_trip() {
        let mut out = BytesMut::new();
        write_binary(&[1, 2, 3], &mut out).unwrap();
        write_string_pair("key", "välue", &mut out).unwrap();

        let mut buf = out.freeze();
        assert_eq!(&read_binary(&mut buf).unwrap()[..], [1, 2, 3]);
        assert_eq!(
            read_string_pair(&mut buf),
            Ok(("key".to_owned(), "välue".to_owned()))
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn field_too_long() {
        let long = vec![0u8; 65_536];
        let mut buf = BytesMut::new();
        assert_eq!(
            write_binary(&long, &mut buf),
            Err(EncodeError::FieldTooLong(65_536))
        );
        assert!(write_binary(&long[..65_535], &mut buf).is_ok());
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn var_int_round_trip(value in 0..=MAX_VAR_INT) {
            let mut buf = BytesMut::new();
            write_var_int(value as usize, &mut buf).unwrap();
            prop_assert_eq!(buf.len(), var_int_len(value));
            prop_assert_eq!(parse_var_int(&buf), Ok(Some((value, buf.len()))));
        }

        #[test]
        fn string_round_trip(s in "[^\u{0}]{0,200}") {
            let mut buf = BytesMut::new();
            write_string(&s, &mut buf).unwrap();
            let mut bytes = buf.freeze();
            prop_assert_eq!(read_string(&mut bytes), Ok(s));
            prop_assert!(bytes.is_empty());
        }
    }
}
