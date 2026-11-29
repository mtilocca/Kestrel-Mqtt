//! The first byte of every packet: type (high 4 bits) + flags (low 4 bits).
//!
//! ```text
//!   bit:  7  6  5  4 | 3  2  1  0
//!         packet type| flags
//! ```

use crate::{DecodeError, PacketType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FixedHeader {
    pub(crate) packet_type: PacketType,
    pub(crate) flags: u8,
}

impl FixedHeader {
    /// Parses and validates the first byte of a packet.
    pub(crate) fn parse(byte: u8) -> Result<Self, DecodeError> {
        let packet_type = PacketType::try_from(byte >> 4)?;
        let flags = byte & 0x0F;

        // Spec table 2-2: flags are fixed for every type except PUBLISH,
        // where they hold DUP / QoS / RETAIN (validated by the PUBLISH decoder).
        let expected = match packet_type {
            PacketType::Publish => None,
            PacketType::PubRel | PacketType::Subscribe | PacketType::Unsubscribe => Some(0b0010),
            _ => Some(0b0000),
        };
        if let Some(expected) = expected
            && flags != expected
        {
            return Err(DecodeError::InvalidFlags { packet_type, flags });
        }
        Ok(Self { packet_type, flags })
    }

    /// Encodes the header back into one byte.
    pub(crate) fn to_byte(self) -> u8 {
        ((self.packet_type as u8) << 4) | (self.flags & 0x0F)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_first_bytes() {
        let cases = [
            (0x10, PacketType::Connect, 0),
            (0x20, PacketType::ConnAck, 0),
            (0x30, PacketType::Publish, 0),
            (0x3D, PacketType::Publish, 0b1101), // DUP + QoS 2 + RETAIN
            (0x62, PacketType::PubRel, 0b0010),
            (0x82, PacketType::Subscribe, 0b0010),
            (0xA2, PacketType::Unsubscribe, 0b0010),
            (0xC0, PacketType::PingReq, 0),
            (0xD0, PacketType::PingResp, 0),
            (0xE0, PacketType::Disconnect, 0),
            (0xF0, PacketType::Auth, 0),
        ];
        for (byte, packet_type, flags) in cases {
            let header = FixedHeader::parse(byte).unwrap();
            assert_eq!(
                header,
                FixedHeader { packet_type, flags },
                "byte {byte:#04x}"
            );
            assert_eq!(header.to_byte(), byte);
        }
    }

    #[test]
    fn invalid_first_bytes() {
        assert_eq!(
            FixedHeader::parse(0x00),
            Err(DecodeError::InvalidPacketType(0))
        );
        assert_eq!(
            FixedHeader::parse(0x0F),
            Err(DecodeError::InvalidPacketType(0))
        );

        let bad_flags = [
            (0xC1, PacketType::PingReq),
            (0x60, PacketType::PubRel), // must be 0010
            (0x80, PacketType::Subscribe),
            (0x12, PacketType::Connect),
        ];
        for (byte, packet_type) in bad_flags {
            assert_eq!(
                FixedHeader::parse(byte),
                Err(DecodeError::InvalidFlags {
                    packet_type,
                    flags: byte & 0x0F
                }),
                "byte {byte:#04x}"
            );
        }
    }
}
