//! Fixed header (MQTT 3.1.1 §2.2, MQTT 5.0 §2.1).

use crate::wire::{decode_variable_byte_integer, minimal_variable_byte_integer_len};
use crate::{Error, PacketType};

/// Decoded fixed header of one control packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FixedHeader {
    /// Packet type (high nibble of byte 1).
    pub packet_type: PacketType,
    /// Flag nibble (low nibble of byte 1), as received.
    pub flags: u8,
    /// Remaining Length: bytes of variable header plus payload.
    pub remaining_length: u32,
    /// Number of bytes used by the Remaining Length field (1..=4).
    pub remaining_length_bytes: u8,
}

impl FixedHeader {
    /// Length of the fixed header itself (2..=5 bytes).
    #[must_use]
    pub const fn header_len(&self) -> usize {
        1 + self.remaining_length_bytes as usize
    }

    /// Total encoded packet length (fixed header + remaining length), or
    /// `None` if it does not fit in `usize`.
    #[must_use]
    pub fn total_len(&self) -> Option<usize> {
        let body = usize::try_from(self.remaining_length).ok()?;
        self.header_len().checked_add(body)
    }

    /// `true` when the Remaining Length used the fewest bytes possible
    /// (required by MQTT 5.0 §1.5.5; not stated normatively in 3.1.1).
    #[must_use]
    pub const fn is_minimal_encoding(&self) -> bool {
        self.remaining_length_bytes == minimal_variable_byte_integer_len(self.remaining_length)
    }
}

/// Decodes the fixed header at the start of `input`.
///
/// Only the header bytes are required; the body need not be present.
///
/// # Errors
///
/// [`Error::Truncated`] or [`Error::MalformedVariableByteInteger`].
pub fn parse_fixed_header(input: &[u8]) -> Result<FixedHeader, Error> {
    let (&first, rest) = input.split_first().ok_or(Error::Truncated)?;
    let (remaining_length, remaining_length_bytes) = decode_variable_byte_integer(rest)?;
    Ok(FixedHeader {
        packet_type: PacketType::from_nibble(first >> 4),
        flags: first & 0x0F,
        remaining_length,
        remaining_length_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pingreq_header() {
        // 0xC0 = type 12 (PINGREQ) << 4 | flags 0; remaining length 0.
        let h = parse_fixed_header(&[0xC0, 0x00]).unwrap();
        assert_eq!(h.packet_type, PacketType::Pingreq);
        assert_eq!(h.flags, 0);
        assert_eq!(h.remaining_length, 0);
        assert_eq!(h.header_len(), 2);
        assert_eq!(h.total_len(), Some(2));
        assert!(h.is_minimal_encoding());
    }

    #[test]
    fn publish_flags_are_kept() {
        // 0x3B = PUBLISH (3) with flags 1011: DUP=1, QoS=01, RETAIN=1.
        let h = parse_fixed_header(&[0x3B, 0x80, 0x01]).unwrap();
        assert_eq!(h.packet_type, PacketType::Publish);
        assert_eq!(h.flags, 0x0B);
        assert_eq!(h.remaining_length, 128);
        assert_eq!(h.header_len(), 3);
        assert_eq!(h.total_len(), Some(131));
    }

    #[test]
    fn non_minimal_detected() {
        // Remaining length 0 encoded in two bytes.
        let h = parse_fixed_header(&[0xE0, 0x80, 0x00]).unwrap();
        assert!(!h.is_minimal_encoding());
    }

    #[test]
    fn errors() {
        assert_eq!(parse_fixed_header(&[]), Err(Error::Truncated));
        assert_eq!(parse_fixed_header(&[0x10]), Err(Error::Truncated));
        assert_eq!(parse_fixed_header(&[0x10, 0x80]), Err(Error::Truncated));
        assert_eq!(
            parse_fixed_header(&[0x10, 0xFF, 0xFF, 0xFF, 0xFF]),
            Err(Error::MalformedVariableByteInteger)
        );
    }

    #[test]
    fn maximum_remaining_length() {
        let h = parse_fixed_header(&[0x30, 0xFF, 0xFF, 0xFF, 0x7F]).unwrap();
        assert_eq!(h.remaining_length, 268_435_455);
        assert_eq!(h.header_len(), 5);
    }
}
