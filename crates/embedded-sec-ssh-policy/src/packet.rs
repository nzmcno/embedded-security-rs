//! Binary packet framing before encryption starts (RFC 4253 section 6).

use core::fmt;

use crate::Error;

/// Longest packet accepted, length field included. RFC 4253 section 6.1 obliges
/// implementations to handle this size and lets them refuse longer packets.
pub const MAX_PACKET_LEN: usize = 35_000;

/// Size of the `packet_length` field.
const LENGTH_FIELD: usize = 4;
/// The whole packet is a multiple of this size while no cipher is active.
const ALIGNMENT: usize = 8;
/// The whole packet has at least this many bytes.
const MIN_PACKET_LEN: usize = 16;
const MIN_PADDING: u8 = 4;

/// One unencrypted packet without MAC, as sent before the first
/// `SSH_MSG_NEWKEYS`.
///
/// Encrypted packets are not recognised as such: they fail to parse or yield
/// nonsense. Stop after the KEXINIT.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    payload: &'a [u8],
    padding_len: u8,
}

impl<'a> Packet<'a> {
    /// Parses one packet and returns it with the bytes after it.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the packet is not complete yet. A wrong length is
    /// reported as soon as the length field is there.
    pub fn parse(input: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (field, body) = input
            .split_first_chunk::<LENGTH_FIELD>()
            .ok_or(Error::Truncated)?;
        let packet_length = u32::from_be_bytes(*field);
        let length = usize::try_from(packet_length)
            .ok()
            .filter(|length| {
                (MIN_PACKET_LEN - LENGTH_FIELD..=MAX_PACKET_LEN - LENGTH_FIELD).contains(length)
                    && (length + LENGTH_FIELD) % ALIGNMENT == 0
            })
            .ok_or(Error::InvalidPacketLength(packet_length))?;

        let padding_len = *body.first().ok_or(Error::Truncated)?;
        // `length` is at least 12, so the subtraction of 1 cannot wrap.
        let payload_len = (length - 1)
            .checked_sub(usize::from(padding_len))
            .filter(|&payload_len| payload_len > 0 && padding_len >= MIN_PADDING)
            .ok_or(Error::InvalidPaddingLength(padding_len))?;

        let (packet, rest) = body.split_at_checked(length).ok_or(Error::Truncated)?;
        let payload = packet.get(1..=payload_len).ok_or(Error::Truncated)?;
        Ok((
            Self {
                payload,
                padding_len,
            },
            rest,
        ))
    }

    /// The payload, message number included. Never empty.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The message number, the first byte of the payload.
    #[must_use]
    pub fn message_number(&self) -> u8 {
        // The payload is never empty; 0 is not a valid message number.
        self.payload.first().copied().unwrap_or(0)
    }

    /// Number of padding bytes.
    #[must_use]
    pub const fn padding_len(&self) -> u8 {
        self.padding_len
    }
}

/// Omits the payload.
impl fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("message_number", &self.message_number())
            .field("payload_len", &self.payload.len())
            .field("padding_len", &self.padding_len)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_omits_the_payload() {
        // 4 + 12 = 16 bytes: padding 9, payload 2.
        let bytes = [0, 0, 0, 12, 9, 2, 77, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let (packet, rest) = Packet::parse(&bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(packet.payload(), [2, 77]);
        assert_eq!(
            format!("{packet:?}"),
            "Packet { message_number: 2, payload_len: 2, padding_len: 9 }"
        );
    }
}
