//! NFC Forum Type 2 Tag TLV blocks.
//!
//! Paraphrased from the NFC Forum "Type 2 Tag Technical Specification"
//! (member specification; title cited only). The data area of a Type 2 tag
//! (starting after the capability container, block 4 on typical tags) is a
//! sequence of TLV blocks:
//!
//! | Tag | Name | Length field |
//! |---|---|---|
//! | 0x00 | NULL | none (single octet) |
//! | 0x01 | Lock Control | yes, value 3 octets |
//! | 0x02 | Memory Control | yes, value 3 octets |
//! | 0x03 | NDEF Message | yes |
//! | 0xFD | Proprietary | yes |
//! | 0xFE | Terminator | none; ends the TLV area |
//!
//! A length field is one octet `0x00..=0xFE`, or `0xFF` followed by two
//! octets big-endian (`0x0000..=0xFFFE`; `0xFFFF` is reserved).
//!
//! The caller supplies the data-area bytes read by an external reader; this
//! module never addresses tag memory itself.

use core::fmt;
use core::iter::FusedIterator;

use crate::error::Error;

/// TLV tag octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlvTag {
    /// 0x00: padding, no length or value.
    Null,
    /// 0x01: Lock Control.
    LockControl,
    /// 0x02: Memory Control.
    MemoryControl,
    /// 0x03: NDEF Message.
    NdefMessage,
    /// 0xFD: Proprietary.
    Proprietary,
    /// 0xFE: Terminator, no length or value.
    Terminator,
    /// Any other (unassigned) tag; parsed with a length field.
    Unknown(u8),
}

impl TlvTag {
    /// Decodes a tag octet.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Self::Null,
            0x01 => Self::LockControl,
            0x02 => Self::MemoryControl,
            0x03 => Self::NdefMessage,
            0xFD => Self::Proprietary,
            0xFE => Self::Terminator,
            other => Self::Unknown(other),
        }
    }

    /// The tag octet.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Null => 0x00,
            Self::LockControl => 0x01,
            Self::MemoryControl => 0x02,
            Self::NdefMessage => 0x03,
            Self::Proprietary => 0xFD,
            Self::Terminator => 0xFE,
            Self::Unknown(other) => other,
        }
    }
}

/// A borrowed TLV block. `Debug` prints the value length only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    tag: TlvTag,
    offset: usize,
    value: &'a [u8],
    three_octet_length: bool,
}

impl<'a> Tlv<'a> {
    /// The tag.
    #[must_use]
    pub const fn tag(&self) -> TlvTag {
        self.tag
    }

    /// Offset of the tag octet within the data area.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// The value field (empty for NULL and Terminator).
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// `true` when the 3-octet length format (`0xFF hi lo`) was used.
    #[must_use]
    pub const fn uses_three_octet_length(&self) -> bool {
        self.three_octet_length
    }
}

impl fmt::Debug for Tlv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tlv")
            .field("tag", &self.tag)
            .field("offset", &self.offset)
            .field("value_len", &self.value.len())
            .field("three_octet_length", &self.three_octet_length)
            .finish()
    }
}

/// Lazy, bounded iterator over TLV blocks. Ends after a Terminator TLV, at
/// the end of input, or after the first error (yielded once).
#[derive(Debug, Clone)]
pub struct TlvIter<'a> {
    data: &'a [u8],
    offset: usize,
    done: bool,
}

/// Creates a TLV iterator over a Type 2 Tag data area.
#[must_use]
pub fn tlvs(data: &[u8]) -> TlvIter<'_> {
    TlvIter {
        data,
        offset: 0,
        done: false,
    }
}

impl<'a> TlvIter<'a> {
    fn parse_next(&mut self) -> Option<Result<Tlv<'a>, Error>> {
        let start = self.offset;
        let tag = TlvTag::from_byte(*self.data.get(start)?);
        let after_tag = start.checked_add(1)?;
        match tag {
            TlvTag::Null | TlvTag::Terminator => {
                self.offset = after_tag;
                if tag == TlvTag::Terminator {
                    self.done = true;
                }
                return Some(Ok(Tlv {
                    tag,
                    offset: start,
                    value: &[],
                    three_octet_length: false,
                }));
            }
            TlvTag::LockControl
            | TlvTag::MemoryControl
            | TlvTag::NdefMessage
            | TlvTag::Proprietary
            | TlvTag::Unknown(_) => {}
        }
        let truncated = Error::Truncated { offset: start };
        let Some(&first) = self.data.get(after_tag) else {
            return Some(Err(truncated));
        };
        let (len, value_start, three) = if first == 0xFF {
            let Some(hi_index) = after_tag.checked_add(1) else {
                return Some(Err(Error::LengthOverflow { offset: start }));
            };
            let Some(&[hi, lo]) = self
                .data
                .get(hi_index..)
                .and_then(|rest| rest.first_chunk::<2>())
            else {
                return Some(Err(truncated));
            };
            let len = u16::from_be_bytes([hi, lo]);
            if len == 0xFFFF {
                return Some(Err(Error::InvalidTlvLength { offset: start }));
            }
            let Some(value_start) = hi_index.checked_add(2) else {
                return Some(Err(Error::LengthOverflow { offset: start }));
            };
            (usize::from(len), value_start, true)
        } else {
            let Some(value_start) = after_tag.checked_add(1) else {
                return Some(Err(Error::LengthOverflow { offset: start }));
            };
            (usize::from(first), value_start, false)
        };
        let Some(end) = value_start.checked_add(len) else {
            return Some(Err(Error::LengthOverflow { offset: start }));
        };
        let Some(value) = self.data.get(value_start..end) else {
            return Some(Err(truncated));
        };
        self.offset = end;
        Some(Ok(Tlv {
            tag,
            offset: start,
            value,
            three_octet_length: three,
        }))
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<Tlv<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.parse_next() {
            Some(Ok(tlv)) => Some(Ok(tlv)),
            Some(Err(e)) => {
                self.done = true;
                Some(Err(e))
            }
            None => {
                self.done = true;
                None
            }
        }
    }
}

impl FusedIterator for TlvIter<'_> {}

/// Returns the first NDEF Message TLV of a Type 2 Tag data area.
///
/// `Ok(None)` when a Terminator or the end of input is reached first. An NDEF
/// Message TLV with an empty value means the tag is initialised but holds no
/// message.
///
/// # Errors
///
/// The first TLV framing error encountered before an NDEF Message TLV.
pub fn find_ndef_message(data: &[u8]) -> Result<Option<Tlv<'_>>, Error> {
    for tlv in tlvs(data) {
        let tlv = tlv?;
        if tlv.tag() == TlvTag::NdefMessage {
            return Ok(Some(tlv));
        }
    }
    Ok(None)
}

/// Decoded value of a Lock Control or Memory Control TLV (3 octets).
///
/// Octet 0: page address (high nibble) and byte offset (low nibble).
/// Octet 1: size (lock bits or reserved bytes; raw, not interpreted).
/// Octet 2: high nibble = `log2(bytes locked per lock bit)` (Lock Control
/// only), low nibble = `log2(bytes per page)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControlTlv {
    position: u8,
    size: u8,
    page_control: u8,
}

impl ControlTlv {
    /// Page address nibble.
    #[must_use]
    pub const fn page_address(&self) -> u8 {
        self.position >> 4
    }

    /// Byte offset nibble.
    #[must_use]
    pub const fn byte_offset(&self) -> u8 {
        self.position & 0x0F
    }

    /// Raw size octet.
    #[must_use]
    pub const fn size(&self) -> u8 {
        self.size
    }

    /// High nibble of the page-control octet, raw: for a Lock Control TLV the
    /// exponent `e` such that one lock bit locks `2^e` bytes; reserved for
    /// Memory Control.
    #[must_use]
    pub const fn page_control_high(&self) -> u8 {
        self.page_control >> 4
    }

    /// `log2` of the number of bytes per page.
    #[must_use]
    pub const fn bytes_per_page_exp(&self) -> u8 {
        self.page_control & 0x0F
    }

    /// Byte address of the described area:
    /// `page_address * 2^bytes_per_page_exp + byte_offset`.
    /// Cannot overflow: at most `15 * 2^15 + 15`.
    #[must_use]
    pub const fn byte_address(&self) -> u32 {
        ((self.page_address() as u32) << self.bytes_per_page_exp()) + self.byte_offset() as u32
    }
}

/// Decodes a Lock Control or Memory Control TLV value.
///
/// # Errors
///
/// [`Error::InvalidTlvLength`] (offset 0) if `value` is not exactly 3 octets.
pub fn parse_control_tlv(value: &[u8]) -> Result<ControlTlv, Error> {
    match value {
        &[position, size, page_control] => Ok(ControlTlv {
            position,
            size,
            page_control,
        }),
        _ => Err(Error::InvalidTlvLength { offset: 0 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn iterates_null_lock_ndef_terminator() {
        // NULL, Lock Control (len 3), NDEF (len 2), Terminator, garbage after terminator.
        let data = [
            0x00, 0x01, 0x03, 0xA0, 0x10, 0x44, 0x03, 0x02, 0xD0, 0x00, 0xFE, 0x99,
        ];
        let items: Vec<_> = tlvs(&data).map(|t| t.unwrap()).collect();
        let tags: Vec<_> = items.iter().map(|t| t.tag()).collect();
        assert_eq!(
            tags,
            [TlvTag::Null, TlvTag::LockControl, TlvTag::NdefMessage, TlvTag::Terminator]
        );
        assert_eq!(items[2].value(), &[0xD0, 0x00]);
        assert_eq!(items[2].offset(), 6);
    }

    #[test]
    fn three_octet_length() {
        // NDEF TLV, 0xFF 0x00 0x03, value 3 bytes
        let data = [0x03, 0xFF, 0x00, 0x03, 1, 2, 3];
        let t = tlvs(&data).next().unwrap().unwrap();
        assert!(t.uses_three_octet_length());
        assert_eq!(t.value(), &[1, 2, 3]);
    }

    #[test]
    fn reserved_three_octet_length() {
        let data = [0x03, 0xFF, 0xFF, 0xFF];
        assert_eq!(
            tlvs(&data).next(),
            Some(Err(Error::InvalidTlvLength { offset: 0 }))
        );
    }

    #[test]
    fn truncation_cases() {
        // Missing length
        assert_eq!(tlvs(&[0x03]).next(), Some(Err(Error::Truncated { offset: 0 })));
        // Short 3-octet length
        assert_eq!(tlvs(&[0x03, 0xFF, 0x00]).next(), Some(Err(Error::Truncated { offset: 0 })));
        // Value shorter than length
        let mut it = tlvs(&[0x00, 0x03, 0x05, 1, 2]);
        assert!(matches!(it.next(), Some(Ok(_))));
        assert_eq!(it.next(), Some(Err(Error::Truncated { offset: 1 })));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn find_ndef() {
        let data = [0x00, 0x00, 0x03, 0x00, 0xFE];
        let t = find_ndef_message(&data).unwrap().unwrap();
        assert!(t.value().is_empty());
        assert_eq!(find_ndef_message(&[0xFE, 0x03, 0x00]), Ok(None));
        assert_eq!(find_ndef_message(&[]), Ok(None));
    }

    #[test]
    fn unknown_tag_has_length() {
        let data = [0x42, 0x01, 0xAA, 0x03, 0x00];
        let items: Vec<_> = tlvs(&data).map(|t| t.unwrap().tag()).collect();
        assert_eq!(items, [TlvTag::Unknown(0x42), TlvTag::NdefMessage]);
    }

    #[test]
    fn control_tlv_decoding() {
        // position 0xA0: page 10, offset 0; size 0x10; page control 0x44: 2^4 bytes/lock bit, 2^4 bytes/page
        let c = parse_control_tlv(&[0xA0, 0x10, 0x44]).unwrap();
        assert_eq!(c.page_address(), 10);
        assert_eq!(c.byte_offset(), 0);
        assert_eq!(c.size(), 0x10);
        assert_eq!(c.page_control_high(), 4);
        assert_eq!(c.bytes_per_page_exp(), 4);
        // 10 * 16 + 0 = 160
        assert_eq!(c.byte_address(), 160);
        // Maximum: 15 << 15 + 15 = 491535
        let c = parse_control_tlv(&[0xFF, 0x00, 0x0F]).unwrap();
        assert_eq!(c.byte_address(), 491_535);
        assert_eq!(parse_control_tlv(&[1, 2]), Err(Error::InvalidTlvLength { offset: 0 }));
        assert_eq!(parse_control_tlv(&[1, 2, 3, 4]), Err(Error::InvalidTlvLength { offset: 0 }));
    }

    #[test]
    fn tag_round_trip() {
        for b in 0_u8..=255 {
            assert_eq!(TlvTag::from_byte(b).to_byte(), b);
        }
    }
}
