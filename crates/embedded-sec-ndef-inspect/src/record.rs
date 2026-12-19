//! Single NDEF record parsing.
//!
//! Layout paraphrased from the NFC Forum "NFC Data Exchange Format (NDEF)"
//! Technical Specification (member specification; cited by title only):
//!
//! | Field | Size | Present when |
//! |---|---|---|
//! | header (`MB ME CF SR IL TNF`) | 1 | always |
//! | TYPE_LENGTH | 1 | always |
//! | PAYLOAD_LENGTH | 1 if `SR`, else 4 (big-endian) | always |
//! | ID_LENGTH | 1 | `IL` set |
//! | TYPE | TYPE_LENGTH | always (may be empty) |
//! | ID | ID_LENGTH | `IL` set |
//! | PAYLOAD | PAYLOAD_LENGTH | always (may be empty) |

use core::fmt;

use crate::error::Error;

/// Type Name Format: the 3-bit field that says how to interpret the TYPE field.
///
/// All eight 3-bit values are represented, so this enum is exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tnf {
    /// 0x00: empty record (no type, ID or payload).
    Empty,
    /// 0x01: NFC Forum well-known type (RTD), e.g. `T`, `U`, `Sp`.
    WellKnown,
    /// 0x02: media type as defined by RFC 2046, e.g. `text/plain`.
    MediaType,
    /// 0x03: absolute URI as defined by RFC 3986; the TYPE field is the URI.
    AbsoluteUri,
    /// 0x04: NFC Forum external type, `domain:type`.
    External,
    /// 0x05: unknown payload type; TYPE_LENGTH must be zero.
    Unknown,
    /// 0x06: unchanged; only valid for continuation chunks.
    Unchanged,
    /// 0x07: reserved; must not be used.
    Reserved,
}

impl Tnf {
    /// Decodes the low three bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x07 {
            0x00 => Self::Empty,
            0x01 => Self::WellKnown,
            0x02 => Self::MediaType,
            0x03 => Self::AbsoluteUri,
            0x04 => Self::External,
            0x05 => Self::Unknown,
            0x06 => Self::Unchanged,
            _ => Self::Reserved,
        }
    }

    /// The 3-bit wire value.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        match self {
            Self::Empty => 0x00,
            Self::WellKnown => 0x01,
            Self::MediaType => 0x02,
            Self::AbsoluteUri => 0x03,
            Self::External => 0x04,
            Self::Unknown => 0x05,
            Self::Unchanged => 0x06,
            Self::Reserved => 0x07,
        }
    }
}

/// The NDEF record header octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordHeader(u8);

impl RecordHeader {
    /// Message Begin flag mask.
    pub const MB: u8 = 0x80;
    /// Message End flag mask.
    pub const ME: u8 = 0x40;
    /// Chunk Flag mask.
    pub const CF: u8 = 0x20;
    /// Short Record flag mask (1-octet payload length).
    pub const SR: u8 = 0x10;
    /// ID Length present flag mask.
    pub const IL: u8 = 0x08;

    /// Wraps a raw header octet.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// The raw header octet.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// Message Begin: first record of a message.
    #[must_use]
    pub const fn mb(self) -> bool {
        self.0 & Self::MB != 0
    }

    /// Message End: last record of a message.
    #[must_use]
    pub const fn me(self) -> bool {
        self.0 & Self::ME != 0
    }

    /// Chunk Flag: this record is a non-final chunk of a chunked payload.
    #[must_use]
    pub const fn cf(self) -> bool {
        self.0 & Self::CF != 0
    }

    /// Short Record: PAYLOAD_LENGTH is one octet.
    #[must_use]
    pub const fn sr(self) -> bool {
        self.0 & Self::SR != 0
    }

    /// ID Length present.
    #[must_use]
    pub const fn il(self) -> bool {
        self.0 & Self::IL != 0
    }

    /// Type Name Format.
    #[must_use]
    pub const fn tnf(self) -> Tnf {
        Tnf::from_bits(self.0)
    }
}

/// A borrowed view of one NDEF record.
///
/// `Debug` prints only lengths and flags; type, ID and payload bytes are never
/// printed because payloads may carry credentials (e.g. Wi-Fi configuration
/// tokens) or personal data.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    header: RecordHeader,
    type_field: &'a [u8],
    id: &'a [u8],
    payload: &'a [u8],
    offset: usize,
    encoded_len: usize,
}

impl<'a> Record<'a> {
    /// The header octet.
    #[must_use]
    pub const fn header(&self) -> RecordHeader {
        self.header
    }

    /// Shorthand for `header().tnf()`.
    #[must_use]
    pub const fn tnf(&self) -> Tnf {
        self.header.tnf()
    }

    /// The TYPE field (may be empty).
    #[must_use]
    pub const fn type_field(&self) -> &'a [u8] {
        self.type_field
    }

    /// The ID field (empty when `IL` is clear).
    #[must_use]
    pub const fn id(&self) -> &'a [u8] {
        self.id
    }

    /// The PAYLOAD field (may be empty).
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Offset of the header octet within the slice the record was parsed from.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Number of bytes the record occupies, header included.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// `true` when this is a well-known (TNF 0x01) record whose type equals
    /// `name` exactly (RTD names are case-sensitive).
    #[must_use]
    pub fn is_well_known(&self, name: &[u8]) -> bool {
        self.tnf() == Tnf::WellKnown && self.type_field == name
    }
}

impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("offset", &self.offset)
            .field("header", &self.header)
            .field("type_len", &self.type_field.len())
            .field("id_len", &self.id.len())
            .field("payload_len", &self.payload.len())
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// Parses the record whose header octet is at `input[offset]`.
///
/// `max_payload_len` bounds the declared payload length before any slicing.
///
/// # Errors
///
/// - [`Error::Truncated`] if a field extends past the end of `input` (or
///   `offset` is out of range).
/// - [`Error::PayloadTooLarge`] if the declared payload length exceeds
///   `max_payload_len`.
/// - [`Error::LengthOverflow`] if the payload length does not fit `usize`.
///
/// This function checks only the record's own framing; message-level rules
/// (MB/ME/chunking/TNF constraints) are checked by
/// [`validate_message`](crate::validate_message).
pub fn parse_record(input: &[u8], offset: usize, max_payload_len: u32) -> Result<Record<'_>, Error> {
    let truncated = Error::Truncated { offset };
    let start = input.get(offset..).ok_or(truncated)?;
    let (&header_byte, rest) = start.split_first().ok_or(truncated)?;
    let header = RecordHeader::from_byte(header_byte);
    let (&type_len, rest) = rest.split_first().ok_or(truncated)?;
    let (payload_len, rest) = if header.sr() {
        let (&len, rest) = rest.split_first().ok_or(truncated)?;
        (u32::from(len), rest)
    } else {
        let (len, rest) = rest.split_first_chunk::<4>().ok_or(truncated)?;
        (u32::from_be_bytes(*len), rest)
    };
    let (id_len, rest) = if header.il() {
        let (&len, rest) = rest.split_first().ok_or(truncated)?;
        (len, rest)
    } else {
        (0_u8, rest)
    };
    if payload_len > max_payload_len {
        return Err(Error::PayloadTooLarge { offset });
    }
    let payload_len = usize::try_from(payload_len).map_err(|_| Error::LengthOverflow { offset })?;
    let (type_field, rest) = rest.split_at_checked(usize::from(type_len)).ok_or(truncated)?;
    let (id, rest) = rest.split_at_checked(usize::from(id_len)).ok_or(truncated)?;
    let (payload, rest) = rest.split_at_checked(payload_len).ok_or(truncated)?;
    // `rest` is a suffix of `start`, so this cannot underflow.
    let encoded_len = start.len().saturating_sub(rest.len());
    Ok(Record {
        header,
        type_field,
        id,
        payload,
        offset,
        encoded_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn tnf_round_trips_all_values() {
        for bits in 0_u8..8 {
            assert_eq!(Tnf::from_bits(bits).to_bits(), bits);
        }
        // Upper bits are ignored.
        assert_eq!(Tnf::from_bits(0xF9), Tnf::WellKnown);
    }

    #[test]
    fn header_flags_decode() {
        // 0xD1 = MB | ME | SR | TNF 0x01.
        let h = RecordHeader::from_byte(0xD1);
        assert!(h.mb() && h.me() && h.sr());
        assert!(!h.cf() && !h.il());
        assert_eq!(h.tnf(), Tnf::WellKnown);
    }

    #[test]
    fn parses_short_record() {
        // MB|ME|SR, TNF well-known; type len 1; payload len 2; type 'U'; payload 0x04 'a'.
        let bytes = [0xD1, 0x01, 0x02, b'U', 0x04, b'a'];
        let rec = parse_record(&bytes, 0, 100).unwrap();
        assert_eq!(rec.type_field(), b"U");
        assert_eq!(rec.payload(), &[0x04, b'a']);
        assert!(rec.id().is_empty());
        assert_eq!(rec.encoded_len(), bytes.len());
        assert!(rec.is_well_known(b"U"));
        assert!(!rec.is_well_known(b"u"));
    }

    #[test]
    fn parses_long_record_with_id() {
        // MB|ME|IL (no SR), TNF media 0x02 → 0xCA; type len 1; payload len 00 00 00 01;
        // id len 1; type 'x'; id 'i'; payload 'p'.
        let bytes = [0xCA, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, b'x', b'i', b'p'];
        let rec = parse_record(&bytes, 0, 100).unwrap();
        assert_eq!(rec.tnf(), Tnf::MediaType);
        assert_eq!(rec.id(), b"i");
        assert_eq!(rec.payload(), b"p");
        assert_eq!(rec.encoded_len(), 10);
    }

    #[test]
    fn truncated_at_every_prefix() {
        let bytes = [0xCA, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, b'x', b'i', b'p'];
        for cut in 0..bytes.len() {
            let r = parse_record(&bytes[..cut], 0, 100);
            assert_eq!(r, Err(Error::Truncated { offset: 0 }), "cut {cut}");
        }
    }

    #[test]
    fn offset_out_of_range_is_truncated() {
        assert_eq!(parse_record(&[0xD1], 5, 10), Err(Error::Truncated { offset: 5 }));
    }

    #[test]
    fn payload_limit_enforced_before_slicing() {
        // Long record declaring 0xFFFF_FFFF payload bytes.
        let bytes = [0xC1, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(parse_record(&bytes, 0, 1024), Err(Error::PayloadTooLarge { offset: 0 }));
        // With the limit at u32::MAX the declared length is accepted but the
        // input is too short.
        assert_eq!(parse_record(&bytes, 0, u32::MAX), Err(Error::Truncated { offset: 0 }));
    }

    #[test]
    fn payload_limit_boundaries() {
        // payload len 3
        let bytes = [0xD2, 0x00, 0x03, 1, 2, 3];
        assert!(parse_record(&bytes, 0, 3).is_ok());
        assert_eq!(parse_record(&bytes, 0, 2), Err(Error::PayloadTooLarge { offset: 0 }));
    }

    #[test]
    fn debug_redacts_payload() {
        let bytes = [0xD2, 0x01, 0x03, b'x', 0xAA, 0xBB, 0xCC];
        let rec = parse_record(&bytes, 0, 100).unwrap();
        let s = format!("{rec:?}");
        assert!(s.contains("<redacted>"));
        assert!(!s.contains("170")); // 0xAA as decimal must not appear
    }
}
