//! Bounded reader for the subset of BER (ITU-T X.690) used by SNMP.
//!
//! Supported (paraphrasing X.690 §8.1 and RFC 3417 §8):
//!
//! - Single-octet identifiers only (tag numbers 0..=30). The high tag number
//!   form is rejected with [`Error::HighTagNumber`].
//! - Definite lengths only. The indefinite form (`0x80`) is rejected with
//!   [`Error::IndefiniteLength`]. Long-form lengths may use at most
//!   [`MAX_LENGTH_OCTETS`] octets. Non-minimal (but definite) length encodings
//!   are accepted, as BER permits them.
//! - INTEGER content is decoded into `i64` with the X.690 §8.3.2 minimal
//!   encoding rule enforced; unsigned application types use [`decode_u64`] /
//!   [`decode_u32`].
//!
//! The reader never allocates and never recurses; constructed nesting is
//! tracked explicitly and limited to [`MAX_DEPTH`].

use core::fmt;

use crate::Error;

/// Maximum constructed nesting depth the SNMP parser descends into.
///
/// The deepest SNMP structure (v3 message → scoped PDU → PDU → varbind list →
/// varbind) needs five levels; eight leaves headroom.
pub const MAX_DEPTH: u8 = 8;

/// Maximum number of octets in a long-form length field.
pub const MAX_LENGTH_OCTETS: usize = 4;

/// Tag octets used by SNMP (universal, application and context classes).
pub mod tag {
    /// UNIVERSAL 2, INTEGER.
    pub const INTEGER: u8 = 0x02;
    /// UNIVERSAL 4, OCTET STRING (primitive).
    pub const OCTET_STRING: u8 = 0x04;
    /// UNIVERSAL 5, NULL.
    pub const NULL: u8 = 0x05;
    /// UNIVERSAL 6, OBJECT IDENTIFIER.
    pub const OBJECT_IDENTIFIER: u8 = 0x06;
    /// UNIVERSAL 16, SEQUENCE (constructed).
    pub const SEQUENCE: u8 = 0x30;
    /// `[APPLICATION 0]` IpAddress (RFC 2578 §7.1.5).
    pub const IP_ADDRESS: u8 = 0x40;
    /// `[APPLICATION 1]` Counter32.
    pub const COUNTER32: u8 = 0x41;
    /// `[APPLICATION 2]` Gauge32 / Unsigned32.
    pub const GAUGE32: u8 = 0x42;
    /// `[APPLICATION 3]` TimeTicks.
    pub const TIME_TICKS: u8 = 0x43;
    /// `[APPLICATION 4]` Opaque.
    pub const OPAQUE: u8 = 0x44;
    /// `[APPLICATION 6]` Counter64.
    pub const COUNTER64: u8 = 0x46;
    /// `[0] IMPLICIT NULL` noSuchObject exception (RFC 3416 §3).
    pub const NO_SUCH_OBJECT: u8 = 0x80;
    /// `[1] IMPLICIT NULL` noSuchInstance exception.
    pub const NO_SUCH_INSTANCE: u8 = 0x81;
    /// `[2] IMPLICIT NULL` endOfMibView exception.
    pub const END_OF_MIB_VIEW: u8 = 0x82;
    /// Mask selecting class and constructed bits.
    pub const CLASS_CONSTRUCTED_MASK: u8 = 0xE0;
    /// Context-specific class with the constructed bit set (PDU tags).
    pub const CONTEXT_CONSTRUCTED: u8 = 0xA0;
}

/// One decoded tag-length-value element borrowing its content from the input.
///
/// `Debug` prints only the tag and the content length, never content bytes
/// (an OCTET STRING may be a community string).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    header_len: usize,
}

impl<'a> Tlv<'a> {
    /// Identifier octet.
    #[must_use]
    pub const fn tag(&self) -> u8 {
        self.tag
    }

    /// Content octets.
    #[must_use]
    pub const fn content(&self) -> &'a [u8] {
        self.content
    }

    /// Number of identifier plus length octets.
    #[must_use]
    pub const fn header_len(&self) -> usize {
        self.header_len
    }

    /// Whether the constructed bit (`0x20`) is set.
    #[must_use]
    pub const fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }
}

impl fmt::Debug for Tlv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tlv")
            .field("tag", &self.tag)
            .field("content_len", &self.content.len())
            .finish()
    }
}

/// Reads one TLV from the start of `input`.
///
/// Returns the element and the remaining bytes after it.
///
/// # Errors
///
/// [`Error::Truncated`], [`Error::HighTagNumber`], [`Error::IndefiniteLength`]
/// or [`Error::LengthTooLong`].
pub fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (&tag, after_tag) = input.split_first().ok_or(Error::Truncated)?;
    if tag & 0x1F == 0x1F {
        return Err(Error::HighTagNumber);
    }
    let (&first_len, after_first_len) = after_tag.split_first().ok_or(Error::Truncated)?;
    let (len, after_len) = if first_len < 0x80 {
        (usize::from(first_len), after_first_len)
    } else if first_len == 0x80 {
        return Err(Error::IndefiniteLength);
    } else {
        let count = usize::from(first_len & 0x7F);
        if count > MAX_LENGTH_OCTETS {
            return Err(Error::LengthTooLong);
        }
        let (len_octets, rest) = after_first_len
            .split_at_checked(count)
            .ok_or(Error::Truncated)?;
        let mut value: u32 = 0;
        for &octet in len_octets {
            value = value
                .checked_mul(256)
                .ok_or(Error::LengthTooLong)?
                | u32::from(octet);
        }
        let len = usize::try_from(value).map_err(|_| Error::LengthTooLong)?;
        (len, rest)
    };
    let (content, rest) = after_len.split_at_checked(len).ok_or(Error::Truncated)?;
    let header_len = input.len().saturating_sub(after_len.len());
    Ok((
        Tlv {
            tag,
            content,
            header_len,
        },
        rest,
    ))
}

/// Decodes INTEGER content octets into `i64`.
///
/// # Errors
///
/// [`Error::InvalidInteger`] for empty content, [`Error::NonMinimalInteger`]
/// when the first nine bits are all zeros or all ones (X.690 §8.3.2),
/// [`Error::IntegerOverflow`] for more than eight content octets.
pub fn decode_i64(content: &[u8]) -> Result<i64, Error> {
    let (&first, tail) = content.split_first().ok_or(Error::InvalidInteger)?;
    if let Some(&second) = tail.first() {
        let redundant_zero = first == 0x00 && second & 0x80 == 0;
        let redundant_ones = first == 0xFF && second & 0x80 != 0;
        if redundant_zero || redundant_ones {
            return Err(Error::NonMinimalInteger);
        }
    }
    if content.len() > 8 {
        return Err(Error::IntegerOverflow);
    }
    // Sign-extend from the first octet, then shift in each octet. With at most
    // eight octets the sign-extension bits are shifted out exactly.
    let mut value: i64 = if first & 0x80 != 0 { -1 } else { 0 };
    for &octet in content {
        value = (value << 8) | i64::from(octet);
    }
    Ok(value)
}

/// Decodes INTEGER content octets of a non-negative application type into
/// `u64` (Counter64 allows up to nine octets with a leading `0x00`).
///
/// # Errors
///
/// [`Error::InvalidInteger`] for empty content, [`Error::ValueOutOfRange`] for
/// a negative encoding, [`Error::NonMinimalInteger`] for a redundant leading
/// zero octet, [`Error::IntegerOverflow`] when the magnitude exceeds 64 bits.
pub fn decode_u64(content: &[u8]) -> Result<u64, Error> {
    let (&first, tail) = content.split_first().ok_or(Error::InvalidInteger)?;
    if first & 0x80 != 0 {
        return Err(Error::ValueOutOfRange);
    }
    if let Some(&second) = tail.first() {
        if first == 0x00 && second & 0x80 == 0 {
            return Err(Error::NonMinimalInteger);
        }
    }
    let magnitude = if first == 0x00 { tail } else { content };
    if magnitude.len() > 8 {
        return Err(Error::IntegerOverflow);
    }
    let mut value: u64 = 0;
    for &octet in magnitude {
        value = (value << 8) | u64::from(octet);
    }
    Ok(value)
}

/// Decodes INTEGER content of a 32-bit unsigned application type
/// (Counter32, Gauge32, TimeTicks).
///
/// # Errors
///
/// As [`decode_u64`], plus [`Error::ValueOutOfRange`] above `u32::MAX`.
pub fn decode_u32(content: &[u8]) -> Result<u32, Error> {
    let value = decode_u64(content)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange)
}

/// Cursor over a sequence of sibling TLVs with explicit depth tracking.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
    depth: u8,
}

impl<'a> Reader<'a> {
    /// Top-level reader (depth 0).
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            depth: 0,
        }
    }

    /// Whether all bytes were consumed.
    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Reads the next TLV.
    pub(crate) fn read(&mut self) -> Result<Tlv<'a>, Error> {
        let (tlv, rest) = read_tlv(self.rest)?;
        self.rest = rest;
        Ok(tlv)
    }

    /// Reads the next TLV and requires `tag`; returns its content.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let tlv = self.read()?;
        if tlv.tag != tag {
            return Err(Error::UnexpectedTag {
                expected: tag,
                found: tlv.tag,
            });
        }
        Ok(tlv.content)
    }

    /// Reads a constructed element with `tag` and returns a child reader.
    pub(crate) fn enter(&mut self, tag: u8) -> Result<Reader<'a>, Error> {
        let content = self.expect(tag)?;
        self.child(content)
    }

    /// Child reader over `content`, one level deeper.
    pub(crate) fn child(&self, content: &'a [u8]) -> Result<Reader<'a>, Error> {
        let depth = self.depth.saturating_add(1);
        if depth > MAX_DEPTH {
            return Err(Error::DepthExceeded);
        }
        Ok(Reader {
            rest: content,
            depth,
        })
    }

    /// Requires that all bytes were consumed.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }

    /// Reads an INTEGER as `i64`.
    pub(crate) fn read_i64(&mut self) -> Result<i64, Error> {
        decode_i64(self.expect(tag::INTEGER)?)
    }

    /// Reads a primitive OCTET STRING.
    pub(crate) fn read_octets(&mut self) -> Result<&'a [u8], Error> {
        self.expect(tag::OCTET_STRING)
    }
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("remaining", &self.rest.len())
            .field("depth", &self.depth)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_form_length() {
        let (tlv, rest) = read_tlv(&[0x04, 0x02, 0xAA, 0xBB, 0x01]).unwrap();
        assert_eq!(tlv.tag(), 0x04);
        assert_eq!(tlv.content(), &[0xAA, 0xBB]);
        assert_eq!(tlv.header_len(), 2);
        assert_eq!(rest, &[0x01]);
    }

    #[test]
    fn long_form_length_one_and_four_octets() {
        // 0x81 0x02: one length octet, value 2.
        let (tlv, _) = read_tlv(&[0x04, 0x81, 0x02, 0x01, 0x02]).unwrap();
        assert_eq!(tlv.content(), &[0x01, 0x02]);
        assert_eq!(tlv.header_len(), 3);
        // 0x84 00 00 00 01: four length octets, value 1 (non-minimal but BER-legal).
        let (tlv, _) = read_tlv(&[0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 0x7F]).unwrap();
        assert_eq!(tlv.content(), &[0x7F]);
        assert_eq!(tlv.header_len(), 6);
    }

    #[test]
    fn rejects_indefinite_and_long_lengths() {
        assert_eq!(read_tlv(&[0x30, 0x80, 0x00, 0x00]), Err(Error::IndefiniteLength));
        assert_eq!(
            read_tlv(&[0x04, 0x85, 0, 0, 0, 0, 1, 0]),
            Err(Error::LengthTooLong)
        );
        assert_eq!(read_tlv(&[0x04, 0xFF]), Err(Error::LengthTooLong));
    }

    #[test]
    fn rejects_high_tag_number() {
        assert_eq!(read_tlv(&[0x1F, 0x01, 0x00]), Err(Error::HighTagNumber));
        assert_eq!(read_tlv(&[0xBF, 0x01, 0x00]), Err(Error::HighTagNumber));
    }

    #[test]
    fn truncation_is_reported() {
        assert_eq!(read_tlv(&[]), Err(Error::Truncated));
        assert_eq!(read_tlv(&[0x04]), Err(Error::Truncated));
        assert_eq!(read_tlv(&[0x04, 0x03, 0x00]), Err(Error::Truncated));
        assert_eq!(read_tlv(&[0x04, 0x82, 0x01]), Err(Error::Truncated));
        // Declared 4 GiB - 1 content: must fail cleanly, not allocate or panic.
        assert_eq!(
            read_tlv(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn integer_known_values() {
        // X.690 two's complement: 0x00 = 0, 0x7F = 127, 0x00 0x80 = 128,
        // 0x80 = -128, 0xFF = -1, 0xFF 0x7F = -129.
        assert_eq!(decode_i64(&[0x00]), Ok(0));
        assert_eq!(decode_i64(&[0x7F]), Ok(127));
        assert_eq!(decode_i64(&[0x00, 0x80]), Ok(128));
        assert_eq!(decode_i64(&[0x80]), Ok(-128));
        assert_eq!(decode_i64(&[0xFF]), Ok(-1));
        assert_eq!(decode_i64(&[0xFF, 0x7F]), Ok(-129));
        assert_eq!(
            decode_i64(&[0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            Ok(i64::MAX)
        );
        assert_eq!(decode_i64(&[0x80, 0, 0, 0, 0, 0, 0, 0]), Ok(i64::MIN));
    }

    #[test]
    fn integer_errors() {
        assert_eq!(decode_i64(&[]), Err(Error::InvalidInteger));
        assert_eq!(decode_i64(&[0x00, 0x01]), Err(Error::NonMinimalInteger));
        assert_eq!(decode_i64(&[0xFF, 0x80]), Err(Error::NonMinimalInteger));
        assert_eq!(
            decode_i64(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::IntegerOverflow)
        );
    }

    #[test]
    fn unsigned_values() {
        assert_eq!(decode_u64(&[0x00]), Ok(0));
        assert_eq!(decode_u64(&[0x00, 0xFF]), Ok(255));
        assert_eq!(
            decode_u64(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            Ok(u64::MAX)
        );
        assert_eq!(decode_u64(&[0x80]), Err(Error::ValueOutOfRange));
        assert_eq!(decode_u64(&[0x00, 0x7F]), Err(Error::NonMinimalInteger));
        assert_eq!(decode_u32(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF]), Ok(u32::MAX));
        assert_eq!(
            decode_u32(&[0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(Error::ValueOutOfRange)
        );
    }

    #[test]
    fn reader_depth_limit() {
        let mut reader = Reader::new(&[]);
        for _ in 0..MAX_DEPTH {
            reader = reader.child(&[]).unwrap();
        }
        assert_eq!(reader.child(&[]), Err(Error::DepthExceeded));
    }

    #[test]
    fn reader_expect_and_finish() {
        let mut reader = Reader::new(&[0x02, 0x01, 0x05, 0x04, 0x00]);
        assert_eq!(reader.read_i64(), Ok(5));
        let mut probe = reader;
        assert_eq!(
            probe.expect(tag::NULL),
            Err(Error::UnexpectedTag {
                expected: tag::NULL,
                found: tag::OCTET_STRING
            })
        );
        assert_eq!(reader.finish(), Err(Error::TrailingData));
        assert_eq!(reader.read_octets(), Ok(&[][..]));
        assert!(reader.is_empty());
        assert_eq!(reader.finish(), Ok(()));
    }
}
