//! Minimal, bounded DER reader.
//!
//! Provenance: independently written from ITU-T X.690 (08/2015) §8.1.2
//! (identifier octets), §8.1.3 (length octets) and §10.1 (DER: definite,
//! minimal lengths). Only the low-tag-number form is accepted because every
//! tag used by RFC 5280 certificates fits in one identifier octet.

use crate::Error;

/// Universal tag: BOOLEAN.
pub(crate) const TAG_BOOLEAN: u8 = 0x01;
/// Universal tag: INTEGER.
pub(crate) const TAG_INTEGER: u8 = 0x02;
/// Universal tag: BIT STRING.
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
/// Universal tag: OCTET STRING.
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
/// Universal tag: OBJECT IDENTIFIER.
pub(crate) const TAG_OID: u8 = 0x06;
/// Universal tag: UTF8String.
pub(crate) const TAG_UTF8_STRING: u8 = 0x0C;
/// Universal tag: PrintableString.
pub(crate) const TAG_PRINTABLE_STRING: u8 = 0x13;
/// Universal tag: TeletexString (T61String).
pub(crate) const TAG_TELETEX_STRING: u8 = 0x14;
/// Universal tag: IA5String.
pub(crate) const TAG_IA5_STRING: u8 = 0x16;
/// Universal tag: UTCTime.
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
/// Universal tag: GeneralizedTime.
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
/// Universal tag: VisibleString.
pub(crate) const TAG_VISIBLE_STRING: u8 = 0x1A;
/// Constructed SEQUENCE.
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
/// Constructed SET.
pub(crate) const TAG_SET: u8 = 0x31;
/// Context-specific constructed `[0]` (TBSCertificate.version).
pub(crate) const TAG_CONTEXT_0_CONSTRUCTED: u8 = 0xA0;
/// Context-specific primitive `[1]` (issuerUniqueID).
pub(crate) const TAG_CONTEXT_1_PRIMITIVE: u8 = 0x81;
/// Context-specific constructed `[1]` (tolerated form of issuerUniqueID).
pub(crate) const TAG_CONTEXT_1_CONSTRUCTED: u8 = 0xA1;
/// Context-specific primitive `[2]` (subjectUniqueID; also GeneralName dNSName).
pub(crate) const TAG_CONTEXT_2_PRIMITIVE: u8 = 0x82;
/// Context-specific constructed `[2]` (tolerated form of subjectUniqueID).
pub(crate) const TAG_CONTEXT_2_CONSTRUCTED: u8 = 0xA2;
/// Context-specific constructed `[3]` (TBSCertificate.extensions).
pub(crate) const TAG_CONTEXT_3_CONSTRUCTED: u8 = 0xA3;

/// Maximum number of long-form length octets accepted (lengths up to 2^32-1).
const MAX_LENGTH_OCTETS: usize = 4;

/// One decoded tag-length-value element, borrowing from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tlv<'a> {
    /// Identifier octet.
    pub(crate) tag: u8,
    /// Content octets.
    pub(crate) value: &'a [u8],
    /// The complete encoding (identifier, length and content octets).
    pub(crate) raw: &'a [u8],
}

/// Decodes DER length octets at the start of `input`.
///
/// Returns the content length and the remaining input after the length
/// octets.
pub(crate) fn read_length(input: &[u8]) -> Result<(usize, &[u8]), Error> {
    let (&first, rest) = input.split_first().ok_or(Error::Truncated)?;
    if first < 0x80 {
        return Ok((usize::from(first), rest));
    }
    if first == 0x80 {
        return Err(Error::IndefiniteLength);
    }
    let count = usize::from(first & 0x7F);
    if count > MAX_LENGTH_OCTETS {
        // Also covers the reserved value 0xFF (count 127).
        return Err(Error::LengthTooLarge);
    }
    let (octets, rest) = rest.split_at_checked(count).ok_or(Error::Truncated)?;
    if octets.first() == Some(&0) {
        // A leading zero octet means fewer octets would have sufficed.
        return Err(Error::NonMinimalLength);
    }
    let mut len: u32 = 0;
    for &b in octets {
        // count <= 4, so this never overflows; checked anyway for clarity.
        len = len
            .checked_mul(256)
            .and_then(|v| v.checked_add(u32::from(b)))
            .ok_or(Error::LengthTooLarge)?;
    }
    if len < 0x80 {
        // Must have used the short form.
        return Err(Error::NonMinimalLength);
    }
    let len = usize::try_from(len).map_err(|_| Error::LengthTooLarge)?;
    Ok((len, rest))
}

/// A forward-only cursor over a sequence of DER elements.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Creates a reader over `data`.
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// Returns `true` when no input remains.
    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Returns the next identifier octet without consuming it.
    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// Reads the next complete element.
    pub(crate) fn read_any(&mut self) -> Result<Tlv<'a>, Error> {
        let input = self.rest;
        let (&tag, after_tag) = input.split_first().ok_or(Error::Truncated)?;
        if tag & 0x1F == 0x1F {
            return Err(Error::UnsupportedTag);
        }
        let (len, after_len) = read_length(after_tag)?;
        let (value, rest) = after_len.split_at_checked(len).ok_or(Error::Truncated)?;
        let header_len = input
            .len()
            .checked_sub(after_len.len())
            .ok_or(Error::Truncated)?;
        let total = header_len.checked_add(len).ok_or(Error::LengthTooLarge)?;
        let raw = input.get(..total).ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(Tlv { tag, value, raw })
    }

    /// Reads the next element and requires its tag to be `tag`.
    pub(crate) fn read_tlv(&mut self, tag: u8) -> Result<Tlv<'a>, Error> {
        let tlv = self.read_any()?;
        if tlv.tag == tag {
            Ok(tlv)
        } else {
            Err(Error::UnexpectedTag {
                expected: tag,
                found: tlv.tag,
            })
        }
    }

    /// Reads the next element with tag `tag` and returns its content octets.
    pub(crate) fn read_expected(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        self.read_tlv(tag).map(|t| t.value)
    }

    /// Reads the next element only if its tag is `tag`.
    pub(crate) fn read_optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.peek_tag() == Some(tag) {
            self.read_expected(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Requires that all input has been consumed.
    pub(crate) fn finish(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }
}

/// Parses a non-negative INTEGER content into a `u64`.
///
/// DER INTEGERs are two's complement, big-endian (X.690 §8.3). A single
/// leading `0x00` is allowed (sign octet). Negative values and values wider
/// than 64 bits are rejected with [`Error::InvalidInteger`].
pub(crate) fn parse_unsigned(content: &[u8]) -> Result<u64, Error> {
    let (&first, _) = content.split_first().ok_or(Error::InvalidInteger)?;
    if first & 0x80 != 0 {
        return Err(Error::InvalidInteger);
    }
    let digits = match content.split_first() {
        Some((&0, tail)) if !tail.is_empty() => tail,
        _ => content,
    };
    if digits.len() > 8 {
        return Err(Error::InvalidInteger);
    }
    let mut value: u64 = 0;
    for &b in digits {
        value = (value << 8) | u64::from(b);
    }
    Ok(value)
}

/// Parses a BOOLEAN content octet.
///
/// DER requires `0xFF` for TRUE (X.690 §11.1); any non-zero value is accepted
/// as TRUE here to tolerate BER-encoded certificates seen in practice.
pub(crate) fn parse_boolean(content: &[u8]) -> Result<bool, Error> {
    match content {
        [b] => Ok(*b != 0),
        _ => Err(Error::InvalidBoolean),
    }
}

/// Splits BIT STRING content into (unused-bit count, data octets).
pub(crate) fn split_bit_string(content: &[u8]) -> Result<(u8, &[u8]), Error> {
    let (&unused, data) = content.split_first().ok_or(Error::InvalidBitString)?;
    if unused > 7 || (data.is_empty() && unused != 0) {
        return Err(Error::InvalidBitString);
    }
    Ok((unused, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_form_length() {
        assert_eq!(read_length(&[0x05, 0xAA]), Ok((5, &[0xAA][..])));
        assert_eq!(read_length(&[0x00]), Ok((0, &[][..])));
        assert_eq!(read_length(&[0x7F]), Ok((127, &[][..])));
    }

    #[test]
    fn long_form_length() {
        assert_eq!(read_length(&[0x81, 0x80]), Ok((128, &[][..])));
        assert_eq!(read_length(&[0x82, 0x01, 0x00]), Ok((256, &[][..])));
        assert_eq!(
            read_length(&[0x84, 0x01, 0x00, 0x00, 0x00]),
            Ok((0x0100_0000, &[][..]))
        );
    }

    #[test]
    fn length_errors() {
        assert_eq!(read_length(&[]), Err(Error::Truncated));
        assert_eq!(read_length(&[0x80]), Err(Error::IndefiniteLength));
        assert_eq!(read_length(&[0x81, 0x7F]), Err(Error::NonMinimalLength));
        assert_eq!(read_length(&[0x82, 0x00, 0x80]), Err(Error::NonMinimalLength));
        assert_eq!(read_length(&[0x85, 1, 0, 0, 0, 0]), Err(Error::LengthTooLarge));
        assert_eq!(read_length(&[0xFF]), Err(Error::LengthTooLarge));
        assert_eq!(read_length(&[0x82, 0x01]), Err(Error::Truncated));
    }

    #[test]
    fn reader_reads_elements_in_order() {
        let data = [0x02, 0x01, 0x05, 0x04, 0x02, 0xAB, 0xCD];
        let mut r = Reader::new(&data);
        let int = r.read_tlv(TAG_INTEGER).unwrap();
        assert_eq!(int.value, &[0x05]);
        assert_eq!(int.raw, &[0x02, 0x01, 0x05]);
        assert_eq!(r.read_optional(TAG_BOOLEAN), Ok(None));
        assert_eq!(r.read_optional(TAG_OCTET_STRING), Ok(Some(&[0xAB, 0xCD][..])));
        assert!(r.is_empty());
        assert_eq!(r.finish(), Ok(()));
    }

    #[test]
    fn reader_rejects_bad_input() {
        assert_eq!(Reader::new(&[0x1F, 0x01, 0x00]).read_any(), Err(Error::UnsupportedTag));
        assert_eq!(Reader::new(&[0x02, 0x03, 0x00]).read_any(), Err(Error::Truncated));
        assert_eq!(
            Reader::new(&[0x02, 0x01, 0x00]).read_tlv(TAG_SEQUENCE),
            Err(Error::UnexpectedTag { expected: TAG_SEQUENCE, found: TAG_INTEGER })
        );
        let r = Reader::new(&[0x00]);
        assert_eq!(r.finish(), Err(Error::TrailingData));
    }

    #[test]
    fn unsigned_integers() {
        assert_eq!(parse_unsigned(&[0x00]), Ok(0));
        assert_eq!(parse_unsigned(&[0x02]), Ok(2));
        assert_eq!(parse_unsigned(&[0x00, 0xFF]), Ok(255));
        assert_eq!(parse_unsigned(&[0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]), Ok(i64::MAX as u64));
        assert_eq!(
            parse_unsigned(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            Ok(u64::MAX)
        );
        assert_eq!(parse_unsigned(&[]), Err(Error::InvalidInteger));
        assert_eq!(parse_unsigned(&[0x80]), Err(Error::InvalidInteger));
        assert_eq!(parse_unsigned(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]), Err(Error::InvalidInteger));
    }

    #[test]
    fn booleans_and_bit_strings() {
        assert_eq!(parse_boolean(&[0xFF]), Ok(true));
        assert_eq!(parse_boolean(&[0x00]), Ok(false));
        assert_eq!(parse_boolean(&[]), Err(Error::InvalidBoolean));
        assert_eq!(parse_boolean(&[0, 0]), Err(Error::InvalidBoolean));
        assert_eq!(split_bit_string(&[0x00]), Ok((0, &[][..])));
        assert_eq!(split_bit_string(&[0x07, 0x80]), Ok((7, &[0x80][..])));
        assert_eq!(split_bit_string(&[]), Err(Error::InvalidBitString));
        assert_eq!(split_bit_string(&[0x08, 0x00]), Err(Error::InvalidBitString));
        assert_eq!(split_bit_string(&[0x01]), Err(Error::InvalidBitString));
    }
}
