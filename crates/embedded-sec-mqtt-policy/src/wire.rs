//! Low-level wire primitives: Variable Byte Integer and a bounded reader.

use crate::Error;

/// Largest value a four-byte Variable Byte Integer can carry
/// (MQTT 3.1.1 §2.2.3, MQTT 5.0 §1.5.5): 268,435,455.
pub const MAX_VARIABLE_BYTE_INTEGER: u32 = 268_435_455;

/// Decodes a Variable Byte Integer from the start of `input`.
///
/// Returns the value and the number of bytes used (1..=4). Each byte carries
/// seven value bits, least significant group first; bit 7 is the continuation
/// flag (MQTT 3.1.1 §2.2.3, MQTT 5.0 §1.5.5).
///
/// # Errors
///
/// - [`Error::Truncated`] if `input` ends while the continuation bit is set.
/// - [`Error::MalformedVariableByteInteger`] if the fourth byte still has the
///   continuation bit set.
pub fn decode_variable_byte_integer(input: &[u8]) -> Result<(u32, u8), Error> {
    let mut value: u32 = 0;
    let mut shift: u32 = 0;
    let mut used: u8 = 0;
    for &byte in input.iter().take(4) {
        used += 1;
        // shift is at most 21 here, so 0x7F << 21 fits in u32.
        value |= u32::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, used));
        }
        shift += 7;
    }
    if used == 4 {
        Err(Error::MalformedVariableByteInteger)
    } else {
        Err(Error::Truncated)
    }
}

/// Number of bytes the shortest Variable Byte Integer encoding of `value` uses.
///
/// Values above [`MAX_VARIABLE_BYTE_INTEGER`] cannot be encoded; this function
/// returns 4 for them.
#[must_use]
pub const fn minimal_variable_byte_integer_len(value: u32) -> u8 {
    if value < 128 {
        1
    } else if value < 16_384 {
        2
    } else if value < 2_097_152 {
        3
    } else {
        4
    }
}

/// Validates an MQTT UTF-8 encoded string payload (without the length prefix).
pub(crate) fn decode_mqtt_str(bytes: &[u8]) -> Result<&str, Error> {
    let text = core::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)?;
    if bytes.contains(&0) {
        return Err(Error::NullCharacter);
    }
    Ok(text)
}

/// Bounded forward-only reader over one packet body.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.buf.split_first().ok_or(Error::FieldOverrun)?;
        self.buf = rest;
        Ok(byte)
    }

    pub(crate) fn u16_be(&mut self) -> Result<u16, Error> {
        let (bytes, rest) = self
            .buf
            .split_first_chunk::<2>()
            .ok_or(Error::FieldOverrun)?;
        self.buf = rest;
        Ok(u16::from_be_bytes(*bytes))
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.buf.split_at_checked(n).ok_or(Error::FieldOverrun)?;
        self.buf = rest;
        Ok(head)
    }

    /// Two-byte length prefixed Binary Data (MQTT 5.0 §1.5.6; same framing
    /// as strings in 3.1.1 §1.5.3).
    pub(crate) fn binary(&mut self) -> Result<&'a [u8], Error> {
        let len = self.u16_be()?;
        self.take(usize::from(len))
    }

    /// Skips a length-prefixed field without returning its bytes.
    pub(crate) fn skip_binary(&mut self) -> Result<u16, Error> {
        let len = self.u16_be()?;
        self.take(usize::from(len))?;
        Ok(len)
    }

    pub(crate) fn utf8(&mut self) -> Result<&'a str, Error> {
        let bytes = self.binary()?;
        decode_mqtt_str(bytes)
    }

    pub(crate) fn variable_byte_integer(&mut self) -> Result<u32, Error> {
        let (value, used) = decode_variable_byte_integer(self.buf).map_err(|e| match e {
            Error::Truncated => Error::FieldOverrun,
            other => other,
        })?;
        self.take(usize::from(used))?;
        Ok(value)
    }

    /// Skips an MQTT 5.0 property block (§2.2.2): a Variable Byte Integer
    /// length followed by that many bytes. Returns the property length.
    pub(crate) fn skip_properties(&mut self) -> Result<u32, Error> {
        let len = self.variable_byte_integer()?;
        let n = usize::try_from(len).map_err(|_| Error::FieldOverrun)?;
        self.take(n)?;
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Boundary values from the Remaining Length table in MQTT 3.1.1 §2.2.3.
    #[test]
    fn vbi_spec_table_boundaries() {
        assert_eq!(decode_variable_byte_integer(&[0x00]), Ok((0, 1)));
        assert_eq!(decode_variable_byte_integer(&[0x7F]), Ok((127, 1)));
        assert_eq!(decode_variable_byte_integer(&[0x80, 0x01]), Ok((128, 2)));
        assert_eq!(decode_variable_byte_integer(&[0xFF, 0x7F]), Ok((16_383, 2)));
        assert_eq!(decode_variable_byte_integer(&[0x80, 0x80, 0x01]), Ok((16_384, 3)));
        assert_eq!(decode_variable_byte_integer(&[0xFF, 0xFF, 0x7F]), Ok((2_097_151, 3)));
        assert_eq!(
            decode_variable_byte_integer(&[0x80, 0x80, 0x80, 0x01]),
            Ok((2_097_152, 4))
        );
        assert_eq!(
            decode_variable_byte_integer(&[0xFF, 0xFF, 0xFF, 0x7F]),
            Ok((MAX_VARIABLE_BYTE_INTEGER, 4))
        );
    }

    #[test]
    fn vbi_fifth_byte_is_malformed() {
        assert_eq!(
            decode_variable_byte_integer(&[0xFF, 0xFF, 0xFF, 0xFF, 0x01]),
            Err(Error::MalformedVariableByteInteger)
        );
        assert_eq!(
            decode_variable_byte_integer(&[0x80, 0x80, 0x80, 0x80]),
            Err(Error::MalformedVariableByteInteger)
        );
    }

    #[test]
    fn vbi_truncated() {
        assert_eq!(decode_variable_byte_integer(&[]), Err(Error::Truncated));
        assert_eq!(decode_variable_byte_integer(&[0x80]), Err(Error::Truncated));
        assert_eq!(decode_variable_byte_integer(&[0x80, 0x80, 0x80]), Err(Error::Truncated));
    }

    #[test]
    fn vbi_ignores_bytes_after_the_integer() {
        assert_eq!(decode_variable_byte_integer(&[0x05, 0xFF, 0xFF]), Ok((5, 1)));
    }

    #[test]
    fn vbi_non_minimal_encoding_decodes() {
        // 0x80 0x00 encodes 0 in two bytes; legal to decode, flagged elsewhere.
        assert_eq!(decode_variable_byte_integer(&[0x80, 0x00]), Ok((0, 2)));
        assert_eq!(minimal_variable_byte_integer_len(0), 1);
    }

    #[test]
    fn minimal_len_boundaries() {
        assert_eq!(minimal_variable_byte_integer_len(127), 1);
        assert_eq!(minimal_variable_byte_integer_len(128), 2);
        assert_eq!(minimal_variable_byte_integer_len(16_383), 2);
        assert_eq!(minimal_variable_byte_integer_len(16_384), 3);
        assert_eq!(minimal_variable_byte_integer_len(2_097_151), 3);
        assert_eq!(minimal_variable_byte_integer_len(2_097_152), 4);
        assert_eq!(minimal_variable_byte_integer_len(MAX_VARIABLE_BYTE_INTEGER), 4);
    }

    #[test]
    fn mqtt_str_rules() {
        assert_eq!(decode_mqtt_str(b"a/b"), Ok("a/b"));
        assert_eq!(decode_mqtt_str(b""), Ok(""));
        assert_eq!(decode_mqtt_str(b"a\0b"), Err(Error::NullCharacter));
        assert_eq!(decode_mqtt_str(&[0xC0, 0x80]), Err(Error::InvalidUtf8)); // overlong NUL
        assert_eq!(decode_mqtt_str(&[0xED, 0xA0, 0x80]), Err(Error::InvalidUtf8)); // surrogate
        assert_eq!(decode_mqtt_str(&[0xFF]), Err(Error::InvalidUtf8));
    }

    #[test]
    fn reader_primitives() {
        let mut r = Reader::new(&[0x00, 0x02, b'h', b'i', 0x7F, 0x01]);
        assert_eq!(r.utf8(), Ok("hi"));
        assert_eq!(r.u8(), Ok(0x7F));
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.u16_be(), Err(Error::FieldOverrun));
        assert_eq!(r.u8(), Ok(0x01));
        assert!(r.is_empty());
        assert_eq!(r.u8(), Err(Error::FieldOverrun));
    }

    #[test]
    fn reader_binary_overrun() {
        // Length prefix 5 but only 2 bytes follow.
        let mut r = Reader::new(&[0x00, 0x05, 0x01, 0x02]);
        assert_eq!(r.binary(), Err(Error::FieldOverrun));
        let mut r = Reader::new(&[0x00, 0x02, 0x01, 0x02]);
        assert_eq!(r.skip_binary(), Ok(2));
        assert!(r.is_empty());
    }

    #[test]
    fn reader_properties() {
        // Property length 2, then two property bytes, then one extra byte.
        let mut r = Reader::new(&[0x02, 0x01, 0x00, 0xAA]);
        assert_eq!(r.skip_properties(), Ok(2));
        assert_eq!(r.remaining(), 1);
        // Property length 3 but only 1 byte follows.
        let mut r = Reader::new(&[0x03, 0x01]);
        assert_eq!(r.skip_properties(), Err(Error::FieldOverrun));
        // Unterminated property length.
        let mut r = Reader::new(&[0x80]);
        assert_eq!(r.skip_properties(), Err(Error::FieldOverrun));
        let mut r = Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(r.skip_properties(), Err(Error::MalformedVariableByteInteger));
    }
}
