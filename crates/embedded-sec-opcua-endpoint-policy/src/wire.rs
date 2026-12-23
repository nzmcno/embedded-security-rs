//! Reader for the few OPC UA Binary types that an endpoint list needs
//! (OPC 10000-6, 5.2.2 and 5.2.5). Integers are little-endian.

use crate::error::DecodeErrorKind;

/// Forward-only reader. A read that fails does not move it.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Everything not yet read.
    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.buf
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeErrorKind> {
        let (&value, rest) = self.buf.split_first().ok_or(DecodeErrorKind::Truncated)?;
        self.buf = rest;
        Ok(value)
    }

    pub(crate) fn i32(&mut self) -> Result<i32, DecodeErrorKind> {
        let (value, rest) = self
            .buf
            .split_first_chunk::<4>()
            .ok_or(DecodeErrorKind::Truncated)?;
        self.buf = rest;
        Ok(i32::from_le_bytes(*value))
    }

    /// Length prefix. Null (-1) and empty (0) both give 0.
    fn length(&mut self) -> Result<usize, DecodeErrorKind> {
        let mut ahead = *self;
        let length = match ahead.i32()? {
            -1 => 0,
            n if n < 0 => return Err(DecodeErrorKind::NegativeLength),
            n => usize::try_from(n).map_err(|_| DecodeErrorKind::LengthExceedsInput)?,
        };
        *self = ahead;
        Ok(length)
    }

    /// String or ByteString, without a check of the encoding.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], DecodeErrorKind> {
        let mut ahead = *self;
        let length = ahead.length()?;
        let (value, rest) = ahead
            .buf
            .split_at_checked(length)
            .ok_or(DecodeErrorKind::LengthExceedsInput)?;
        self.buf = rest;
        Ok(value)
    }

    /// Number of elements of an array whose elements take at least
    /// `smallest_element` octets each.
    pub(crate) fn count(&mut self, smallest_element: usize) -> Result<usize, DecodeErrorKind> {
        let mut ahead = *self;
        let count = ahead.length()?;
        if count > ahead.remaining() / smallest_element.max(1) {
            return Err(DecodeErrorKind::LengthExceedsInput);
        }
        *self = ahead;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_are_little_endian() {
        let mut reader = Reader::new(&[0x01, 0x02, 0x00, 0x00, 0xFF]);
        assert_eq!(reader.i32(), Ok(0x0201));
        assert_eq!(reader.i32(), Err(DecodeErrorKind::Truncated));
        assert_eq!(reader.u8(), Ok(0xFF));
        assert_eq!(reader.u8(), Err(DecodeErrorKind::Truncated));
    }

    #[test]
    fn null_and_empty_strings_are_empty() {
        let mut reader = Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        assert_eq!(reader.bytes(), Ok(&[][..]));
        assert_eq!(reader.remaining(), 4);
        assert_eq!(reader.bytes(), Ok(&[][..]));
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn other_negative_lengths_are_errors() {
        // -2 and the smallest value.
        for input in [[0xFEu8, 0xFF, 0xFF, 0xFF], [0, 0, 0, 0x80]] {
            assert_eq!(
                Reader::new(&input).bytes(),
                Err(DecodeErrorKind::NegativeLength)
            );
            assert_eq!(
                Reader::new(&input).count(1),
                Err(DecodeErrorKind::NegativeLength)
            );
        }
    }

    #[test]
    fn failed_reads_do_not_move() {
        let mut reader = Reader::new(&[3, 0, 0, 0, b'a', b'b']);
        assert_eq!(reader.bytes(), Err(DecodeErrorKind::LengthExceedsInput));
        assert_eq!(reader.remaining(), 6);
        assert_eq!(reader.count(1), Err(DecodeErrorKind::LengthExceedsInput));
        assert_eq!(reader.remaining(), 6);
    }

    #[test]
    fn count_is_compared_with_the_smallest_element() {
        // Two elements of four octets fit into eight octets, three do not.
        let mut input = [0u8; 12];
        input[0] = 2;
        assert_eq!(Reader::new(&input).count(4), Ok(2));
        input[0] = 3;
        assert_eq!(
            Reader::new(&input).count(4),
            Err(DecodeErrorKind::LengthExceedsInput)
        );
        assert_eq!(
            Reader::new(&[0xFF, 0xFF, 0xFF, 0x7F]).count(4),
            Err(DecodeErrorKind::LengthExceedsInput)
        );
    }
}
