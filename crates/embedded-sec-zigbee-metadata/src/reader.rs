//! Bounds-checked little-endian cursor over a borrowed byte slice.

use crate::Error;

/// Cursor that never reads past the end of its slice.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Number of bytes consumed so far.
    pub(crate) const fn position(&self) -> usize {
        self.pos
    }

    /// Bytes not yet consumed.
    pub(crate) fn remaining(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// Consume exactly `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let slice = self.data.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let slice = self.take(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| Error::Truncated)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let [b] = self.array::<1>()?;
        Ok(b)
    }

    pub(crate) fn u16_le(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array::<2>()?))
    }

    pub(crate) fn u24_le(&mut self) -> Result<u32, Error> {
        let [a, b, c] = self.array::<3>()?;
        Ok(u32::from_le_bytes([a, b, c, 0]))
    }

    pub(crate) fn u32_le(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    pub(crate) fn u64_le(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::Reader;
    use crate::Error;

    #[test]
    fn reads_little_endian_and_tracks_position() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let mut r = Reader::new(&data);
        assert_eq!(r.u8(), Ok(0x01));
        assert_eq!(r.u16_le(), Ok(0x0302));
        assert_eq!(r.u32_le(), Ok(0x0706_0504));
        assert_eq!(r.position(), 7);
        assert!(r.remaining().is_empty());
        assert_eq!(r.u8(), Err(Error::Truncated));
    }

    #[test]
    fn u24_and_u64() {
        let data = [0xAA, 0xBB, 0xCC, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut r = Reader::new(&data);
        assert_eq!(r.u24_le(), Ok(0x00CC_BBAA));
        assert_eq!(r.u64_le(), Ok(0x0807_0605_0403_0201));
    }

    #[test]
    fn take_beyond_end_fails_without_consuming() {
        let data = [1u8, 2];
        let mut r = Reader::new(&data);
        assert_eq!(r.take(3), Err(Error::Truncated));
        assert_eq!(r.position(), 0);
        assert_eq!(r.take(usize::MAX), Err(Error::Truncated));
        assert_eq!(r.take(2), Ok(&data[..]));
    }
}
