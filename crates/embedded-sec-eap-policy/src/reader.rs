//! Bounds-checked reading. Integers are big-endian.

/// A cursor that takes bytes from the front of a slice.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub(crate) const fn rest(self) -> &'a [u8] {
        self.0
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(length)?;
        self.0 = tail;
        Some(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u24(&mut self) -> Option<u32> {
        self.array::<3>()
            .map(|[a, b, c]| u32::from_be_bytes([0, a, b, c]))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// The next `length` bytes, or fewer if the data ends before. The flag says
    /// whether all of them are there.
    pub(crate) fn up_to(self, length: usize) -> (Self, bool) {
        match self.0.get(..length) {
            Some(data) => (Self(data), true),
            None => (self, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_bounds() {
        let mut reader = Reader::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(reader.u8(), Some(1));
        assert_eq!(reader.u16(), Some(0x0203));
        assert_eq!(reader.u24(), Some(0x0004_0506));
        assert_eq!(reader.u32(), Some(0x0708_090A));
        assert_eq!(reader.u16(), None);
        assert_eq!(reader.rest(), [11]);
        assert_eq!(reader.take(1), Some([11].as_slice()));
        assert!(reader.is_empty());
    }

    #[test]
    fn up_to_says_whether_data_is_missing() {
        let reader = Reader::new(&[1, 2, 3]);
        let (two, complete) = reader.up_to(2);
        assert_eq!((two.rest(), complete), ([1, 2].as_slice(), true));
        let (all, complete) = reader.up_to(4);
        assert_eq!((all.rest(), complete), ([1, 2, 3].as_slice(), false));
    }
}
