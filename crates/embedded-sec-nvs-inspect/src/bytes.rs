//! Bounds-checked byte helpers. Every read returns `None` instead of panicking.

/// Copies `N` bytes starting at `offset`, or `None` when the range is out of bounds.
pub(crate) fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    bytes.get(offset..end)?.try_into().ok()
}

/// Little-endian `u32` at `offset`.
pub(crate) fn u32_le_at(bytes: &[u8], offset: usize) -> Option<u32> {
    array_at::<4>(bytes, offset).map(u32::from_le_bytes)
}

/// Little-endian `u16` at `offset`.
pub(crate) fn u16_le_at(bytes: &[u8], offset: usize) -> Option<u16> {
    array_at::<2>(bytes, offset).map(u16::from_le_bytes)
}

/// Saturating counter increment.
pub(crate) fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_in_bounds_and_rejects_out_of_bounds() {
        let b = [0x01, 0x02, 0x03, 0x04, 0x05];
        assert_eq!(u32_le_at(&b, 0), Some(0x0403_0201));
        assert_eq!(u32_le_at(&b, 1), Some(0x0504_0302));
        assert_eq!(u32_le_at(&b, 2), None);
        assert_eq!(u16_le_at(&b, 3), Some(0x0504));
        assert_eq!(u16_le_at(&b, 4), None);
        assert_eq!(array_at::<0>(&b, 5), Some([]));
        assert_eq!(array_at::<1>(&b, usize::MAX), None);
    }

    #[test]
    fn bump_saturates() {
        let mut c = u32::MAX - 1;
        bump(&mut c);
        bump(&mut c);
        assert_eq!(c, u32::MAX);
    }
}
