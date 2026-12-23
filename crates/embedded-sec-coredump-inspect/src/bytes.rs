//! Checked little-endian reads. Every offset taken from the image goes through this module.

/// The `u16` at `offset`, if both bytes exist.
pub(crate) fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let raw = data.get(offset..)?.first_chunk::<2>()?;
    Some(u16::from_le_bytes(*raw))
}

/// The `u32` at `offset`, if all four bytes exist.
pub(crate) fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let raw = data.get(offset..)?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*raw))
}

/// `len` bytes starting at `offset`, if all of them exist.
pub(crate) fn range(data: &[u8], offset: u32, len: u32) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    data.get(start..end)
}

/// Up to `len` bytes starting at `offset`: whatever part of the range exists.
pub(crate) fn available(data: &[u8], offset: u32, len: u32) -> &[u8] {
    let rest = usize::try_from(offset)
        .ok()
        .and_then(|start| data.get(start..))
        .unwrap_or(&[]);
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    rest.get(..len).unwrap_or(rest)
}

/// A length as `u32`. Saturates, which only matters for inputs above 4 GiB.
pub(crate) fn saturating_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

    #[test]
    fn reads_are_little_endian() {
        assert_eq!(u16_at(&DATA, 0), Some(0x0201));
        assert_eq!(u32_at(&DATA, 1), Some(0x0504_0302));
    }

    #[test]
    fn reads_stop_at_the_end() {
        assert_eq!(u16_at(&DATA, 4), Some(0x0605));
        assert_eq!(u16_at(&DATA, 5), None);
        assert_eq!(u32_at(&DATA, 2), Some(0x0605_0403));
        assert_eq!(u32_at(&DATA, 3), None);
        assert_eq!(u32_at(&DATA, 7), None);
        assert_eq!(u32_at(&DATA, usize::MAX), None);
    }

    #[test]
    fn range_needs_every_byte() {
        assert_eq!(range(&DATA, 4, 2), Some(&DATA[4..]));
        assert_eq!(range(&DATA, 6, 0), Some(&DATA[6..]));
        assert_eq!(range(&DATA, 4, 3), None);
        assert_eq!(range(&DATA, u32::MAX, u32::MAX), None);
    }

    #[test]
    fn available_returns_the_existing_part() {
        assert_eq!(available(&DATA, 4, 3), &DATA[4..]);
        assert_eq!(available(&DATA, 1, 2), &DATA[1..3]);
        assert!(available(&DATA, 7, 1).is_empty());
        assert!(available(&DATA, u32::MAX, u32::MAX).is_empty());
    }
}
