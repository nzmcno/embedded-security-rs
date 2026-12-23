//! Checked little-endian reads. Every offset taken from the image goes through this module.

/// The `N` bytes at `offset`, if all of them exist.
pub(crate) fn chunk_at<const N: usize>(data: &[u8], offset: u32) -> Option<&[u8; N]> {
    data.get(usize::try_from(offset).ok()?..)?.first_chunk::<N>()
}

/// The byte at `offset`.
pub(crate) fn u8_at(data: &[u8], offset: u32) -> Option<u8> {
    data.get(usize::try_from(offset).ok()?).copied()
}

/// The `u16` at `offset`.
pub(crate) fn u16_at(data: &[u8], offset: u32) -> Option<u16> {
    chunk_at::<2>(data, offset).map(|raw| u16::from_le_bytes(*raw))
}

/// The `u32` at `offset`.
pub(crate) fn u32_at(data: &[u8], offset: u32) -> Option<u32> {
    chunk_at::<4>(data, offset).map(|raw| u32::from_le_bytes(*raw))
}

/// The part of `from..to` that exists. Empty if the range is empty or reversed.
pub(crate) fn existing(data: &[u8], from: u32, to: u32) -> &[u8] {
    let from = usize::try_from(from).unwrap_or(usize::MAX);
    let to = usize::try_from(to).unwrap_or(usize::MAX).min(data.len());
    data.get(from..to).unwrap_or(&[])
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
        assert_eq!(u8_at(&DATA, 5), Some(0x06));
        assert_eq!(u16_at(&DATA, 0), Some(0x0201));
        assert_eq!(u32_at(&DATA, 1), Some(0x0504_0302));
    }

    #[test]
    fn reads_stop_at_the_end() {
        assert_eq!(u8_at(&DATA, 6), None);
        assert_eq!(u16_at(&DATA, 4), Some(0x0605));
        assert_eq!(u16_at(&DATA, 5), None);
        assert_eq!(u32_at(&DATA, 3), None);
        assert_eq!(u32_at(&DATA, u32::MAX), None);
    }

    #[test]
    fn existing_clips_the_range() {
        assert_eq!(existing(&DATA, 1, 3), &DATA[1..3]);
        assert_eq!(existing(&DATA, 4, 99), &DATA[4..]);
        assert!(existing(&DATA, 6, 9).is_empty());
        assert!(existing(&DATA, 7, 9).is_empty());
        assert!(existing(&DATA, 3, 1).is_empty());
    }
}
