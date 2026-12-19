//! Checked big-endian reads. Every helper returns `None` instead of panicking
//! when the requested bytes are not present.

/// Reads one octet at `off`.
pub(crate) fn u8_at(bytes: &[u8], off: usize) -> Option<u8> {
    bytes.get(off).copied()
}

/// Reads a big-endian `u16` at `off`.
pub(crate) fn u16_at(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = bytes.get(off..end)?;
    let arr: &[u8; 2] = s.first_chunk::<2>()?;
    Some(u16::from_be_bytes(*arr))
}

/// Reads a big-endian `u32` at `off`.
pub(crate) fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = bytes.get(off..end)?;
    let arr: &[u8; 4] = s.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_big_endian_and_checked() {
        let b = [0x12, 0x34, 0x56, 0x78];
        assert_eq!(u8_at(&b, 3), Some(0x78));
        assert_eq!(u8_at(&b, 4), None);
        assert_eq!(u16_at(&b, 0), Some(0x1234));
        assert_eq!(u16_at(&b, 2), Some(0x5678));
        assert_eq!(u16_at(&b, 3), None);
        assert_eq!(u16_at(&b, usize::MAX), None);
        assert_eq!(u32_at(&b, 0), Some(0x1234_5678));
        assert_eq!(u32_at(&b, 1), None);
        assert_eq!(u32_at(&b, usize::MAX - 1), None);
    }
}
