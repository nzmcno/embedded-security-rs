//! Bounded reads. The only place that slices by numbers from the input.

pub(crate) fn be32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*bytes))
}

pub(crate) fn be64(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..)?.first_chunk::<8>()?;
    Some(u64::from_be_bytes(*bytes))
}

pub(crate) fn range(data: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end)
}

/// Takes the next `len` bytes and moves `at` behind them.
pub(crate) fn take<'a>(data: &'a [u8], at: &mut usize, len: u64) -> Option<&'a [u8]> {
    let end = at.checked_add(usize::try_from(len).ok()?)?;
    let part = data.get(*at..end)?;
    *at = end;
    Some(part)
}

/// Length as the format counts it.
pub(crate) fn len64(data: &[u8]) -> u64 {
    u64::try_from(data.len()).unwrap_or(u64::MAX)
}

/// Not empty, and only 0x00 or only 0xFF: a placeholder or erased memory.
pub(crate) fn is_blank(data: &[u8]) -> bool {
    !data.is_empty() && (data.iter().all(|b| *b == 0) || data.iter().all(|b| *b == 0xFF))
}

/// Offset of the first byte in `start..end` that is not 0, counted from the start of `data`.
pub(crate) fn first_nonzero(data: &[u8], start: usize, end: usize) -> Option<usize> {
    let position = data.get(start..end)?.iter().position(|b| *b != 0)?;
    start.checked_add(position)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_big_endian_and_bounded() {
        let data = [0, 0, 0, 1, 0, 0, 0, 2, 3];
        assert_eq!(be32(&data, 0), Some(1));
        assert_eq!(be32(&data, 5), Some(0x0000_0203));
        assert_eq!(be32(&data, 6), None);
        assert_eq!(be32(&data, usize::MAX), None);
        assert_eq!(be64(&data, 0), Some(0x1_0000_0002));
        assert_eq!(be64(&data, 2), None);
    }

    #[test]
    fn ranges_do_not_overflow() {
        let data = [1, 2, 3];
        assert_eq!(range(&data, 1, 2), Some(&data[1..]));
        assert_eq!(range(&data, 3, 0), Some(&[][..]));
        assert_eq!(range(&data, 4, 0), None);
        assert_eq!(range(&data, 1, u64::MAX), None);
        assert_eq!(range(&data, u64::MAX, 1), None);
        let mut at = 1;
        assert_eq!(take(&data, &mut at, u64::MAX), None);
        assert_eq!(at, 1);
        assert_eq!(take(&data, &mut at, 2), Some(&data[1..]));
        assert_eq!(at, 3);
    }

    #[test]
    fn blank_needs_one_repeated_filler() {
        assert!(is_blank(&[0, 0]));
        assert!(is_blank(&[0xFF]));
        assert!(!is_blank(&[]));
        assert!(!is_blank(&[0, 0xFF]));
        assert!(!is_blank(&[1, 1]));
        assert_eq!(first_nonzero(&[1, 0, 0, 4], 1, 4), Some(3));
        assert_eq!(first_nonzero(&[1, 0, 0, 4], 1, 3), None);
        assert_eq!(first_nonzero(&[1], 0, 2), None);
    }
}
