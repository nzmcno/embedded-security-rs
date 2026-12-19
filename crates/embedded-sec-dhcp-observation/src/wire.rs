//! Checked big-endian reads; `None` instead of panicking when out of range.

use core::net::Ipv4Addr;

/// Reads a big-endian `u16` at `off`.
pub(crate) fn u16_at(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let arr: &[u8; 2] = bytes.get(off..end)?.first_chunk::<2>()?;
    Some(u16::from_be_bytes(*arr))
}

/// Reads a big-endian `u32` at `off`.
pub(crate) fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let arr: &[u8; 4] = bytes.get(off..end)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*arr))
}

/// Reads an IPv4 address at `off`.
pub(crate) fn ipv4_at(bytes: &[u8], off: usize) -> Option<Ipv4Addr> {
    u32_at(bytes, off).map(Ipv4Addr::from)
}

/// Interprets `data` as exactly one big-endian `u32`.
pub(crate) fn exact_u32(data: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = data.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_reads() {
        let b = [192, 0, 2, 1, 0xFF];
        assert_eq!(u16_at(&b, 0), Some(0xC000));
        assert_eq!(u16_at(&b, 4), None);
        assert_eq!(u32_at(&b, 1), Some(0x0002_01FF));
        assert_eq!(u32_at(&b, 2), None);
        assert_eq!(u32_at(&b, usize::MAX), None);
        assert_eq!(ipv4_at(&b, 0), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(exact_u32(&b[..4]), Some(0xC000_0201));
        assert_eq!(exact_u32(&b), None);
        assert_eq!(exact_u32(&b[..3]), None);
    }
}
