//! Byte order handling and bounds-checked reading helpers.

/// Byte order of a pcapng section, taken from its Section Header Block
/// byte-order magic (draft-ietf-opsawg-pcapng-06, section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endianness {
    /// Multi-octet numbers are stored least significant octet first.
    Little,
    /// Multi-octet numbers are stored most significant octet first.
    Big,
}

/// The byte-order magic value `0x1A2B3C4D` (draft section 4.1).
pub const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;

impl Endianness {
    /// Detects the byte order from the four octets of the byte-order magic.
    ///
    /// Returns `None` when the octets are neither `4D 3C 2B 1A` (little
    /// endian) nor `1A 2B 3C 4D` (big endian).
    #[must_use]
    pub const fn from_magic(octets: [u8; 4]) -> Option<Self> {
        if u32::from_le_bytes(octets) == BYTE_ORDER_MAGIC {
            Some(Self::Little)
        } else if u32::from_be_bytes(octets) == BYTE_ORDER_MAGIC {
            Some(Self::Big)
        } else {
            None
        }
    }

    /// Decodes a `u16` in this byte order.
    #[must_use]
    pub const fn u16(self, b: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        }
    }

    /// Decodes a `u32` in this byte order.
    #[must_use]
    pub const fn u32(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }

    /// Decodes a `u64` in this byte order.
    #[must_use]
    pub const fn u64(self, b: [u8; 8]) -> u64 {
        match self {
            Self::Little => u64::from_le_bytes(b),
            Self::Big => u64::from_be_bytes(b),
        }
    }
}

/// Rounds `n` up to the next multiple of 4 (32-bit padding), or `None` on
/// overflow.
#[inline]
pub(crate) const fn pad4(n: usize) -> Option<usize> {
    match n.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Splits one Type-Length-Value record (options and NRB records share this
/// layout: 16-bit code, 16-bit unpadded length, value padded to 32 bits).
///
/// Returns `(code, value, rest)` or `None` if `bytes` is too short for the
/// header or for the padded value. Callers handle the empty-input case.
pub(crate) fn split_tlv(bytes: &[u8], e: Endianness) -> Option<(u16, &[u8], &[u8])> {
    let (hdr, rest) = bytes.split_first_chunk::<4>()?;
    let code = e.u16([hdr[0], hdr[1]]);
    let len = usize::from(e.u16([hdr[2], hdr[3]]));
    let padded = pad4(len)?;
    let (padded_value, rest) = rest.split_at_checked(padded)?;
    let value = padded_value.get(..len)?;
    Some((code, value, rest))
}

/// Forward-only, bounds-checked reader over a borrowed slice.
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
    e: Endianness,
}

impl<'a> Cursor<'a> {
    pub(crate) const fn new(buf: &'a [u8], e: Endianness) -> Self {
        Self { buf, pos: 0, e }
    }

    /// Takes the next `n` octets, or `None` if fewer remain.
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let s = self.take(N)?;
        s.try_into().ok()
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let b = self.array::<2>()?;
        Some(self.e.u16(b))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let b = self.array::<4>()?;
        Some(self.e.u32(b))
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        let b = self.array::<8>()?;
        Some(self.e.u64(b))
    }

    /// Remaining unread octets.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_detection_both_orders() {
        assert_eq!(Endianness::from_magic([0x4D, 0x3C, 0x2B, 0x1A]), Some(Endianness::Little));
        assert_eq!(Endianness::from_magic([0x1A, 0x2B, 0x3C, 0x4D]), Some(Endianness::Big));
        assert_eq!(Endianness::from_magic([0x1A, 0x2B, 0x3C, 0x4C]), None);
        assert_eq!(Endianness::from_magic([0; 4]), None);
    }

    #[test]
    fn decode_both_orders() {
        assert_eq!(Endianness::Little.u16([0x01, 0x02]), 0x0201);
        assert_eq!(Endianness::Big.u16([0x01, 0x02]), 0x0102);
        assert_eq!(Endianness::Little.u32([1, 2, 3, 4]), 0x0403_0201);
        assert_eq!(Endianness::Big.u32([1, 2, 3, 4]), 0x0102_0304);
        assert_eq!(Endianness::Big.u64([0, 0, 0, 0, 0, 0, 1, 0]), 256);
    }

    #[test]
    fn pad4_boundaries() {
        assert_eq!(pad4(0), Some(0));
        assert_eq!(pad4(1), Some(4));
        assert_eq!(pad4(3), Some(4));
        assert_eq!(pad4(4), Some(4));
        assert_eq!(pad4(5), Some(8));
        assert_eq!(pad4(usize::MAX), None);
        assert_eq!(pad4(usize::MAX - 3), Some(usize::MAX - 3));
    }

    #[test]
    fn split_tlv_cases() {
        let e = Endianness::Little;
        assert!(split_tlv(&[], e).is_none());
        assert!(split_tlv(&[1, 0, 0], e).is_none());
        // code 1, len 3, value "abc" + 1 pad, then 2 trailing octets.
        let b = [1, 0, 3, 0, b'a', b'b', b'c', 0, 9, 9];
        let (code, value, rest) = split_tlv(&b, e).unwrap();
        assert_eq!(code, 1);
        assert_eq!(value, b"abc");
        assert_eq!(rest, &[9, 9]);
        // Missing padding octet.
        assert!(split_tlv(&b[..7], e).is_none());
        // Zero length.
        let zero = [0u8; 4];
        let (code, value, rest) = split_tlv(&zero, e).unwrap();
        assert_eq!((code, value.len(), rest.len()), (0, 0, 0));
    }

    #[test]
    fn cursor_bounds() {
        let b = [1, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0];
        let mut c = Cursor::new(&b, Endianness::Little);
        assert_eq!(c.u16(), Some(1));
        assert_eq!(c.u32(), Some(2));
        assert_eq!(c.u64(), Some(3));
        assert_eq!(c.u16(), None);
        assert!(c.rest().is_empty());
        assert_eq!(c.take(0), Some(&[][..]));
        assert_eq!(c.take(usize::MAX), None);
    }
}
