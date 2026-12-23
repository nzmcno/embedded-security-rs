//! Bounds-checked, endian-aware primitive reads.
//!
//! Every offset is a `u64` so ELF64 values never need lossy casts; conversion to `usize`
//! happens once, with `usize::try_from`, right before slicing with `get`.

use core::fmt;

use crate::ident::{Class, Endian};

/// Borrowed view of the input with a fixed byte order.
///
/// `Debug` prints the length only: the types embedding a `Reader` must not dump file
/// contents into logs.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    endian: Endian,
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("len", &self.data.len())
            .field("endian", &self.endian)
            .finish()
    }
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(data: &'a [u8], endian: Endian) -> Self {
        Self { data, endian }
    }

    /// Length of the input as `u64`.
    pub(crate) fn len(&self) -> u64 {
        // usize is at most 64 bits on every supported target.
        u64::try_from(self.data.len()).unwrap_or(u64::MAX)
    }

    /// `len` bytes starting at `off`, or `None` if out of range or overflowing.
    pub(crate) fn slice(&self, off: u64, len: u64) -> Option<&'a [u8]> {
        let start = usize::try_from(off).ok()?;
        let len = usize::try_from(len).ok()?;
        let end = start.checked_add(len)?;
        self.data.get(start..end)
    }

    fn array<const N: usize>(&self, off: u64) -> Option<[u8; N]> {
        let start = usize::try_from(off).ok()?;
        let end = start.checked_add(N)?;
        let s = self.data.get(start..end)?;
        <[u8; N]>::try_from(s).ok()
    }

    pub(crate) fn u16(&self, off: u64) -> Option<u16> {
        let b = self.array::<2>(off)?;
        Some(match self.endian {
            Endian::Little => u16::from_le_bytes(b),
            Endian::Big => u16::from_be_bytes(b),
        })
    }

    pub(crate) fn u32(&self, off: u64) -> Option<u32> {
        let b = self.array::<4>(off)?;
        Some(match self.endian {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        })
    }

    pub(crate) fn u64(&self, off: u64) -> Option<u64> {
        let b = self.array::<8>(off)?;
        Some(match self.endian {
            Endian::Little => u64::from_le_bytes(b),
            Endian::Big => u64::from_be_bytes(b),
        })
    }

    /// A class-sized word (`Elf32_Addr`/`Elf32_Off`/`Elf32_Word` or their 64-bit forms),
    /// widened to `u64`.
    pub(crate) fn word(&self, class: Class, off: u64) -> Option<u64> {
        match class {
            Class::Elf32 => self.u32(off).map(u64::from),
            Class::Elf64 => self.u64(off),
        }
    }
}

/// `off + len <= file_len` with overflow treated as "does not fit".
pub(crate) fn fits(off: u64, len: u64, file_len: u64) -> bool {
    match off.checked_add(len) {
        Some(end) => end <= file_len,
        None => false,
    }
}

/// Maximum number of bytes scanned for a NUL terminator when reading a name.
pub const MAX_NAME_LEN: usize = 4096;

/// NUL-terminated string at `off` in `table`, without the terminator.
///
/// Returns `None` when `off` is out of range or no NUL occurs within
/// [`MAX_NAME_LEN`] bytes (or before the end of the table).
pub(crate) fn cstr_at(table: &[u8], off: u32) -> Option<&[u8]> {
    let start = usize::try_from(off).ok()?;
    let rest = table.get(start..)?;
    // `take(MAX_NAME_LEN + 1)` bounds the scan; a NUL at index MAX_NAME_LEN is accepted.
    let n = rest.iter().take(MAX_NAME_LEN.saturating_add(1)).position(|&b| b == 0)?;
    rest.get(..n)
}

/// `true` if the NUL-terminated string at `off` in `table` equals `name` exactly.
/// O(`name.len()`); never scans the rest of the table.
pub(crate) fn cstr_eq(table: &[u8], off: u32, name: &[u8]) -> bool {
    let Ok(start) = usize::try_from(off) else {
        return false;
    };
    let Some(end) = start.checked_add(name.len()) else {
        return false;
    };
    table.get(start..end) == Some(name) && table.get(end) == Some(&0)
}

/// Whether the string at `off` in `table` starts with `prefix`, which must not contain a
/// NUL. O(`prefix.len()`).
///
/// `None` when the table ends before the answer is known: `off` is out of range, or the
/// string is cut off after matching a part of `prefix`.
pub(crate) fn cstr_starts_with(table: &[u8], off: u32, prefix: &[u8]) -> Option<bool> {
    let start = usize::try_from(off).ok()?;
    let mut bytes = table.get(start..)?.iter();
    for wanted in prefix {
        // A terminating NUL is a mismatch, so nothing behind it is read.
        if bytes.next()? != wanted {
            return Some(false);
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_byte_orders() {
        let d = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let le = Reader::new(&d, Endian::Little);
        let be = Reader::new(&d, Endian::Big);
        assert_eq!(le.u16(0), Some(0x0201));
        assert_eq!(be.u16(0), Some(0x0102));
        assert_eq!(le.u32(0), Some(0x0403_0201));
        assert_eq!(be.u32(0), Some(0x0102_0304));
        assert_eq!(le.u64(0), Some(0x0807_0605_0403_0201));
        assert_eq!(be.u64(0), Some(0x0102_0304_0506_0708));
        assert_eq!(le.word(Class::Elf32, 4), Some(0x0807_0605));
    }

    #[test]
    fn out_of_range_reads_are_none() {
        let d = [0u8; 4];
        let r = Reader::new(&d, Endian::Little);
        assert_eq!(r.u32(1), None);
        assert_eq!(r.u16(3), None);
        assert_eq!(r.u64(0), None);
        assert_eq!(r.u32(u64::MAX), None);
        assert_eq!(r.slice(u64::MAX, 1), None);
        assert_eq!(r.slice(1, u64::MAX), None);
        assert_eq!(r.slice(4, 0), Some(&[][..]));
        assert_eq!(r.slice(5, 0), None);
    }

    #[test]
    fn debug_does_not_print_contents() {
        let s = std::format!("{:?}", Reader::new(&[0xAB; 3], Endian::Little));
        assert_eq!(s, "Reader { len: 3, endian: Little }");
    }

    #[test]
    fn fits_handles_overflow() {
        assert!(fits(0, 10, 10));
        assert!(!fits(1, 10, 10));
        assert!(!fits(u64::MAX, 1, u64::MAX));
        assert!(fits(10, 0, 10));
    }

    #[test]
    fn cstr_helpers() {
        let t = b"\0.text\0.debug_info\0noterm";
        assert_eq!(cstr_at(t, 0), Some(&b""[..]));
        assert_eq!(cstr_at(t, 1), Some(&b".text"[..]));
        assert_eq!(cstr_at(t, 7), Some(&b".debug_info"[..]));
        assert_eq!(cstr_at(t, 19), None); // "noterm" has no NUL
        assert_eq!(cstr_at(t, 1000), None);
        assert!(cstr_eq(t, 1, b".text"));
        assert!(!cstr_eq(t, 1, b".tex"));
        assert!(!cstr_eq(t, 19, b"noterm"));
        assert_eq!(cstr_starts_with(t, 7, b".debug_"), Some(true));
        assert_eq!(cstr_starts_with(t, 0, b".debug_"), Some(false));
        assert_eq!(cstr_starts_with(t, 1, b".debug_"), Some(false));
        // Undecidable: out of range, or cut off within the prefix.
        assert_eq!(cstr_starts_with(t, u32::MAX, b".debug_"), None);
        assert_eq!(cstr_starts_with(t, 25, b".debug_"), None);
        assert_eq!(cstr_starts_with(b"\0.deb", 1, b".debug_"), None);
        assert_eq!(cstr_starts_with(b"\0.dyn", 1, b".debug_"), Some(false));
        assert_eq!(cstr_starts_with(b"", 0, b".debug_"), None);
    }

    #[test]
    fn cstr_at_is_bounded() {
        let long = [b'a'; MAX_NAME_LEN + 10];
        assert_eq!(cstr_at(&long, 0), None);
        let mut exact = [b'a'; MAX_NAME_LEN + 1];
        exact[MAX_NAME_LEN] = 0;
        assert_eq!(cstr_at(&exact, 0).map(<[u8]>::len), Some(MAX_NAME_LEN));
    }
}
