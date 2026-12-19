//! OBJECT IDENTIFIER decoding (ITU-T X.690 §8.19, paraphrased).
//!
//! Content octets are a series of sub-identifiers, each base-128 big-endian
//! with the high bit set on every octet except the last. The first
//! sub-identifier encodes the first two arcs as `40 * x + y` with `x` in
//! `0..=2` (and `y < 40` when `x < 2`).

use core::fmt;
use core::iter::FusedIterator;

use crate::Error;

/// A validated OBJECT IDENTIFIER borrowing its BER content octets.
///
/// Construct with [`Oid::from_ber_content`]. Arcs are decoded lazily with
/// [`Oid::arcs`]; each arc fits `u32` (checked at construction).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid<'a> {
    content: &'a [u8],
    arc_count: usize,
}

impl<'a> Oid<'a> {
    /// Validates BER content octets of an OBJECT IDENTIFIER.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOid`] for empty content, a truncated last
    /// sub-identifier or a sub-identifier starting with `0x80`;
    /// [`Error::OidArcOverflow`] when a sub-identifier exceeds `u32::MAX`;
    /// [`Error::TooManyOidArcs`] when the arc count exceeds `max_arcs`.
    pub fn from_ber_content(content: &'a [u8], max_arcs: usize) -> Result<Self, Error> {
        if content.is_empty() {
            return Err(Error::InvalidOid);
        }
        let mut rest = content;
        // The first sub-identifier yields two arcs.
        let mut arc_count: usize = 1;
        while !rest.is_empty() {
            let (_, after) = decode_subidentifier(rest)?;
            rest = after;
            arc_count = arc_count.saturating_add(1);
            if arc_count > max_arcs {
                return Err(Error::TooManyOidArcs);
            }
        }
        Ok(Self { content, arc_count })
    }

    /// The BER content octets.
    #[must_use]
    pub const fn as_ber_content(&self) -> &'a [u8] {
        self.content
    }

    /// Number of arcs (at least two).
    #[must_use]
    pub const fn arc_count(&self) -> usize {
        self.arc_count
    }

    /// Lazy iterator over the arcs.
    #[must_use]
    pub const fn arcs(&self) -> Arcs<'a> {
        Arcs {
            rest: self.content,
            pending: None,
            first: true,
        }
    }

    /// Whether the arcs equal `arcs` exactly.
    #[must_use]
    pub fn eq_arcs(&self, arcs: &[u32]) -> bool {
        self.arcs().eq(arcs.iter().copied())
    }

    /// Whether this OID starts with the arcs in `prefix`.
    #[must_use]
    pub fn starts_with(&self, prefix: &[u32]) -> bool {
        let mut own = self.arcs();
        prefix.iter().all(|&want| own.next() == Some(want))
    }

    /// Writes dotted-decimal text (e.g. `1.3.6.1.2.1.1.1.0`) into `out` and
    /// returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` cannot hold the text; the content of
    /// `out` is then unspecified.
    pub fn write_dotted(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut pos: usize = 0;
        for (index, arc) in self.arcs().enumerate() {
            if index > 0 {
                put(out, &mut pos, b'.')?;
            }
            let mut digits = [0u8; 10];
            for &digit in format_u32(arc, &mut digits) {
                put(out, &mut pos, digit)?;
            }
        }
        Ok(pos)
    }
}

impl fmt::Display for Oid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.arcs().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Oid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

/// Iterator over the arcs of an [`Oid`].
#[derive(Debug, Clone)]
pub struct Arcs<'a> {
    rest: &'a [u8],
    pending: Option<u32>,
    first: bool,
}

impl Iterator for Arcs<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if let Some(arc) = self.pending.take() {
            return Some(arc);
        }
        if self.rest.is_empty() {
            return None;
        }
        // Content was validated at construction; on any inconsistency stop.
        let Ok((value, after)) = decode_subidentifier(self.rest) else {
            self.rest = &[];
            return None;
        };
        self.rest = after;
        if self.first {
            self.first = false;
            let (x, y) = if value < 40 {
                (0, value)
            } else if value < 80 {
                (1, value - 40)
            } else {
                (2, value - 80)
            };
            self.pending = Some(y);
            Some(x)
        } else {
            Some(value)
        }
    }
}

impl FusedIterator for Arcs<'_> {}

/// Decodes one base-128 sub-identifier; returns it and the remaining octets.
fn decode_subidentifier(input: &[u8]) -> Result<(u32, &[u8]), Error> {
    if input.first() == Some(&0x80) {
        return Err(Error::InvalidOid);
    }
    let mut value: u32 = 0;
    for (index, &octet) in input.iter().enumerate() {
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(u32::from(octet & 0x7F)))
            .ok_or(Error::OidArcOverflow)?;
        if octet & 0x80 == 0 {
            let rest = input.get(index.saturating_add(1)..).unwrap_or(&[]);
            return Ok((value, rest));
        }
    }
    Err(Error::InvalidOid)
}

/// Formats `value` in decimal into the tail of `buf`; returns the digits.
fn format_u32(value: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut v = value;
    let mut start = buf.len();
    while start > 0 {
        start -= 1;
        if let Some(slot) = buf.get_mut(start) {
            *slot = b'0' + u8::try_from(v % 10).unwrap_or(0);
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    buf.get(start..).unwrap_or(&[])
}

fn put(out: &mut [u8], pos: &mut usize, byte: u8) -> Result<(), Error> {
    let slot = out.get_mut(*pos).ok_or(Error::BufferTooSmall)?;
    *slot = byte;
    *pos = pos.saturating_add(1);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 1.3.6.1.2.1.1.1.0 (sysDescr.0): first sub-identifier 40*1+3 = 43 = 0x2B,
    // then 6, 1, 2, 1, 1, 1, 0 each in one octet.
    const SYS_DESCR: [u8; 8] = [0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];

    #[test]
    fn decodes_sys_descr() {
        let oid = Oid::from_ber_content(&SYS_DESCR, 128).unwrap();
        assert_eq!(oid.arc_count(), 9);
        assert!(oid.eq_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]));
        assert!(oid.starts_with(&[1, 3, 6, 1, 2, 1]));
        assert!(!oid.starts_with(&[1, 3, 6, 1, 4]));
        let mut buf = [0u8; 32];
        let n = oid.write_dotted(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"1.3.6.1.2.1.1.1.0");
    }

    #[test]
    fn multi_octet_subidentifier() {
        // 1.3.6.1.4.1.32473: 32473 = 0x7ED9 = 1*128^2 + 125*128 + 89
        // -> 0x81 0xFD 0x59.
        let content = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xFD, 0x59];
        let oid = Oid::from_ber_content(&content, 128).unwrap();
        assert!(oid.eq_arcs(&[1, 3, 6, 1, 4, 1, 32473]));
    }

    #[test]
    fn first_arc_two_with_large_second() {
        // 2.100: first sub-identifier 80 + 100 = 180 = 0x81 0x34.
        let oid = Oid::from_ber_content(&[0x81, 0x34], 128).unwrap();
        assert!(oid.eq_arcs(&[2, 100]));
    }

    #[test]
    fn u32_max_arc() {
        // u32::MAX = 0xFFFF_FFFF -> 0x8F 0xFF 0xFF 0xFF 0x7F.
        let oid = Oid::from_ber_content(&[0x2B, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F], 128).unwrap();
        assert!(oid.eq_arcs(&[1, 3, u32::MAX]));
        let mut buf = [0u8; 14];
        let n = oid.write_dotted(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"1.3.4294967295");
    }

    #[test]
    fn rejects_invalid_encodings() {
        assert_eq!(Oid::from_ber_content(&[], 128), Err(Error::InvalidOid));
        // Last octet has continuation bit set.
        assert_eq!(Oid::from_ber_content(&[0x2B, 0x86], 128), Err(Error::InvalidOid));
        // Leading 0x80 in a sub-identifier.
        assert_eq!(
            Oid::from_ber_content(&[0x2B, 0x80, 0x01], 128),
            Err(Error::InvalidOid)
        );
        // 2^32 = 0x90 0x80 0x80 0x80 0x00 overflows u32.
        assert_eq!(
            Oid::from_ber_content(&[0x2B, 0x90, 0x80, 0x80, 0x80, 0x00], 128),
            Err(Error::OidArcOverflow)
        );
    }

    #[test]
    fn arc_limit_boundaries() {
        // SYS_DESCR has 9 arcs.
        assert!(Oid::from_ber_content(&SYS_DESCR, 9).is_ok());
        assert_eq!(
            Oid::from_ber_content(&SYS_DESCR, 8),
            Err(Error::TooManyOidArcs)
        );
    }

    #[test]
    fn write_dotted_buffer_too_small() {
        let oid = Oid::from_ber_content(&SYS_DESCR, 128).unwrap();
        // "1.3.6.1.2.1.1.1.0" is 17 bytes.
        let mut exact = [0u8; 17];
        assert_eq!(oid.write_dotted(&mut exact), Ok(17));
        let mut short = [0u8; 16];
        assert_eq!(oid.write_dotted(&mut short), Err(Error::BufferTooSmall));
        assert_eq!(oid.write_dotted(&mut []), Err(Error::BufferTooSmall));
    }

    #[test]
    fn format_digits() {
        let mut buf = [0u8; 10];
        assert_eq!(format_u32(0, &mut buf), b"0");
        assert_eq!(format_u32(9, &mut buf), b"9");
        assert_eq!(format_u32(10, &mut buf), b"10");
        assert_eq!(format_u32(u32::MAX, &mut buf), b"4294967295");
    }
}
