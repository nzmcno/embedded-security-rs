//! Domain names in wire format, including message compression
//! (RFC 1035 §3.1, §4.1.4).
//!
//! # Compression pointer rule
//!
//! A pointer is accepted only if its target is strictly smaller than the
//! offset where the *current label run* started (the name's own start offset,
//! or the target of the previous pointer). Targets at or after the pointer are
//! rejected as [`Error::ForwardPointer`] (or [`Error::PointerLoop`] when the
//! pointer targets itself); targets inside the current run are rejected as
//! [`Error::PointerLoop`]. Every accepted jump strictly lowers the run start,
//! so decoding always terminates. [`Limits::max_pointer_jumps`](crate::Limits)
//! bounds the work further.

use core::fmt;

use crate::Error;

/// Maximum wire length of a name, counting length octets and the root octet
/// (RFC 1035 §2.3.4).
pub const MAX_NAME_WIRE_LEN: usize = 255;

/// Maximum length of one label (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// A validated domain name inside a DNS message.
///
/// The view borrows the whole message so compressed names can be followed.
/// Equality ([`PartialEq`]) compares names label by label ignoring ASCII case
/// (RFC 4343); it does not compare positions.
///
/// [`fmt::Display`] writes the RFC 1035 §5.1 presentation form without a
/// trailing dot: `.` → `\.`, `\` → `\\`, octets outside `0x21..=0x7E` →
/// `\DDD`. The root name is written as `.`.
#[derive(Clone, Copy)]
pub struct Name<'a> {
    msg: &'a [u8],
    start: usize,
    wire_len: u8,
    label_count: u8,
    max_label_len: u8,
    jumps: u8,
}

impl<'a> Name<'a> {
    /// Decodes and validates the name starting at `offset` in `msg`.
    ///
    /// Returns the name and the offset just after its in-place encoding
    /// (after the root octet, or after the first compression pointer).
    ///
    /// Length octets `0x40..=0xBF` (top bits `01` or `10`) are reported as
    /// [`Error::LabelTooLong`]: they are either an over-long label or a
    /// deprecated extended / reserved label type (RFC 6891 §5), and are not
    /// supported in either case.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::LabelTooLong`], [`Error::NameTooLong`],
    /// [`Error::ForwardPointer`], [`Error::PointerLoop`],
    /// [`Error::TooManyPointerJumps`].
    pub fn parse_at(msg: &'a [u8], offset: usize, max_jumps: u8) -> Result<(Self, usize), Error> {
        let mut pos = offset;
        let mut run_start = offset;
        let mut end: Option<usize> = None;
        let mut wire_len: usize = 0;
        let mut label_count: u8 = 0;
        let mut max_label_len: u8 = 0;
        let mut jumps: u8 = 0;

        loop {
            let len = msg.get(pos).copied().ok_or(Error::Truncated)?;
            match len & 0xC0 {
                0x00 => {
                    // `len` <= 63 here because the top two bits are clear.
                    let label_len = usize::from(len);
                    wire_len = wire_len.saturating_add(1).saturating_add(label_len);
                    if wire_len > MAX_NAME_WIRE_LEN {
                        return Err(Error::NameTooLong);
                    }
                    if label_len == 0 {
                        let after = pos.checked_add(1).ok_or(Error::Truncated)?;
                        if end.is_none() {
                            end = Some(after);
                        }
                        break;
                    }
                    let label_end = pos
                        .checked_add(1)
                        .and_then(|p| p.checked_add(label_len))
                        .ok_or(Error::Truncated)?;
                    if label_end > msg.len() {
                        return Err(Error::Truncated);
                    }
                    // At most 127 labels fit in 255 octets, so this cannot
                    // overflow; saturate anyway.
                    label_count = label_count.saturating_add(1);
                    if len > max_label_len {
                        max_label_len = len;
                    }
                    pos = label_end;
                }
                0xC0 => {
                    let lo_pos = pos.checked_add(1).ok_or(Error::Truncated)?;
                    let lo = msg.get(lo_pos).copied().ok_or(Error::Truncated)?;
                    let target = (usize::from(len & 0x3F) << 8) | usize::from(lo);
                    if end.is_none() {
                        end = Some(lo_pos.checked_add(1).ok_or(Error::Truncated)?);
                    }
                    if target == pos {
                        return Err(Error::PointerLoop);
                    }
                    if target > pos {
                        return Err(Error::ForwardPointer);
                    }
                    if target >= run_start {
                        return Err(Error::PointerLoop);
                    }
                    jumps = jumps.checked_add(1).ok_or(Error::TooManyPointerJumps)?;
                    if jumps > max_jumps {
                        return Err(Error::TooManyPointerJumps);
                    }
                    pos = target;
                    run_start = target;
                }
                _ => return Err(Error::LabelTooLong),
            }
        }

        let end = end.ok_or(Error::Truncated)?;
        // wire_len <= 255 was checked above.
        let wire_len = u8::try_from(wire_len).map_err(|_| Error::NameTooLong)?;
        Ok((
            Self {
                msg,
                start: offset,
                wire_len,
                label_count,
                max_label_len,
                jumps,
            },
            end,
        ))
    }

    /// Uncompressed wire length in octets, including the root octet (1..=255).
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        self.wire_len as usize
    }

    /// Number of non-root labels.
    #[must_use]
    pub const fn label_count(&self) -> usize {
        self.label_count as usize
    }

    /// Length of the longest label.
    #[must_use]
    pub const fn max_label_len(&self) -> usize {
        self.max_label_len as usize
    }

    /// Number of compression pointers followed while decoding.
    #[must_use]
    pub const fn pointer_jumps(&self) -> u8 {
        self.jumps
    }

    /// Offset of the name's first octet in the message.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.start
    }

    /// `true` for the root name (a single zero octet).
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.label_count == 0
    }

    /// Iterates over the labels, most specific first, excluding the root.
    #[must_use]
    pub fn labels(&self) -> Labels<'a> {
        Labels {
            msg: self.msg,
            pos: self.start,
            remaining: self.label_count,
            guard: u16::from(self.jumps).saturating_add(1),
        }
    }

    /// Compares two names label by label, ignoring ASCII case (RFC 4343).
    #[must_use]
    pub fn eq_ignore_ascii_case(&self, other: &Name<'_>) -> bool {
        if self.label_count != other.label_count || self.wire_len != other.wire_len {
            return false;
        }
        let mut a = self.labels();
        let mut b = other.labels();
        loop {
            match (a.next(), b.next()) {
                (None, None) => return true,
                (Some(x), Some(y)) => {
                    if !x.eq_ignore_ascii_case(y) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    /// Writes the presentation form (see type docs) into `out` and returns the
    /// number of bytes written. The output is ASCII. A buffer of
    /// 4 × 255 = 1020 bytes always suffices.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` cannot hold the text; the content of
    /// `out` is then unspecified.
    pub fn write_text(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut w = SliceWriter { buf: out, len: 0 };
        self.write_escaped(&mut w).map_err(|_| Error::BufferTooSmall)?;
        Ok(w.len)
    }

    fn write_escaped<W: fmt::Write>(&self, w: &mut W) -> fmt::Result {
        if self.is_root() {
            return w.write_char('.');
        }
        for (i, label) in self.labels().enumerate() {
            if i > 0 {
                w.write_char('.')?;
            }
            for &b in label {
                match b {
                    b'.' | b'\\' => {
                        w.write_char('\\')?;
                        w.write_char(char::from(b))?;
                    }
                    0x21..=0x7E => w.write_char(char::from(b))?,
                    _ => write!(w, "\\{b:03}")?,
                }
            }
        }
        Ok(())
    }
}

impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.eq_ignore_ascii_case(other)
    }
}

impl Eq for Name<'_> {}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_escaped(f)
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Name(")?;
        self.write_escaped(f)?;
        f.write_str(")")
    }
}

/// Iterator over the labels of a [`Name`].
#[derive(Debug, Clone)]
pub struct Labels<'a> {
    msg: &'a [u8],
    pos: usize,
    remaining: u8,
    guard: u16,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.remaining == 0 {
            return None;
        }
        // The name was validated by `Name::parse_at`; the checks below only
        // keep this iterator panic-free and bounded.
        loop {
            let len = self.msg.get(self.pos).copied()?;
            if len & 0xC0 == 0xC0 {
                let lo = self.msg.get(self.pos.checked_add(1)?).copied()?;
                self.guard = self.guard.checked_sub(1)?;
                self.pos = (usize::from(len & 0x3F) << 8) | usize::from(lo);
                continue;
            }
            let start = self.pos.checked_add(1)?;
            let end = start.checked_add(usize::from(len & 0x3F))?;
            let label = self.msg.get(start..end)?;
            self.pos = end;
            self.remaining -= 1;
            return Some(label);
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(usize::from(self.remaining)))
    }
}

/// `fmt::Write` adapter over a byte slice that fails instead of truncating.
struct SliceWriter<'b> {
    buf: &'b mut [u8],
    len: usize,
}

impl fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    // 3 'w' 'w' 'w' 7 'example' 3 'com' 0  — wire form of www.example.com
    const WWW_EXAMPLE_COM: &[u8] = b"\x03www\x07example\x03com\x00";

    #[test]
    fn decodes_uncompressed_name() {
        let (n, end) = Name::parse_at(WWW_EXAMPLE_COM, 0, 8).unwrap();
        assert_eq!(end, WWW_EXAMPLE_COM.len());
        assert_eq!(n.label_count(), 3);
        // 1+3 + 1+7 + 1+3 + 1 = 17
        assert_eq!(n.wire_len(), 17);
        assert_eq!(n.max_label_len(), 7);
        assert_eq!(n.to_string(), "www.example.com");
        let mut buf = [0u8; 32];
        let used = n.write_text(&mut buf).unwrap();
        assert_eq!(&buf[..used], b"www.example.com");
    }

    #[test]
    fn root_name() {
        let (n, end) = Name::parse_at(&[0], 0, 8).unwrap();
        assert!(n.is_root());
        assert_eq!(end, 1);
        assert_eq!(n.wire_len(), 1);
        assert_eq!(n.to_string(), ".");
    }

    #[test]
    fn follows_backward_pointer() {
        // offset 0: example.com (13 bytes: 7 'example' 3 'com' 0)
        // offset 13: 3 'www' then pointer C0 00
        let mut m = std::vec::Vec::new();
        m.extend_from_slice(b"\x07example\x03com\x00");
        m.extend_from_slice(b"\x03www\xC0\x00");
        let (n, end) = Name::parse_at(&m, 13, 8).unwrap();
        assert_eq!(end, m.len());
        assert_eq!(n.pointer_jumps(), 1);
        assert_eq!(n.to_string(), "www.example.com");
        let (plain, _) = Name::parse_at(WWW_EXAMPLE_COM, 0, 8).unwrap();
        assert_eq!(n, plain);
    }

    #[test]
    fn rejects_self_pointer() {
        // pointer at offset 0 pointing to offset 0
        assert_eq!(Name::parse_at(&[0xC0, 0x00], 0, 8).unwrap_err(), Error::PointerLoop);
    }

    #[test]
    fn rejects_forward_pointer() {
        // pointer at offset 0 pointing to offset 2, which holds a root label
        assert_eq!(
            Name::parse_at(&[0xC0, 0x02, 0x00], 0, 8).unwrap_err(),
            Error::ForwardPointer
        );
    }

    #[test]
    fn rejects_pointer_into_own_run() {
        // offset 0: label 'a', offset 2: pointer back to offset 0 -> loop
        assert_eq!(
            Name::parse_at(&[0x01, b'a', 0xC0, 0x00], 0, 8).unwrap_err(),
            Error::PointerLoop
        );
    }

    #[test]
    fn rejects_two_pointer_cycle() {
        // offset 0: pointer -> 2 (forward) ; reached from offset 2 -> 0
        // offset 2: pointer -> 0. Start at 2: jump to 0 (ok, 0 < 2),
        // then pointer at 0 targets 2 which is > 0 -> ForwardPointer.
        assert_eq!(
            Name::parse_at(&[0xC0, 0x02, 0xC0, 0x00], 2, 8).unwrap_err(),
            Error::ForwardPointer
        );
    }

    #[test]
    fn enforces_jump_limit() {
        // offset 0: root; offset 1: ptr->0; offset 3: ptr->1; offset 5: ptr->3
        let m = [0x00, 0xC0, 0x00, 0xC0, 0x01, 0xC0, 0x03];
        assert!(Name::parse_at(&m, 5, 3).is_ok());
        assert_eq!(Name::parse_at(&m, 5, 2).unwrap_err(), Error::TooManyPointerJumps);
        assert_eq!(Name::parse_at(&m, 5, 0).unwrap_err(), Error::TooManyPointerJumps);
    }

    #[test]
    fn label_length_boundaries() {
        // 63-octet label: accepted
        let mut m = std::vec![63u8];
        m.extend(core::iter::repeat(b'a').take(63));
        m.push(0);
        let (n, _) = Name::parse_at(&m, 0, 0).unwrap();
        assert_eq!(n.max_label_len(), 63);
        // length octet 64 (0x40): rejected
        let mut m = std::vec![64u8];
        m.extend(core::iter::repeat(b'a').take(64));
        m.push(0);
        assert_eq!(Name::parse_at(&m, 0, 0).unwrap_err(), Error::LabelTooLong);
        // 0x80 (reserved label type): rejected
        assert_eq!(Name::parse_at(&[0x80, 0x00], 0, 0).unwrap_err(), Error::LabelTooLong);
    }

    #[test]
    fn name_length_boundaries() {
        // Four 63-octet labels = 4*64 + 1 = 257 > 255.
        // Three 63-octet labels + one 61-octet label = 3*64 + 62 + 1 = 255.
        let build = |last: u8| {
            let mut m = std::vec::Vec::new();
            for _ in 0..3 {
                m.push(63u8);
                m.extend(core::iter::repeat(b'x').take(63));
            }
            m.push(last);
            m.extend(core::iter::repeat(b'y').take(usize::from(last)));
            m.push(0);
            m
        };
        let ok = build(61);
        let (n, _) = Name::parse_at(&ok, 0, 0).unwrap();
        assert_eq!(n.wire_len(), 255);
        let too_long = build(62); // 256
        assert_eq!(Name::parse_at(&too_long, 0, 0).unwrap_err(), Error::NameTooLong);
    }

    #[test]
    fn truncated_names() {
        assert_eq!(Name::parse_at(&[], 0, 8).unwrap_err(), Error::Truncated);
        assert_eq!(Name::parse_at(b"\x03ww", 0, 8).unwrap_err(), Error::Truncated);
        assert_eq!(Name::parse_at(b"\x03www", 0, 8).unwrap_err(), Error::Truncated);
        assert_eq!(Name::parse_at(&[0xC0], 0, 8).unwrap_err(), Error::Truncated);
        assert_eq!(Name::parse_at(&[0x00], 5, 8).unwrap_err(), Error::Truncated);
    }

    #[test]
    fn escapes_special_octets() {
        // label 1: 'a' '.' 'b' ; label 2: ' ' '\\' 0xFF
        let m = b"\x03a.b\x03 \\\xFF\x00";
        let (n, _) = Name::parse_at(m, 0, 0).unwrap();
        assert_eq!(n.to_string(), "a\\.b.\\032\\\\\\255");
    }

    #[test]
    fn write_text_reports_small_buffer() {
        let (n, _) = Name::parse_at(WWW_EXAMPLE_COM, 0, 0).unwrap();
        let mut buf = [0u8; 15];
        assert_eq!(n.write_text(&mut buf), Ok(15));
        let mut small = [0u8; 14];
        assert_eq!(n.write_text(&mut small), Err(Error::BufferTooSmall));
        assert_eq!(n.write_text(&mut []), Err(Error::BufferTooSmall));
    }

    #[test]
    fn case_insensitive_equality() {
        let (a, _) = Name::parse_at(b"\x03WWW\x07Example\x03COM\x00", 0, 0).unwrap();
        let (b, _) = Name::parse_at(WWW_EXAMPLE_COM, 0, 0).unwrap();
        let (c, _) = Name::parse_at(b"\x03www\x07example\x03org\x00", 0, 0).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
