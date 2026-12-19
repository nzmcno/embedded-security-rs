//! Bounded DNS name reading (RFC 1035 §3.1, §4.1.4) with compression-loop
//! protection, plus a fixed-capacity owned name buffer.
//!
//! This reader intentionally duplicates a small part of
//! `embedded-sec-dns-observation` to keep this package self-contained (see
//! `docs/design.md`, "Duplication").

use core::fmt;
use core::fmt::Write as _;

use crate::error::Error;

/// Maximum uncompressed wire length of a name, including the root octet
/// (RFC 1035 §3.1).
pub const MAX_NAME_WIRE_LEN: usize = 255;
/// Maximum length of one label (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum number of compression pointers followed for one name.
///
/// Every accepted pointer must also point strictly before the start of the
/// label run that contains it, so the run start strictly decreases and loops
/// are impossible; this cap additionally bounds work on long backward chains.
pub const MAX_POINTER_JUMPS: usize = 16;

/// A validated, possibly compressed name borrowed from a message.
///
/// Created only by the message reader after full validation, so walking its
/// labels cannot fail. `Debug` is redacted (names often contain personal
/// names); use `Display` for an escaped presentation form.
#[derive(Clone, Copy)]
pub struct Name<'a> {
    msg: &'a [u8],
    start: usize,
    wire_len: u8,
    label_count: u8,
}

impl<'a> Name<'a> {
    /// Iterates over the labels (without length octets), first label first.
    pub fn labels(&self) -> Labels<'a> {
        Labels {
            msg: self.msg,
            pos: self.start,
            jumps: 0,
            remaining: self.label_count,
        }
    }

    /// Number of labels (the root name has zero).
    pub fn label_count(&self) -> usize {
        usize::from(self.label_count)
    }

    /// Uncompressed wire length including the root octet (1..=255).
    pub fn wire_len(&self) -> usize {
        usize::from(self.wire_len)
    }

    /// `true` for the root name.
    pub fn is_root(&self) -> bool {
        self.label_count == 0
    }

    /// Case-insensitive (ASCII) comparison with another name.
    pub fn eq_ignore_ascii_case(&self, other: &Name<'_>) -> bool {
        labels_eq(self.labels(), other.labels())
    }

    /// Case-insensitive comparison with a dotted ASCII name such as
    /// `b"_ipp._tcp.local"`. A trailing dot is ignored. Escapes are not
    /// interpreted, so labels containing `.` cannot be matched this way.
    pub fn eq_dotted(&self, dotted: &[u8]) -> bool {
        labels_eq(self.labels(), DottedLabels::new(dotted))
    }
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_labels(self.labels(), f)
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Name")
            .field("labels", &self.label_count)
            .field("wire_len", &self.wire_len)
            .finish_non_exhaustive()
    }
}

/// Iterator over the labels of a [`Name`].
#[derive(Clone)]
pub struct Labels<'a> {
    msg: &'a [u8],
    pos: usize,
    jumps: usize,
    remaining: u8,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.remaining == 0 {
            return None;
        }
        // Bounded: each pass either returns or follows one pointer, and
        // pointers are capped by MAX_POINTER_JUMPS. The name was validated
        // on creation; these checks are defensive only.
        loop {
            let len_octet = *self.msg.get(self.pos)?;
            if len_octet & 0xC0 == 0xC0 {
                let lo = *self.msg.get(self.pos.checked_add(1)?)?;
                self.jumps += 1;
                if self.jumps > MAX_POINTER_JUMPS {
                    self.remaining = 0;
                    return None;
                }
                self.pos = (usize::from(len_octet & 0x3F) << 8) | usize::from(lo);
                continue;
            }
            if len_octet == 0 || len_octet & 0xC0 != 0 {
                self.remaining = 0;
                return None;
            }
            let start = self.pos.checked_add(1)?;
            let end = start.checked_add(usize::from(len_octet))?;
            let label = self.msg.get(start..end)?;
            self.pos = end;
            self.remaining -= 1;
            return Some(label);
        }
    }
}

/// Reads and validates a name starting at `start`.
///
/// Returns the name view and the offset just after the name in the original
/// byte stream (after the first pointer if the name is compressed).
pub(crate) fn read_name(msg: &[u8], start: usize) -> Result<(Name<'_>, usize), Error> {
    let mut pos = start;
    // Start of the label run currently being read. A pointer must target an
    // offset strictly before it: a pointer that is merely before its own
    // position could re-enter its own run (`01 'a' C0 00`) and loop.
    let mut run_start = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 1usize; // root octet
    let mut labels = 0usize;
    // Bounded: every label adds at least 2 to wire_len (capped at 255) and
    // every pointer increments jumps (capped at MAX_POINTER_JUMPS).
    loop {
        let len_octet = *msg.get(pos).ok_or(Error::Truncated)?;
        match len_octet & 0xC0 {
            0x00 => {
                if len_octet == 0 {
                    // pos < msg.len(), so pos + 1 cannot overflow.
                    let after = end.unwrap_or(pos + 1);
                    let name = Name {
                        msg,
                        start,
                        wire_len: u8::try_from(wire_len).map_err(|_| Error::NameTooLong)?,
                        label_count: u8::try_from(labels).map_err(|_| Error::NameTooLong)?,
                    };
                    return Ok((name, after));
                }
                let len = usize::from(len_octet);
                wire_len += 1 + len;
                if wire_len > MAX_NAME_WIRE_LEN {
                    return Err(Error::NameTooLong);
                }
                let label_end = pos
                    .checked_add(1 + len)
                    .ok_or(Error::Truncated)?;
                if label_end > msg.len() {
                    return Err(Error::Truncated);
                }
                labels += 1;
                pos = label_end;
            }
            0xC0 => {
                let lo = *msg.get(pos + 1).ok_or(Error::Truncated)?;
                let target = (usize::from(len_octet & 0x3F) << 8) | usize::from(lo);
                if target >= run_start {
                    return Err(Error::ForwardPointer);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(Error::TooManyPointers);
                }
                if end.is_none() {
                    end = Some(pos + 2);
                }
                pos = target;
                run_start = target;
            }
            _ => return Err(Error::InvalidLabelType(len_octet)),
        }
    }
}

/// Compares two label sequences case-insensitively (ASCII).
pub(crate) fn labels_eq<'x, 'y>(
    mut a: impl Iterator<Item = &'x [u8]>,
    mut b: impl Iterator<Item = &'y [u8]>,
) -> bool {
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x.eq_ignore_ascii_case(y) => {}
            _ => return false,
        }
    }
}

/// Writes labels in presentation form: `.`-separated, `.` and `\` escaped,
/// bytes outside `0x21..=0x7E` written as `\DDD` (so control bytes and
/// non-ASCII never reach a terminal raw). The root name prints as `.`.
pub(crate) fn fmt_labels<'x>(
    labels: impl Iterator<Item = &'x [u8]>,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    let mut any = false;
    for label in labels {
        if any {
            f.write_char('.')?;
        }
        any = true;
        for &b in label {
            match b {
                b'.' | b'\\' => {
                    f.write_char('\\')?;
                    f.write_char(char::from(b))?;
                }
                0x21..=0x7E => f.write_char(char::from(b))?,
                _ => write!(f, "\\{b:03}")?,
            }
        }
    }
    if !any {
        f.write_char('.')?;
    }
    Ok(())
}

/// Splits a dotted ASCII name into labels (no escape handling).
#[derive(Clone)]
pub(crate) struct DottedLabels<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> DottedLabels<'a> {
    pub(crate) fn new(dotted: &'a [u8]) -> Self {
        let trimmed = dotted.strip_suffix(&b"."[..]).unwrap_or(dotted);
        Self {
            rest: trimmed,
            done: trimmed.is_empty(),
        }
    }
}

impl<'a> Iterator for DottedLabels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.done {
            return None;
        }
        match self.rest.iter().position(|&b| b == b'.') {
            Some(i) => {
                let label = self.rest.get(..i)?;
                self.rest = self.rest.get(i + 1..).unwrap_or(&[]);
                Some(label)
            }
            None => {
                self.done = true;
                Some(self.rest)
            }
        }
    }
}

/// A fixed-capacity owned copy of a name in uncompressed wire form (length
/// octet + label bytes per label, without the root octet).
///
/// `L` is the capacity in octets. `Debug` is redacted; `Display` uses the
/// escaped presentation form.
#[derive(Clone)]
pub struct NameBuf<const L: usize> {
    buf: [u8; L],
    len: usize,
}

impl<const L: usize> NameBuf<L> {
    /// An empty buffer (represents "unknown"/root).
    pub const fn new() -> Self {
        Self { buf: [0; L], len: 0 }
    }

    /// Copies labels into a new buffer. Returns `None` if a label is empty or
    /// longer than 63 octets, or the name does not fit in `L` octets or in
    /// 255 octets including the root octet.
    pub fn from_labels<'x>(labels: impl Iterator<Item = &'x [u8]>) -> Option<Self> {
        let mut out = Self::new();
        for label in labels {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return None;
            }
            let end = out.len.checked_add(1 + label.len())?;
            if end + 1 > MAX_NAME_WIRE_LEN {
                return None;
            }
            let dst = out.buf.get_mut(out.len..end)?;
            let (len_slot, body) = dst.split_first_mut()?;
            *len_slot = u8::try_from(label.len()).ok()?;
            // `body.len() == label.len()` by construction of `end`.
            body.copy_from_slice(label);
            out.len = end;
        }
        Some(out)
    }

    /// Parses a dotted ASCII name (no escapes, trailing dot ignored).
    pub fn from_dotted(dotted: &[u8]) -> Option<Self> {
        Self::from_labels(DottedLabels::new(dotted))
    }

    /// Iterates over the stored labels.
    pub fn labels(&self) -> BufLabels<'_> {
        BufLabels {
            wire: self.as_wire(),
        }
    }

    /// The stored uncompressed wire bytes (without root octet).
    pub fn as_wire(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// `true` when no label is stored.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Case-insensitive comparison with a borrowed [`Name`].
    pub fn matches(&self, name: &Name<'_>) -> bool {
        labels_eq(self.labels(), name.labels())
    }

    /// Case-insensitive comparison with another buffer of any capacity.
    pub fn eq_ignore_ascii_case<const M: usize>(&self, other: &NameBuf<M>) -> bool {
        labels_eq(self.labels(), other.labels())
    }

    /// Case-insensitive comparison with a dotted ASCII name.
    pub fn eq_dotted(&self, dotted: &[u8]) -> bool {
        labels_eq(self.labels(), DottedLabels::new(dotted))
    }
}

impl<const L: usize> Default for NameBuf<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const L: usize> fmt::Display for NameBuf<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_labels(self.labels(), f)
    }
}

impl<const L: usize> fmt::Debug for NameBuf<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameBuf")
            .field("labels", &self.labels().count())
            .field("wire_len", &self.len)
            .finish_non_exhaustive()
    }
}

/// Iterator over the labels of a [`NameBuf`].
#[derive(Clone)]
pub struct BufLabels<'a> {
    wire: &'a [u8],
}

impl<'a> Iterator for BufLabels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (&len, rest) = self.wire.split_first()?;
        let len = usize::from(len);
        let label = rest.get(..len)?;
        self.wire = rest.get(len..).unwrap_or(&[]);
        Some(label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    fn wire(dotted: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in dotted.split('.').filter(|l| !l.is_empty()) {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    #[test]
    fn reads_uncompressed_name() {
        let w = wire("printer.local");
        let (n, end) = read_name(&w, 0).unwrap();
        assert_eq!(end, w.len());
        assert_eq!(n.label_count(), 2);
        // 1+7 + 1+5 + 1 root = 15
        assert_eq!(n.wire_len(), 15);
        assert!(n.eq_dotted(b"PRINTER.local."));
        assert_eq!(format!("{n}"), "printer.local");
    }

    #[test]
    fn root_name() {
        let (n, end) = read_name(&[0], 0).unwrap();
        assert!(n.is_root());
        assert_eq!(end, 1);
        assert_eq!(format!("{n}"), ".");
    }

    #[test]
    fn follows_backward_pointer() {
        // offset 0: 05 'local' 00 ; offset 7: 01 'a' C0 00
        let mut m = wire("local");
        m.extend_from_slice(&[1, b'a', 0xC0, 0x00]);
        let (n, end) = read_name(&m, 7).unwrap();
        assert_eq!(end, 11, "end is after the pointer, not after the target");
        assert!(n.eq_dotted(b"a.local"));
    }

    #[test]
    fn rejects_self_pointer() {
        let m = [0xC0, 0x00];
        assert_eq!(read_name(&m, 0).unwrap_err(), Error::ForwardPointer);
    }

    #[test]
    fn rejects_pointer_into_own_label_run() {
        // offset 0: 01 'a' ; offset 2: C0 00 -> back to offset 0, which is the
        // start of the run being read: would loop "a.a.a..." without the rule.
        let m = [1, b'a', 0xC0, 0x00];
        assert_eq!(read_name(&m, 0).unwrap_err(), Error::ForwardPointer);
        // Two names pointing at each other: offset 0: 01 'a' C0 04 ;
        // offset 4: 01 'b' C0 00. Reading from 4 jumps to 0 (< 4), then the
        // pointer at 2 targets 4, which is not before the new run start 0.
        let m = [1, b'a', 0xC0, 0x04, 1, b'b', 0xC0, 0x00];
        assert_eq!(read_name(&m, 4).unwrap_err(), Error::ForwardPointer);
    }

    #[test]
    fn rejects_forward_pointer() {
        let m = [0xC0, 0x02, 0x00];
        assert_eq!(read_name(&m, 0).unwrap_err(), Error::ForwardPointer);
    }

    /// Builds: offset 0 = root octet, then `count` pointers, each pointing at
    /// the previous one (pointer k at offset 1+2k points to 1+2(k-1), the
    /// first points to offset 0). Reading from the last pointer follows
    /// exactly `count` jumps.
    fn pointer_chain(count: usize) -> (Vec<u8>, usize) {
        let mut m = std::vec![0u8];
        let mut prev = 0usize;
        for _ in 0..count {
            let here = m.len();
            m.push(0xC0 | ((prev >> 8) as u8));
            m.push((prev & 0xFF) as u8);
            prev = here;
        }
        (m, prev)
    }

    #[test]
    fn pointer_chain_at_limit_is_accepted() {
        let (m, start) = pointer_chain(MAX_POINTER_JUMPS);
        let (n, _) = read_name(&m, start).unwrap();
        assert!(n.is_root());
    }

    #[test]
    fn pointer_chain_over_limit_is_rejected() {
        let (m, start) = pointer_chain(MAX_POINTER_JUMPS + 1);
        assert_eq!(read_name(&m, start).unwrap_err(), Error::TooManyPointers);
    }

    fn name_with_labels(lens: &[usize]) -> Vec<u8> {
        let mut v = Vec::new();
        for &l in lens {
            v.push(l as u8);
            v.extend(core::iter::repeat(b'x').take(l));
        }
        v.push(0);
        v
    }

    #[test]
    fn name_of_exactly_255_octets_is_accepted() {
        // 64 + 64 + 64 + 62 + 1 (root) = 255
        let m = name_with_labels(&[63, 63, 63, 61]);
        let (n, _) = read_name(&m, 0).unwrap();
        assert_eq!(n.wire_len(), 255);
    }

    #[test]
    fn name_of_256_octets_is_rejected() {
        // 64 * 3 + 63 + 1 = 256
        let m = name_with_labels(&[63, 63, 63, 62]);
        assert_eq!(read_name(&m, 0).unwrap_err(), Error::NameTooLong);
    }

    #[test]
    fn reserved_label_types_are_rejected() {
        assert_eq!(read_name(&[0x40, 0], 0).unwrap_err(), Error::InvalidLabelType(0x40));
        assert_eq!(read_name(&[0x80, 0], 0).unwrap_err(), Error::InvalidLabelType(0x80));
    }

    #[test]
    fn truncation_is_detected() {
        assert_eq!(read_name(&[], 0).unwrap_err(), Error::Truncated);
        assert_eq!(read_name(&[3, b'a', b'b'], 0).unwrap_err(), Error::Truncated);
        assert_eq!(read_name(&[1, b'a'], 0).unwrap_err(), Error::Truncated);
        assert_eq!(read_name(&[0xC0], 0).unwrap_err(), Error::Truncated);
    }

    #[test]
    fn display_escapes_dots_backslashes_and_controls() {
        // label "a.b" (with a literal dot), label "c\" , label with 0x07 and space
        let m = [3, b'a', b'.', b'b', 2, b'c', b'\\', 2, 0x07, b' ', 0];
        let (n, _) = read_name(&m, 0).unwrap();
        assert_eq!(format!("{n}"), "a\\.b.c\\\\.\\007\\032");
    }

    #[test]
    fn debug_is_redacted() {
        let w = wire("johns-phone.local");
        let (n, _) = read_name(&w, 0).unwrap();
        let s = format!("{n:?}");
        assert!(!s.contains("johns"));
    }

    #[test]
    fn namebuf_round_trip_and_capacity() {
        let b: NameBuf<32> = NameBuf::from_dotted(b"printer-01.local").unwrap();
        assert!(b.eq_dotted(b"Printer-01.LOCAL"));
        assert_eq!(format!("{b}"), "printer-01.local");
        // 1+10 + 1+5 = 17 octets stored
        assert_eq!(b.as_wire().len(), 17);
        assert!(NameBuf::<16>::from_dotted(b"printer-01.local").is_none());
        assert!(NameBuf::<17>::from_dotted(b"printer-01.local").is_some());
        assert!(NameBuf::<32>::from_dotted(b"a..b").is_none(), "empty label");
        let empty: NameBuf<8> = NameBuf::from_dotted(b"").unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn namebuf_matches_compressed_name() {
        let mut m = wire("local");
        m.extend_from_slice(&[4, b'h', b'o', b's', b't', 0xC0, 0x00]);
        let (n, _) = read_name(&m, 7).unwrap();
        let b: NameBuf<32> = NameBuf::from_labels(n.labels()).unwrap();
        assert!(b.matches(&n));
        assert!(b.eq_dotted(b"HOST.local"));
    }

    #[test]
    fn dotted_labels_split() {
        let v: Vec<&[u8]> = DottedLabels::new(b"a.bc.").collect();
        assert_eq!(v, std::vec![&b"a"[..], &b"bc"[..]]);
        assert_eq!(DottedLabels::new(b"").count(), 0);
        assert_eq!(DottedLabels::new(b".").count(), 0);
    }
}
