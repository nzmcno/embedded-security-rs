//! Internal bounds-checked byte cursor shared by the parsers.

/// A forward-only cursor over a borrowed byte slice. All accessors are
/// bounds-checked; out-of-range requests yield `None` or an empty slice.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) const fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    pub(crate) fn peek_at(&self, offset: usize) -> Option<u8> {
        let index = self.pos.checked_add(offset)?;
        self.buf.get(index).copied()
    }

    pub(crate) fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        // `peek` succeeded, so `pos < buf.len() <= usize::MAX` and `+ 1` cannot overflow.
        self.pos += 1;
        Some(b)
    }

    pub(crate) fn eat(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub(crate) fn advance(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n).min(self.buf.len());
    }

    pub(crate) fn is_at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    pub(crate) fn slice(&self, start: usize, end: usize) -> &'a [u8] {
        self.buf.get(start..end).unwrap_or(&[])
    }

    /// Consumes bytes while `pred` holds and returns them.
    pub(crate) fn take_while(&mut self, mut pred: impl FnMut(u8) -> bool) -> &'a [u8] {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if !pred(b) {
                break;
            }
            self.pos += 1;
        }
        self.slice(start, self.pos)
    }

    /// Consumes bytes up to (not including) the next space.
    pub(crate) fn take_until_space(&mut self) -> &'a [u8] {
        self.take_while(|b| b != b' ')
    }
}

/// Removes one trailing `\n` and then one trailing `\r`, if present.
pub(crate) fn strip_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// RFC 5424 PRINTUSASCII: `%d33-126`.
pub(crate) const fn is_print_us_ascii(b: u8) -> bool {
    matches!(b, 33..=126)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_never_reads_past_end() {
        let mut c = Cursor::new(b"ab");
        assert_eq!(c.bump(), Some(b'a'));
        assert_eq!(c.peek_at(1), None);
        assert_eq!(c.bump(), Some(b'b'));
        assert_eq!(c.bump(), None);
        assert!(c.is_at_end());
        assert_eq!(c.rest(), b"");
        c.advance(usize::MAX);
        assert_eq!(c.pos(), 2);
        assert_eq!(c.slice(5, 1), b"");
    }

    #[test]
    fn take_while_and_space() {
        let mut c = Cursor::new(b"host app");
        assert_eq!(c.take_until_space(), b"host");
        assert!(c.eat(b' '));
        assert_eq!(c.take_until_space(), b"app");
        assert_eq!(c.take_until_space(), b"");
    }

    #[test]
    fn strips_one_line_ending_only() {
        assert_eq!(strip_line_ending(b"a\r\n"), b"a");
        assert_eq!(strip_line_ending(b"a\n\n"), b"a\n");
        assert_eq!(strip_line_ending(b"a"), b"a");
        assert_eq!(strip_line_ending(b""), b"");
    }
}
