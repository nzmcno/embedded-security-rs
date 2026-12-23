//! Lines, fields and escapes.

/// Goes through the lines.
pub(crate) struct Lines<'a> {
    rest: Option<&'a [u8]>,
    number: u32,
}

impl<'a> Lines<'a> {
    pub const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: Some(text),
            number: 0,
        }
    }

    /// No line at all.
    pub const fn none() -> Self {
        Self {
            rest: None,
            number: 0,
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    /// The number, counted from 1, and the line without its line feed.
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.rest?;
        let raw = match rest.iter().position(|byte| *byte == b'\n') {
            Some(end) => {
                self.rest = rest.get(end.saturating_add(1)..);
                rest.get(..end).unwrap_or_default()
            }
            None => {
                self.rest = None;
                rest
            }
        };
        self.number = self.number.saturating_add(1);
        Some((self.number, raw))
    }
}

/// The part of a line that counts: up to a NUL byte, without a carriage return at
/// the end.
pub(crate) fn body(raw: &[u8]) -> &[u8] {
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    let body = raw.get(..end).unwrap_or_default();
    body.strip_suffix(b"\r").unwrap_or(body)
}

/// The fields of a line.
pub(crate) fn fields<'a>(line: &'a [u8]) -> impl Iterator<Item = Text<'a>> + 'a {
    line.split(|byte| matches!(byte, b' ' | b'\t'))
        .filter(|field| !field.is_empty())
        .map(Text::new)
}

/// The first byte with its escape resolved, and how many bytes it takes.
fn decode(raw: &[u8]) -> Option<(u8, usize)> {
    match *raw {
        [b'\\', b'\\', ..] => Some((b'\\', 2)),
        [b'\\', a @ b'0'..=b'3', b @ b'0'..=b'7', c @ b'0'..=b'7', ..] => {
            Some((((a - b'0') << 6) | ((b - b'0') << 3) | (c - b'0'), 4))
        }
        [first, ..] => Some((first, 1)),
        [] => None,
    }
}

/// A field or a part of it, with escapes.
///
/// It has no `Debug` on purpose: it can hold a password.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    raw: &'a [u8],
}

impl<'a> Text<'a> {
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }

    pub const fn is_empty(self) -> bool {
        self.raw.is_empty()
    }

    /// Number of bytes as written.
    pub const fn raw_len(self) -> usize {
        self.raw.len()
    }

    /// Looks at the first byte as written, without resolving an escape.
    pub fn starts_raw_with(self, byte: u8) -> bool {
        self.raw.first() == Some(&byte)
    }

    /// The bytes with escapes resolved.
    pub const fn bytes(self) -> Bytes<'a> {
        Bytes { rest: self.raw }
    }

    pub fn is(self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    pub fn is_any(self, texts: &[&str]) -> bool {
        texts.iter().any(|text| self.is(text))
    }

    /// Compares with a text in lower case.
    pub fn is_ignoring_case(self, text: &str) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(text.bytes())
    }

    pub fn same_as(self, other: Text<'_>) -> bool {
        self.bytes().eq(other.bytes())
    }

    pub fn starts_with(self, prefix: &str) -> bool {
        let mut bytes = self.bytes();
        prefix.bytes().all(|byte| bytes.next() == Some(byte))
    }

    /// Looks for a text in lower case.
    pub fn contains_ignoring_case(self, part: &str) -> bool {
        let mut bytes = self.bytes();
        loop {
            let mut here = bytes.clone().map(|byte| byte.to_ascii_lowercase());
            if part.bytes().all(|byte| here.next() == Some(byte)) {
                return true;
            }
            if bytes.next().is_none() {
                return false;
            }
        }
    }

    /// Whether all bytes are of a kind, and there is at least one.
    pub fn is_all(self, is_kind: impl Fn(u8) -> bool) -> bool {
        !self.is_empty() && self.bytes().all(is_kind)
    }

    /// Parts between separators. A separator in quotation marks does not count if
    /// `has_quotes` is set.
    pub const fn split(self, separator: u8, has_quotes: bool) -> Split<'a> {
        Split {
            rest: Some(self.raw),
            separator,
            has_quotes,
        }
    }

    /// The part before the first separator and the one after it.
    pub fn split_once(self, separator: u8) -> (Self, Option<Self>) {
        let mut parts = self.split(separator, false);
        let first = parts.next().unwrap_or(Self::new(&[]));
        (first, parts.rest.map(Self::new))
    }

    /// The names of a path. Repeated slashes and `.` are left out.
    pub fn components(self) -> impl Iterator<Item = Self> + 'a {
        self.split(b'/', false)
            .filter(|name| !name.is_empty() && !name.is("."))
    }

    /// An octal number up to 7777.
    pub fn octal(self) -> Option<u32> {
        if self.is_empty() {
            return None;
        }
        let mut number = 0_u32;
        for byte in self.bytes() {
            if !(b'0'..=b'7').contains(&byte) {
                return None;
            }
            number = number * 8 + u32::from(byte - b'0');
            if number > 0o7777 {
                return None;
            }
        }
        Some(number)
    }

    /// Whether there is a backslash other than the escapes for blank, tab, line
    /// feed and backslash. Not all readers resolve the others. A backslash before a
    /// comma is not counted, see [`crate::entry::Options::commas`].
    pub fn has_unusual_escape(self) -> bool {
        let mut rest = self.raw;
        while let Some((_, len)) = decode(rest) {
            let is_usual = !rest.starts_with(b"\\")
                || [
                    b"\\040".as_slice(),
                    b"\\011",
                    b"\\012",
                    b"\\134",
                    b"\\\\",
                    b"\\,",
                ]
                .iter()
                .any(|escape| rest.starts_with(escape));
            if !is_usual {
                return true;
            }
            rest = rest.get(len..).unwrap_or_default();
        }
        false
    }
}

/// Bytes with escapes resolved.
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (byte, len) = decode(self.rest)?;
        self.rest = self.rest.get(len..).unwrap_or_default();
        Some(byte)
    }
}

/// See [`Text::split`].
pub(crate) struct Split<'a> {
    rest: Option<&'a [u8]>,
    separator: u8,
    has_quotes: bool,
}

impl<'a> Iterator for Split<'a> {
    type Item = Text<'a>;

    fn next(&mut self) -> Option<Text<'a>> {
        let raw = self.rest?;
        let mut at = 0_usize;
        let mut is_quoted = false;
        while let Some((byte, len)) = raw.get(at..).and_then(decode) {
            let after = at.saturating_add(len);
            if byte == self.separator && !is_quoted {
                self.rest = raw.get(after..);
                return Some(Text::new(raw.get(..at).unwrap_or_default()));
            }
            if byte == b'"' && self.has_quotes {
                is_quoted = !is_quoted;
            }
            at = after;
        }
        self.rest = None;
        Some(Text::new(raw))
    }
}

/// Whether a line can look different from what a program reads: control characters,
/// blanks that do not separate fields, invisible and text direction characters.
pub(crate) fn is_misleading(raw: &[u8]) -> bool {
    let line = raw.strip_suffix(b"\r").unwrap_or(raw);
    let mut rest = line;
    while let Some((first, after)) = rest.split_first() {
        let is_found = match (*first, after) {
            // NUL has a finding of its own.
            (0 | b'\t', _) => false,
            (0x01..=0x1F | 0x7F, _) => true,
            // Next line, no-break space.
            (0xC2, [0x85 | 0xA0, ..]) => true,
            // Zero width and direction marks, separators, embeddings, isolates.
            (0xE2, [0x80, 0x8B..=0x8F | 0xA8..=0xAF, ..]) => true,
            (0xE2, [0x81, 0xA0..=0xAF, ..]) => true,
            // Ideographic space, byte order mark.
            (0xE3, [0x80, 0x80, ..]) | (0xEF, [0xBB, 0xBF, ..]) => true,
            _ => false,
        };
        if is_found {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn decoded(raw: &[u8]) -> Vec<u8> {
        Text::new(raw).bytes().collect()
    }

    #[test]
    fn lines_have_numbers() {
        let lines: Vec<_> = Lines::new(b"a\n\nb").collect();
        assert_eq!(lines, [(1, &b"a"[..]), (2, &b""[..]), (3, &b"b"[..])]);
        assert_eq!(Lines::new(b"").count(), 1);
        assert_eq!(Lines::new(b"a\n").count(), 2);
    }

    #[test]
    fn the_body_ends_at_nul_and_carriage_return() {
        assert_eq!(body(b"ab\r"), b"ab");
        assert_eq!(body(b"ab\0cd"), b"ab");
        assert_eq!(body(b""), b"");
    }

    #[test]
    fn escapes() {
        assert_eq!(decoded(b"/a\\040b"), b"/a b");
        assert_eq!(decoded(b"\\057\\164mp"), b"/tmp");
        assert_eq!(decoded(b"\\\\040"), b"\\040");
        assert_eq!(decoded(b"\\377"), [0xFF]);
        // Not an escape: too large, too short, no digits.
        assert_eq!(decoded(b"\\400"), b"\\400");
        assert_eq!(decoded(b"\\04"), b"\\04");
        assert_eq!(decoded(b"\\x"), b"\\x");
        assert_eq!(decoded(b"\\"), b"\\");
    }

    #[test]
    fn unusual_escapes() {
        for usual in [&b"/a\\040\\011\\012\\134b"[..], b"\\\\164", b"a\\,b", b""] {
            assert!(!Text::new(usual).has_unusual_escape());
        }
        for unusual in [&b"\\164mp"[..], b"a\\", b"\\04", b"\\\\\\x"] {
            assert!(Text::new(unusual).has_unusual_escape());
        }
    }

    #[test]
    fn splitting() {
        let parts = |raw: &[u8], has_quotes: bool| -> Vec<Vec<u8>> {
            Text::new(raw)
                .split(b',', has_quotes)
                .map(|part| part.bytes().collect())
                .collect()
        };
        assert_eq!(parts(b"a,b", true), [b"a", b"b"]);
        assert_eq!(parts(b"\"a,b\"", true).len(), 1);
        assert_eq!(parts(b"\"a,b\"", false).len(), 2);
        // An escaped comma is a comma once the field is resolved.
        assert_eq!(parts(b"a\\054b", true), [b"a", b"b"]);
        assert_eq!(parts(b"", true).len(), 1);

        let (name, value) = Text::new(b"size=a=b").split_once(b'=');
        assert!(name.is("size") && value.is_some_and(|value| value.is("a=b")));
        assert!(Text::new(b"ro").split_once(b'=').1.is_none());
        assert!(Text::new(b"ro=").split_once(b'=').1.is_some_and(Text::is_empty));
    }

    #[test]
    fn comparing() {
        let text = Text::new(b"StrictHost");
        assert!(text.is("StrictHost") && !text.is("Strict") && !text.is("StrictHostKey"));
        assert!(text.is_ignoring_case("stricthost"));
        assert!(text.starts_with("Strict") && !text.starts_with("StrictHostKey"));
        assert!(text.contains_ignoring_case("host") && !text.contains_ignoring_case("hosts"));
        assert!(!Text::new(b"").is_all(|_| true));
    }

    #[test]
    fn octal_numbers() {
        assert_eq!(Text::new(b"0").octal(), Some(0));
        assert_eq!(Text::new(b"01777").octal(), Some(0o1777));
        assert_eq!(Text::new(b"7777").octal(), Some(0o7777));
        for wrong in [&b""[..], b"10000", b"8", b"0x1", b"-1"] {
            assert_eq!(Text::new(wrong).octal(), None);
        }
    }

    #[test]
    fn path_components() {
        assert_eq!(Text::new(b"//var/./tmp/").components().count(), 2);
        assert_eq!(Text::new(b"/").components().count(), 0);
    }

    #[test]
    fn misleading_characters() {
        for text in ["a\u{202E}b", "a\u{A0}b", "a\u{200B}", "a\rb", "\u{1B}[0m", "\u{3000}"] {
            assert!(is_misleading(text.as_bytes()), "{text:?}");
        }
        for text in ["/a\tb", "ab\r", "\u{E9}\u{2014}", ""] {
            assert!(!is_misleading(text.as_bytes()), "{text:?}");
        }
    }
}
