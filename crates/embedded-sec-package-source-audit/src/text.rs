//! Lines, words, and what a text looks like.

/// How a line ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    LineFeed,
    /// Carriage return and line feed.
    Both,
    /// A carriage return alone.
    CarriageReturn,
    Nul,
    Text,
}

/// Text up to a line break, NUL byte or single carriage return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Line<'a> {
    pub(crate) bytes: &'a [u8],
    /// Counted from 1. Only line feeds count.
    pub(crate) number: u32,
    pub(crate) end: End,
}

impl Line<'_> {
    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.iter().all(|byte| is_blank(*byte))
    }

    pub(crate) fn is_comment(&self) -> bool {
        self.bytes.starts_with(b"#")
    }
}

/// The lines of a text. NUL bytes and single carriage returns end a line, so that a
/// comment cannot hide what stands behind them.
#[derive(Debug, Clone)]
pub(crate) struct Lines<'a> {
    rest: &'a [u8],
    number: u32,
}

impl<'a> Lines<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            number: 1,
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let length = self
            .rest
            .iter()
            .position(|byte| is_break(*byte))
            .unwrap_or(self.rest.len());
        let (bytes, tail) = self.rest.split_at_checked(length).unwrap_or_default();
        let (end, skipped) = match tail {
            [] => (End::Text, 0),
            [b'\n', ..] => (End::LineFeed, 1),
            [b'\r', b'\n', ..] => (End::Both, 2),
            [b'\r', ..] => (End::CarriageReturn, 1),
            [_, ..] => (End::Nul, 1),
        };
        let number = self.number;
        if matches!(end, End::LineFeed | End::Both) {
            self.number = self.number.saturating_add(1);
        }
        self.rest = tail.get(skipped..).unwrap_or_default();
        Some(Line { bytes, number, end })
    }
}

/// Whether a line ends at this byte.
pub(crate) const fn is_break(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r' | 0)
}

pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | 0x0B | 0x0C)
}

pub(crate) fn trim_start(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    text
}

pub(crate) fn trim(text: &[u8]) -> &[u8] {
    let mut text = trim_start(text);
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// Divides at the first byte of this kind, which belongs to neither part.
pub(crate) fn split_once(text: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|byte| *byte == separator)?;
    Some((text.get(..at)?, text.get(at.saturating_add(1)..)?))
}

/// The first word, and the rest without blanks at its ends.
pub(crate) fn split_word(text: &[u8]) -> (&[u8], &[u8]) {
    let text = trim(text);
    let end = text
        .iter()
        .position(|byte| is_blank(*byte))
        .unwrap_or(text.len());
    let (word, rest) = text.split_at_checked(end).unwrap_or_default();
    (word, trim(rest))
}

pub(crate) fn words(text: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    text.split(|byte| is_blank(*byte))
        .filter(|word| !word.is_empty())
}

/// The text without quotation marks around it.
pub(crate) fn unquote(text: &[u8]) -> &[u8] {
    match text {
        [b'"', inner @ .., b'"'] | [b'\'', inner @ .., b'\''] => inner,
        _ => text,
    }
}

pub(crate) fn contains(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len().max(1))
        .any(|window| window.eq_ignore_ascii_case(part))
}

/// Whether the text begins like UTF-16, with a byte order mark or without.
pub(crate) fn is_utf16(text: &[u8]) -> bool {
    match text {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => true,
        [first, second, third, fourth, ..] => {
            let is_nul = [first, second, third, fourth].map(|byte| *byte == 0);
            is_nul == [true, false, true, false] || is_nul == [false, true, false, true]
        }
        _ => false,
    }
}

/// Whether the text can look different from what is read: control characters,
/// unusual blanks, invisible characters, text direction, or no valid UTF-8.
pub(crate) fn is_misleading(text: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(text) else {
        return true;
    };
    text.chars().any(|character| match character {
        ' ' | '\t' => false,
        '\u{AD}'
        | '\u{61C}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2069}'
        | '\u{FEFF}' => true,
        _ => character.is_control() || character.is_whitespace(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn lines_and_numbers() {
        let found: Vec<_> = Lines::new(b"a\r\nb\rc\0d\n\ne")
            .map(|line| (line.bytes, line.number, line.end))
            .collect();
        let expected: [(&[u8], u32, End); 6] = [
            (b"a", 1, End::Both),
            (b"b", 2, End::CarriageReturn),
            (b"c", 2, End::Nul),
            (b"d", 2, End::LineFeed),
            (b"", 3, End::LineFeed),
            (b"e", 4, End::Text),
        ];
        assert_eq!(found, expected);
        assert_eq!(Lines::new(b"").count(), 0);
    }

    #[test]
    fn parts_of_a_line() {
        assert_eq!(trim(b" \ta b\t "), b"a b");
        assert_eq!(trim(b"  "), b"");
        assert_eq!(split_word(b"  a  b c "), (&b"a"[..], &b"b c"[..]));
        assert_eq!(split_word(b"a"), (&b"a"[..], &b""[..]));
        assert_eq!(split_word(b""), (&b""[..], &b""[..]));
        assert_eq!(split_once(b"a=b=c", b'='), Some((&b"a"[..], &b"b=c"[..])));
        assert_eq!(split_once(b"a=", b'='), Some((&b"a"[..], &b""[..])));
        assert_eq!(split_once(b"a", b'='), None);
        assert_eq!(words(b" a\t b ").count(), 2);
    }

    #[test]
    fn quotation_marks() {
        assert_eq!(unquote(b"\"a b\""), b"a b");
        assert_eq!(unquote(b"'a'"), b"a");
        assert_eq!(unquote(b"\"a"), b"\"a");
        assert_eq!(unquote(b"\""), b"\"");
        assert_eq!(unquote(b"\"\""), b"");
    }

    #[test]
    fn parts_in_any_case() {
        assert!(contains(b"a://b", b"://"));
        assert!(contains(b"xMd5Sum", b"md5"));
        assert!(!contains(b"a", b"ab"));
        assert!(!contains(b"", b"a"));
    }

    #[test]
    fn encodings() {
        assert!(is_utf16(b"\xFF\xFEd\0"));
        assert!(is_utf16(b"d\0e\0"));
        assert!(!is_utf16(b"deb "));
        assert!(!is_utf16(b""));
        for text in ["\u{FEFF}a", "a\u{A0}b", "\u{202E}", "a\u{200B}", "\x1b"] {
            assert!(is_misleading(text.as_bytes()), "{text:?}");
        }
        assert!(is_misleading(b"\xFF"));
        assert!(!is_misleading("a\t b \u{E4}".as_bytes()));
    }
}
