//! Words of a UCI text, read through their quotes and escapes without a copy.
//!
//! No type here implements `Debug` or `Display`: the content may be a secret.

use core::iter::Take;
use core::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

enum Step {
    /// A byte of the content, and the bytes it takes in the text.
    Byte(u8, usize),
    /// Quotes or a continued line, and the state after them.
    Skip(usize, Quote),
    End,
}

/// The only place that knows quotes and escapes. Finding the end of a word and
/// reading its content both use it.
fn step(rest: &[u8], quote: Quote) -> Step {
    match (quote, rest) {
        (_, []) => Step::End,
        (Quote::None, [b'\'', ..]) => Step::Skip(1, Quote::Single),
        (Quote::None, [b'"', ..]) => Step::Skip(1, Quote::Double),
        (Quote::Single, [b'\'', ..]) | (Quote::Double, [b'"', ..]) => Step::Skip(1, Quote::None),
        (Quote::None | Quote::Double, [b'\\', b'\n', ..]) => Step::Skip(2, quote),
        (Quote::None | Quote::Double, [b'\\', byte, ..]) => Step::Byte(*byte, 2),
        (Quote::None | Quote::Double, [b'\\']) => Step::Skip(1, quote),
        (Quote::None, [byte, ..]) if is_blank(*byte) || matches!(*byte, b'\n' | b'#' | b';') => {
            Step::End
        }
        (_, [byte, ..]) => Step::Byte(*byte, 1),
    }
}

/// White space inside a line.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | 0x0B | 0x0C)
}

const fn is_space(byte: u8) -> bool {
    is_blank(byte) || byte == b'\n'
}

/// Content of a word, byte by byte.
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
    quote: Quote,
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            match step(self.rest, self.quote) {
                Step::Byte(byte, used) => {
                    self.rest = self.rest.get(used..).unwrap_or_default();
                    return Some(byte);
                }
                Step::Skip(used, quote) => {
                    self.rest = self.rest.get(used..).unwrap_or_default();
                    self.quote = quote;
                }
                Step::End => return None,
            }
        }
    }
}

/// A word, or a part of one.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    raw: &'a [u8],
    quote: Quote,
    /// Bytes of content, without quotes and escapes.
    len: usize,
}

/// Result of looking for the end of a word.
pub(crate) struct Scan<'a> {
    pub(crate) text: Text<'a>,
    /// Bytes that the word takes in the text.
    pub(crate) used: usize,
    /// The text ends inside quotes.
    pub(crate) open: bool,
    /// The content has a line end.
    pub(crate) multiline: bool,
}

impl<'a> Text<'a> {
    /// Reads the word at the start of `rest`.
    pub(crate) fn scan(rest: &'a [u8]) -> Scan<'a> {
        let mut used = 0usize;
        let mut len = 0usize;
        let mut quote = Quote::None;
        let mut multiline = false;
        loop {
            match step(rest.get(used..).unwrap_or_default(), quote) {
                Step::Byte(byte, taken) => {
                    multiline |= byte == b'\n';
                    used = used.saturating_add(taken);
                    len = len.saturating_add(1);
                }
                Step::Skip(taken, next) => {
                    used = used.saturating_add(taken);
                    quote = next;
                }
                Step::End => break,
            }
        }
        Scan {
            text: Self {
                raw: rest,
                quote: Quote::None,
                len,
            },
            used,
            open: quote != Quote::None,
            multiline,
        }
    }

    pub(crate) fn bytes(self) -> Take<Bytes<'a>> {
        Bytes {
            rest: self.raw,
            quote: self.quote,
        }
        .take(self.len)
    }

    pub(crate) const fn len(self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.len == 0
    }

    pub(crate) fn is(self, other: &str) -> bool {
        self.len == other.len() && self.bytes().eq(other.bytes())
    }

    pub(crate) fn is_ignoring_case(self, other: &str) -> bool {
        self.len == other.len() && self.abbreviates(other)
    }

    pub(crate) fn same(self, other: Text<'_>) -> bool {
        self.len == other.len && self.bytes().eq(other.bytes())
    }

    pub(crate) fn same_ignoring_case(self, other: Text<'_>) -> bool {
        self.len == other.len
            && self
                .bytes()
                .zip(other.bytes())
                .all(|(a, b)| a.eq_ignore_ascii_case(&b))
    }

    /// Whether this is the beginning of `word`, in any letter case.
    pub(crate) fn abbreviates(self, word: &str) -> bool {
        self.len <= word.len()
            && self
                .bytes()
                .zip(word.bytes())
                .all(|(a, b)| a.eq_ignore_ascii_case(&b))
    }

    pub(crate) fn starts_with(self, prefix: &str) -> bool {
        self.bytes().take(prefix.len()).eq(prefix.bytes())
    }

    /// Whether `word` occurs anywhere, in any letter case.
    pub(crate) fn mentions(self, word: &str) -> bool {
        let mut tail = self.bytes();
        (0..self.len).any(|_| {
            let mut here = tail.clone();
            let found = word
                .bytes()
                .all(|a| here.next().is_some_and(|b| a.eq_ignore_ascii_case(&b)));
            tail.next();
            found
        })
    }

    pub(crate) fn contains(self, byte: u8) -> bool {
        self.bytes().any(|other| other == byte)
    }

    /// The non-empty parts between separators.
    pub(crate) fn split(self, is_separator: fn(u8) -> bool) -> Parts<'a> {
        Parts {
            bytes: Bytes {
                rest: self.raw,
                quote: self.quote,
            },
            left: self.len,
            is_separator,
        }
    }

    /// The parts between white space.
    pub(crate) fn words(self) -> Parts<'a> {
        self.split(is_space)
    }

    fn skip(self, count: usize) -> Self {
        let mut bytes = Bytes {
            rest: self.raw,
            quote: self.quote,
        };
        for _ in 0..count.min(self.len) {
            bytes.next();
        }
        Self {
            raw: bytes.rest,
            quote: bytes.quote,
            len: self.len.saturating_sub(count),
        }
    }

    /// What is before and after the last `byte`.
    pub(crate) fn split_last(self, byte: u8) -> Option<(Self, Self)> {
        let (index, _) = (0usize..)
            .zip(self.bytes())
            .filter(|(_, other)| *other == byte)
            .last()?;
        let before = Self { len: index, ..self };
        Some((before, self.skip(index.saturating_add(1))))
    }

    fn trim(self) -> Self {
        let leading = self.bytes().take_while(|byte| is_space(*byte)).count();
        let text = self.skip(leading);
        let len = text
            .bytes()
            .zip(1usize..)
            .filter(|(byte, _)| !is_space(*byte))
            .last()
            .map_or(0, |(_, end)| end);
        Self { len, ..text }
    }

    /// Splits off the `!` that firewall4 reads as "not".
    pub(crate) fn inverted(self) -> (bool, Self) {
        let text = self.trim();
        if text.bytes().next() == Some(b'!') {
            (true, text.skip(1).trim())
        } else {
            (false, text)
        }
    }

    /// A decimal number of one to five digits.
    pub(crate) fn number(self) -> Option<u32> {
        if !(1..=5).contains(&self.len) {
            return None;
        }
        self.bytes().try_fold(0u32, |number, byte| {
            let digit = char::from(byte).to_digit(10)?;
            number.checked_mul(10)?.checked_add(digit)
        })
    }

    pub(crate) fn address(self) -> Option<IpAddr> {
        // The longest form: IPv6 with an IPv4 address at its end.
        let mut buffer = [0u8; 45];
        let target = buffer.get_mut(..self.len)?;
        for (slot, byte) in target.iter_mut().zip(self.bytes()) {
            *slot = byte;
        }
        core::str::from_utf8(target).ok()?.parse().ok()
    }
}

/// Iterator of [`Text::split`].
pub(crate) struct Parts<'a> {
    bytes: Bytes<'a>,
    left: usize,
    is_separator: fn(u8) -> bool,
}

impl Parts<'_> {
    fn pull(&mut self) -> Option<u8> {
        self.left = self.left.checked_sub(1)?;
        self.bytes.next()
    }
}

impl<'a> Iterator for Parts<'a> {
    type Item = Text<'a>;

    fn next(&mut self) -> Option<Text<'a>> {
        loop {
            let start = self.bytes.clone();
            let first = self.pull()?;
            if (self.is_separator)(first) {
                continue;
            }
            let mut len = 1usize;
            while let Some(byte) = self.pull() {
                if (self.is_separator)(byte) {
                    break;
                }
                len = len.saturating_add(1);
            }
            return Some(Text {
                raw: start.rest,
                quote: start.quote,
                len,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn content(text: Text<'_>) -> String {
        String::from_utf8(text.bytes().collect()).unwrap()
    }

    #[test]
    fn quotes_and_escapes() {
        // Text, content, bytes used.
        for (raw, expected, used) in [
            ("abc def", "abc", 3),
            ("'a b' c", "a b", 5),
            ("\"a b\"", "a b", 5),
            ("a'b'\"c\"d x", "abcd", 8),
            (r"'a\b'", r"a\b", 5),
            (r#""a\"b""#, "a\"b", 6),
            (r"a\ b c", "a b", 4),
            ("a#b", "a", 1),
            ("a;b", "a", 1),
            ("'a#;b'", "a#;b", 6),
            ("ab\\\ncd", "abcd", 6),
            ("''", "", 2),
            ("", "", 0),
        ] {
            let scan = Text::scan(raw.as_bytes());
            assert_eq!(content(scan.text), expected, "{raw}");
            assert_eq!(scan.used, used, "{raw}");
            assert_eq!(scan.text.len(), expected.len(), "{raw}");
            assert!(!scan.open && !scan.multiline, "{raw}");
        }
    }

    #[test]
    fn unusual_ends() {
        let scan = Text::scan(b"'abc");
        assert!(scan.open);
        assert_eq!(scan.used, 4);
        let scan = Text::scan(b"'a\nb' c");
        assert!(scan.multiline && !scan.open);
        assert_eq!(content(scan.text), "a\nb");
        let scan = Text::scan(b"a\\");
        assert_eq!((scan.used, scan.text.len()), (2, 1));
    }

    #[test]
    fn comparisons() {
        let text = Text::scan(b"'Acc'").text;
        assert!(text.is("Acc") && !text.is("acc") && !text.is("Accept"));
        assert!(text.abbreviates("accept") && text.is_ignoring_case("ACC"));
        assert!(!text.is_ignoring_case("accept"));
        assert!(text.same(Text::scan(b"Acc").text));
        assert!(!text.same(Text::scan(b"acc").text));
        assert!(text.same_ignoring_case(Text::scan(b"acc").text));
        assert!(text.starts_with("Ac") && text.starts_with("Acc"));
        assert!(!text.starts_with("ac") && !text.starts_with("Accept"));
        assert!(text.mentions("CC") && !text.mentions("ccc"));
        assert!(text.contains(b'A') && !text.contains(b'a'));
        assert!(Text::scan(b"").text.abbreviates("accept"));
    }

    #[test]
    fn parts() {
        let text = Text::scan(b"'  a  \"b\" c '").text;
        let words: Vec<String> = text.words().map(content).collect();
        assert_eq!(words, ["a", "\"b\"", "c"]);
        let text = Text::scan(b"psk2+'ccmp+'+tkip").text;
        let words: Vec<String> = text.split(|byte| byte == b'+').map(content).collect();
        assert_eq!(words, ["psk2", "ccmp", "tkip"]);
        assert_eq!(Text::scan(b"'  '").text.words().count(), 0);
        let (before, after) = Text::scan(b"'[::1]':80").text.split_last(b':').unwrap();
        assert_eq!((content(before), content(after)), ("[::1]".into(), "80".into()));
        assert!(Text::scan(b"80").text.split_last(b':').is_none());
    }

    #[test]
    fn inversion() {
        let (inverted, text) = Text::scan(b"' ! tcp '").text.inverted();
        assert!(inverted);
        assert_eq!(content(text), "tcp");
        let (inverted, text) = Text::scan(b"tcp").text.inverted();
        assert!(!inverted);
        assert_eq!(content(text), "tcp");
        assert!(Text::scan(b"'! '").text.inverted().1.is_empty());
    }

    #[test]
    fn numbers_and_addresses() {
        let number = |raw: &'static str| Text::scan(raw.as_bytes()).text.number();
        assert_eq!(number("0"), Some(0));
        assert_eq!(number("99999"), Some(99_999));
        assert_eq!(number("100000"), None);
        assert_eq!(number("+1"), None);
        assert_eq!(number("''"), None);
        let address = |raw: &'static str| Text::scan(raw.as_bytes()).text.address();
        assert_eq!(address("192.0.2.1"), Some(IpAddr::from([192, 0, 2, 1])));
        assert!(address("2001:db8::1").is_some());
        assert_eq!(address("lan"), None);
        // One byte longer than the buffer.
        assert_eq!(address("1234567890123456789012345678901234567890123456"), None);
    }
}
