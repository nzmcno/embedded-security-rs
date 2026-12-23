//! Lines and values, read through quotes and escapes without a copy.
//!
//! No type here implements `Debug` or `Display`: the content may name machines and
//! people.

use core::net::IpAddr;

/// Longest text of an IP address: six groups of IPv6 and a dotted IPv4 address.
const MAX_ADDRESS: usize = 45;

/// White space inside a line.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | 0x0B | 0x0C)
}

/// Removes white space at both ends.
fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

struct Step {
    /// A byte of the content. `None` for a quote.
    byte: Option<u8>,
    /// Bytes that it takes in the text.
    used: usize,
    /// Whether the text after it is quoted.
    quoted: bool,
}

/// The only place that knows quotes and escapes.
fn step(rest: &[u8], quoted: bool) -> Option<Step> {
    let (byte, used, quoted) = match rest {
        [] => return None,
        [b'"', ..] => (None, 1, !quoted),
        [b'\\', escape, ..] if quoted => match escape {
            b'\\' | b'"' => (Some(*escape), 2, true),
            b't' => (Some(b'\t'), 2, true),
            b'e' => (Some(0x1B), 2, true),
            b'b' => (Some(0x08), 2, true),
            b'r' => (Some(b'\r'), 2, true),
            b'n' => (Some(b'\n'), 2, true),
            _ => (Some(b'\\'), 1, true),
        },
        [byte, ..] => (Some(*byte), 1, quoted),
    };
    Some(Step { byte, used, quoted })
}

/// A value or a part of one.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    raw: &'a [u8],
    /// The text before it opened a quote.
    quoted: bool,
}

/// Content of a word, byte by byte.
#[derive(Clone)]
pub(crate) struct Bytes<'a>(Word<'a>);

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            if let Some(byte) = self.0.advance()? {
                return Some(byte);
            }
        }
    }
}

impl<'a> Word<'a> {
    pub(crate) const EMPTY: Self = Self {
        raw: &[],
        quoted: false,
    };

    pub(crate) fn new(raw: &'a [u8]) -> Self {
        Self::part(raw, false)
    }

    fn part(raw: &'a [u8], quoted: bool) -> Self {
        Self {
            raw: trim(raw),
            quoted,
        }
    }

    /// Goes one step on. `None` at the end, `Some(None)` for a quote.
    fn advance(&mut self) -> Option<Option<u8>> {
        let step = step(self.raw, self.quoted)?;
        self.raw = self.raw.get(step.used..).unwrap_or_default();
        self.quoted = step.quoted;
        Some(step.byte)
    }

    pub(crate) const fn bytes(self) -> Bytes<'a> {
        Bytes(self)
    }

    pub(crate) fn is_empty(self) -> bool {
        self.bytes().next().is_none()
    }

    pub(crate) fn is(self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    pub(crate) fn starts_with(self, prefix: &str) -> bool {
        self.strip_prefix(prefix).is_some()
    }

    pub(crate) fn strip_prefix(self, prefix: &str) -> Option<Self> {
        let mut bytes = self.bytes();
        for expected in prefix.bytes() {
            if bytes.next() != Some(expected) {
                return None;
            }
        }
        Some(bytes.0)
    }

    /// Splits at `separator`. A quoted comma, colon or `#` does not separate.
    pub(crate) const fn split(self, separator: u8) -> Split<'a> {
        Split {
            rest: Some(self),
            separator,
        }
    }

    /// The part before the first `separator`, and what follows it.
    pub(crate) fn cut(self, separator: u8) -> (Self, Option<Self>) {
        let mut parts = self.split(separator);
        let first = parts.next().unwrap_or(Self::EMPTY);
        (first, parts.rest)
    }

    /// Reads a decimal number.
    pub(crate) fn number(self) -> Option<u32> {
        let mut number = None;
        for byte in self.bytes() {
            let digit = u32::from(byte.checked_sub(b'0').filter(|digit| *digit < 10)?);
            number = Some(number.unwrap_or(0_u32).checked_mul(10)?.checked_add(digit)?);
        }
        number
    }

    /// Reads an IP address, with or without square brackets. IPv4 written as IPv6
    /// counts as IPv4.
    pub(crate) fn address(self) -> Option<IpAddr> {
        let mut buffer = [0_u8; MAX_ADDRESS + 2];
        let mut len = 0_usize;
        for byte in self.bytes() {
            *buffer.get_mut(len)? = byte;
            len += 1;
        }
        let text = buffer.get(..len)?;
        let text = match text {
            [b'[', inner @ .., b']'] => inner,
            _ => text,
        };
        let address: IpAddr = core::str::from_utf8(text).ok()?.parse().ok()?;
        Some(address.to_canonical())
    }
}

/// The parts of a word.
pub(crate) struct Split<'a> {
    rest: Option<Word<'a>>,
    separator: u8,
}

impl<'a> Iterator for Split<'a> {
    type Item = Word<'a>;

    fn next(&mut self) -> Option<Word<'a>> {
        let whole = self.rest?;
        let quotable = matches!(self.separator, b',' | b':' | b'#');
        let mut quoted = whole.quoted;
        let mut end = 0_usize;
        while let Some(step) = step(whole.raw.get(end..).unwrap_or_default(), quoted) {
            let after = end.saturating_add(step.used);
            if step.byte == Some(self.separator) && step.used == 1 && !(quoted && quotable) {
                let rest = whole.raw.get(after..).unwrap_or_default();
                self.rest = Some(Word::part(rest, quoted));
                let part = whole.raw.get(..end).unwrap_or_default();
                return Some(Word::part(part, whole.quoted));
            }
            end = after;
            quoted = step.quoted;
        }
        self.rest = None;
        Some(whole)
    }
}

/// A line that is neither empty nor a comment.
pub(crate) struct Line<'a> {
    pub(crate) name: &'a [u8],
    /// `None` without `=`.
    pub(crate) value: Option<Word<'a>>,
    pub(crate) open_quote: bool,
    pub(crate) unknown_escape: bool,
}

impl<'a> Line<'a> {
    pub(crate) fn parse(raw: &'a [u8]) -> Option<Self> {
        let mut end = 0_usize;
        let mut quoted = false;
        let mut after_blank = true;
        let mut equals = None;
        let mut unknown_escape = false;
        while let Some(step) = step(raw.get(end..).unwrap_or_default(), quoted) {
            if !quoted && step.byte == Some(b'#') && after_blank {
                break;
            }
            if !quoted && step.byte == Some(b'=') && equals.is_none() {
                equals = Some(end);
            }
            unknown_escape |= quoted && step.byte == Some(b'\\') && step.used == 1;
            after_blank = step.byte.is_some_and(is_blank);
            end = end.saturating_add(step.used);
            quoted = step.quoted;
        }
        let text = raw.get(..end).unwrap_or_default();
        if trim(text).is_empty() {
            return None;
        }
        let (name, value) = match equals {
            Some(at) => (
                text.get(..at).unwrap_or_default(),
                Some(text.get(at.saturating_add(1)..).unwrap_or_default()),
            ),
            None => (text, None),
        };
        Some(Self {
            name: trim(name),
            value: value.map(Word::new),
            open_quote: quoted,
            unknown_escape,
        })
    }
}

/// Whether the text is UTF-16, by its byte order mark or by a NUL byte next to the
/// first character.
pub(crate) const fn is_utf16(text: &[u8]) -> bool {
    match text {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => true,
        [0, second, ..] => *second != 0,
        [first, 0, ..] => *first != 0,
        _ => false,
    }
}

/// Whether the line has characters that an editor hides or that change the order
/// of the text around them.
pub(crate) fn is_misleading(line: &[u8]) -> bool {
    let mut rest = line.strip_suffix(b"\r").unwrap_or(line);
    while let [_, tail @ ..] = rest {
        if matches!(
            rest,
            [0x01..=0x08 | 0x0A..=0x1F | 0x7F, ..]
                | [0xC2, 0x80..=0x9F, ..]
                | [0xD8, 0x9C, ..]
                | [0xE2, 0x80, 0x8B..=0x8F | 0xA8..=0xAE, ..]
                | [0xE2, 0x81, 0xA0..=0xA9, ..]
                | [0xEF, 0xBB, 0xBF, ..]
        ) {
            return true;
        }
        rest = tail;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn content(word: Word<'_>) -> String {
        String::from_utf8(word.bytes().collect()).expect("the tests use UTF-8")
    }

    fn parts(text: &str, separator: u8) -> Vec<String> {
        Word::new(text.as_bytes()).split(separator).map(content).collect()
    }

    /// Name and value of a line.
    fn line(text: &str) -> Option<(String, Option<String>)> {
        let line = Line::parse(text.as_bytes())?;
        let name = String::from_utf8(line.name.to_vec()).expect("the tests use UTF-8");
        Some((name, line.value.map(content)))
    }

    #[test]
    fn lines() {
        for nothing in ["", "  \t", "# a", "  # interface=a", "#"] {
            assert!(line(nothing).is_none(), "{nothing:?}");
        }
        for (text, name, value) in [
            ("dnssec", "dnssec", None),
            ("  dnssec \r", "dnssec", None),
            ("port=0", "port", Some("0")),
            ("port = 0 # off", "port", Some("0")),
            ("port=0#1", "port", Some("0#1")),
            ("port=", "port", Some("")),
            ("port=#", "port", Some("#")),
            ("port= #0", "port", Some("")),
            ("a=\"b # c\" # d", "a", Some("b # c")),
            ("a=b=c", "a", Some("b=c")),
            ("interface eth0", "interface eth0", None),
        ] {
            let expected = Some((String::from(name), value.map(String::from)));
            assert_eq!(line(text), expected, "{text:?}");
        }
    }

    #[test]
    fn quotes_and_escapes() {
        let word = |text: &str| content(Word::new(text.as_bytes()));
        assert_eq!(word(r#""a\\\"\tb""#), "a\\\"\tb");
        assert_eq!(word(r#"a\tb"#), r"a\tb");
        assert_eq!(word(r#"br"-lan""#), "br-lan");
        assert_eq!(word(r#""a\qb""#), r"a\qb");
        let line = |text: &'static str| {
            let line = Line::parse(text.as_bytes()).expect("not empty");
            (line.open_quote, line.unknown_escape)
        };
        assert_eq!(line(r#"a="b\n""#), (false, false));
        assert_eq!(line(r#"a="b"#), (true, false));
        assert_eq!(line(r#"a="b\q""#), (false, true));
        assert_eq!(line(r"a=b\q"), (false, false));
        assert_eq!(line(r#"a="b\""#), (true, false));
    }

    #[test]
    fn splitting() {
        assert_eq!(parts("a , b,,c", b','), ["a", "b", "", "c"]);
        assert_eq!(parts("", b','), [""]);
        assert_eq!(parts("a,", b','), ["a", ""]);
        assert_eq!(parts("\"a,b\",c", b','), ["a,b", "c"]);
        assert_eq!(parts("\"/a/b\"", b'/'), ["", "a", "b"]);
        let (first, rest) = Word::new(b"192.0.2.1#53").cut(b'#');
        assert!(first.is("192.0.2.1") && rest.is_some_and(|rest| rest.is("53")));
        assert!(Word::new(b"a").cut(b'#').1.is_none());
        let rest = Word::new(b"\"tag:x\"").strip_prefix("tag:");
        assert!(rest.is_some_and(|rest| rest.is("x")));
        assert!(!Word::new(b"tag").starts_with("tag:"));
    }

    #[test]
    fn numbers() {
        for (text, number) in [
            ("0", Some(0)),
            ("00", Some(0)),
            ("4294967295", Some(u32::MAX)),
            ("4294967296", None),
            ("", None),
            ("-1", None),
            ("0x0", None),
            ("1 2", None),
        ] {
            assert_eq!(Word::new(text.as_bytes()).number(), number, "{text:?}");
        }
    }

    #[test]
    fn addresses() {
        let address = |text: &str| Word::new(text.as_bytes()).address();
        let parsed = |text: &str| Some(text.parse::<IpAddr>().expect("valid"));
        assert_eq!(address("192.0.2.1"), parsed("192.0.2.1"));
        assert_eq!(address("[2001:db8::1]"), parsed("2001:db8::1"));
        assert_eq!(address("2001:db8::1"), parsed("2001:db8::1"));
        assert_eq!(address("::ffff:192.0.2.1"), parsed("192.0.2.1"));
        let longest = "0000:0000:0000:0000:0000:ffff:255.255.255.255";
        assert_eq!(longest.len(), MAX_ADDRESS);
        assert_eq!(address(longest), parsed("255.255.255.255"));
        for bad in ["", "[]", "192.0.2", "eth0", "[2001:db8::1", "192.0.2.1#53"] {
            assert_eq!(address(bad), None, "{bad:?}");
        }
        assert_eq!(address(&"1".repeat(100)), None);
    }

    #[test]
    fn encodings() {
        assert!(is_utf16(b"\xFF\xFEa\0") && is_utf16(b"a\0b\0") && is_utf16(b"\0a"));
        assert!(!is_utf16(b"") && !is_utf16(b"a") && !is_utf16(b"ab\0") && !is_utf16(b"\0\0"));
        for good in ["", "a\tb", "a\r", "caf\u{E9}", "\u{2010}"] {
            assert!(!is_misleading(good.as_bytes()), "{good:?}");
        }
        for bad in ["a\rb", "\u{1B}", "\u{7F}", "\u{85}", "\u{202E}", "\u{2066}", "a\u{200B}"] {
            assert!(is_misleading(bad.as_bytes()), "{bad:?}");
        }
    }
}
