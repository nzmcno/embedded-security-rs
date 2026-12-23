//! Lines, keywords and arguments, split as sshd does it.

/// Longest name that is compared or parsed. Algorithm names have at most 64
/// characters (RFC 4251 section 6), IP addresses fewer.
const SHORT_LEN: usize = 64;

/// One line of the text.
pub(crate) enum Line<'a> {
    /// Empty or a comment.
    Blank,
    /// sshd skips the line although it has content.
    Skipped,
    /// A keyword and what follows it, which can be empty.
    Setting(Word<'a>, &'a [u8]),
}

/// A keyword. It has two parts if a quotation mark stood inside it.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    head: &'a [u8],
    tail: &'a [u8],
}

impl Word<'_> {
    fn is_empty(&self) -> bool {
        self.head.is_empty() && self.tail.is_empty()
    }

    fn bytes(&self) -> impl Iterator<Item = u8> + '_ {
        self.head.iter().chain(self.tail).copied()
    }

    /// Compares with a name in lower case.
    pub fn is(&self, name: &str) -> bool {
        self.bytes().map(|byte| byte.to_ascii_lowercase()).eq(name.bytes())
    }
}

/// Lines with their numbers, counted from 1.
pub(crate) fn lines(text: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    text.split(|byte| *byte == b'\n').enumerate().map(|(index, line)| {
        let number = u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
        (number, line)
    })
}

const fn is_space(byte: &u8) -> bool {
    matches!(*byte, b' ' | b'\t' | b'\r')
}

fn skip_space(text: &[u8]) -> &[u8] {
    let end = text.iter().position(|byte| !is_space(byte)).unwrap_or(text.len());
    text.get(end..).unwrap_or_default()
}

fn trim_end(mut text: &[u8]) -> &[u8] {
    // A form feed counts as white space only here.
    while let [rest @ .., b' ' | b'\t' | b'\r' | 0x0C] = text {
        text = rest;
    }
    text
}

/// Splits a line, given without its line feed.
pub(crate) fn split_line(line: &[u8]) -> Line<'_> {
    // For sshd the line ends at a NUL byte.
    let line = line.split(|byte| *byte == 0).next().unwrap_or_default();
    let line = trim_end(skip_space(line));
    if line.is_empty() || line.starts_with(b"#") {
        return Line::Blank;
    }
    let Some((mut word, mut rest)) = split_word(line) else {
        return Line::Skipped;
    };
    if word.is_empty() {
        // The line starts with `=` or an empty pair of quotation marks.
        match split_word(rest) {
            Some(second) => (word, rest) = second,
            None => return Line::Skipped,
        }
    }
    let first = word.bytes().next();
    match first {
        None => Line::Skipped,
        // For example `=# comment`.
        Some(b'#') => Line::Blank,
        Some(_) => Line::Setting(word, rest),
    }
}

/// Splits off the first word. `None` if a quotation mark is not closed.
fn split_word(text: &[u8]) -> Option<(Word<'_>, &[u8])> {
    let end = text
        .iter()
        .position(|byte| is_space(byte) || matches!(*byte, b'"' | b'='))
        .unwrap_or(text.len());
    let (head, after) = text.split_at_checked(end)?;
    let Some((&delimiter, after)) = after.split_first() else {
        return Some((Word { head, tail: &[] }, &[]));
    };
    if delimiter == b'"' {
        let close = after.iter().position(|byte| *byte == b'"')?;
        let (tail, after) = after.split_at_checked(close)?;
        let after = after.get(1..).unwrap_or_default();
        return Some((Word { head, tail }, skip_space(after)));
    }
    let mut after = skip_space(after);
    if delimiter != b'=' {
        // One `=` with space around it.
        if let Some(value) = after.strip_prefix(b"=") {
            after = skip_space(value);
        }
    }
    Some((Word { head, tail: &[] }, after))
}

/// The arguments of a line, up to a comment.
#[derive(Clone)]
pub(crate) struct Tokens<'a> {
    rest: &'a [u8],
}

impl<'a> Tokens<'a> {
    pub const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    /// `false` if a quotation mark is not closed.
    pub fn are_closed(&self) -> bool {
        self.clone().all(|token| token.is_closed)
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        let start = self.rest.iter().position(|byte| !matches!(*byte, b' ' | b'\t'));
        let text = self.rest.get(start.unwrap_or(self.rest.len())..).unwrap_or_default();
        if text.is_empty() || text.starts_with(b"#") {
            self.rest = &[];
            return None;
        }
        let (end, is_closed) = token_end(text);
        let (raw, rest) = text.split_at_checked(end)?;
        self.rest = rest;
        Some(Token { raw, is_closed })
    }
}

/// A byte that a backslash makes literal.
const fn is_escaped(after_backslash: Option<&u8>, quote: Option<u8>) -> bool {
    match after_backslash {
        Some(b'\'' | b'"' | b'\\') => true,
        Some(b' ') => quote.is_none(),
        _ => false,
    }
}

/// Length of the first argument, and whether its quotation marks are closed.
fn token_end(text: &[u8]) -> (usize, bool) {
    let mut quote = None;
    let mut is_literal = false;
    for (index, &byte) in text.iter().enumerate() {
        if is_literal {
            is_literal = false;
            continue;
        }
        match (quote, byte) {
            (_, b'\\') => is_literal = is_escaped(text.get(index + 1), quote),
            (None, b' ' | b'\t') => return (index, true),
            (None, b'"' | b'\'') => quote = Some(byte),
            (Some(open), _) if open == byte => quote = None,
            _ => {}
        }
    }
    (text.len(), quote.is_none())
}

/// One argument.
#[derive(Clone, Copy)]
pub(crate) struct Token<'a> {
    raw: &'a [u8],
    is_closed: bool,
}

impl<'a> Token<'a> {
    /// The content without quotation marks and escapes.
    pub const fn bytes(&self) -> Bytes<'a> {
        Bytes {
            rest: self.raw,
            quote: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.bytes().next().is_none()
    }

    pub fn is(&self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    /// Compares with a text in lower case.
    pub fn is_ignoring_case(&self, text: &str) -> bool {
        self.bytes().map(|byte| byte.to_ascii_lowercase()).eq(text.bytes())
    }
}

/// The bytes of an argument.
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
    quote: Option<u8>,
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            let (&first, after) = self.rest.split_first()?;
            self.rest = after;
            if first == b'\\' {
                if is_escaped(after.first(), self.quote) {
                    let (&literal, after) = after.split_first()?;
                    self.rest = after;
                    return Some(literal);
                }
                return Some(first);
            }
            match self.quote {
                Some(quote) if quote == first => self.quote = None,
                None if matches!(first, b'"' | b'\'') => self.quote = Some(first),
                _ => return Some(first),
            }
        }
    }
}

/// The parts of an argument between commas. An empty argument has one empty part.
#[derive(Clone)]
pub(crate) struct Parts<'a> {
    bytes: Option<Bytes<'a>>,
}

impl<'a> Parts<'a> {
    pub const fn new(bytes: Bytes<'a>) -> Self {
        Self { bytes: Some(bytes) }
    }
}

impl Iterator for Parts<'_> {
    type Item = Short;

    fn next(&mut self) -> Option<Short> {
        let mut bytes = self.bytes.take()?;
        let mut part = Short::new();
        loop {
            match bytes.next() {
                None => return Some(part),
                Some(b',') => {
                    self.bytes = Some(bytes);
                    return Some(part);
                }
                Some(byte) => part.push(byte),
            }
        }
    }
}

/// A copy of a short piece of text.
pub(crate) struct Short {
    bytes: [u8; SHORT_LEN],
    len: usize,
    is_complete: bool,
}

impl Short {
    const fn new() -> Self {
        Self {
            bytes: [0; SHORT_LEN],
            len: 0,
            is_complete: true,
        }
    }

    /// Copies a whole argument.
    pub fn copy(bytes: Bytes<'_>) -> Self {
        let mut short = Self::new();
        for byte in bytes {
            short.push(byte);
        }
        short
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        } else {
            self.is_complete = false;
        }
    }

    /// `None` if the text is too long or not UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        if !self.is_complete {
            return None;
        }
        core::str::from_utf8(self.bytes.get(..self.len)?).ok()
    }
}

/// `true` if the line can look different from what is read: a control character
/// other than tab and a carriage return at the end, a Unicode line separator, or
/// a text direction character.
pub(crate) fn is_misleading(line: &[u8]) -> bool {
    let mut rest = line.strip_suffix(b"\r").unwrap_or(line);
    while let Some((first, after)) = rest.split_first() {
        let is_misleading = match *first {
            b'\t' => false,
            0..=0x1F | 0x7F => true,
            // U+0080 to U+009F
            0xC2 => matches!(after, [0x80..=0x9F, ..]),
            // U+061C
            0xD8 => matches!(after, [0x9C, ..]),
            // U+200E, U+200F, U+2028 to U+202E; U+2066 to U+2069
            0xE2 => matches!(
                after,
                [0x80, 0x8E | 0x8F | 0xA8..=0xAE, ..] | [0x81, 0xA6..=0xA9, ..]
            ),
            _ => false,
        };
        if is_misleading {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Keyword and arguments, or a word for the other cases.
    fn split(line: &str) -> Vec<String> {
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        match split_line(line.as_bytes()) {
            Line::Blank => std::vec!["blank".into()],
            Line::Skipped => std::vec!["skipped".into()],
            Line::Setting(word, rest) => {
                let tokens = Tokens::new(rest);
                assert!(tokens.are_closed(), "{line}");
                core::iter::once(text(word.bytes().collect()))
                    .chain(tokens.map(|token| text(token.bytes().collect())))
                    .collect()
            }
        }
    }

    #[test]
    fn keywords() {
        for line in [
            "Port 22",
            "  Port\t22  \r",
            "Port=22",
            "Port = 22",
            "Port =22",
            "\"Port\" 22",
            "=Port 22",
            "Po\"rt\" 22",
            "Port 22\x0C",
            "Port 22\0 and more",
        ] {
            assert_eq!(split(line), ["Port", "22"], "{line:?}");
        }
        assert_eq!(split("Port==22"), ["Port", "=22"]);
        assert_eq!(split("Port = =22"), ["Port", "=22"]);
        assert_eq!(split("\"Port\"=22"), ["Port", "=22"]);
        assert_eq!(split("Port"), ["Port"]);
        assert_eq!(split("Port # 22"), ["Port"]);
        for line in ["", " \t\r", "#Port 22", "  # Port 22", "#\"a", "=#a", "\0Port 22"] {
            assert_eq!(split(line), ["blank"], "{line:?}");
        }
        for line in ["\"Port 22", "Po\"rt 22", "==Port 22", "="] {
            assert_eq!(split(line), ["skipped"], "{line:?}");
        }
    }

    #[test]
    fn arguments() {
        assert_eq!(split("K a b\tc"), ["K", "a", "b", "c"]);
        assert_eq!(split("K a # b"), ["K", "a"]);
        assert_eq!(split("K a#b"), ["K", "a#b"]);
        assert_eq!(split("K \"a b\" 'c d'"), ["K", "a b", "c d"]);
        assert_eq!(split("K a\"b c\"d"), ["K", "ab cd"]);
        assert_eq!(split("K \"#a\" \"\""), ["K", "#a", ""]);
        assert_eq!(split("K a\\ b"), ["K", "a b"]);
        assert_eq!(split("K \"a\\ b\""), ["K", "a\\ b"]);
        assert_eq!(split("K \\\"a \\\\ \\n"), ["K", "\"a", "\\", "\\n"]);
        assert_eq!(split("K \"it's\""), ["K", "it's"]);
    }

    #[test]
    fn open_quotation_marks() {
        for rest in ["\"a", "'a", "a b\"", "a \"b\\\"", "\"a'"] {
            assert!(!Tokens::new(rest.as_bytes()).are_closed(), "{rest}");
        }
        // In a comment they do not matter.
        assert!(Tokens::new(b"a # it's").are_closed());
    }

    #[test]
    fn parts() {
        let parts = |text: &str| -> Vec<Option<String>> {
            let token = Tokens::new(text.as_bytes()).next().unwrap();
            Parts::new(token.bytes())
                .map(|part| part.as_str().map(String::from))
                .collect()
        };
        assert_eq!(parts("a,b"), [Some("a".into()), Some("b".into())]);
        assert_eq!(parts("a,"), [Some("a".into()), Some(String::new())]);
        assert_eq!(parts("\"\""), [Some(String::new())]);
        let longest = "x".repeat(SHORT_LEN);
        assert_eq!(parts(&longest), [Some(longest.clone())]);
        assert_eq!(parts(&(longest + "x,b")), [None, Some("b".into())]);
    }

    #[test]
    fn misleading_characters() {
        for line in [
            "a\rb", "a\x1b[2K", "a\0", "\x7f", "a\u{85}", "a\u{61C}", "\u{200E}", "\u{200F}",
            "\u{2028}", "\u{202E}", "\u{2066}", "\u{2069}",
        ] {
            assert!(is_misleading(line.as_bytes()), "{line:?}");
        }
        for line in [
            "", "a\tb", "a\r", "\u{A0}", "\u{61B}", "\u{200D}", "\u{2010}", "\u{2027}", "\u{202F}",
            "\u{2065}", "\u{206A}", "\u{E4}",
        ] {
            assert!(!is_misleading(line.as_bytes()), "{line:?}");
        }
    }
}
