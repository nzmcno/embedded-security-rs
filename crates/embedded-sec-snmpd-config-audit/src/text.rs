//! Lines, sections and words, split as snmpd does it.

/// Longest text that is copied to be parsed as an address or OID.
const SHORT_LEN: usize = 96;

/// Which keywords a line can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    /// `[snmpd]`, the normal one of the file. `[agentx]` is treated the same.
    Agent,
    /// `[snmp]`, settings of the library.
    Library,
}

/// What a line contains.
pub(crate) enum Content<'a> {
    /// Nothing, a comment, or a change of the section.
    Blank,
    /// A section that snmpd does not know. It skips the line.
    Refused,
    /// A keyword and what follows it, which can be empty.
    Setting(Setting<'a>),
}

pub(crate) struct Setting<'a> {
    pub section: Section,
    /// The section stands on the same line and applies to it only.
    pub has_own_section: bool,
    pub keyword: Word<'a>,
    pub rest: &'a [u8],
}

/// One line of the text.
pub(crate) struct Line<'a> {
    /// Counted from 1.
    pub number: u32,
    pub raw: &'a [u8],
    pub content: Content<'a>,
}

/// Goes through the lines and keeps the section.
pub(crate) struct Lines<'a> {
    rest: Option<&'a [u8]>,
    number: u32,
    section: Section,
}

impl<'a> Lines<'a> {
    pub const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: Some(text),
            number: 0,
            section: Section::Agent,
        }
    }

    fn read(&mut self, raw: &'a [u8]) -> Content<'a> {
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        let mut words = Words::new(trim_end(raw.get(..end).unwrap_or_default()));
        let Some(first) = words.next() else {
            return Content::Blank;
        };
        if !first.starts_with("[") {
            return Content::Setting(Setting {
                section: self.section,
                has_own_section: false,
                keyword: first,
                rest: words.rest,
            });
        }
        let section = if first.is("[snmpd]") || first.is("[agentx]") {
            Section::Agent
        } else if first.is("[snmp]") {
            Section::Library
        } else {
            return Content::Refused;
        };
        match words.next() {
            Some(keyword) => Content::Setting(Setting {
                section,
                has_own_section: true,
                keyword,
                rest: words.rest,
            }),
            None => {
                self.section = section;
                Content::Blank
            }
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        let text = self.rest.take()?;
        let end = text.iter().position(|byte| *byte == b'\n').unwrap_or(text.len());
        let (raw, after) = text.split_at_checked(end)?;
        self.rest = after.get(1..);
        self.number = self.number.saturating_add(1);
        let content = self.read(raw);
        Some(Line {
            number: self.number,
            raw,
            content,
        })
    }
}

const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

fn trim_end(mut text: &[u8]) -> &[u8] {
    while let [rest @ .., last] = text {
        if !is_space(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// The start of the next word. A `#` there ends the line.
fn skip_to_word(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|byte| !is_space(*byte)).unwrap_or(text.len());
    match text.get(start..) {
        Some(word) if !word.starts_with(b"#") => word,
        _ => &[],
    }
}

/// The words of a line, with quotation marks, escapes and comments.
#[derive(Clone)]
pub(crate) struct Words<'a> {
    /// What is left. It starts with a word or is empty.
    pub rest: &'a [u8],
}

impl<'a> Words<'a> {
    pub fn new(text: &'a [u8]) -> Self {
        Self {
            rest: skip_to_word(text),
        }
    }

    pub const fn is_finished(&self) -> bool {
        self.rest.is_empty()
    }
}

impl<'a> Iterator for Words<'a> {
    type Item = Word<'a>;

    fn next(&mut self) -> Option<Word<'a>> {
        let (&first, after) = self.rest.split_first()?;
        // A quotation mark inside a word is an ordinary character.
        let quote = matches!(first, b'"' | b'\'').then_some(first);
        let text = if quote.is_some() { after } else { self.rest };
        let mut end = 0;
        while let Some(&byte) = text.get(end) {
            if quote.map_or(is_space(byte), |quote| quote == byte) {
                break;
            }
            // A backslash takes the next byte with it, if there is one.
            let has_escape = byte == b'\\' && end + 1 < text.len();
            end += if has_escape { 2 } else { 1 };
        }
        let (raw, after) = text.split_at_checked(end)?;
        let is_open = quote.is_some() && after.is_empty();
        let after = if quote.is_some() { after.get(1..).unwrap_or_default() } else { after };
        self.rest = skip_to_word(after);
        Some(Word {
            raw,
            has_escapes: true,
            is_open,
        })
    }
}

/// The words of a line whose handler splits at blanks and nothing else.
#[derive(Clone)]
pub(crate) struct Fields<'a> {
    pub rest: &'a [u8],
}

impl<'a> Iterator for Fields<'a> {
    type Item = Word<'a>;

    fn next(&mut self) -> Option<Word<'a>> {
        let is_blank = |byte: &u8| matches!(*byte, b' ' | b'\t');
        let start = self.rest.iter().position(|byte| !is_blank(byte))?;
        let text = self.rest.get(start..)?;
        let end = text.iter().position(is_blank).unwrap_or(text.len());
        let (raw, after) = text.split_at_checked(end)?;
        self.rest = after;
        Some(Word {
            raw,
            has_escapes: false,
            is_open: false,
        })
    }
}

/// One word. It has no `Debug`, since it can be a secret.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    raw: &'a [u8],
    has_escapes: bool,
    /// The quotation mark at its start is not closed.
    pub is_open: bool,
}

impl<'a> Word<'a> {
    /// A word that does not come from the text.
    pub const fn plain(text: &'a str) -> Self {
        Self {
            raw: text.as_bytes(),
            has_escapes: false,
            is_open: false,
        }
    }

    /// The content without quotation marks and escapes.
    pub const fn bytes(&self) -> Bytes<'a> {
        Bytes {
            rest: self.raw,
            has_escapes: self.has_escapes,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    pub fn is_longer_than(&self, len: usize) -> bool {
        self.bytes().nth(len).is_some()
    }

    pub fn is(&self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    pub fn same_as(&self, other: &Word<'_>) -> bool {
        self.bytes().eq(other.bytes())
    }

    /// Compares with a text in lower case.
    pub fn is_ignoring_case(&self, text: &str) -> bool {
        self.bytes().map(|byte| byte.to_ascii_lowercase()).eq(text.bytes())
    }

    pub fn starts_with(&self, text: &str) -> bool {
        let mut bytes = self.bytes();
        text.bytes().all(|expected| bytes.next() == Some(expected))
    }

    /// `true` if `name` starts with this word, in any letter case.
    pub fn is_start_of(&self, name: &str) -> bool {
        let mut name = name.bytes();
        self.bytes().all(|byte| {
            name.next().is_some_and(|expected| expected.eq_ignore_ascii_case(&byte))
        })
    }

    pub fn contains_any(&self, set: &[u8]) -> bool {
        self.bytes().any(|byte| set.contains(&byte))
    }

    /// The first `len` bytes of the word.
    pub fn cut(&self, len: usize) -> Self {
        let left = self.after(len).raw.len();
        let end = self.raw.len().saturating_sub(left);
        Self {
            raw: self.raw.get(..end).unwrap_or(self.raw),
            ..*self
        }
    }

    /// The word without its first `count` bytes.
    pub fn after(&self, count: usize) -> Self {
        let mut bytes = self.bytes();
        for _ in 0..count {
            if bytes.next().is_none() {
                break;
            }
        }
        Self {
            raw: bytes.rest,
            ..*self
        }
    }
}

/// The bytes of a word.
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
    has_escapes: bool,
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (&first, after) = self.rest.split_first()?;
        self.rest = after;
        if self.has_escapes && first == b'\\' {
            if let Some((&escaped, after)) = after.split_first() {
                self.rest = after;
                return Some(escaped);
            }
        }
        Some(first)
    }
}

/// A copy of a short piece of text.
pub(crate) struct Short {
    bytes: [u8; SHORT_LEN],
    len: usize,
}

impl Short {
    /// `None` if it is too long.
    pub fn copy(bytes: impl Iterator<Item = u8>) -> Option<Self> {
        let mut short = Self {
            bytes: [0; SHORT_LEN],
            len: 0,
        };
        for byte in bytes {
            *short.bytes.get_mut(short.len)? = byte;
            short.len += 1;
        }
        Some(short)
    }

    /// `None` if it is not UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.bytes.get(..self.len)?).ok()
    }
}

/// `true` if the line can look different from what is read: a control character
/// other than tab and a carriage return at the end, a Unicode line separator, or
/// a text direction character. NUL is not counted here.
pub(crate) fn is_misleading(line: &[u8]) -> bool {
    let mut rest = line.strip_suffix(b"\r").unwrap_or(line);
    while let Some((first, after)) = rest.split_first() {
        let is_misleading = match *first {
            0 | b'\t' => false,
            0x01..=0x1F | 0x7F => true,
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

    fn text(word: &Word<'_>) -> String {
        String::from_utf8(word.bytes().collect()).unwrap()
    }

    fn words(line: &str) -> Vec<String> {
        Words::new(line.as_bytes()).map(|word| text(&word)).collect()
    }

    #[test]
    fn words_with_quotation_marks_escapes_and_comments() {
        assert_eq!(words("  a\tb  c"), ["a", "b", "c"]);
        assert_eq!(words("a # b"), ["a"]);
        assert_eq!(words("a#b c"), ["a#b", "c"]);
        assert_eq!(words("\"a b\" 'c \"d'"), ["a b", "c \"d"]);
        assert_eq!(words("\"a\"b"), ["a", "b"]);
        assert_eq!(words("\"a\"#b"), ["a"]);
        assert_eq!(words("a\"b c\""), ["a\"b", "c\""]);
        assert_eq!(words("a\\ b \\\"c \"d\\\"e\""), ["a b", "\"c", "d\"e"]);
        assert_eq!(words("\\p\\ublic"), ["public"]);
        assert_eq!(words("\"\" a"), ["", "a"]);
        assert_eq!(words("a\\"), ["a\\"]);
        assert_eq!(words("\"a b # c"), ["a b # c"]);
        assert!(words(" # a").is_empty());
        assert!(words("").is_empty());
    }

    #[test]
    fn open_quotation_marks() {
        let is_open = |line: &str| Words::new(line.as_bytes()).any(|word| word.is_open);
        assert!(is_open("a \"b"));
        assert!(is_open("'b\\'"));
        assert!(is_open("\""));
        assert!(!is_open("\"b\" 'c'"));
        assert!(!is_open("b\""));
    }

    #[test]
    fn fields_know_no_quotation_marks() {
        let fields = |line: &'static str| -> Vec<String> {
            Fields { rest: line.as_bytes() }.map(|word| text(&word)).collect()
        };
        assert_eq!(fields(" a\t\"b c\" # \\d"), ["a", "\"b", "c\"", "#", "\\d"]);
        assert!(fields("  ").is_empty());
    }

    #[test]
    fn comparisons() {
        let word = Words::new(b"Pub\\lic").next().unwrap();
        assert!(word.is("Public") && !word.is("public") && !word.is("Publi"));
        assert!(word.is_ignoring_case("public"));
        assert!(word.starts_with("Publ") && !word.starts_with("Publicx"));
        assert!(word.is_start_of("PUBLICATION") && !word.is_start_of("PUBLI"));
        assert!(word.is_longer_than(5) && !word.is_longer_than(6));
        assert!(word.after(3).is("lic"));
        assert!(word.after(9).is_empty());
        assert!(word.cut(4).is("Publ") && word.cut(9).is("Public") && word.cut(0).is_empty());
        assert!(word.contains_any(b"xl") && !word.contains_any(b"\\"));
    }

    /// Line number, section and keyword of each setting.
    fn settings(text_: &str) -> Vec<(u32, Section, String)> {
        Lines::new(text_.as_bytes())
            .filter_map(|line| match line.content {
                Content::Setting(setting) => {
                    Some((line.number, setting.section, text(&setting.keyword)))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn sections() {
        let found = settings("a 1\n[snmp] b 1\nc 1\n[snmp]\nd 1\n[other]\ne 1\n[snmpd] # x\nf 1");
        let expected = [
            (1, Section::Agent, "a"),
            (2, Section::Library, "b"),
            (3, Section::Agent, "c"),
            (5, Section::Library, "d"),
            (7, Section::Library, "e"),
            (9, Section::Agent, "f"),
        ];
        assert_eq!(found.len(), expected.len());
        for (found, expected) in found.iter().zip(expected) {
            assert_eq!((found.0, found.1, found.2.as_str()), expected);
        }
        let refused = |text: &str| {
            Lines::new(text.as_bytes()).any(|line| matches!(line.content, Content::Refused))
        };
        assert!(refused("[SNMP]") && refused("[snmp") && refused("[") && refused("[] a 1"));
        assert!(!refused("[snmp]"));
    }

    #[test]
    fn line_ends() {
        let rest = |text: &'static str| {
            Lines::new(text.as_bytes())
                .find_map(|line| match line.content {
                    Content::Setting(setting) => Some(setting.rest),
                    _ => None,
                })
                .unwrap()
        };
        assert_eq!(rest("a b \r"), b"b");
        assert_eq!(rest("a b\0c"), b"b");
        assert_eq!(rest("\"a\" # b"), b"");
        assert_eq!(Lines::new(b"").count(), 1);
        assert_eq!(Lines::new(b"a\n").count(), 2);
    }

    #[test]
    fn short_copies() {
        let longest = [b'x'; SHORT_LEN];
        assert_eq!(
            Short::copy(longest.iter().copied()).unwrap().as_str().map(str::len),
            Some(SHORT_LEN)
        );
        assert!(Short::copy(longest.iter().copied().chain([b'x'])).is_none());
        assert!(Short::copy([0xFF].into_iter()).unwrap().as_str().is_none());
    }

    #[test]
    fn misleading_characters() {
        for line in [
            "a\rb", "a\x1b[2K", "\x7f", "a\u{85}", "\u{61C}", "\u{200E}", "\u{2028}", "\u{2069}",
        ] {
            assert!(is_misleading(line.as_bytes()), "{line:?}");
        }
        for line in [
            "", "a\tb", "a\r", "a\0", "\u{A0}", "\u{200D}", "\u{202F}", "\u{206A}", "\u{E4}",
        ] {
            assert!(!is_misleading(line.as_bytes()), "{line:?}");
        }
    }
}
