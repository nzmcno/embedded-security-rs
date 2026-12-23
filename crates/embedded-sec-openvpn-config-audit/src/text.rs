//! Lines, words and blocks, split as OpenVPN 2.4 to 2.7 do it.

/// OpenVPN keeps this many words of a line, the option name included.
const MAX_WORDS: usize = 16;

/// A line with this many bytes, the line feed included, is too long for OpenVPN.
const TOO_LONG: usize = 256;

/// White space as in the C function `isspace`.
const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

fn trim_start(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|byte| !is_space(*byte));
    start.and_then(|at| text.get(at..)).unwrap_or(&[])
}

/// Whether a list with one entry in each line has any. Empty lines, comments, and what
/// follows a NUL byte in a line are no entries.
pub(crate) fn has_entry(list: impl Iterator<Item = u8>) -> bool {
    let mut at_start = true;
    for byte in list {
        if byte == b'\n' {
            at_start = true;
        } else if at_start && !is_space(byte) {
            if !matches!(byte, b'#' | b';' | 0) {
                return true;
            }
            at_start = false;
        }
    }
    false
}

/// One word of a line. It has no `Debug`, since it may be a password.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    raw: &'a [u8],
    /// Whether a backslash protects the next byte.
    escapes: bool,
}

/// The bytes of a word without the escaping backslashes.
#[derive(Clone)]
struct Decoded<'a> {
    raw: core::slice::Iter<'a, u8>,
    escapes: bool,
}

impl Iterator for Decoded<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let byte = *self.raw.next()?;
        if self.escapes && byte == b'\\' {
            self.raw.next().copied()
        } else {
            Some(byte)
        }
    }
}

impl<'a> Word<'a> {
    const EMPTY: Self = Self {
        raw: &[],
        escapes: false,
    };

    fn bytes(self) -> Decoded<'a> {
        Decoded {
            raw: self.raw.iter(),
            escapes: self.escapes,
        }
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.raw.is_empty()
    }

    /// See [`has_entry`].
    pub(crate) fn has_entry(self) -> bool {
        has_entry(self.bytes())
    }

    pub(crate) fn is(self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    /// `text` must be in lower case.
    pub(crate) fn is_any_case(self, text: &str) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(text.bytes())
    }

    pub(crate) fn starts_with(self, text: &str) -> bool {
        let mut bytes = self.bytes();
        text.bytes().all(|expected| bytes.next() == Some(expected))
    }

    /// `text` must be in lower case.
    pub(crate) fn starts_with_any_case(self, text: &str) -> bool {
        let mut bytes = self.bytes().map(|byte| byte.to_ascii_lowercase());
        text.bytes().all(|expected| bytes.next() == Some(expected))
    }

    /// Whether `text`, which must not be empty, occurs in the word.
    pub(crate) fn contains_any_case(self, text: &str) -> bool {
        self.raw
            .windows(text.len().max(1))
            .any(|part| part.eq_ignore_ascii_case(text.as_bytes()))
    }

    /// The word as text, if it is UTF-8 without escapes.
    pub(crate) fn as_str(self) -> Option<&'a str> {
        if self.escapes && self.raw.contains(&b'\\') {
            return None;
        }
        core::str::from_utf8(self.raw).ok()
    }

    /// A number that consists of digits only.
    pub(crate) fn number(self) -> Option<u32> {
        if self.is_empty() {
            return None;
        }
        self.bytes().try_fold(0_u32, |number, byte| {
            let digit = char::from(byte).to_digit(10)?;
            number.checked_mul(10)?.checked_add(digit)
        })
    }

    /// The parts between separators. Empty parts are left out.
    pub(crate) fn parts(self, separator: u8) -> impl Iterator<Item = Word<'a>> {
        let escapes = self.escapes;
        self.raw
            .split(move |byte| *byte == separator)
            .filter(|raw| !raw.is_empty())
            .map(move |raw| Word { raw, escapes })
    }

    /// The word without `prefix`, or the word itself.
    pub(crate) fn without(self, prefix: u8) -> Self {
        match self.raw.split_first() {
            Some((first, raw)) if *first == prefix => Self { raw, ..self },
            _ => self,
        }
    }

    /// The words of the text in this word, or `None` if it cannot be read again.
    pub(crate) fn split(self) -> Option<Words<'a>> {
        self.as_str().and_then(|text| split(text.as_bytes()))
    }

    /// Removes one `--`, as OpenVPN does for option names.
    fn without_dashes(self) -> Self {
        match self.raw.strip_prefix(b"--") {
            Some(raw) if !raw.is_empty() => Self { raw, ..self },
            _ => self,
        }
    }

    /// `name` of `<name>`.
    fn block_name(self) -> Option<Self> {
        let raw = self.raw.strip_prefix(b"<")?.strip_suffix(b">")?;
        Some(Self { raw, ..self })
    }
}

/// The words of a line. The first one is the name of the option.
#[derive(Clone, Copy)]
pub(crate) struct Words<'a> {
    items: [Word<'a>; MAX_WORDS],
    len: usize,
    /// OpenVPN drops further words.
    pub(crate) cut: bool,
}

impl<'a> Words<'a> {
    const NONE: Self = Self {
        items: [Word::EMPTY; MAX_WORDS],
        len: 0,
        cut: false,
    };

    /// `false` if there is no more place.
    fn push(&mut self, word: Word<'a>) -> bool {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = word;
            self.len += 1;
        }
        self.len < MAX_WORDS
    }

    pub(crate) fn get(&self, index: usize) -> Option<Word<'a>> {
        self.items.get(..self.len)?.get(index).copied()
    }

    /// Number of words after the first.
    pub(crate) const fn parameters(&self) -> usize {
        self.len.saturating_sub(1)
    }

    /// All words after the first.
    pub(crate) fn rest(&self) -> impl Iterator<Item = Word<'a>> + '_ {
        self.items.iter().take(self.len).skip(1).copied()
    }

    /// The same words without the first `count`.
    pub(crate) fn skip(&self, count: usize) -> Self {
        let mut words = Self::NONE;
        for word in self.items.iter().take(self.len).skip(count) {
            words.push(*word);
        }
        words.cut = self.cut;
        words
    }
}

/// End of a word without quotation marks. `None` after a wrong backslash.
fn bare_end(text: &[u8]) -> Option<usize> {
    scan(text, is_space).or_else(|| scan_all(text))
}

/// Position of the first byte that is not escaped and is an `end`. `None` if there is
/// none or a backslash is wrong.
fn scan(text: &[u8], end: fn(u8) -> bool) -> Option<usize> {
    let mut escaped = false;
    for (at, byte) in text.iter().enumerate() {
        if escaped {
            if !may_be_escaped(*byte) {
                return None;
            }
            escaped = false;
        } else if *byte == b'\\' {
            escaped = true;
        } else if end(*byte) {
            return Some(at);
        }
    }
    None
}

/// The whole length, if every backslash in the text is right.
fn scan_all(text: &[u8]) -> Option<usize> {
    let mut escaped = false;
    for byte in text {
        if escaped {
            if !may_be_escaped(*byte) {
                return None;
            }
            escaped = false;
        } else if *byte == b'\\' {
            escaped = true;
        } else if is_space(*byte) {
            return None;
        }
    }
    (!escaped).then_some(text.len())
}

const fn may_be_escaped(byte: u8) -> bool {
    matches!(byte, b'\\' | b'"') || is_space(byte)
}

/// The words of a line. `None` if a quotation mark is open or a backslash is wrong.
///
/// `text` may end with its line feed. A backslash before it makes it a part of the word.
fn split(text: &[u8]) -> Option<Words<'_>> {
    let mut words = Words::NONE;
    let mut rest = trim_start(text);
    while let Some((first, after)) = rest.split_first() {
        let (word, next) = match (*first, after.first()) {
            (b'#' | b';', _) | (b'\\', None | Some(b'#' | b';')) => break,
            (b'\\', Some(byte)) if is_space(*byte) => {
                rest = trim_start(after);
                continue;
            }
            (b'"', _) => quoted(after, scan(after, |byte| byte == b'"')?, true)?,
            (b'\'', _) => {
                let end = after.iter().position(|byte| *byte == b'\'')?;
                quoted(after, end, false)?
            }
            _ => {
                let end = bare_end(rest)?;
                let raw = rest.get(..end)?;
                (Word { raw, escapes: true }, rest.get(end..)?)
            }
        };
        rest = trim_start(next);
        if !words.push(word) {
            words.cut = !matches!(rest.first(), None | Some(b'#' | b';'));
            break;
        }
    }
    Some(words)
}

/// The word up to `end`, and what follows the closing quotation mark.
fn quoted(text: &[u8], end: usize, escapes: bool) -> Option<(Word<'_>, &[u8])> {
    let raw = text.get(..end)?;
    let (_, next) = text.get(end..)?.split_first()?;
    Some((Word { raw, escapes }, next))
}

/// A line that opens a block, with everything up to its end.
pub(crate) struct Block<'a> {
    pub(crate) name: Word<'a>,
    pub(crate) content: &'a [u8],
    /// `false` if the end is missing. Then `content` is the whole rest.
    pub(crate) closed: bool,
}

/// One line outside of blocks.
pub(crate) struct Line<'a> {
    /// Counted from 1.
    pub(crate) number: u32,
    /// Up to the first NUL byte, without the line feed.
    pub(crate) text: &'a [u8],
    /// It may look different from what OpenVPN reads.
    pub(crate) misleading: bool,
    /// `None` if OpenVPN cannot read the line.
    pub(crate) words: Option<Words<'a>>,
    pub(crate) block: Option<Block<'a>>,
}

struct Reader<'a> {
    rest: &'a [u8],
    number: u32,
    /// The next line is the first of the file.
    first: bool,
    /// The lines stand in a block. OpenVPN reads those without their line feeds.
    nested: bool,
}

impl<'a> Reader<'a> {
    /// The next line with its line feed, if it has one.
    fn take_line(&mut self) -> Option<&'a [u8]> {
        let mut lines = self.rest.split_inclusive(|byte| *byte == b'\n');
        let line = lines.next()?;
        self.number = self.number.saturating_add(1);
        self.rest = self.rest.get(line.len()..).unwrap_or(&[]);
        Some(line)
    }

    fn take_block(&mut self, name: Word<'a>) -> Block<'a> {
        let content = self.rest;
        let mut len = 0_usize;
        while let Some(line) = self.take_line() {
            if closes(line, name) {
                return Block {
                    name,
                    content: content.get(..len).unwrap_or(content),
                    closed: true,
                };
            }
            len = content.len().saturating_sub(self.rest.len());
        }
        Block {
            name,
            content,
            closed: false,
        }
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        let mut whole = self.take_line()?;
        let number = self.number;
        let too_long = whole.len() >= TOO_LONG;
        if core::mem::take(&mut self.first) {
            whole = whole.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(whole);
        }
        let mut text = whole.strip_suffix(b"\n").unwrap_or(whole);
        let misleading = is_misleading(text);
        if self.nested {
            whole = text;
        }
        if let Some(end) = text.iter().position(|byte| *byte == 0) {
            text = text.get(..end).unwrap_or(text);
            whole = text;
        }
        let mut words = if too_long { None } else { split(whole) };
        let mut block = None;
        if let Some(words) = &mut words {
            if let Some(name) = words.items.first_mut() {
                *name = name.without_dashes();
            }
            if words.len == 1 {
                let name = words.get(0).and_then(Word::block_name);
                block = name.map(|name| self.take_block(name));
            }
        }
        Some(Line {
            number,
            text,
            misleading,
            words,
            block,
        })
    }
}

/// Whether the line begins with `</name>`.
fn closes(line: &[u8], name: Word<'_>) -> bool {
    let Some(rest) = trim_start(line).strip_prefix(b"</") else {
        return false;
    };
    let mut bytes = rest.iter().copied();
    name.bytes().all(|expected| bytes.next() == Some(expected)) && bytes.next() == Some(b'>')
}

/// Whether the line has control characters, line separators, invisible characters or
/// characters that change the text direction.
fn is_misleading(line: &[u8]) -> bool {
    line.iter().enumerate().any(|(at, byte)| {
        let after = line.get(at.saturating_add(1)..).unwrap_or(&[]);
        match *byte {
            b'\t' => false,
            b'\r' => !after.is_empty(),
            0..=0x1F | 0x7F => true,
            0xC2 => matches!(after, [0x80..=0x9F, ..]),
            0xD8 => matches!(after, [0x9C, ..]),
            0xE2 => matches!(
                after,
                [0x80, 0x8B..=0x8F | 0xA8..=0xAE, ..] | [0x81, 0xA0..=0xA9, ..]
            ),
            0xEF => matches!(after, [0xBB, 0xBF, ..]),
            _ => false,
        }
    })
}

/// Calls `each` for all lines, also those in `<connection>` blocks, for which the second
/// argument is `true`. Lines of other blocks are only in [`Block::content`].
pub(crate) fn lines(text: &[u8], each: &mut dyn FnMut(&Line<'_>, bool)) {
    let reader = Reader {
        rest: text,
        number: 0,
        first: true,
        nested: false,
    };
    for line in reader {
        each(&line, false);
        let Some(block) = &line.block else {
            continue;
        };
        if block.closed && block.name.is("connection") {
            let inner = Reader {
                rest: block.content,
                number: line.number,
                first: false,
                nested: true,
            };
            for line in inner {
                each(&line, true);
            }
        }
    }
}

/// A word for tests.
#[cfg(test)]
pub(crate) const fn word(text: &str) -> Word<'_> {
    Word {
        raw: text.as_bytes(),
        escapes: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// The words, separated by `|`.
    fn words(text: &str) -> Option<String> {
        let words = split(text.as_bytes())?;
        let texts: Vec<String> = words
            .items
            .iter()
            .take(words.len)
            .map(|word| word.bytes().map(char::from).collect())
            .collect();
        Some(texts.join("|"))
    }

    fn check(text: &str, expected: &str) {
        assert_eq!(words(text).as_deref(), Some(expected), "{text}");
    }

    #[test]
    fn words_and_comments() {
        check("  remote  host\t1194 \r", "remote|host|1194");
        check("", "");
        check(" # remote host", "");
        check("; remote host", "");
        check("remote host # 1194", "remote|host");
        check("remote host#1 ;x", "remote|host#1");
        check(r"\# x", "");
    }

    #[test]
    fn quotation_marks() {
        check(r#"push "route 10.0.0.0" x"#, "push|route 10.0.0.0|x");
        check(r#"up 'a "b" \c' x"#, r#"up|a "b" \c|x"#);
        check(r#"a "" b"#, "a||b");
        check(r#""a"b"#, "a|b");
        check(r#"a"b c"#, r#"a"b|c"#);
        check(r##""# x""##, "# x");
        assert_eq!(words(r#"up "a"#), None);
        assert_eq!(words("up 'a"), None);
    }

    #[test]
    fn backslashes() {
        check(r"up a\ b", "up|a b");
        check(r#"up "a\"b\\""#, r#"up|a"b\"#);
        check(r"\ up x", "up|x");
        check(r#"\"a b"#, r#""a|b"#);
        assert_eq!(words(r"up C:\temp"), None);
        assert_eq!(words(r"up a\"), None);
        assert_eq!(words(r#"up "a\b""#), None);
    }

    #[test]
    fn backslash_at_the_end() {
        check("up x \\\n", "up|x");
        check("up x \\", "up|x");
        check("up a\\\n", "up|a\n");
        assert_eq!(words("up \"a\\\n"), None);
        // Inside `<connection>`, the line feed is gone before the words are split.
        assert_eq!(
            structure("a\\\nb \\\n<connection>\nc\\\nd \\\n</connection>\ne\\"),
            "1a\n 2b 3<connection>=7 4!? 5!d 7? "
        );
    }

    #[test]
    fn entries_of_a_list() {
        for list in ["", "\n \r\n", "# 00\n;00\n", " \t# 00", "\u{0}00\n"] {
            assert!(!has_entry(list.bytes()), "{list:?}");
        }
        for list in ["00", "#\n 00:11\n", "\r\n00"] {
            assert!(has_entry(list.bytes()), "{list:?}");
        }
    }

    #[test]
    fn sixteen_words() {
        let all = "a b c d e f g h i j k l m n o p";
        let split_at = |text: &str| split(text.as_bytes()).map(|words| (words.len, words.cut));
        assert_eq!(split_at(all), Some((16, false)));
        assert_eq!(split_at(&(String::from(all) + " # q")), Some((16, false)));
        assert_eq!(split_at(&(String::from(all) + " q")), Some((16, true)));
    }

    /// Number, first word, block length of each line; `!` marks a line in a connection,
    /// `?` one that cannot be read, `~` a block without an end.
    fn structure(text: &str) -> String {
        let mut result = String::new();
        lines(text.as_bytes(), &mut |line, nested| {
            result += &std::format!("{}", line.number);
            if nested {
                result.push('!');
            }
            match &line.words {
                None => result.push('?'),
                Some(words) => {
                    if let Some(word) = words.get(0) {
                        result.extend(word.bytes().map(char::from));
                    }
                }
            }
            if let Some(block) = &line.block {
                result += &std::format!("={}", block.content.len());
                if !block.closed {
                    result.push('~');
                }
            }
            result.push(' ');
        });
        result
    }

    #[test]
    fn blocks() {
        assert_eq!(structure("a\n<ca>\nx\ny\n </ca> z\nb"), "1a 2<ca>=4 6b ");
        assert_eq!(structure("<ca>\n</ca>\nb\n"), "1<ca>=0 3b ");
        assert_eq!(structure("--<ca>\n</cax>\n</ca>\nb"), "1<ca>=7 4b ");
        assert_eq!(structure("<ca>\nx\n</key>\n"), "1<ca>=9~ ");
        assert_eq!(structure("<ca> x\nb"), "1<ca> 2b ");
        assert_eq!(
            structure("<connection>\nremote a\n<tls-auth>\nk\n</tls-auth>\n</connection>\nb"),
            "1<connection>=34 2!remote 3!<tls-auth>=2 7b "
        );
    }

    #[test]
    fn names_and_marks() {
        assert_eq!(structure("\u{FEFF}--client\n----a\n--\n-b"), "1client 2--a 3-- 4-b ");
        let long = "a".repeat(254);
        assert_eq!(structure(&std::format!("{long}\nb")), std::format!("1{long} 2b "));
        assert_eq!(structure(&std::format!("{long}a\nb")), "1? 2b ");
        assert_eq!(structure("a\0b\nc"), "1a 2c ");
    }

    #[test]
    fn misleading_characters() {
        for text in ["a\0b", "a\rb", "a\u{1b}", "a\u{202e}b", "\u{2028}", "a\u{feff}", "\u{85}"] {
            assert!(is_misleading(text.as_bytes()), "{text:?}");
        }
        for text in ["a\tb\r", "\u{e4}\u{20ac}", "\u{2014}", ""] {
            assert!(!is_misleading(text.as_bytes()), "{text:?}");
        }
    }

    #[test]
    fn numbers() {
        let number = |text: &'static str| {
            split(text.as_bytes()).and_then(|words| words.get(0)).and_then(Word::number)
        };
        assert_eq!(number("0"), Some(0));
        assert_eq!(number("007"), Some(7));
        assert_eq!(number("4294967295"), Some(u32::MAX));
        assert_eq!(number("4294967296"), None);
        assert_eq!(number("-1"), None);
        assert_eq!(number("\"\""), None);
    }
}
