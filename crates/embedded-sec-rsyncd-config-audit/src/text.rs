//! Parts of the input, lines and words.

/// Longest text that [`matches`] compares. Many stars in a long pattern would take
/// very long.
const MAX_PATTERN_LEN: usize = 32;

/// Part of the input. It has no `Debug`, so that it cannot reach any output.
///
/// A backslash with a line end behind it joins two lines. Every function skips
/// this pair.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a>(&'a [u8]);

impl<'a> Text<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Length with the marks of joined lines.
    pub(crate) const fn raw_len(self) -> usize {
        self.0.len()
    }

    const fn positions(self) -> Positions<'a> {
        Positions {
            bytes: self.0,
            next: 0,
        }
    }

    pub(crate) fn bytes(self) -> impl Iterator<Item = u8> + Clone + 'a {
        self.positions().map(|(_, byte)| byte)
    }

    pub(crate) fn first(self) -> Option<u8> {
        self.bytes().next()
    }

    /// The text behind the first byte.
    pub(crate) fn without_first(self) -> Self {
        let mut positions = self.positions();
        positions.next();
        self.from(positions.next)
    }

    fn from(self, start: usize) -> Self {
        Self(self.0.get(start..).unwrap_or_default())
    }

    fn part(self, start: usize, end: usize) -> Self {
        Self(self.0.get(start..end).unwrap_or_default())
    }

    pub(crate) fn is_blank(self) -> bool {
        self.bytes().all(is_blank)
    }

    /// The text without blanks at both ends.
    pub(crate) fn trim(self) -> Self {
        let mut range: Option<(usize, usize)> = None;
        for (index, byte) in self.positions() {
            if !is_blank(byte) {
                let start = range.map_or(index, |(start, _)| start);
                range = Some((start, index.saturating_add(1)));
            }
        }
        range.map_or(Self(&[]), |(start, end)| self.part(start, end))
    }

    /// The texts before and behind the first `separator`.
    pub(crate) fn split_once(self, separator: u8) -> Option<(Self, Self)> {
        let (index, _) = self.positions().find(|(_, byte)| *byte == separator)?;
        Some((self.part(0, index), self.from(index.saturating_add(1))))
    }

    pub(crate) const fn words(self, split: Split) -> Words<'a> {
        Words { rest: self, split }
    }

    /// Entries of a list of users or groups: a comma at the start means that
    /// only commas separate.
    pub(crate) fn entries(self) -> Words<'a> {
        self.words(if self.trim().first() == Some(b',') {
            Split::Commas
        } else {
            Split::BlanksAndCommas
        })
    }

    pub(crate) fn is(self, word: &str) -> bool {
        self.bytes().eq(word.bytes())
    }

    /// Compares with a word in small letters. Letter case does not matter.
    pub(crate) fn is_word(self, word: &str) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(word.bytes())
    }

    /// Compares with a documented name. Blanks and letter case do not matter.
    pub(crate) fn is_name(self, name: &str) -> bool {
        self.bytes()
            .filter(|byte| !is_blank(*byte))
            .map(|byte| byte.to_ascii_lowercase())
            .eq(name.bytes().filter(|byte| *byte != b' '))
    }

    pub(crate) fn same(self, other: Text<'_>) -> bool {
        self.bytes().eq(other.bytes())
    }

    /// Compares two names of modules. Letter case does not matter, and several
    /// blanks are like one.
    pub(crate) fn same_module(self, other: Text<'_>) -> bool {
        let mut left = self.words(Split::Blanks);
        let mut right = other.words(Split::Blanks);
        loop {
            match (left.next(), right.next()) {
                (None, None) => return true,
                (Some(left), Some(right)) => {
                    let left = left.bytes().map(|byte| byte.to_ascii_lowercase());
                    if !left.eq(right.bytes().map(|byte| byte.to_ascii_lowercase())) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    /// How often `%RSYNC_NAME%` stands in the text. An empty name counts all
    /// variables of rsync.
    pub(crate) fn count_variable(self, name: &str) -> usize {
        let end = if name.is_empty() { "" } else { "%" };
        let mut count: usize = 0;
        let mut rest = self.bytes();
        loop {
            let mut ahead = rest.clone();
            let mut wanted = "%RSYNC_".bytes().chain(name.bytes()).chain(end.bytes());
            if wanted.all(|byte| ahead.next() == Some(byte)) {
                count = count.saturating_add(1);
            }
            if rest.next().is_none() {
                return count;
            }
        }
    }

    /// Whether the text has a reference such as `%NAME%`.
    pub(crate) fn has_variable(self) -> bool {
        // Number of letters since the last percent sign.
        let mut letters: Option<usize> = None;
        for byte in self.bytes() {
            letters = match (letters, byte) {
                // Two percent signs stand for one.
                (Some(0), b'%') => None,
                (Some(_), b'%') => return true,
                (None, b'%') => Some(0),
                (Some(count), b'_' | b'a'..=b'z' | b'A'..=b'Z') => Some(count.saturating_add(1)),
                (Some(count), b'0'..=b'9') if count > 0 => Some(count.saturating_add(1)),
                _ => None,
            };
        }
        false
    }

    /// Whether the text has characters that an editor does not show or that
    /// change the order of the shown ones.
    pub(crate) fn is_misleading(self) -> bool {
        let mut before = (0, 0);
        for byte in self.trim().bytes() {
            let is_hidden = match (before, byte) {
                (_, 0..=8 | 10..=31 | 127) => true,
                // No-break space, U+200B to U+200F, U+2028 to U+202E, U+2060,
                // U+2066 to U+2069, U+FEFF.
                ((_, 0xc2), 0xa0) => true,
                ((0xe2, 0x80), 0x8b..=0x8f | 0xa8..=0xae) => true,
                ((0xe2, 0x81), 0xa0 | 0xa6..=0xa9) => true,
                ((0xef, 0xbb), 0xbf) => true,
                _ => false,
            };
            if is_hidden {
                return true;
            }
            before = (before.1, byte);
        }
        false
    }

    /// Copies the text. `None` if it does not fit.
    pub(crate) fn copy<'b>(self, buffer: &'b mut [u8]) -> Option<&'b [u8]> {
        let mut len: usize = 0;
        for byte in self.bytes() {
            *buffer.get_mut(len)? = byte;
            len = len.saturating_add(1);
        }
        buffer.get(..len)
    }
}

pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Bytes with their places.
#[derive(Clone)]
struct Positions<'a> {
    bytes: &'a [u8],
    next: usize,
}

impl Iterator for Positions<'_> {
    type Item = (usize, u8);

    fn next(&mut self) -> Option<(usize, u8)> {
        loop {
            let index = self.next;
            let byte = *self.bytes.get(index)?;
            let behind = index.saturating_add(1);
            if byte == b'\\' && self.bytes.get(behind) == Some(&b'\n') {
                self.next = behind.saturating_add(1);
            } else {
                self.next = behind;
                return Some((index, byte));
            }
        }
    }
}

/// What separates the words of a value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Split {
    Blanks,
    BlanksAndCommas,
    Commas,
    /// For paths. Blanks belong to the words.
    Slashes,
}

impl Split {
    const fn separates(self, byte: u8) -> bool {
        match self {
            Self::Blanks => is_blank(byte),
            Self::BlanksAndCommas => is_blank(byte) || byte == b',',
            Self::Commas => byte == b',',
            Self::Slashes => byte == b'/',
        }
    }
}

/// Words that are not empty.
#[derive(Clone)]
pub(crate) struct Words<'a> {
    rest: Text<'a>,
    split: Split,
}

impl<'a> Iterator for Words<'a> {
    type Item = Text<'a>;

    fn next(&mut self) -> Option<Text<'a>> {
        let text = self.rest;
        let is_path = self.split == Split::Slashes;
        let mut start = None;
        let mut end = None;
        for (index, byte) in text.positions() {
            if self.split.separates(byte) {
                if start.is_some() {
                    end = Some(index);
                    break;
                }
            } else if start.is_none() && (is_path || !is_blank(byte)) {
                start = Some(index);
            }
        }
        let end = end.unwrap_or(text.raw_len());
        self.rest = text.from(end);
        let word = text.part(start?, end);
        Some(if is_path { word } else { word.trim() })
    }
}

/// A line together with the ones that a backslash joins to it.
pub(crate) struct Line<'a> {
    /// Number of the first of them, from 1.
    pub(crate) number: u32,
    pub(crate) text: Text<'a>,
    pub(crate) is_joined: bool,
}

pub(crate) struct Lines<'a> {
    rest: &'a [u8],
    ended: u32,
}

pub(crate) const fn lines(text: &[u8]) -> Lines<'_> {
    Lines {
        rest: text,
        ended: 0,
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let number = self.ended.saturating_add(1);
        let mut before = 0;
        let mut ends: u32 = 0;
        let mut end = None;
        for (index, byte) in self.rest.iter().copied().enumerate() {
            if byte == b'\n' {
                ends = ends.saturating_add(1);
                if before != b'\\' {
                    end = Some(index);
                    break;
                }
            }
            before = byte;
        }
        let whole = Text(self.rest);
        let (text, rest) = end.map_or((whole, Text(&[])), |end| {
            (whole.part(0, end), whole.from(end.saturating_add(1)))
        });
        self.rest = rest.0;
        self.ended = self.ended.saturating_add(ends);
        let is_joined = ends > u32::from(end.is_some());
        Some(Line {
            number,
            text,
            is_joined,
        })
    }
}

/// Compares a name with a pattern of the shell. `None` if the pattern has
/// brackets or a backslash, or if one of them is very long.
pub(crate) fn matches(pattern: Text<'_>, name: Text<'_>) -> Option<bool> {
    let is_long = pattern.raw_len() > MAX_PATTERN_LEN || name.raw_len() > MAX_PATTERN_LEN;
    if is_long || pattern.bytes().any(|byte| matches!(byte, b'[' | b'\\')) {
        return None;
    }
    let mut wanted = pattern.bytes();
    let mut given = name.bytes();
    // Where to go on if the text behind the last star does not fit.
    let mut retry = None;
    loop {
        let mut wanted_next = wanted.clone();
        let mut given_next = given.clone();
        match (wanted_next.next(), given_next.next()) {
            (None, None) => return Some(true),
            (Some(b'*'), _) => {
                retry = Some((wanted_next.clone(), given.clone()));
                wanted = wanted_next;
            }
            (Some(left), Some(right)) if left == b'?' || left == right => {
                wanted = wanted_next;
                given = given_next;
            }
            _ => {
                let Some((behind_star, mut from)) = retry.take() else {
                    return Some(false);
                };
                if from.next().is_none() {
                    return Some(false);
                }
                wanted = behind_star.clone();
                given = from.clone();
                retry = Some((behind_star, from));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn joined_lines_are_one_text() {
        let joined = text(" a\\\nb c\\\n ");
        assert!(joined.trim().is("ab c"));
        let mut words = joined.words(Split::Blanks);
        assert!(words.next().is_some_and(|word| word.is("ab")));
        assert!(words.next().is_some_and(|word| word.is("c")));
        assert!(words.next().is_none());
    }

    #[test]
    fn numbers_of_lines() {
        let numbers = |input: &str| -> [(u32, bool); 3] {
            let mut lines = lines(input.as_bytes());
            [(); 3].map(|()| {
                lines
                    .next()
                    .map_or((0, false), |line| (line.number, line.is_joined))
            })
        };
        assert_eq!(numbers("a\n\nb"), [(1, false), (2, false), (3, false)]);
        assert_eq!(numbers("a\\\nb\nc"), [(1, true), (3, false), (0, false)]);
        assert_eq!(numbers("a\\\n"), [(1, true), (0, false), (0, false)]);
        assert_eq!(numbers("a\\"), [(1, false), (0, false), (0, false)]);
        assert_eq!(numbers(""), [(0, false); 3]);
    }

    #[test]
    fn names_and_words() {
        assert!(text("Hosts  ALLOW").is_name("hosts allow"));
        assert!(text("hostsallow").is_name("hosts allow"));
        assert!(!text("hosts allowed").is_name("hosts allow"));
        assert!(text("A  b").same_module(text("a B")));
        assert!(!text("ab").same_module(text("a b")));
        assert!(text("x = y").split_once(b'=').is_some_and(|(name, value)| {
            name.trim().is("x") && value.trim().is("y")
        }));
    }

    #[test]
    fn lists() {
        let count = |list: &str| text(list).entries().count();
        assert_eq!(count("a, b c"), 3);
        assert_eq!(count(", a, b c"), 2);
        assert_eq!(count(" , , "), 0);
        assert_eq!(count(""), 0);
        assert!(text(", a, b c ")
            .entries()
            .last()
            .is_some_and(|entry| entry.is("b c")));
    }

    #[test]
    fn variables() {
        for (value, expected) in [
            ("%RSYNC_USER_NAME%", true),
            ("/a/%b1%/c", true),
            ("100%", false),
            ("%%a%%", false),
            ("fe80::1%eth0 fe80::2%eth1", false),
            ("%1a%", false),
        ] {
            assert_eq!(text(value).has_variable(), expected, "{value}");
        }
    }

    #[test]
    fn patterns() {
        for (pattern, name, expected) in [
            ("*", "", Some(true)),
            ("a*c", "abcbc", Some(true)),
            ("a*c", "abcb", Some(false)),
            ("a?c", "abc", Some(true)),
            ("abc", "ab", Some(false)),
            ("ab", "abc", Some(false)),
            ("**b", "ab", Some(true)),
            ("[ab]", "a", None),
        ] {
            assert_eq!(matches(text(pattern), text(name)), expected, "{pattern}");
        }
    }

    #[test]
    fn hidden_characters() {
        assert!(!text("a\tb\r").is_misleading());
        assert!(!text("grün").is_misleading());
        assert!(text("a\rb").is_misleading());
        assert!(text("a\u{a0}b").is_misleading());
        assert!(text("\u{feff}[a]").is_misleading());
        assert!(text("a\u{202e}b").is_misleading());
        assert!(text("a\u{2066}b").is_misleading());
    }

    #[test]
    fn variables_of_rsync() {
        let command = text("/x %RSYNC_PID% %RSYNC_\\\nARG1% %RSYNC_PIDS%");
        assert_eq!(command.count_variable(""), 3);
        assert_eq!(command.count_variable("PID"), 1);
        assert_eq!(command.count_variable("ARG1"), 1);
        assert_eq!(command.count_variable("ARG"), 0);
        assert_eq!(text("").count_variable(""), 0);
    }
}
