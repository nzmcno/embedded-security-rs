//! Rules and words, split the way Linux-PAM splits them since 1.6.0.
//!
//! None of these types has a `Debug` that could print the input.

/// Whether a text is UTF-16: it has the mark, or it is mostly ASCII in two bytes.
pub(crate) fn is_utf16(text: &[u8]) -> bool {
    text.starts_with(&[0xFF, 0xFE])
        || text.starts_with(&[0xFE, 0xFF])
        || matches!(text, [0, first, 0, second, ..] if *first != 0 && *second != 0)
        || matches!(text, [first, 0, second, 0, ..] if *first != 0 && *second != 0)
}

/// Length of a character at the start of `rest` that is invisible, changes the
/// direction of the text or controls a terminal. A carriage return is not one of them;
/// it has a finding of its own.
pub(crate) fn misleading(rest: &[u8]) -> Option<usize> {
    match rest {
        [0x01..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F, ..] => Some(1),
        // U+0080 to U+00A0 and U+00AD. Linux-PAM takes a no-break space as a letter.
        [0xC2, 0x80..=0xA0 | 0xAD, ..] => Some(2),
        // U+061C.
        [0xD8, 0x9C, ..] => Some(2),
        // U+200B to U+200F, U+2028 to U+202E, U+2060 to U+206F.
        [0xE2, 0x80, 0x8B..=0x8F | 0xA8..=0xAE, ..] | [0xE2, 0x81, 0xA0..=0xAF, ..] => Some(3),
        // U+FEFF, the byte order mark.
        [0xEF, 0xBB, 0xBF, ..] => Some(3),
        _ => None,
    }
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// Number of blanks at the start.
fn blanks(text: &[u8]) -> usize {
    text.iter().take_while(|byte| is_blank(**byte)).count()
}

/// Length of a backslash, the line end after it and the blanks around that, if `rest`
/// starts with them. Linux-PAM reads all of it as one space.
fn joint(rest: &[u8]) -> Option<usize> {
    let after = rest.strip_prefix(b"\\")?;
    let before_end = blanks(after);
    let next = after.get(before_end..)?.strip_prefix(b"\n")?;
    Some(2 + before_end + blanks(next))
}

/// One rule, which can go over several lines.
#[derive(Clone, Copy)]
pub(crate) struct Rule<'a> {
    /// First line, from 1.
    pub(crate) line: u32,
    text: &'a [u8],
    /// Bytes from the start of the first line to the end of the last one, with the
    /// comment.
    pub(crate) size: usize,
    /// A blank line or a comment ended the rule although it was continued.
    pub(crate) is_joined: bool,
    /// The text ended although the rule was continued.
    pub(crate) is_open: bool,
}

impl<'a> Rule<'a> {
    pub(crate) const fn words(&self) -> Words<'a> {
        Words { rest: self.text }
    }

    pub(crate) fn has_carriage_return(&self) -> bool {
        self.text.contains(&b'\r')
    }
}

/// Reads one rule after the other.
#[derive(Clone, Copy)]
pub(crate) struct Rules<'a> {
    text: &'a [u8],
    offset: usize,
    line: u32,
}

impl<'a> Rules<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            offset: 0,
            line: 1,
        }
    }

    /// The next line without its end, or `None` at the end of the text.
    fn next_line(&mut self) -> Option<&'a [u8]> {
        let rest = self
            .text
            .get(self.offset..)
            .filter(|rest| !rest.is_empty())?;
        let len = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(rest.len());
        self.offset = self.offset.saturating_add(len).saturating_add(1);
        self.line = self.line.saturating_add(1);
        rest.get(..len)
    }
}

impl<'a> Iterator for Rules<'a> {
    type Item = Rule<'a>;

    fn next(&mut self) -> Option<Rule<'a>> {
        let mut start = self.offset;
        let mut first = self.line;
        let mut is_continued = false;
        loop {
            let line_start = self.offset;
            let Some(line) = self.next_line() else {
                return is_continued.then_some(Rule {
                    line: first,
                    text: &[],
                    size: 0,
                    is_joined: false,
                    is_open: true,
                });
            };
            let comment = line.iter().position(|byte| *byte == b'#');
            let last = line.iter().rev().find(|byte| !is_blank(**byte));
            if comment.is_none() && last == Some(&b'\\') {
                is_continued = true;
                continue;
            }
            let content = line.get(..comment.unwrap_or(line.len())).unwrap_or(line);
            let end = line_start.saturating_add(content.len());
            let rule = Rule {
                line: first,
                text: self.text.get(start..end).unwrap_or_default(),
                size: line_start.saturating_sub(start).saturating_add(line.len()),
                is_joined: is_continued && blanks(content) == content.len(),
                is_open: false,
            };
            if rule.words().next().is_some() {
                return Some(rule);
            }
            start = self.offset;
            first = self.line;
            is_continued = false;
        }
    }
}

/// The words of a rule.
#[derive(Clone, Copy)]
pub(crate) struct Words<'a> {
    rest: &'a [u8],
}

impl<'a> Words<'a> {
    /// Whether one of the words that are left fits.
    pub(crate) fn has(mut self, fits: impl FnMut(Word<'a>) -> bool) -> bool {
        self.any(fits)
    }
}

impl<'a> Iterator for Words<'a> {
    type Item = Word<'a>;

    fn next(&mut self) -> Option<Word<'a>> {
        loop {
            let skipped = blanks(self.rest).max(joint(self.rest).unwrap_or(0));
            if skipped == 0 {
                break;
            }
            self.rest = self.rest.get(skipped..)?;
        }
        if let Some(inner) = self.rest.strip_prefix(b"[") {
            let mut end = 0;
            loop {
                match inner.get(end..) {
                    Some([b'\\', b']', ..]) => end += 2,
                    Some([b']', ..]) | Some([]) | None => break,
                    Some(_) => end += 1,
                }
            }
            let is_open = end >= inner.len();
            let raw = inner.get(..end).unwrap_or(inner);
            self.rest = inner.get(end.saturating_add(1)..).unwrap_or_default();
            return Some(Word {
                raw,
                is_bracket: true,
                is_open,
            });
        }
        if self.rest.is_empty() {
            return None;
        }
        let mut end = 0;
        while let Some(byte) = self.rest.get(end) {
            let is_joint = *byte == b'\\' && self.rest.get(end..).and_then(joint).is_some();
            if is_blank(*byte) || is_joint {
                break;
            }
            end += 1;
        }
        let (raw, rest) = self.rest.split_at_checked(end)?;
        self.rest = rest;
        Some(Word {
            raw,
            is_bracket: false,
            is_open: false,
        })
    }
}

/// One word, or the inside of a bracket.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    raw: &'a [u8],
    is_bracket: bool,
    /// A bracket without an end.
    pub(crate) is_open: bool,
}

impl<'a> Word<'a> {
    /// The text as it stands in the file. In a bracket, it can still have escapes, so a
    /// comparison with it can only fail to fit, never fit wrongly.
    pub(crate) const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The bytes that Linux-PAM sees.
    pub(crate) const fn bytes(&self) -> Bytes<'a> {
        Bytes {
            rest: self.raw,
            is_bracket: self.is_bracket,
        }
    }

    pub(crate) fn is(&self, other: &str) -> bool {
        self.bytes().eq(other.bytes())
    }

    pub(crate) fn is_ignoring_case(&self, other: &str) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(other.bytes())
    }

    pub(crate) fn same_ignoring_case(&self, other: &Self) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(other.bytes().map(|byte| byte.to_ascii_lowercase()))
    }

    pub(crate) fn starts_with(&self, prefix: &str) -> bool {
        self.after(prefix).is_some()
    }

    /// What follows `prefix`.
    pub(crate) fn after(&self, prefix: &str) -> Option<&'a [u8]> {
        self.raw.strip_prefix(prefix.as_bytes())
    }

    /// The word without a leading `-`.
    pub(crate) fn without_dash(self) -> Self {
        Self {
            raw: self.raw.strip_prefix(b"-").unwrap_or(self.raw),
            ..self
        }
    }
}

/// Iterator over the bytes of a [`Word`].
#[derive(Clone, Copy)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
    is_bracket: bool,
}

impl Bytes<'_> {
    pub(crate) fn is_at_end(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        let mut copy = *self;
        copy.next()
    }

    /// Steps over `word`, if it stands here.
    pub(crate) fn eat(&mut self, word: &str) -> bool {
        let mut copy = *self;
        let fits = word.bytes().all(|byte| copy.next() == Some(byte));
        if fits {
            *self = copy;
        }
        fits
    }

    /// Steps over white space, which in a control list is more than blanks.
    pub(crate) fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t'..=b'\r')) {
            self.next();
        }
    }
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (first, rest) = self.rest.split_first()?;
        if self.is_bracket && *first == b'\\' {
            if let Some(len) = joint(self.rest) {
                self.rest = self.rest.get(len..).unwrap_or_default();
                return Some(b' ');
            }
            if let Some(after) = rest.strip_prefix(b"]") {
                self.rest = after;
                return Some(b']');
            }
        }
        self.rest = rest;
        Some(*first)
    }
}

/// The same as [`number`], but with a sign. A negative number becomes `u32::MAX`.
pub(crate) fn signed_number(text: &[u8]) -> Option<u32> {
    match text.split_first() {
        Some((b'+', rest)) => number(rest),
        Some((b'-', rest)) => number(rest).map(|value| if value == 0 { 0 } else { u32::MAX }),
        _ => number(text),
    }
}

/// The number at the start of `text`, as `scanf` reads it, without a sign. Too large
/// ones become `u32::MAX`.
pub(crate) fn number(text: &[u8]) -> Option<u32> {
    let digits = text.iter().take_while(|byte| byte.is_ascii_digit());
    let mut value = None;
    for digit in digits {
        let digit = u32::from(digit.saturating_sub(b'0'));
        value = Some(
            value
                .unwrap_or(0_u32)
                .saturating_mul(10)
                .saturating_add(digit),
        );
    }
    value
}

/// Whether a path leads to a place where usually every user can write, or uses `..`.
pub(crate) fn is_writable(path: &[u8]) -> bool {
    let mut parts = path
        .split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".");
    if parts.clone().any(|part| part == b"..") {
        return true;
    }
    let (mut first, mut second) = (parts.next(), parts.next());
    // `/var/run` is a link to `/run`.
    if first == Some(b"var".as_slice()) && second == Some(b"run".as_slice()) {
        first = second;
        second = parts.next();
    }
    path.starts_with(b"/")
        && matches!(
            (first, second),
            (Some(b"tmp"), _)
                | (Some(b"var"), Some(b"tmp" | b"lock"))
                | (Some(b"usr"), Some(b"tmp"))
                | (Some(b"dev"), Some(b"shm" | b"mqueue"))
                | (Some(b"run"), Some(b"shm" | b"lock" | b"user"))
        )
}

/// The directory without its last `/`, and the name.
pub(crate) fn split_path(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(at) => (
            path.get(..at).unwrap_or_default(),
            path.get(at.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (b"".as_slice(), path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Lines and words, for example `1:auth|required`.
    fn read(text: &str) -> Vec<String> {
        Rules::new(text.as_bytes())
            .map(|rule| {
                if rule.is_open {
                    return std::format!("{}:open", rule.line);
                }
                let words: Vec<String> = rule
                    .words()
                    .map(|word| word.bytes().map(char::from).collect())
                    .collect();
                let mark = if rule.is_joined { "!" } else { "" };
                std::format!("{}:{}{mark}", rule.line, words.join("|"))
            })
            .collect()
    }

    #[test]
    fn rules() {
        assert_eq!(read(""), [""; 0]);
        assert_eq!(read("\n \t\n# a\n  # b"), [""; 0]);
        assert_eq!(read("a b\n\nc\td # e\nf#g"), ["1:a|b", "3:c|d", "4:f"]);
        assert_eq!(read("a\r\n\r\n"), ["1:a\r", "2:\r"]);
    }

    #[test]
    fn continued_rules() {
        assert_eq!(read("a \\\n  b\\  \nc\nd"), ["1:a|b|c", "4:d"]);
        // A backslash in the middle is a letter.
        assert_eq!(read("a\\b c"), ["1:a\\b|c"]);
        // A comment that ends with a backslash is not continued.
        assert_eq!(read("a # b \\\nc"), ["1:a", "2:c"]);
        // Blank lines and comments end the rule.
        assert_eq!(read("a \\\n\nb"), ["1:a!", "3:b"]);
        assert_eq!(read("a \\\n# b\nc"), ["1:a!", "3:c"]);
        assert_eq!(read("\\\n\nb"), ["3:b"]);
        assert_eq!(read("a\nb \\\n"), ["1:a", "2:open"]);
        assert_eq!(read("\\"), ["1:open"]);
    }

    #[test]
    fn brackets() {
        assert_eq!(read("[a b]c [d\\]e] []"), ["1:a b|c|d]e|"]);
        assert_eq!(read("[a \\\n  b] c"), ["1:a  b|c"]);
        assert_eq!(read("a[b c]"), ["1:a[b|c]"]);
        // A comment sign counts in brackets, too.
        assert_eq!(read("[a #b] c"), ["1:a "]);
        let rule = Rules::new(b"a [b c").next().expect("a rule");
        let open: Vec<bool> = rule.words().map(|word| word.is_open).collect();
        assert_eq!(open, [false, true]);
    }

    #[test]
    fn words() {
        let rule = Rules::new(b"-Auth file=/a/b [file=\\]]").next();
        let rule = rule.expect("a rule");
        let words: Vec<Word<'_>> = rule.words().collect();
        assert!(words[0].without_dash().is_ignoring_case("auth"));
        assert!(!words[0].is("-auth") && words[0].is("-Auth"));
        assert_eq!(words[1].after("file="), Some(b"/a/b".as_slice()));
        assert!(words[2].is("file=]") && words[2].starts_with("file="));
    }

    #[test]
    fn numbers() {
        assert_eq!(number(b"5"), Some(5));
        assert_eq!(number(b"12abc"), Some(12));
        assert_eq!(number(b"99999999999"), Some(u32::MAX));
        for text in [b"".as_slice(), b"-1", b"x", b" 1"] {
            assert_eq!(number(text), None);
        }
        for (text, value) in [
            ("5", Some(5)),
            ("+5", Some(5)),
            ("-0", Some(0)),
            ("-5", Some(u32::MAX)),
            // The number ends at the `x`.
            ("0x5", Some(0)),
            ("+", None),
            ("+-5", None),
            ("", None),
        ] {
            assert_eq!(signed_number(text.as_bytes()), value, "{text}");
        }
    }

    #[test]
    fn size_of_a_rule() {
        let sizes = |text: &str| -> Vec<usize> {
            Rules::new(text.as_bytes()).map(|rule| rule.size).collect()
        };
        assert_eq!(sizes("a b\n  c # d\ne"), [3, 7, 1]);
        // Both lines and the end of the first one.
        assert_eq!(sizes("# x\na \\\nb"), [5]);
    }

    #[test]
    fn writable_places() {
        for path in [
            "/tmp/a",
            "//tmp//a",
            "/./tmp/a",
            "/var/tmp/a",
            "/dev/shm/a",
            "/run/user/1000/a",
            "/var/run/user/1000/a",
            "/usr/bin/../../home/a",
            "../a",
        ] {
            assert!(is_writable(path.as_bytes()), "{path}");
        }
        for path in ["/usr/bin/a", "/opt/tmp/a", "tmp/a", "/run/a", "/var/run/a", "", "/"] {
            assert!(!is_writable(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn encodings() {
        assert!(is_utf16(b"\xFF\xFEa\0"));
        assert!(is_utf16(b"a\0u\0"));
        assert!(is_utf16(b"\0a\0u"));
        assert!(!is_utf16(b"auth") && !is_utf16(b""));
        assert_eq!(misleading("\u{202E}a".as_bytes()), Some(3));
        assert_eq!(misleading("\u{A0}".as_bytes()), Some(2));
        assert_eq!(misleading(b"\x1B["), Some(1));
        for text in ["a", "\t", "\r", "\u{E9}", ""] {
            assert_eq!(misleading(text.as_bytes()), None);
        }
    }

    #[test]
    fn paths() {
        assert_eq!(split_path(b"/a/b"), (b"/a".as_slice(), b"b".as_slice()));
        assert_eq!(split_path(b"b"), (b"".as_slice(), b"b".as_slice()));
        assert_eq!(split_path(b"/a/"), (b"/a".as_slice(), b"".as_slice()));
    }
}
