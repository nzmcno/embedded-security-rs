//! Lines, names, values and lists, read without a copy.
//!
//! No type here implements `Debug` or `Display`: the content may name machines,
//! people and files.

use core::net::IpAddr;

/// Longest text of an IP address: six groups of IPv6 and a dotted IPv4 address.
const MAX_ADDRESS: usize = 45;

/// White space inside a line.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | 0x0B | 0x0C)
}

/// Length of a continuation at the start of `rest`: a backslash, perhaps blanks, and
/// the end of the line. Blanks at the start of the next line belong to the text.
///
/// [`Lines`] leaves a line end inside a line only after such a backslash.
fn joint(rest: &[u8]) -> Option<usize> {
    let [b'\\', after @ ..] = rest else {
        return None;
    };
    let blanks = after.iter().take_while(|byte| is_blank(**byte)).count();
    (after.get(blanks) == Some(&b'\n')).then(|| blanks.saturating_add(2))
}

/// Removes white space at the end of a line.
fn trim_end(mut line: &[u8]) -> &[u8] {
    while let [rest @ .., last] = line {
        if !is_blank(*last) {
            break;
        }
        line = rest;
    }
    line
}

/// Removes white space and continuations at both ends.
fn trim(mut text: &[u8]) -> &[u8] {
    loop {
        if let Some(len) = joint(text) {
            text = text.get(len..).unwrap_or_default();
            continue;
        }
        match text {
            [first, rest @ ..] if is_blank(*first) => text = rest,
            _ => break,
        }
    }
    loop {
        text = trim_end(text);
        let line = text.strip_suffix(b"\n").map(trim_end);
        match line.and_then(|line| line.strip_suffix(b"\\")) {
            Some(rest) => text = rest,
            None => return text,
        }
    }
}

/// A name, a value or a part of one.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a>(&'a [u8]);

/// Content of a text, byte by byte, without continuations. Several blanks in a row
/// are one.
#[derive(Clone)]
struct Bytes<'a> {
    rest: &'a [u8],
    keeps_quotes: bool,
    after_blank: bool,
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            if let Some(len) = joint(self.rest) {
                self.rest = self.rest.get(len..)?;
                continue;
            }
            let (first, rest) = self.rest.split_first()?;
            self.rest = rest;
            let is_blank = is_blank(*first);
            let is_dropped = *first == b'"' && !self.keeps_quotes;
            if is_dropped || (is_blank && self.after_blank) {
                continue;
            }
            self.after_blank = is_blank;
            return Some(*first);
        }
    }
}

impl<'a> Text<'a> {
    pub(crate) const EMPTY: Text<'static> = Text(&[]);

    pub(crate) fn new(raw: &'a [u8]) -> Self {
        Self(trim(raw))
    }

    /// The content without double quotes.
    pub(crate) fn bytes(self) -> impl Iterator<Item = u8> + 'a {
        Bytes {
            rest: self.0,
            keeps_quotes: false,
            after_blank: false,
        }
    }

    /// The content as a name: in lower case and with quotes, since they do not
    /// belong around a name.
    fn name(self) -> impl Iterator<Item = u8> + 'a {
        Bytes {
            rest: self.0,
            keeps_quotes: true,
            after_blank: false,
        }
        .map(|byte| byte.to_ascii_lowercase())
    }

    /// The content as a name without blanks.
    pub(crate) fn compact(self) -> impl Iterator<Item = u8> + 'a {
        self.name().filter(|byte| !is_blank(*byte))
    }

    /// Whether there are double quotes. Yes and no, numbers and fixed words do not
    /// work with them.
    pub(crate) fn has_quotes(self) -> bool {
        self.0.contains(&b'"')
    }

    pub(crate) fn is_empty(self) -> bool {
        self.bytes().next().is_none()
    }

    /// Compares without regard to letter case. `word` has to be in lower case.
    pub(crate) fn is(self, word: &str) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(word.bytes())
    }

    /// Compares byte by byte.
    pub(crate) fn is_exactly(self, word: &str) -> bool {
        self.bytes().eq(word.bytes())
    }

    /// Whether the text was written like this, with the same blanks and quotes. Only
    /// letter case may differ.
    pub(crate) fn is_written(self, word: &str) -> bool {
        self.0.eq_ignore_ascii_case(word.as_bytes())
    }

    /// Whether both have the same content, without regard to letter case.
    pub(crate) fn matches(self, other: Text<'_>) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(other.bytes().map(|byte| byte.to_ascii_lowercase()))
    }

    /// Whether both are the same name of a share. Letter case does not matter, blanks
    /// do. Samba takes several blanks for one, ksmbd does not.
    pub(crate) fn is_same_share(self, other: Text<'_>, is_samba: bool) -> bool {
        if is_samba {
            self.name().eq(other.name())
        } else {
            self.0.eq_ignore_ascii_case(other.0)
        }
    }

    /// Whether this is the name `word`, given without blanks and in lower case.
    pub(crate) fn is_name(self, word: &str) -> bool {
        self.compact().eq(word.bytes())
    }

    pub(crate) fn contains(self, wanted: u8) -> bool {
        self.bytes().any(|byte| byte == wanted)
    }

    /// Compares the beginning without regard to letter case.
    pub(crate) fn starts_with(self, word: &str) -> bool {
        self.bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .take(word.len())
            .eq(word.bytes())
    }

    /// The byte behind each `%`.
    pub(crate) fn substitutions(self) -> impl Iterator<Item = u8> + 'a {
        let mut after_percent = false;
        self.bytes().filter(move |byte| {
            let is_letter = after_percent;
            after_percent = *byte == b'%';
            is_letter
        })
    }

    /// Splits at the first `separator`, which must not be a quote.
    pub(crate) fn cut(self, separator: u8) -> (Self, Option<Self>) {
        match self.0.iter().position(|byte| *byte == separator) {
            Some(at) => (
                Self(self.0.get(..at).unwrap_or_default()),
                self.0.get(at.saturating_add(1)..).map(Self),
            ),
            None => (self, None),
        }
    }

    /// The text without `prefix` at its start.
    pub(crate) fn without_prefix(self, prefix: u8) -> Self {
        match self.0 {
            [first, rest @ ..] if *first == prefix => Self(rest),
            _ => self,
        }
    }

    /// The text behind the last backslash: the user without the domain.
    pub(crate) fn without_domain(self) -> Self {
        let start = (0..self.0.len()).rev().find(|at| {
            let rest = self.0.get(*at..).unwrap_or_default();
            rest.first() == Some(&b'\\') && joint(rest).is_none()
        });
        match start {
            Some(at) => Self(self.0.get(at.saturating_add(1)..).unwrap_or_default()),
            None => self,
        }
    }

    pub(crate) fn number(self) -> Option<u32> {
        self.digits(10)
    }

    /// File permissions, for example `0755`.
    pub(crate) fn octal(self) -> Option<u32> {
        self.digits(8)
    }

    fn digits(self, radix: u32) -> Option<u32> {
        let mut number = None;
        for byte in self.bytes() {
            let digit = char::from(byte).to_digit(radix)?;
            number = Some(number.unwrap_or(0_u32).checked_mul(radix)?.checked_add(digit)?);
        }
        number
    }

    /// An IP address, perhaps in brackets.
    fn address(self) -> Option<IpAddr> {
        let mut buffer = [0_u8; MAX_ADDRESS];
        let mut len = 0_usize;
        for byte in self.bytes().filter(|byte| !matches!(byte, b'[' | b']')) {
            *buffer.get_mut(len)? = byte;
            len += 1;
        }
        let text = core::str::from_utf8(buffer.get(..len)?).ok()?;
        text.parse().ok()
    }

    /// An IP address, or a network with a length or a mask behind `/`. The number
    /// is the length of the prefix.
    pub(crate) fn network(self) -> Option<(IpAddr, u32)> {
        let (address, mask) = self.cut(b'/');
        let address = address.address()?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match mask {
            None => bits,
            Some(mask) => match (mask.number(), mask.address()) {
                (Some(prefix), _) if prefix <= bits => prefix,
                (None, Some(IpAddr::V4(mask))) if address.is_ipv4() => {
                    let mask = u32::from(mask);
                    let ones = mask.leading_ones();
                    if ones + mask.trailing_zeros() < 32 {
                        return None;
                    }
                    ones
                }
                _ => return None,
            },
        };
        // The part before an IPv4 address in IPv6 has 96 bits.
        match address.to_canonical() {
            IpAddr::V4(inner) if address.is_ipv6() && prefix >= 96 => {
                Some((IpAddr::V4(inner), prefix - 96))
            }
            _ => Some((address, prefix)),
        }
    }

    /// The entries of a list between blanks, commas and semicolons.
    pub(crate) fn words(self) -> Words<'a> {
        Words {
            rest: self.0,
            separators: b",;",
            has_quotes: true,
        }
    }

    /// The parts of a command, also inside quotes: everything that a shell may take
    /// for a name of a file.
    pub(crate) fn command_parts(self) -> Words<'a> {
        Words {
            rest: self.0,
            separators: b",;|&<>()=`\"'",
            has_quotes: false,
        }
    }

    /// The names between slashes, without empty ones and `.`.
    pub(crate) fn components(self) -> impl Iterator<Item = Text<'a>> + 'a {
        self.0
            .split(|byte| *byte == b'/')
            .map(Text)
            .filter(|part| !part.is_empty() && !part.is_exactly("."))
    }
}

/// Entries of a list. If `has_quotes` is set, nothing separates inside double quotes.
pub(crate) struct Words<'a> {
    rest: &'a [u8],
    /// In addition to white space.
    separators: &'static [u8],
    has_quotes: bool,
}

impl Words<'_> {
    fn separates(&self, byte: u8) -> bool {
        is_blank(byte) || self.separators.contains(&byte)
    }
}

impl<'a> Iterator for Words<'a> {
    type Item = Text<'a>;

    fn next(&mut self) -> Option<Text<'a>> {
        let mut rest = self.rest;
        loop {
            if let Some(len) = joint(rest) {
                rest = rest.get(len..)?;
                continue;
            }
            match rest {
                [first, after @ ..] if self.separates(*first) => rest = after,
                _ => break,
            }
        }
        let mut end = 0_usize;
        let mut is_quoted = false;
        loop {
            let ahead = rest.get(end..).unwrap_or_default();
            if let Some(len) = joint(ahead) {
                end = end.saturating_add(len);
                continue;
            }
            match ahead.first() {
                None => break,
                Some(b'"') if self.has_quotes => is_quoted = !is_quoted,
                Some(byte) if !is_quoted && self.separates(*byte) => break,
                Some(_) => {}
            }
            end = end.saturating_add(1);
        }
        let (word, after) = rest.split_at_checked(end)?;
        self.rest = after;
        if word.is_empty() {
            None
        } else {
            Some(Text(word))
        }
    }
}

/// The lines of a text with their numbers. Where `joins` is set, a line that ends
/// with a backslash includes the next one.
pub(crate) struct Lines<'a> {
    rest: Option<&'a [u8]>,
    number: u32,
    joins: bool,
}

impl<'a> Lines<'a> {
    pub(crate) const fn new(text: &'a [u8], joins: bool) -> Self {
        Self {
            rest: Some(text),
            number: 1,
            joins,
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let text = self.rest?;
        let number = self.number;
        // A comment does not continue.
        let joins = self.joins && !is_comment(text);
        let mut end = 0_usize;
        loop {
            let ahead = text.get(end..).unwrap_or_default();
            let Some(len) = ahead.iter().position(|byte| *byte == b'\n') else {
                self.rest = None;
                return Some((number, text));
            };
            self.number = self.number.saturating_add(1);
            let line = trim_end(ahead.get(..len).unwrap_or_default());
            end = end.saturating_add(len);
            if !(joins && line.ends_with(b"\\")) {
                self.rest = text.get(end.saturating_add(1)..);
                return Some((number, text.get(..end).unwrap_or_default()));
            }
            end = end.saturating_add(1);
        }
    }
}

/// Whether the first line of `text` is a comment.
fn is_comment(text: &[u8]) -> bool {
    let first = text.iter().find(|byte| !is_blank(**byte));
    matches!(first, Some(b'#' | b';'))
}

/// What a line says.
#[derive(Clone, Copy)]
pub(crate) enum Content<'a> {
    /// Empty or a comment.
    Nothing,
    Section {
        name: Text<'a>,
        /// It has a name and a closing bracket, and nothing follows. In ksmbd, there
        /// is no blank around the name, since that makes another name.
        is_clean: bool,
    },
    Setting {
        name: Text<'a>,
        value: Text<'a>,
    },
    /// None of these.
    Unclear,
}

impl<'a> Content<'a> {
    /// `cuts_comments`: a comment can begin in the middle of a line, as in ksmbd.
    pub(crate) fn parse(raw: &'a [u8], cuts_comments: bool) -> Self {
        let is_mark = |byte: &u8| matches!(byte, b'#' | b';');
        let raw = match raw.iter().position(is_mark) {
            Some(at) if cuts_comments => raw.get(..at).unwrap_or_default(),
            _ => raw,
        };
        let text = trim(raw);
        match text {
            [] | [b'#' | b';', ..] => Self::Nothing,
            [b'[', inner @ ..] => match inner.iter().position(|byte| *byte == b']') {
                Some(end) => {
                    let name = Text::new(inner.get(..end).unwrap_or_default());
                    let after = trim(inner.get(end.saturating_add(1)..).unwrap_or_default());
                    let is_trimmed = name.0.len() == end;
                    Self::Section {
                        name,
                        is_clean: after.is_empty()
                            && !name.is_empty()
                            && (is_trimmed || !cuts_comments),
                    }
                }
                None => Self::Section {
                    name: Text::new(inner),
                    is_clean: false,
                },
            },
            _ => match Text(text).cut(b'=') {
                (name, Some(value)) if !trim(name.0).is_empty() => Self::Setting {
                    name: Text::new(name.0),
                    value: Text::new(value.0),
                },
                _ => Self::Unclear,
            },
        }
    }
}

/// Whether a line that includes others hides something in them, or ends with a
/// backslash that does not continue it.
pub(crate) fn is_doubtful(raw: &[u8]) -> bool {
    let mut lines = raw.split(|byte| *byte == b'\n');
    let mut last = lines.next().unwrap_or_default();
    for line in lines {
        let first = line.iter().find(|byte| !is_blank(**byte));
        if matches!(first, Some(b'[' | b'#' | b';')) || line.contains(&b'=') {
            return true;
        }
        last = line;
    }
    last.iter().rfind(|byte| !is_blank(**byte)) == Some(&b'\\')
}

/// Whether a `#` or, if `semicolons` is set, a `;` follows a blank. Where comments
/// need a line of their own, it belongs to the value.
pub(crate) fn has_comment(value: Text<'_>, semicolons: bool) -> bool {
    let mut after_blank = true;
    for byte in value.bytes() {
        if after_blank && (byte == b'#' || (semicolons && byte == b';')) {
            return true;
        }
        after_blank = is_blank(byte);
    }
    false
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

/// Whether a line, or one that it includes, has characters that an editor hides or
/// that change the order of the text around them.
pub(crate) fn is_misleading(raw: &[u8]) -> bool {
    raw.split(|byte| *byte == b'\n').any(|line| {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn content(text: Text<'_>) -> String {
        String::from_utf8(text.bytes().collect()).expect("the tests use UTF-8")
    }

    fn words(text: &str) -> Vec<String> {
        Text::new(text.as_bytes()).words().map(content).collect()
    }

    /// Name and value of a setting.
    fn setting(text: &str, cuts_comments: bool) -> Option<(String, String)> {
        match Content::parse(text.as_bytes(), cuts_comments) {
            Content::Setting { name, value } => Some((content(name), content(value))),
            _ => None,
        }
    }

    #[test]
    fn lines_with_continuation() {
        let text = b"a = b \\\n  c\r\n# d \\\ne\\\r\nf\ng\\";
        let lines = |joins| -> Vec<(u32, &[u8])> { Lines::new(text, joins).collect() };
        let joined: [(u32, &[u8]); 4] = [
            (1, b"a = b \\\n  c\r"),
            (3, b"# d \\"),
            (4, b"e\\\r\nf"),
            (6, b"g\\"),
        ];
        assert_eq!(lines(true), joined);
        let numbers: Vec<u32> = lines(false).iter().map(|(number, _)| *number).collect();
        assert_eq!(numbers, [1, 2, 3, 4, 5, 6]);
        let empty: Vec<(u32, &[u8])> = Lines::new(b"", true).collect();
        assert_eq!(empty, [(1, b"".as_slice())]);
        assert_eq!(Lines::new(b"a\n", true).count(), 2);
    }

    #[test]
    fn settings() {
        for (text, name, value) in [
            ("guest ok = yes", "guest ok", "yes"),
            ("  guest ok=yes \r", "guest ok", "yes"),
            ("a = b = c", "a", "b = c"),
            ("a =", "a", ""),
            ("a = \"b c\"", "a", "b c"),
            ("a = b \\\n   c", "a", "b c"),
            ("a = \\\n\tb \\\n", "a", "b"),
            ("a = b\\ \t\n  c\\\nd", "a", "b cd"),
            ("a = b \t c", "a", "b c"),
            ("a \\\n = b", "a ", "b"),
        ] {
            let expected = Some((String::from(name.trim_end()), String::from(value)));
            assert_eq!(setting(text, false), expected, "{text:?}");
        }
        let expected = |value: &str| Some((String::from("a"), String::from(value)));
        assert_eq!(setting("a = b # c", false), expected("b # c"));
        assert_eq!(setting("a = b # c", true), expected("b"));
        assert_eq!(setting("a = b;c", true), expected("b"));
        for other in ["", " \t", "# a = b", " ; a = b", "[a]", "a", "= b", " \\\n = b"] {
            assert!(setting(other, false).is_none(), "{other:?}");
        }
    }

    #[test]
    fn sections() {
        for (text, wanted, clean) in [
            ("[global]", "global", true),
            (" [ My Share ] ", "myshare", true),
            ("[a] b", "a", false),
            ("[a", "a", false),
            ("[]", "", false),
        ] {
            match Content::parse(text.as_bytes(), false) {
                Content::Section { name, is_clean } => {
                    assert!(name.is_name(wanted), "{text:?}");
                    assert_eq!(is_clean, clean, "{text:?}");
                }
                _ => panic!("{text:?} is a section"),
            }
        }
        let with_comment = Content::parse(b"[a] # b", true);
        assert!(matches!(with_comment, Content::Section { is_clean: true, .. }));
        let with_blank = Content::parse(b"[ a]", true);
        assert!(matches!(with_blank, Content::Section { is_clean: false, .. }));
    }

    #[test]
    fn names() {
        let name = |text: &'static str| Text::new(text.as_bytes());
        assert!(name("Guest  OK").is_name("guestok"));
        assert!(name("guest \\\n ok").is_name("guestok"));
        assert!(!name("\"guest ok\"").is_name("guestok"));
        assert!(name("My  Share").is_same_share(name("my share"), true));
        assert!(!name("My  Share").is_same_share(name("my share"), false));
        assert!(!name("My Share").is_same_share(name("myshare"), true));
        assert!(name("A b").is_written("a b") && !name("a  b").is_written("a b"));
        assert!(name("\"a\"").has_quotes() && !name("a").has_quotes());
        assert!(name("DOMAIN\\root").without_domain().is("root"));
        assert!(name("ro\\\not").without_domain().is("root"));
        assert!(name("+root").without_prefix(b'+').is("root"));
        assert!(name("Root").is("root") && !name("Root").is_exactly("root"));
        assert!(name("Nobody").matches(name("nobody")));
    }

    #[test]
    fn lists() {
        assert_eq!(words("a, b\tc,,d"), ["a", "b", "c", "d"]);
        assert_eq!(words("\"a b\",c"), ["a b", "c"]);
        assert_eq!(words("\"a b"), ["a b"]);
        assert_eq!(words("a, \\\n b\\\n  c d\\\ne"), ["a", "b", "c", "de"]);
        assert_eq!(words("a;b ;c"), ["a", "b", "c"]);
        assert_eq!(words(""), [""; 0]);
        assert_eq!(words(" , "), [""; 0]);
        let text = "eth0, 192.0.2.1/24; \"lo;speed=1,capability=RSS\"";
        assert_eq!(words(text), ["eth0", "192.0.2.1/24", "lo;speed=1,capability=RSS"]);
        let command = Text::new(b"sh -c \"/a/b %s;'/c'>/d\"");
        let found: Vec<_> = command.command_parts().map(content).collect();
        assert_eq!(found, ["sh", "-c", "/a/b", "%s", "/c", "/d"]);
    }

    #[test]
    fn numbers() {
        let text = |text: &'static str| Text::new(text.as_bytes());
        assert_eq!(text("0755").octal(), Some(0o755));
        assert_eq!(text("0855").octal(), None);
        assert_eq!(text("445").number(), Some(445));
        assert_eq!(text("4294967295").number(), Some(u32::MAX));
        for bad in ["", "-1", "4294967296", "1 2", "0x1"] {
            assert_eq!(text(bad).number(), None, "{bad:?}");
        }
    }

    #[test]
    fn networks() {
        let network = |text: &str| Text::new(text.as_bytes()).network();
        let expected = |address: &str, prefix: u32| {
            Some((address.parse::<IpAddr>().expect("valid"), prefix))
        };
        assert_eq!(network("192.0.2.1"), expected("192.0.2.1", 32));
        assert_eq!(network("192.0.2.0/24"), expected("192.0.2.0", 24));
        assert_eq!(network("192.0.2.0/255.255.255.0"), expected("192.0.2.0", 24));
        assert_eq!(network("0.0.0.0/0.0.0.0"), expected("0.0.0.0", 0));
        assert_eq!(network("10.0.0.0/255.255.255.255"), expected("10.0.0.0", 32));
        assert_eq!(network("::/0"), expected("::", 0));
        assert_eq!(network("[2001:db8::]/32"), expected("2001:db8::", 32));
        assert_eq!(network("::ffff:192.0.2.0/120"), expected("192.0.2.0", 24));
        for bad in ["", "eth0", "192.0.2", "192.0.2.0/33", "192.0.2.0/255.0.255.0", "::/129"] {
            assert_eq!(network(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn substitutions() {
        let found = |text: &str| -> Vec<u8> {
            Text::new(text.as_bytes()).substitutions().collect()
        };
        assert_eq!(found("/x %u '%J' %"), b"uJ");
        assert_eq!(found("%%m"), b"%m");
        assert_eq!(found("/x"), b"");
    }

    #[test]
    fn paths() {
        let parts = |text: &str| -> Vec<String> {
            Text::new(text.as_bytes()).components().map(content).collect()
        };
        assert_eq!(parts("/srv//a/./b/"), ["srv", "a", "b"]);
        assert_eq!(parts("//."), [""; 0]);
        assert_eq!(parts("\"/etc\""), ["etc"]);
    }

    #[test]
    fn doubtful_lines() {
        for good in ["a = b", "a = b \\\n c", "a = b \\\n"] {
            assert!(!is_doubtful(good.as_bytes()), "{good:?}");
        }
        for bad in ["a = b \\\n c = d", "a \\\n [b]", "a \\\n # b", "a \\ ", "a \\"] {
            assert!(is_doubtful(bad.as_bytes()), "{bad:?}");
        }
        assert!(has_comment(Text::new(b"yes # no"), false));
        assert!(!has_comment(Text::new(b"yes ; no"), false));
        assert!(has_comment(Text::new(b"yes ; no"), true));
        assert!(!has_comment(Text::new(b"a#b"), true));
    }

    #[test]
    fn encodings() {
        assert!(is_utf16(b"\xFF\xFEa\0") && is_utf16(b"a\0b\0") && is_utf16(b"\0a"));
        assert!(!is_utf16(b"") && !is_utf16(b"a") && !is_utf16(b"ab\0"));
        for good in ["", "a\tb", "a\r", "caf\u{E9}", "a \\\r\nb"] {
            assert!(!is_misleading(good.as_bytes()), "{good:?}");
        }
        for bad in ["a\rb", "\u{1B}", "\u{7F}", "\u{202E}", "a\u{200B}"] {
            assert!(is_misleading(bad.as_bytes()), "{bad:?}");
        }
    }
}
