//! Words and lines of a sudoers file, read as sudo does.
//!
//! Types of this module that hold text from the input have no `Debug`.

use crate::finding::Place;

/// Whether the text is UTF-16, which looks like nonsense to sudo and to this crate.
pub(crate) fn is_utf16(text: &[u8]) -> bool {
    match text {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => true,
        [0, second, ..] => *second != 0,
        [_, 0, _, 0, ..] => true,
        _ => false,
    }
}

/// Length of a character at the start of `rest` that a reader does not see, or that
/// looks like a blank and is none.
fn misleading(rest: &[u8]) -> Option<usize> {
    match rest {
        // A carriage return is only allowed in front of a line feed.
        [b'\r', b'\n', ..] => None,
        [0x01..=0x08 | 0x0B..=0x1F | 0x7F, ..] => Some(1),
        // U+0080 to U+00A0 and U+00AD.
        [0xC2, 0x80..=0xA0 | 0xAD, ..] => Some(2),
        // U+061C.
        [0xD8, 0x9C, ..] => Some(2),
        // U+1680, U+2000 to U+200F, U+2028 to U+202F, U+205F to U+206F, U+3000.
        [0xE1, 0x9A, 0x80, ..]
        | [0xE2, 0x80, 0x80..=0x8F | 0xA8..=0xAF, ..]
        | [0xE2, 0x81, 0x9F..=0xAF, ..]
        | [0xE3, 0x80, 0x80, ..] => Some(3),
        // U+FEFF.
        [0xEF, 0xBB, 0xBF, ..] => Some(3),
        // U+E0000 to U+E007F.
        [0xF3, 0xA0, 0x80 | 0x81, _, ..] => Some(4),
        _ => None,
    }
}

/// Calls `found` with the line of each misleading character and each NUL byte;
/// `true` stands for NUL.
pub(crate) fn odd_characters(text: &[u8], mut found: impl FnMut(u32, bool)) {
    let mut rest = text;
    let mut line = 1_u32;
    while let Some((&first, after)) = rest.split_first() {
        if first == 0 {
            found(line, true);
        }
        if let Some(length) = misleading(rest) {
            found(line, false);
            rest = rest.get(length..).unwrap_or_default();
            continue;
        }
        if first == b'\n' {
            line = line.saturating_add(1);
        }
        rest = after;
    }
}

/// A word as it stands in the text.
#[derive(Clone, Copy)]
pub(crate) struct Word<'a> {
    raw: &'a [u8],
    /// The inside of double quotes, where only `\"` is an escape.
    is_quoted: bool,
}

impl<'a> Word<'a> {
    #[cfg(test)]
    pub(crate) const fn plain(raw: &'a [u8]) -> Self {
        Self {
            raw,
            is_quoted: false,
        }
    }

    pub(crate) const fn raw(self) -> &'a [u8] {
        self.raw
    }

    /// The bytes that sudo works with.
    pub(crate) const fn bytes(self) -> Bytes<'a> {
        Bytes {
            rest: self.raw,
            is_quoted: self.is_quoted,
        }
    }

    pub(crate) fn is(self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    pub(crate) fn is_same(self, other: Word<'_>) -> bool {
        self.bytes().eq(other.bytes())
    }

    pub(crate) fn starts_with(self, byte: u8) -> bool {
        self.bytes().next() == Some(byte)
    }

    /// The keyword `ALL`. In quotes it is an ordinary name.
    pub(crate) fn is_all(self) -> bool {
        !self.is_quoted && self.raw == b"ALL"
    }

    /// The name of an alias, if the word can be one.
    pub(crate) fn alias(self) -> Option<&'a [u8]> {
        let is_alias = !self.is_quoted
            && self.raw.first().is_some_and(u8::is_ascii_uppercase)
            && self.raw.iter().all(|&b| is_alias_byte(b))
            && self.raw != b"ALL";
        is_alias.then_some(self.raw)
    }
}

/// Bytes of a [`Word`] without escapes and continued lines.
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
    is_quoted: bool,
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            let (&first, after) = self.rest.split_first()?;
            if first != b'\\' {
                self.rest = after;
                return Some(first);
            }
            if let Some(next) = continuation(self.rest) {
                self.rest = without_blanks(next);
                continue;
            }
            let (byte, next) = match after {
                [b'"', next @ ..] => (b'"', next),
                [b'x', high, low, next @ ..] if !self.is_quoted => {
                    match (hexadecimal(*high), hexadecimal(*low)) {
                        (Some(high), Some(low)) => ((high << 4) | low, next),
                        _ => (b'x', after.get(1..).unwrap_or_default()),
                    }
                }
                [byte, next @ ..] if !self.is_quoted => (*byte, next),
                _ => (b'\\', after),
            };
            self.rest = next;
            return Some(byte);
        }
    }
}

const fn hexadecimal(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

const fn is_alias_byte(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
}

fn without_blanks(text: &[u8]) -> &[u8] {
    let blanks = text.iter().take_while(|&&b| is_blank(b)).count();
    text.get(blanks..).unwrap_or_default()
}

/// The text behind a line end at the start of `text`. A NUL byte ends a line too:
/// sudo does not see what stands behind it.
fn behind_line_end(text: &[u8]) -> Option<&[u8]> {
    match text {
        [b'\n', rest @ ..] | [b'\r', b'\n', rest @ ..] => Some(rest),
        [0, rest @ ..] => {
            let hidden = rest.iter().take_while(|&&b| b != b'\n').count();
            // Without a line end, this is the end of the text.
            Some(rest.get(hidden..)?.get(1..).unwrap_or_default())
        }
        _ => None,
    }
}

/// The text behind a backslash that joins two lines.
fn continuation(text: &[u8]) -> Option<&[u8]> {
    let rest = text.strip_prefix(b"\\")?;
    behind_line_end(without_blanks(rest))
}

/// A tag in front of a command, or an option such as `CWD=/tmp`.
#[derive(Clone, Copy)]
pub(crate) enum Label<'a> {
    /// `NOPASSWD:`
    Tag(Tag),
    /// The word behind the equals sign.
    Option(SpecOption, Word<'a>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tag {
    /// `true` for `PASSWD`
    Password(bool),
    Setenv(bool),
    Follow,
    Intercept(bool),
    /// About logs, mail or `NOEXEC`.
    Other,
}

const TAGS: [(&[u8], Tag); 16] = [
    (b"EXEC", Tag::Other),
    (b"FOLLOW", Tag::Follow),
    (b"INTERCEPT", Tag::Intercept(true)),
    (b"LOG_INPUT", Tag::Other),
    (b"LOG_OUTPUT", Tag::Other),
    (b"MAIL", Tag::Other),
    (b"NOEXEC", Tag::Other),
    (b"NOFOLLOW", Tag::Other),
    (b"NOINTERCEPT", Tag::Intercept(false)),
    (b"NOLOG_INPUT", Tag::Other),
    (b"NOLOG_OUTPUT", Tag::Other),
    (b"NOMAIL", Tag::Other),
    (b"NOPASSWD", Tag::Password(false)),
    (b"NOSETENV", Tag::Setenv(false)),
    (b"PASSWD", Tag::Password(true)),
    (b"SETENV", Tag::Setenv(true)),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecOption {
    AppArmor,
    Chroot,
    Cwd,
    /// Not known to sudo-rs.
    Other,
}

const SPEC_OPTIONS: [(&[u8], SpecOption); 10] = [
    (b"APPARMOR_PROFILE", SpecOption::AppArmor),
    (b"CHROOT", SpecOption::Chroot),
    (b"CWD", SpecOption::Cwd),
    (b"LIMITPRIVS", SpecOption::Other),
    (b"NOTAFTER", SpecOption::Other),
    (b"NOTBEFORE", SpecOption::Other),
    (b"PRIVS", SpecOption::Other),
    (b"ROLE", SpecOption::Other),
    (b"TIMEOUT", SpecOption::Other),
    (b"TYPE", SpecOption::Other),
];

/// Whether this name cannot be given to an alias.
pub(crate) fn is_reserved(name: &[u8]) -> bool {
    name == b"ALL" || SPEC_OPTIONS.iter().any(|(option, _)| *option == name)
}

/// What a rule says about the arguments of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    /// Nothing, so every argument is allowed.
    Any,
    /// `""`
    Nothing,
    /// Exactly these.
    Fixed,
    /// With `*`, `?` or `[`.
    Open,
    /// `^…$`
    Regex,
}

/// Arguments as they stand in the text.
#[derive(Clone, Copy)]
pub(crate) struct Args<'a> {
    pub(crate) raw: &'a [u8],
    pub(crate) shape: Shape,
}

impl Args<'_> {
    pub(crate) const ANY: Self = Self {
        raw: &[],
        shape: Shape::Any,
    };

    /// The only wildcard is a `*` that stands alone at the end.
    pub(crate) fn has_only_last_star(self) -> bool {
        self.raw.strip_suffix(b"*").is_some_and(|rest| {
            rest.last().map_or(true, |&b| is_blank(b))
                && !rest.iter().any(|b| matches!(b, b'*' | b'?' | b'['))
        })
    }
}

/// One item of a `Defaults` line.
#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) place: Place,
    pub(crate) is_negated: bool,
    pub(crate) name: &'a [u8],
    pub(crate) operator: Operator,
    /// Present if there is an operator.
    pub(crate) value: Option<Word<'a>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operator {
    /// Only the name.
    None,
    Set,
    Add,
    Remove,
}

/// A position in a text.
#[derive(Clone, Copy)]
pub(crate) struct Cursor<'a> {
    rest: &'a [u8],
    line: u32,
    file: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) const fn new(file: usize, text: &'a [u8]) -> Self {
        Self {
            rest: text,
            line: 1,
            file,
        }
    }

    pub(crate) const fn place(&self) -> Place {
        Place {
            file: self.file,
            line: self.line,
        }
    }

    /// Bytes from here to the end of the text.
    pub(crate) const fn left(&self) -> usize {
        self.rest.len()
    }

    pub(crate) fn byte(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    fn skip(&mut self, count: usize) {
        self.rest = self.rest.get(count..).unwrap_or_default();
    }

    /// Takes `length` bytes, which contain no line end.
    fn split(&mut self, length: usize) -> &'a [u8] {
        let (taken, rest) = self.rest.split_at_checked(length).unwrap_or((self.rest, &[]));
        self.rest = rest;
        taken
    }

    /// Goes to `rest`, which begins behind a line end or a hidden one.
    fn next_line(&mut self, rest: &'a [u8]) {
        let length = self.rest.len().saturating_sub(rest.len());
        let taken = self.rest.get(..length).unwrap_or_default();
        if taken.last() == Some(&b'\n') {
            self.line = self.line.saturating_add(1);
        }
        self.rest = rest;
    }

    /// Goes over blanks and joined lines.
    pub(crate) fn skip_blanks(&mut self) {
        loop {
            self.rest = without_blanks(self.rest);
            match continuation(self.rest) {
                Some(rest) => self.next_line(rest),
                None => return,
            }
        }
    }

    /// Whether a comment begins here. `#` with a number is a user ID.
    fn is_comment(&self) -> bool {
        match self.rest {
            [b'#', digit, ..] if digit.is_ascii_digit() => false,
            [b'#', b'-', digit, ..] if digit.is_ascii_digit() => false,
            [b'#', ..] => true,
            _ => false,
        }
    }

    /// Whether the line ends here, except for blanks and a comment.
    pub(crate) fn is_end(&mut self) -> bool {
        self.skip_blanks();
        self.rest.is_empty() || self.is_comment() || behind_line_end(self.rest).is_some()
    }

    /// Goes to the next line that is not joined with this one.
    pub(crate) fn skip_line(&mut self) {
        while !self.rest.is_empty() {
            if self.is_comment() {
                let length = self
                    .rest
                    .iter()
                    .take_while(|b| !matches!(b, b'\n' | 0))
                    .count();
                self.skip(length);
            }
            if let Some(rest) = behind_line_end(self.rest) {
                self.next_line(rest);
                return;
            }
            if let Some(rest) = continuation(self.rest) {
                self.next_line(rest);
            } else {
                let is_escape = self.byte() == Some(b'\\');
                self.skip(if is_escape { 2 } else { 1 });
            }
        }
    }

    /// Takes this byte, with blanks in front of it.
    pub(crate) fn take(&mut self, byte: u8) -> bool {
        self.skip_blanks();
        let is_here = self.byte() == Some(byte);
        if is_here {
            self.skip(1);
        }
        is_here
    }

    /// Takes any number of `!`. `true` if it is odd.
    pub(crate) fn negation(&mut self) -> bool {
        let mut is_negated = false;
        while self.take(b'!') {
            is_negated = !is_negated;
        }
        is_negated
    }

    /// Text in double quotes. `None` if it is empty or does not end in this line; the
    /// position stays then.
    fn quoted(&mut self) -> Option<Word<'a>> {
        let mut next = *self;
        next.skip(1);
        let inside = next.rest;
        loop {
            if let Some(rest) = continuation(next.rest) {
                next.next_line(rest);
                continue;
            }
            if behind_line_end(next.rest).is_some() {
                return None;
            }
            match next.rest {
                [] => return None,
                [b'"', ..] => break,
                [b'\\', b'"', ..] => next.skip(2),
                _ => next.skip(1),
            }
        }
        let raw = inside.get(..inside.len().saturating_sub(next.rest.len()))?;
        if raw.is_empty() {
            return None;
        }
        next.skip(1);
        *self = next;
        Some(Word {
            raw,
            is_quoted: true,
        })
    }

    /// A run of bytes that `is_part` accepts, and of escapes that `is_escape` accepts.
    fn run(&self, start: usize, is_part: fn(u8) -> bool, is_escape: fn(u8) -> bool) -> usize {
        let mut length = start;
        loop {
            match self.rest.get(length..).unwrap_or_default() {
                rest @ [b'\\', byte, ..] if is_escape(*byte) && continuation(rest).is_none() => {
                    length += 2;
                }
                [byte, ..] if *byte != b'\\' && is_part(*byte) => length += 1,
                _ => return length,
            }
        }
    }

    /// A name, `#123`, `%group` or text in quotes.
    pub(crate) fn word(&mut self) -> Option<Word<'a>> {
        self.skip_blanks();
        if self.byte() == Some(b'"') {
            return self.quoted();
        }
        let prefix = match self.rest {
            [b'%', b':', ..] => 2,
            [b'%', ..] => 1,
            _ => 0,
        };
        let digits = match self.rest.get(prefix..).unwrap_or_default() {
            [b'#', b'-', ..] => Some(prefix + 2),
            [b'#', ..] => Some(prefix + 1),
            _ => None,
        };
        let length = match digits {
            Some(start) => {
                let end = self.run(start, |b| b.is_ascii_digit(), |_| false);
                if end == start {
                    return None;
                }
                end
            }
            None => self.run(prefix, is_word_byte, |b| !matches!(b, b'\t' | b'\n')),
        };
        if length == prefix {
            return None;
        }
        Some(Word {
            raw: self.split(length),
            is_quoted: false,
        })
    }

    /// A host name or an address. IPv6 addresses contain colons.
    pub(crate) fn host(&mut self) -> Option<Word<'a>> {
        self.skip_blanks();
        let length = self.run(
            0,
            |b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'/'),
            |_| false,
        );
        let colons = self.rest.iter().take(length).filter(|&&b| b == b':').count();
        if colons < 2 {
            return self.word();
        }
        Some(Word {
            raw: self.split(length),
            is_quoted: false,
        })
    }

    /// The path of a command, from the slash on.
    pub(crate) fn path(&mut self) -> Word<'a> {
        let length = self.run(0, is_path_byte, |b| {
            matches!(b, b',' | b':' | b'=' | b' ' | b'\t' | b'#')
        });
        Word {
            raw: self.split(length),
            is_quoted: false,
        }
    }

    /// A regular expression, from `^` to `$`. `false` if it does not end.
    pub(crate) fn regex(&mut self) -> bool {
        let length = self.run(1, |b| !matches!(b, b'$' | b'#' | b'\r' | b'\n' | 0), |b| {
            !matches!(b, b'\r' | b'\n' | 0)
        });
        self.skip(length);
        self.take(b'$')
    }

    /// The arguments behind a path. `None` if sudo does not accept them.
    pub(crate) fn arguments(&mut self) -> Option<Args<'a>> {
        self.skip_blanks();
        let start = self.rest;
        let mut is_word_start = true;
        let mut has_wildcard = false;
        if self.byte() == Some(b'^') {
            if !self.regex() {
                return None;
            }
            return Some(Args {
                raw: start.get(..start.len().saturating_sub(self.rest.len()))?,
                shape: Shape::Regex,
            });
        }
        let mut length = 0;
        loop {
            if let Some(rest) = continuation(self.rest) {
                self.next_line(rest);
                is_word_start = true;
                continue;
            }
            if behind_line_end(self.rest).is_some() {
                break;
            }
            match self.rest {
                [] | [b'#' | b':' | b',', ..] => break,
                [b' ' | b'\t', ..] => {
                    self.skip(1);
                    is_word_start = true;
                    continue;
                }
                // Only a word of its own ends the arguments.
                [b'='] if is_word_start => break,
                [b'=', next, ..] if is_word_start && !is_argument_byte(*next) => break,
                [b'\\', next, ..] => {
                    if !is_argument_escape(*next) {
                        return None;
                    }
                    self.skip(2);
                }
                [b'\\'] => return None,
                [byte, ..] => {
                    has_wildcard |= matches!(byte, b'*' | b'?' | b'[');
                    self.skip(1);
                }
            }
            is_word_start = false;
            length = start.len().saturating_sub(self.rest.len());
        }
        let raw = start.get(..length)?;
        let shape = if raw.is_empty() {
            Shape::Any
        } else if raw == b"\"\"" {
            Shape::Nothing
        } else if has_wildcard {
            Shape::Open
        } else {
            Shape::Fixed
        };
        Some(Args { raw, shape })
    }

    /// Checksums in front of a command. `None` if they cannot be read.
    pub(crate) fn digests(&mut self) -> Option<bool> {
        let mut has_digest = false;
        loop {
            self.skip_blanks();
            let is_digest = [b"sha224", b"sha256", b"sha384", b"sha512"]
                .iter()
                .any(|name| self.rest.starts_with(*name));
            if !is_digest {
                // `sha256:… , /bin/ls` is an error, but gives no fewer rights.
                return Some(has_digest);
            }
            self.skip(6);
            if !self.take(b':') {
                return None;
            }
            self.skip_blanks();
            let length = self.run(
                0,
                |b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='),
                |_| false,
            );
            if length == 0 {
                return None;
            }
            self.skip(length);
            has_digest = true;
            self.take(b',');
        }
    }

    /// The next tag or option in front of a command. `Err` if it has no value.
    pub(crate) fn label(&mut self) -> Result<Option<Label<'a>>, ()> {
        self.skip_blanks();
        let length = self.run(0, is_alias_byte, |_| false);
        let (name, rest) = self.rest.split_at_checked(length).unwrap_or_default();
        let sign = without_blanks(rest);
        let known = TAGS.iter().find(|(tag, _)| *tag == name);
        if let (Some((_, tag)), Some(b':')) = (known, sign.first()) {
            self.rest = sign;
            self.skip(1);
            return Ok(Some(Label::Tag(*tag)));
        }
        let mut next = *self;
        next.skip(length);
        let known = SPEC_OPTIONS.iter().find(|(option, _)| *option == name);
        if let Some((_, option)) = known {
            if next.take(b'=') {
                next.skip_blanks();
                let value = if next.byte() == Some(b'/') {
                    next.path()
                } else {
                    next.word().ok_or(())?
                };
                *self = next;
                return Ok(Some(Label::Option(*option, value)));
            }
        }
        Ok(None)
    }

    /// The next item of a `Defaults` line.
    pub(crate) fn setting(&mut self) -> Option<Setting<'a>> {
        let is_negated = self.negation();
        self.skip_blanks();
        let place = self.place();
        let length = self.run(0, |b| b.is_ascii_lowercase() || b == b'_', |_| false);
        if length == 0 {
            return None;
        }
        let name = self.split(length);
        self.skip_blanks();
        let operator = match self.rest {
            [b'=', ..] => Operator::Set,
            [b'+', b'=', ..] => Operator::Add,
            [b'-', b'=', ..] => Operator::Remove,
            _ => Operator::None,
        };
        let value = match operator {
            Operator::None => None,
            _ if is_negated => return None,
            Operator::Set | Operator::Add | Operator::Remove => {
                self.skip(if operator == Operator::Set { 1 } else { 2 });
                self.skip_blanks();
                Some(self.value()?)
            }
        };
        Some(Setting {
            place,
            is_negated,
            name,
            operator,
            value,
        })
    }

    fn value(&mut self) -> Option<Word<'a>> {
        if self.byte() == Some(b'"') {
            return self.quoted();
        }
        if self.byte() == Some(b'!') {
            return None;
        }
        let length = self.run(0, is_value_byte, |b| !matches!(b, b'\r' | b'\n'));
        if length == 0 {
            return None;
        }
        Some(Word {
            raw: self.split(length),
            is_quoted: false,
        })
    }

    /// `Defaults` at the start of a line. The byte is the sign directly behind it, one
    /// of `:`, `@`, `>`, `!`; otherwise a blank.
    pub(crate) fn defaults(&mut self) -> Option<u8> {
        let rest = self.rest.strip_prefix(b"Defaults")?;
        let sign = match rest.first() {
            Some(&sign @ (b':' | b'@' | b'>' | b'!')) => {
                self.skip(1);
                sign
            }
            Some(&byte) if is_word_byte(byte) => return None,
            _ => b' ',
        };
        self.skip(b"Defaults".len());
        Some(sign)
    }

    /// `#include` or `#includedir` at the very start of a line; `true` for a directory.
    /// `Err` if it looks like one but is a comment.
    pub(crate) fn hash_include(&mut self) -> Result<Option<bool>, ()> {
        let Some(rest) = self.rest.strip_prefix(b"#include") else {
            return Ok(None);
        };
        let (rest, is_directory) = match rest.strip_prefix(b"dir") {
            Some(rest) => (rest, true),
            None => (rest, false),
        };
        match rest.first() {
            Some(b' ' | b'\t') => {
                self.rest = rest;
                Ok(Some(is_directory))
            }
            Some(b'/' | b'"') => Err(()),
            _ => Ok(None),
        }
    }

    /// `@include` or `@includedir`; `true` for a directory.
    pub(crate) fn at_include(&mut self) -> Option<bool> {
        let rest = self.rest.strip_prefix(b"@include")?;
        let (rest, is_directory) = match rest.strip_prefix(b"dir") {
            Some(rest) => (rest, true),
            None => (rest, false),
        };
        if !matches!(rest.first(), Some(b' ' | b'\t' | b'"')) {
            return None;
        }
        self.rest = rest;
        Some(is_directory)
    }

    /// The path of an include.
    pub(crate) fn include_path(&mut self) -> Option<Word<'a>> {
        self.skip_blanks();
        if self.byte() == Some(b'"') {
            return self.quoted();
        }
        let length = self.run(0, |b| !b.is_ascii_whitespace() && b != 0, |b| {
            !matches!(b, b'\r' | b'\n' | 0)
        });
        if length == 0 {
            return None;
        }
        Some(Word {
            raw: self.split(length),
            is_quoted: false,
        })
    }
}

const fn is_word_byte(byte: u8) -> bool {
    !matches!(
        byte,
        0 | b'#'
            | b'>'
            | b'!'
            | b'='
            | b':'
            | b','
            | b'('
            | b')'
            | b' '
            | b'\t'
            | b'\r'
            | b'\n'
            | b'\\'
            | b'"'
    )
}

const fn is_path_byte(byte: u8) -> bool {
    !matches!(
        byte,
        0 | b',' | b':' | b'=' | b'\\' | b' ' | b'\t' | b'\r' | b'\n' | b'#'
    )
}

const fn is_value_byte(byte: u8) -> bool {
    !matches!(
        byte,
        0 | b'#' | b'=' | b',' | b' ' | b'\t' | b'\r' | b'\n' | b'\\' | b'"'
    )
}

/// Bytes that continue a word of arguments.
const fn is_argument_byte(byte: u8) -> bool {
    !matches!(
        byte,
        0 | b'#' | b'\\' | b':' | b',' | b' ' | b'\t' | b'\r' | b'\n'
    )
}

const fn is_argument_escape(byte: u8) -> bool {
    matches!(
        byte,
        b'*' | b'?' | b'[' | b']' | b'!' | b'^' | b':' | b'\\' | b',' | b'=' | b' ' | b'\t' | b'#'
    )
}

/// Room for one path, one list of arguments or one value.
pub(crate) const BUFFER: usize = 512;

/// A copy without escapes, to look at names in it. Never printed.
pub(crate) struct Buffer {
    bytes: [u8; BUFFER],
    len: usize,
    is_cut: bool,
}

impl Buffer {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0; BUFFER],
            len: 0,
            is_cut: false,
        }
    }

    /// Bytes in which wildcards stand for themselves. They get a backslash.
    pub(crate) fn literal(bytes: impl Iterator<Item = u8>) -> Self {
        let mut buffer = Self::new();
        buffer.push_literal(bytes);
        buffer
    }

    pub(crate) fn push_literal(&mut self, bytes: impl Iterator<Item = u8>) {
        for byte in bytes {
            if matches!(byte, b'*' | b'?' | b'[' | b'\\') {
                self.push(b'\\');
            }
            self.push(byte);
        }
    }

    /// Bytes as they are. A `*` stays a wildcard.
    pub(crate) fn pattern(bytes: impl Iterator<Item = u8>) -> Self {
        let mut buffer = Self::new();
        for byte in bytes {
            buffer.push(byte);
        }
        buffer
    }

    /// A path or arguments of a rule. Escaped wildcards keep their backslash, other
    /// escapes lose it, joined lines become a blank.
    pub(crate) fn command(raw: &[u8]) -> Self {
        let mut buffer = Self::new();
        let mut rest = raw;
        while let Some((&first, after)) = rest.split_first() {
            if let Some(next) = continuation(rest) {
                buffer.push(b' ');
                rest = next;
                continue;
            }
            rest = after;
            if first != b'\\' {
                buffer.push(first);
                continue;
            }
            let Some((&escaped, next)) = after.split_first() else {
                break;
            };
            if matches!(escaped, b'*' | b'?' | b'[' | b']' | b'!' | b'^' | b'\\') {
                buffer.push(b'\\');
            }
            buffer.push(escaped);
            rest = next;
        }
        buffer
    }

    pub(crate) fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        } else {
            self.is_cut = true;
        }
    }

    pub(crate) fn text(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }

    /// Whether something did not fit.
    pub(crate) const fn is_cut(&self) -> bool {
        self.is_cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn cursor(text: &str) -> Cursor<'_> {
        Cursor::new(0, text.as_bytes())
    }

    fn text(word: Option<Word<'_>>) -> Option<String> {
        word.map(|word| String::from_utf8(word.bytes().collect()).unwrap())
    }

    #[test]
    fn words() {
        let mut names = cursor("bob #1000 %wheel %#10 %:nis +net a\\ b \\x41c \"%two words\"");
        let mut read = Vec::new();
        while let Some(word) = text(names.word()) {
            read.push(word);
        }
        assert_eq!(
            read,
            ["bob", "#1000", "%wheel", "%#10", "%:nis", "+net", "a b", "Ac", "%two words"]
        );
        for bad in ["%", "%#", "#a", "\"\"", "\"open", "\"a\nb\"", "="] {
            assert_eq!(text(cursor(bad).word()), None, "{bad}");
        }
        // In quotes only `\"` is an escape.
        assert_eq!(text(cursor(r#""a\"b\x41""#).word()).as_deref(), Some(r#"a"b\x41"#));
        assert!(Word::plain(b"ADMINS_1").alias().is_some() && Word::plain(b"ALL").is_all());
        assert!(Word::plain(b"ALL").alias().is_none() && Word::plain(b"Admins").alias().is_none());
        assert_eq!(text(cursor("fe80::1/64 : b").host()).as_deref(), Some("fe80::1/64"));
        assert_eq!(text(cursor("cafe:b").host()).as_deref(), Some("cafe"));
    }

    #[test]
    fn lines() {
        let mut lines = cursor("a \\  \n b # c \\\nd\\\r\n e\n#1 f\0g\nh");
        assert_eq!(text(lines.word()).as_deref(), Some("a"));
        assert_eq!(text(lines.word()).as_deref(), Some("b"));
        assert_eq!(lines.place().line, 2);
        assert!(lines.is_end());
        lines.skip_line();
        assert_eq!(lines.place().line, 3);
        lines.skip_line();
        assert_eq!(lines.place().line, 5);
        assert_eq!(text(lines.word()).as_deref(), Some("#1"));
        assert_eq!(text(lines.word()).as_deref(), Some("f"));
        assert!(lines.is_end());
        lines.skip_line();
        assert_eq!(text(lines.word()).as_deref(), Some("h"));
        assert_eq!((lines.place().line, lines.left()), (6, 0));
    }

    #[test]
    fn line_stays_inside_the_text() {
        // The hidden end of a line without a line feed is no new line.
        let mut lines = cursor("a \\\0b");
        lines.word();
        assert!(lines.is_end());
        assert_eq!(lines.place().line, 1);
    }

    #[test]
    fn arguments() {
        let shape = |text: &str| cursor(text).arguments().map(|args| (args.raw.len(), args.shape));
        assert_eq!(shape(" , b"), Some((0, Shape::Any)));
        assert_eq!(shape("\"\""), Some((2, Shape::Nothing)));
        assert_eq!(shape("-a --b=c  # d"), Some((8, Shape::Fixed)));
        assert_eq!(shape("a = b"), Some((1, Shape::Fixed)));
        assert_eq!(shape("a\\, b\\*"), Some((7, Shape::Fixed)));
        assert_eq!(shape("a *"), Some((3, Shape::Open)));
        assert_eq!(shape("^a,b$ , c"), Some((5, Shape::Regex)));
        assert_eq!(shape("^a"), None);
        assert_eq!(shape("a\\n"), None);
        let star = |text: &str| cursor(text).arguments().unwrap().has_only_last_star();
        assert!(star("a *") && star("*") && !star("a*") && !star("a* *"));
    }

    #[test]
    fn labels_and_settings() {
        let mut tags = cursor("NOPASSWD : CWD=/a ALL");
        assert!(matches!(tags.label(), Ok(Some(Label::Tag(Tag::Password(false))))));
        assert!(matches!(tags.label(), Ok(Some(Label::Option(SpecOption::Cwd, _)))));
        assert!(matches!(tags.label(), Ok(None)));
        assert!(cursor("CWD= ,").label().is_err());

        let mut items = cursor("!a, b=\"c d\", e += f");
        assert!(items.setting().is_some_and(|item| item.is_negated && item.name == b"a"));
        assert!(items.take(b','));
        let item = items.setting().unwrap();
        assert!(item.operator == Operator::Set && item.value.unwrap().is("c d"));
        assert!(items.take(b','));
        assert!(items.setting().is_some_and(|item| item.operator == Operator::Add));
        assert!(items.is_end());
        assert!(cursor("!a=b").setting().is_none() && cursor("A").setting().is_none());
    }

    #[test]
    fn starts_of_lines() {
        assert_eq!(cursor("Defaults a").defaults(), Some(b' '));
        assert_eq!(cursor("Defaults:a b").defaults(), Some(b':'));
        assert_eq!(cursor("Defaultsa").defaults(), None);
        assert_eq!(cursor("#include /a").hash_include(), Ok(Some(false)));
        assert_eq!(cursor("#includedir\t/a").hash_include(), Ok(Some(true)));
        assert_eq!(cursor("#includedir/a").hash_include(), Err(()));
        assert_eq!(cursor("#included files").hash_include(), Ok(None));
        assert_eq!(cursor("@includedir /a").at_include(), Some(true));
        assert_eq!(cursor("@include \"/a\"").at_include(), Some(false));
        assert_eq!(cursor("@included /a").at_include(), None);
    }

    #[test]
    fn characters() {
        let count = |text: &[u8]| {
            let mut counts = (0, 0);
            odd_characters(text, |_, is_nul| {
                if is_nul {
                    counts.0 += 1;
                } else {
                    counts.1 += 1;
                }
            });
            counts
        };
        assert_eq!(count("a\tb\r\n\u{E4}".as_bytes()), (0, 0));
        assert_eq!(count("\u{A0}\u{202E}\u{200B}\r\0\x1B".as_bytes()), (1, 5));
        assert!(is_utf16(b"a\0b\0") && is_utf16(b"\0a") && !is_utf16(b"ab\0"));
    }

    #[test]
    fn copies() {
        assert_eq!(Buffer::command(b"a\\,b\\*").text(), b"a,b\\*");
        assert_eq!(Buffer::literal(b"a*".iter().copied()).text(), b"a\\*");
        let long = Buffer::pattern(core::iter::repeat(b'a').take(BUFFER + 1));
        assert!(long.is_cut() && long.text().len() == BUFFER);
        assert!(!Buffer::pattern(core::iter::repeat(b'a').take(BUFFER)).is_cut());
    }
}
