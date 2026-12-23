//! Lines, sections, settings and words of a unit file.
//!
//! Nothing in this module implements `Debug`.

use crate::command::{is_blank, trim_start, Span, Words};

/// What was unusual about a line.
#[derive(Clone, Copy, Default)]
pub(crate) struct Notes {
    /// Longer than the buffer. The text is not complete.
    pub(crate) too_long: bool,
    /// Ends at a NUL byte.
    pub(crate) nul: bool,
    /// Ends with a carriage return and a newline, in either order.
    pub(crate) carriage_return: bool,
    /// Starts or ends at a NUL byte or a single carriage return, or starts with a
    /// byte order mark in the middle of the file. The manual does not say how
    /// systemd divides such text.
    pub(crate) split: bool,
    /// The manual does not say whether the line continues.
    pub(crate) unclear: bool,
}

/// A line together with the lines that continue it.
pub(crate) struct Line {
    /// Number of its first line, counted from 1.
    pub(crate) number: u32,
    /// Length of the text in the buffer.
    pub(crate) len: usize,
    pub(crate) notes: Notes,
}

impl Line {
    fn append(&mut self, buffer: &mut [u8], text: &[u8]) {
        let end = self.len.saturating_add(text.len());
        match buffer.get_mut(self.len..end) {
            Some(target) if !self.notes.too_long => {
                target.copy_from_slice(text);
                self.len = end;
            }
            _ => self.notes.too_long = true,
        }
    }
}

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// How a line ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// With a newline or with the file.
    Usual,
    /// With a carriage return next to a newline or to the end of the file.
    CarriageReturn,
    /// With a carriage return alone.
    SingleReturn,
    Nul,
}

/// Reads the lines of a file. Comments and empty lines are left out.
///
/// A NUL byte and a single carriage return end a line too. Otherwise a comment
/// could hide a setting behind them that systemd applies.
pub(crate) struct Reader<'a> {
    rest: Option<&'a [u8]>,
    /// Newlines count, the other ends do not.
    number: u32,
    /// The rest starts behind a NUL byte or a single carriage return.
    in_line: bool,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        // A byte order mark in front of the text.
        let text = bytes.strip_prefix(BYTE_ORDER_MARK).unwrap_or(bytes);
        Self {
            rest: Some(text),
            number: 0,
            in_line: false,
        }
    }

    /// The next line of the file without its end.
    fn physical(&mut self) -> Option<(&'a [u8], End)> {
        let rest = self.rest?;
        if !self.in_line {
            self.number = self.number.saturating_add(1);
        }
        let Some(at) = rest.iter().position(|byte| b"\n\r\0".contains(byte)) else {
            self.rest = None;
            return Some((rest, End::Usual));
        };
        let behind = rest.get(at.saturating_add(1)..).unwrap_or_default();
        let (end, next) = match (rest.get(at), behind) {
            (Some(b'\n'), [b'\r', next @ ..]) | (Some(b'\r'), [b'\n', next @ ..]) => {
                (End::CarriageReturn, next)
            }
            (Some(b'\n'), _) => (End::Usual, behind),
            (Some(b'\r'), []) => (End::CarriageReturn, behind),
            (Some(b'\r'), _) => (End::SingleReturn, behind),
            _ => (End::Nul, behind),
        };
        self.rest = Some(next);
        self.in_line = matches!(end, End::SingleReturn | End::Nul);
        Some((rest.get(..at).unwrap_or_default(), end))
    }

    /// Copies the next line with a meaning to the start of `buffer`.
    pub(crate) fn next(&mut self, buffer: &mut [u8]) -> Option<Line> {
        let mut current: Option<Line> = None;
        loop {
            let mut split = self.in_line;
            let Some((mut text, end)) = self.physical() else {
                break;
            };
            split |= self.in_line;
            if let Some(without) = text.strip_prefix(BYTE_ORDER_MARK) {
                split = true;
                text = without;
            }
            let trimmed = trim_start(text);
            if matches!(trimmed.first(), Some(b'#' | b';')) {
                if let Some(line) = current.as_mut() {
                    line.notes.unclear |= trimmed.len() != text.len();
                }
                continue;
            }
            if current.is_none() {
                if trimmed.is_empty() {
                    continue;
                }
                text = trimmed;
            }
            let number = self.number;
            let line = current.get_or_insert_with(|| Line {
                number,
                len: 0,
                notes: Notes::default(),
            });
            line.notes.carriage_return |= end == End::CarriageReturn;
            line.notes.nul |= end == End::Nul;
            line.notes.split |= split;
            let slashes = text.iter().rev().take_while(|&&byte| byte == b'\\').count();
            let continues = slashes % 2 == 1;
            if !continues && trim_end(text).ends_with(b"\\") {
                line.notes.unclear = true;
            }
            if !continues {
                line.append(buffer, text);
                break;
            }
            let without = text.len().saturating_sub(1);
            line.append(buffer, text.get(..without).unwrap_or_default());
            line.append(buffer, b" ");
        }
        current
    }
}

/// Number of lines. A newline at the very end does not start another one.
pub(crate) fn count_lines(bytes: &[u8]) -> usize {
    let ends = bytes.iter().filter(|&&byte| byte == b'\n').count();
    let has_rest = bytes.last().is_some_and(|&byte| byte != b'\n');
    ends.saturating_add(usize::from(has_rest))
}

/// Removes blanks at the end.
pub(crate) fn trim_end(mut text: &[u8]) -> &[u8] {
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// Makes a range smaller, so that it has no blanks at its ends.
fn trim(text: &[u8], span: Span) -> Span {
    let inner = span.of(text);
    let without_start = trim_start(inner);
    let start = span
        .start
        .saturating_add(inner.len().saturating_sub(without_start.len()));
    Span {
        start,
        end: start.saturating_add(trim_end(without_start).len()),
    }
}

/// What a line says.
pub(crate) enum Statement {
    /// `[Name]`, without the brackets.
    Section(Span),
    /// Starts with a bracket, but is no section.
    BrokenSection,
    Setting {
        key: Span,
        value: Span,
    },
    /// Neither a section nor a setting.
    Other,
}

pub(crate) fn statement(text: &[u8]) -> Statement {
    let line = trim(
        text,
        Span {
            start: 0,
            end: text.len(),
        },
    );
    match line.of(text) {
        [b'[', _, .., b']'] => {
            return Statement::Section(Span {
                start: line.start.saturating_add(1),
                end: line.end.saturating_sub(1),
            })
        }
        [b'[', ..] => return Statement::BrokenSection,
        _ => {}
    }
    let Some(sign) = text.iter().position(|&byte| byte == b'=') else {
        return Statement::Other;
    };
    let key = trim(
        text,
        Span {
            start: line.start,
            end: sign,
        },
    );
    if key.start >= key.end {
        return Statement::Other;
    }
    let value = trim(
        text,
        Span {
            start: sign.saturating_add(1),
            end: line.end,
        },
    );
    Statement::Setting { key, value }
}

/// Reads yes or no. The manual names `1 yes true on` and `0 no false off`; other
/// letter case and the short forms are accepted too.
pub(crate) fn parse_bool(value: &[u8]) -> Option<bool> {
    let is = |names: &[&[u8]]| names.iter().any(|name| value.eq_ignore_ascii_case(name));
    if is(&[b"1", b"yes", b"y", b"true", b"t", b"on"]) {
        Some(true)
    } else if is(&[b"0", b"no", b"n", b"false", b"f", b"off"]) {
        Some(false)
    } else {
        None
    }
}

/// The words of one command or list.
pub(crate) struct UnitWords {
    pub(crate) words: Words,
    /// Where to go on. Larger than the start, unless the text is at its end.
    pub(crate) next: usize,
    /// A quote or escape is not as the manual describes it.
    pub(crate) unclear: bool,
}

/// Divides a value into words from `start` on. Quotes and escapes are resolved in
/// `text`, and `%%` becomes `%`. With `commands`, a word that is only an unquoted
/// `;` ends the command.
///
/// By the manual, quotes count only at the start of a word. They are removed
/// inside a word too, so that `/bin/s"h"` is seen, and marked as unclear if that
/// can change how the text is divided.
pub(crate) fn split_unit_words(text: &mut [u8], start: usize, commands: bool) -> UnitWords {
    let mut words = Words::new();
    let mut unclear = false;
    let mut read = start;
    // Never overtakes `read`.
    let mut write = start;
    let mut word: Option<usize> = None;
    let mut quote: Option<u8> = None;
    let mut quote_inside = false;

    while let Some(&byte) = text.get(read) {
        read = read.saturating_add(1);
        let next = text.get(read).copied();
        let ends_word = next.map_or(true, is_blank);
        match quote {
            Some(mark) if byte == mark => {
                quote = None;
                unclear |= !ends_word;
                continue;
            }
            Some(_) => unclear |= quote_inside && is_blank(byte),
            None if byte == b'\'' || byte == b'"' => {
                quote_inside = word.is_some();
                word = word.or(Some(write));
                quote = Some(byte);
                continue;
            }
            None if is_blank(byte) => {
                if let Some(start) = word.take() {
                    words.push(Span { start, end: write });
                }
                continue;
            }
            None if commands && byte == b';' && word.is_none() && ends_word => {
                return UnitWords {
                    words,
                    next: read,
                    unclear,
                };
            }
            None => {}
        }

        let begins = word.is_none();
        word = word.or(Some(write));
        let mut decoded = [byte, 0, 0, 0];
        let mut len = 1usize;
        if byte == b'%' && next == Some(b'%') {
            read = read.saturating_add(1);
        } else if byte == b'\\' {
            let after = text.get(read.saturating_add(1)).copied();
            if begins && quote.is_none() && next == Some(b';') && after.map_or(true, is_blank) {
                decoded = [b';', 0, 0, 0];
                read = read.saturating_add(1);
            } else if let Some(escape) = unescape(text.get(read..).unwrap_or_default()) {
                decoded = escape.bytes;
                len = escape.len;
                read = read.saturating_add(escape.used);
            } else {
                // Kept as it is.
                unclear = true;
            }
        }
        for &out in decoded.iter().take(len) {
            if let Some(slot) = text.get_mut(write) {
                *slot = out;
            }
            write = write.saturating_add(1);
        }
    }
    if let Some(start) = word {
        words.push(Span { start, end: write });
    }
    if quote.is_some() {
        words.incomplete = true;
    }
    UnitWords {
        words,
        next: read,
        unclear,
    }
}

struct Escape {
    bytes: [u8; 4],
    len: usize,
    /// Characters behind the backslash. Never fewer than `len`, less one.
    used: usize,
}

/// Reads an escape. `text` starts behind the backslash.
fn unescape(text: &[u8]) -> Option<Escape> {
    let single = |byte: u8, used: usize| {
        // A NUL character is not allowed.
        (byte != 0).then_some(Escape {
            bytes: [byte, 0, 0, 0],
            len: 1,
            used,
        })
    };
    let number = |digits: usize, radix: u32| {
        let digits = text.get(1..digits.saturating_add(1))?;
        digits.iter().try_fold(0u32, |number, &byte| {
            let digit = char::from(byte).to_digit(radix)?;
            number.checked_mul(radix)?.checked_add(digit)
        })
    };
    let unicode = |digits: usize| {
        let character = char::from_u32(number(digits, 16)?).filter(|&c| c != '\0')?;
        let mut bytes = [0u8; 4];
        let len = character.encode_utf8(&mut bytes).len();
        Some(Escape {
            bytes,
            len,
            used: digits.saturating_add(1),
        })
    };
    match *text.first()? {
        b'a' => single(7, 1),
        b'b' => single(8, 1),
        b't' => single(b'\t', 1),
        b'n' => single(b'\n', 1),
        b'v' => single(11, 1),
        b'f' => single(12, 1),
        b'r' => single(b'\r', 1),
        b's' => single(b' ', 1),
        byte @ (b'\\' | b'"' | b'\'') => single(byte, 1),
        b'x' => single(u8::try_from(number(2, 16)?).ok()?, 3),
        b'u' => unicode(4),
        b'U' => unicode(8),
        b'0'..=b'7' => {
            let digits = text.get(..3)?;
            let value = digits.iter().try_fold(0u32, |number, &byte| {
                let digit = char::from(byte).to_digit(8)?;
                number.checked_mul(8)?.checked_add(digit)
            })?;
            single(u8::try_from(value).ok()?, 3)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// Number and text of every line, and whether it is unclear.
    fn read(text: &str) -> Vec<(u32, String, bool)> {
        let mut reader = Reader::new(text.as_bytes());
        let mut buffer = [0u8; 64];
        let mut all = Vec::new();
        while let Some(line) = reader.next(&mut buffer) {
            let text = String::from_utf8_lossy(&buffer[..line.len]).into_owned();
            all.push((line.number, text, line.notes.unclear));
        }
        all
    }

    fn line(number: u32, text: &str, unclear: bool) -> (u32, String, bool) {
        (number, String::from(text), unclear)
    }

    #[test]
    fn lines_and_comments() {
        assert!(read("").is_empty());
        assert!(read("\n \n# a\n ; b\n").is_empty());
        assert_eq!(read("a\n  b\n"), [line(1, "a", false), line(2, "b", false)]);
        assert_eq!(read("\u{feff}a"), [line(1, "a", false)]);
    }

    #[test]
    fn continuation_lines() {
        assert_eq!(read("a\\\nb\nc"), [line(1, "a b", false), line(3, "c", false)]);
        // Comments between the parts are left out, also with a backslash.
        assert_eq!(read("a\\\n# x\n; y \\\nb"), [line(1, "a b", false)]);
        assert_eq!(read("a\\\n # x\nb"), [line(1, "a b", true)]);
        // An empty line ends the value.
        assert_eq!(read("a\\\n\nb"), [line(1, "a ", false), line(3, "b", false)]);
        assert_eq!(read("a\\"), [line(1, "a ", false)]);
        assert_eq!(read("a\\\\\nb"), [line(1, "a\\\\", true), line(2, "b", false)]);
        assert_eq!(read("a\\ \nb"), [line(1, "a\\ ", true), line(2, "b", false)]);
    }

    #[test]
    fn unusual_bytes() {
        let mut buffer = [0u8; 8];
        let line = Reader::new(b"a\0b\\\nc").next(&mut buffer).expect("a line");
        assert!(line.notes.nul);
        assert_eq!(line.len, 1);
        let line = Reader::new(b"ab\r\n").next(&mut buffer).expect("a line");
        assert!(line.notes.carriage_return && !line.notes.split);
        assert_eq!(line.len, 2);
    }

    /// Number, text and notes of every line: ends at NUL, ends with a carriage
    /// return, divided in an unusual way.
    fn ends(text: &str) -> Vec<(u32, String, [bool; 3])> {
        let mut reader = Reader::new(text.as_bytes());
        let mut buffer = [0u8; 64];
        let mut all = Vec::new();
        while let Some(line) = reader.next(&mut buffer) {
            let text = String::from_utf8_lossy(&buffer[..line.len]).into_owned();
            let notes = [line.notes.nul, line.notes.carriage_return, line.notes.split];
            all.push((line.number, text, notes));
        }
        all
    }

    #[test]
    fn unusual_line_ends() {
        let line = |number: u32, text: &str, notes: [bool; 3]| (number, String::from(text), notes);
        let split = [false, false, true];
        let returned = [false, true, false];
        // Text behind a comment is not hidden.
        assert_eq!(ends("# a\rb\nc"), [line(1, "b", split), line(2, "c", [false; 3])]);
        assert_eq!(ends("# a\0b"), [line(1, "b", split)]);
        assert_eq!(ends("a\rb"), [line(1, "a", split), line(1, "b", split)]);
        assert_eq!(ends("a\0b"), [line(1, "a", [true, false, true]), line(1, "b", split)]);
        assert_eq!(ends("a\r\n\r\nb\r"), [line(1, "a", returned), line(3, "b", returned)]);
        assert_eq!(ends("a\\\r\nb"), [line(1, "a b", returned)]);
        assert_eq!(ends("a\n\u{feff}b"), [line(1, "a", [false; 3]), line(2, "b", split)]);
    }

    #[test]
    fn length_limit() {
        let mut buffer = [0u8; 4];
        let mut reader = Reader::new(b"abcd\nabcde\nab\\\ncd\nx");
        let mut seen = Vec::new();
        while let Some(line) = reader.next(&mut buffer) {
            seen.push((line.number, line.notes.too_long));
        }
        assert_eq!(seen, [(1, false), (2, true), (3, true), (5, false)]);
    }

    #[test]
    fn number_of_lines() {
        assert_eq!(count_lines(b""), 0);
        assert_eq!(count_lines(b"\n"), 1);
        assert_eq!(count_lines(b"a"), 1);
        assert_eq!(count_lines(b"a\n"), 1);
        assert_eq!(count_lines(b"a\nb"), 2);
    }

    fn setting(text: &str) -> Option<(&str, &str)> {
        match statement(text.as_bytes()) {
            Statement::Setting { key, value } => {
                Some((&text[key.start..key.end], &text[value.start..value.end]))
            }
            _ => None,
        }
    }

    #[test]
    fn statements() {
        assert_eq!(setting("A=b"), Some(("A", "b")));
        assert_eq!(setting("A = b = c "), Some(("A", "b = c")));
        assert_eq!(setting("A="), Some(("A", "")));
        assert_eq!(setting("A= "), Some(("A", "")));
        assert_eq!(setting("=b"), None);
        assert_eq!(setting(" ="), None);
        assert_eq!(setting("A"), None);
        assert_eq!(setting(""), None);
        for (text, name) in [("[Service]", "Service"), ("[Unit] ", "Unit")] {
            let found = match statement(text.as_bytes()) {
                Statement::Section(span) => &text[span.start..span.end],
                _ => "",
            };
            assert_eq!(found, name);
        }
        for text in ["[Service", "[]", "[", "[A]=b"] {
            assert!(matches!(
                statement(text.as_bytes()),
                Statement::BrokenSection
            ));
        }
    }

    #[test]
    fn yes_and_no() {
        for text in ["1", "yes", "true", "on", "True", "Y"] {
            assert_eq!(parse_bool(text.as_bytes()), Some(true));
        }
        for text in ["0", "no", "false", "off", "OFF", "n"] {
            assert_eq!(parse_bool(text.as_bytes()), Some(false));
        }
        for text in ["", "ture", "2", "\"yes\"", "%i"] {
            assert_eq!(parse_bool(text.as_bytes()), None);
        }
    }

    /// Words of all commands, and whether something is unclear or incomplete.
    fn split(text: &str) -> (Vec<Vec<String>>, bool, bool) {
        let mut bytes = text.as_bytes().to_vec();
        let mut all = Vec::new();
        let mut start = 0;
        let mut unclear = false;
        let mut incomplete = false;
        while start < bytes.len() {
            let found = split_unit_words(&mut bytes, start, true);
            assert!(found.next > start);
            start = found.next;
            unclear |= found.unclear;
            incomplete |= found.words.incomplete;
            all.push(
                (0..found.words.len())
                    .filter_map(|index| found.words.get(index))
                    .map(|span| String::from_utf8_lossy(span.of(&bytes)).into_owned())
                    .collect(),
            );
        }
        (all, unclear, incomplete)
    }

    /// Words of a single command without anything unusual.
    fn plain(text: &str) -> Vec<String> {
        let (mut all, unclear, incomplete) = split(text);
        assert!(!unclear && !incomplete);
        assert_eq!(all.len(), 1);
        all.remove(0)
    }

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(plain("/bin/a  'b c' \"d e\""), ["/bin/a", "b c", "d e"]);
        assert_eq!(plain(r"/bin/s\x68 \163h a\sb"), ["/bin/sh", "sh", "a b"]);
        assert_eq!(plain(r"\u0073h \U00000073h '\\x \' y'"), ["sh", "sh", "\\x ' y"]);
        assert_eq!(plain("a --b=\"c\" ''"), ["a", "--b=c", ""]);
        assert_eq!(plain("50%% %i %"), ["50%", "%i", "%"]);
        assert_eq!(plain("a # b"), ["a", "#", "b"]);
    }

    #[test]
    fn unclear_words() {
        for (text, expected) in [
            (r"s\h", "s\\h"),
            (r"\x00", "\\x00"),
            (r"\x7", "\\x7"),
            (r"\999", "\\999"),
            (r"\ud800", "\\ud800"),
            (r"'/bin/'sh", "/bin/sh"),
        ] {
            let (all, unclear, _) = split(text);
            assert!(unclear);
            assert_eq!(all, [[expected]]);
        }
        assert!(split("--a=\"b c\"").1);
        assert!(split("'a b").2);
        assert!(split("\\").1);
    }

    #[test]
    fn several_commands() {
        let (all, unclear, _) = split("a b ; c ;");
        assert!(!unclear);
        assert_eq!(all, [&["a", "b"][..], &["c"]]);
        assert_eq!(plain(r"a \; ';' b;"), ["a", ";", ";", "b;"]);
        assert_eq!(split("; a").0.len(), 2);
    }
}
