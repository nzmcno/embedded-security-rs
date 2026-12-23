//! Splitting a text into lines, as the two programs do it.

use crate::finding::{Finding, FindingKind};

/// Receives the findings in the order in which they are made.
pub(crate) type Out<'a> = dyn FnMut(Finding) + 'a;

/// One line without its line feed.
#[derive(Clone, Copy)]
pub(crate) struct Line<'a> {
    pub(crate) number: u32,
    /// Without a carriage return at the end.
    pub(crate) content: &'a [u8],
    pub(crate) carriage_return: bool,
}

/// The lines of a text. A line feed at the end does not start another line.
pub(crate) fn lines(text: &[u8]) -> impl Iterator<Item = Line<'_>> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let mut number = 0_u32;
    text.split(|byte| *byte == b'\n').map(move |line| {
        number = number.saturating_add(1);
        let without = line.strip_suffix(b"\r");
        Line {
            number,
            content: without.unwrap_or(line),
            carriage_return: without.is_some(),
        }
    })
}

/// Handles the encoding. `None` if the text cannot be read.
pub(crate) fn decode<'a>(text: &'a [u8], out: &mut Out<'_>) -> Option<&'a [u8]> {
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        out(Finding::new(FindingKind::Utf16, 0, 0));
        return None;
    }
    let content = text.strip_prefix(b"\xEF\xBB\xBF");
    if content.is_some() {
        out(Finding::new(FindingKind::ByteOrderMark, 1, 0));
    }
    Some(content.unwrap_or(text))
}

/// Whether there is a control character other than a tab.
pub(crate) fn has_control(line: &[u8]) -> bool {
    line.iter()
        .any(|byte| *byte != b'\t' && byte.is_ascii_control())
}

/// What a C program sees of a string: everything before the first NUL.
pub(crate) fn until_nul(line: &[u8]) -> &[u8] {
    line.split(|byte| *byte == 0).next().unwrap_or(line)
}

/// The two sides of the first `=`.
pub(crate) fn split_setting(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = position(line, b'=', 0)?;
    let (key, rest) = line.split_at_checked(at)?;
    Some((key, rest.get(1..)?))
}

/// The words of a list. Both programs separate them by spaces and tabs.
pub(crate) fn words(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|byte| matches!(byte, b' ' | b'\t'))
        .filter(|word| !word.is_empty())
}

/// Whether `text` contains `part`, which must not be empty.
pub(crate) fn contains(text: &[u8], part: &[u8]) -> bool {
    after(text, part).is_some()
}

/// What follows the first occurrence of `part`, which must not be empty.
pub(crate) fn after<'a>(text: &'a [u8], part: &[u8]) -> Option<&'a [u8]> {
    let at = text
        .windows(part.len().max(1))
        .position(|window| window == part)?;
    text.get(at.checked_add(part.len())?..)
}

/// Removes a comment of `wpa_supplicant.conf` and white space around the rest. A
/// `#` between quotes belongs to the value. The result is empty for a line that
/// is only a comment.
pub(crate) fn without_comment(line: &[u8]) -> &[u8] {
    trim(line.get(..comment_start(line)).unwrap_or(line))
}

/// Position of the `#` that starts a comment, or the length of the line.
///
/// Quotes are paired from the left. A quote without a partner protects nothing.
fn comment_start(line: &[u8]) -> usize {
    let mut from = 0;
    while let Some(hash) = position(line, b'#', from) {
        let closing = position(line, b'"', from)
            .filter(|opening| *opening < hash)
            .and_then(|opening| position(line, b'"', opening + 1));
        match closing {
            Some(closing) => from = closing + 1,
            None => return hash,
        }
    }
    line.len()
}

fn position(line: &[u8], wanted: u8, from: usize) -> Option<usize> {
    let found = line.get(from..)?.iter().position(|byte| *byte == wanted)?;
    from.checked_add(found)
}

/// Removes spaces, tabs and carriage returns on both sides.
pub(crate) fn trim(mut line: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\r', rest @ ..] = line {
        line = rest;
    }
    while let [rest @ .., b' ' | b'\t' | b'\r'] = line {
        line = rest;
    }
    line
}

/// The bytes that a text value of `wpa_supplicant.conf` stands for, up to the first
/// NUL, where a C program stops reading. They are decoded one by one and never
/// stored.
#[derive(Clone)]
pub(crate) struct Decoded<'a> {
    rest: &'a [u8],
    form: Form,
}

/// How the bytes of a value are written.
#[derive(Clone, Copy)]
enum Form {
    Plain,
    /// With escapes such as `\n` and `\x0a`.
    Escapes,
    /// Two hexadecimal digits for each byte.
    Digits,
}

impl<'a> Decoded<'a> {
    pub(crate) const fn plain(rest: &'a [u8]) -> Self {
        let form = Form::Plain;
        Self { rest, form }
    }

    pub(crate) const fn escapes(rest: &'a [u8]) -> Self {
        let form = Form::Escapes;
        Self { rest, form }
    }

    pub(crate) const fn digits(rest: &'a [u8]) -> Self {
        let form = Form::Digits;
        Self { rest, form }
    }

    /// What follows `prefix`, if the text starts with it.
    pub(crate) fn strip_prefix(&self, prefix: &[u8]) -> Option<Self> {
        let mut rest = self.clone();
        for byte in prefix {
            if rest.next()? != *byte {
                return None;
            }
        }
        Some(rest)
    }

    /// What follows the first occurrence of `part`, at any position.
    pub(crate) fn after(&self, part: &[u8]) -> Option<Self> {
        let mut rest = self.clone();
        loop {
            if let Some(after) = rest.strip_prefix(part) {
                return Some(after);
            }
            rest.next()?;
        }
    }

    pub(crate) fn contains(&self, part: &[u8]) -> bool {
        self.after(part).is_some()
    }

    fn read_byte(&mut self) -> Option<u8> {
        let (first, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(*first)
    }

    fn read_digit(&mut self, radix: u8) -> Option<u8> {
        let digit = char::from(*self.rest.first()?).to_digit(u32::from(radix))?;
        self.read_byte()?;
        u8::try_from(digit).ok()
    }

    /// Reads one byte from up to `most` digits. Like in the program, only the lower
    /// eight bits of an octal number count.
    fn read_digits(&mut self, radix: u8, most: usize) -> Option<u8> {
        let mut number = self.read_digit(radix)?;
        for _ in 1..most {
            let Some(digit) = self.read_digit(radix) else {
                break;
            };
            number = number.wrapping_mul(radix).wrapping_add(digit);
        }
        Some(number)
    }

    fn read_escaped(&mut self) -> Option<u8> {
        loop {
            let byte = self.read_byte()?;
            if byte != b'\\' {
                return Some(byte);
            }
            let escape = *self.rest.first()?;
            let meant = match escape {
                b'\\' | b'"' => escape,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'e' => 0x1B,
                b'0'..=b'7' => return self.read_digits(8, 3),
                b'x' => {
                    self.read_byte()?;
                    match self.read_digits(16, 2) {
                        Some(byte) => return Some(byte),
                        // Without a digit, `\x` stands for nothing.
                        None => continue,
                    }
                }
                // Only the backslash is dropped.
                _ => continue,
            };
            self.read_byte()?;
            return Some(meant);
        }
    }
}

impl Iterator for Decoded<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let byte = match self.form {
            Form::Plain => self.read_byte(),
            Form::Escapes => self.read_escaped(),
            Form::Digits => self.read_digits(16, 2),
        }?;
        if byte == 0 {
            self.rest = &[];
            return None;
        }
        Some(byte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn forms_of_a_text() {
        for (text, expected) in [
            (Decoded::plain(b"a\\n\""), &b"a\\n\""[..]),
            (Decoded::plain(b"ab\0c"), b"ab"),
            (Decoded::digits(b"61620A"), b"ab\n"),
            (Decoded::digits(b"610062"), b"a"),
            (Decoded::escapes(b"a\\\\\\\"\\n\\r\\t\\e"), b"a\\\"\n\r\t\x1B"),
            (Decoded::escapes(b"\\x61\\x7g\\xg"), b"a\x07gg"),
            (Decoded::escapes(b"\\141\\7\\1012\\541"), b"a\x07A2a"),
            (Decoded::escapes(b"a\\q\\"), b"aq"),
            (Decoded::escapes(b"a\\0b"), b"a"),
            (Decoded::escapes(b""), b""),
        ] {
            assert_eq!(text.collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn words_at_any_position() {
        // All stand for `xab=1`.
        for text in [
            Decoded::plain(b"xab=1"),
            Decoded::digits(b"7861623d31"),
            Decoded::escapes(b"\\x78a\\142=1"),
        ] {
            assert!(text.contains(b"ab=1") && !text.contains(b"ab=12") && !text.contains(b"AB="));
            assert!(text.strip_prefix(b"xa").is_some() && text.strip_prefix(b"ab").is_none());
            assert_eq!(text.after(b"ab=").and_then(|mut rest| rest.next()), Some(b'1'));
        }
        assert!(Decoded::plain(b"aab").contains(b"ab"));
        assert!(!Decoded::plain(b"a\0ab").contains(b"ab"));
    }

    #[test]
    fn line_numbers_and_endings() {
        let found: Vec<_> = lines(b"a\r\n\nb\rc\n")
            .map(|line| (line.number, line.content, line.carriage_return))
            .collect();
        assert_eq!(
            found,
            [
                (1, &b"a"[..], true),
                (2, &b""[..], false),
                (3, &b"b\rc"[..], false)
            ]
        );
        assert_eq!(lines(b"a").count(), 1);
        assert_eq!(lines(b"a\n\n").count(), 2);
    }

    #[test]
    fn comments_and_quotes() {
        for (line, expected) in [
            (&b"  a=1  # c"[..], &b"a=1"[..]),
            (b"a=\"x#y\"", b"a=\"x#y\""),
            (b"a=\"x#y\" # c", b"a=\"x#y\""),
            (b"a=\"x\"#y", b"a=\"x\""),
            (b"a=\"x#y", b"a=\"x"),
            (b"a=\"x\" \"#\" # \"c\"", b"a=\"x\" \"#\""),
            (b"# a=1", b""),
            (b" \t\r", b""),
        ] {
            assert_eq!(without_comment(line), expected);
        }
    }

    #[test]
    fn parts() {
        assert_eq!(split_setting(b"a=b=c"), Some((&b"a"[..], &b"b=c"[..])));
        assert_eq!(split_setting(b"="), Some((&b""[..], &b""[..])));
        assert_eq!(split_setting(b"a"), None);
        assert_eq!(until_nul(b"ab\0cd"), b"ab");
        assert_eq!(until_nul(b"\0"), b"");
        assert_eq!(after(b"DIR=/x GROUP=y", b" GROUP="), Some(&b"y"[..]));
        assert!(!contains(b"ab", b"abc"));
        assert_eq!(words(b" a\t b ").count(), 2);
        assert!(has_control(b"a\x1Bb") && has_control(b"\x7F") && !has_control(b"a\tb"));
    }
}
