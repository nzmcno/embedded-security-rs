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

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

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
