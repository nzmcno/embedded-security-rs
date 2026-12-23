//! Division of a file into lines, and of a line into name and value.

use crate::name::Name;
use crate::value::trim;

/// How a file begins.
pub(crate) enum Encoding<'a> {
    Plain(&'a [u8]),
    /// UTF-8 with a byte order mark. The mark is removed.
    Marked(&'a [u8]),
    Utf16,
}

pub(crate) fn encoding(content: &[u8]) -> Encoding<'_> {
    match content {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => Encoding::Utf16,
        [0xEF, 0xBB, 0xBF, rest @ ..] => Encoding::Marked(rest),
        _ => Encoding::Plain(content),
    }
}

/// The lines of a file with their numbers, counted from 1.
pub(crate) fn lines(content: &[u8]) -> impl Iterator<Item = (u32, &[u8])> + '_ {
    (1u32..).zip(content.split(|&byte| byte == b'\n'))
}

/// A line that is no comment.
pub(crate) struct Line<'a> {
    /// A dash was in front of the name. It is not part of `name`.
    pub(crate) has_dash: bool,
    pub(crate) name: Name<'a>,
    /// `None` if there is no `=`.
    pub(crate) value: Option<&'a [u8]>,
}

impl<'a> Line<'a> {
    /// Returns `None` for an empty line or a comment.
    pub(crate) fn parse(text: &'a [u8]) -> Option<Self> {
        let text = trim(text);
        if matches!(text.first(), None | Some(b'#' | b';')) {
            return None;
        }
        let (has_dash, text) = match text {
            [b'-', rest @ ..] => (true, trim(rest)),
            _ => (false, text),
        };
        let mut parts = text.splitn(2, |&byte| byte == b'=');
        let name = trim(parts.next().unwrap_or(text));
        Some(Self {
            has_dash,
            name: Name::new(name),
            value: parts.next().map(trim),
        })
    }
}

/// Whether the text has a control character other than tab and a carriage return at the end, a
/// line separator, an invisible character or a text direction character.
pub(crate) fn has_misleading_character(line: &[u8]) -> bool {
    let mut rest = line.strip_suffix(b"\r").unwrap_or(line);
    while let [byte, after @ ..] = rest {
        let is_misleading = match byte {
            b'\t' => false,
            0..=0x1F | 0x7F => true,
            // U+0080 to U+009F
            0xC2 => matches!(after, [0x80..=0x9F, ..]),
            // U+061C
            0xD8 => matches!(after, [0x9C, ..]),
            // U+200B to U+200F, U+2028 to U+202E; U+2060 to U+2069
            0xE2 => matches!(
                after,
                [0x80, 0x8B..=0x8F | 0xA8..=0xAE, ..] | [0x81, 0xA0..=0xA9, ..]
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
    use crate::name::{Scope, Target};
    use crate::Setting;

    fn is_sysrq(name: Name<'_>) -> bool {
        matches!(name.target(), Target::Known(Setting::Sysrq, Scope::Global))
    }

    #[test]
    fn parts_of_a_line() {
        let long_value: &[u8] = b"a = b";
        for (text, has_dash, value) in [
            ("kernel.sysrq=1", false, Some(&b"1"[..])),
            ("  kernel.sysrq \t=  1 \r", false, Some(&b"1"[..])),
            ("-kernel.sysrq = 1", true, Some(&b"1"[..])),
            ("- kernel/sysrq=", true, Some(&b""[..])),
            ("kernel.sysrq = a = b", false, Some(long_value)),
            ("-kernel.sysrq", true, None),
            ("kernel.sysrq", false, None),
        ] {
            let line = Line::parse(text.as_bytes()).unwrap();
            assert!(is_sysrq(line.name), "{text}");
            assert_eq!(line.has_dash, has_dash, "{text}");
            assert_eq!(line.value, value, "{text}");
        }
    }

    #[test]
    fn comments_and_names_that_are_left() {
        for text in ["", " \t\r", "# kernel.sysrq=1", " ;kernel.sysrq=1"] {
            assert!(Line::parse(text.as_bytes()).is_none(), "{text:?}");
        }
        for text in ["=1", "-", "--kernel.sysrq=1", "kernel.sysrq 1"] {
            let line = Line::parse(text.as_bytes()).unwrap();
            assert!(matches!(line.name.target(), Target::Unusual), "{text}");
        }
    }

    #[test]
    fn numbers_of_lines() {
        let mut all = lines(b"a\n\nb");
        assert_eq!(all.next(), Some((1, &b"a"[..])));
        assert_eq!(all.next(), Some((2, &b""[..])));
        assert_eq!(all.next(), Some((3, &b"b"[..])));
        assert_eq!(all.next(), None);
        assert_eq!(lines(b"").count(), 1);
    }

    #[test]
    fn encodings() {
        assert!(matches!(encoding(b"\xFF\xFEk\0"), Encoding::Utf16));
        assert!(matches!(encoding(b"\xFE\xFF\0k"), Encoding::Utf16));
        assert!(matches!(encoding(b"\xEF\xBB\xBFk"), Encoding::Marked(b"k")));
        assert!(matches!(encoding(b"k"), Encoding::Plain(b"k")));
        assert!(matches!(encoding(b""), Encoding::Plain(b"")));
    }

    #[test]
    fn misleading_characters() {
        for text in ["# \u{202E}x", "\u{2066}", "a\rb", "\x1B[0m", "\u{85}", "\u{200B}", "\u{61C}"] {
            assert!(has_misleading_character(text.as_bytes()), "{text:?}");
        }
        for text in ["", "a\tb\r", "\u{e9}\u{4e2d}", "\u{2013}"] {
            assert!(!has_misleading_character(text.as_bytes()), "{text:?}");
        }
    }
}
