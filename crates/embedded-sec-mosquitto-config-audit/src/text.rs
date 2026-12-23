//! Lines, words, numbers and topic filters, read the way the broker does it.

/// Longest text that the broker accepts as a value or topic.
const MAX_TEXT: usize = 65_535;
/// Most separators that the broker accepts in a topic filter.
const MAX_LEVELS: usize = 200;

/// The lines of a text with their numbers, without the line feed.
pub(crate) struct Lines<'a> {
    rest: Option<&'a [u8]>,
    number: u32,
}

impl<'a> Lines<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: Some(text),
            number: 0,
        }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = (u32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let mut parts = self.rest?.splitn(2, |byte| *byte == b'\n');
        let line = parts.next().unwrap_or_default();
        self.rest = parts.next();
        self.number = self.number.saturating_add(1);
        Some((self.number, line))
    }
}

/// Splits off the next word. Only spaces separate words. Returns the word and what
/// follows the space after it.
pub(crate) fn word(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let start = text.iter().position(|byte| *byte != b' ')?;
    let mut parts = text.get(start..)?.splitn(2, |byte| *byte == b' ');
    Some((parts.next()?, parts.next().unwrap_or_default()))
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

/// Removes blanks at the end, as C's `isspace` defines them.
pub(crate) fn trim_end(mut text: &[u8]) -> &[u8] {
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// Removes blanks at both ends.
pub(crate) fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    trim_end(text)
}

/// `true` if the broker accepts the bytes as a text value.
pub(crate) fn is_valid_text(text: &[u8]) -> bool {
    text.len() <= MAX_TEXT
        && core::str::from_utf8(text).is_ok_and(|text| {
            text.chars().all(|character| {
                let code = u32::from(character);
                !character.is_control()
                    && !(0xFDD0..=0xFDEF).contains(&code)
                    && (code & 0xFFFF) < 0xFFFE
            })
        })
}

/// Reads a number in plain decimal form: digits, perhaps after a minus sign,
/// without leading zeros. Versions of the broker differ about all other forms.
pub(crate) fn plain_number(text: &[u8]) -> Option<i64> {
    let digits = text.strip_prefix(b"-").unwrap_or(text);
    let is_plain = match digits {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.len() < 18 && rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !is_plain {
        return None;
    }
    let number = digits.iter().fold(0_i64, |number, digit| {
        number
            .saturating_mul(10)
            .saturating_add(i64::from(digit.saturating_sub(b'0')))
    });
    Some(if digits.len() == text.len() {
        number
    } else {
        -number
    })
}

/// The levels of a topic or topic filter.
pub(crate) fn levels(filter: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    filter.split(|byte| *byte == b'/')
}

/// `true` if the broker accepts the topic filter.
pub(crate) fn is_valid_filter(filter: &[u8]) -> bool {
    let count = levels(filter).count();
    !filter.is_empty()
        && filter.len() <= MAX_TEXT
        && count <= MAX_LEVELS + 1
        && levels(filter).enumerate().all(|(index, level)| match level {
            b"+" => true,
            b"#" => index + 1 == count,
            _ => !level.iter().any(|byte| matches!(byte, b'+' | b'#')),
        })
}

/// `true` if the filter has wildcards and nothing else, such as `#`, `+/#` or
/// `/#`.
pub(crate) fn is_all_wildcards(filter: &[u8]) -> bool {
    let is_wildcard = |level: &[u8]| matches!(level, b"+" | b"#");
    levels(filter).any(is_wildcard)
        && levels(filter).all(|level| level.is_empty() || is_wildcard(level))
}

/// `true` if the first level of the topic or filter is `name`.
pub(crate) fn starts_with_level(filter: &[u8], name: &[u8]) -> bool {
    levels(filter).next() == Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn lines() {
        let lines: Vec<_> = Lines::new(b"a\n\nb\r\n").collect();
        let expected: [(u32, &[u8]); 4] = [(1, b"a"), (2, b""), (3, b"b\r"), (4, b"")];
        assert_eq!(lines, expected);
        assert_eq!(Lines::new(b"").count(), 1);
    }

    #[test]
    fn words() {
        assert_eq!(word(b""), None);
        assert_eq!(word(b"   "), None);
        assert_eq!(word(b"  a  b c"), Some((&b"a"[..], &b" b c"[..])));
        assert_eq!(word(b"a"), Some((&b"a"[..], &b""[..])));
        // A tab does not separate.
        assert_eq!(word(b"a\tb c"), Some((&b"a\tb"[..], &b"c"[..])));
    }

    #[test]
    fn blanks() {
        assert_eq!(trim(b" \t\x0B\x0C\r a b \r"), b"a b");
        assert_eq!(trim(b" \t "), b"");
        assert_eq!(trim_end(b" a "), b" a");
    }

    #[test]
    fn texts() {
        for good in ["", "a b", "caf\u{E9}", "\u{FDCF}", "\u{FDF0}", "\u{FFFD}"] {
            assert!(is_valid_text(good.as_bytes()), "{good:?}");
        }
        for bad in ["\t", "\u{7F}", "\u{9F}", "\u{FDD0}", "\u{FFFE}", "\u{1FFFF}"] {
            assert!(!is_valid_text(bad.as_bytes()), "{bad:?}");
        }
        assert!(!is_valid_text(b"\xFF"));
        assert!(is_valid_text(&vec![b'a'; MAX_TEXT]));
        assert!(!is_valid_text(&vec![b'a'; MAX_TEXT + 1]));
    }

    #[test]
    fn numbers() {
        for (text, number) in [("0", 0), ("7", 7), ("-1", -1), ("268435455", 268_435_455)] {
            assert_eq!(plain_number(text.as_bytes()), Some(number));
        }
        assert_eq!(plain_number(&[b'9'; 18]), Some(999_999_999_999_999_999));
        for text in ["", "-", "+1", "01", "0x10", "1k", "1883/tcp", " 1", "1\t"] {
            assert_eq!(plain_number(text.as_bytes()), None, "{text:?}");
        }
        assert_eq!(plain_number(&[b'9'; 19]), None);
    }

    #[test]
    fn filters() {
        for good in ["a", "/", "#", "+", "a/#", "+/a/+", "a//b", "$SYS/#", "a b"] {
            assert!(is_valid_filter(good.as_bytes()), "{good}");
        }
        for bad in ["", "a#", "#/a", "a+", "+a/b", "a/#/", "a/b #"] {
            assert!(!is_valid_filter(bad.as_bytes()), "{bad}");
        }
        assert!(is_valid_filter(&[b'/'; MAX_LEVELS]));
        assert!(!is_valid_filter(&[b'/'; MAX_LEVELS + 1]));
    }

    #[test]
    fn wildcards() {
        for all in ["#", "+", "+/#", "/#", "+/+/#", "/+"] {
            assert!(is_all_wildcards(all.as_bytes()), "{all}");
        }
        for some in ["", "/", "a", "a/#", "+/a", "$SYS/#", "%u/#"] {
            assert!(!is_all_wildcards(some.as_bytes()), "{some}");
        }
        assert!(starts_with_level(b"$CONTROL/#", b"$CONTROL"));
        assert!(!starts_with_level(b"$CONTROLS/a", b"$CONTROL"));
    }
}
