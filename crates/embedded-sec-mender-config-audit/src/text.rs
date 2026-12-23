//! JSON strings, read character by character without a buffer.

use core::str;

/// The part of a JSON string between the quotes. The reader has checked its
/// escapes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Text<'a>(&'a str);

impl<'a> Text<'a> {
    pub(crate) const fn new(raw: &'a str) -> Self {
        Self(raw)
    }

    /// The characters after escapes are resolved.
    pub(crate) fn chars(self) -> Chars<'a> {
        Chars {
            rest: self.0.chars(),
        }
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Exact letter case.
    pub(crate) fn is(self, other: &str) -> bool {
        self.chars().eq(other.chars())
    }

    pub(crate) fn is_ignoring_case(self, other: &str) -> bool {
        after_prefix(self.chars(), other).is_some_and(|mut rest| rest.next().is_none())
    }

    /// Exact letter case.
    pub(crate) fn starts_with(self, prefix: &str) -> bool {
        let mut chars = self.chars();
        prefix.chars().all(|expected| chars.next() == Some(expected))
    }

    pub(crate) fn ends_with_ignoring_case(self, suffix: &str) -> bool {
        let length = self.chars().count();
        let Some(start) = length.checked_sub(suffix.chars().count()) else {
            return false;
        };
        after_prefix(self.chars().skip(start), suffix).is_some()
    }

    /// Ignores the letter case.
    pub(crate) fn contains(self, part: &str) -> bool {
        let mut chars = self.chars();
        loop {
            if after_prefix(chars.clone(), part).is_some() {
                return true;
            }
            if chars.next().is_none() {
                return false;
            }
        }
    }

    pub(crate) fn has_same_chars(self, other: Text<'_>) -> bool {
        self.chars().eq(other.chars())
    }

    /// `true` for control characters and for characters that hide text or change
    /// its direction. Line ends and tabs are left out.
    pub(crate) fn is_misleading(self) -> bool {
        self.chars().any(|char| match char {
            '\n' | '\r' | '\t' => false,
            '\u{61C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}' => true,
            other => other.is_control(),
        })
    }

    /// `true` if a URL in the text has a user name and a password.
    pub(crate) fn has_password_in_url(self) -> bool {
        let mut chars = self.chars();
        loop {
            if let Some(authority) = after_prefix(chars.clone(), "://") {
                let mut has_colon = false;
                for char in authority {
                    match char {
                        ':' => has_colon = true,
                        '@' if has_colon => return true,
                        '/' | '?' | '#' | ' ' => break,
                        _ => {}
                    }
                }
            }
            if chars.next().is_none() {
                return false;
            }
        }
    }

    /// `true` for three parts of base64url with dots between them, the form of a
    /// JSON Web Token.
    pub(crate) fn is_token(self) -> bool {
        let mut parts = 1;
        let mut length = 0u32;
        for char in self.chars() {
            if char == '.' && length > 0 {
                parts += 1;
                length = 0;
            } else if char.is_ascii_alphanumeric() || matches!(char, '-' | '_' | '=') {
                length = 1;
            } else {
                return false;
            }
        }
        parts == 3 && length > 0
    }
}

/// The rest after a prefix, ignoring the letter case of ASCII letters.
pub(crate) fn after_prefix<I: Iterator<Item = char>>(mut chars: I, prefix: &str) -> Option<I> {
    for expected in prefix.chars() {
        if !chars.next()?.eq_ignore_ascii_case(&expected) {
            return None;
        }
    }
    Some(chars)
}

#[derive(Debug, Clone)]
pub(crate) struct Chars<'a> {
    rest: str::Chars<'a>,
}

impl Chars<'_> {
    /// Four hexadecimal digits.
    fn unit(&mut self) -> u32 {
        let mut unit = 0;
        for _ in 0..4 {
            let digit = self.rest.next().and_then(|char| char.to_digit(16));
            unit = (unit << 4) | digit.unwrap_or(0);
        }
        unit
    }

    /// The character of `\uXXXX`, after the `u`.
    fn unicode(&mut self) -> char {
        let mut unit = self.unit();
        if matches!(unit, 0xD800..=0xDBFF) {
            let mut ahead = self.clone();
            if ahead.rest.next() == Some('\\') && ahead.rest.next() == Some('u') {
                let low = ahead.unit();
                if matches!(low, 0xDC00..=0xDFFF) {
                    *self = ahead;
                    unit = 0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                }
            }
        }
        char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER)
    }
}

impl Iterator for Chars<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        let first = self.rest.next()?;
        if first != '\\' {
            return Some(first);
        }
        Some(match self.rest.next()? {
            'b' => '\u{8}',
            'f' => '\u{C}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => self.unicode(),
            other => other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn escapes() {
        let decoded = |raw| Text::new(raw).chars().collect::<String>();
        assert_eq!(decoded(r"a\n\t\/\\\u0041b"), "a\n\t/\\Ab");
        assert_eq!(decoded(r#"\"\b\f\r"#), "\"\u{8}\u{C}\r");
        assert_eq!(decoded(r"\ud83d\ude00!"), "\u{1F600}!");
        assert_eq!(decoded(r"\ud83dx"), "\u{FFFD}x");
        // Never given by the reader, but it must not panic.
        assert_eq!(decoded(r"\u12"), "\u{1200}");
        assert_eq!(decoded("a\\"), "a");
    }

    #[test]
    fn comparisons() {
        assert!(Text::new(r"\u0072oot").is("root"));
        assert!(!Text::new("Root").is("root"));
        assert!(!Text::new("roo").is("root"));
        assert!(Text::new("DEBUG").is_ignoring_case("debug"));
        assert!(!Text::new("debugs").is_ignoring_case("debug"));
        assert!(!Text::new("debu").is_ignoring_case("debug"));
        assert!(Text::new("pkcs11:x").starts_with("pkcs11:"));
        assert!(!Text::new("pkcs").starts_with("pkcs11:"));
        assert!(Text::new("/a/Demo.crt").ends_with_ignoring_case("/demo.crt"));
        assert!(!Text::new("o.crt").ends_with_ignoring_case("/demo.crt"));
        assert!(Text::new(r"k;pin\u002dValue=1").contains("pin-value="));
        assert!(!Text::new("pin-valu").contains("pin-value="));
        assert!(Text::new(r"\/a").has_same_chars(Text::new("/a")));
        assert!(!Text::new("/a").has_same_chars(Text::new("/ab")));
    }

    #[test]
    fn misleading_characters() {
        for raw in [r"a\u202eb", "a\u{200B}", r"\u0000", r"\u001b[1m", "\u{7F}", "\u{2029}"] {
            assert!(Text::new(raw).is_misleading(), "{raw:?}");
        }
        for raw in ["", "a b", r"a\n\r\t", "\u{E9}", "\u{200A}", "\u{2010}", "\u{202F}"] {
            assert!(!Text::new(raw).is_misleading(), "{raw:?}");
        }
    }

    #[test]
    fn passwords_in_urls() {
        for raw in ["https://a:b@c/", "x http://a:b@c", r"s:\/\/a:b@c", "://://a:b@c"] {
            assert!(Text::new(raw).has_password_in_url(), "{raw}");
        }
        for raw in ["https://a@c/", "https://a:1/b@c", "a:b@c", "https://a:1", "://"] {
            assert!(!Text::new(raw).has_password_in_url(), "{raw}");
        }
    }

    #[test]
    fn tokens() {
        assert!(Text::new("eyJh.eyJz_-.c2ln").is_token());
        for raw in ["", "a", "a.b", "a..b", ".a.b", "a.b.", "a.b.c.d", "a b.c.d", "<a.b.c>"] {
            assert!(!Text::new(raw).is_token(), "{raw}");
        }
    }
}
