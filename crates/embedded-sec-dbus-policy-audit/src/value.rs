//! Values of attributes and texts of elements.

use core::str::Chars;

/// The longest text of an element that is judged, in bytes.
pub(crate) const MAX_TEXT: usize = 512;

/// The longest reference that is replaced, with `&` and `;`.
const MAX_REFERENCE: usize = 32;

/// A value as it stands in the file. References are replaced only while it is
/// read, so it needs no memory of its own.
#[derive(Clone, Copy)]
pub(crate) struct Value<'a> {
    raw: &'a str,
    /// The text of an element: it can have comments and CDATA inside.
    is_content: bool,
}

pub(crate) const fn is_blank(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\r' | '\n')
}

impl<'a> Value<'a> {
    pub(crate) const fn attribute(raw: &'a str) -> Self {
        Self {
            raw,
            is_content: false,
        }
    }

    pub(crate) const fn content(raw: &'a str) -> Self {
        Self {
            raw,
            is_content: true,
        }
    }

    pub(crate) const fn raw(self) -> &'a str {
        self.raw
    }

    pub(crate) const fn chars(self) -> Characters<'a> {
        Characters {
            rest: self.raw,
            is_content: self.is_content,
            is_in_cdata: false,
        }
    }

    pub(crate) fn is(self, text: &str) -> bool {
        self.chars().eq(text.chars())
    }

    pub(crate) fn is_one_of(self, texts: &[&str]) -> bool {
        texts.iter().any(|text| self.is(text))
    }

    pub(crate) fn is_same_as(self, other: Value<'_>) -> bool {
        self.chars().eq(other.chars())
    }

    pub(crate) fn is_any(self) -> bool {
        self.is("*")
    }

    /// Whether this bus name is `prefix` or a name below it.
    pub(crate) fn is_at_or_below(self, prefix: Value<'_>) -> bool {
        let mut own = self.chars();
        for expected in prefix.chars() {
            if own.next() != Some(expected) {
                return false;
            }
        }
        matches!(own.next(), None | Some('.'))
    }

    /// The number of parts between dots that are not empty.
    pub(crate) fn parts(self) -> usize {
        let mut parts = 0usize;
        let mut is_inside = false;
        for character in self.chars() {
            if character == '.' {
                is_inside = false;
            } else if !is_inside {
                is_inside = true;
                parts = parts.saturating_add(1);
            }
        }
        parts
    }

    /// Whether it could be a bus name, an interface or the name of an error.
    pub(crate) fn is_dotted_name(self) -> bool {
        self.chars().any(|character| character == '.') && self.is_name()
    }

    /// Whether all characters may stand in a name, and no part is empty.
    pub(crate) fn is_name(self) -> bool {
        let mut previous = '.';
        for character in self.chars() {
            let is_known =
                character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | ':' | '.');
            if !is_known || (character == '.' && previous == '.') {
                return false;
            }
            previous = character;
        }
        previous != '.'
    }

    pub(crate) fn is_object_path(self) -> bool {
        self.chars().next() == Some('/')
            && self.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '/')
            })
    }

    pub(crate) fn is_number(self) -> bool {
        let mut digits = 0usize;
        let is_digits = self.chars().all(|character| {
            digits = digits.saturating_add(1);
            character.is_ascii_digit()
        });
        is_digits && (1..=9).contains(&digits)
    }

    /// The number, if it is one that this crate reads.
    pub(crate) fn number(self) -> Option<u32> {
        if !self.is_number() {
            return None;
        }
        let digits = self.chars().filter_map(|character| character.to_digit(10));
        Some(digits.fold(0u32, |number, digit| {
            number.saturating_mul(10).saturating_add(digit)
        }))
    }

    /// Writes the text without blanks at its ends into `buffer`. `None` if it is too
    /// long.
    pub(crate) fn decode<'b>(self, buffer: &'b mut [u8; MAX_TEXT]) -> Option<&'b str> {
        let mut length = 0usize;
        for character in self.chars().skip_while(|character| is_blank(*character)) {
            let mut bytes = [0; 4];
            let bytes = character.encode_utf8(&mut bytes).as_bytes();
            let end = length.checked_add(bytes.len())?;
            buffer.get_mut(length..end)?.copy_from_slice(bytes);
            length = end;
        }
        let written: &'b [u8; MAX_TEXT] = buffer;
        let text = core::str::from_utf8(written.get(..length)?).ok()?;
        Some(text.trim_end_matches(is_blank))
    }

    /// Whether every `&` starts a reference that this crate can replace. The value
    /// of an attribute, or one piece of text.
    pub(crate) fn has_only_known_references(self) -> bool {
        self.raw
            .match_indices('&')
            .all(|(start, _)| self.raw.get(start..).and_then(reference).is_some())
    }
}

/// The characters of a value, with references replaced.
#[derive(Clone)]
pub(crate) struct Characters<'a> {
    rest: &'a str,
    is_content: bool,
    is_in_cdata: bool,
}

/// What stands behind the first `end`.
fn behind<'a>(text: &'a str, end: &str) -> &'a str {
    text.split_once(end).map_or("", |(_, rest)| rest)
}

impl Iterator for Characters<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        loop {
            if self.is_in_cdata {
                if let Some(rest) = self.rest.strip_prefix("]]>") {
                    self.is_in_cdata = false;
                    self.rest = rest;
                    continue;
                }
            } else if self.is_content && self.rest.starts_with('<') {
                if let Some(rest) = self.rest.strip_prefix("<![CDATA[") {
                    self.is_in_cdata = true;
                    self.rest = rest;
                } else if self.rest.starts_with("<!--") {
                    self.rest = behind(self.rest, "-->");
                } else if self.rest.starts_with("<?") {
                    self.rest = behind(self.rest, "?>");
                } else {
                    // An element where none belongs. It has its own finding.
                    self.rest = behind(self.rest, ">");
                }
                continue;
            }
            let mut characters: Chars<'_> = self.rest.chars();
            let first = characters.next()?;
            if first == '&' && !self.is_in_cdata {
                if let Some((character, rest)) = reference(self.rest) {
                    self.rest = rest;
                    return Some(character);
                }
            }
            self.rest = characters.as_str();
            // XML turns line ends and tabs in attributes into spaces.
            let is_space = !self.is_content && is_blank(first);
            return Some(if is_space { ' ' } else { first });
        }
    }
}

/// The character that the reference at the start of `text` stands for, and the rest
/// behind it.
fn reference(text: &str) -> Option<(char, &str)> {
    let end = text
        .bytes()
        .take(MAX_REFERENCE)
        .position(|byte| byte == b';')?;
    let rest = text.get(end.checked_add(1)?..)?;
    let character = match text.get(1..end)? {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        name => {
            let number = name.strip_prefix('#')?;
            let (digits, radix) = match number.strip_prefix('x') {
                Some(digits) => (digits, 16),
                None => (number, 10),
            };
            // `from_str_radix` would accept a sign.
            if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            let character = char::from_u32(u32::from_str_radix(digits, radix).ok()?)?;
            if character < ' ' && !is_blank(character) {
                return None;
            }
            character
        }
    };
    Some((character, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    fn read(value: Value<'_>) -> String {
        value.chars().collect()
    }

    #[test]
    fn references() {
        for (raw, expected) in [
            ("", ""),
            ("a&#42;b", "a*b"),
            ("&#x2a;&#x2A;", "**"),
            ("&#0000042;", "*"),
            ("&lt;&gt;&amp;&quot;&apos;", "<>&\"'"),
            ("&amp;lt;", "&lt;"),
            ("a\n\tb", "a  b"),
            ("a&#10;b", "a\nb"),
        ] {
            let value = Value::attribute(raw);
            assert_eq!(read(value), expected);
            assert!(value.has_only_known_references(), "{raw}");
        }
        for raw in [
            "&", "&;", "&a;", "&#;", "&#x;", "&#+42;", "&#X2A;", "&#0;", "&#xD800;", "&#2a;", "a&lt",
        ] {
            let value = Value::attribute(raw);
            assert_eq!(read(value), raw);
            assert!(!value.has_only_known_references(), "{raw}");
        }
    }

    #[test]
    fn content() {
        for (raw, expected) in [
            ("tcp:<!-- x -->host=a", "tcp:host=a"),
            ("a<![CDATA[<b>&lt;]]>&lt;", "a<b>&lt;<"),
            ("a<?b c?>d", "ad"),
            ("a<b/>c", "ac"),
            ("a\n", "a\n"),
        ] {
            assert_eq!(read(Value::content(raw)), expected);
        }
    }

    #[test]
    fn decoding() {
        let mut buffer = [0; MAX_TEXT];
        let decode = |raw: &str, buffer: &mut [u8; MAX_TEXT]| {
            Value::content(raw).decode(buffer).map(String::from)
        };
        assert_eq!(decode(" \n a b\t", &mut buffer).as_deref(), Some("a b"));
        assert_eq!(decode("<!-- --> a", &mut buffer).as_deref(), Some("a"));
        assert_eq!(decode("", &mut buffer).as_deref(), Some(""));
        let long = "x".repeat(MAX_TEXT);
        assert_eq!(decode(&long, &mut buffer).as_deref(), Some(long.as_str()));
        assert_eq!(decode(&(long + "x"), &mut buffer), None);
    }

    #[test]
    fn names() {
        let is = |raw| Value::attribute(raw).is_dotted_name();
        assert!(is("com.example.Updater1"));
        assert!(is(":1.5"));
        for raw in ["", "com", ".com", "com.", "a..b", "a.*", " a.b", "a.b ", "a.\u{e4}"] {
            assert!(!is(raw), "{raw}");
        }
        assert!(Value::attribute("com").is_name());
        assert!(Value::attribute("/").is_object_path());
        assert!(Value::attribute("/a/b_1").is_object_path());
        assert!(!Value::attribute("a/b").is_object_path());
        assert!(!Value::attribute("/a/*").is_object_path());
        assert!(Value::attribute("0").is_number());
        assert!(!Value::attribute("").is_number());
        assert!(!Value::attribute("-1").is_number());
        assert!(!Value::attribute("1234567890").is_number());
        for (raw, expected) in [
            ("0", Some(0)),
            ("0&#49;2", Some(12)),
            ("999999999", Some(999_999_999)),
            ("1234567890", None),
            ("", None),
            ("1x", None),
        ] {
            assert_eq!(Value::attribute(raw).number(), expected, "{raw}");
        }
    }

    #[test]
    fn prefixes() {
        let is_below =
            |name, prefix| Value::attribute(name).is_at_or_below(Value::attribute(prefix));
        assert!(is_below("a.b", "a.b"));
        assert!(is_below("a.b.c", "a.b"));
        assert!(!is_below("a.bc", "a.b"));
        assert!(!is_below("a", "a.b"));
        assert_eq!(Value::attribute("a.b.c").parts(), 3);
        assert_eq!(Value::attribute("a..").parts(), 1);
        assert_eq!(Value::attribute("").parts(), 0);
    }
}
