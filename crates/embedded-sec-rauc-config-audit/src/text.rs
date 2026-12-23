//! Lines and values of a key file, split as GLib does it.

/// The lines of a text with their numbers, counted from 1.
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
        let rest = self.rest?;
        self.number = self.number.saturating_add(1);
        let line = match rest.iter().position(|byte| *byte == b'\n') {
            Some(end) => {
                let (line, after) = rest.split_at(end);
                self.rest = after.get(1..);
                // Only a line that ends with a line feed loses it.
                line.strip_suffix(b"\r").unwrap_or(line)
            }
            None => {
                self.rest = None;
                rest
            }
        };
        Some((self.number, line))
    }
}

/// What a line is.
pub(crate) enum Line<'a> {
    /// Empty, or a comment.
    Blank,
    /// `[name]`
    Group(&'a [u8]),
    /// `name=value`
    Pair(&'a [u8], Value<'a>),
    /// `name[language]=value`
    Localized,
    /// None of them. GLib refuses the whole file.
    Bad,
}

pub(crate) fn parse_line(line: &[u8]) -> Line<'_> {
    // GLib handles the line as a C string.
    let end = line.iter().position(|byte| *byte == 0);
    let line = end.and_then(|end| line.get(..end)).unwrap_or(line);
    let line = line.trim_ascii_start();
    if matches!(line.first(), None | Some(b'#')) {
        return Line::Blank;
    }
    if let Some(inner) = line.strip_prefix(b"[") {
        return parse_group(inner);
    }
    let Some(equals) = line.iter().position(|byte| *byte == b'=') else {
        return Line::Bad;
    };
    let (name, value) = line.split_at(equals);
    let name = name.trim_ascii_end();
    let value = Value(value.get(1..).unwrap_or_default().trim_ascii_start());
    if name.is_empty() {
        return Line::Bad;
    }
    let Some(bracket) = name.iter().position(|byte| matches!(byte, b'[' | b']')) else {
        return Line::Pair(name, value);
    };
    let (start, language) = name.split_at(bracket);
    let language = language
        .strip_prefix(b"[")
        .and_then(|language| language.strip_suffix(b"]"));
    match language {
        // An empty language is not one; the brackets belong to the name.
        Some([]) => Line::Pair(name, value),
        Some(language) if language.iter().all(|byte| is_language_byte(*byte)) => {
            if start.is_empty() || start.ends_with(b" ") {
                Line::Bad
            } else {
                Line::Localized
            }
        }
        _ => Line::Bad,
    }
}

const fn is_language_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@') || !byte.is_ascii()
}

/// `inner` is what follows the opening bracket.
fn parse_group(inner: &[u8]) -> Line<'_> {
    let Some(end) = inner.iter().position(|byte| *byte == b']') else {
        return Line::Bad;
    };
    let (name, after) = inner.split_at(end);
    let is_name = !name.is_empty()
        && !name
            .iter()
            .any(|byte| *byte == b'[' || byte.is_ascii_control());
    // GLib steps from character to character, so stray continuation bytes of UTF-8
    // go unnoticed here.
    let is_end = after
        .iter()
        .skip(1)
        .all(|byte| matches!(byte, b' ' | b'\t' | 0x80..=0xBF));
    if is_name && is_end {
        Line::Group(name)
    } else {
        Line::Bad
    }
}

/// A value as it stands in the text, with its escapes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Value<'a>(pub(crate) &'a [u8]);

/// A semantic version. The part behind `-` does not matter here.
#[derive(Clone, Copy)]
pub(crate) struct SemVer {
    pub(crate) core: [u64; 3],
    has_pre_release: bool,
}

impl SemVer {
    /// All versions satisfy it as a minimum.
    pub(crate) fn is_zero(self) -> bool {
        self.core == [0; 3]
    }

    /// RAUC wants a minimum that is not below `0`, and `0-rc1` is below it.
    pub(crate) fn is_usable_minimum(self) -> bool {
        !(self.is_zero() && self.has_pre_release)
    }
}

impl<'a> Value<'a> {
    pub(crate) const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// Valid as a single text.
    pub(crate) fn is_text(self) -> bool {
        self.is_readable(false)
    }

    /// Valid as a list.
    pub(crate) fn is_list(self) -> bool {
        self.is_readable(true)
    }

    fn is_readable(self, is_list: bool) -> bool {
        let mut bytes = self.0.iter();
        while let Some(byte) = bytes.next() {
            if *byte == b'\\' {
                match bytes.next() {
                    Some(b's' | b'n' | b't' | b'r' | b'\\') => {}
                    Some(b';') if is_list => {}
                    _ => return false,
                }
            }
        }
        core::str::from_utf8(self.0).is_ok()
    }

    /// The bytes with the escapes replaced.
    pub(crate) fn unescaped(self) -> Unescaped<'a> {
        Unescaped(self.0.iter())
    }

    pub(crate) fn is(self, text: &str) -> bool {
        self.unescaped().eq(text.bytes())
    }

    pub(crate) fn is_one_of(self, texts: &[&str]) -> bool {
        texts.iter().any(|text| self.is(text))
    }

    pub(crate) fn is_same_as(self, other: Value<'_>) -> bool {
        self.unescaped().eq(other.unescaped())
    }

    /// The entries of a list.
    pub(crate) const fn items(self) -> Items<'a> {
        Items(Some(self.0))
    }

    /// A boolean, or `None` if GLib does not accept it.
    pub(crate) fn flag(self) -> Option<bool> {
        match self.0.trim_ascii_end() {
            b"true" | b"1" => Some(true),
            b"false" | b"0" => Some(false),
            _ => None,
        }
    }

    /// A signed number. GLib ignores what follows behind white space.
    pub(crate) fn integer(self) -> Option<i32> {
        let (is_negative, rest) = split_sign(self.0);
        let end = rest
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .unwrap_or(rest.len());
        let (digits, after) = rest.split_at(end);
        if after
            .first()
            .is_some_and(|byte| !byte.is_ascii_whitespace())
        {
            return None;
        }
        let number = i64::try_from(decimal(digits)?).ok()?;
        i32::try_from(if is_negative { -number } else { number }).ok()
    }

    /// An unsigned number of any length, and whether it is other than zero.
    pub(crate) fn is_non_zero(self) -> Option<bool> {
        let (_, digits) = split_sign(self.0);
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some(digits.iter().any(|digit| *digit != b'0'))
    }

    /// A version as RAUC reads it: up to three numbers, `-` and `+` parts.
    pub(crate) fn sem_ver(self) -> Option<SemVer> {
        let (text, _) = cut_at_last(self.0, b'+');
        let (text, has_pre_release) = cut_at_last(text, b'-');
        let mut parts = text.split(|byte| *byte == b'.');
        let mut core = [0; 3];
        for number in &mut core {
            let Some(part) = parts.next() else { break };
            *number = decimal(part)?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(SemVer {
            core,
            has_pre_release,
        })
    }
}

fn split_sign(text: &[u8]) -> (bool, &[u8]) {
    match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    }
}

/// The text before the last `mark`, and whether there is one.
fn cut_at_last(text: &[u8], mark: u8) -> (&[u8], bool) {
    let end = text.iter().rposition(|byte| *byte == mark);
    match end.and_then(|end| text.get(..end)) {
        Some(before) => (before, true),
        None => (text, false),
    }
}

/// Digits only. `None` if there are none or too many.
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |number, digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        number
            .checked_mul(10)?
            .checked_add(u64::from(*digit - b'0'))
    })
}

/// See [`Value::unescaped`].
#[derive(Clone)]
pub(crate) struct Unescaped<'a>(core::slice::Iter<'a, u8>);

impl Iterator for Unescaped<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let byte = *self.0.next()?;
        if byte != b'\\' {
            return Some(byte);
        }
        Some(match self.0.next() {
            Some(b's') => b' ',
            Some(b'n') => b'\n',
            Some(b't') => b'\t',
            Some(b'r') => b'\r',
            Some(other) => *other,
            None => b'\\',
        })
    }
}

/// See [`Value::items`].
#[derive(Clone)]
pub(crate) struct Items<'a>(Option<&'a [u8]>);

impl<'a> Iterator for Items<'a> {
    type Item = Value<'a>;

    fn next(&mut self) -> Option<Value<'a>> {
        // An empty piece at the end does not count.
        let rest = self.0.filter(|rest| !rest.is_empty())?;
        let mut is_escaped = false;
        let end = rest.iter().position(|byte| {
            let is_end = *byte == b';' && !is_escaped;
            is_escaped = *byte == b'\\' && !is_escaped;
            is_end
        });
        let Some(end) = end else {
            self.0 = None;
            return Some(Value(rest));
        };
        let (item, after) = rest.split_at(end);
        self.0 = after.get(1..);
        Some(Value(item))
    }
}

/// `true` if the line can look different from what is read: a control character
/// other than tab, a Unicode line separator, or a text direction character.
pub(crate) fn is_misleading(line: &[u8]) -> bool {
    let mut rest = line;
    while let Some((first, after)) = rest.split_first() {
        let is_misleading = match *first {
            b'\t' => false,
            0..=0x1F | 0x7F => true,
            // U+0080 to U+009F
            0xC2 => matches!(after, [0x80..=0x9F, ..]),
            // U+061C
            0xD8 => matches!(after, [0x9C, ..]),
            // U+200E, U+200F, U+2028 to U+202E; U+2066 to U+2069
            0xE2 => matches!(
                after,
                [0x80, 0x8E | 0x8F | 0xA8..=0xAE, ..] | [0x81, 0xA6..=0xA9, ..]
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

/// `true` if a PKCS#11 URI (RFC 7512) in the line contains a PIN.
pub(crate) fn has_pin(line: &[u8]) -> bool {
    const NAME: &[u8] = b"pin-value=";
    line.windows(NAME.len() + 1).any(|window| {
        window.split_last().is_some_and(|(next, name)| {
            name.eq_ignore_ascii_case(NAME) && !matches!(next, b'&' | b';' | b' ' | b'\t' | b'\r')
        })
    })
}

/// `true` if a URL in the line contains a user name with a password.
pub(crate) fn has_url_password(line: &[u8]) -> bool {
    let mut rest = line;
    while let Some(start) = rest.windows(3).position(|window| window == b"://") {
        rest = rest.get(start + 3..).unwrap_or_default();
        let end = rest
            .iter()
            .position(|byte| matches!(byte, b'/' | b'?' | b'#' | b' ' | b'\t'))
            .unwrap_or(rest.len());
        let authority = rest.get(..end).unwrap_or_default();
        let (user, has_user) = cut_at_last(authority, b'@');
        let colon = user.iter().position(|byte| *byte == b':');
        if has_user && colon.is_some_and(|colon| colon + 1 < user.len()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn text(value: Value<'_>) -> String {
        String::from_utf8(value.unescaped().collect()).unwrap()
    }

    fn describe(line: &str) -> String {
        match parse_line(line.as_bytes()) {
            Line::Blank => "blank".into(),
            Line::Group(name) => std::format!("group {}", core::str::from_utf8(name).unwrap()),
            Line::Pair(name, value) => {
                std::format!("{}: {}", core::str::from_utf8(name).unwrap(), text(value))
            }
            Line::Localized => "localized".into(),
            Line::Bad => "bad".into(),
        }
    }

    #[test]
    fn lines() {
        let lines: Vec<_> = Lines::new(b"a\r\n\nb\r\r\nc\r").collect();
        let expected: [(u32, &[u8]); 4] = [(1, b"a"), (2, b""), (3, b"b\r"), (4, b"c\r")];
        assert_eq!(lines, expected);
        assert_eq!(Lines::new(b"").count(), 1);
        assert_eq!(Lines::new(b"a\n").count(), 2);
    }

    #[test]
    fn kinds_of_lines() {
        for (line, expected) in [
            ("", "blank"),
            (" \t", "blank"),
            ("  # key=value", "blank"),
            ("[system]", "group system"),
            ("  [slot.rootfs.0] \t", "group slot.rootfs.0"),
            ("[a b]", "group a b"),
            ("[]", "bad"),
            ("[a", "bad"),
            ("[a[b]", "bad"),
            ("[a]]", "bad"),
            ("[a] # comment", "bad"),
            ("[a\tb]", "bad"),
            ("[a]=b", "bad"),
            ("path=x", "path: x"),
            ("  path \t=  x y ", "path: x y "),
            ("path=a=b # c", "path: a=b # c"),
            ("path=", "path: "),
            ("path=x\0y", "path: x"),
            ("; comment", "bad"),
            ("path", "bad"),
            ("=x", "bad"),
            ("path[de]=x", "localized"),
            ("path[de_DE.UTF-8@euro]=x", "localized"),
            ("path[]=x", "path[]: x"),
            ("path[d e]=x", "bad"),
            ("path [de]=x", "bad"),
            ("path]=x", "bad"),
            ("path[de]x=y", "bad"),
        ] {
            assert_eq!(describe(line), expected, "{line:?}");
        }
        // Bytes that are no characters by themselves.
        assert!(matches!(parse_line(b"[a]\x80 \xBF"), Line::Group(b"a")));
        assert!(matches!(parse_line(b"[a]\xC3\xA4"), Line::Bad));
    }

    #[test]
    fn escapes() {
        assert_eq!(text(Value(br"a\sb\\n\t")), "a b\\n\t");
        assert!(Value(br"a\sb\\").is_text());
        for bad in [&br"a\"[..], br"a\x", br"a\;b", b"\xFF"] {
            assert!(!Value(bad).is_text());
        }
        assert!(Value(br"a\;b").is_list());
        assert!(!Value(br"a\").is_list());
        assert!(Value(br"\\").is("\\"));
        assert!(Value(br"a\sb").is_same_as(Value(b"a b")));
        assert!(!Value(b"a").is_same_as(Value(b"ab")));
    }

    #[test]
    fn lists() {
        fn items(list: &str) -> Vec<String> {
            Value(list.as_bytes()).items().map(text).collect()
        }
        assert_eq!(items(""), [""; 0]);
        assert_eq!(items("a"), ["a"]);
        assert_eq!(items("a;"), ["a"]);
        assert_eq!(items(";a;;b"), ["", "a", "", "b"]);
        assert_eq!(items(r"a\;b;c"), ["a;b", "c"]);
        assert_eq!(items(r"a\\;b"), ["a\\", "b"]);
    }

    #[test]
    fn booleans() {
        for (value, expected) in [
            ("true", Some(true)),
            ("1 \t", Some(true)),
            ("false", Some(false)),
            ("0", Some(false)),
            ("True", None),
            ("yes", None),
            ("", None),
            ("true # x", None),
        ] {
            assert_eq!(Value(value.as_bytes()).flag(), expected, "{value:?}");
        }
    }

    #[test]
    fn numbers() {
        for (value, expected) in [
            ("3", Some(3)),
            ("3 x", Some(3)),
            ("+3", Some(3)),
            ("-3", Some(-3)),
            ("2147483647", Some(i32::MAX)),
            ("2147483648", None),
            ("-2147483648", Some(i32::MIN)),
            ("99999999999999999999", None),
            ("3x", None),
            ("", None),
            ("-", None),
            ("x", None),
        ] {
            assert_eq!(Value(value.as_bytes()).integer(), expected, "{value:?}");
        }
        for (value, expected) in [
            ("00", Some(false)),
            ("10", Some(true)),
            ("99999999999999999999", Some(true)),
            ("10 ", None),
            ("10k", None),
            ("", None),
        ] {
            assert_eq!(Value(value.as_bytes()).is_non_zero(), expected, "{value:?}");
        }
    }

    #[test]
    fn versions() {
        for (value, expected) in [
            ("1", Some([1, 0, 0])),
            ("1.2", Some([1, 2, 0])),
            ("1.2.3-rc.1+5", Some([1, 2, 3])),
            ("18446744073709551615", Some([u64::MAX, 0, 0])),
            ("18446744073709551616", None),
            ("1.2.3.4", None),
            ("1.2.3-a-b", None),
            ("1.", None),
            ("v1", None),
            ("", None),
            ("-rc", None),
        ] {
            let version = Value(value.as_bytes()).sem_ver();
            assert_eq!(version.map(|version| version.core), expected, "{value:?}");
        }
        let minimum = |value: &[u8]| Value(value).sem_ver().unwrap();
        assert!(minimum(b"0.0+1").is_zero());
        assert!(minimum(b"0").is_usable_minimum());
        assert!(!minimum(b"0.0.0-rc1").is_usable_minimum());
        assert!(minimum(b"0.0.1-rc1").is_usable_minimum());
    }

    #[test]
    fn misleading_characters() {
        for line in ["a\rb", "a\r", "\x1b[2K", "\0", "a\u{85}", "\u{61C}", "\u{202E}", "\u{2069}"] {
            assert!(is_misleading(line.as_bytes()), "{line:?}");
        }
        for line in ["", "a\tb", "\u{A0}", "\u{61B}", "\u{200D}", "\u{202F}", "\u{E4}"] {
            assert!(!is_misleading(line.as_bytes()), "{line:?}");
        }
    }

    #[test]
    fn secrets() {
        for line in ["pkcs11:object=k?pin-value=1", "# PIN-Value=x"] {
            assert!(has_pin(line.as_bytes()), "{line:?}");
        }
        for line in ["", "pin-value=", "x?pin-value=&a=b", "pin-source=/etc/pin"] {
            assert!(!has_pin(line.as_bytes()), "{line:?}");
        }
        for line in ["https://u:p@example.com/", "a://b/ c://u:p@d", "x=http://u:p@q@h"] {
            assert!(has_url_password(line.as_bytes()), "{line:?}");
        }
        for line in [
            "",
            "://",
            "https://example.com:8080/a@b",
            "https://u@example.com",
            "https://u:@example.com",
            "u:p@example.com",
        ] {
            assert!(!has_url_password(line.as_bytes()), "{line:?}");
        }
    }
}
